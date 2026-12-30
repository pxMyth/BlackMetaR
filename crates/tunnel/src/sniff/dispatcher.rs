use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use concord_common::addr::unmap;
use concord_common::meta::SniffedProtocol;
use concord_common::sync::lock;
use concord_common::{DnsMode, Host};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::time::{Instant, timeout_at};

use super::error::SniffError;
use super::http::HttpSniffer;
use super::protocols;
use super::quic::QuicSniffer;
use super::skip_list::{FAILURES_BEFORE_SKIP, SkipKey, SkipList};
use super::tls::TlsSniffer;
use super::{DomainMatch, IpMatch};

/// Bounds the per-connection read-ahead: it covers the HTTP/2 preface and
/// several default-sized frames while keeping lengths read from untrusted
/// headers bounded.
pub(super) const MAX_SNIFF_BUFFER: usize = 64 * 1024;
const READ_CHUNK: usize = 4096;
const FIRST_BYTE_WAIT: Duration = Duration::from_secs(1);
const SNIFF_WAIT: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SnifferKind {
    Tls,
    Http,
    Quic,
    Classify(SniffedProtocol),
}

impl SnifferKind {
    fn default_ports(self) -> Vec<(u16, u16)> {
        let port = match self {
            Self::Tls | Self::Quic => 443,
            Self::Http => 80,
            Self::Classify(SniffedProtocol::Dns) => 53,
            Self::Classify(SniffedProtocol::Stun) => 3478,
            Self::Classify(SniffedProtocol::Ntp) => 123,
            Self::Classify(SniffedProtocol::BitTorrent) => return vec![(6881, 6889)],
        };
        vec![(port, port)]
    }
}

const SNIFFER_ORDER: [SnifferKind; 7] = [
    SnifferKind::Tls,
    SnifferKind::Http,
    SnifferKind::Quic,
    SnifferKind::Classify(SniffedProtocol::Dns),
    SnifferKind::Classify(SniffedProtocol::Stun),
    SnifferKind::Classify(SniffedProtocol::Ntp),
    SnifferKind::Classify(SniffedProtocol::BitTorrent),
];

#[derive(Clone, Debug)]
pub struct SnifferEntry {
    pub kind: SnifferKind,
    /// Inclusive ranges; empty means the protocol default.
    pub ports: Vec<(u16, u16)>,
    pub override_dest: bool,
}

#[derive(Default)]
pub struct DispatcherConfig {
    pub enable: bool,
    /// Order-free: named sniffers take precedence over protocol-only matches.
    pub sniffers: Vec<SnifferEntry>,
    pub force_domain: Vec<Arc<dyn DomainMatch>>,
    pub skip_domain: Vec<Arc<dyn DomainMatch>>,
    pub skip_src: Vec<Arc<dyn IpMatch>>,
    pub skip_dst: Vec<Arc<dyn IpMatch>>,
    pub force_dns_mapping: bool,
    pub parse_pure_ip: bool,
}

/// The parts of the connection metadata a sniffer reads and rewrites.
pub struct SniffTarget<'a> {
    pub host: &'a mut Option<Host>,
    pub dst_ip: &'a mut Option<IpAddr>,
    pub src_ip: IpAddr,
    pub dst_port: u16,
    pub dns_mode: &'a mut Option<DnsMode>,
    pub sniff_host: &'a mut Option<Host>,
    pub protocol: &'a mut Option<SniffedProtocol>,
}

impl SniffTarget<'_> {
    fn host_str(&self) -> &str {
        self.host.as_deref().unwrap_or_default()
    }
}

pub(super) trait DataSniffer: Send + Sync {
    /// A [`SniffError::NeedAtLeast`] asks for a longer prefix; any other error
    /// rejects the connection for this protocol.
    fn sniff(&self, data: &[u8]) -> Result<String, SniffError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DestOverride {
    KeepOriginal,
    ReplaceHost,
}

impl DestOverride {
    fn from_bool(override_dest: bool) -> Self {
        if override_dest {
            Self::ReplaceHost
        } else {
            Self::KeepOriginal
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ValidatedHost(String);

impl ValidatedHost {
    pub(super) fn parse(host: String) -> Option<Self> {
        is_valid_sniff_host(&host).then_some(Self(host))
    }

    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}

enum Transport {
    Stream(Box<dyn DataSniffer>),
    Quic,
    Classify(SniffedProtocol),
}

impl Transport {
    fn is_stream(&self) -> bool {
        matches!(
            self,
            Self::Stream(_) | Self::Classify(SniffedProtocol::Dns | SniffedProtocol::BitTorrent)
        )
    }

    fn sniff_stream(&self, data: &[u8]) -> Result<StreamMatch, SniffError> {
        match self {
            Self::Stream(sniffer) => ValidatedHost::parse(sniffer.sniff(data)?)
                .map(StreamMatch::Domain)
                .ok_or(SniffError::NoClue),
            Self::Classify(protocol) => {
                protocols::stream(*protocol, data)?;
                Ok(StreamMatch::Protocol(*protocol))
            }
            Self::Quic => Err(SniffError::NoClue),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum StreamMatch {
    Domain(ValidatedHost),
    Protocol(SniffedProtocol),
}

struct Configured {
    ports: Vec<(u16, u16)>,
    override_dest: DestOverride,
    transport: Transport,
}

impl Configured {
    fn supports_port(&self, port: u16) -> bool {
        self.ports
            .iter()
            .any(|&(low, high)| low <= port && port <= high)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Eligibility {
    Skip,
    Standard,
    Forced,
}

#[derive(Default)]
pub(super) struct Policy {
    force_domain: Vec<Arc<dyn DomainMatch>>,
    skip_domain: Vec<Arc<dyn DomainMatch>>,
    skip_src: Vec<Arc<dyn IpMatch>>,
    skip_dst: Vec<Arc<dyn IpMatch>>,
    force_dns_mapping: bool,
    parse_pure_ip: bool,
}

impl Policy {
    fn eligibility(&self, target: &SniffTarget<'_>) -> Eligibility {
        if let Some(ip) = (*target.dst_ip).map(unmap)
            && self.skip_dst.iter().any(|m| m.matches(ip))
        {
            return Eligibility::Skip;
        }
        if self
            .skip_src
            .iter()
            .any(|m| m.matches(unmap(target.src_ip)))
        {
            return Eligibility::Skip;
        }
        let host = target.host_str();
        if self.force_domain.iter().any(|m| m.matches(host)) {
            return Eligibility::Forced;
        }
        if (host.is_empty() && self.parse_pure_ip)
            || (*target.dns_mode == Some(DnsMode::RedirHost) && self.force_dns_mapping)
        {
            Eligibility::Standard
        } else {
            Eligibility::Skip
        }
    }

    fn skips_target_domain(&self, target: &SniffTarget<'_>) -> bool {
        let host = target.host_str();
        !host.is_empty() && self.skip_domain.iter().any(|m| m.matches(host))
    }

    pub(super) fn is_skipped_domain(&self, host: &ValidatedHost) -> bool {
        self.skip_domain.iter().any(|m| m.matches(host.as_str()))
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub(super) fn permissive() -> Arc<Policy> {
        Arc::new(Policy {
            force_domain: Vec::new(),
            skip_domain: Vec::new(),
            skip_src: Vec::new(),
            skip_dst: Vec::new(),
            force_dns_mapping: false,
            parse_pure_ip: true,
        })
    }
}

pub(super) fn replace_domain(
    target: &mut SniffTarget<'_>,
    host: &ValidatedHost,
    override_dest: DestOverride,
) {
    let host = host.as_str();
    *target.sniff_host = Some(Host::from(host));
    if override_dest == DestOverride::ReplaceHost {
        tracing::debug!(
            from = target.host_str(),
            to = host,
            "[Sniffer] sniff success, replace domain"
        );
        *target.host = Some(Host::from(host));
        *target.dst_ip = None;
    }
    *target.dns_mode = Some(DnsMode::Normal);
}

fn is_valid_sniff_host(host: &str) -> bool {
    host != "." && is_domain_name(host)
}

/// Go's `net.isDomainName`.
pub(super) fn is_domain_name(s: &str) -> bool {
    if s == "." {
        return true;
    }
    let bytes = s.as_bytes();
    let len = bytes.len();
    if len == 0 || len > 254 || len == 254 && bytes.last() != Some(&b'.') {
        return false;
    }

    let mut last = b'.';
    let mut non_numeric = false;
    let mut part_len = 0usize;
    for &c in bytes {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                non_numeric = true;
                part_len += 1;
            }
            b'0'..=b'9' => part_len += 1,
            b'-' => {
                if last == b'.' {
                    return false;
                }
                part_len += 1;
                non_numeric = true;
            }
            b'.' => {
                if last == b'.' || last == b'-' || part_len > 63 || part_len == 0 {
                    return false;
                }
                part_len = 0;
            }
            _ => return false,
        }
        last = c;
    }
    last != b'-' && part_len <= 63 && non_numeric
}

struct Candidate<'a> {
    transport: &'a Transport,
    override_dest: DestOverride,
    /// The shortest buffer another parse can do more with.
    want: usize,
}

pub(crate) struct QuicPlan {
    policy: Arc<Policy>,
    override_dest: DestOverride,
}

impl QuicPlan {
    pub(crate) fn into_sniffer(self) -> Box<QuicSniffer> {
        Box::new(QuicSniffer::new(self.policy, self.override_dest))
    }
}

pub struct Dispatcher {
    enable: bool,
    sniffers: Vec<Configured>,
    policy: Arc<Policy>,
    skip_list: Mutex<SkipList>,
}

impl Dispatcher {
    pub fn new(config: DispatcherConfig) -> Self {
        let mut sniffers = Vec::new();
        for kind in SNIFFER_ORDER {
            let Some(entry) = config.sniffers.iter().rfind(|e| e.kind == kind) else {
                continue;
            };
            let ports = if entry.ports.is_empty() {
                kind.default_ports()
            } else {
                entry
                    .ports
                    .iter()
                    .map(|&(a, b)| (a.min(b), a.max(b)))
                    .collect()
            };
            let transport = match kind {
                SnifferKind::Tls => Transport::Stream(Box::new(TlsSniffer)),
                SnifferKind::Http => Transport::Stream(Box::new(HttpSniffer)),
                SnifferKind::Quic => Transport::Quic,
                SnifferKind::Classify(protocol) => Transport::Classify(protocol),
            };
            sniffers.push(Configured {
                ports,
                override_dest: DestOverride::from_bool(entry.override_dest),
                transport,
            });
        }

        Dispatcher {
            enable: config.enable,
            sniffers,
            policy: Arc::new(Policy {
                force_domain: config.force_domain,
                skip_domain: config.skip_domain,
                skip_src: config.skip_src,
                skip_dst: config.skip_dst,
                force_dns_mapping: config.force_dns_mapping,
                parse_pure_ip: config.parse_pure_ip,
            }),
            skip_list: Mutex::new(SkipList::default()),
        }
    }

    pub fn enabled(&self) -> bool {
        self.enable
    }

    fn tcp_entries(&self, dst_port: u16) -> impl Iterator<Item = &Configured> {
        self.sniffers
            .iter()
            .filter(move |c| c.transport.is_stream() && c.supports_port(dst_port))
    }

    /// Returns true only when a domain was applied; only that can rescue a failed
    /// metadata pre-handle. A protocol-only result is available in `target.protocol`.
    /// The caller replays `head` even when this returns false.
    pub async fn sniff_tcp<S: AsyncRead + Unpin>(
        &self,
        stream: &mut S,
        head: &mut Vec<u8>,
        target: &mut SniffTarget<'_>,
    ) -> bool {
        if self.tcp_entries(target.dst_port).next().is_none() {
            return false;
        }
        let force = match self.policy.eligibility(target) {
            Eligibility::Skip => return false,
            Eligibility::Standard => false,
            Eligibility::Forced => true,
        };

        let dst: SkipKey = (*target.dst_ip, target.dst_port);
        let has_domains = self
            .tcp_entries(target.dst_port)
            .any(|c| matches!(c.transport, Transport::Stream(_)));
        let skip_domains = has_domains
            && !force
            && self
                .skip_list()
                .get(&dst)
                .is_some_and(|failures| failures > FAILURES_BEFORE_SKIP);
        if skip_domains {
            tracing::debug!(
                ?dst,
                "[Sniffer] skip domain sniffing due to multiple failures"
            );
        }

        let candidates = self
            .tcp_entries(target.dst_port)
            .filter(|c| match c.transport {
                Transport::Stream(_) => !skip_domains,
                Transport::Classify(_) => self.enable && !self.policy.skips_target_domain(target),
                Transport::Quic => false,
            })
            .map(|c| Candidate {
                transport: &c.transport,
                override_dest: c.override_dest,
                want: 1,
            })
            .collect();
        let (found, override_dest) = match self.sniff_stream(stream, head, candidates).await {
            Ok(found) => found,
            Err(err) => {
                // Says nothing of what the address serves, as a browser's speculative connection.
                if has_domains && !skip_domains && !force && err != SniffError::Closed {
                    self.skip_list().record_failure(dst);
                }
                tracing::debug!(?dst, %err, "[Sniffer] all sniffing failed");
                return false;
            }
        };

        let host = match found {
            StreamMatch::Protocol(protocol) => {
                *target.protocol = Some(protocol);
                return false;
            }
            StreamMatch::Domain(host) => host,
        };
        if self.policy.is_skipped_domain(&host) {
            tracing::debug!(host = host.as_str(), "[Sniffer] skip sni");
            return false;
        }

        self.skip_list().delete(&dst);
        replace_domain(target, &host, override_dest);
        true
    }

    /// Evaluates sniffing policy and port eligibility outside NAT locks; call
    /// [`QuicPlan::into_sniffer`] only for the winning `Vacant` flow without re-invoking matchers.
    pub(crate) fn plan_udp(&self, target: &SniffTarget<'_>) -> Option<QuicPlan> {
        let quic = self
            .sniffers
            .iter()
            .find(|c| matches!(c.transport, Transport::Quic) && c.supports_port(target.dst_port))?;
        if self.policy.eligibility(target) == Eligibility::Skip {
            return None;
        }
        Some(QuicPlan {
            policy: self.policy.clone(),
            override_dest: quic.override_dest,
        })
    }

    /// Check the initial datagram without delaying setup. No detector owns the
    /// flow if two configured protocols both accept the same wire image.
    pub(crate) fn sniff_udp_protocol(&self, bytes: &[u8], target: &mut SniffTarget<'_>) {
        let mut candidates = self.sniffers.iter().filter_map(|c| match c.transport {
            Transport::Classify(protocol) if c.supports_port(target.dst_port) => Some(protocol),
            _ => None,
        });
        let Some(first) = candidates.next() else {
            return;
        };
        if !self.enable
            || self.policy.eligibility(target) == Eligibility::Skip
            || self.policy.skips_target_domain(target)
        {
            return;
        }
        let mut matched = std::iter::once(first)
            .chain(candidates)
            .filter(|&protocol| protocols::datagram(protocol, bytes));
        let protocol = matched.next();
        if matched.next().is_none() {
            *target.protocol = protocol;
        }
    }

    fn skip_list(&self) -> std::sync::MutexGuard<'_, SkipList> {
        lock(&self.skip_list)
    }

    async fn sniff_stream<S: AsyncRead + Unpin>(
        &self,
        stream: &mut S,
        head: &mut Vec<u8>,
        mut candidates: Vec<Candidate<'_>>,
    ) -> Result<(StreamMatch, DestOverride), SniffError> {
        if candidates.is_empty() {
            return Err(SniffError::AllFailed);
        }

        // Client data may not have arrived yet, so the first byte gets its own
        // window; the candidates and retries then share a fresh one.
        peek(stream, head, 1, 1, Instant::now() + FIRST_BYTE_WAIT).await?;
        let deadline = Instant::now() + SNIFF_WAIT;
        let mut want = head.len();
        let mut target = head.len();
        while !candidates.is_empty() {
            if want > MAX_SNIFF_BUFFER && want > head.len() {
                return Err(SniffError::BufferFull);
            }
            let open = peek(stream, head, want, target, deadline).await?;

            let data = head.as_slice();
            let mut found = None;
            let mut next_want = usize::MAX;
            candidates.retain_mut(|current| {
                if found.is_some() {
                    return false;
                }
                if current.want <= data.len() {
                    match current.transport.sniff_stream(data) {
                        Ok(matched) => {
                            found = Some((matched, current.override_dest));
                            return false;
                        }
                        // Only a request beyond this snapshot can make progress.
                        Err(SniffError::NeedAtLeast(length)) if length > data.len() => {
                            current.want = length;
                        }
                        Err(_) => return false,
                    }
                }
                next_want = next_want.min(current.want);
                true
            });
            if let Some(found) = found {
                return Ok(found);
            }
            // What is left needs more, and a stream that ended or failed is not read again.
            if !open && !candidates.is_empty() {
                return Err(SniffError::Read);
            }
            want = next_want;
            // While bytes keep arriving, parse again only once the buffer has doubled.
            target = want
                .max(data.len().saturating_mul(2))
                .min(MAX_SNIFF_BUFFER.max(want));
        }
        Err(SniffError::AllFailed)
    }
}

/// Reads until `head` holds at least `want` bytes, then takes what is ready up to `target`
/// without blocking, so a burst is parsed once and a stalled peer still resolves at `want`.
/// False when the stream ended or failed behind the bytes taken.
async fn peek<S: AsyncRead + Unpin>(
    stream: &mut S,
    head: &mut Vec<u8>,
    want: usize,
    target: usize,
    deadline: Instant,
) -> Result<bool, SniffError> {
    let limit = target.min(MAX_SNIFF_BUFFER);
    let mut filled = head.len();
    let read = std::future::poll_fn(|cx| {
        loop {
            let end = if filled < want {
                filled
                    + (want - filled)
                        .max(READ_CHUNK)
                        .min(MAX_SNIFF_BUFFER.saturating_sub(filled))
            } else if filled < limit {
                limit
            } else {
                return Poll::Ready(true);
            };
            head.resize(end, 0);
            let mut buf = ReadBuf::new(head.get_mut(filled..).unwrap_or_default());
            match Pin::new(&mut *stream).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) if !buf.filled().is_empty() => filled += buf.filled().len(),
                Poll::Ready(_) => return Poll::Ready(false),
                Poll::Pending if filled < want => return Poll::Pending,
                Poll::Pending => return Poll::Ready(true),
            }
        }
    });
    // A deadline leaves what was read in `head`, which the caller replays.
    let open = timeout_at(deadline, read).await;
    head.truncate(filled);
    match open {
        Ok(open) if filled >= want => Ok(open),
        Ok(_) if filled == 0 => Err(SniffError::Closed),
        _ => Err(SniffError::Read),
    }
}

#[cfg(test)]
#[path = "dispatcher_tests.rs"]
mod tests;
