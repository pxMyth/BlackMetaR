use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::outbound::candidates;
use concord_common::{
    Address, BoxStream, CoreError, DialCx, IpVersion, Outbound, OutboundInfo, OutboundKind,
    PacketSession, Underlay,
};
use concord_config::proxy::{ProxyDef, Socks4Opts};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::ctx::{BuildCtx, BuildError};
use crate::node::Link;

const CONNECT: u8 = 1;
const GRANTED: u8 = 90;
const HOST_FOLLOWS: [u8; 4] = [0, 0, 0, 1];

fn connect_request(dst: &Address, username: &str, socks4a: bool) -> io::Result<Vec<u8>> {
    let (ip, host) = match dst {
        Address::Socket(addr) => match addr.ip().to_canonical() {
            IpAddr::V4(ip) if !matches!(ip.octets(), [0, 0, 0, 1..=255]) => (ip.octets(), None),
            ip if socks4a => (HOST_FOLLOWS, Some(Cow::Owned(ip.to_string()))),
            _ => {
                return Err(invalid_target(
                    "SOCKS4 requires a non-sentinel IPv4 address",
                ));
            }
        },
        Address::Domain(host, _) if socks4a => (HOST_FOLLOWS, Some(Cow::Borrowed(host.as_str()))),
        Address::Domain(_, _) => return Err(invalid_target("SOCKS4 requires a resolved target")),
    };
    let host = host.as_deref();
    if host.is_some_and(|name| name.is_empty() || name.len() > 255 || name.as_bytes().contains(&0))
    {
        return Err(invalid_target("invalid SOCKS4a destination name"));
    }
    let mut request =
        Vec::with_capacity(9 + username.len() + host.map_or(0, |name| name.len() + 1));
    request.extend_from_slice(&[4, CONNECT]);
    request.extend_from_slice(&dst.port().to_be_bytes());
    request.extend_from_slice(&ip);
    request.extend_from_slice(username.as_bytes());
    request.push(0);
    if let Some(host) = host {
        request.extend_from_slice(host.as_bytes());
        request.push(0);
    }
    Ok(request)
}

fn invalid_target(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

struct Socks4 {
    info: OutboundInfo,
    link: Link,
    username: String,
}

impl Socks4 {
    async fn connect_once(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let request =
            connect_request(dst, &self.username, self.info.kind == OutboundKind::Socks4a)?;
        let mut stream = self.link.open(cx).await?;
        stream.write_all(&request).await?;
        stream.flush().await?;
        let mut reply = [0; 8];
        stream.read_exact(&mut reply).await?;
        let [version, status, ..] = reply;
        match (version, status) {
            (0, GRANTED) => Ok(stream),
            (0, 91..=93) => Err(CoreError::TargetRefused(format!(
                "SOCKS4 CONNECT rejected, reply code {status}"
            ))
            .into()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SOCKS4 reply",
            )),
        }
    }
}

#[async_trait]
impl Outbound for Socks4 {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> Underlay<'_> {
        self.link.egress.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        if self.info.kind == OutboundKind::Socks4a || dst.domain().is_none() {
            return self.connect_once(cx, dst).await;
        }
        let found = candidates(cx, dst, IpVersion::Ipv4).await?.into_ips();
        let mut last = None;
        for ip in found.v4.into_iter().chain(found.v6) {
            if let IpAddr::V4(ip) = ip.to_canonical() {
                let target = Address::Socket(SocketAddr::new(ip.into(), dst.port()));
                match self.connect_once(cx, &target).await {
                    Ok(stream) => return Ok(stream),
                    Err(err) if concord_common::error::no_retry(&err) => return Err(err),
                    Err(err) => last = Some(err),
                }
            }
        }
        Err(last.unwrap_or_else(|| CoreError::IpNotFound(dst.host_string()).into()))
    }

    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(CoreError::UdpUnsupported(self.info.name.to_string()).into())
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &Socks4Opts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    if opts.username.len() > 255 || opts.username.as_bytes().contains(&0) {
        return Err(BuildError::invalid(
            "SOCKS4 username needs at most 255 bytes without NUL",
        ));
    }
    let link = Link::plain(def, &opts.server, opts.port, &ctx.tasks);
    Ok(Arc::new(Socks4 {
        info: link
            .egress
            .info(def.kind.outbound_kind(), &opts.server, opts.port, false),
        link,
        username: opts.username.clone(),
    }))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use concord_common::{HostResolver, Initiator, LookupIps};
    use serde_json::json;
    use tokio::net::TcpListener;

    use super::*;
    use crate::testing::{outbound, test_env};

    #[tokio::test]
    async fn socks4a_keeps_the_hostname_and_returns_the_stream_after_the_reply() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = outbound(
            &json!({"name": "near", "type": "socks4a", "server": "127.0.0.1",
            "port": listener.local_addr().unwrap().port(), "username": "bob", "udp": true}),
        );
        assert_eq!(node.info().kind, OutboundKind::Socks4a);
        assert!(!node.info().udp);
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::App, None);
        let dst = Address::new("example.test", 443);
        assert!(matches!(node.associate(&cx, &dst).await, Err(err)
            if matches!(CoreError::of(&err), Some(CoreError::UdpUnsupported(_)))));
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 25];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"\x04\x01\x01\xbb\0\0\0\x01bob\0example.test\0");
            stream.write_all(b"\0\x5a\0\0\0\0\0\0ready").await.unwrap();
        };
        let client = async {
            let mut stream = node.connect(&cx, &dst).await.unwrap();
            let mut payload = [0; 5];
            stream.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"ready");
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server, client)
        })
        .await
        .unwrap();
    }

    struct TargetLookup;

    #[async_trait]
    impl HostResolver for TargetLookup {
        async fn lookup(
            &self,
            host: &str,
            version: IpVersion,
            via: Initiator,
        ) -> io::Result<LookupIps> {
            assert_eq!(host, "example.test");
            assert_eq!(version, IpVersion::Ipv4);
            assert_eq!(via, Initiator::App);
            Ok(LookupIps {
                v4: vec![[192, 0, 2, 1].into(), [192, 0, 2, 2].into()],
                v6: Vec::new(),
            })
        }
    }

    #[tokio::test]
    async fn socks4_tries_resolved_ipv4_addresses_and_reports_the_proxy_refusal() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = outbound(
            &json!({"name": "near", "type": "socks4", "server": "127.0.0.1",
            "port": listener.local_addr().unwrap().port()}),
        );
        assert!(node.info().kind.is_l3());
        let env = concord_common::DialEnv {
            resolver: Arc::new(TargetLookup),
            ..test_env()
        };
        let cx = DialCx::new(&env, Initiator::App, None);
        let dst = Address::new("example.test", 80);
        let server = async {
            for last in [1, 2] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0; 9];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(request, [4, 1, 0, 80, 192, 0, 2, last, 0]);
                stream.write_all(&[0, 91, 0, 0, 0, 0, 0, 0]).await.unwrap();
            }
        };
        let client = async {
            assert!(matches!(node.connect(&cx, &dst).await, Err(err)
                if matches!(CoreError::of(&err), Some(CoreError::TargetRefused(_)))));
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server, client)
        })
        .await
        .unwrap();
    }
}
