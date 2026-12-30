use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use concord_common::budget::{ByteBudget, max_slice_bytes};
use concord_common::cidr::IpCidrSet;
use concord_common::domain::lowercase;
use flate2::{Decompress, FlushDecompress, Status};

use super::{Behavior, Body, Format, ParsedRuleSet, RuleSet, RuleSetError};
use crate::error::FormatError;
use crate::mrs::Cursor;

pub(super) fn has_magic(bytes: &[u8]) -> bool {
    let Some([version, rest @ ..]) = bytes.strip_prefix(b"SRS") else {
        return false;
    };
    // A plain text list can begin with a domain like SRS.example or just SRS.
    (!version.is_ascii_graphic() && !version.is_ascii_whitespace())
        || matches!(rest, [cmf, flg, ..] if *cmf & 0x0f == 8 && u16::from_be_bytes([*cmf, *flg]).is_multiple_of(31))
}

pub(super) fn check_format(format: Format, bytes: &[u8]) -> Result<(), RuleSetError> {
    if format != Format::Srs && has_magic(bytes) {
        return Err(RuleSetError::Srs(FormatError::new(format!(
            "provider declares {} format for an SRS file",
            format.name()
        ))));
    }
    Ok(())
}

#[derive(Default)]
struct Items {
    domains: Vec<Domains>,
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

pub(super) struct Set {
    pub(super) behavior: Behavior,
    domains: Vec<Domains>,
    pub(super) ips: Option<IpCidrSet>,
}

impl Set {
    pub(super) fn has_domains(&self) -> bool {
        !self.domains.is_empty()
    }

    pub(super) fn match_domain(&self, host: &str) -> bool {
        let host = host.strip_suffix('.').unwrap_or(host);
        if host.is_empty() || !self.has_domains() {
            return false;
        }
        let host = lowercase(host);
        if host.is_ascii() {
            self.domains
                .iter()
                .any(|set| set.matches_reversed(host.bytes().rev()))
        } else {
            let reversed: String = host.chars().rev().collect();
            self.domains
                .iter()
                .any(|set| set.matches_reversed(reversed.bytes()))
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        size_of::<Self>()
            + self.domains.capacity() * size_of::<Domains>()
            + self.domains.iter().map(Domains::heap_bytes).sum::<usize>()
            + self.ips.as_ref().map_or(0, |set| {
                std::mem::size_of_val(set.v4_ranges()) + std::mem::size_of_val(set.v6_ranges())
            })
    }
}

pub(super) fn parse(
    behavior: Option<Behavior>,
    bytes: &[u8],
    limit: u64,
) -> Result<ParsedRuleSet, RuleSetError> {
    let read = || {
        let (count, items) = decode(bytes, limit)?;
        let has_ips = !(items.v4.is_empty() && items.v6.is_empty());
        let inferred = match (items.domains.is_empty(), has_ips) {
            (false, false) => Behavior::Domain,
            (true, true) => Behavior::IpCidr,
            _ => Behavior::Classical,
        };
        let behavior = behavior.unwrap_or(inferred);
        if count != 0 && behavior != inferred && behavior != Behavior::Classical {
            return Err(FormatError::new(format!(
                "provider declares {} behavior but the file requires {}",
                behavior.name(),
                inferred.name()
            )));
        }
        let ips = (has_ips || behavior == Behavior::IpCidr)
            .then(|| IpCidrSet::from_ranges(items.v4, items.v6));
        Ok(ParsedRuleSet {
            set: RuleSet {
                body: Body::Srs(Box::new(Set {
                    behavior,
                    domains: items.domains,
                    ips,
                })),
                count,
                format: Some(Format::Srs),
            },
            warnings: Vec::new(),
            geo_faults: Vec::new(),
        })
    };
    read().map_err(RuleSetError::Srs)
}

// sing-box v1.14.12: common/srs/binary.go and constant/rule.go.
fn decode(bytes: &[u8], limit: u64) -> Result<(usize, Items), FormatError> {
    let Some([version, compressed @ ..]) = bytes.strip_prefix(b"SRS") else {
        return Err(FormatError::new("invalid SRS header"));
    };
    if !(1..=5).contains(version) {
        return Err(FormatError::new(format!(
            "unsupported SRS version {version}"
        )));
    }
    let raw = inflate(compressed, limit)?;
    let mut cur = Cursor::new(&raw);
    let count = usize::try_from(uvarint(&mut cur)?).map_err(|_| invalid_length())?;
    if count > cur.remaining() / 3 {
        return Err(invalid_length());
    }
    let mut items = Items::default();
    for i in 0..count {
        if let Err(err) = items.read_rule(&mut cur) {
            return Err(FormatError::new(format!("rule {i}: {err}")));
        }
    }
    if cur.remaining() != 0 {
        return Err(FormatError::new("trailing bytes in SRS payload"));
    }
    Ok((count, items))
}

impl Items {
    fn read_rule(&mut self, cur: &mut Cursor<'_>) -> Result<(), FormatError> {
        let kind = cur.u8()?;
        if kind != 0 {
            return Err(FormatError::new(format!("unsupported rule type {kind}")));
        }
        let (mut domain, mut ip) = (false, false);
        loop {
            match cur.u8()? {
                2 if !domain => {
                    push(&mut self.domains, Domains::read(cur)?)?;
                    domain = true;
                }
                6 if !ip => {
                    self.read_ip_set(cur)?;
                    ip = true;
                }
                2 | 6 => return Err(FormatError::new("repeated rule item")),
                0xff => break,
                tag => return Err(FormatError::new(format!("unsupported rule item {tag}"))),
            }
        }
        match cur.u8()? {
            0 if domain || ip => Ok(()),
            0 => Err(FormatError::new("rule has no conditions")),
            1 => Err(FormatError::new("inverted rules are not supported")),
            _ => Err(FormatError::new("invalid invert flag")),
        }
    }

    fn read_ip_set(&mut self, cur: &mut Cursor<'_>) -> Result<(), FormatError> {
        if cur.u8()? != 1 {
            return Err(FormatError::new("unsupported IP-set version"));
        }
        // The count is big endian; only each endpoint's size is a uvarint (common/srs/ip_set.go).
        let count = usize::try_from(cur.u64()?).map_err(|_| invalid_length())?;
        if count == 0 || count > cur.remaining() / 10 {
            return Err(invalid_length());
        }
        for _ in 0..count {
            match (read_ip(cur)?, read_ip(cur)?) {
                (IpAddr::V4(start), IpAddr::V4(end)) if start <= end => {
                    push(&mut self.v4, (start.into(), end.into()))?;
                }
                (IpAddr::V6(start), IpAddr::V6(end)) if start <= end => {
                    push(&mut self.v6, (start.into(), end.into()))?;
                }
                _ => return Err(FormatError::new("invalid IP range")),
            }
        }
        Ok(())
    }
}

fn read_ip(cur: &mut Cursor<'_>) -> Result<IpAddr, FormatError> {
    match uvarint(cur)? {
        4 => {
            let bytes: [u8; 4] = cur.bytes(4)?.try_into().map_err(|_| invalid_length())?;
            Ok(Ipv4Addr::from(bytes).into())
        }
        16 => Ok(Ipv6Addr::from(cur.array16()?).into()),
        _ => Err(FormatError::new("invalid IP endpoint length")),
    }
}

fn uvarint(cur: &mut Cursor<'_>) -> Result<u64, FormatError> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let byte = cur.u8()?;
        if shift == 63 && byte > 1 {
            return Err(invalid_length());
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Ok(value);
        }
    }
    Err(invalid_length())
}

fn invalid_length() -> FormatError {
    FormatError::new("invalid SRS length")
}

fn push<T>(values: &mut Vec<T>, item: T) -> Result<(), FormatError> {
    values.try_reserve(1).map_err(|_| invalid_length())?;
    values.push(item);
    Ok(())
}

#[derive(Debug)]

struct Domains {
    leaves: Vec<u8>,
    labels: Vec<u8>,
    offsets: Vec<u32>,
}

impl Domains {
    fn read(cur: &mut Cursor<'_>) -> Result<Self, FormatError> {
        if cur.u8()? != 0 {
            return Err(FormatError::new("unsupported succinct domain-set version"));
        }
        let leaves = read_array(cur, 8)?;
        let bitmap = read_array(cur, 8)?;
        let labels = read_array(cur, 1)?;
        let offsets = Self::index(bitmap, leaves, labels)?;
        Ok(Self {
            leaves: copy(leaves)?,
            labels: copy(labels)?,
            offsets,
        })
    }

    fn index(bitmap: &[u8], leaves: &[u8], labels: &[u8]) -> Result<Vec<u32>, FormatError> {
        let invalid = || FormatError::new("invalid SRS domain trie");
        let nodes = labels.len().checked_add(1).ok_or_else(invalid)?;
        let bits = nodes.checked_add(labels.len()).ok_or_else(invalid)?;
        if labels.is_empty()
            || u32::try_from(nodes).is_err()
            || bitmap.len() != bits.div_ceil(64) * 8
            || !zero_padding(bitmap, bits)
            || !zero_padding(leaves, nodes)
            || bit(leaves, 0)
        {
            return Err(invalid());
        }
        let mut offsets = Vec::new();
        let len = nodes.checked_add(1).ok_or_else(invalid)?;
        offsets
            .try_reserve_exact(len)
            .map_err(|_| invalid_length())?;
        offsets.push(0);
        let (mut edges, mut closed, mut previous) = (0u32, 0usize, None);
        for at in 0..bits {
            if bit(bitmap, at) {
                if closed >= nodes || (previous.is_none() && !bit(leaves, closed)) {
                    return Err(invalid());
                }
                offsets.push(edges);
                closed += 1;
                previous = None;
                if closed > edges as usize && at + 1 != bits {
                    return Err(invalid());
                }
            } else {
                let &label = labels.get(edges as usize).ok_or_else(invalid)?;
                if previous.is_some_and(|before| before >= label) {
                    return Err(invalid());
                }
                edges += 1;
                previous = Some(label);
            }
        }
        if closed != nodes || edges as usize != labels.len() {
            return Err(invalid());
        }
        Ok(offsets)
    }

    fn children(&self, node: usize) -> impl Iterator<Item = (usize, u8)> + '_ {
        let start = self.offsets[node] as usize;
        let end = self.offsets[node + 1] as usize;
        self.labels
            .get(start..end)
            .unwrap_or_default()
            .iter()
            .enumerate()
            .map(move |(i, &label)| (start + i + 1, label))
    }

    fn matches_reversed(&self, reversed: impl Iterator<Item = u8>) -> bool {
        let mut node = 0;
        for byte in reversed {
            let mut next = None;
            for (child, label) in self.children(node) {
                if label == b'\r' || (label == b'\n' && byte == b'.' && bit(&self.leaves, child)) {
                    return true;
                }
                if label == byte {
                    next = Some(child);
                    break;
                }
            }
            let Some(child) = next else {
                return false;
            };
            node = child;
        }
        bit(&self.leaves, node)
            || self
                .children(node)
                .any(|(_, label)| matches!(label, b'\r' | b'\n'))
    }

    fn heap_bytes(&self) -> usize {
        self.leaves.capacity() + self.labels.capacity() + self.offsets.capacity() * size_of::<u32>()
    }
}

fn read_array<'a>(cur: &mut Cursor<'a>, width: usize) -> Result<&'a [u8], FormatError> {
    let count = usize::try_from(uvarint(cur)?).map_err(|_| invalid_length())?;
    cur.bytes(count.checked_mul(width).ok_or_else(invalid_length)?)
}

fn copy(bytes: &[u8]) -> Result<Vec<u8>, FormatError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(bytes.len())
        .map_err(|_| invalid_length())?;
    values.extend_from_slice(bytes);
    Ok(values)
}

fn bit(words: &[u8], index: usize) -> bool {
    words
        .get(index / 64 * 8 + 7 - index % 64 / 8)
        .is_some_and(|byte| byte & (1 << (index % 8)) != 0)
}

fn zero_padding(words: &[u8], bits: usize) -> bool {
    words.len() == bits.div_ceil(64) * 8 && (bits..words.len() * 8).all(|index| !bit(words, index))
}

fn inflate(mut input: &[u8], limit: u64) -> Result<Vec<u8>, FormatError> {
    let mut decoder = Decompress::new(true);
    let mut budget = ByteBudget::new(limit.min(max_slice_bytes()));
    let mut raw = Vec::new();
    let mut block = [0; 8192];
    loop {
        let (before_in, before_out) = (decoder.total_in(), decoder.total_out());
        let cap = budget.remaining().saturating_add(1).min(block.len() as u64) as usize;
        let status = decoder
            .decompress(input, &mut block[..cap], FlushDecompress::None)
            .map_err(|err| FormatError::new(format!("invalid zlib stream: {err}")))?;
        let used = (decoder.total_in() - before_in) as usize;
        let written = (decoder.total_out() - before_out) as usize;
        budget.charge_usize(written)?;
        raw.try_reserve(written).map_err(|_| invalid_length())?;
        raw.extend_from_slice(&block[..written]);
        input = &input[used..];
        if status == Status::StreamEnd {
            if !input.is_empty() {
                return Err(FormatError::new("trailing bytes after SRS zlib stream"));
            }
            return Ok(raw);
        }
        if used == 0 && written == 0 {
            return Err(FormatError::new("truncated SRS zlib stream"));
        }
    }
}
