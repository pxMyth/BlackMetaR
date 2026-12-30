use concord_common::meta::SniffedProtocol;

use super::dispatcher::MAX_SNIFF_BUFFER;
use super::error::SniffError;

const DNS_MIN_QUERY: usize = 17;
const BITTORRENT_PREFIX: &[u8] = b"\x13BitTorrent protocol";

pub(super) fn stream(protocol: SniffedProtocol, data: &[u8]) -> Result<(), SniffError> {
    let matched = match protocol {
        SniffedProtocol::Dns => {
            let prefix = data.first_chunk::<2>().ok_or(SniffError::NeedAtLeast(2))?;
            let len = usize::from(u16::from_be_bytes(*prefix));
            if len < DNS_MIN_QUERY || len + 2 > MAX_SNIFF_BUFFER {
                return Err(SniffError::NoClue);
            }
            if let Some([_, _, flags, low, qh, ql, ah, al, nh, nl]) = data.get(2..12)
                && (flags & 0xfe != 0
                    || low & 0xcf != 0
                    || [*qh, *ql, *ah, *al, *nh, *nl] != [0, 1, 0, 0, 0, 0])
            {
                return Err(SniffError::NoClue);
            }
            let message = data
                .get(2..len + 2)
                .ok_or(SniffError::NeedAtLeast(len + 2))?;
            dns(message)
        }
        SniffedProtocol::BitTorrent => {
            let prefix_len = data.len().min(BITTORRENT_PREFIX.len());
            if data.get(..prefix_len) != BITTORRENT_PREFIX.get(..prefix_len) {
                return Err(SniffError::NoClue);
            }
            let handshake = data
                .first_chunk::<68>()
                .ok_or(SniffError::NeedAtLeast(68))?;
            // Protocol signature, eight reserved bytes, info hash, then peer ID.
            handshake.get(28..48).is_some_and(nonzero) && handshake.get(48..68).is_some_and(nonzero)
        }
        SniffedProtocol::Ntp | SniffedProtocol::Stun => false,
    };
    matched.then_some(()).ok_or(SniffError::NoClue)
}

pub(super) fn datagram(protocol: SniffedProtocol, data: &[u8]) -> bool {
    match protocol {
        SniffedProtocol::Dns => dns(data),
        SniffedProtocol::Stun => stun(data),
        SniffedProtocol::Ntp => ntp(data),
        SniffedProtocol::BitTorrent => tracker_connect(data) || utp_syn(data),
    }
}

fn dns(data: &[u8]) -> bool {
    data.len() <= MAX_SNIFF_BUFFER && concord_dns::is_standard_query(data)
}

fn nonzero(bytes: &[u8]) -> bool {
    bytes.iter().any(|&byte| byte != 0)
}

fn stun(data: &[u8]) -> bool {
    let Some([kind_hi, kind_lo, len_hi, len_lo, 0x21, 0x12, 0xa4, 0x42, ..]) =
        data.first_chunk::<20>()
    else {
        return false;
    };
    let kind = u16::from_be_bytes([*kind_hi, *kind_lo]);
    let len = usize::from(u16::from_be_bytes([*len_hi, *len_lo]));
    // A STUN method is split by the two class bits; method zero is reserved.
    if kind & 0xc000 != 0 || kind & 0x3eef == 0 || len % 4 != 0 || data.len() != 20 + len {
        return false;
    }
    let Some(mut attributes) = data.get(20..) else {
        return false;
    };
    while !attributes.is_empty() {
        let Some([_, _, hi, lo]) = attributes.first_chunk::<4>() else {
            return false;
        };
        let len = usize::from(u16::from_be_bytes([*hi, *lo]));
        let Some(rest) = attributes.get(4 + len.next_multiple_of(4)..) else {
            return false;
        };
        attributes = rest;
    }
    true
}

fn ntp(data: &[u8]) -> bool {
    // Only the unambiguous, fixed-size client request. Do not guess where an
    // extension or authentication trailer begins in arbitrary UDP payloads.
    let Ok(packet) = <&[u8; 48]>::try_from(data) else {
        return false;
    };
    let [flags, _, _, _, d0, d1, d2, d3, p0, p1, p2, p3, ..] = *packet;
    let version = (flags >> 3) & 0b111;
    let delay = i32::from_be_bytes([d0, d1, d2, d3]);
    let dispersion = u32::from_be_bytes([p0, p1, p2, p3]);
    matches!(version, 3 | 4)
        && flags & 0b111 == 3
        && delay.unsigned_abs() <= 16 << 16
        && dispersion <= 16 << 16
}

fn tracker_connect(data: &[u8]) -> bool {
    // BEP 15: protocol ID, connect action, four-byte transaction ID.
    matches!(
        data,
        [
            0,
            0,
            4,
            0x17,
            0x27,
            0x10,
            0x19,
            0x80,
            0,
            0,
            0,
            0,
            _,
            _,
            _,
            _
        ]
    )
}

fn utp_syn(data: &[u8]) -> bool {
    let Some([0x41, extension, .., 0, 0]) = data.first_chunk::<20>().copied() else {
        return false;
    };
    let Some(rest) = data.get(20..) else {
        return false;
    };
    // The first client packet is a BEP 29 SYN with no ack or payload. The
    // extension-bits format is the only extension accepted before an ACK.
    match extension {
        0 => rest.is_empty(),
        2 => matches!(rest, [0, 8, _, _, _, _, _, _, _, _]),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A standard recursive IN/A query for example.test.
    const DNS: &[u8] =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x04test\x00\x00\x01\x00\x01";
    const STUN: &[u8] = b"\x00\x01\x00\x00\x21\x12\xa4\x42abcdefghijkl";

    #[test]
    fn dns_requires_a_query_with_an_exact_wire_image() {
        assert!(datagram(SniffedProtocol::Dns, DNS));
        let mut query = DNS.to_vec();
        query[2] |= 0x80;
        assert!(!dns(&query));
        query[2] &= 0x7f;
        query[11] = 1; // Missing additional record.
        assert!(!dns(&query));
        query.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]); // EDNS OPT.
        assert!(dns(&query));
        query.push(0);
        assert!(!dns(&query));
        for len in 0..DNS.len() {
            assert!(!dns(&DNS[..len]), "truncated to {len}");
        }
        let mut query = DNS.to_vec();
        query[12..14].copy_from_slice(&[0xc0, 12]); // Self-referential name pointer.
        assert!(!dns(&query));
    }

    #[test]
    fn dns_stream_uses_its_first_frame_not_the_tcp_read_boundary() {
        let mut frame = (DNS.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(DNS);
        for len in 0..frame.len() {
            assert!(matches!(
                stream(SniffedProtocol::Dns, &frame[..len]),
                Err(SniffError::NeedAtLeast(_))
            ));
        }
        assert_eq!(stream(SniffedProtocol::Dns, &frame), Ok(()));
        frame.extend_from_slice(b"replay this too");
        assert_eq!(stream(SniffedProtocol::Dns, &frame), Ok(()));
        assert_eq!(
            stream(SniffedProtocol::Dns, &[0xff, 0xff]),
            Err(SniffError::NoClue)
        );
    }

    #[test]
    fn stun_checks_cookie_type_total_length_and_padded_attributes() {
        assert!(datagram(SniffedProtocol::Stun, STUN));
        let mut frame = STUN.to_vec();
        frame[3] = 8;
        frame.extend_from_slice(&[0, 6, 0, 3, b'a', b'b', b'c', 0]); // USERNAME.
        assert!(stun(&frame));
        assert!(!stun(&frame[..frame.len() - 1]));
        frame.push(0);
        assert!(!stun(&frame));
        frame.pop();
        frame[23] = 5;
        assert!(!stun(&frame));
        frame[23] = 3;
        frame[0] |= 0x80;
        assert!(!stun(&frame));
        frame[0] &= 0x7f;
        frame[6] ^= 1;
        assert!(!stun(&frame));
    }

    #[test]
    fn ntp_only_accepts_fixed_v3_or_v4_client_requests() {
        let mut request = [0u8; 49];
        for flags in [0x1b, 0x23, 0xe3] {
            request[0] = flags;
            assert!(datagram(SniffedProtocol::Ntp, &request[..48]));
        }
        for flags in [0x13, 0x24, 0x26] {
            request[0] = flags;
            assert!(!ntp(&request[..48]));
        }
        request[0] = 0x23;
        assert!(!ntp(&request[..47]));
        assert!(!ntp(&request));
        request[8..12].copy_from_slice(&(17u32 << 16).to_be_bytes());
        assert!(!ntp(&request[..48]));
    }

    #[test]
    fn bittorrent_stream_requires_the_full_peer_handshake() {
        let mut handshake = BITTORRENT_PREFIX.to_vec();
        handshake.extend([0; 8]);
        handshake.extend([1; 20]);
        handshake.extend_from_slice(b"-TR3000-fixture-peer");
        assert_eq!(handshake.len(), 68);
        assert_eq!(
            stream(SniffedProtocol::BitTorrent, BITTORRENT_PREFIX),
            Err(SniffError::NeedAtLeast(68))
        );
        assert_eq!(stream(SniffedProtocol::BitTorrent, &handshake), Ok(()));
        handshake[1] = b'X';
        assert_eq!(
            stream(SniffedProtocol::BitTorrent, &handshake),
            Err(SniffError::NoClue)
        );
    }

    #[test]
    fn bittorrent_udp_distinguishes_connect_and_syn_from_similar_packets() {
        let mut tracker = [
            0, 0, 4, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0, 1, 2, 3, 4,
        ];
        assert!(datagram(SniffedProtocol::BitTorrent, &tracker));
        assert!(!tracker_connect(&tracker[..15]));
        tracker[11] = 1;
        assert!(!tracker_connect(&tracker));
        let mut syn = [0; 20];
        syn[0] = 0x41;
        assert!(datagram(SniffedProtocol::BitTorrent, &syn));
        assert!(!utp_syn(&syn[..19]));
        syn[18] = 1;
        assert!(!utp_syn(&syn));
        syn[18] = 0;
        let mut ext = syn.to_vec();
        ext[1] = 2;
        ext.extend_from_slice(&[0, 8, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert!(utp_syn(&ext));
        ext[21] = 12;
        assert!(!utp_syn(&ext));
        syn[0] = 0x01; // Data is not a new uTP handshake.
        assert!(!utp_syn(&syn));
    }
}
