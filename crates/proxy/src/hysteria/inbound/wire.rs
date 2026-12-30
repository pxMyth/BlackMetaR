use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};

use super::super::wire::{HELLO_LEN, RESPONSE_LEN, VERSION};
use crate::util::invalid_data;

pub(super) struct ClientHello {
    pub(super) send_bps: u64,
    pub(super) recv_bps: u64,
    pub(super) auth: Vec<u8>,
}

pub(super) async fn read_client_hello<R: AsyncRead + Unpin>(io: &mut R) -> io::Result<ClientHello> {
    let mut head = [0u8; HELLO_LEN];
    io.read_exact(&mut head).await?;
    let [
        version,
        s0,
        s1,
        s2,
        s3,
        s4,
        s5,
        s6,
        s7,
        r0,
        r1,
        r2,
        r3,
        r4,
        r5,
        r6,
        r7,
        a0,
        a1,
    ] = head;
    if version != VERSION {
        return Err(invalid_data("unsupported hysteria v1 protocol version"));
    }
    let auth_len = usize::from(u16::from_be_bytes([a0, a1]));
    let mut auth = vec![0u8; auth_len];
    io.read_exact(&mut auth).await?;
    Ok(ClientHello {
        send_bps: u64::from_be_bytes([s0, s1, s2, s3, s4, s5, s6, s7]),
        recv_bps: u64::from_be_bytes([r0, r1, r2, r3, r4, r5, r6, r7]),
        auth,
    })
}

pub(super) fn server_hello(
    ok: bool,
    send_bps: u64,
    recv_bps: u64,
    message: &str,
) -> io::Result<Vec<u8>> {
    let message_len = u16::try_from(message.len()).map_err(|_| invalid_data("message too long"))?;
    let mut out = Vec::with_capacity(HELLO_LEN + message.len());
    out.push(u8::from(ok));
    out.extend_from_slice(&send_bps.to_be_bytes());
    out.extend_from_slice(&recv_bps.to_be_bytes());
    out.extend_from_slice(&message_len.to_be_bytes());
    out.extend_from_slice(message.as_bytes());
    Ok(out)
}

pub(super) struct ClientRequest {
    pub(super) udp: bool,
    pub(super) host: String,
    pub(super) port: u16,
}

pub(super) async fn read_client_request<R: AsyncRead + Unpin>(
    io: &mut R,
) -> io::Result<ClientRequest> {
    let udp = io.read_u8().await? == 1;
    let host_len = usize::from(io.read_u16().await?);
    let mut host = vec![0u8; host_len];
    io.read_exact(&mut host).await?;
    let host = String::from_utf8(host).map_err(|_| invalid_data("invalid host"))?;
    let port = io.read_u16().await?;
    Ok(ClientRequest { udp, host, port })
}

pub(super) fn server_response(ok: bool, session: u32, message: &str) -> io::Result<Vec<u8>> {
    let message_len = u16::try_from(message.len()).map_err(|_| invalid_data("message too long"))?;
    let mut out = Vec::with_capacity(RESPONSE_LEN + message.len());
    out.push(u8::from(ok));
    out.extend_from_slice(&session.to_be_bytes());
    out.extend_from_slice(&message_len.to_be_bytes());
    out.extend_from_slice(message.as_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_server_hello_matches_the_reference_layout() {
        let hello = server_hello(true, 1, 2, "ok").unwrap();
        assert_eq!(
            hello,
            [
                1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 2, b'o', b'k'
            ]
        );
        let refused = server_hello(false, 0, 0, "no").unwrap();
        assert_eq!(
            refused,
            [
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, b'n', b'o'
            ]
        );
    }

    #[test]
    fn the_server_response_carries_the_session_id() {
        let response = server_response(true, 0x0102, "").unwrap();
        assert_eq!(response, [1, 0, 0, 1, 2, 0, 0]);
        let refused = server_response(false, 0, "nope").unwrap();
        assert_eq!(refused, [0, 0, 0, 0, 0, 0, 4, b'n', b'o', b'p', b'e']);
    }

    #[tokio::test]
    async fn a_client_request_is_read_whole() {
        let wire = [0u8, 0, 4, b'h', b'.', b'i', b'o', 1, 0xbb];
        let request = read_client_request(&mut &wire[..]).await.unwrap();
        assert!(!request.udp);
        assert_eq!(request.host, "h.io");
        assert_eq!(request.port, 443);
    }

    #[tokio::test]
    async fn a_client_hello_carries_both_rates_and_the_auth() {
        let mut wire = vec![3u8];
        wire.extend_from_slice(&1u64.to_be_bytes());
        wire.extend_from_slice(&2u64.to_be_bytes());
        wire.extend_from_slice(&2u16.to_be_bytes());
        wire.extend_from_slice(b"ab");
        let hello = read_client_hello(&mut &wire[..]).await.unwrap();
        assert_eq!(hello.send_bps, 1);
        assert_eq!(hello.recv_bps, 2);
        assert_eq!(hello.auth, b"ab");
    }

    #[tokio::test]
    async fn a_hello_of_another_version_is_refused() {
        let mut wire = vec![2u8];
        wire.extend_from_slice(&[0u8; 18]);
        assert!(read_client_hello(&mut &wire[..]).await.is_err());
    }
}
