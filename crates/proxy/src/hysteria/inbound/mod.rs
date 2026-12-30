//! The Hysteria v1 inbound backend.
//!
//! Hysteria v1 differs from Hysteria2 in wire format: the first bidirectional stream carries
//! a `version`, the client's send/recv rates and a length-prefixed `auth` blob; after the
//! server answers, each request names its destination (a flag, a host and a port) instead of
//! using the Hysteria2 frame type, and UDP runs over QUIC DATAGRAM frames with a session-id
//! header. Nothing here speaks Hysteria2.
//!
//! The listener owns TLS, ALPN and the endpoint; this module owns what happens after a
//! connection was accepted, and the UDP sessions a request opened.

pub(super) mod server;
pub(super) mod udp;
pub(super) mod wire;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use concord_common::serve::{InboundCx, Peer, ServeFuture};
use concord_quic::{SwitchFactory, configure_datagrams, transport_config};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{IdleTimeout, VarInt};

use self::wire::ClientHello;

/// How long a connection stays without traffic, as the Hysteria2 server's `MAX_IDLE`.
const MAX_IDLE: Duration = concord_quic::MAX_IDLE;
const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// The advertised `max_datagram_frame_size`, quic-go's `MaxDatagramSize`.
const DATAGRAM_FRAME: u64 = 16_383;
pub(super) const DEFAULT_STREAM_WINDOW: u64 = 8 * 1024 * 1024;
pub(super) const DEFAULT_CONN_WINDOW: u64 = DEFAULT_STREAM_WINDOW * 5 / 2;

/// What a listener sets when it builds the service.
pub struct Settings {
    /// Raw credential bytes, with the `IN-USER` name each authenticates as.
    pub users: Vec<(Vec<u8>, Option<Arc<str>>)>,
    /// Bytes per second the server sends at; 0 follows the client's receive rate.
    pub send_bps: u64,
    /// Bytes per second the server receives at.
    pub recv_bps: u64,
    pub ignore_client_bandwidth: bool,
    /// 0 takes the server defaults.
    pub stream_window: u64,
    pub conn_window: u64,
}

impl Settings {
    pub fn new(
        users: Vec<(Vec<u8>, Option<Arc<str>>)>,
        up: &str,
        down: &str,
        ignore_client_bandwidth: bool,
    ) -> Self {
        Settings {
            users,
            send_bps: crate::util::parse_bps(up),
            recv_bps: crate::util::parse_bps(down),
            ignore_client_bandwidth,
            stream_window: 0,
            conn_window: 0,
        }
    }
}

/// One Hysteria v1 listener: the credentials it accepts, the rates it advertises, the TLS
/// crypto and the QUIC transport it builds its connections with.
pub struct Hysteria {
    /// By raw credential bytes, the name `IN-USER` gives its flows.
    users: HashMap<Vec<u8>, Option<Arc<str>>>,
    send_bps: u64,
    recv_bps: u64,
    ignore_client_bandwidth: bool,
    /// TLS, as the listener installed it for every connection.
    crypto: Arc<QuicServerConfig>,
    /// The base transport every connection starts with.
    stream_window: u64,
    conn_window: u64,
}

impl Hysteria {
    pub fn new(settings: Settings, crypto: QuicServerConfig) -> Self {
        let stream_window = match settings.stream_window {
            0 => DEFAULT_STREAM_WINDOW,
            window => window,
        };
        let conn_window = match settings.conn_window {
            0 => DEFAULT_CONN_WINDOW,
            window => window,
        };
        Hysteria {
            users: settings.users.into_iter().collect(),
            send_bps: settings.send_bps,
            recv_bps: settings.recv_bps,
            ignore_client_bandwidth: settings.ignore_client_bandwidth,
            crypto: Arc::new(crypto),
            stream_window,
            conn_window,
        }
    }

    /// The `ServerConfig` the listener installs; `controllers` is the switch a connection
    /// installs before its client authenticates, so a later `replace_brutal` takes effect.
    pub fn server_config(&self, controllers: Option<Arc<SwitchFactory>>) -> quinn::ServerConfig {
        let mut config = quinn::ServerConfig::with_crypto(self.crypto.clone());
        let mut transport = transport_config();
        transport
            .max_idle_timeout(IdleTimeout::try_from(MAX_IDLE).ok())
            .keep_alive_interval(Some(KEEP_ALIVE))
            .stream_receive_window(VarInt::from_u64(self.stream_window).unwrap_or(VarInt::MAX))
            .receive_window(VarInt::from_u64(self.conn_window).unwrap_or(VarInt::MAX))
            .max_concurrent_bidi_streams(
                VarInt::from_u64(concord_quic::SERVER_STREAMS).unwrap_or(VarInt::MAX),
            )
            .max_concurrent_uni_streams(
                VarInt::from_u64(concord_quic::SERVER_STREAMS).unwrap_or(VarInt::MAX),
            );
        configure_datagrams(&mut transport, DATAGRAM_FRAME);
        if let Some(controllers) = controllers {
            transport.congestion_controller_factory(controllers);
        }
        config.transport_config(Arc::new(transport));
        config
    }

    /// The name of the credential presented, or `None` when nothing registered matches.
    pub(super) fn authenticate(&self, presented: &[u8]) -> Option<Option<Arc<str>>> {
        self.users
            .iter()
            .find(|(auth, _)| constant_time_eq(auth, presented))
            .map(|(_, name)| name.clone())
    }

    pub(super) fn send_bps(&self) -> u64 {
        self.send_bps
    }

    /// The rate the connection's controller sends at. The server's own rate wins; with none,
    /// it follows the client unless the server ignores the client's bandwidth and has its own
    /// receive rate.
    pub(super) fn advertise_rate(&self, hello: &ClientHello) -> u64 {
        if self.send_bps != 0 {
            return self.send_bps;
        }
        if self.ignore_client_bandwidth {
            return self.recv_bps;
        }
        hello.recv_bps
    }

    /// Serves one accepted connection, as the listener's `QuicServer::connection` does: after
    /// the authentication stream answers, the controller installs the rate the client asked
    /// for, and requests and datagrams run until the connection ends.
    pub fn connection(
        self: Arc<Self>,
        conn: quinn::Connection,
        peer: Peer,
        cx: Arc<InboundCx>,
        switch: Arc<SwitchFactory>,
    ) -> ServeFuture {
        Box::pin(async move {
            server::serve(self, switch, conn, peer, cx).await;
        })
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "unit tests only")]
mod tests {
    use super::*;

    #[test]
    fn a_credential_only_matches_what_was_registered() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secre"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b""));
        assert!(!constant_time_eq(b"", b"anything"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn the_advertised_rate_prefers_the_servers_own() {
        let hello = ClientHello {
            send_bps: 1,
            recv_bps: 500,
            auth: b"secret".to_vec(),
        };
        let rate = |send_bps: u64| match send_bps {
            0 => hello.recv_bps,
            rate => rate,
        };
        assert_eq!(rate(900), 900);
        assert_eq!(rate(0), 500);
    }
}
