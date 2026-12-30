//! The Hysteria v1 server as a QUIC listener: mihomo's `listener/inbound/hysteria.go`
//! options over `crate::hysteria::inbound`'s v3 protocol. The authentication stream and
//! every request after it run in `inbound`; this file builds the listener's crypto,
//! credentials and per-connection controller.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use concord_common::serve::{InboundCx, Peer, ServeFuture};
use concord_config::listener::{HysteriaObfs, HysteriaServer};
use concord_quic::{ObfsSpec, SwitchFactory};
use quinn::{AsyncUdpSocket, Incoming};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::certs::{CertificateWatches, TlsSetup};
use super::quic::{self, BoundSocket, QuicServer};
use super::{ServerError, user};
use crate::hysteria::inbound::{Hysteria, Settings};

/// The default ALPN of a Hysteria v1 listener, which v1 clients offer as `hysteria`.
const DEFAULT_ALPN: &str = "hysteria";

pub(super) struct HysteriaService {
    service: Arc<Hysteria>,
    obfs: ObfsSpec,
    _cert_watches: CertificateWatches,
}

impl HysteriaService {
    pub(super) fn new(server: &HysteriaServer, tls: TlsSetup) -> Result<Self, ServerError> {
        refuse_unwired(server)?;
        let alpn = effective_alpn(server);
        let crypto = quic::crypto(&tls, &alpn, false)?;
        let users = credentials(server)?;
        let obfs = obfs_spec(&server.obfs);
        let settings = Settings {
            users,
            send_bps: crate::util::parse_bps(&server.up),
            recv_bps: crate::util::parse_bps(&server.down),
            ignore_client_bandwidth: server.ignore_client_bandwidth,
            stream_window: window(server.initial_stream_window, server.max_stream_window),
            conn_window: window(server.initial_conn_window, server.max_conn_window),
        };
        Ok(HysteriaService {
            service: Arc::new(Hysteria::new(settings, crypto)),
            obfs,
            _cert_watches: tls.watches,
        })
    }
}

/// Options this build reads but does not apply are refused, never quietly ignored.
fn refuse_unwired(server: &HysteriaServer) -> Result<(), ServerError> {
    if server.udp_mtu != 0 {
        return Err(ServerError::Invalid(
            "hysteria listener option `udp-mtu` is not supported yet".to_owned(),
        ));
    }
    if server.cwnd != 0 {
        return Err(ServerError::Invalid(
            "hysteria listener option `cwnd` is not supported yet".to_owned(),
        ));
    }
    if server.bbr_profile != Default::default() {
        return Err(ServerError::Invalid(
            "hysteria listener option `bbr-profile` is not supported yet".to_owned(),
        ));
    }
    Ok(())
}

fn obfs_spec(obfs: &HysteriaObfs) -> ObfsSpec {
    match obfs {
        HysteriaObfs::None => ObfsSpec::None,
        HysteriaObfs::XPlus(key) => ObfsSpec::XPlus(key.as_bytes().to_vec()),
        HysteriaObfs::WeChatVideo(key) => {
            ObfsSpec::WeChat(key.as_ref().map(|key| key.as_bytes().to_vec()))
        }
    }
}

/// The `alpn` the listener advertises: its own list, or `hysteria` when it names none, so v1
/// clients connect without a Hysteria2 `h3` offer.
fn effective_alpn(server: &HysteriaServer) -> Vec<String> {
    if server.alpn.is_empty() {
        vec![DEFAULT_ALPN.to_owned()]
    } else {
        server.alpn.clone()
    }
}

/// The credentials this listener accepts, by `IN-USER` name. A profile that names `users`
/// takes those pairs; otherwise a single unnamed credential comes from the base64 `auth` or
/// else `auth-str`, as the client prefers them. An empty credential is refused, never
/// accepted as anybody.
fn credentials(server: &HysteriaServer) -> Result<Vec<(Vec<u8>, Option<Arc<str>>)>, ServerError> {
    if !server.users.is_empty() {
        return Ok(server
            .users
            .iter()
            .map(|(name, credential)| (credential.as_bytes().to_vec(), user(name)))
            .collect());
    }
    let presented = if !server.auth.is_empty() {
        STANDARD
            .decode(&server.auth)
            .map_err(|err| ServerError::Invalid(format!("hysteria auth: {err}")))?
    } else if !server.auth_str.trim().is_empty() {
        server.auth_str.clone().into_bytes()
    } else {
        return Err(ServerError::Invalid(
            "hysteria listener needs `users`, `auth-str` or `auth`".to_owned(),
        ));
    };
    if presented.is_empty() {
        return Err(ServerError::Invalid(
            "hysteria listener credential is empty".to_owned(),
        ));
    }
    Ok(vec![(presented, None)])
}

fn window(initial: u64, max: u64) -> u64 {
    match (initial, max) {
        (0, 0) => 0,
        (initial, 0) => initial,
        (0, max) => max,
        (initial, max) => initial.min(max),
    }
}

impl QuicServer for HysteriaService {
    type SocketState = ();

    fn obfs(&self) -> &ObfsSpec {
        &self.obfs
    }

    fn bind_socket(
        &self,
        raw: Arc<dyn AsyncUdpSocket>,
        _cx: &Arc<InboundCx>,
        _stop: CancellationToken,
    ) -> BoundSocket<()> {
        BoundSocket::plain(raw)
    }

    fn server_config(&self, _state: &()) -> quinn::ServerConfig {
        self.service.server_config(None)
    }

    fn connection(
        self: Arc<Self>,
        incoming: Incoming,
        peer: Peer,
        cx: Arc<InboundCx>,
        _state: (),
    ) -> ServeFuture {
        Box::pin(async move {
            let controllers = SwitchFactory::new(Arc::new(concord_quic::cubic(
                concord_quic::INITIAL_PACKET_SIZE,
            )));
            let config = Arc::new(self.service.server_config(Some(controllers.clone())));
            let Ok(connecting) = incoming.accept_with(config) else {
                return;
            };
            let Ok(Ok(conn)) = timeout(quic::HANDSHAKE_LIMIT, connecting).await else {
                return;
            };
            self.service
                .clone()
                .connection(conn, peer, cx, controllers)
                .await;
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "unit tests only")]
mod tests {
    use super::*;
    use concord_common::Address;
    use concord_config::listener::{ClientAuth, ServerTls};

    fn server(users: &[(&str, &str)], auth: &str, auth_str: &str) -> HysteriaServer {
        HysteriaServer {
            users: users
                .iter()
                .map(|(name, credential)| ((*name).to_owned(), (*credential).to_owned()))
                .collect(),
            up: String::new(),
            down: String::new(),
            auth: auth.to_owned(),
            auth_str: auth_str.to_owned(),
            obfs: HysteriaObfs::None,
            protocol: String::new(),
            ignore_client_bandwidth: false,
            tls: ServerTls {
                certificate: String::new(),
                private_key: String::new(),
                client_auth: ClientAuth::None,
                client_auth_cert: String::new(),
            },
            alpn: Vec::new(),
            udp_mtu: 0,
            cwnd: 0,
            bbr_profile: Default::default(),
            initial_stream_window: 0,
            max_stream_window: 0,
            initial_conn_window: 0,
            max_conn_window: 0,
        }
    }

    #[test]
    fn users_are_checked_under_their_names() {
        let users = credentials(&server(&[("alice", "secret")], "", "")).unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].0, b"secret");
        assert_eq!(users[0].1.as_deref(), Some("alice"));
    }

    #[test]
    fn base64_auth_then_auth_str_name_one_unnamed_credential() {
        let users = credentials(&server(&[], "", "secret")).unwrap();
        assert_eq!(users, vec![(b"secret".to_vec(), None)]);
        let users = credentials(&server(&[], "c2VjcmV0", "")).unwrap();
        assert_eq!(users, vec![(b"secret".to_vec(), None)]);
        let users = credentials(&server(&[], "c2VjcmV0", "other")).unwrap();
        assert_eq!(users, vec![(b"secret".to_vec(), None)]);
    }

    #[test]
    fn no_credential_is_refused_rather_than_opening_the_listener() {
        assert!(credentials(&server(&[], "", "")).is_err());
        assert!(credentials(&server(&[], "", " ")).is_err());
        assert!(credentials(&server(&[], "***", "")).is_err());
    }

    #[test]
    fn unwired_options_are_refused_not_ignored() {
        let mut cfg = server(&[("a", "b")], "", "");
        assert!(refuse_unwired(&cfg).is_ok());
        cfg.udp_mtu = 1200;
        assert!(refuse_unwired(&cfg).is_err());
        cfg.udp_mtu = 0;
        cfg.cwnd = 10;
        assert!(refuse_unwired(&cfg).is_err());
        cfg.cwnd = 0;
        cfg.bbr_profile = concord_config::congestion::BbrProfile::Aggressive;
        assert!(refuse_unwired(&cfg).is_err());
    }

    #[test]
    fn a_listener_without_alpn_offers_hysteria() {
        let mut cfg = server(&[("a", "b")], "", "");
        assert_eq!(effective_alpn(&cfg), vec!["hysteria".to_owned()]);
        cfg.alpn = vec!["custom".to_owned()];
        assert_eq!(effective_alpn(&cfg), vec!["custom".to_owned()]);
    }

    #[tokio::test]
    async fn tcp_and_udp_cross_the_v1_wire_end_to_end() {
        use crate::server::quic_testing::{Flows, Running, tls_setup};
        use concord_common::{DialCx, Initiator};
        use concord_test_support::{tcp_echo, udp_echo};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let cfg = server(&[("alice", "secret")], "", "");
        let service = HysteriaService::new(&cfg, tls_setup()).unwrap();
        let running = Running::start(quic::endpoint(service));
        running.flows.forward();
        let node = serde_json::json!({
            "name": "hy1",
            "type": "hysteria",
            "server": "127.0.0.1",
            "port": running.addr.port(),
            "up": "50",
            "down": "50",
            "auth-str": "secret",
            "sni": "localhost",
            "skip-cert-verify": true,
            "udp": true,
        });
        let outbound = crate::testing::outbound(&node);
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, Initiator::Other, None);

        let echo = tcp_echo().await;
        let mut stream = outbound.connect(&cx, &Address::Socket(echo)).await.unwrap();
        stream.write_all(b"hello v1").await.unwrap();
        let mut got = [0u8; 8];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello v1");
        assert_eq!(
            running.flows.opened(),
            vec![(Address::Socket(echo), Some(Arc::from("alice")))]
        );

        let udp = udp_echo().await;
        let session = outbound
            .associate(&cx, &Address::Socket(udp))
            .await
            .unwrap();
        let mut packet = concord_common::PacketBuf::with_headroom(session.headroom());
        packet.extend_from_slice(b"ping");
        concord_common::send_packet(&*session, &mut packet, &Address::Socket(udp))
            .await
            .unwrap();
        let seen = running.flows.datagrams(1).await;
        assert_eq!(seen.len(), 1);
        assert_eq!(running.flows.udp_users(), vec![Some(Arc::from("alice"))]);
    }

    #[tokio::test]
    async fn a_stranger_gets_no_flow() {
        use crate::server::quic_testing::{Running, tls_setup};
        use concord_common::{DialCx, Initiator};
        use concord_test_support::tcp_echo;

        let cfg = server(&[("alice", "secret")], "", "");
        let service = HysteriaService::new(&cfg, tls_setup()).unwrap();
        let running = Running::start(quic::endpoint(service));
        running.flows.forward();
        let node = serde_json::json!({
            "name": "hy1",
            "type": "hysteria",
            "server": "127.0.0.1",
            "port": running.addr.port(),
            "up": "50",
            "down": "50",
            "auth-str": "wrong",
            "sni": "localhost",
            "skip-cert-verify": true,
            "udp": true,
        });
        let outbound = crate::testing::outbound(&node);
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        let echo = tcp_echo().await;
        let refused = outbound.connect(&cx, &Address::Socket(echo)).await;
        assert!(refused.is_err(), "a wrong credential opened a flow");
        assert!(running.flows.opened().is_empty());
    }
}
