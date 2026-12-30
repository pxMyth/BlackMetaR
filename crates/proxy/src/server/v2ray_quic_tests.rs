#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "the tests run loopback QUIC endpoints with generated test certificates"
)]

use std::sync::Arc;
use std::time::Duration;

use concord_common::serve::{OnUdp, RunningUdpEndpoint};
use concord_common::{Address, InboundKind, Tasks};
use concord_config::listener::{
    ListenerKind, ServerTls, TcpSecurity, TrojanServer, TrojanUser, V2rayQuicServer, VlessServer,
    VlessUser, VmessServer, VmessUser,
};
use tokio::io::AsyncWriteExt;

use super::quic_testing::{Flows, client_endpoint, inbound_cx, unnamed_tls};
use super::{Carried, Keep, ServerEnv, build};
use crate::addr_codec::SOCKS;
use crate::trojan::{CMD_TCP, password_key};
use crate::vless::request_header;
use crate::vmess::crypto::Security;
use crate::vmess::header::{RequestOptions, RequestTarget, VmessCfg};

const ALPN: &[u8] = b"v2ray-test";
const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const LIMIT: Duration = Duration::from_secs(5);

fn self_signed() -> ServerTls {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    ServerTls {
        certificate: made.cert.pem(),
        private_key: made.signing_key.serialize_pem(),
        ..unnamed_tls()
    }
}

fn start(protocol: &str, flows: &Arc<Flows>) -> (RunningUdpEndpoint, u16, Tasks) {
    let outer = V2rayQuicServer {
        tls: self_signed(),
        alpn: vec!["v2ray-test".into()],
    };
    let kind = match protocol {
        "vmess" => ListenerKind::VmessQuic(
            Box::new(VmessServer {
                users: vec![
                    VmessUser {
                        username: "alice".into(),
                        uuid: UUID.into(),
                        alter_id: 0,
                    },
                    VmessUser {
                        username: "other".into(),
                        uuid: "other".into(),
                        alter_id: 0,
                    },
                ],
                security: TcpSecurity::Plain,
                carriers: Default::default(),
                mux: Default::default(),
            }),
            outer,
        ),
        "vless" => ListenerKind::VlessQuic(
            Box::new(VlessServer {
                users: vec![
                    VlessUser {
                        username: "alice".into(),
                        uuid: UUID.into(),
                        flow: String::new(),
                    },
                    VlessUser {
                        username: "other".into(),
                        uuid: "other".into(),
                        flow: String::new(),
                    },
                ],
                decryption: None,
                security: TcpSecurity::Plain,
                carriers: Default::default(),
                mux: Default::default(),
            }),
            outer,
        ),
        _ => ListenerKind::TrojanQuic(
            Box::new(TrojanServer {
                users: vec![TrojanUser {
                    username: "alice".into(),
                    password: "secret".into(),
                }],
                security: TcpSecurity::Plain,
                ss: None,
                carriers: Default::default(),
                mux: Default::default(),
            }),
            outer,
        ),
    };
    let tasks = crate::testing::test_tasks();
    let mut carried = Carried::default();
    let mut env = ServerEnv {
        home: &Arc::new(concord_platform::HomeDir::new(std::env::temp_dir())),
        tasks: &tasks,
        keep: &Keep::Named("quic".into()),
        installed: &Carried::default(),
        carried: &mut carried,
        clock: &Arc::default(),
        resolver: None,
        trust: None,
        tunnels: None,
    };
    let protocol = build(&kind, &mut env).unwrap().unwrap();
    let service = match protocol.udp.unwrap() {
        OnUdp::Endpoint(value) => value,
        OnUdp::Datagram(_) => panic!("expected a QUIC endpoint"),
    };
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let cx = inbound_cx(flows.clone());
    let (running, serve) = service.start(socket, cx.clone(), cx.clone()).unwrap();
    tasks.spawn(serve.into_parts().0);
    (running, addr.port(), tasks)
}

async fn connect(port: u16) -> quinn::Connection {
    let client = client_endpoint("127.0.0.1:0".parse().unwrap(), ALPN);
    tokio::time::timeout(
        LIMIT,
        client
            .connect(format!("127.0.0.1:{port}").parse().unwrap(), "localhost")
            .unwrap(),
    )
    .await
    .unwrap()
    .unwrap()
}

async fn vless_stream(
    conn: &quinn::Connection,
    dst: &Address,
) -> (quinn::SendStream, quinn::RecvStream) {
    let (mut send, recv) = conn.open_bi().await.unwrap();
    send.write_all(&request_header(&crate::v2ray::user_id(UUID), None, 1, dst).unwrap())
        .await
        .unwrap();
    send.write_all(b"hello").await.unwrap();
    (send, recv)
}

#[tokio::test]
async fn quic_streams_authenticate_and_forward_each_protocol_without_tcp() {
    for protocol in ["vmess", "vless", "trojan"] {
        let flows = Arc::new(Flows::default());
        flows.hold();
        let (_running, port, _tasks) = start(protocol, &flows);
        let conn = connect(port).await;
        let dst = Address::new("192.0.2.1", 8080);
        match protocol {
            "vless" => {
                let (_send, _recv) = vless_stream(&conn, &dst).await;
                flows.wait_for(1).await;
            }
            "trojan" => {
                let (mut send, _recv) = conn.open_bi().await.unwrap();
                let mut request = password_key("secret").to_vec();
                request.extend_from_slice(b"\r\n");
                request.push(CMD_TCP);
                SOCKS.write(&dst, &mut request).unwrap();
                request.extend_from_slice(b"\r\nhello");
                send.write_all(&request).await.unwrap();
                flows.wait_for(1).await;
            }
            _ => {
                let (send, recv) = conn.open_bi().await.unwrap();
                let stream = concord_quic::QuicStream::new(send, recv, Box::new(conn.clone()));
                let cfg = Arc::new(VmessCfg::new(
                    UUID,
                    0,
                    Security::Aes128Gcm,
                    RequestOptions::default(),
                    Arc::new(std::time::SystemTime::now),
                ));
                let mut client = crate::vmess::stream::VmessStream::new(
                    stream,
                    cfg,
                    RequestTarget::Tcp(dst.clone()),
                )
                .unwrap();
                client.write_all(b"hello").await.unwrap();
                client.flush().await.unwrap();
                flows.wait_for(1).await;
            }
        }
        assert_eq!(
            flows.kinds(),
            [match protocol {
                "vmess" => InboundKind::Vmess,
                "vless" => InboundKind::Vless,
                _ => InboundKind::Trojan,
            }]
        );
        assert_eq!(flows.opened()[0].1.as_deref(), Some("alice"));
        assert_eq!(flows.opened()[0].0, dst);
        conn.close(0u32.into(), b"");
    }
}

#[tokio::test]
async fn bad_credentials_and_wrong_tls_are_refused() {
    let flows = Arc::new(Flows::default());
    flows.hold();
    let (_running, port, _tasks) = start("trojan", &flows);
    let conn = connect(port).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let mut header = password_key("wrong").to_vec();
    header.extend_from_slice(b"\r\n");
    header.push(CMD_TCP);
    SOCKS
        .write(&Address::new("192.0.2.1", 80), &mut header)
        .unwrap();
    header.extend_from_slice(b"\r\n");
    send.write_all(&header).await.unwrap();
    send.finish().unwrap();
    let mut buf = vec![0; 1024];
    assert_eq!(
        tokio::time::timeout(LIMIT, recv.read(&mut buf))
            .await
            .unwrap()
            .unwrap(),
        None
    );
    assert!(
        flows.kinds().is_empty(),
        "unauthenticated stream must not dispatch a flow"
    );
    conn.close(0u32.into(), b"");
    let wrong_alpn = client_endpoint("127.0.0.1:0".parse().unwrap(), b"h3");
    assert!(
        tokio::time::timeout(
            LIMIT,
            wrong_alpn
                .connect(format!("127.0.0.1:{port}").parse().unwrap(), "localhost")
                .unwrap()
        )
        .await
        .unwrap()
        .is_err()
    );
}

#[tokio::test]
async fn quic_requests_share_connection_but_use_distinct_streams() {
    let flows = Arc::new(Flows::default());
    flows.hold();
    let (_running, port, _tasks) = start("vless", &flows);
    let conn = connect(port).await;
    let dst = Address::new("192.0.2.1", 80);
    let (_first, _first_response) = vless_stream(&conn, &dst).await;
    let (_second, _second_response) = vless_stream(&conn, &dst).await;
    assert_eq!(flows.wait_for(2).await.len(), 2);
    assert_eq!(flows.take_held().len(), 2);
}
