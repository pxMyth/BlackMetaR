use serde_json::{Value, json};

use super::{error, load, one, skipped};
use crate::listener::{ListenerKind, TcpSecurity};

fn shape(protocol: &str, extra: Value) -> Value {
    let mut listener = json!({
        "name": "quic",
        "type": protocol,
        "listen": "127.0.0.1",
        "port": 443,
        "network": "quic",
        "users": if protocol == "trojan" {
            json!([{"password": "secret"}])
        } else {
            json!([{"username": "alice", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}])
        },
    });
    listener
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    listener
}

#[test]
fn native_v2ray_quic_accepts_outer_tls_and_provided_quic_tls() {
    for protocol in ["vmess", "vless", "trojan"] {
        let explicit = one(shape(
            protocol,
            json!({"certificate": "cert.pem", "private-key": "key.pem"}),
        ));
        let (tls, security) = match &explicit.kind {
            ListenerKind::VmessQuic(server, outer) => (&outer.tls, &server.security),
            ListenerKind::VlessQuic(server, outer) => (&outer.tls, &server.security),
            ListenerKind::TrojanQuic(server, outer) => (&outer.tls, &server.security),
            other => panic!("expected V2Ray QUIC, got {other:?}"),
        };
        assert_eq!(
            (tls.certificate.as_str(), tls.private_key.as_str()),
            ("cert.pem", "key.pem")
        );
        assert_eq!(security, &TcpSecurity::Plain);

        let provided = one(shape(protocol, json!({"alpn": ["v2ray-test"]})));
        let (alpn, security) = match &provided.kind {
            ListenerKind::VmessQuic(server, outer) => (&outer.alpn, &server.security),
            ListenerKind::VlessQuic(server, outer) => (&outer.alpn, &server.security),
            ListenerKind::TrojanQuic(server, outer) => (&outer.alpn, &server.security),
            other => panic!("expected V2Ray QUIC, got {other:?}"),
        };
        assert_eq!(alpn, &vec!["v2ray-test".to_owned()]);
        assert_eq!(security, &TcpSecurity::Plain);
    }
}

#[test]
fn native_v2ray_quic_listeners_keep_their_users_and_default_to_h3() {
    for protocol in ["vmess", "vless", "trojan"] {
        let def = one(shape(
            protocol,
            json!({"alpn": [], "certificate": "c", "private-key": "k"}),
        ));
        let (quic_tls, alpn, security, user_count) = match &def.kind {
            ListenerKind::VmessQuic(server, quic) => {
                (&quic.tls, &quic.alpn, &server.security, server.users.len())
            }
            ListenerKind::VlessQuic(server, quic) => {
                (&quic.tls, &quic.alpn, &server.security, server.users.len())
            }
            ListenerKind::TrojanQuic(server, quic) => {
                (&quic.tls, &quic.alpn, &server.security, server.users.len())
            }
            other => panic!("expected V2Ray QUIC listener, got {other:?}"),
        };
        assert_eq!(
            (def.kind.type_name(), alpn.clone()),
            (protocol, vec!["h3".to_owned()])
        );
        assert_eq!(quic_tls.certificate, "c");
        assert_eq!(quic_tls.private_key, "k");
        assert_eq!(security, &TcpSecurity::Plain);
        assert_eq!(user_count, 1);
    }
    let def = one(shape(
        "vless",
        json!({"network": "TCP", "certificate": "c", "private-key": "k"}),
    ));
    assert!(matches!(def.kind, ListenerKind::Vless(_)));
}

#[test]
fn quic_listener_settings_reject_fallbacks_and_unsupported_wire_options() {
    for extra in [
        json!({"alpn": [""]}),
        json!({"alpn": ["x".repeat(256)]}),
        json!({"transport": {"type": "ws"}}),
        json!({"network": "tcp", "transport": {"type": "quic"}}),
        json!({"ws-path": "/ws", "certificate": "c", "private-key": "k"}),
        json!({"grpc-service-name": "grpc", "certificate": "c", "private-key": "k"}),
        json!({"xhttp-config": {"path": "/x"}, "certificate": "c", "private-key": "k"}),
        json!({"ech-key": "test.pem", "certificate": "c", "private-key": "k"}),
        json!({"jls-config": {"enable": true, "dest": "a.test:443", "users": [{"username": "u", "password": "p"}]}}),
        json!({"network": ["tcp", "quic"]}),
        json!({"network": ["tcp", "ws"]}),
        json!({"network": ["http3"]}),
        json!({"network": "http3"}),
    ] {
        let message = skipped(shape("vless", extra));
        assert!(
            message.contains("disallow using Vless")
                || message.contains("requires TLS")
                || message.contains("ALPN")
                || message.contains("V2Ray QUIC")
                || message.contains("only tcp or quic")
                || message.contains("conflicts with QUIC")
                || message.contains("not supported on QUIC listeners")
                || message.contains("does not support another security wrapper")
                || message.contains("does not support another transport")
                || message.contains("mutually exclusive")
                || message.contains("not supported on VMess"),
            "{message}"
        );
    }
    let wrong = skipped(shape("trojan", json!({"network": "http3"})));
    assert!(
        wrong.contains("network \"http3\" is not supported"),
        "{wrong}"
    );
    let plain = skipped(shape("vless", json!({"network": "tcp"})));
    assert!(plain.contains("disallow using Vless"), "{plain}");
    let mismatched = skipped(shape("vless", json!({"transport": {"type": "ws"}})));
    assert!(
        mismatched.contains("V2Ray QUIC transport.type must be quic"),
        "{mismatched}"
    );
    let contradictory = error(json!([shape(
        "vless",
        json!({"certificate": "c", "private-key": "k", "jls-config": {"enable": true, "dest": "a.test:443", "users": [{"username": "u", "password": "p"}]}}),
    )]));
    assert!(contradictory.contains("security modes are mutually exclusive"));
    let prof = load(json!([
        shape(
            "vless",
            json!({"alpn": ["v2ray-test"], "certificate": "c", "private-key": "k"})
        ),
        shape("trojan", json!({"name": "unsupported", "network": "http3"})),
    ]))
    .0;
    assert_eq!(prof.listeners.len(), 1);
    let malformed = error(json!([shape("vmess", json!({"alpn": [{}]}))]));
    assert!(malformed.contains("alpn"), "{malformed}");
}
