use std::time::Duration;

use concord_common::{DialCx, Initiator, Outbound};
use concord_config::{Capabilities, ProxyParse, parse_proxy};
use concord_tls::TrustStore;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use super::*;
use crate::testing::{test_env, test_tasks};

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

fn peer(alpn: &str) -> (quinn::Endpoint, CertificateDer<'static>) {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = made.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.clone()], key.into())
    .unwrap();
    tls.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    let crypto = QuicServerConfig::try_from(tls).unwrap();
    let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    (endpoint, cert)
}

fn outbound(
    endpoint: &quinn::Endpoint,
    alpn: &[&str],
    roots: Vec<CertificateDer<'static>>,
) -> Arc<dyn Outbound> {
    let node = json!({
        "name": "vless-quic", "type": "vless", "server": "127.0.0.1",
        "port": endpoint.local_addr().unwrap().port(), "uuid": UUID,
        "network": "quic", "tls": true, "servername": "localhost", "alpn": alpn,
    });
    let ProxyParse::Ok(def) =
        parse_proxy(node.as_object().unwrap(), &Capabilities::full()).unwrap()
    else {
        panic!("VLESS QUIC node was quarantined");
    };
    crate::build_outbound(
        &def,
        &BuildCtx::new(TrustStore::new(b"", roots), test_tasks()),
    )
    .unwrap()
}

#[tokio::test]
async fn vless_uses_two_raw_streams_on_one_quic_connection() {
    let (endpoint, cert) = peer("h3");
    let outbound = outbound(&endpoint, &[], vec![cert]);
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Proxy, None);
    let target = Address::new("192.0.2.12", 443);
    let serve = async {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let expected = hex::decode("00b831381d63244d53ad4f8cda48b30811000101bb01c000020c").unwrap();
        for payload in [b"first".as_slice(), b"second".as_slice()] {
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let received = recv.read_to_end(128).await.unwrap();
            assert_eq!(received, [expected.as_slice(), payload].concat());
            send.write_all(b"\0\0reply").await.unwrap();
            send.finish().unwrap();
            assert_eq!(send.stopped().await.unwrap(), None);
        }
    };
    let dial = async {
        for payload in [b"first".as_slice(), b"second".as_slice()] {
            let mut stream = outbound.connect(&cx, &target).await.unwrap();
            stream.write_all(payload).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"reply");
        }
    };
    timeout(Duration::from_secs(8), async { tokio::join!(serve, dial) })
        .await
        .unwrap();
}

#[tokio::test]
async fn v2ray_quic_uses_explicit_alpn_and_requires_a_trusted_certificate() {
    let (endpoint, cert) = peer("v2ray-test");
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Proxy, None);
    let target = Address::new("192.0.2.12", 443);
    for (alpn, roots) in [
        (&["h3"][..], vec![cert.clone()]),
        (&["v2ray-test"][..], vec![]),
    ] {
        let node = outbound(&endpoint, alpn, roots);
        let handshake = async { endpoint.accept().await.unwrap().await };
        let (client, server) = timeout(Duration::from_secs(8), async {
            tokio::join!(node.connect(&cx, &target), handshake)
        })
        .await
        .unwrap();
        assert!(client.is_err());
        assert!(server.is_err());
    }
    let node = outbound(&endpoint, &["v2ray-test"], vec![cert]);
    let handshake = async { endpoint.accept().await.unwrap().await };
    let (client, server) = timeout(Duration::from_secs(8), async {
        tokio::join!(node.connect(&cx, &target), handshake)
    })
    .await
    .unwrap();
    assert!(client.is_ok());
    assert!(server.is_ok());
}
