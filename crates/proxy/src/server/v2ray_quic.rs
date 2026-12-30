use std::sync::Arc;

use concord_common::serve::{InboundCx, OnUdp, Peer, Protocol, ServeFuture};
use concord_common::{BoxStream, InboundKind};
use concord_config::listener::ListenerKind;
use concord_quic::{V2rayQuicHandler, v2ray_server_endpoint};

use super::certs::TlsSetup;
use super::mux::MuxServe;
use super::{ServerEnv, ServerError, trojan, vless, vmess};

pub(super) fn is_quic(kind: &ListenerKind) -> bool {
    matches!(
        kind,
        ListenerKind::VmessQuic(_, _)
            | ListenerKind::VlessQuic(_, _)
            | ListenerKind::TrojanQuic(_, _)
    )
}

enum Core {
    Vmess(Arc<vmess::Vmess>),
    Vless(Arc<vless::Vless>),
    Trojan(Arc<trojan::Trojan>),
}

impl V2rayQuicHandler for Core {
    fn serve(&self, stream: BoxStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        match self {
            Self::Vmess(server) => server.clone().serves_over_quic(stream, peer, cx),
            Self::Vless(server) => server.clone().serves_over_quic(stream, peer, cx),
            Self::Trojan(server) => server.clone().serves_over_quic(stream, peer, cx),
        }
    }
}

pub(super) fn build(
    kind: &ListenerKind,
    env: &mut ServerEnv<'_>,
) -> Result<Option<Protocol>, ServerError> {
    let (outer_kind, outer, core) = match kind {
        ListenerKind::VmessQuic(server, outer) => {
            let kept = env.kept();
            let core = vmess::Vmess::new(&server.users, kept.vmess.clone(), env.clock.clone())
                .with_mux(MuxServe::new(&server.mux));
            (InboundKind::Vmess, outer, Core::Vmess(Arc::new(core)))
        }
        ListenerKind::VlessQuic(server, outer) => {
            let core = vless::Vless::new(&server.users)
                .with_decryption(server.decryption.as_deref())?
                .with_mux(MuxServe::new(&server.mux));
            (InboundKind::Vless, outer, Core::Vless(Arc::new(core)))
        }
        ListenerKind::TrojanQuic(server, outer) => {
            let kept = env.kept();
            let core = trojan::Trojan::new(&server.users)
                .with_ss(server.ss.as_ref(), &kept.trojan_salts)?
                .with_mux(MuxServe::new(&server.mux));
            (InboundKind::Trojan, outer, Core::Trojan(Arc::new(core)))
        }
        _ => return Ok(None),
    };
    let kept = env.kept();
    let tls = TlsSetup::new(&outer.tls, &kept.self_signed, env)?;
    let tls = super::quic::crypto(&tls, &outer.alpn, false)?;
    let tls = quinn::ServerConfig::with_crypto(Arc::new(tls));
    Ok(Some(Protocol {
        kind: outer_kind,
        stream: None,
        udp: Some(OnUdp::Endpoint(v2ray_server_endpoint(
            Arc::new(core),
            tls,
            None,
        ))),
    }))
}
