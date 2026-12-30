use std::sync::Arc;

use concord_common::Address;
use concord_common::dial::{POOL_DIALS, enter_dial};
use concord_config::proxy::TlsOpts;
use concord_quic::{ObfsSpec, QuicStream, v2ray_transport_config};
use concord_transport::{Layer, QuicDialFn, V2rayQuicClient, current_dial_scope};

use crate::ctx::{BuildCtx, BuildError};
use crate::node::Egress;
use crate::quic::{LinkTransport, QuicLink, node_crypto};

pub(super) fn layer(
    egress: &Egress,
    tls: &TlsOpts,
    (server, port): (&str, u16),
    ctx: &BuildCtx,
) -> Result<Layer, BuildError> {
    if !tls.enabled {
        return Err(BuildError::invalid("V2Ray QUIC requires TLS"));
    }
    if tls.shadow_tls.is_some() || tls.jls.is_some() || tls.is_reality() {
        return Err(BuildError::invalid(
            "V2Ray QUIC does not support ShadowTLS, JLS, or REALITY",
        ));
    }
    if !matches!(tls.client_fingerprint.as_str(), "" | "none") {
        return Err(BuildError::invalid(
            "V2Ray QUIC does not support 'client-fingerprint'",
        ));
    }
    let (sni, crypto) = node_crypto(tls, server, "h3", ctx)?;
    let link = Arc::new(QuicLink {
        egress: egress.clone(),
        server: Address::new(server, port),
        server_name: Some(sni),
        crypto,
        transport: LinkTransport::Fixed(Arc::new(v2ray_transport_config(ctx.quic_windows))),
        obfs: ObfsSpec::None,
        hop: None,
        tasks: ctx.tasks.clone(),
    });
    let dial: QuicDialFn = Arc::new(move || {
        let link = link.clone();
        Box::pin(async move {
            let chain = enter_dial(&POOL_DIALS, link.egress.name())?;
            let scope = current_dial_scope().unwrap_or_default();
            let cx = scope.cx()?;
            POOL_DIALS
                .scope(chain, async {
                    let conn = Arc::new(link.connect_any(&cx).await?);
                    Ok((conn.conn.clone(), conn as Arc<dyn Send + Sync>))
                })
                .await
        })
    });
    let client = V2rayQuicClient::new(dial, |send, recv, session| {
        Box::new(QuicStream::new(send, recv, session))
    });
    Ok(Layer::V2rayQuic(Arc::new(client)))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    reason = "raw loopback QUIC peer and test assertions"
)]
mod tests;
