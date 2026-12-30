use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::addr::unmap;
use concord_common::serve::{
    HANDSHAKE_TIMEOUT, InboundCx, Peer, ReloadOutcome, ServeFuture, StartedUdp, UdpEndpoint,
    UdpEndpointService, UdpReload, UdpServe,
};
use concord_common::{BoxStream, Tasks};
use quinn::{Endpoint, Incoming, ServerConfig, VarInt};
use tokio::sync::watch;

use crate::{
    QuicStream, SERVER_STREAMS, release_endpoint, server_endpoint_custom, v2ray_transport_config,
};

pub trait V2rayQuicHandler: Send + Sync + 'static {
    fn serve(&self, stream: BoxStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture;
}

pub fn server_endpoint<H: V2rayQuicHandler>(
    handler: Arc<H>,
    mut tls: ServerConfig,
    window: Option<concord_common::QuicWindowLimit>,
) -> UdpEndpointService {
    let mut transport = v2ray_transport_config(window);
    transport.max_concurrent_bidi_streams(VarInt::from_u64(SERVER_STREAMS).unwrap_or(VarInt::MAX));
    tls.transport_config(Arc::new(transport));
    UdpEndpointService::new(QuicEndpoint { handler, tls })
}

struct QuicEndpoint<H> {
    handler: Arc<H>,
    tls: ServerConfig,
}

struct EndpointUpdate<H> {
    service: Arc<QuicEndpoint<H>>,
    cx: Arc<InboundCx>,
}

impl<H: V2rayQuicHandler> UdpEndpoint for QuicEndpoint<H> {
    fn start(
        self: Arc<Self>,
        socket: std::net::UdpSocket,
        port: Arc<InboundCx>,
        cx: Arc<InboundCx>,
    ) -> io::Result<StartedUdp<UdpReload<Self>>> {
        let scheduler = port.tasks.clone();
        let (endpoint, released, ()) =
            server_endpoint_custom(socket, &crate::ObfsSpec::None, &scheduler, |raw| {
                (raw, quinn::EndpointConfig::default(), self.tls.clone(), ())
            })?;
        let local = endpoint.local_addr()?;
        let (tx, rx) = watch::channel(Arc::new(EndpointUpdate { service: self, cx }));
        let reload: UdpReload<Self> = Box::new(move |service, cx| {
            if tx.send(Arc::new(EndpointUpdate { service, cx })).is_ok() {
                ReloadOutcome::Applied
            } else {
                ReloadOutcome::Rebind
            }
        });
        let run = Box::pin(serve(endpoint, released, local, rx, scheduler));
        Ok((reload, UdpServe::in_task(run)))
    }
}

async fn serve<H: V2rayQuicHandler>(
    endpoint: Endpoint,
    released: crate::Released,
    bound: SocketAddr,
    mut rx: watch::Receiver<Arc<EndpointUpdate<H>>>,
    scheduler: Tasks,
) {
    loop {
        tokio::select! {
            () = scheduler.stopped() => break,
            changed = rx.changed() => {
                if changed.is_err() { break; }
                endpoint.set_server_config(Some(rx.borrow_and_update().service.tls.clone()));
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break; };
                let src = incoming.remote_address();
                let local = incoming.local_ip().unwrap_or(bound.ip());
                let peer = Peer {
                    src: SocketAddr::new(unmap(src.ip()), src.port()),
                    local: SocketAddr::new(unmap(local), bound.port()),
                };
                let current = rx.borrow().clone();
                scheduler.spawn(connection(incoming, peer, current));
            }
        }
    }
    release_endpoint(endpoint, released, HANDSHAKE_TIMEOUT).await;
}

async fn connection<H: V2rayQuicHandler>(
    incoming: Incoming,
    peer: Peer,
    current: Arc<EndpointUpdate<H>>,
) {
    let Ok(connecting) = incoming.accept_with(Arc::new(current.service.tls.clone())) else {
        return;
    };
    let Ok(Ok(conn)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting).await else {
        return;
    };
    loop {
        tokio::select! {
            request = conn.accept_bi() => {
                let Ok((send, recv)) = request else { break; };
                let handler = current.service.handler.clone();
                let cx = current.cx.clone();
                let held = conn.clone();
                current.cx.tasks.spawn(async move {
                    let stream = QuicStream::new(send, recv, Box::new(held));
                    handler.serve(Box::new(stream), peer, cx).await;
                });
            }
            () = current.cx.tasks.stopped() => {
                conn.close(VarInt::from_u32(0), b"");
                break;
            }
        }
    }
}
