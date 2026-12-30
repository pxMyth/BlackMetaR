use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use concord_common::serve::{InboundCx, Peer};
use concord_common::{Address, InboundKind};
use concord_quic::{Brutal, QuicStream, SwitchFactory};
use quinn::VarInt;
use tokio::io::AsyncWriteExt;

use super::Hysteria;
use super::udp::{ActiveSessions, Hold};
use super::wire::{read_client_hello, read_client_request, server_hello, server_response};
use crate::hysteria::wire::parse_udp;
use crate::hysteria::{CLOSE_AUTH, CLOSE_PROTOCOL, PROTOCOL_TIMEOUT};
use crate::server::flows;
use crate::server::mux::Mux;
use crate::server::packets::serve_session;

pub(super) async fn serve(
    service: Arc<Hysteria>,
    controllers: Arc<SwitchFactory>,
    conn: quinn::Connection,
    peer: Peer,
    cx: Arc<InboundCx>,
) {
    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
        return;
    };
    let hello = match tokio::time::timeout(PROTOCOL_TIMEOUT, read_client_hello(&mut recv)).await {
        Ok(Ok(hello)) => hello,
        _ => {
            conn.close(VarInt::from_u32(CLOSE_PROTOCOL), b"protocol error");
            return;
        }
    };
    let Some(user) = service.authenticate(&hello.auth) else {
        let reply = server_hello(false, 0, 0, "auth error").unwrap_or_default();
        let _ = send.write_all(&reply).await;
        let _ = send.finish();
        conn.close(VarInt::from_u32(CLOSE_AUTH), b"auth error");
        return;
    };
    let rate = service.advertise_rate(&hello);
    let reply = server_hello(true, service.send_bps(), rate, "Welcome").unwrap_or_default();
    if send.write_all(&reply).await.is_err() {
        return;
    }
    let _ = send.flush().await;
    if rate > 0 {
        controllers.replace_brutal(Brutal::hysteria(rate, conn.rtt(), Instant::now()));
    }
    let _handshake = send;
    let conn = Arc::new(Conn {
        conn,
        peer,
        cx,
        user,
        sessions: ActiveSessions::default(),
    });
    tokio::join!(conn.requests(), conn.datagrams());
    conn.sessions.close();
}

/// One authenticated connection: the stream that carried the handshake plus every request
/// after it, and the datagram sessions those requests opened.
struct Conn {
    conn: quinn::Connection,
    peer: Peer,
    cx: Arc<InboundCx>,
    user: Option<Arc<str>>,
    sessions: ActiveSessions,
}

impl Conn {
    async fn requests(self: &Arc<Self>) {
        while let Ok((send, recv)) = self.conn.accept_bi().await {
            let conn = self.clone();
            self.cx.tasks.spawn(async move {
                conn.request(send, recv).await;
            });
        }
    }

    async fn request(self: &Arc<Self>, mut send: quinn::SendStream, mut recv: quinn::RecvStream) {
        let parsed = tokio::time::timeout(PROTOCOL_TIMEOUT, read_client_request(&mut recv)).await;
        let Ok(Ok(request)) = parsed else {
            return;
        };
        if request.udp {
            self.udp_request(send, recv).await;
        } else {
            self.tcp_request(send, recv, request.host, request.port)
                .await;
        }
    }

    async fn tcp_request(
        self: &Arc<Self>,
        mut send: quinn::SendStream,
        recv: quinn::RecvStream,
        host: String,
        port: u16,
    ) {
        let dst = Address::new(&host, port);
        let reply = server_response(true, 0, "").unwrap_or_default();
        if send.write_all(&reply).await.is_err() {
            return;
        }
        let stream = QuicStream::new(send, recv, Box::new(()));
        let inbound = self
            .cx
            .inbound(InboundKind::Hysteria, self.peer.local, self.user.clone());
        flows::tcp(
            Box::new(stream),
            dst,
            inbound,
            self.peer,
            &self.cx,
            &Mux::None,
        );
    }

    async fn udp_request(self: &Arc<Self>, mut send: quinn::SendStream, recv: quinn::RecvStream) {
        let id = next_session_id();
        let reply = server_response(true, id, "").unwrap_or_default();
        if send.write_all(&reply).await.is_err() {
            return;
        }
        let _ = send.flush().await;
        let (closed, hold) = Hold::new(recv, &self.cx.tasks);
        let Some(inbox) = self.sessions.register(id) else {
            return;
        };
        let session = Arc::new(super::udp::session(inbox, self.conn.clone(), id, closed));
        let inbound = self
            .cx
            .inbound(InboundKind::Hysteria, self.peer.local, self.user.clone());
        let cx = self.cx.clone();
        let src = self.peer.src;
        self.cx.tasks.spawn(async move {
            serve_session(session, inbound, src, cx).await;
        });
        let _ = hold;
    }

    async fn datagrams(self: &Arc<Self>) {
        while let Ok(datagram) = self.conn.read_datagram().await {
            let Ok(message) = parse_udp(&datagram) else {
                self.conn.close(VarInt::from_u32(0), b"");
                return;
            };
            self.sessions.deliver(message);
        }
    }
}

fn next_session_id() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "unit tests only")]
mod tests {
    use super::*;

    #[test]
    fn session_ids_are_distinct() {
        let first = next_session_id();
        let second = next_session_id();
        assert_ne!(first, second);
    }
}
