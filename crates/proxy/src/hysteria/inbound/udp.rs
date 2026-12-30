use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use concord_common::waiters::Ticket;
use concord_common::{Address, Tasks};
use concord_quic::{Fragment, Inbox, Sessions};
use tokio::io::AsyncReadExt;
use tokio::task::JoinHandle;

use super::super::wire::{UdpHeader, UdpMessage, put_udp_header, udp_header_len};
use crate::quic::datagram_error;
use crate::server::packets::{IdleSession, IdleTimer, UdpSender};
use rand::RngExt;

/// The datagram sessions of one authenticated connection. A session ends when the stream
/// its request arrived on ends, the connection ends, or the session goes idle.
#[derive(Default)]
pub(super) struct ActiveSessions {
    sessions: Sessions<Address>,
}

impl ActiveSessions {
    /// Opens the session under `id`; the inbox goes to the task serving it.
    pub(super) fn register(&self, id: u32) -> Option<Inbox> {
        self.sessions.register(|_| Some(id)).map(|(_, inbox)| inbox)
    }

    /// Hands a client datagram to its session, reassembling fragments as the reference does.
    pub(super) fn deliver(&self, message: UdpMessage<'_>) {
        let part = Fragment {
            packet: message.message,
            index: message.fragment,
            total: message.fragments,
            addr: Some(Address::new(message.host, message.port)),
            data: Bytes::copy_from_slice(message.data),
        };
        self.sessions.deliver(message.session, part, Some);
    }

    pub(super) fn close(&self) {
        self.sessions.close();
    }
}

/// Ends the session when the client closes the stream its UDP request arrived on.
pub(super) struct Hold {
    task: JoinHandle<()>,
}

impl Hold {
    pub(super) fn new(mut recv: quinn::RecvStream, tasks: &Tasks) -> (Arc<AtomicBool>, Self) {
        let closed = Arc::new(AtomicBool::new(false));
        let flag = closed.clone();
        let task = tasks.spawn(async move {
            let mut sink = [0u8; 1024];
            while matches!(recv.read(&mut sink).await, Ok(Some(n)) if n > 0) {}
            flag.store(true, Ordering::Relaxed);
        });
        (closed, Hold { task })
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Sends the datagrams of one session over the connection, framed as the server writes them.
pub(super) struct Hy1Sender {
    conn: quinn::Connection,
    session: u32,
    closed: Arc<AtomicBool>,
    idle: IdleTimer,
}

impl Hy1Sender {
    pub(super) fn new(
        conn: quinn::Connection,
        session: u32,
        closed: Arc<AtomicBool>,
        idle: IdleTimer,
    ) -> Self {
        Hy1Sender {
            conn,
            session,
            closed,
            idle,
        }
    }

    fn send_datagram(&self, datagram: Vec<u8>) -> io::Result<()> {
        self.conn
            .send_datagram(Bytes::from(datagram))
            .map_err(datagram_error)
    }

    fn send(&self, payload: &[u8], dst: &Address) -> io::Result<()> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let data_len = u16::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "datagram too large"))?;
        let host = dst.host_string();
        let head = udp_header_len(&host);
        let limit = self
            .conn
            .max_datagram_size()
            .ok_or_else(|| io::Error::other("datagrams are not supported by the server"))?;
        let header = |message, fragment, fragments, data_len| UdpHeader {
            session: self.session,
            host: &host,
            port: dst.port(),
            message,
            fragment,
            fragments,
            data_len,
        };
        if head + payload.len() <= limit {
            let mut out = Vec::with_capacity(head + payload.len());
            put_udp_header(&mut out, &header(0, 0, 1, data_len));
            out.extend_from_slice(payload);
            return self.send_datagram(out);
        }
        let room = limit.saturating_sub(head);
        let pieces = payload.len().div_ceil(room.max(1));
        let fragments = u8::try_from(pieces)
            .ok()
            .filter(|_| room > 0)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "datagram too large"))?;
        let message = rand::rng().random_range(1..=u16::MAX);
        for (index, piece) in payload.chunks(room).enumerate() {
            let mut out = Vec::with_capacity(head + piece.len());
            let piece_len = u16::try_from(piece.len()).unwrap_or(u16::MAX);
            put_udp_header(
                &mut out,
                &header(
                    message,
                    u8::try_from(index).unwrap_or(0),
                    fragments,
                    piece_len,
                ),
            );
            out.extend_from_slice(piece);
            self.send_datagram(out)?;
        }
        Ok(())
    }
}

impl UdpSender for Hy1Sender {
    fn poll_send(
        &self,
        _cx: &mut Context<'_>,
        _ticket: Option<&mut Ticket>,
        payload: &[u8],
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        let res = self.send(payload, dst);
        if res.is_ok() {
            self.idle.touch();
        }
        Poll::Ready(res)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }
}

/// One UDP session of a connection, expired after `UDP_IDLE` without datagrams either way.
pub(super) type Hy1Session = IdleSession<Hy1Sender>;

pub(super) fn session(
    inbox: Inbox,
    conn: quinn::Connection,
    id: u32,
    closed: Arc<AtomicBool>,
) -> Hy1Session {
    IdleSession::new(inbox, |idle| Hy1Sender::new(conn, id, closed, idle))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "unit tests only")]
mod tests {
    use super::*;

    #[test]
    fn a_second_session_under_a_live_id_is_refused() {
        let sessions = ActiveSessions::default();
        let inbox = sessions.register(7).unwrap();
        assert!(sessions.register(7).is_none());
        drop(inbox);
        assert!(sessions.register(7).is_some());
    }
}
