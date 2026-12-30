use std::any::Any;
use std::io;
use std::sync::Arc;

use concord_common::session_slot::SessionSlot;
use concord_common::{BoxStream, IdleConnections};
use futures_util::FutureExt as _;
use quinn::{Connection, RecvStream, SendStream};

use crate::{DialScope, QuicDialFn};

type WrapStream = fn(SendStream, RecvStream, Box<dyn Send + Sync>) -> BoxStream;

struct Session {
    conn: Connection,
    _endpoint: Arc<dyn Send + Sync>,
}

pub struct V2rayQuicClient {
    dial: QuicDialFn,
    wrap: WrapStream,
    session: SessionSlot<Session>,
}

impl V2rayQuicClient {
    pub fn new(dial: QuicDialFn, wrap: WrapStream) -> Self {
        Self {
            dial,
            wrap,
            session: SessionSlot::default(),
        }
    }

    async fn establish(&self, scope: &DialScope) -> io::Result<Arc<Session>> {
        let (conn, endpoint) = scope.scoped(async { (self.dial)().await }).await?;
        Ok(Arc::new(Session {
            conn,
            _endpoint: endpoint,
        }))
    }

    pub async fn dial(&self, scope: &DialScope) -> io::Result<BoxStream> {
        for retry in [true, false] {
            let session = self
                .session
                .offer_unless(
                    scope.is_barred(),
                    |session| session.conn.close_reason().is_none(),
                    self.establish(scope),
                    drop,
                )
                .await?;
            // sing-box's OpenStream returns immediately when the peer's stream credit is exhausted.
            match session.conn.open_bi().now_or_never() {
                Some(Ok((send, recv))) => {
                    return Ok((self.wrap)(send, recv, Box::new(session)));
                }
                Some(Err(err)) => {
                    self.session.forget(&session);
                    if !retry {
                        return Err(io::Error::other(err));
                    }
                }
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "V2Ray QUIC peer's bidirectional stream limit was reached",
                    ));
                }
            }
        }
        Err(io::ErrorKind::NotConnected.into())
    }

    pub fn reset_sessions(&self) {
        if let Some(session) = self.session.reset() {
            session.conn.close(0u32.into(), b"");
        }
    }
}

impl IdleConnections for V2rayQuicClient {
    fn keep(&self, keep: bool) {
        self.session.keep(keep);
    }

    fn hold(&self) -> Option<Arc<dyn Any + Send + Sync>> {
        self.session.hold()
    }
}
