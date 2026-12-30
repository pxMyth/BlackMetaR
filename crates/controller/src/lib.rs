//! The Clash REST and WebSocket API for dashboards.

mod doh;
mod http;
mod local;
mod patch;
mod routes;
mod shapes;
mod stream;
#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
mod ui;

use std::convert::Infallible;
use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use concord_api::{Control, ControllerSettings};
use concord_common::{Guarded, Tasks};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::routes::Routes;

/// Connections served at once, WebSockets included; more wait to be accepted.
const MAX_SESSIONS: usize = 256;
/// For the handshake, request head, idle keep-alive wait and request body.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

/// Serves only the existing HTTP controller, including when driven by an embedding host.
pub async fn serve(control: Arc<Control>, stop: CancellationToken) {
    serve_with(control, stop, false).await;
}

/// Adds explicitly configured transports and DoH only for a profile the core owns.
pub async fn serve_standalone(control: Arc<Control>, stop: CancellationToken) {
    let extra = !control.host_owned();
    serve_with(control, stop, extra).await;
}

async fn serve_with(control: Arc<Control>, stop: CancellationToken, extra: bool) {
    let mut settings = control.external_controller();
    loop {
        let current = settings.borrow_and_update().clone();
        let tracker = TaskTracker::new();
        let ended = stop.child_token();
        let _ended_on_drop = ended.clone().drop_guard();
        let sessions = Tasks::current(tracker.clone(), ended.clone());
        let serving = Serving::new(
            control.clone(),
            (Arc::new(current), settings.clone()),
            sessions,
            extra,
        );
        let moved = tokio::select! {
            biased;
            () = stop.cancelled() => false,
            changed = settings.changed() => changed.is_ok(),
            () = serving.listen() => unreachable!("a listener generation waits for settings or shutdown"),
        };
        ended.cancel();
        tracker.close();
        tracker.wait().await;
        if !moved {
            return;
        }
    }
}

/// `:9090` and `[::]:9090` are every interface of both families, as Go listens on them.
async fn listen(address: &str) -> io::Result<TcpListener> {
    let address = match address.strip_prefix(':') {
        Some(port) => format!("[::]:{port}"),
        None => address.to_owned(),
    };
    match address.parse::<SocketAddr>() {
        Ok(addr) if addr.ip() == Ipv6Addr::UNSPECIFIED => {
            concord_platform::listen_wildcard(addr.port())
        }
        _ => TcpListener::bind(address).await,
    }
}

struct Serving {
    routes: Arc<Routes>,
    settings: Arc<ControllerSettings>,
    in_force: watch::Receiver<ControllerSettings>,
    slots: Arc<Semaphore>,
    extra: bool,
}

impl Serving {
    fn new(
        control: Arc<Control>,
        (settings, in_force): (Arc<ControllerSettings>, watch::Receiver<ControllerSettings>),
        sessions: Tasks,
        extra: bool,
    ) -> Self {
        let routes = Arc::new(Routes {
            ui: settings
                .external_ui
                .clone()
                .map(|dir| ui::Ui::new(dir, sessions.clone())),
            control,
            sessions,
        });
        Self {
            routes,
            settings,
            in_force,
            slots: Arc::new(Semaphore::new(MAX_SESSIONS)),
            extra,
        }
    }

    async fn listen(&self) {
        if self.extra && !self.settings.secret.is_empty() {
            tokio::join!(
                self.open_https(),
                self.open_http(),
                local::open_unix(self),
                local::open_pipe(self)
            );
        } else {
            self.open_http().await;
        }
        std::future::pending().await
    }

    async fn open_http(&self) {
        let address = &self.settings.address;
        if address.is_empty() {
            return;
        }
        match listen(address).await {
            Ok(listener) => {
                let _: Infallible = self.run_tcp(listener).await;
            }
            Err(err) => tracing::error!("external-controller: {err}"),
        }
    }

    async fn run_tcp(&self, listener: TcpListener) -> Infallible {
        if let Ok(local) = listener.local_addr() {
            tracing::info!("RESTful API listening at: {local}");
            if self.settings.secret.is_empty() && !local.ip().is_loopback() {
                tracing::warn!(
                    "the external controller at {local} has no secret, so anyone who can reach it controls the core"
                );
            }
        }
        self.run(
            "external-controller",
            || async { listener.accept().await.map(|(io, _)| io) },
            no_handshake,
            false,
        )
        .await
    }

    async fn open_https(&self) {
        let Some((address, tls)) = &self.settings.endpoints.https else {
            return;
        };
        match listen(address).await {
            Ok(listener) => {
                tracing::info!("HTTPS controller listening at: {address}");
                let handshake = |socket| {
                    let tls = tls.clone();
                    async move { tls.accept(socket).await }
                };
                let _: Infallible = self
                    .run(
                        "external-controller-tls",
                        || async { listener.accept().await.map(|(io, _)| io) },
                        handshake,
                        true,
                    )
                    .await;
            }
            Err(err) => tracing::error!("external-controller-tls: {err}"),
        }
    }

    async fn run<S, T, Accept, Handshake>(
        &self,
        label: &str,
        accept: impl Fn() -> Accept,
        handshake: impl Fn(Guarded<S>) -> Handshake,
        protected: bool,
    ) -> Infallible
    where
        Accept: Future<Output = io::Result<S>>,
        Handshake: Future<Output = io::Result<T>> + Send + 'static,
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let accept = || async {
            let Ok(slot) = self.slots.clone().acquire_owned().await else {
                unreachable!("the semaphore is never closed");
            };
            let socket = accept().await?;
            Ok(Guarded::new(socket, Some(Arc::new(slot))))
        };
        concord_platform::accept_loop(label, accept, |socket| {
            let handshake = handshake(socket);
            let (routes, in_force, bound, extra) = (
                self.routes.clone(),
                self.in_force.clone(),
                self.settings.clone(),
                self.extra,
            );
            self.routes.sessions.spawn(async move {
                let Ok(Ok(socket)) = tokio::time::timeout(CLIENT_TIMEOUT, handshake).await else {
                    return;
                };
                let service = service_fn(move |request| {
                    let (routes, in_force, bound) =
                        (routes.clone(), in_force.clone(), bound.clone());
                    async move {
                        Ok::<_, Infallible>(
                            answer(&routes, (&bound, &in_force), request, protected, extra).await,
                        )
                    }
                });
                let connection = http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(CLIENT_TIMEOUT)
                    .serve_connection(TokioIo::new(socket), service)
                    .with_upgrades();
                let _ = connection.await;
            });
        })
        .await
    }
}

fn no_handshake<S>(socket: Guarded<S>) -> std::future::Ready<io::Result<Guarded<S>>> {
    std::future::ready(Ok(socket))
}

async fn answer(
    routes: &Routes,
    (bound, in_force): (&ControllerSettings, &watch::Receiver<ControllerSettings>),
    request: ::http::Request<hyper::body::Incoming>,
    protected: bool,
    extra: bool,
) -> ::http::Response<http::Body> {
    let method = request.method().clone();
    let headers = request.headers().clone();
    let (secret, cors) = {
        let settings = in_force.borrow();
        if settings.address != bound.address
            || settings.external_ui != bound.external_ui
            || (extra && settings.endpoints != bound.endpoints)
        {
            return http::retired();
        }
        (settings.secret.clone(), settings.cors.clone())
    };
    let (secret, cors) = (secret.as_str(), &cors);
    if http::is_preflight(&method, &headers) {
        return http::preflight(&headers, cors);
    }
    let doh = extra && bound.endpoints.doh.as_deref() == Some(request.uri().path());
    let mut response = match &routes.ui {
        _ if (protected || doh) && secret.is_empty() => http::unauthorized(),
        _ if doh && http::bearer_authorized(secret, &headers) => {
            doh::answer(&routes.control, request).await
        }
        _ if doh => http::unauthorized(),
        Some(ui) if ui::is_file_request(&method, request.uri()) => {
            ui.answer(request.uri().clone(), headers.clone()).await
        }
        _ if http::authorized(secret, &headers, request.uri()) => routes.handle(request).await,
        _ => http::unauthorized(),
    };
    http::cors(&headers, &method, cors, &mut response);
    response
}
