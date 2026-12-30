use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::Address;
use concord_common::sync::lock;
use concord_platform::Platform;
use hickory_proto::op::Message;
use tokio::time::Instant;

use crate::client::{Client, ClientRef};
use crate::dialer::{Connector, Cx, Shared, Via};
use crate::plain::{PlainClient, Transport};
use crate::resolver::batch_exchange;

const REFRESH: Duration = Duration::from_secs(5);

struct Refreshed {
    at: Instant,
    servers: Vec<SocketAddr>,
}

/// Where `system://` gets its servers: the ones the embedding app handed over
/// when there are some, otherwise what the platform reports. The platform's
/// answer is kept only briefly: servers changed on the same network raise no
/// network change that would drop it.
pub(crate) struct SystemServers {
    platform: Arc<dyn Platform>,
    handed_over: Mutex<Option<Vec<SocketAddr>>>,
    refreshed: Mutex<Option<Refreshed>>,
    leases: Mutex<HashMap<Arc<str>, Refreshed>>,
    bound: Option<crate::dialer::BoundListener>,
}

impl SystemServers {
    pub(crate) fn new(
        platform: Arc<dyn Platform>,
        bound: Option<crate::dialer::BoundListener>,
    ) -> Self {
        SystemServers {
            platform,
            handed_over: Mutex::new(None),
            refreshed: Mutex::new(None),
            leases: Mutex::new(HashMap::new()),
            bound,
        }
    }

    pub(crate) fn set(&self, servers: Vec<SocketAddr>) {
        {
            let mut slot = lock(&self.handed_over);
            *slot = Some(servers);
        }
        self.flush();
    }

    pub(crate) fn flush(&self) {
        *lock(&self.refreshed) = None;
        lock(&self.leases).clear();
    }

    fn lease(&self, interface: &Arc<str>) -> io::Result<Vec<SocketAddr>> {
        let mut leases = lock(&self.leases);
        if let Some(lease) = leases.get(interface.as_ref())
            && lease.at.elapsed() < REFRESH
        {
            return Ok(lease.servers.clone());
        }
        let mut servers = self.platform.dhcp_dns(interface)?;
        servers.retain(|addr| addr.is_ipv4() && concord_platform::is_global_unicast(addr.ip()));
        leases.insert(
            Arc::clone(interface),
            Refreshed {
                at: Instant::now(),
                servers: servers.clone(),
            },
        );
        Ok(servers)
    }

    fn is_listener(&self, addr: SocketAddr) -> bool {
        self.bound
            .as_ref()
            .and_then(|bound| bound())
            .is_some_and(|bound| {
                let ip = concord_common::addr::unmap(addr.ip());
                let local = concord_common::addr::unmap(bound.ip());
                bound.port() == addr.port()
                    && (ip == local || (local.is_unspecified() && self.platform.is_local_ip(ip)))
            })
    }

    /// `None` when the only servers the system names are the core's own TUN.
    pub(crate) fn servers(&self) -> Option<Vec<SocketAddr>> {
        if let Some(servers) = lock(&self.handed_over).as_ref() {
            return Some(servers.clone());
        }
        if let Some(fresh) = lock(&self.refreshed).as_ref()
            && fresh.at.elapsed() < REFRESH
        {
            return Some(fresh.servers.clone());
        }
        let servers = self.platform.system_dns()?;
        if !servers.is_empty() {
            *lock(&self.refreshed) = Some(Refreshed {
                at: Instant::now(),
                servers: servers.clone(),
            });
        }
        Some(servers)
    }
}

pub(crate) fn udp_client(shared: &Arc<Shared>, addr: SocketAddr) -> ClientRef {
    let connector = Connector::new(Arc::clone(shared), Via::Direct, None);
    Arc::new(PlainClient::new(
        Transport::Udp,
        Address::Socket(addr),
        Arc::new(connector),
    ))
}

pub(crate) struct DhcpClient {
    interface: Arc<str>,
    servers: Arc<SystemServers>,
    connector: Arc<Connector>,
}

impl DhcpClient {
    pub(crate) fn new(interface: &str, shared: Arc<Shared>, servers: Arc<SystemServers>) -> Self {
        let interface: Arc<str> = Arc::from(interface);
        let connector = Arc::new(Connector::new(
            shared,
            Via::Interface(interface.clone()),
            None,
        ));
        Self {
            interface,
            servers,
            connector,
        }
    }
}

#[async_trait]
impl Client for DhcpClient {
    async fn exchange(&self, req: &Message, cx: Cx) -> io::Result<Message> {
        let servers = self
            .servers
            .lease(&self.interface)
            .map_err(|err| io::Error::new(err.kind(), format!("{}: {err}", self.address())))?;
        let mut clients: Vec<ClientRef> = Vec::new();
        for addr in servers {
            if !self.servers.is_listener(addr) {
                clients.push(Arc::new(PlainClient::new(
                    Transport::Udp,
                    Address::Socket(addr),
                    self.connector.clone(),
                )));
            }
        }
        if clients.is_empty() {
            return Err(io::Error::other(format!(
                "{}: no usable DHCPv4 DNS servers",
                self.address()
            )));
        }
        batch_exchange(&clients, req, cx)
            .await
            .map(|batch| batch.msg)
    }

    fn address(&self) -> String {
        format!("dhcp://{}", self.interface)
    }
}

pub(crate) struct SystemClient {
    servers: Arc<SystemServers>,
    shared: Arc<Shared>,
    /// Asked in place of the system's servers when those are only the core's own TUN and,
    /// with `any_empty`, when there are none at all.
    fallback: Vec<ClientRef>,
    any_empty: bool,
    clients: Mutex<HashMap<SocketAddr, ClientRef>>,
}

impl SystemClient {
    pub(crate) fn new(
        servers: Arc<SystemServers>,
        shared: Arc<Shared>,
        fallback: Vec<ClientRef>,
        any_empty: bool,
    ) -> Self {
        SystemClient {
            servers,
            shared,
            fallback,
            any_empty,
            clients: Mutex::new(HashMap::new()),
        }
    }

    fn current(&self) -> (Vec<ClientRef>, bool) {
        let found = self.servers.servers();
        let may_fall_back = found.is_none() || self.any_empty;
        let addrs = found.unwrap_or_default();
        if addrs.is_empty() && may_fall_back && !self.fallback.is_empty() {
            return (self.fallback.clone(), true);
        }
        let mut cache = lock(&self.clients);
        let clients = addrs
            .iter()
            .map(|addr| {
                let client = cache.entry(*addr);
                client
                    .or_insert_with(|| udp_client(&self.shared, *addr))
                    .clone()
            })
            .collect();
        cache.retain(|addr, _| addrs.contains(addr));
        (clients, false)
    }
}

#[async_trait]
impl Client for SystemClient {
    async fn exchange(&self, req: &Message, cx: Cx) -> io::Result<Message> {
        let (clients, _) = self.current();
        if clients.is_empty() {
            return Err(io::Error::other("no system DNS servers"));
        }
        batch_exchange(&clients, req, cx)
            .await
            .map(|batch| batch.msg)
    }

    fn address(&self) -> String {
        let (clients, fallback) = self.current();
        let tag = if fallback { "[defaultNS]" } else { "" };
        let list: Vec<String> = clients.iter().map(|client| client.address()).collect();
        format!("system{tag}({})", list.join(","))
    }
}
