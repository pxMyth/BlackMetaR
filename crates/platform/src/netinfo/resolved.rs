use std::net::{IpAddr, Ipv4Addr, SocketAddr};

const STUBS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)),
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 54)),
];

#[cfg(linux_host)]
pub fn system_upstreams(tun: &[IpAddr]) -> Option<Vec<SocketAddr>> {
    let uplinks = || super::read_servers("/run/systemd/resolve/resolv.conf");
    servers(super::system_dns(), uplinks, tun)
}

#[cfg(linux_host)]
pub fn dhcp_dns(interface: &str) -> std::io::Result<Vec<SocketAddr>> {
    let Some(index) = super::ifaces::index_of(interface) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "interface not found",
        ));
    };
    let mut addresses = Vec::new();
    super::ifaces::walk(|name, flags, addr, _| {
        if name.to_bytes() == interface.as_bytes() && flags & libc::IFF_UP as u32 != 0 {
            addresses.push(addr);
        }
    });
    if addresses.is_empty() {
        return Ok(Vec::new());
    }
    // networkd removes this file on lease loss; resolved's link DNS also includes static servers.
    let lease = match std::fs::read_to_string(format!("/run/systemd/netif/leases/{index}")) {
        Ok(lease) => lease,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    Ok(lease_dns(&lease, &addresses))
}

fn lease_dns(lease: &str, addresses: &[IpAddr]) -> Vec<SocketAddr> {
    let field = |key| lease.lines().find_map(|line| line.strip_prefix(key));
    let address = field("ADDRESS=").and_then(|value| value.parse::<Ipv4Addr>().ok());
    if !address.is_some_and(|ip| addresses.contains(&IpAddr::V4(ip))) {
        return Vec::new();
    }
    field("DNS=")
        .unwrap_or_default()
        .split_ascii_whitespace()
        .filter_map(|ip| ip.parse::<Ipv4Addr>().ok())
        .map(|ip| SocketAddr::new(ip.into(), 53))
        .collect()
}

/// systemd-resolved hands what its stub is asked to the link that holds `~.`, which is a TUN of
/// the core's once its routes are in, and lists that link's servers among its uplinks. `tun` is
/// what the routes pointed it at: an address that merely shares the device's prefix can be a
/// resolver of the LAN.
fn servers(
    configured: Vec<SocketAddr>,
    uplinks: impl FnOnce() -> Vec<SocketAddr>,
    tun: &[IpAddr],
) -> Option<Vec<SocketAddr>> {
    if tun.is_empty() {
        return Some(configured);
    }
    let owned = |server: &SocketAddr| tun.contains(&server.ip());
    let mut servers = configured;
    if servers.iter().any(|server| STUBS.contains(&server.ip())) {
        let uplinks = uplinks();
        if uplinks.iter().any(owned) {
            servers = uplinks;
        }
    }
    super::without_tun(servers, tun)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(ips: &[&str]) -> Vec<SocketAddr> {
        ips.iter()
            .map(|ip| SocketAddr::new(ip.parse().unwrap(), 53))
            .collect()
    }

    fn tun() -> Vec<IpAddr> {
        ["198.18.0.2", "fdfe:dcba:9876::2"]
            .map(|ip| ip.parse().unwrap())
            .to_vec()
    }

    fn read(configured: &[&str], uplinks: &[&str], tun: &[IpAddr]) -> Vec<SocketAddr> {
        servers(list(configured), || list(uplinks), tun).unwrap()
    }

    #[test]
    fn only_dns_from_an_installed_dhcpv4_address_is_returned() {
        let lease = "ADDRESS=192.0.2.2\nDNS=192.0.2.53 198.51.100.53\n";
        let assigned = ["192.0.2.2".parse().unwrap()];
        assert_eq!(
            lease_dns(lease, &assigned),
            list(&["192.0.2.53", "198.51.100.53"])
        );
        assert!(lease_dns(lease, &["192.0.2.3".parse().unwrap()]).is_empty());
        assert!(lease_dns("ADDRESS=192.0.2.2\nSTATIC_DNS=192.0.2.1", &assigned).is_empty());
    }

    #[test]
    fn a_stub_that_forwards_to_the_tun_gives_way_to_the_other_uplinks() {
        for stub in ["127.0.0.53", "127.0.0.54"] {
            let uplinks = [
                "10.77.0.1",
                "198.18.0.2",
                "fdfe:dcba:9876::2",
                "2001:db8::53",
            ];
            assert_eq!(
                read(&[stub], &uplinks, &tun()),
                list(&["10.77.0.1", "2001:db8::53"])
            );
        }
    }

    #[test]
    fn a_stub_that_does_not_forward_to_the_tun_stays() {
        assert_eq!(
            read(&["127.0.0.53"], &["10.77.0.1"], &tun()),
            list(&["127.0.0.53"])
        );
    }

    #[test]
    fn the_tuns_server_leaves_a_list_that_names_it() {
        let both = ["198.18.0.2", "10.77.0.1", "fdfe:dcba:9876::2"];
        assert_eq!(read(&both, &both, &tun()), list(&["10.77.0.1"]));
    }

    #[test]
    fn a_stub_whose_only_uplink_is_the_tun_leaves_no_server() {
        let stub = list(&["127.0.0.53"]);
        assert_eq!(servers(stub, || list(&["198.18.0.2"]), &tun()), None);
        let direct = list(&["198.18.0.2"]);
        assert_eq!(servers(direct, Vec::new, &tun()), None);
    }

    #[test]
    fn a_system_that_names_no_server_is_not_one_that_names_only_the_tun() {
        assert_eq!(read(&[], &[], &tun()), list(&[]));
        assert_eq!(read(&[], &[], &[]), list(&[]));
    }

    #[test]
    fn without_a_tun_the_configured_servers_stand_and_no_uplink_is_read() {
        let configured = list(&["127.0.0.53", "198.18.0.2"]);
        let read = servers(configured.clone(), || panic!("read the uplinks"), &[]);
        assert_eq!(read, Some(configured));
    }

    #[test]
    fn a_resolver_that_is_no_stub_of_resolved_reads_no_uplinks() {
        let configured = list(&["127.0.0.1"]);
        let read = servers(configured.clone(), || panic!("read the uplinks"), &tun());
        assert_eq!(read, Some(configured));
    }

    #[test]
    fn a_resolver_of_the_lan_is_not_the_tuns_for_sharing_its_prefix() {
        let tun = ["10.77.0.3".parse().unwrap()];
        let lan = ["10.77.0.1", "fe80::1"];
        assert_eq!(read(&lan, &lan, &tun), list(&lan));
        let uplinks = ["10.77.0.3", "10.77.0.1", "fe80::1"];
        assert_eq!(read(&["127.0.0.53"], &uplinks, &tun), list(&lan));
    }

    #[test]
    fn a_stub_that_forwards_to_a_resolver_inside_the_tuns_prefix_stays() {
        let tun = ["10.77.0.3".parse().unwrap()];
        assert_eq!(
            read(&["127.0.0.53"], &["10.77.0.1"], &tun),
            list(&["127.0.0.53"])
        );
    }
}
