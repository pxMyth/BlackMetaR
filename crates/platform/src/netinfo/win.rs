use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, GetIpForwardTable2, GetIpInterfaceEntry, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, SOCKET_ADDRESS};

use super::select::{Candidate, Subnet, dns_of_others, pick_v4_first};
use super::sockaddr::sockaddr_from_bytes;
use crate::InterfaceInfo;

const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

pub struct Adapter {
    pub info: InterfaceInfo,
    pub prefixes: Vec<u8>,
    pub up: bool,
    pub has_gateway: bool,
    pub dns: Vec<SocketAddr>,
    dhcp_id: Option<String>,
}

unsafe fn address_of(address: &SOCKET_ADDRESS) -> Option<SocketAddr> {
    let len = usize::try_from(address.iSockaddrLength).ok()?;
    if address.lpSockaddr.is_null() {
        return None;
    }
    // SAFETY: the OS reports `len` readable bytes at `lpSockaddr`.
    let bytes = unsafe { std::slice::from_raw_parts(address.lpSockaddr.cast::<u8>(), len) };
    sockaddr_from_bytes(bytes)
}

unsafe fn wide_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: the string is NUL-terminated, so reads stop at the terminator.
    unsafe {
        let mut len = 0;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

fn is_site_local(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.octets().starts_with(&[0xfe, 0xc0]))
}

pub fn adapters() -> Vec<Adapter> {
    read_adapters(false, None)
}

pub fn subnets(adapters: &[Adapter]) -> Vec<Subnet> {
    adapters
        .iter()
        .filter(|adapter| adapter.up)
        .flat_map(|adapter| {
            adapter
                .info
                .addrs
                .iter()
                .zip(&adapter.prefixes)
                .map(|(addr, prefix)| Subnet {
                    name: adapter.info.name.to_string(),
                    addr: *addr,
                    prefix: *prefix,
                })
        })
        .collect()
}

pub fn local_addrs() -> Vec<IpAddr> {
    read_adapters(true, None)
        .into_iter()
        .flat_map(|adapter| adapter.info.addrs)
        .collect()
}

fn read_adapters(with_loopback: bool, dhcp_for: Option<&str>) -> Vec<Adapter> {
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size = 15_000u32;
    for _ in 0..4 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let head = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let mut adapters = Vec::new();
        // SAFETY: `buf` is 8-aligned and writable for `size` bytes; the lists it receives
        // are read only while `buf` lives, and every node pointer is null-checked.
        unsafe {
            let rc = GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                std::ptr::null(),
                head,
                &mut size,
            );
            if rc == ERROR_BUFFER_OVERFLOW {
                continue;
            }
            if rc != NO_ERROR {
                return Vec::new();
            }
            let mut current = head.as_ref();
            while let Some(adapter) = current {
                current = adapter.Next.as_ref();
                if !with_loopback && adapter.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
                    continue;
                }
                let (mut addrs, mut prefixes) = (Vec::new(), Vec::new());
                let mut unicast = adapter.FirstUnicastAddress.as_ref();
                while let Some(node) = unicast {
                    if let Some(addr) = address_of(&node.Address) {
                        addrs.push(addr.ip());
                        prefixes.push(node.OnLinkPrefixLength);
                    }
                    unicast = node.Next.as_ref();
                }
                let mut dns: Vec<SocketAddr> = Vec::new();
                let mut server = adapter.FirstDnsServerAddress.as_ref();
                while let Some(node) = server {
                    if let Some(addr) = address_of(&node.Address) {
                        let known = dns.iter().any(|seen| seen.ip() == addr.ip());
                        if !known && !is_site_local(addr.ip()) {
                            dns.push(match addr {
                                SocketAddr::V6(v6) => SocketAddr::V6(std::net::SocketAddrV6::new(
                                    *v6.ip(),
                                    53,
                                    0,
                                    v6.scope_id(),
                                )),
                                SocketAddr::V4(_) => SocketAddr::new(addr.ip(), 53),
                            });
                        }
                    }
                    server = node.Next.as_ref();
                }
                let name = wide_to_string(adapter.FriendlyName);
                let dhcp_id = if dhcp_for == Some(name.as_str()) && !adapter.AdapterName.is_null() {
                    // GetAdaptersAddresses supplies the NUL-terminated TCP/IP adapter ID.
                    CStr::from_ptr(adapter.AdapterName.cast())
                        .to_str()
                        .ok()
                        .map(str::to_owned)
                } else {
                    None
                };
                adapters.push(Adapter {
                    info: InterfaceInfo {
                        name: name.into(),
                        // 0 on an adapter without IPv4, whose IPv6 index stands.
                        index: match adapter.Anonymous1.Anonymous.IfIndex {
                            0 => adapter.Ipv6IfIndex,
                            index => index,
                        },
                        addrs,
                    },
                    prefixes,
                    up: adapter.OperStatus == IfOperStatusUp,
                    has_gateway: !adapter.FirstGatewayAddress.is_null(),
                    dns,
                    dhcp_id,
                });
            }
        }
        return adapters;
    }
    Vec::new()
}

pub fn dhcp_dns(interface: &str) -> io::Result<Vec<SocketAddr>> {
    let adapter = read_adapters(false, Some(interface))
        .into_iter()
        .find(|adapter| adapter.info.name.as_ref() == interface)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "interface not found"))?;
    let Some(id) = adapter.dhcp_id.filter(|_| adapter.up) else {
        return Ok(Vec::new());
    };
    let key = format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{id}");
    let key: Vec<u16> = key.encode_utf16().chain([0]).collect();
    let now = std::time::UNIX_EPOCH
        .elapsed()
        .unwrap_or_default()
        .as_secs();
    let expires = registry_dword(&key, "LeaseTerminatesTime")?;
    if registry_dword(&key, "EnableDhcp")? != Some(1)
        || !expires.is_some_and(|end| end == u32::MAX || u64::from(end) > now)
    {
        return Ok(Vec::new());
    }
    let address = registry_string(&key, "DhcpIPAddress")?.parse::<Ipv4Addr>();
    if !address.is_ok_and(|ip| adapter.info.addrs.contains(&IpAddr::V4(ip))) {
        return Ok(Vec::new());
    }
    Ok(registry_string(&key, "DhcpNameServer")?
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .filter_map(|ip| ip.parse::<Ipv4Addr>().ok())
        .map(|ip| SocketAddr::new(ip.into(), 53))
        .collect())
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegGetValueW(
        key: isize,
        subkey: *const u16,
        value: *const u16,
        flags: u32,
        kind: *mut u32,
        data: *mut std::ffi::c_void,
        size: *mut u32,
    ) -> u32;
}

fn registry_value(key: &[u16], name: &str, flags: u32) -> io::Result<Vec<u8>> {
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut size = 0;
    let read = |data, size| {
        // SAFETY: both names are NUL-terminated; callers provide a null buffer for sizing or
        // a writable buffer of the specified byte count. HKEY_LOCAL_MACHINE is predefined.
        unsafe {
            RegGetValueW(
                0x8000_0002u32 as i32 as isize,
                key.as_ptr(),
                name.as_ptr(),
                flags,
                std::ptr::null_mut(),
                data,
                size,
            )
        }
    };
    let rc = read(std::ptr::null_mut(), &mut size);
    if rc == windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND || size == 0 && rc == NO_ERROR {
        return Ok(Vec::new());
    }
    if rc != NO_ERROR {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let mut data = vec![0u8; size as usize];
    let rc = read(data.as_mut_ptr().cast(), &mut size);
    if rc == NO_ERROR {
        data.truncate(size as usize);
        Ok(data)
    } else {
        Err(io::Error::from_raw_os_error(rc as i32))
    }
}

fn registry_dword(key: &[u16], name: &str) -> io::Result<Option<u32>> {
    Ok(registry_value(key, name, 0x10)?
        .try_into()
        .ok()
        .map(u32::from_le_bytes))
}

fn registry_string(key: &[u16], name: &str) -> io::Result<String> {
    let data = registry_value(key, name, 0x02)?;
    let wide: Vec<u16> = data
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .take_while(|&c| c != 0)
        .collect();
    String::from_utf16(&wide).map_err(io::Error::other)
}

pub fn system_dns(excluded: &[String]) -> Option<Vec<SocketAddr>> {
    let named = adapters()
        .into_iter()
        .filter(|adapter| adapter.up && adapter.has_gateway)
        .map(|adapter| (adapter.info.name, adapter.dns));
    dns_of_others(named, excluded)
}

fn interface_metric(family: u16, index: u32) -> u32 {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: `row` is zeroed with the key fields the call reads filled in.
    let rc = unsafe { GetIpInterfaceEntry(&mut row) };
    if rc == NO_ERROR { row.Metric } else { 0 }
}

/// The default routes over IPv4 and over IPv6.
pub fn candidates(adapters: &[Adapter]) -> (Vec<Candidate>, Vec<Candidate>) {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    // SAFETY: `table` receives `NumEntries` valid rows that stay readable until `FreeMibTable`.
    unsafe {
        if GetIpForwardTable2(AF_UNSPEC, &mut table) != NO_ERROR || table.is_null() {
            return (v4, v6);
        }
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        for row in rows
            .iter()
            .filter(|row| row.DestinationPrefix.PrefixLength == 0)
        {
            let found = adapters
                .iter()
                .find(|a| a.up && a.info.index == row.InterfaceIndex);
            if let Some(adapter) = found {
                let family = row.DestinationPrefix.Prefix.si_family;
                let candidates = if family == AF_INET { &mut v4 } else { &mut v6 };
                candidates.push(Candidate {
                    name: adapter.info.name.to_string(),
                    gateway: (family == AF_INET).then(|| {
                        let router = row.NextHop.Ipv4.sin_addr.S_un.S_addr;
                        router.to_ne_bytes().into()
                    }),
                    metric: row
                        .Metric
                        .saturating_add(interface_metric(family, row.InterfaceIndex)),
                    scoped: false,
                });
            }
        }
        FreeMibTable(table.cast());
    }
    (v4, v6)
}

pub fn default_interface(excluded: &[String]) -> Option<InterfaceInfo> {
    let adapters = adapters();
    let (v4, v6) = candidates(&adapters);
    let chosen = pick_v4_first(&v4, &v6, excluded)?;
    adapters
        .into_iter()
        .map(|a| a.info)
        .find(|info| info.name.as_ref() == chosen.name)
}
