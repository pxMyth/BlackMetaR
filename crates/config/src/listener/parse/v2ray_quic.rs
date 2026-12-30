use super::quic::quic_tls;
use super::unsupported::blocked_option;
use super::{R, skip};
use super::{trojan_server_for_quic, vless_server_for_quic, vmess_server};
use crate::lenient::Fields;
use crate::listener::{ListenerKind, TcpSecurity, V2rayQuicServer};
use serde_json::Value;

pub(super) fn requested(type_name: &str, f: &Fields<'_>) -> R<bool> {
    if !matches!(type_name, "vmess" | "vless" | "trojan") {
        return Ok(false);
    }
    let transport = f.raw("transport");
    if transport.is_some_and(|value| !value.is_null() && !value.is_object()) {
        return skip("transport must be a map on this listener");
    }
    let transport_quic = transport.is_some_and(|value| {
        value.as_object().is_some_and(|map| {
            Fields::new(map, "transport", true)
                .raw("type")
                .is_none_or(|kind| {
                    kind.as_str()
                        .is_some_and(|name| name.eq_ignore_ascii_case("quic"))
                })
        })
    });
    let Some(network) = f.raw("network") else {
        return Ok(transport_quic);
    };
    if network.is_null() {
        return Ok(transport_quic);
    }
    let names: &[Value] = match network {
        Value::String(_) => std::slice::from_ref(network),
        Value::Array(names) if !names.is_empty() => names,
        _ => return skip("network must contain only tcp or quic on this listener"),
    };
    let mut tcp = false;
    let mut quic = false;
    for name in names {
        let Some(name) = name.as_str() else {
            return skip("network entries must be tcp or quic");
        };
        if name.eq_ignore_ascii_case("tcp") {
            tcp = true;
        } else if name.eq_ignore_ascii_case("quic") {
            quic = true;
        } else {
            return skip(format!(
                "network {name:?} is not supported on VMess, VLESS or Trojan listeners"
            ));
        }
    }
    if tcp && quic {
        return skip("network [tcp, quic] is not supported on VMess, VLESS or Trojan listeners");
    }
    if tcp && transport_quic {
        return skip("network tcp conflicts with QUIC transport.type on this listener");
    }
    if tcp && transport.is_some_and(|value| !value.is_null()) && !transport_quic {
        return skip("transport is not supported for VMess, VLESS or Trojan TCP listeners");
    }
    Ok(transport_quic || quic)
}

pub(super) fn server(type_name: &str, f: &mut Fields<'_>) -> R<ListenerKind> {
    if let Some(key) = blocked_option(f) {
        return skip(format!("option '{key}' is not supported by this core"));
    }
    if let Some(mut transport) = f.sub("transport")? {
        let kind = transport.string("type")?;
        if !kind.eq_ignore_ascii_case("quic") {
            return skip("V2Ray QUIC transport.type must be quic");
        }
        transport.finish()?;
    }
    let tls = quic_tls(f)?;
    let alpn = f.strings("alpn")?;
    let alpn = if alpn.is_empty() {
        vec!["h3".to_owned()]
    } else {
        alpn
    };
    if alpn
        .iter()
        .any(|name| name.is_empty() || name.len() > usize::from(u8::MAX))
    {
        return skip("V2Ray QUIC ALPN names must contain 1 to 255 bytes");
    }
    let outer = V2rayQuicServer { tls, alpn };
    let kind = match type_name {
        "vmess" => {
            let mut server = vmess_server(f)?;
            strip_outer_tls(&mut server.security)?;
            if !server.carriers.is_empty() {
                return skip("V2Ray QUIC does not support another transport");
            }
            ListenerKind::VmessQuic(Box::new(server), outer)
        }
        "vless" => {
            let mut server = vless_server_for_quic(f)?;
            strip_outer_tls(&mut server.security)?;
            if !server.carriers.is_empty() {
                return skip("V2Ray QUIC does not support another transport");
            }
            ListenerKind::VlessQuic(Box::new(server), outer)
        }
        "trojan" => {
            let mut server = trojan_server_for_quic(f)?;
            strip_outer_tls(&mut server.security)?;
            if !server.carriers.is_empty() {
                return skip("V2Ray QUIC does not support another transport");
            }
            ListenerKind::TrojanQuic(Box::new(server), outer)
        }
        _ => return skip("listener type is not supported by V2Ray QUIC"),
    };
    Ok(kind)
}

fn strip_outer_tls(security: &mut TcpSecurity) -> R<()> {
    match security {
        TcpSecurity::Plain | TcpSecurity::Tls(_) => {
            *security = TcpSecurity::Plain;
            Ok(())
        }
        TcpSecurity::Wrapped(_) => skip("V2Ray QUIC does not support another security wrapper"),
    }
}
