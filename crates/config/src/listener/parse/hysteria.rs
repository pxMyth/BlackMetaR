use super::quic::quic_tls;
use super::{R, skip};
use crate::congestion::bbr_profile;
use crate::lenient::Fields;
use crate::listener::{HysteriaObfs, HysteriaServer};

/// `listener/inbound/hysteria.go`: Hysteria v1's listener options. `protocol` names the
/// obfuscation (`obfs-protocol` wins, as on the outbound, and `udp` is the default); `obfs`
/// is the key bytes. `faketcp` needs raw sockets and is refused.
pub(super) fn hysteria_server(f: &mut Fields<'_>) -> R<HysteriaServer> {
    let protocol = match (f.string("obfs-protocol")?, f.string("protocol")?) {
        (obfs_protocol, _) if !obfs_protocol.is_empty() => obfs_protocol,
        (_, protocol) => protocol,
    };
    let key = f.string("obfs")?;
    let obfs = match protocol.as_str() {
        "" | "udp" => {
            if key.is_empty() {
                HysteriaObfs::None
            } else {
                HysteriaObfs::XPlus(key)
            }
        }
        "wechat-video" => HysteriaObfs::WeChatVideo((!key.is_empty()).then_some(key)),
        "faketcp" => {
            return skip("hysteria protocol faketcp needs raw sockets and is not implemented");
        }
        other => return skip(format!("unsupported hysteria protocol: {other}")),
    };
    let tls = quic_tls(f)?;
    Ok(HysteriaServer {
        users: f.string_map("users")?,
        up: f.string("up")?,
        down: f.string("down")?,
        auth: f.string("auth")?,
        auth_str: f.string("auth-str")?,
        obfs,
        protocol,
        ignore_client_bandwidth: f.boolean("ignore-client-bandwidth")?,
        tls,
        alpn: f.strings("alpn")?,
        udp_mtu: f.loose("udp-mtu", 0)?,
        cwnd: f.loose("cwnd", 0)?,
        bbr_profile: bbr_profile(f)?,
        initial_stream_window: f.u64("initial-stream-receive-window")?,
        max_stream_window: f.u64("max-stream-receive-window")?,
        initial_conn_window: f.u64("initial-connection-receive-window")?,
        max_conn_window: f.u64("max-connection-receive-window")?,
    })
}
