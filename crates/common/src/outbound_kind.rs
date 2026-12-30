/// `wire_name` is mihomo's `AdapterType.String()`, which Dart compares literally.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutboundKind {
    Direct,
    Reject,
    RejectDrop,
    Compatible,
    Pass,
    PassRule,
    Dns,
    Rematch,
    Shadowsocks,
    ShadowsocksR,
    Snell,
    Socks4,
    Socks4a,
    Socks5,
    GostRelay,
    Http,
    Vmess,
    Vless,
    Trojan,
    Hysteria,
    Hysteria2,
    WireGuard,
    Masque,
    OpenVpn,
    Tailscale,
    Tuic,
    Ssh,
    Mieru,
    AnyTls,
    ShadowQuic,
    Naive,
    TrustTunnel,
    EasyTier,
}

impl OutboundKind {
    pub fn wire_name(self) -> &'static str {
        match self {
            OutboundKind::Direct => "Direct",
            OutboundKind::Reject => "Reject",
            OutboundKind::RejectDrop => "RejectDrop",
            OutboundKind::Compatible => "Compatible",
            OutboundKind::Pass => "Pass",
            OutboundKind::PassRule => "PassRule",
            OutboundKind::Dns => "Dns",
            OutboundKind::Rematch => "Rematch",
            OutboundKind::Shadowsocks => "Shadowsocks",
            OutboundKind::ShadowsocksR => "ShadowsocksR",
            OutboundKind::Snell => "Snell",
            OutboundKind::Socks4 => "Socks4",
            OutboundKind::Socks4a => "Socks4a",
            OutboundKind::Socks5 => "Socks5",
            OutboundKind::GostRelay => "GostRelay",
            OutboundKind::Http => "Http",
            OutboundKind::Vmess => "Vmess",
            OutboundKind::Vless => "Vless",
            OutboundKind::Trojan => "Trojan",
            OutboundKind::Hysteria => "Hysteria",
            OutboundKind::Hysteria2 => "Hysteria2",
            OutboundKind::WireGuard => "WireGuard",
            OutboundKind::Masque => "Masque",
            OutboundKind::OpenVpn => "OpenVPN",
            OutboundKind::Tailscale => "Tailscale",
            OutboundKind::Tuic => "Tuic",
            OutboundKind::Ssh => "Ssh",
            OutboundKind::Mieru => "Mieru",
            OutboundKind::AnyTls => "AnyTLS",
            OutboundKind::ShadowQuic => "ShadowQuic",
            OutboundKind::Naive => "Naive",
            OutboundKind::TrustTunnel => "TrustTunnel",
            OutboundKind::EasyTier => "EasyTier",
        }
    }

    pub fn is_direct(self) -> bool {
        matches!(self, OutboundKind::Direct | OutboundKind::Compatible)
    }

    /// A DNS upstream gives a locally resolving outbound an IP to avoid a lookup through itself.
    /// This covers mihomo's `IsL3Protocol` and SOCKS4 without the SOCKS4a hostname extension.
    pub fn is_l3(self) -> bool {
        match self {
            OutboundKind::Direct
            | OutboundKind::Compatible
            | OutboundKind::Socks4
            | OutboundKind::WireGuard
            | OutboundKind::Masque
            | OutboundKind::OpenVpn
            | OutboundKind::Tailscale
            | OutboundKind::EasyTier => true,
            OutboundKind::Reject
            | OutboundKind::RejectDrop
            | OutboundKind::Pass
            | OutboundKind::PassRule
            | OutboundKind::Dns
            | OutboundKind::Rematch
            | OutboundKind::Shadowsocks
            | OutboundKind::ShadowsocksR
            | OutboundKind::Snell
            | OutboundKind::Socks4a
            | OutboundKind::Socks5
            | OutboundKind::GostRelay
            | OutboundKind::Http
            | OutboundKind::Vmess
            | OutboundKind::Vless
            | OutboundKind::Trojan
            | OutboundKind::Hysteria
            | OutboundKind::Hysteria2
            | OutboundKind::Tuic
            | OutboundKind::Ssh
            | OutboundKind::Mieru
            | OutboundKind::AnyTls
            | OutboundKind::ShadowQuic
            | OutboundKind::Naive
            | OutboundKind::TrustTunnel => false,
        }
    }
}
