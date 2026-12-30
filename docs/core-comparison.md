# BlackMetaR 与 Mihomo、sing-box 的功能和协议对比

对比基线：BlackMetaR（派生自 Concord）、[Mihomo v1.19.36](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36) 和 [sing-box v1.14.12](https://github.com/SagerNet/sing-box/releases/tag/v1.14.12)。结论来自固定版本源码与文档的静态对照，没有做三方互通实测；上游已注册的能力不一定包含在每个平台的发布包中。

**结论：** BlackMetaR 已覆盖主流代理协议。对 FlClash 换核影响最大的不是协议总数，而是哪些现有节点会被跳过、哪些配置会改变 DNS 或 TUN 行为。对独立网关和代理服务端，差距主要在组网端点、服务端角色和证书自动化。

## 相对 Mihomo 的缺口

| 类别 | BlackMetaR 缺少或不完全兼容 | 实际影响 |
| --- | --- | --- |
| 代理协议 | 缺 **ZeroTier 出站、Sudoku 入站和出站**。Mihomo v1.19.36 已包含 Sudoku v2。见 [Mihomo 出站注册](https://github.com/MetaCubeX/mihomo/blob/v1.19.36/adapter/parser.go)、[入站注册](https://github.com/MetaCubeX/mihomo/blob/v1.19.36/listener/parse.go)和 [BlackMetaR 出站分级](../crates/config/src/proxy/parse.rs#L36)。 | 使用对应协议的节点或监听器会被跳过并告警。 |
| 传输和插件 | 缺 **mKCP**（`kcp` 是别名）、**Mekya、Restls、TLSMirror、Shadowsocks 的 kcptun 插件**。见 [Mihomo VMess](https://github.com/MetaCubeX/mihomo/blob/v1.19.36/adapter/outbound/vmess.go)、[Mihomo Shadowsocks](https://github.com/MetaCubeX/mihomo/blob/v1.19.36/adapter/outbound/shadowsocks.go)和 [BlackMetaR 不支持项](compatibility.md#not-supported)。 | 即使基础协议已经支持，依赖这些传输、插件或安全层的节点也可能无法使用。 |
| 订阅和规则数据 | `override.override-expr` 已扩充正则、数组整理及复合更新，仍不是完整 yq；`path-in-bundle` 可以从 `BundleMRS.7z` 读取本地文件的备用规则；GeoIP 只读 MMDB。见 [覆写兼容性说明](compatibility.md#partial-support)。 | 使用未支持表达式的 provider 仍会告警并置空；使用自定义 `GeoIP.dat` 的规则需要迁移。 |
| DNS | `dhcp://<interface>` 支持 Windows 和 Linux systemd-networkd 的活动 IPv4 租约，无租约时该上游不可用，不代用系统 DNS。`ts://` / `tailscale://` 可以显式查询已连接的单个 `mesh.tailscale` 节点；设备级 split DNS 是另一路径。 | 多网卡和自定义 tailnet 上游仍需核对平台与配置。 |
| TUN 和路由 | Linux `auto-route` 支持 UID、源端口和目的端口范围；桌面支持 IPv6 开启时的 `inet6-address`。仍不支持切换 `tun.stack`、Android 包名／用户筛选和 `loopback-address`。 | UID 仅匹配本机流量；Android 的应用接管范围仍由宿主控制。 |
| 控制面 | 独立运行支持 HTTPS 控制器、Unix Socket、Windows 命名管道和需认证的 DoH 路径。内置 UI 下载仍未实现；`restart`、`upgrade` 等返回 501。 | 嵌入模式仍由宿主管理控制器，不因配置打开额外监听。 |

确认为**部分支持**的例子包括：VMess 入站只接受 AEAD，不接受旧 `alterId > 0` 客户端；Hysteria v1 出站不支持 FakeTCP；ShadowQUIC 不服务 QUIC v2；TrustTunnel 入站支持 HTTP/1.1 CONNECT，但仍不支持 ICMP。详见 [BlackMetaR 协议限制](compatibility.md#partial-support)。

## 相对 sing-box 的缺口

| 类别 | BlackMetaR 缺少或不完全兼容 | 参照 |
| --- | --- | --- |
| 入站和出站 | 缺 **原生 Tor 出站、`cloudflared` 入站**。已有 Hysteria v1 入站和出站、SOCKS4/4a 双向和固定目标 `tunnel`；后者用途与 sing-box 的 `direct` 入站相近，配置不同。 | [sing-box 注册表](https://github.com/SagerNet/sing-box/blob/v1.14.12/include/registry.go) · [BlackMetaR SOCKS4/4a](../crates/proxy/src/socks4.rs) |
| 传输和封装 | VMess、VLESS、Trojan 的 V2Ray 原生 QUIC 支持入站和出站；入站不能同一监听同时配置 TCP，且不支持 ECH 或额外传输封装。ShadowTLS 已有，但作为协议外层或插件，不是独立入站和出站。 | [sing-box 传输文档](https://github.com/SagerNet/sing-box/blob/v1.14.12/docs/configuration/shared/v2ray-transport.md) |
| 组网端点 | 缺 **OpenConnect 端点、OpenVPN 服务端、通用 L3 `bridge` 出站**。已有 WireGuard 出站、OpenVPN 客户端和 Tailscale，但 `mesh.tailscale` 每个配置只加入一个 tailnet，不能发布子网路由或充当出口节点；入站仅转发显式开放的端口。 | [sing-box 端点](https://github.com/SagerNet/sing-box/blob/v1.14.12/docs/configuration/endpoint/index.md) · [BlackMetaR Tailscale 限制](compatibility.md#partial-support) |
| 独立服务和证书 | 没有内置 **DERP、SSM API、USB/IP** 等独立服务，也没有 ACME、Tailscale、Cloudflare Origin CA 证书提供者。服务端证书需由外部签发和续期。 | [sing-box 注册表](https://github.com/SagerNet/sing-box/blob/v1.14.12/include/registry.go) · [证书提供者](https://github.com/SagerNet/sing-box/tree/v1.14.12/docs/configuration/shared/certificate-provider) |
| DNS 和路由 | 仍缺 `evaluate`、`match_response`、`respond`、`race` 这套 DNS 应答规则，不直接导入 sing-box JSON。`.srs` 支持精确／后缀域名和目的 IP CIDR 子集，其他条件会拒绝。新增 DNS、STUN、NTP、BitTorrent 嗅探，可启用后用 `PROTOCOL` 分流，不修改目的地址。 | [sing-box DNS 动作](https://github.com/SagerNet/sing-box/blob/v1.14.12/docs/configuration/dns/rule_action.md) · [BlackMetaR 配置样例](config.yaml) |

## 不应算作缺失的能力

- **NaiveProxy**：BlackMetaR 已有入站和出站。Mihomo `v1.19.36` 也已加入双向 NaiveProxy，因此不再是相对 Mihomo 的独有能力。
- **Tailscale**：BlackMetaR 已实现设备级 `mesh.tailscale`；差的是上游配置入口及部分路由、入站和服务端角色，不是整个协议未实现。
- **NetBird**：见 [sing-box `v1.15.0-beta.7`](https://github.com/SagerNet/sing-box/releases/tag/v1.15.0-beta.7)，不计入稳定版缺口。已从 Mihomo 移除的旧 `relay` 代理组也不计入；它不是 `gost-relay` 出站。
- **HTTPS MITM 和模块**：BlackMetaR 提供 HTTPS 拦截、重写、QuickJS 和 Surge／Loon／Quantumult X／Stash 模块支持，是相对 Mihomo 的差异化能力；不代表支持每种模块指令或 HTTP/3 解密。

## 建议优先级

1. **FlClash 换核优先：**先处理 `override-expr`、按网卡解析的 DHCP DNS 以及会扩大捕获范围的 TUN 筛选差异。用有代表性的订阅和网关配置验证节点保留、DNS 选择和接管范围。
2. **按实际节点覆盖率补协议：**用 `blackmetar -t` 的告警统计 Sudoku v2、mKCP、Restls 等各自导致多少节点无法使用，再决定先做哪项；不要把所有缺失类型按同一优先级排队。
3. **独立网关和服务端单独排序：**证书自动化、DNS 应答规则优先于低使用率的协议；ZeroTier、OpenConnect、OpenVPN 服务端、DERP 等按实际部署需求立项。
