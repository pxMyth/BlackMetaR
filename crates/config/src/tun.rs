use std::fmt::Display;
use std::ops::RangeInclusive;

use serde_json::Value;

use crate::Map;
use crate::error::{ConfigError, Result};
use crate::keys::{self, Tier};
use crate::lenient::{Fields, MihomoType, parse_int_base0};
use crate::net::{IpCidr, parse_cidr};
use crate::raw::{RawConfig, asks_for_something};
use crate::report::{Cause, IGNORED, Kind, LoadReport, Notice, Platform};
use crate::shape::{Deferred, Judge};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunConfig {
    pub enable: bool,
    pub device: String,
    pub auto_route: bool,
    pub auto_detect_interface: bool,
    pub dns_hijack: Vec<String>,
    /// `None` uses the default address; an explicit empty list disables the TUN's IPv6 address.
    pub inet6_address: Option<Vec<IpCidr>>,
    pub route_address: Vec<IpCidr>,
    pub route_exclude_address: Vec<IpCidr>,
    pub strict_route: bool,
    pub mtu: u32,
    pub congestion_controller: String,
    pub udp_timeout: i64,
    pub disable_icmp_forwarding: bool,
    /// `None` when the profile does not say.
    pub gso: Option<bool>,
    pub include_interface: Vec<String>,
    pub exclude_interface: Vec<String>,
    pub include_mac_address: Vec<[u8; 6]>,
    pub exclude_mac_address: Vec<[u8; 6]>,
    pub include_uid: Vec<u32>,
    pub include_uid_range: Vec<(u32, u32)>,
    pub exclude_uid: Vec<u32>,
    pub exclude_uid_range: Vec<(u32, u32)>,
    pub exclude_src_port: Vec<u16>,
    pub exclude_src_port_range: Vec<(u16, u16)>,
    pub exclude_dst_port: Vec<u16>,
    pub exclude_dst_port_range: Vec<(u16, u16)>,
    pub auto_redirect: bool,
    /// Zero marks and a zero rule index ask for the defaults.
    pub auto_redirect_input_mark: u32,
    pub auto_redirect_output_mark: u32,
    pub auto_redirect_iproute2_fallback_rule_index: u32,
    /// Names of `ipcidr` rule providers.
    pub route_address_set: Vec<String>,
    pub route_exclude_address_set: Vec<String>,
}

const MAC_KEYS: [&str; 2] = ["include-mac-address", "exclude-mac-address"];

#[derive(Default)]
struct MacList {
    addresses: Vec<[u8; 6]>,
    has_long: bool,
}

// Go's net.ParseMAC accepts pairs, dotted groups of four and unbroken hex.
fn mac_bytes(text: &str) -> Option<Vec<u8>> {
    if !(12..=59).contains(&text.len()) {
        return None;
    }
    let bytes = text.as_bytes();
    let (width, separator) = match bytes.get(2) {
        Some(&separator @ (b':' | b'-')) => (2, separator),
        _ if bytes.get(4) == Some(&b'.') => (4, b'.'),
        _ => {
            return hex::decode(text)
                .ok()
                .filter(|v| matches!(v.len(), 6 | 8 | 20));
        }
    };
    let mut digits = Vec::new();
    for part in bytes.split(|b| *b == separator) {
        if part.len() != width {
            return None;
        }
        digits.extend_from_slice(part);
    }
    hex::decode(digits)
        .ok()
        .filter(|v| matches!(v.len(), 6 | 8 | 20))
}

fn mac_list(map: &Map, key: &str) -> Result<MacList> {
    let mut list = MacList::default();
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(list);
    };
    let values = value
        .as_array()
        .ok_or_else(|| ConfigError::new(format!("tun.{key} must be a list of MAC addresses")))?;
    for (index, value) in values.iter().enumerate() {
        let bytes = value.as_str().and_then(mac_bytes).ok_or_else(|| {
            ConfigError::new(format!("invalid MAC address at tun.{key}[{index}]"))
        })?;
        if let Ok(address) = bytes.try_into() {
            list.addresses.push(address);
        } else {
            list.has_long = true;
        }
    }
    list.addresses.sort_unstable();
    list.addresses.dedup();
    Ok(list)
}

const SET_KEYS: [&str; 2] = ["route-address-set", "route-exclude-address-set"];
const NUMBER_KEYS: [&str; 3] = [
    "auto-redirect-input-mark",
    "auto-redirect-output-mark",
    "auto-redirect-iproute2-fallback-rule-index",
];

/// The `auto-redirect` keys as decoded. Whether an unusable one refuses the profile depends on
/// the platform that applies it, so none does on read.
#[derive(Clone, Debug)]
struct RedirectFields {
    numbers: [Deferred<u32>; 3],
    sets: [Deferred<Vec<String>>; 2],
}

/// The `auto-redirect` keys as loaded: the values, and the keys whose value is unusable.
struct RedirectKeys {
    numbers: [u32; 3],
    sets: [Vec<String>; 2],
    unusable: Vec<&'static str>,
}

fn set_names(map: &Map, key: &str) -> Result<Vec<String>> {
    let Some(value) = map.get(key).filter(|value| !value.is_null()) else {
        return Ok(Vec::new());
    };
    let text = |value: &Value| value.as_str().map(str::to_owned);
    value
        .as_array()
        .and_then(|values| values.iter().map(text).collect())
        .ok_or_else(|| {
            ConfigError::new(format!(
                "cannot parse 'tun.{key}' as a list of rule provider names"
            ))
        })
}

impl RedirectFields {
    fn decode(map: &Map, f: &mut Fields<'_>) -> Self {
        RedirectFields {
            numbers: NUMBER_KEYS.map(|key| f.u32(key)),
            sets: SET_KEYS.map(|key| set_names(map, key)),
        }
    }

    /// Where `auto-redirect` does not run, a bad value only leaves its key unset.
    fn build(self, runs: bool) -> Result<RedirectKeys> {
        let mut unusable = Vec::new();
        let mut keys = RedirectKeys {
            numbers: [0; 3],
            sets: Default::default(),
            unusable: Vec::new(),
        };
        for ((slot, value), key) in keys.numbers.iter_mut().zip(self.numbers).zip(NUMBER_KEYS) {
            *slot = usable(value, key, runs, &mut unusable)?;
        }
        for ((slot, value), key) in keys.sets.iter_mut().zip(self.sets).zip(SET_KEYS) {
            *slot = usable(value, key, runs, &mut unusable)?;
        }
        keys.unusable = unusable;
        Ok(keys)
    }
}

fn usable<T: Default>(
    value: Result<T>,
    key: &'static str,
    runs: bool,
    unusable: &mut Vec<&'static str>,
) -> Result<T> {
    match value {
        Err(_) if !runs => {
            unusable.push(key);
            Ok(T::default())
        }
        value => value,
    }
}

fn cidrs(f: &mut Fields<'_>, key: &str) -> Result<Vec<IpCidr>> {
    f.strings(key)?
        .iter()
        .enumerate()
        .map(|(index, text)| {
            parse_cidr(text).map_err(|err| err.prefixed(&format!("tun.{key}[{index}]: ")))
        })
        .collect()
}

/// mihomo still appends the old per-family keys to the merged lists (`listener/sing_tun/server.go`).
fn routes(judge: &mut Judge<'_>, f: &mut Fields<'_>, keys: [&str; 3]) -> Result<Vec<IpCidr>> {
    let mut out = Vec::new();
    for key in keys {
        out.extend(judge.read(f, key, MihomoType::Prefixes, cidrs)?);
    }
    Ok(out)
}

fn ints<T: TryFrom<i128>>(
    judge: &mut Judge<'_>,
    f: &mut Fields<'_>,
    key: &str,
    max: i128,
) -> Result<Vec<T>> {
    let read = |f: &mut Fields<'_>, key: &str| f.ints(key, 0, max);
    Ok(narrow(judge.read(
        f,
        key,
        MihomoType::Ints(0, max),
        read,
    )?))
}

fn narrow<T: TryFrom<i128>>(values: Vec<i128>) -> Vec<T> {
    values
        .into_iter()
        .filter_map(|n| T::try_from(n).ok())
        .collect()
}

fn range_bound<T: TryFrom<i128>>(text: &str) -> Option<T> {
    if !text.as_bytes().first().is_some_and(u8::is_ascii_digit) || text.contains(['+', '-']) {
        return None;
    }
    // Go's base-0 syntax also allows an underscore directly after the radix prefix.
    let normalized;
    let text = match text.as_bytes() {
        [b'0', b'_', _, ..] | [b'0', b'x' | b'X' | b'o' | b'O' | b'b' | b'B', b'_', _, ..] => {
            normalized = text.replacen('_', "", 1);
            normalized.as_str()
        }
        _ => text,
    };
    T::try_from(parse_int_base0(text)?).ok()
}

// Device-mode redirect and its fallback still use Linux policy rules.
const UID_BOUNDS: RangeInclusive<u32> = 0..=u32::MAX - 1;
const PORT_BOUNDS: RangeInclusive<u16> = 1..=u16::MAX - 1;

fn id_ranges<T: TryFrom<i128> + Ord + Display>(
    value: &Value,
    key: &str,
    supported: RangeInclusive<T>,
) -> Result<Vec<(T, T)>> {
    let values = value
        .as_array()
        .ok_or_else(|| ConfigError::new(format!("tun.{key} must be a list of start:end ranges")))?;
    values
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let path = format!("tun.{key}[{index}]");
            let (start, end) = item
                .as_str()
                .and_then(|text| text.split_once(':'))
                .ok_or_else(|| ConfigError::new(format!("{path} must be a start:end range")))?;
            let min = supported.start();
            let max = supported.end();
            let parse = |bound, name| {
                range_bound::<T>(bound)
                    .filter(|n| supported.contains(n))
                    .ok_or_else(|| {
                        ConfigError::new(format!(
                            "{path}: invalid range {name} {bound:?}, expected {min}..={max}"
                        ))
                    })
            };
            let (start, end) = (parse(start, "start")?, parse(end, "end")?);
            if start > end {
                return Err(ConfigError::new(format!("{path}: range start exceeds end")));
            }
            Ok((start, end))
        })
        .collect()
}

fn range_filter<T: TryFrom<i128> + Ord + Display>(
    map: &Map,
    key: &str,
    platform: Platform,
    auto_route: bool,
    supported: RangeInclusive<T>,
    report: &mut LoadReport,
) -> Result<Vec<(T, T)>> {
    let Some(value) = map.get(key).filter(|value| !value.is_null()) else {
        return Ok(Vec::new());
    };
    let ranges = match id_ranges(value, key, supported) {
        Ok(ranges) => ranges,
        Err(err) if platform == Platform::Linux => return Err(err),
        Err(err) => {
            report.add(Notice::ignored_key(
                Kind::Warn(Cause::TunInvalid),
                format!("tun.{key}"),
                &format!("{err}; this filter is only applied by Linux TUN auto-route"),
            ));
            return Ok(Vec::new());
        }
    };
    if !ranges.is_empty() && (platform != Platform::Linux || !auto_route) {
        report.add(Notice::ignored_key(
            Kind::Info("unsupported_key"),
            format!("tun.{key}"),
            if platform != Platform::Linux {
                "filter is only applied by Linux TUN auto-route"
            } else {
                "filter is inactive because tun.auto-route is disabled"
            },
        ));
    }
    Ok(if platform == Platform::Linux {
        ranges
    } else {
        Vec::new()
    })
}

const INET6_ADDRESS: &str = "inet6-address";
const INET6_PATH: &str = "tun.inet6-address";

fn inet6_addresses(value: &Value) -> Result<Vec<IpCidr>> {
    if value.is_null() {
        return Ok(Vec::new());
    }
    let values = value
        .as_array()
        .ok_or_else(|| ConfigError::new(format!("{INET6_PATH} must be a list of IPv6 prefixes")))?;
    values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            value
                .as_str()
                .and_then(IpCidr::parse)
                .filter(|prefix| !prefix.is_ipv4())
                .ok_or_else(|| {
                    ConfigError::new(format!("{INET6_PATH}[{index}] must be an IPv6 prefix"))
                })
        })
        .collect()
}

pub(crate) fn load(
    raw: &RawConfig,
    fields: TunFields,
    platform: Platform,
    report: &mut LoadReport,
) -> Result<TunConfig> {
    let (tun, unusable) = fields.build(raw.tun(), platform, report)?;
    if tun
        .inet6_address
        .as_ref()
        .is_some_and(|list| !list.is_empty())
        && Fields::new(raw.general(), "", false).opt_bool("ipv6")? == Some(false)
    {
        report.add(Notice::ignored_key(
            Kind::Info("unsupported_key"),
            INET6_PATH,
            "address list is inactive because ipv6 is disabled",
        ));
    }
    for key in &unusable {
        let (kind, text) = invalid();
        report.add(Notice::ignored_key(kind, format!("tun.{key}"), text));
    }
    for (key, value) in raw.tun() {
        if !asks_for_something(value) {
            continue;
        }
        if keys::TUN.of(key) == Some(Tier::T2)
            || (MAC_KEYS.contains(&key.as_str()) && !tun.filters_mac(platform))
        {
            report.add(ignored(key, value, &tun));
        } else if let Some(notice) =
            redirect_key(key, value, &tun, unusable.contains(&key.as_str()))
        {
            report.add(notice);
        }
    }
    Ok(tun)
}

fn invalid() -> (Kind, &'static str) {
    (
        Kind::Warn(Cause::TunInvalid),
        "mihomo rejects this value and this core ignores it",
    )
}

fn redirect_key(key: &str, value: &Value, tun: &TunConfig, unusable: bool) -> Option<Notice> {
    let (kind, text) = match key {
        "auto-redirect" if !value.is_boolean() => invalid(),
        key if SET_KEYS.contains(&key) && !unusable => {
            if tun.auto_route && tun.auto_redirect {
                return None;
            }
            (Kind::Info("unsupported_key"), IGNORED)
        }
        _ => return None,
    };
    Some(Notice::ignored_key(kind, format!("tun.{key}"), text))
}

/// mihomo decodes the lists before it decides whether to apply them.
fn ignored(key: &str, value: &Value, tun: &TunConfig) -> Notice {
    let info = Kind::Info("unsupported_key");
    let address = (Kind::Warn(Cause::TunAddress), IGNORED);
    let capture = (Kind::Warn(Cause::TunCapture), IGNORED);
    let list = |valid: fn(&Value) -> bool| value.as_array().is_some_and(|v| v.iter().all(valid));
    let (kind, text) = match key {
        // These move what the TUN captures too, but there the host picks the apps.
        "include-package" | "exclude-package" | "include-android-user" => (
            info,
            "key is not supported by this core and is ignored, so the TUN captures other apps than the profile says; an app that embeds the core picks the apps itself",
        ),
        "loopback-address" => address,
        "include-mac-address" | "exclude-mac-address" => {
            if list(Value::is_string) {
                capture
            } else {
                invalid()
            }
        }
        // mihomo then leaves the system's resolver alone (sing-tun `tun.go` `DNSModeOrDefault`);
        // this core takes it over whenever `auto-route` is on.
        "dns-mode" if tun.auto_route && value.as_str() == Some("disabled") => {
            (Kind::Warn(Cause::TunDnsMode), IGNORED)
        }
        _ => (info, IGNORED),
    };
    Notice::ignored_key(kind, format!("tun.{key}"), text)
}

impl TunConfig {
    fn filters_mac(&self, platform: Platform) -> bool {
        self.enable && self.auto_route && self.auto_redirect && platform == Platform::Linux
    }

    pub fn from_map(map: &Map) -> Result<TunConfig> {
        Ok(Self::decode(map, Platform::TARGET)?.0)
    }

    fn decode(map: &Map, platform: Platform) -> Result<(TunConfig, Vec<&'static str>)> {
        let fields = TunFields::decode(map, true).map_err(|err| err.within("tun"))?;
        fields.build(map, platform, &mut LoadReport::default())
    }
}

#[derive(Clone, Debug)]
pub(crate) struct TunFields {
    redirect: RedirectFields,
    rest: TunConfig,
    deferred: Option<ConfigError>,
}

impl TunFields {
    pub fn decode(map: &Map, as_written: bool) -> Result<TunFields> {
        let mut f = Fields::new(map, "tun", false);
        let mut judge = Judge::new("tun", map, as_written);
        let plain = MihomoType::Plain;
        let int64 = MihomoType::INT;
        let rest = TunConfig {
            enable: judge.read(&mut f, "enable", plain, Fields::boolean)?,
            device: judge.read(&mut f, "device", plain, Fields::string)?,
            auto_route: judge.read(&mut f, "auto-route", plain, Fields::boolean)?,
            auto_detect_interface: judge.read(
                &mut f,
                "auto-detect-interface",
                plain,
                Fields::boolean,
            )?,
            dns_hijack: judge.read(&mut f, "dns-hijack", plain, Fields::strings)?,
            route_address: routes(
                &mut judge,
                &mut f,
                [
                    "route-address",
                    "inet4-route-address",
                    "inet6-route-address",
                ],
            )?,
            route_exclude_address: routes(
                &mut judge,
                &mut f,
                [
                    "route-exclude-address",
                    "inet4-route-exclude-address",
                    "inet6-route-exclude-address",
                ],
            )?,
            strict_route: judge.read(&mut f, "strict-route", plain, Fields::boolean)?,
            mtu: judge.read(&mut f, "mtu", MihomoType::UINT32, Fields::u32)?,
            congestion_controller: judge.read(
                &mut f,
                "congestion-controller",
                plain,
                Fields::string,
            )?,
            udp_timeout: judge.read(&mut f, "udp-timeout", int64, Fields::i64)?,
            disable_icmp_forwarding: judge.read(
                &mut f,
                "disable-icmp-forwarding",
                plain,
                Fields::boolean,
            )?,
            gso: judge.read(&mut f, "gso", plain, Fields::opt_bool)?,
            include_interface: judge.read(&mut f, "include-interface", plain, Fields::strings)?,
            exclude_interface: judge.read(&mut f, "exclude-interface", plain, Fields::strings)?,
            include_uid: ints(&mut judge, &mut f, "include-uid", u32::MAX.into())?,
            exclude_uid: ints(&mut judge, &mut f, "exclude-uid", u32::MAX.into())?,
            exclude_src_port: ints(&mut judge, &mut f, "exclude-src-port", u16::MAX.into())?,
            exclude_dst_port: ints(&mut judge, &mut f, "exclude-dst-port", u16::MAX.into())?,
            auto_redirect: map.get("auto-redirect") == Some(&Value::Bool(true)),
            ..TunConfig::default()
        };
        Ok(TunFields {
            redirect: RedirectFields::decode(map, &mut f),
            rest,
            deferred: judge.finish(),
        })
    }

    fn build(
        self,
        map: &Map,
        platform: Platform,
        report: &mut LoadReport,
    ) -> Result<(TunConfig, Vec<&'static str>)> {
        let within = |err: ConfigError| err.within("tun");
        if let Some(err) = self.deferred {
            return Err(within(err));
        }
        let runs = self.rest.enable && self.rest.auto_redirect && platform == Platform::Linux;
        let redirect = self.redirect.build(runs).map_err(within)?;
        let [input_mark, output_mark, fallback_rule_index] = redirect.numbers;
        let [route_address_set, route_exclude_address_set] = redirect.sets;
        let mut tun = TunConfig {
            auto_redirect_input_mark: input_mark,
            auto_redirect_output_mark: output_mark,
            auto_redirect_iproute2_fallback_rule_index: fallback_rule_index,
            route_address_set,
            route_exclude_address_set,
            ..self.rest
        };
        for (key, slot) in [
            ("include-uid-range", &mut tun.include_uid_range),
            ("exclude-uid-range", &mut tun.exclude_uid_range),
        ] {
            *slot = range_filter(map, key, platform, tun.auto_route, UID_BOUNDS, report)?;
        }
        for (key, slot) in [
            ("exclude-src-port-range", &mut tun.exclude_src_port_range),
            ("exclude-dst-port-range", &mut tun.exclude_dst_port_range),
        ] {
            *slot = range_filter(map, key, platform, tun.auto_route, PORT_BOUNDS, report)?;
        }
        if let Some(value) = map.get(INET6_ADDRESS) {
            if platform.host_owns_tun() {
                report.add(Notice::ignored_key(
                    Kind::Info("unsupported_key"),
                    INET6_PATH,
                    "the host VPN service configures the TUN's addresses",
                ));
            } else {
                tun.inet6_address = Some(inet6_addresses(value)?);
            }
        }
        if tun.filters_mac(platform) {
            for (key, slot) in MAC_KEYS
                .into_iter()
                .zip([&mut tun.include_mac_address, &mut tun.exclude_mac_address])
            {
                let list = mac_list(map, key).map_err(within)?;
                if list.has_long {
                    let message = if key == "include-mac-address" && list.addresses.is_empty() {
                        "8- and 20-byte addresses are ignored, so capture is wider than configured"
                    } else {
                        "8- and 20-byte addresses are ignored because Ethernet addresses have six bytes"
                    };
                    report.warn(Cause::TunCapture, format!("tun.{key}"), message);
                }
                *slot = list.addresses;
            }
        }
        Ok((tun, redirect.unusable))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::tun_defaults;
    use serde_json::json;

    #[test]
    fn the_defaults_route_and_hijack_dns() {
        let tun = TunConfig::from_map(&tun_defaults()).unwrap();
        assert!(!tun.enable && tun.auto_route && tun.auto_detect_interface);
        assert_eq!(tun.dns_hijack, ["0.0.0.0:53"]);
    }

    #[test]
    fn route_lists_are_validated() {
        let mut map = tun_defaults();
        map.insert("route-address".into(), json!(["10.0.0.0/8", "::/0"]));
        map.insert("exclude-dst-port".into(), json!([53, "853"]));
        map.insert("mtu".into(), json!(1500));
        let tun = TunConfig::from_map(&map).unwrap();
        assert_eq!(tun.route_address.len(), 2);
        assert_eq!(tun.exclude_dst_port, [53, 853]);
        assert_eq!(tun.mtu, 1500);
        map.insert("route-address".into(), json!(["10.0.0.0"]));
        assert!(TunConfig::from_map(&map).is_err());
    }

    #[test]
    fn linux_filters_validate_every_bound_without_truncating_or_swapping() {
        let mut map = tun_defaults();
        map.insert(
            "include-uid-range".into(),
            json!(["0x_3e8:0b_10000000000", "02000:1_025"]),
        );
        map.insert("exclude-dst-port-range".into(), json!(["1:65534"]));
        let (tun, _) = TunConfig::decode(&map, Platform::Linux).unwrap();
        assert_eq!(tun.include_uid_range, [(1000, 1024), (1024, 1025)]);
        assert_eq!(tun.exclude_dst_port_range, [(1, 65534)]);

        for (key, value) in [
            ("include-uid-range", json!(["1:2", "4:3"])),
            ("include-uid-range", json!(["1:4294967295"])),
            ("exclude-uid-range", json!(["-1:2"])),
            ("exclude-uid-range", json!(["3:"])),
            ("exclude-src-port-range", json!(["1:65536"])),
            ("exclude-src-port-range", json!(["1:65535"])),
            ("exclude-dst-port-range", json!(["0:10"])),
            ("exclude-dst-port-range", json!(["1-2"])),
            ("exclude-dst-port-range", json!(["1:+2"])),
            ("exclude-dst-port-range", json!([true])),
        ] {
            let mut map = tun_defaults();
            map.insert(key.into(), value);
            let err = TunConfig::decode(&map, Platform::Linux).unwrap_err();
            assert!(err.message().starts_with(&format!("tun.{key}[")), "{err}");
        }
    }

    #[test]
    fn ipv6_address_lists_preserve_explicit_empty_and_reject_other_families() {
        let mut map = tun_defaults();
        assert!(
            TunConfig::decode(&map, Platform::Linux)
                .unwrap()
                .0
                .inet6_address
                .is_none()
        );
        for empty in [Value::Null, json!([])] {
            map.insert(INET6_ADDRESS.into(), empty);
            let (tun, _) = TunConfig::decode(&map, Platform::Linux).unwrap();
            assert_eq!(tun.inet6_address, Some(Vec::new()));
        }
        for invalid in [json!({}), json!(["10.0.0.1/24"]), json!(["fd00::1/129"])] {
            map.insert(INET6_ADDRESS.into(), invalid);
            let err = TunConfig::decode(&map, Platform::Linux).unwrap_err();
            assert!(err.message().starts_with(INET6_PATH), "{err}");
        }
    }

    #[test]
    fn a_bad_redirect_number_fails_the_load_only_where_auto_redirect_runs() {
        let keys = [
            "auto-redirect-input-mark",
            "auto-redirect-output-mark",
            "auto-redirect-iproute2-fallback-rule-index",
        ];
        for key in keys {
            for bad in [
                json!(-1),
                json!(1_u64 << 32),
                json!({"mark": 1}),
                json!([1]),
            ] {
                for platform in Platform::ALL {
                    for (enable, redirect) in
                        [(false, false), (false, true), (true, false), (true, true)]
                    {
                        let mut map = tun_defaults();
                        map.insert("enable".into(), json!(enable));
                        map.insert("auto-redirect".into(), json!(redirect));
                        map.insert(key.into(), bad.clone());
                        let decoded = TunConfig::decode(&map, platform);
                        if enable && redirect && platform == Platform::Linux {
                            assert!(decoded.is_err(), "{key}: {bad}");
                        } else {
                            let (tun, unusable) = decoded.unwrap();
                            assert_eq!(unusable, [key], "{key}: {bad}");
                            assert_eq!(tun.auto_redirect_input_mark, 0);
                            assert_eq!(tun.auto_redirect_output_mark, 0);
                            assert_eq!(tun.auto_redirect_iproute2_fallback_rule_index, 0);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_route_set_that_is_no_list_of_names_fails_the_load_only_where_auto_redirect_runs() {
        for key in SET_KEYS {
            for bad in [json!("cn"), json!(["cn", {"name": "other"}]), json!(7)] {
                for platform in Platform::ALL {
                    for (enable, redirect) in
                        [(false, false), (false, true), (true, false), (true, true)]
                    {
                        let mut map = tun_defaults();
                        map.insert("enable".into(), json!(enable));
                        map.insert("auto-redirect".into(), json!(redirect));
                        map.insert(key.into(), bad.clone());
                        let decoded = TunConfig::decode(&map, platform);
                        if enable && redirect && platform == Platform::Linux {
                            let err = decoded.unwrap_err().to_string();
                            assert!(err.contains(key), "{key}: {bad}: {err}");
                        } else {
                            let (tun, unusable) = decoded.unwrap();
                            assert_eq!(unusable, [key], "{key}: {bad}");
                            assert!(tun.route_address_set.is_empty());
                            assert!(tun.route_exclude_address_set.is_empty());
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_old_per_family_route_keys_add_to_the_merged_lists() {
        let mut map = tun_defaults();
        map.insert("route-address".into(), json!(["10.0.0.0/8"]));
        map.insert("inet4-route-address".into(), json!(["0.0.0.0/1"]));
        map.insert("inet6-route-address".into(), json!(["::/1"]));
        map.insert(
            "inet4-route-exclude-address".into(),
            json!(["192.168.0.0/16"]),
        );
        let tun = TunConfig::from_map(&map).unwrap();
        let text = |list: &[IpCidr]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(
            text(&tun.route_address),
            ["10.0.0.0/8", "0.0.0.0/1", "::/1"]
        );
        assert_eq!(text(&tun.route_exclude_address), ["192.168.0.0/16"]);
    }
}
