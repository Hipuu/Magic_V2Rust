//! Pure logic of `NetInfo.java`: choosing the underlying physical network,
//! filtering DNS servers and local addresses, the interface skip rule and the
//! network signature.
//!
//! The Java class reads `ConnectivityManager` (`getActiveNetwork`,
//! `getAllNetworks`, `NetworkCapabilities`, `LinkProperties`) and
//! `NetworkInterface`; those enumerations stay in Android glue, while the
//! filtering/merging rules live here. `NetInfo.isV4` is represented by
//! [`AddrKind`].

use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::OnceLock;

/// `NetInfo.skipIface` filter, same as `LOCAL_ADDR_SKIP_IFACE_RE` in main.js.
pub const SKIP_IFACE_RE: &str = r"(?i)^(lo|xraytun\d*|tun\d*)$";

fn skip_iface_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(SKIP_IFACE_RE).expect("valid SKIP_IFACE_RE"))
}

/// `NetInfo.isPhysical`: not the VPN and has `NET_CAPABILITY_INTERNET`.
pub fn is_physical(caps_present: bool, transport_vpn: bool, capability_internet: bool) -> bool {
    caps_present && !transport_vpn && capability_internet
}

/// `NetInfo.systemDnsServers` network pick: the active network when it is
/// physical, else the first physical network of `getAllNetworks()`, else
/// `None`.
pub fn pick_physical_network(
    networks: &[(bool /* physical */, bool /* active */)],
) -> Option<usize> {
    if let Some(i) = networks.iter().position(|&(phys, active)| phys && active) {
        return Some(i);
    }
    networks.iter().position(|&(phys, _)| phys)
}

/// One DNS server address as reported by `InetAddress` flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsServer {
    pub host_address: String,
    pub is_any_local: bool,
    pub is_loopback: bool,
    pub is_v6: bool,
    pub is_link_local: bool,
}

/// `NetInfo.systemDnsServers` filter (order kept, duplicates dropped): drops
/// wildcard, loopback and IPv6 link-local servers, strips the scope id
/// (`%wlan0`) and drops empty/`0.0.0.0`/`::`.
pub fn filter_dns_servers(servers: &[DnsServer]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for a in servers {
        if a.is_any_local || a.is_loopback {
            continue;
        }
        if a.is_v6 && a.is_link_local {
            continue;
        }
        let host = strip_scope(&a.host_address);
        if host.is_empty() || host == "0.0.0.0" || host == "::" {
            continue;
        }
        if seen.insert(host.to_string()) {
            out.push(host.to_string());
        }
    }
    out
}

fn strip_scope(host: &str) -> &str {
    match host.find('%') {
        Some(i) => &host[..i],
        None => host,
    }
}

/// Address flags needed by `addLocalAddr`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AddrFlags {
    pub is_loopback: bool,
    pub is_link_local: bool,
    pub is_any_local: bool,
    pub is_multicast: bool,
}

/// `NetInfo.addLocalAddr` for one address: returns the `{iface, addr}` entry
/// to append unless the address is loopback/link-local/any-local/multicast or
/// already in `seen` (which is updated). `host_address` mirrors
/// `InetAddress.getHostAddress()`; `None` is treated as skipped.
pub fn add_local_addr(
    out: &mut Vec<Value>,
    seen: &mut HashSet<String>,
    iface: Option<&str>,
    host_address: Option<&str>,
    flags: AddrFlags,
) {
    if host_address.is_none()
        || flags.is_loopback
        || flags.is_link_local
        || flags.is_any_local
        || flags.is_multicast
    {
        return;
    }
    let host = strip_scope(host_address.unwrap_or(""));
    if !seen.insert(host.to_string()) {
        return;
    }
    out.push(json!({"iface": iface.unwrap_or(""), "addr": host}));
}

/// `NetInfo.skipIface`.
pub fn skip_iface(iface: Option<&str>) -> bool {
    match iface {
        Some(name) => skip_iface_re().is_match(name),
        None => false,
    }
}

/// `NetInfo.gatewayAddresses`: the addresses `gateway.local` stands for
/// (`iface` not skipped and `addr` non-empty), in input order.
pub fn gateway_addresses(all: &[Value]) -> Vec<String> {
    let mut out = Vec::new();
    for o in all {
        let Some(obj) = o.as_object() else {
            continue;
        };
        let iface = match obj.get("iface") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(other) => crate::org_json::java_to_string(other),
        };
        if skip_iface(Some(&iface)) {
            continue;
        }
        let addr = match obj.get("addr") {
            Some(Value::String(s)) => s.clone(),
            _ => String::new(),
        };
        if !addr.is_empty() {
            out.push(addr);
        }
    }
    out
}

/// `NetInfo.signature`: `dnsArray.toString() + "|" + gatewayArray.toString()`.
pub fn signature(dns: &[String], gateway: &[String]) -> String {
    let a = Value::Array(dns.iter().cloned().map(Value::String).collect());
    let b = Value::Array(gateway.iter().cloned().map(Value::String).collect());
    format!(
        "{}|{}",
        crate::org_json::to_string(&a),
        crate::org_json::to_string(&b)
    )
}

/// `NetInfo.isV4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrKind {
    V4,
    V6,
}

pub fn is_v4(kind: AddrKind) -> bool {
    kind == AddrKind::V4
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dns(addr: &str) -> DnsServer {
        DnsServer {
            host_address: addr.to_string(),
            is_any_local: false,
            is_loopback: false,
            is_v6: addr.contains(':'),
            is_link_local: false,
        }
    }

    #[test]
    fn physical_pick_prefers_active_then_first() {
        // (physical, active)
        assert_eq!(
            pick_physical_network(&[(false, true), (true, false)]),
            Some(1)
        );
        assert_eq!(
            pick_physical_network(&[(true, false), (false, true), (true, true)]),
            Some(2)
        );
        assert_eq!(
            pick_physical_network(&[(false, true), (false, false)]),
            None
        );
        assert_eq!(pick_physical_network(&[]), None);
        assert!(is_physical(true, false, true));
        assert!(!is_physical(true, true, true));
        assert!(!is_physical(true, false, false));
        assert!(!is_physical(false, false, true));
    }

    #[test]
    fn dns_filter_drops_unusable_and_duplicates() {
        let mut loopback = dns("127.0.0.1");
        loopback.is_loopback = true;
        let mut any = dns("0.0.0.0");
        any.is_any_local = true;
        let mut any6 = dns("::");
        any6.is_any_local = true;
        let mut ll6 = dns("fe80::1%wlan0");
        ll6.is_link_local = true;
        let servers = vec![
            dns("192.168.1.1"),
            loopback,
            dns("8.8.8.8"),
            any,
            any6,
            ll6,
            dns("2001:4860:4860::8888%wlan0"),
            dns("192.168.1.1"),
            dns("0.0.0.0"),
            dns("::"),
            dns(""),
        ];
        assert_eq!(
            filter_dns_servers(&servers),
            vec!["192.168.1.1", "8.8.8.8", "2001:4860:4860::8888"]
        );
    }

    #[test]
    fn local_addresses_skip_special_ranges_and_duplicates() {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let ok = AddrFlags::default();
        add_local_addr(&mut out, &mut seen, Some("wlan0"), Some("192.168.1.5"), ok);
        add_local_addr(&mut out, &mut seen, Some("wlan0"), Some("192.168.1.5"), ok);
        add_local_addr(
            &mut out,
            &mut seen,
            Some("wlan0"),
            Some("fe80::1%wlan0"),
            ok,
        );
        add_local_addr(
            &mut out,
            &mut seen,
            Some("lo"),
            Some("127.0.0.1"),
            AddrFlags {
                is_loopback: true,
                ..Default::default()
            },
        );
        add_local_addr(
            &mut out,
            &mut seen,
            Some("wlan0"),
            Some("224.0.0.1"),
            AddrFlags {
                is_multicast: true,
                ..Default::default()
            },
        );
        add_local_addr(
            &mut out,
            &mut seen,
            Some("wlan0"),
            Some("169.254.1.1"),
            AddrFlags {
                is_link_local: true,
                ..Default::default()
            },
        );
        add_local_addr(&mut out, &mut seen, None, Some("10.0.0.2"), ok);
        add_local_addr(&mut out, &mut seen, Some("wlan0"), None, ok);
        assert_eq!(
            out,
            vec![
                json!({"iface": "wlan0", "addr": "192.168.1.5"}),
                json!({"iface": "wlan0", "addr": "fe80::1"}),
                json!({"iface": "", "addr": "10.0.0.2"}),
            ]
        );
    }

    #[test]
    fn skip_iface_and_gateway_and_signature() {
        for name in [
            "lo",
            "LO",
            "xraytun",
            "xraytun0",
            "xraytun12",
            "tun0",
            "tun",
        ] {
            assert!(skip_iface(Some(name)), "{name}");
        }
        for name in [
            "wlan0",
            "rmnet_data0",
            "xraytun0x",
            "tun0a",
            "eth0",
            "",
            "xray",
        ] {
            assert!(!skip_iface(Some(name)), "{name}");
        }
        assert!(!skip_iface(None));

        let all = vec![
            json!({"iface": "lo", "addr": "127.0.0.1"}),
            json!({"iface": "xraytun0", "addr": "198.18.0.1"}),
            json!({"iface": "wlan0", "addr": "192.168.1.5"}),
            json!({"iface": "wlan0", "addr": ""}),
            json!({"addr": "10.1.2.3"}),
            json!("not an object"),
            json!({"iface": "tun0", "addr": "172.19.0.1"}),
        ];
        assert_eq!(gateway_addresses(&all), vec!["192.168.1.5", "10.1.2.3"]);
        assert_eq!(
            signature(
                &["1.1.1.1".into(), "8.8.8.8".into()],
                &["192.168.1.5".into()]
            ),
            r#"["1.1.1.1","8.8.8.8"]|["192.168.1.5"]"#
        );
        assert_eq!(signature(&[], &[]), "[]|[]");
        assert!(is_v4(AddrKind::V4));
        assert!(!is_v4(AddrKind::V6));
    }
}
