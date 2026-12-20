//! Network helpers: physical interface detection, `ip -o addr` text,
//! TUN counters, running process names, browser launching and IP helpers.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};

/// Name of the TUN interface created by the Xray config (net.go).
pub const TUN_NAME: &str = "xraytun0";

/// True for 127.0.0.0/8, ::1 (including IPv4-mapped loopback), matching
/// Go's `net.IP.IsLoopback`.
pub fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.octets()[0] == 127,
        IpAddr::V6(v6) => {
            if v6 == Ipv6Addr::LOCALHOST {
                return true;
            }
            match to_v4(v6) {
                Some(v4) => v4.octets()[0] == 127,
                None => false,
            }
        }
    }
}

/// Go's `net.IP.IsLinkLocalUnicast`: 169.254.0.0/16 and fe80::/10.
pub fn is_link_local_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 169 && o[1] == 254
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            if let Some(v4) = to_v4(v6) {
                let o4 = v4.octets();
                return o4[0] == 169 && o4[1] == 254;
            }
            o[0] == 0xfe && (o[1] & 0xc0) == 0x80
        }
    }
}

/// Go's `net.IP.IsUnspecified`: 0.0.0.0 and ::.
pub fn is_unspecified(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4 == Ipv4Addr::UNSPECIFIED,
        IpAddr::V6(v6) => v6 == Ipv6Addr::UNSPECIFIED || to_v4(v6) == Some(Ipv4Addr::UNSPECIFIED),
    }
}

/// IPv4 view of an IPv6 address like Go's `net.IP.To4` (IPv4-mapped and
/// IPv4-compatible forms).
fn to_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let o = v6.octets();
    let mapped = o[..10].iter().all(|&b| b == 0) && o[10] == 0xff && o[11] == 0xff;
    let compatible = o[..12].iter().all(|&b| b == 0);
    if mapped || compatible {
        Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
    } else {
        None
    }
}

/// The interface that reaches the internet (`physicalIface`). A connected UDP
/// socket to 8.8.8.8:53 only asks the routing table, no packet is sent.
pub fn physical_iface() -> String {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return String::new();
    };
    if sock.connect("8.8.8.8:53").is_err() {
        return String::new();
    }
    let Ok(local) = sock.local_addr() else {
        return String::new();
    };
    let local_ip = local.ip();
    let Ok(list) = if_addrs::get_if_addrs() else {
        return String::new();
    };
    for iface in list {
        if iface.name != TUN_NAME && iface.ip() == local_ip {
            return iface.name;
        }
    }
    String::new()
}

/// One address row used by `addrText`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddrEntry {
    pub index: u32,
    pub name: String,
    pub up: bool,
    pub ip: IpAddr,
    pub prefix: u8,
}

pub fn format_addr_text(entries: &[AddrEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        if !e.up {
            continue;
        }
        let family = if e.ip.is_ipv4() { "inet" } else { "inet6" };
        let scope = if is_loopback(e.ip) {
            "host"
        } else if is_link_local_unicast(e.ip) {
            "link"
        } else {
            "global"
        };
        let name = e.name.replace(' ', "_");
        out.push_str(&format!(
            "{}: {}    {} {}/{} scope {}\n",
            e.index, name, family, e.ip, e.prefix, scope
        ));
    }
    out
}

/// Lists addresses the way `ip -o addr` does, for the latency tab.
pub fn addr_text() -> String {
    let Ok(list) = if_addrs::get_if_addrs() else {
        return String::new();
    };
    let mut entries = Vec::new();
    for iface in list {
        let (ip, prefix) = match &iface.addr {
            if_addrs::IfAddr::V4(a) => (IpAddr::V4(a.ip), a.prefixlen),
            if_addrs::IfAddr::V6(a) => (IpAddr::V6(a.ip), a.prefixlen),
        };
        entries.push(AddrEntry {
            index: iface.index.unwrap_or(0),
            name: iface.name.clone(),
            up: iface.is_oper_up(),
            ip,
            prefix,
        });
    }
    format_addr_text(&entries)
}

/// Bytes sent into and received from the TUN interface (`tunCounters`).
pub fn tun_counters() -> (u64, u64, bool) {
    #[cfg(windows)]
    {
        windows_tun_counters()
    }
    #[cfg(not(windows))]
    {
        unix_tun_counters()
    }
}

#[cfg(windows)]
fn windows_tun_counters() -> (u64, u64, bool) {
    use core::ffi::c_void;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
    };

    let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    // SAFETY: GetIfTable2 writes an allocated table pointer to `table` on
    // success. The pointer stays valid until FreeMibTable is called.
    let status = unsafe { GetIfTable2(&mut table) };
    if status != 0 || table.is_null() {
        return (0, 0, false);
    }
    let mut result = (0u64, 0u64, false);
    // SAFETY: `table` is a valid MIB_IF_TABLE2 whose Table field is the first
    // row of an array of NumEntries MIB_IF_ROW2 entries.
    unsafe {
        let count = (*table).NumEntries as usize;
        let rows = std::ptr::addr_of!((*table).Table).cast::<MIB_IF_ROW2>();
        for i in 0..count {
            let row = &*rows.add(i);
            let end = row
                .Alias
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(row.Alias.len());
            let name = String::from_utf16_lossy(&row.Alias[..end]);
            if name == TUN_NAME {
                result = (row.OutOctets, row.InOctets, true);
                break;
            }
        }
        FreeMibTable(table.cast::<c_void>());
    }
    result
}

#[cfg(not(windows))]
fn unix_tun_counters() -> (u64, u64, bool) {
    let Ok(b) = std::fs::read_to_string("/proc/net/dev") else {
        return (0, 0, false);
    };
    for line in b.split('\n') {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if name.trim() != TUN_NAME || fields.len() < 9 {
            continue;
        }
        let rx: u64 = fields[0].parse().unwrap_or(0);
        let tx: u64 = fields[8].parse().unwrap_or(0);
        // The kernel counts from the interface's side: what apps send is its
        // "transmit".
        return (tx, rx, true);
    }
    (0, 0, false)
}

/// Running process names (`processNames`), sorted and deduplicated.
pub fn process_names() -> Vec<String> {
    let mut set = BTreeSet::new();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut cmd = std::process::Command::new("tasklist");
        cmd.args(["/fo", "csv", "/nh"]);
        cmd.creation_flags(CREATE_NO_WINDOW);
        if let Ok(out) = cmd.output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.split('\n') {
                if let Some((first, _rest)) = line.split_once("\",\"") {
                    let name = first.strip_prefix('"').unwrap_or(first);
                    set.insert(name.to_string());
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(rd) = std::fs::read_dir("/proc") {
            for entry in rd.flatten() {
                let fname = entry.file_name();
                let name = fname.to_string_lossy();
                if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                let link = entry.path().join("exe");
                if let Ok(target) = std::fs::read_link(&link) {
                    let s = target.to_string_lossy();
                    let trimmed = s.strip_suffix(" (deleted)").unwrap_or(&s);
                    let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
                    if !base.is_empty() {
                        set.insert(base.to_string());
                    }
                }
            }
        }
    }
    set.into_iter().collect()
}

/// Open a URL in the user's browser (`openBrowser`). Windows uses
/// `explorer.exe` because it drops the Administrator token; elsewhere
/// `xdg-open`, matching the Go code.
pub fn open_browser(url: &str) {
    #[cfg(windows)]
    let mut cmd = {
        let mut c = std::process::Command::new("explorer.exe");
        c.arg(url);
        c
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    let _ = cmd.spawn();
}

/// Go's `net.SplitHostPort` for the forms the desktop code cares about.
pub fn split_host_port(hostport: &str) -> Result<(String, String), &'static str> {
    const MISSING_PORT: &str = "missing port in address";
    const TOO_MANY_COLONS: &str = "too many colons in address";
    let Some(i) = hostport.rfind(':') else {
        return Err(MISSING_PORT);
    };
    let host: String;
    let j: usize;
    let k: usize;
    if hostport.starts_with('[') {
        let Some(end) = hostport.find(']') else {
            return Err("missing ']' in address");
        };
        if end + 1 == hostport.len() {
            return Err(MISSING_PORT);
        } else if end + 1 == i {
            // expected
        } else if hostport.as_bytes()[end + 1] == b':' {
            return Err(TOO_MANY_COLONS);
        } else {
            return Err(MISSING_PORT);
        }
        host = hostport[1..end].to_string();
        j = 1;
        k = end + 1;
    } else {
        host = hostport[..i].to_string();
        if host.contains(':') {
            return Err(TOO_MANY_COLONS);
        }
        j = 0;
        k = 0;
    }
    if hostport[j..].contains('[') {
        return Err("unexpected '[' in address");
    }
    if hostport[k..].contains(']') {
        return Err("unexpected ']' in address");
    }
    let port = hostport[i + 1..].to_string();
    Ok((host, port))
}

/// Go's `net.ParseIP` (only literal IPs; zones are not accepted).
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_classification_matches_go() {
        assert!(is_loopback("127.0.0.1".parse().unwrap()));
        assert!(is_loopback("127.5.6.7".parse().unwrap()));
        assert!(is_loopback("::1".parse().unwrap()));
        assert!(is_loopback("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_loopback("8.8.8.8".parse().unwrap()));

        assert!(is_link_local_unicast("169.254.1.2".parse().unwrap()));
        assert!(is_link_local_unicast("fe80::1".parse().unwrap()));
        assert!(is_link_local_unicast("febf::1".parse().unwrap()));
        assert!(!is_link_local_unicast("fec0::1".parse().unwrap()));

        assert!(is_unspecified("0.0.0.0".parse().unwrap()));
        assert!(is_unspecified("::".parse().unwrap()));
        assert!(!is_unspecified("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn addr_text_format_matches_ip_o_addr() {
        let entries = vec![
            AddrEntry {
                index: 1,
                name: "Loopback Pseudo-Interface 1".into(),
                up: true,
                ip: "127.0.0.1".parse().unwrap(),
                prefix: 8,
            },
            AddrEntry {
                index: 2,
                name: "eth0".into(),
                up: false,
                ip: "10.0.0.2".parse().unwrap(),
                prefix: 24,
            },
            AddrEntry {
                index: 3,
                name: "xraytun0".into(),
                up: true,
                ip: "fe80::1".parse().unwrap(),
                prefix: 64,
            },
            AddrEntry {
                index: 4,
                name: "eth1".into(),
                up: true,
                ip: "1.2.3.4".parse().unwrap(),
                prefix: 24,
            },
        ];
        let text = format_addr_text(&entries);
        assert_eq!(
            text,
            "1: Loopback_Pseudo-Interface_1    inet 127.0.0.1/8 scope host\n3: xraytun0    inet6 fe80::1/64 scope link\n4: eth1    inet 1.2.3.4/24 scope global\n"
        );
    }

    #[test]
    fn split_host_port_matches_go_forms() {
        assert_eq!(
            split_host_port("127.0.0.1:8080").unwrap(),
            ("127.0.0.1".into(), "8080".into())
        );
        assert_eq!(
            split_host_port("[::1]:8080").unwrap(),
            ("::1".into(), "8080".into())
        );
        assert_eq!(
            split_host_port("127.0.0.1:").unwrap(),
            ("127.0.0.1".into(), "".into())
        );
        assert_eq!(
            split_host_port(":8080").unwrap(),
            ("".into(), "8080".into())
        );
        assert_eq!(split_host_port(":").unwrap(), ("".into(), "".into()));
        assert!(split_host_port("127.0.0.1").is_err());
        assert!(split_host_port("::1:8080").is_err());
        assert!(split_host_port("[::1]").is_err());
        assert!(split_host_port("[::1]x:80").is_err());
    }

    #[test]
    fn parse_ip_rejects_names_and_zones() {
        assert!(parse_ip("127.0.0.1").is_some());
        assert!(parse_ip("::1").is_some());
        assert!(parse_ip("localhost").is_none());
        assert!(parse_ip("fe80::1%eth0").is_none());
    }

    #[test]
    fn process_names_is_sorted_and_deduplicated() {
        let names = process_names();
        let mut sorted = names.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(names, sorted);
    }

    #[test]
    fn addr_text_and_tun_counters_do_not_panic() {
        let _ = addr_text();
        let _ = tun_counters();
    }
}
