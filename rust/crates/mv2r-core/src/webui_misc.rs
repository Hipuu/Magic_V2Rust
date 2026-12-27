//! Miscellaneous pure helpers from `main.js`: `ip` output parsing, settings
//! validators, traffic monitor snapshot parsing/formatting, geo-IP response
//! normalisation, routing-rule summaries and probe target extraction.

use crate::settings_migrate::split_js_ws_comma;
use crate::util::{
    arr, get, is_js_whitespace, js_number_to_string, js_to_string, js_trim, number_value, obj,
    parse_int_radix, parse_int_str_radix, parse_js_number, sv, to_number, truthy, unwrap_ipv6,
};
use indexmap::IndexMap;
use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;
use url::Url;

// ---------------------------------------------------------------------------
// ip / addr output parsing
// ---------------------------------------------------------------------------

fn local_iface_skip_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(lo|xraytun[0-9]*|tun[0-9]*)$").unwrap())
}

fn local_addr_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[0-9]+:\s+([^\s:@]+)\S*\s+(inet6?)\s+([0-9a-fA-F.:]+)/[0-9]+.*?\bscope\s+([A-Za-z0-9_]+)")
            .unwrap()
    })
}

/// `parseLocalAddrs(raw)`: parses `ip -o addr show` into
/// `[{iface, addr, v6}]`, skipping loopback/xray tun/tun interfaces,
/// host/link-scope addresses and duplicates.
pub fn parse_local_addrs(raw: &str) -> Vec<Value> {
    let re = local_addr_line_re();
    let skip = local_iface_skip_re();
    let mut out = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for line in raw.split('\n') {
        let Some(c) = re.captures(line) else {
            continue;
        };
        let iface = c.get(1).map(|m| m.as_str()).unwrap_or("");
        let fam = c.get(2).map(|m| m.as_str()).unwrap_or("");
        let addr = c.get(3).map(|m| m.as_str()).unwrap_or("");
        let scope = c.get(4).map(|m| m.as_str()).unwrap_or("");
        if skip.is_match(iface) {
            continue;
        }
        if scope == "host" || scope == "link" {
            continue;
        }
        if seen.iter().any(|s| s == addr) {
            continue;
        }
        seen.push(addr.to_string());
        out.push(obj(vec![
            ("iface", sv(iface)),
            ("addr", sv(addr)),
            ("v6", Value::Bool(fam == "inet6")),
        ]));
    }
    out
}

/// `parseAddrInfo(raw)`: first interface name, first IPv4 and first
/// global-scope IPv6 from an `ip addr show <iface>` dump.
pub fn parse_addr_info(raw: &str) -> Value {
    static HEADER_RE: OnceLock<Regex> = OnceLock::new();
    static V4_RE: OnceLock<Regex> = OnceLock::new();
    static V6_RE: OnceLock<Regex> = OnceLock::new();
    let header_re = HEADER_RE.get_or_init(|| Regex::new(r"^[0-9]+:\s+([^:@]+)[:@]").unwrap());
    let v4_re = V4_RE.get_or_init(|| Regex::new(r"^inet\s+([0-9.]+)/[0-9]+").unwrap());
    let v6_re = V6_RE
        .get_or_init(|| Regex::new(r"^inet6\s+([0-9a-fA-F:]+)/[0-9]+\s+scope\s+global").unwrap());
    let mut iface: Option<String> = None;
    let mut ipv4: Option<String> = None;
    let mut ipv6: Option<String> = None;
    for line in raw.split('\n') {
        if let Some(c) = header_re.captures(line) {
            if iface.is_none() {
                iface = Some(js_trim(c.get(1).map(|m| m.as_str()).unwrap_or("")).to_string());
                continue;
            }
        }
        let t = js_trim(line);
        if ipv4.is_none() {
            if let Some(c) = v4_re.captures(t) {
                ipv4 = Some(c.get(1).map(|m| m.as_str()).unwrap_or("").to_string());
            }
        }
        if ipv6.is_none() {
            if let Some(c) = v6_re.captures(t) {
                ipv6 = Some(c.get(1).map(|m| m.as_str()).unwrap_or("").to_string());
            }
        }
    }
    obj(vec![
        ("iface", iface.map(sv).unwrap_or(Value::Null)),
        ("ipv4", ipv4.map(sv).unwrap_or(Value::Null)),
        ("ipv6", ipv6.map(sv).unwrap_or(Value::Null)),
    ])
}

// ---------------------------------------------------------------------------
// Form validators / normalisers
// ---------------------------------------------------------------------------

/// `sanitizeExposeSocksPort(v)`: valid TCP port in [1024, 65535] parsed with
/// `parseInt(v, 10)`, otherwise the default 10808.
pub fn sanitize_expose_socks_port(v: Option<&Value>) -> Value {
    match parse_int_radix(v, 10) {
        Some(n)
            if n.is_finite()
                && n.fract() == 0.0
                && n >= crate::settings::EXPOSE_SOCKS_PORT_MIN as f64
                && n <= crate::settings::EXPOSE_SOCKS_PORT_MAX as f64 =>
        {
            number_value(n)
        }
        _ => number_value(10808.0),
    }
}

/// `isIfaceName(v)`: on the PC backend (Linux / Windows) names may be up to 256
/// characters (spaces and non-Latin letters are allowed); elsewhere a 1..15
/// char `[A-Za-z0-9_.-]` name.
pub fn is_iface_name(v: &str, pc: bool) -> bool {
    if pc {
        let len = v.encode_utf16().count();
        (1..=256).contains(&len)
    } else {
        static RE: OnceLock<Regex> = OnceLock::new();
        let re = RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_.-]{1,15}$").unwrap());
        re.is_match(v)
    }
}

/// `sanitizeUpstreamIface(raw)` with the PC backend flag (`pcBackend() != null`).
pub fn sanitize_upstream_iface_mode(v: Option<&Value>, pc: bool) -> String {
    let s = match v {
        Some(x) if truthy(Some(x)) => js_to_string(x),
        _ => String::new(),
    };
    let v = js_trim(&s);
    if v.is_empty() || v.to_lowercase() == "auto" || v == "auto_workaround" {
        return "auto".to_string();
    }
    if is_iface_name(v, pc) {
        v.to_string()
    } else {
        "auto".to_string()
    }
}

/// `sanitizeUpstreamIface(raw)`: `auto` or a 1..15 char `[A-Za-z0-9_.-]` name.
pub fn sanitize_upstream_iface(v: Option<&Value>) -> String {
    sanitize_upstream_iface_mode(v, false)
}

/// `sanitizeBypassIfaceList(raw)`: splits on commas/whitespace, trims, drops
/// empties and joins with `,`.
pub fn sanitize_bypass_iface_list(raw: &str) -> String {
    split_separators(raw, |c| c == ',')
        .into_iter()
        .map(|p| js_trim(&p).to_string())
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(",")
}

/// `sanitizeIpHunterPrefixes(raw)`: keeps only `d[.d[.d[.d]]]` groups (1-3
/// digits each, no range check) joined by `;`.
pub fn sanitize_ip_hunter_prefixes(raw: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^[0-9]{1,3}(\.[0-9]{1,3}){0,3}$").unwrap());
    split_separators(raw, |c| c == ';' || c == ',')
        .into_iter()
        .map(|p| js_trim(&p).to_string())
        .filter(|p| re.is_match(p))
        .collect::<Vec<_>>()
        .join(";")
}

/// Splits on runs of JS whitespace plus any char matching `extra_sep`.
fn split_separators(raw: &str, extra_sep: impl Fn(char) -> bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in raw.chars() {
        if extra_sep(c) || is_js_whitespace(c) {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// `_validCategoryName(name)`: non-empty and no `:` (activeConfig separator).
pub fn valid_category_name(name: &str) -> bool {
    !name.is_empty() && !name.contains(':')
}

fn scheme_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^[a-z][a-z0-9+.-]*://").unwrap())
}

/// `_normalizeProviderUrl(raw)`: forces https, rejects hosts without a dot,
/// strips credentials and returns the serialized URL (or `None`).
pub fn normalize_provider_url(raw: &str) -> Option<String> {
    let mut v = js_trim(raw).to_string();
    if v.is_empty() {
        return None;
    }
    if !scheme_re().is_match(&v) {
        v = format!("https://{}", v);
    }
    let mut u = Url::parse(&v).ok()?;
    if u.scheme() != "https" {
        return None;
    }
    let host = u.host_str().unwrap_or("");
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    let _ = u.set_username("");
    let _ = u.set_password(None);
    Some(u.to_string())
}

/// `_iconMime(b64)`: data-URI MIME type guessed from a base64 prefix.
pub fn icon_mime(b64: &str) -> Option<&'static str> {
    if b64.starts_with("iVBORw0KGgo") {
        Some("image/png")
    } else if b64.starts_with("/9j/") {
        Some("image/jpeg")
    } else if b64.starts_with("R0lGOD") {
        Some("image/gif")
    } else if b64.starts_with("UklGR") {
        Some("image/webp")
    } else if b64.starts_with("AAABAA") {
        Some("image/x-icon")
    } else {
        None
    }
}

/// `_normalizeProcessInput(raw)`: tokenises the process field, maps `-1` and
/// `__unknown_app__` to `__unknown_apps__`, drops duplicates and reports
/// invalid tokens.
pub fn normalize_process_input(raw: Option<&Value>) -> Value {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_.]+(@[0-9]+)?$").unwrap());
    let s = match raw {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    };
    let mut tokens: Vec<String> = Vec::new();
    let mut invalid: Vec<String> = Vec::new();
    for part in split_js_ws_comma(&s) {
        let t = js_trim(&part);
        if t.is_empty() {
            continue;
        }
        let mut x = t.to_string();
        if x == "-1" || x == "__unknown_app__" {
            x = "__unknown_apps__".to_string();
        }
        if !re.is_match(&x) {
            invalid.push(x);
            continue;
        }
        if !tokens.iter().any(|tok| tok == &x) {
            tokens.push(x);
        }
    }
    obj(vec![
        ("tokens", arr(tokens.into_iter().map(sv).collect())),
        ("invalid", arr(invalid.into_iter().map(sv).collect())),
    ])
}

// ---------------------------------------------------------------------------
// Traffic monitor parsing / formatting
// ---------------------------------------------------------------------------

fn tmon_mac_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$").unwrap())
}

fn nullable_num(v: Option<f64>) -> Value {
    match v {
        Some(f) if f.is_finite() => number_value(f),
        _ => Value::Null,
    }
}

/// `_tmonParse(out)`: parses the `traffic_poll` snapshot lines (`T O E R D S
/// M B L Q`). Sets are returned as arrays; NaN/Infinity become JSON `null`.
pub fn tmon_parse(out: &str) -> Value {
    let mac_re = tmon_mac_re();
    let mut tx: Option<f64> = None;
    let mut rx: Option<f64> = None;
    let mut on: Option<bool> = None;
    let mut err = false;
    let mut all = 0.0_f64;
    let mut ips: IndexMap<String, f64> = IndexMap::new();
    let mut self_ips: Vec<String> = Vec::new();
    let mut mac: IndexMap<String, String> = IndexMap::new();
    let mut blocked: Vec<String> = Vec::new();
    let mut limit: IndexMap<String, f64> = IndexMap::new();
    let mut quota: IndexMap<String, IndexMap<String, f64>> = IndexMap::new();
    let mut dips: IndexMap<String, f64> = IndexMap::new();
    let mut dall = 0.0_f64;

    for raw in out.split('\n') {
        let trimmed = js_trim(raw);
        let p: Vec<&str> = if trimmed.is_empty() {
            vec![""]
        } else {
            trimmed
                .split(is_js_whitespace)
                .filter(|s| !s.is_empty())
                .collect()
        };
        let head = p.first().copied().unwrap_or("");
        let part = |i: usize| -> Option<&str> { p.get(i).copied().filter(|s| !s.is_empty()) };
        match head {
            "T" => {
                tx = parse_int_str_radix(part(1).unwrap_or(""), 10);
                rx = parse_int_str_radix(part(2).unwrap_or(""), 10);
            }
            "O" => on = Some(part(1) == Some("1")),
            "E" => err = true,
            "R" => {
                let Some(ip) = part(1) else { continue };
                let Some(bytes) = parse_int_str_radix(part(3).unwrap_or(""), 10) else {
                    continue;
                };
                if !bytes.is_finite() {
                    continue;
                }
                if ip == "*" {
                    all += bytes;
                } else {
                    *ips.entry(ip.to_string()).or_insert(0.0) += bytes;
                }
            }
            "D" => {
                let Some(ip) = part(1) else { continue };
                let Some(bytes) = parse_int_str_radix(part(3).unwrap_or(""), 10) else {
                    continue;
                };
                if !bytes.is_finite() {
                    continue;
                }
                if ip == "*" {
                    dall += bytes;
                } else {
                    *dips.entry(ip.to_string()).or_insert(0.0) += bytes;
                }
            }
            "S" => {
                if let Some(ip) = part(1) {
                    if !self_ips.iter().any(|x| x == ip) {
                        self_ips.push(ip.to_string());
                    }
                }
            }
            "M" => {
                if let (Some(ip), Some(m)) = (part(1), part(2)) {
                    mac.insert(ip.to_string(), m.to_string());
                }
            }
            "B" => {
                if let Some(m) = part(1) {
                    if mac_re.is_match(m) && !blocked.iter().any(|x| x == m) {
                        blocked.push(m.to_string());
                    }
                }
            }
            "L" => {
                let key = part(1).unwrap_or("");
                let v = part(2).and_then(parse_js_number);
                if let Some(v) = v {
                    if (key == "*" || mac_re.is_match(key)) && v.is_finite() && v > 0.0 {
                        limit.insert(key.to_string(), v);
                    }
                }
            }
            "Q" => {
                let fam = part(1).unwrap_or("");
                let m = part(2).unwrap_or("");
                let left = part(3).and_then(parse_js_number);
                if let Some(left) = left {
                    if (fam == "4" || fam == "6") && mac_re.is_match(m) && left.is_finite() {
                        quota
                            .entry(m.to_string())
                            .or_default()
                            .insert(fam.to_string(), left);
                    }
                }
            }
            _ => {}
        }
    }

    let nums_map = |m: &IndexMap<String, f64>| -> Value {
        let mut out = Map::new();
        for (k, v) in m {
            out.insert(k.clone(), number_value(*v));
        }
        Value::Object(out)
    };
    let mut mac_map = Map::new();
    for (k, v) in &mac {
        mac_map.insert(k.clone(), sv(v.clone()));
    }
    let mut quota_map = Map::new();
    for (k, inner) in &quota {
        let mut inner_map = Map::new();
        for (fam, left) in inner {
            inner_map.insert(fam.clone(), number_value(*left));
        }
        quota_map.insert(k.clone(), Value::Object(inner_map));
    }
    obj(vec![
        ("tx", nullable_num(tx)),
        ("rx", nullable_num(rx)),
        ("on", on.map(Value::Bool).unwrap_or(Value::Null)),
        ("err", Value::Bool(err)),
        ("all", number_value(all)),
        ("ips", nums_map(&ips)),
        ("self", arr(self_ips.into_iter().map(sv).collect())),
        ("mac", Value::Object(mac_map)),
        ("blocked", arr(blocked.into_iter().map(sv).collect())),
        ("limit", nums_map(&limit)),
        ("quota", Value::Object(quota_map)),
        ("dips", nums_map(&dips)),
        ("dall", number_value(dall)),
    ])
}

/// JS `Math.round` (ties toward +Infinity).
fn js_math_round(x: f64) -> f64 {
    if !x.is_finite() {
        return x;
    }
    (x + 0.5).floor()
}

/// JS `Number.prototype.toFixed(digits)` for finite values with `digits`
/// 0..=2 (exact binary value, ties away from zero after the sign is split off).
pub(crate) fn js_to_fixed(x: f64, digits: usize) -> String {
    if !x.is_finite() {
        return js_number_to_string(x);
    }
    if x == 0.0 {
        return if digits == 0 {
            "0".to_string()
        } else {
            format!("0.{}", "0".repeat(digits))
        };
    }
    let neg = x < 0.0;
    let abs = x.abs();
    if abs >= 1e21 {
        return js_number_to_string(x);
    }
    let bits = abs.to_bits();
    let exp_bits = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1u64 << 52) - 1);
    let (m, e) = if exp_bits == 0 {
        (frac, -1022 - 52)
    } else {
        ((1u64 << 52) | frac, exp_bits - 1023 - 52)
    };
    let mut m10: u128 = m as u128;
    for _ in 0..digits {
        m10 *= 10;
    }
    let q: u128 = if e >= 0 {
        m10 << (e as u32)
    } else {
        let k = (-e) as u32;
        if k >= 128 {
            0
        } else {
            let q0 = m10 >> k;
            let rem = m10 & ((1u128 << k) - 1);
            let half = 1u128 << (k - 1);
            if rem >= half {
                q0 + 1
            } else {
                q0
            }
        }
    };
    let ds = q.to_string();
    let body = if digits == 0 {
        ds
    } else if ds.len() <= digits {
        format!("0.{}{}", "0".repeat(digits - ds.len()), ds)
    } else {
        let split = ds.len() - digits;
        format!("{}.{}", &ds[..split], &ds[split..])
    };
    if neg {
        format!("-{}", body)
    } else {
        body
    }
}

/// `fmtTrafficBytes(n)`: human-readable byte size; non-finite/negative -> `—`.
pub fn fmt_traffic_bytes(n: f64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if !n.is_finite() || n < 0.0 {
        return "—".to_string();
    }
    let mut v = n;
    let mut i = 0usize;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    let txt = if i == 0 {
        js_number_to_string(js_math_round(v))
    } else {
        let digits = if v >= 100.0 {
            0
        } else if v >= 10.0 {
            1
        } else {
            2
        };
        js_to_fixed(v, digits)
    };
    format!("{} {}", txt, UNITS[i])
}

/// `fmtTrafficRate(n)`: `fmtTrafficBytes(n) + "/s"` for finite numbers.
pub fn fmt_traffic_rate(n: f64) -> String {
    if n.is_finite() {
        format!("{}/s", fmt_traffic_bytes(n))
    } else {
        "—".to_string()
    }
}

/// `_shizukuFmtBytes(n)`: 1 decimal for KB+ and 0 for bytes; `Number(n) || 0`.
pub fn shizuku_fmt_bytes(v: Option<&Value>) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut n = match to_number(v) {
        Some(x) if x != 0.0 && !x.is_nan() => x,
        _ => 0.0,
    };
    let mut i = 0usize;
    while n >= 1024.0 && i < UNITS.len() - 1 {
        n /= 1024.0;
        i += 1;
    }
    format!("{} {}", js_to_fixed(n, if i > 0 { 1 } else { 0 }), UNITS[i])
}

// ---------------------------------------------------------------------------
// Geo-IP normalisation / flags
// ---------------------------------------------------------------------------

fn geo_ip_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F:.]{3,45}$").unwrap())
}

fn insert_opt(map: &mut Map<String, Value>, key: &str, val: Option<&Value>) {
    if let Some(v) = val {
        map.insert(key.to_string(), v.clone());
    }
}

/// `_normGeoIpSb(d)`: normalises api.ip.sb/geoip's response (null when `ip`
/// does not look like an IP or `d` is not an object).
pub fn normalize_geo_ip_sb(d: Option<&Value>) -> Value {
    let Some(v) = d else {
        return Value::Null;
    };
    if !truthy(Some(v)) || !matches!(v, Value::Object(_) | Value::Array(_)) {
        return Value::Null;
    }
    let ip_val = get(v, "ip");
    let ip_str = match ip_val {
        Some(x) if truthy(Some(x)) => js_to_string(x),
        _ => String::new(),
    };
    if !geo_ip_re().is_match(&ip_str) {
        return Value::Null;
    }
    let organization = match get(v, "organization") {
        Some(x) if truthy(Some(x)) => Some(x),
        _ => get(v, "asn_organization"),
    };
    let mut m = Map::new();
    insert_opt(&mut m, "ip", ip_val);
    insert_opt(&mut m, "isp", get(v, "isp"));
    insert_opt(&mut m, "organization", organization);
    for key in [
        "asn",
        "country",
        "country_code",
        "region",
        "region_code",
        "city",
        "timezone",
        "postal_code",
        "continent_code",
        "latitude",
        "longitude",
    ] {
        insert_opt(&mut m, key, get(v, key));
    }
    Value::Object(m)
}

/// `_normGeoIpWho(d)`: normalises ipwho.is's nested response.
pub fn normalize_geo_ip_who(d: Option<&Value>) -> Value {
    let Some(v) = d else {
        return Value::Null;
    };
    if !truthy(Some(v)) || !matches!(v, Value::Object(_) | Value::Array(_)) {
        return Value::Null;
    }
    if matches!(get(v, "success"), Some(Value::Bool(false))) {
        return Value::Null;
    }
    let ip_val = get(v, "ip");
    let ip_str = match ip_val {
        Some(x) if truthy(Some(x)) => js_to_string(x),
        _ => String::new(),
    };
    if !geo_ip_re().is_match(&ip_str) {
        return Value::Null;
    }
    let c = get(v, "connection").filter(|x| truthy(Some(x)));
    let tz = get(v, "timezone").filter(|x| truthy(Some(x)));
    let cget = |key: &str| c.and_then(|obj| get(obj, key));
    let tzget = |key: &str| tz.and_then(|obj| get(obj, key));
    let mut m = Map::new();
    insert_opt(&mut m, "ip", ip_val);
    insert_opt(&mut m, "isp", cget("isp"));
    insert_opt(&mut m, "organization", cget("org"));
    insert_opt(&mut m, "asn", cget("asn"));
    insert_opt(&mut m, "country", get(v, "country"));
    insert_opt(&mut m, "country_code", get(v, "country_code"));
    insert_opt(&mut m, "region", get(v, "region"));
    insert_opt(&mut m, "region_code", get(v, "region_code"));
    insert_opt(&mut m, "city", get(v, "city"));
    insert_opt(&mut m, "timezone", tzget("id"));
    insert_opt(&mut m, "postal_code", get(v, "postal"));
    insert_opt(&mut m, "continent_code", get(v, "continent_code"));
    insert_opt(&mut m, "latitude", get(v, "latitude"));
    insert_opt(&mut m, "longitude", get(v, "longitude"));
    Value::Object(m)
}

/// `_geoComplete(d)`: enough fields to render the proxy info panel.
pub fn geo_complete(d: Option<&Value>) -> bool {
    let Some(v) = d else {
        return false;
    };
    if !truthy(Some(v)) {
        return false;
    }
    let has = |k: &str| truthy(get(v, k));
    let non_null = |k: &str| matches!(get(v, k), Some(x) if !x.is_null());
    has("ip")
        && has("country_code")
        && (has("isp") || has("organization"))
        && has("asn")
        && (has("city") || has("region"))
        && non_null("latitude")
        && non_null("longitude")
}

/// `_flagCode(loc)`: lowercase two-letter country code or `""`.
pub fn flag_code(v: Option<&Value>) -> String {
    let raw = match v {
        Some(x) if truthy(Some(x)) => js_to_string(x),
        _ => String::new(),
    };
    let c = js_trim(&raw).to_lowercase();
    let mut it = c.chars();
    match (it.next(), it.next(), it.next()) {
        (Some(a), Some(b), None) if a.is_ascii_lowercase() && b.is_ascii_lowercase() => c,
        _ => String::new(),
    }
}

/// `_flagSrc(loc)`: flag image path, falling back to `unknown.png`.
pub fn flag_src(v: Option<&Value>) -> String {
    let code = flag_code(v);
    format!(
        "flag/flags_w40/{}.png",
        if code.is_empty() { "unknown" } else { &code }
    )
}

/// `_parseTraceLoc(text)`: pulls `loc=XX` out of a Cloudflare trace text,
/// lowercase; `XX` (unknown) and `T1` (Tor) become `""`.
pub fn parse_trace_loc(v: Option<&Value>) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?m)^loc=([A-Za-z]{2})\s*$").unwrap());
    let raw = match v {
        Some(x) if truthy(Some(x)) => js_to_string(x),
        _ => String::new(),
    };
    let Some(c) = re.captures(&raw) else {
        return String::new();
    };
    let code = c
        .get(1)
        .map(|m| m.as_str().to_lowercase())
        .unwrap_or_default();
    if code == "xx" || code == "t1" {
        String::new()
    } else {
        code
    }
}

// ---------------------------------------------------------------------------
// Routing rule helpers
// ---------------------------------------------------------------------------

/// `_rtSplitCsv(v)`: comma-split for string inputs only, trimmed, no empties.
pub fn rt_split_csv(v: Option<&Value>) -> Vec<String> {
    let s = match v {
        Some(Value::String(s)) => s.as_str(),
        _ => "",
    };
    s.split(',')
        .map(js_trim)
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect()
}

/// `_rtToCsv(v)`: joins an array (String(element).trim(), non-empty) or
/// passes a string through; anything else becomes `""`.
pub fn rt_to_csv(v: Option<&Value>) -> String {
    match v {
        Some(Value::Array(items)) => {
            let mut out: Vec<String> = Vec::new();
            for item in items {
                let s = js_to_string(item);
                let t = js_trim(&s);
                if !t.is_empty() {
                    out.push(t.to_string());
                }
            }
            out.join(",")
        }
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

/// `_ruleHasProcess(rule)`: true when `rule.process` is a non-empty string or
/// an array with at least one non-blank `String(x)` element.
pub fn rule_has_process(rule: Option<&Value>) -> bool {
    let Some(r) = rule else {
        return false;
    };
    if !truthy(Some(r)) {
        return false;
    }
    let Some(p) = get(r, "process") else {
        return false;
    };
    match p {
        Value::Array(items) => items.iter().any(|x| !js_trim(&js_to_string(x)).is_empty()),
        Value::String(s) => !js_trim(s).is_empty(),
        _ => false,
    }
}

/// `_summarizeRoutingRule(rule)`: `domain: ...  ·  ip: ...` summary; empty
/// rules return `no_conditions_label` (`t('rule_no_conditions')`).
pub fn summarize_routing_rule(rule: &Value, no_conditions_label: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    let str_field = |key: &str| -> String {
        match get(rule, key) {
            Some(v) if truthy(Some(v)) => {
                let s = js_to_string(v);
                let t = js_trim(&s).to_string();
                t
            }
            _ => String::new(),
        }
    };
    let d = str_field("domain");
    if !d.is_empty() {
        parts.push(format!("domain: {}", d));
    }
    let ip = str_field("ip");
    if !ip.is_empty() {
        parts.push(format!("ip: {}", ip));
    }
    let port = str_field("port");
    if !port.is_empty() {
        parts.push(format!("port: {}", port));
    }
    let sip = str_field("sourceIP");
    if !sip.is_empty() {
        parts.push(format!("sourceIP: {}", sip));
    }
    let sport = str_field("sourcePort");
    if !sport.is_empty() {
        parts.push(format!("sourcePort: {}", sport));
    }
    let proc = str_field("process");
    if !proc.is_empty() {
        parts.push(format!("process: {}", proc));
    }
    let proto = str_field("protocol");
    if !proto.is_empty() {
        parts.push(format!("protocol: [{}]", proto));
    }
    let net = str_field("network");
    if !net.is_empty() {
        parts.push(format!("network: [{}]", net));
    }
    let joined = parts.join("  ·  ");
    if joined.is_empty() {
        no_conditions_label.to_string()
    } else {
        joined
    }
}

// ---------------------------------------------------------------------------
// Probe target
// ---------------------------------------------------------------------------

/// `_nodeProbeTarget(cfg)`: where a node's traffic first leaves the device
/// (`{host, port, udp}`) from the generated config, or `None`.
pub fn node_probe_target(cfg: &Value) -> Option<Value> {
    static ENDPOINT_RE: OnceLock<Regex> = OnceLock::new();
    let endpoint_re = ENDPOINT_RE.get_or_init(|| Regex::new(r"^(.*):([0-9]+)$").unwrap());
    let outs: Vec<Value> = match get(cfg, "outbounds") {
        Some(Value::Array(a)) => a.clone(),
        _ => Vec::new(),
    };
    let find_tag = |tag: &str| -> Option<&Value> {
        outs.iter()
            .find(|x| truthy(Some(x)) && get(x, "tag").and_then(Value::as_str) == Some(tag))
    };
    let o = find_tag("proxy-hop1")
        .or_else(|| find_tag("proxy"))
        .or_else(|| outs.first().filter(|x| truthy(Some(x))))?;
    let settings = get(o, "settings")?;
    if !truthy(Some(settings)) || !matches!(settings, Value::Object(_) | Value::Array(_)) {
        return None;
    }
    let s = settings;
    let mut host: Option<Value> = None;
    let mut port: Option<Value> = None;
    let mut udp = false;
    let mut handled = false;
    if let Some(Value::Array(vnext)) = get(s, "vnext") {
        if let Some(first) = vnext.first().filter(|x| truthy(Some(x))) {
            host = get(first, "address").cloned();
            port = get(first, "port").cloned();
            handled = true;
        }
    }
    if !handled {
        if let Some(Value::Array(servers)) = get(s, "servers") {
            if let Some(first) = servers.first().filter(|x| truthy(Some(x))) {
                host = get(first, "address").cloned();
                port = get(first, "port").cloned();
                handled = true;
            }
        }
    }
    if !handled {
        if let Some(Value::Array(peers)) = get(s, "peers") {
            if let Some(first) = peers.first().filter(|x| truthy(Some(x))) {
                if let Some(endpoint) = get(first, "endpoint").filter(|x| truthy(Some(x))) {
                    handled = true;
                    udp = true;
                    let ep = js_to_string(endpoint);
                    if let Some(c) = endpoint_re.captures(&ep) {
                        host = Some(sv(c.get(1).map(|m| m.as_str()).unwrap_or("")));
                        port = Some(sv(c.get(2).map(|m| m.as_str()).unwrap_or("")));
                    }
                }
            }
        }
    }
    if !handled {
        if let (Some(a), Some(p)) = (get(s, "address"), get(s, "port")) {
            if truthy(Some(a)) && truthy(Some(p)) {
                host = Some(a.clone());
                port = Some(p.clone());
            }
        }
    }
    let host_raw = match &host {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    };
    let host = unwrap_ipv6(&host_raw).to_string();
    let port_num = parse_int_radix(port.as_ref(), 10);
    if host.is_empty() {
        return None;
    }
    let port_n = match port_num {
        Some(p) if p > 0.0 && p < 65536.0 => p,
        _ => return None,
    };
    let stream = get(o, "streamSettings").filter(|v| truthy(Some(v)));
    let protocol = get(o, "protocol").and_then(Value::as_str);
    if matches!(protocol, Some("wireguard" | "hysteria" | "masque")) {
        udp = true;
    }
    if let Some(net) = stream
        .and_then(|ss| get(ss, "network"))
        .and_then(Value::as_str)
    {
        if matches!(net, "kcp" | "mkcp" | "quic" | "hysteria" | "masque") {
            udp = true;
        }
    }
    if let Some(ts) = stream
        .and_then(|ss| get(ss, "tlsSettings"))
        .filter(|v| truthy(Some(v)))
    {
        if let Some(Value::Array(alpn)) = get(ts, "alpn") {
            if !alpn.is_empty()
                && alpn
                    .iter()
                    .all(|a| js_trim(&js_to_string(a)).starts_with("h3"))
            {
                udp = true;
            }
        }
    }
    Some(obj(vec![
        ("host", sv(host)),
        ("port", number_value(port_n)),
        ("udp", Value::Bool(udp)),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ip_output_parsers() {
        let raw = "2: wlan0    inet 192.168.1.23/24 brd 192.168.1.255 scope global wlan0\\      valid_lft forever\n3: lo    inet 127.0.0.1/8 scope host lo\n4: wlan0    inet6 2001:db8::1/64 scope global\n5: wlan0    inet6 fe80::1/64 scope link";
        let addrs = parse_local_addrs(raw);
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0]["addr"], "192.168.1.23");
        assert_eq!(addrs[0]["v6"], false);
        assert_eq!(addrs[1]["v6"], true);
        let info = parse_addr_info("2: wlan0: <UP>\n    inet 10.0.0.2/24 scope global\n    inet6 fe80::1/64 scope link\n    inet6 2001:db8::5/64 scope global");
        assert_eq!(
            info,
            json!({"iface": "wlan0", "ipv4": "10.0.0.2", "ipv6": "2001:db8::5"})
        );
    }

    #[test]
    fn traffic_formatting_matches_js() {
        assert_eq!(fmt_traffic_bytes(1023.5), "1024 B");
        assert_eq!(fmt_traffic_bytes(1024.0), "1.00 KB");
        assert_eq!(fmt_traffic_bytes(10240.0), "10.0 KB");
        assert_eq!(fmt_traffic_bytes(102400.0), "100 KB");
        assert_eq!(fmt_traffic_bytes(-1.0), "—");
        assert_eq!(fmt_traffic_rate(-5.0), "—/s");
        assert_eq!(fmt_traffic_rate(f64::NAN), "—");
        assert_eq!(js_to_fixed(2.5, 0), "3");
        assert_eq!(js_to_fixed(1.005, 2), "1.00");
        assert_eq!(shizuku_fmt_bytes(Some(&json!(1536))), "1.5 KB");
        assert_eq!(shizuku_fmt_bytes(Some(&json!(null))), "0 B");
        assert_eq!(shizuku_fmt_bytes(Some(&json!(-1500))), "-1500 B");
    }

    #[test]
    fn traffic_snapshot_parses_all_line_types() {
        let out = "T 10 20\nO 1\nR 1.2.3.4 1 5\nR * 1 7\nD 1.2.3.4 1 3\nS 1.2.3.4\nM 1.2.3.4 aa:bb:cc:dd:ee:ff\nB aa:bb:cc:dd:ee:ff\nL * 100\nQ 6 aa:bb:cc:dd:ee:ff 9\nQ 4 aa:bb:cc:dd:ee:ff 8";
        let r = tmon_parse(out);
        assert_eq!(r["tx"], 10);
        assert_eq!(r["on"], true);
        assert_eq!(r["ips"]["1.2.3.4"], 5);
        assert_eq!(r["all"], 7);
        assert_eq!(r["self"], json!(["1.2.3.4"]));
        assert_eq!(r["blocked"], json!(["aa:bb:cc:dd:ee:ff"]));
        assert_eq!(r["quota"]["aa:bb:cc:dd:ee:ff"]["4"], 8);
        assert_eq!(r["quota"]["aa:bb:cc:dd:ee:ff"]["6"], 9);
    }

    #[test]
    fn misc_validators() {
        assert_eq!(sanitize_expose_socks_port(Some(&json!("10809abc"))), 10809);
        assert_eq!(sanitize_expose_socks_port(Some(&json!(22))), 10808);
        assert_eq!(sanitize_upstream_iface(Some(&json!(" eth0 "))), "eth0");
        assert_eq!(
            sanitize_upstream_iface(Some(&json!("AUTO_WORKAROUND"))),
            "AUTO_WORKAROUND"
        );
        assert_eq!(sanitize_bypass_iface_list(" a, b  c "), "a,b,c");
        assert_eq!(
            sanitize_ip_hunter_prefixes("10.120, 999.1;1.2.3.4.5"),
            "10.120;999.1"
        );
        assert!(valid_category_name("Manual"));
        assert!(!valid_category_name("a:b"));
        let p = normalize_process_input(Some(&json!("-1, com.a, com.a, bad/x")));
        assert_eq!(p["tokens"], json!(["__unknown_apps__", "com.a"]));
        assert_eq!(p["invalid"], json!(["bad/x"]));
    }
}
