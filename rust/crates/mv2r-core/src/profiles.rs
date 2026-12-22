//! Profiles, subscription bodies and node identity, ported from the pure parts
//! of `main.js`: `extractUrisFromText`, `parseSubUserinfo`, `buildNodeKey`,
//! `parseProxyUri`, `deduplicateCategory`, `_cyrb53` / `_hashNodeId`.
//!
//! `parse_proxy_uri` returns the node object without an `id`: the WebUI
//! assigns ids with `hash_node_id` (stable across subscription reloads).

use crate::uri::convert_outbound_to_uri;
use crate::util::{
    arr, as_str, decode_base64, decode_uri_component, get, js_object_assign, js_ordered_keys,
    js_to_string, js_trim, normalize_uri_ipv6_host, obj, set, sv, to_js_json, truthy,
    try_decode_base64, unwrap_ipv6,
};
use indexmap::IndexMap;
use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;
use url::Url;

fn extract_scheme_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(vmess|vless|trojan|ss|shadowsocks|wireguard|wg|hysteria2|hy2|masque|socks|socks5|http)://").unwrap())
}

fn base64_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9+/=]+$").unwrap())
}

fn compact_b64_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9+/=_-]+$").unwrap())
}

fn sub_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^https?://\S+$").unwrap())
}

fn scheme_len_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([^:]+)://").unwrap())
}

fn security_param_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[?&]security=([^&]+)").unwrap())
}

fn parse_float_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?").unwrap()
    })
}

fn js_parse_float(s: &str) -> Option<f64> {
    let t = s.trim_start_matches(crate::util::is_js_whitespace);
    if t.starts_with("Infinity") || t.starts_with("+Infinity") {
        return Some(f64::INFINITY);
    }
    if t.starts_with("-Infinity") {
        return Some(f64::NEG_INFINITY);
    }
    let m = parse_float_prefix_re().find(t)?;
    m.as_str().parse::<f64>().ok()
}

fn strip_fragment_line_regex(s: &str) -> String {
    // JS: s.replace(/#.*$/, '') — `.` does not match line terminators and `$`
    // without the m flag is end of input, so a '#' followed by any line
    // terminator later makes the regex fail and leaves the string unchanged.
    if let Some(i) = s.find('#') {
        let rest = &s[i..];
        if !rest.contains('\n')
            && !rest.contains('\r')
            && !rest.contains('\u{2028}')
            && !rest.contains('\u{2029}')
        {
            return s[..i].to_string();
        }
    }
    s.to_string()
}

/// `extractUrisFromText(text)`: pulls node URIs out of pasted/imported text.
/// Each line may be a JSON outbound object, a base64 blob of more lines, or a
/// node URI with a known scheme.
pub fn extract_uris_from_text(text: &str) -> Vec<String> {
    let mut uris: Vec<String> = Vec::new();
    for raw_line in crate::util::split_lines_js(text) {
        let trimmed = js_trim(raw_line);
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                uris.push(convert_outbound_to_uri(&parsed));
            }
        } else if !trimmed.contains("://") && base64_line_re().is_match(trimmed) {
            if let Ok(decoded) = decode_base64(trimmed) {
                if !decoded.is_empty() {
                    uris.extend(extract_uris_from_text(&decoded));
                }
            }
        } else if trimmed.contains("://") && extract_scheme_re().is_match(trimmed) {
            uris.push(trimmed.to_string());
        }
    }
    uris
}

/// Classification used by `importFromText`: a subscription URL, a list of
/// node URIs, or nothing usable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportedText {
    Empty,
    InvalidSubscriptionUrl,
    Subscription { domain: String, url: String },
    Nodes(Vec<String>),
}

/// Pure core of `importFromText(raw)` (toasts and the actual fetch are host
/// responsibilities). `Nodes` holds the extracted URIs in order.
pub fn classify_import_text(raw: &str) -> ImportedText {
    let text = js_trim(raw);
    if text.is_empty() {
        return ImportedText::Empty;
    }
    if sub_url_re().is_match(text) {
        return match Url::parse(text) {
            Ok(u) => match u.host_str() {
                Some(h) if !h.is_empty() => ImportedText::Subscription {
                    domain: h.to_string(),
                    url: text.to_string(),
                },
                _ => ImportedText::InvalidSubscriptionUrl,
            },
            Err(_) => ImportedText::InvalidSubscriptionUrl,
        };
    }
    let mut uris = extract_uris_from_text(text);
    if uris.is_empty() {
        // const compact = text.replace(/\s+/g, '');
        let compact: String = text
            .chars()
            .filter(|c| !crate::util::is_js_whitespace(*c))
            .collect();
        if compact_b64_re().is_match(&compact) {
            if let Some(decoded) = try_decode_base64(&compact) {
                if decoded.contains("://") {
                    uris = extract_uris_from_text(&decoded);
                }
            }
        }
    }
    if uris.is_empty() {
        ImportedText::Nodes(Vec::new())
    } else {
        ImportedText::Nodes(uris)
    }
}

/// Subscription usage fields (bytes / unix seconds).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SubUsage {
    pub up: f64,
    pub down: f64,
    pub total: f64,
    pub expire: f64,
}

impl SubUsage {
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("up", crate::util::number_value(self.up)),
            ("down", crate::util::number_value(self.down)),
            ("total", crate::util::number_value(self.total)),
            ("expire", crate::util::number_value(self.expire)),
        ])
    }
}

/// `parseSubUserinfo(header)`: parses the `Subscription-Userinfo` response
/// header (`upload=..; download=..; total=..; expire=..`). Returns `None`
/// when the header is missing, not a string, or carries no usable value.
pub fn parse_sub_userinfo(header: Option<&Value>) -> Option<SubUsage> {
    let Some(Value::String(h)) = header else {
        return None;
    };
    if h.is_empty() {
        return None;
    }
    let mut fields: IndexMap<String, f64> = IndexMap::new();
    for part in h.split(';') {
        let Some(i) = part.find('=') else {
            continue;
        };
        let raw = js_trim(&part[i + 1..]);
        if let Some(v) = js_parse_float(raw) {
            if v.is_finite() && v >= 0.0 {
                fields.insert(js_trim(&part[..i]).to_lowercase(), v);
            }
        }
    }
    let up = fields
        .get("upload")
        .copied()
        .filter(|v| *v != 0.0)
        .unwrap_or(0.0);
    let down = fields
        .get("download")
        .copied()
        .filter(|v| *v != 0.0)
        .unwrap_or(0.0);
    let total = fields
        .get("total")
        .copied()
        .filter(|v| *v != 0.0)
        .unwrap_or(0.0);
    let expire = fields
        .get("expire")
        .copied()
        .filter(|v| *v != 0.0)
        .unwrap_or(0.0);
    if total == 0.0 && expire == 0.0 && up == 0.0 && down == 0.0 {
        return None;
    }
    Some(SubUsage {
        up,
        down,
        total,
        expire,
    })
}

/// `_isGroupNode(n)`: policy-group pseudo nodes (`pgroup://` + `pg` object).
pub fn is_group_node(n: &Value) -> bool {
    truthy(Some(n))
        && get(n, "rawUri")
            .and_then(as_str)
            .map(|s| s.starts_with("pgroup://"))
            .unwrap_or(false)
        && truthy(get(n, "pg"))
}

fn field_or_empty(node: &Value, key: &str) -> String {
    match get(node, key) {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    }
}

/// `buildNodeKey(node)`: identity of a node for dedup and stable ids. For
/// VMess the base64 payload is decoded, `ps` dropped, and the remaining keys
/// emitted sorted; other protocols join protocol/address/port/uuid/security
/// plus the fragment-less raw URI.
pub fn build_node_key(node: &Value) -> String {
    if get(node, "protocol").and_then(as_str) == Some("vmess") {
        let raw_uri = get(node, "rawUri").and_then(as_str).unwrap_or("");
        let vmess_no_ps = (|| -> Option<String> {
            let after = raw_uri.get("vmess://".len()..)?;
            let b64 = js_trim(after.split('#').next().unwrap_or(""));
            let decoded = decode_base64(b64).ok()?;
            let mut parsed: Value = serde_json::from_str(&decoded).ok()?;
            if let Value::Object(m) = &mut parsed {
                m.shift_remove("ps");
            }
            // JSON.stringify(obj, Object.keys(obj).sort()): a replacer array
            // outputs the listed keys in the array's (sorted) order.
            let sorted: Value = match &parsed {
                Value::Object(m) => {
                    let mut keys: Vec<&String> = m.keys().collect();
                    keys.sort();
                    let mut out = Map::new();
                    for k in keys {
                        out.insert(k.clone(), m[k].clone());
                    }
                    Value::Object(out)
                }
                other => other.clone(),
            };
            Some(to_js_json(&sorted))
        })();
        if let Some(body) = vmess_no_ps {
            return format!("vmess|{}", body);
        }
        return [
            "vmess",
            &field_or_empty(node, "address"),
            &field_or_empty(node, "port"),
            &field_or_empty(node, "uuid"),
            &field_or_empty(node, "security"),
        ]
        .join("|");
    }
    let raw_no_fragment = strip_fragment_line_regex(&match get(node, "rawUri") {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    });
    [
        field_or_empty(node, "protocol"),
        field_or_empty(node, "address"),
        field_or_empty(node, "port"),
        field_or_empty(node, "uuid"),
        field_or_empty(node, "security"),
        raw_no_fragment,
    ]
    .join("|")
}

/// `_cyrb53(str)`: 53-bit string hash used for stable node ids.
pub fn cyrb53(s: &str) -> f64 {
    let imul = |a: i64, b: i64| -> i64 { ((a as i32).wrapping_mul(b as i32)) as i64 };
    let mut h1: i64 = 0xdeadbeef;
    let mut h2: i64 = 0x41c6ce57;
    for c in s.encode_utf16() {
        let c = c as i64;
        h1 = imul(h1 ^ c, 2654435761);
        h2 = imul(h2 ^ c, 1597334677);
    }
    h1 = imul(h1 ^ ((h1 as u32) >> 16) as i64, 2246822507)
        ^ imul(h2 ^ ((h2 as u32) >> 13) as i64, 3266489909);
    h2 = imul(h2 ^ ((h2 as u32) >> 16) as i64, 2246822507)
        ^ imul(h1 ^ ((h1 as u32) >> 13) as i64, 3266489909);
    let h2_low = (h2 as u32) & 2097151;
    let h1_low = (h1 as u32) as f64;
    4294967296.0 * h2_low as f64 + h1_low
}

fn base36(mut n: u64) -> String {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if n == 0 {
        return "0".to_string();
    }
    let mut out = Vec::new();
    while n > 0 {
        out.push(DIGITS[(n % 36) as usize]);
        n /= 36;
    }
    out.reverse();
    String::from_utf8(out).unwrap_or_default()
}

/// `_hashNodeId(node, takenIds)`: `h_<base36(cyrb53(buildNodeKey(node)))>`,
/// suffixed `-2`, `-3`, ... on collisions within the taken set.
pub fn hash_node_id(node: &Value, taken_ids: &[String]) -> String {
    let base = format!("h_{}", base36(cyrb53(&build_node_key(node)) as u64));
    let mut id = base.clone();
    let mut i = 2;
    while taken_ids.iter().any(|t| t == &id) {
        id = format!("{}-{}", base, i);
        i += 1;
    }
    id
}

/// `deduplicateCategory`: keeps the first node for each `buildNodeKey` value.
pub fn deduplicate_nodes(nodes: &[Value]) -> Vec<Value> {
    let mut seen: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for node in nodes {
        let key = build_node_key(node);
        if seen.iter().any(|k| k == &key) {
            continue;
        }
        seen.push(key);
        out.push(node.clone());
    }
    out
}

fn url_hash_name(u: &Url, default: &str) -> Result<String, String> {
    match u.fragment() {
        Some(f) if !f.is_empty() => Ok(js_trim(&decode_uri_component(f)?).to_string()),
        _ => Ok(default.to_string()),
    }
}

/// `parseProxyUri(uri)`: parses one line into the saved-node shape
/// `{name, protocol, address, port, uuid, security, rawUri, ...}` used by the
/// profile list. Returns `None` for unsupported/malformed URIs (the original
/// logs and returns null). The `id` field is not set; see [`hash_node_id`].
pub fn parse_proxy_uri(uri: &str) -> Option<Value> {
    let uri = normalize_uri_ipv6_host(js_trim(uri));
    let scheme_caps = scheme_len_re().captures(&uri)?;
    let protocol = scheme_caps.get(1)?.as_str().to_lowercase();
    const ALLOWED: [&str; 13] = [
        "vless",
        "vmess",
        "trojan",
        "ss",
        "shadowsocks",
        "wireguard",
        "wg",
        "hysteria2",
        "hy2",
        "masque",
        "socks",
        "socks5",
        "http",
    ];
    if !ALLOWED.contains(&protocol.as_str()) {
        return None;
    }
    let raw_uri = uri.clone();

    if protocol == "vmess" {
        let base64_part = js_trim(
            uri.get("vmess://".len()..)
                .unwrap_or("")
                .split('#')
                .next()
                .unwrap_or(""),
        );
        let mut name = sv("Unnamed Node");
        if let Some(hash_idx) = uri.rfind('#') {
            if let Ok(decoded) = decode_uri_component(&uri[hash_idx + 1..]) {
                name = sv(js_trim(&decoded));
            }
        }
        let raw_json = decode_base64(base64_part).ok()?;
        let c: Value = serde_json::from_str(&raw_json).ok()?;
        if !truthy(get(&c, "add")) || !truthy(get(&c, "port")) || !truthy(get(&c, "id")) {
            return None;
        }
        if let Some(ps) = get(&c, "ps").filter(|v| truthy(Some(v))) {
            name = ps.clone();
        }
        let port = js_to_string(get(&c, "port").unwrap_or(&Value::Null));
        return Some(obj(vec![
            ("name", name),
            ("protocol", sv("vmess")),
            ("address", get(&c, "add").cloned().unwrap_or(Value::Null)),
            ("port", sv(port)),
            ("uuid", get(&c, "id").cloned().unwrap_or(Value::Null)),
            ("security", crate::util::prop_or(get(&c, "tls"), sv("none"))),
            ("rawUri", sv(raw_uri)),
        ]));
    }

    if protocol == "ss" || protocol == "shadowsocks" {
        let scheme_end = uri.find("://").map(|i| i + 3).unwrap_or(0);
        let mut remaining = uri.get(scheme_end..)?.to_string();
        let mut name = "Unnamed Node".to_string();
        if let Some(hash_idx) = remaining.rfind('#') {
            if let Ok(decoded) = decode_uri_component(&remaining[hash_idx + 1..]) {
                name = js_trim(&decoded).to_string();
            }
            remaining.truncate(hash_idx);
        }
        if let Some(q_idx) = remaining.find('?') {
            remaining.truncate(q_idx);
        }
        let mut method = "aes-256-gcm".to_string();
        let mut password = String::new();
        let mut address = String::new();
        let mut port = "8388".to_string();
        if let Some(at_idx) = remaining.rfind('@') {
            let user_part = &remaining[..at_idx];
            let host_part = &remaining[at_idx + 1..];
            let decoded = decode_base64(user_part).ok();
            if let Some(decoded) = decoded.filter(|d| d.contains(':')) {
                let ci = decoded.find(':').unwrap_or(0);
                method = decoded[..ci].to_string();
                password = decoded[ci + 1..].to_string();
            } else if let Some(ci) = user_part.find(':') {
                method = decode_uri_component(&user_part[..ci]).ok()?;
                password = decode_uri_component(&user_part[ci + 1..]).ok()?;
            }
            let (h, p) = match host_part.rfind(':') {
                Some(i) => (&host_part[..i], &host_part[i + 1..]),
                None => ("", host_part),
            };
            address = unwrap_ipv6(h).to_string();
            port = p.to_string();
        } else {
            let decoded = decode_base64(&remaining).ok();
            if let Some(decoded) = decoded {
                if let Some(at_i) = decoded.rfind('@') {
                    let u = &decoded[..at_i];
                    let h = &decoded[at_i + 1..];
                    if let Some(ci) = u.find(':') {
                        method = u[..ci].to_string();
                        password = u[ci + 1..].to_string();
                    }
                    let (host, p) = match h.rfind(':') {
                        Some(i) => (&h[..i], &h[i + 1..]),
                        None => ("", h),
                    };
                    address = unwrap_ipv6(host).to_string();
                    port = p.to_string();
                }
            }
        }
        if address.is_empty() {
            return None;
        }
        return Some(obj(vec![
            ("name", sv(name)),
            ("protocol", sv("shadowsocks")),
            ("address", sv(address)),
            ("port", sv(port)),
            ("uuid", sv(password)),
            ("security", sv(method)),
            ("rawUri", sv(raw_uri)),
        ]));
    }

    let fixed_https = || -> Option<Url> {
        let m = scheme_len_re().captures(&uri)?;
        let rest = &uri[m.get(0)?.end()..];
        Url::parse(&format!("https://{}", rest)).ok()
    };

    if protocol == "wireguard" || protocol == "wg" {
        let u = fixed_https()?;
        let name = match u.fragment() {
            Some(f) if !f.is_empty() => js_trim(&decode_uri_component(f).ok()?).to_string(),
            _ => "WireGuard".to_string(),
        };
        let port = match u.port() {
            Some(p) => p.to_string(),
            None => "443".to_string(),
        };
        let uuid = if u.username().is_empty() {
            String::new()
        } else {
            decode_uri_component(u.username()).ok()?
        };
        return Some(obj(vec![
            ("name", sv(name)),
            ("protocol", sv("wireguard")),
            ("address", sv(unwrap_ipv6(u.host_str().unwrap_or("")))),
            ("port", sv(port)),
            ("uuid", sv(uuid)),
            ("security", sv("none")),
            ("rawUri", sv(raw_uri)),
        ]));
    }

    if protocol == "hysteria2" || protocol == "hy2" {
        let u = fixed_https()?;
        let name = match u.fragment() {
            Some(f) if !f.is_empty() => js_trim(&decode_uri_component(f).ok()?).to_string(),
            _ => "Hysteria2".to_string(),
        };
        let port = match u.port() {
            Some(p) => p.to_string(),
            None => "443".to_string(),
        };
        let uuid = decode_uri_component(u.username()).ok()?;
        let q = crate::urlq::QueryParams::from_url(&u);
        let obfs = q
            .get("obfs-password")
            .filter(|s| !s.is_empty())
            .or_else(|| q.get("obfsPassword").filter(|s| !s.is_empty()))
            .unwrap_or("")
            .to_string();
        return Some(obj(vec![
            ("name", sv(name)),
            ("protocol", sv("hysteria2")),
            ("address", sv(unwrap_ipv6(u.host_str().unwrap_or("")))),
            ("port", sv(port)),
            ("uuid", sv(uuid)),
            ("security", sv("tls")),
            ("hy2ObfsPassword", sv(obfs)),
            ("rawUri", sv(raw_uri)),
        ]));
    }

    if protocol == "masque" {
        let u = fixed_https()?;
        let name = match u.fragment() {
            Some(f) if !f.is_empty() => js_trim(&decode_uri_component(f).ok()?).to_string(),
            _ => "MASQUE".to_string(),
        };
        let port = match u.port() {
            Some(p) => p.to_string(),
            None => "443".to_string(),
        };
        return Some(obj(vec![
            ("name", sv(name)),
            ("protocol", sv("masque")),
            ("address", sv(unwrap_ipv6(u.host_str().unwrap_or("")))),
            ("port", sv(port)),
            ("uuid", sv("")),
            ("security", sv("tls")),
            ("rawUri", sv(raw_uri)),
        ]));
    }

    if protocol == "socks" || protocol == "socks5" {
        let u = fixed_https()?;
        let name = match u.fragment() {
            Some(f) if !f.is_empty() => js_trim(&decode_uri_component(f).ok()?).to_string(),
            _ => "SOCKS".to_string(),
        };
        let port = match u.port() {
            Some(p) => p.to_string(),
            None => "443".to_string(),
        };
        let uuid = if u.username().is_empty() {
            String::new()
        } else {
            decode_uri_component(u.username()).ok()?
        };
        return Some(obj(vec![
            ("name", sv(name)),
            ("protocol", sv("socks")),
            ("address", sv(unwrap_ipv6(u.host_str().unwrap_or("")))),
            ("port", sv(port)),
            ("uuid", sv(uuid)),
            ("security", sv("none")),
            ("rawUri", sv(raw_uri)),
        ]));
    }

    if protocol == "http" {
        let u = Url::parse(&uri).ok()?;
        let name = url_hash_name(&u, "HTTP Proxy").ok()?;
        let port = match u.port() {
            Some(p) => p.to_string(),
            None => "8080".to_string(),
        };
        let uuid = if u.username().is_empty() {
            String::new()
        } else {
            decode_uri_component(u.username()).ok()?
        };
        return Some(obj(vec![
            ("name", sv(name)),
            ("protocol", sv("http")),
            ("address", sv(unwrap_ipv6(u.host_str().unwrap_or("")))),
            ("port", sv(port)),
            ("uuid", sv(uuid)),
            ("security", sv("none")),
            ("rawUri", sv(raw_uri)),
        ]));
    }

    // vless / trojan: user@host:port?params
    let mut remaining = uri.get(protocol.len() + 3..)?.to_string();
    let mut name = "Unnamed Node".to_string();
    if let Some(hash_idx) = remaining.rfind('#') {
        // Not wrapped in try/catch in the original: a malformed escape makes
        // the whole parse fail (outer catch returns null).
        name = js_trim(&decode_uri_component(&remaining[hash_idx + 1..]).ok()?).to_string();
        remaining.truncate(hash_idx);
    }
    let at_index = remaining.rfind('@')?;
    let uuid = remaining[..at_index].to_string();
    let host_and_params = remaining[at_index + 1..].to_string();
    let host_block = host_and_params.split('?').next().unwrap_or("").to_string();
    let mut address = host_block.clone();
    let mut port = "443".to_string();
    if let Some(rest_after_bracket) = host_block.strip_prefix('[') {
        match rest_after_bracket.find(']') {
            Some(rel_end) => {
                let bracket_end = rel_end + 1; // index of ']' in host_block
                address = unwrap_ipv6(&host_block[..=bracket_end]).to_string();
                let tail: Vec<char> = host_block.chars().skip(bracket_end + 1).collect();
                if tail.first() == Some(&':') {
                    port = tail[1..].iter().collect();
                }
            }
            None => {
                // bracketEnd = -1: substring(0, 0) = "" and no ':' at index 0.
                address = String::new();
            }
        }
    } else if let Some(last_colon) = host_block.rfind(':') {
        address = host_block[..last_colon].to_string();
        port = host_block[last_colon + 1..].to_string();
    }
    let security = security_param_re()
        .captures(&host_and_params)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| "none".to_string());
    Some(obj(vec![
        ("name", sv(name)),
        ("protocol", sv(protocol)),
        ("address", sv(address)),
        ("port", sv(port)),
        ("uuid", sv(uuid)),
        ("security", sv(security)),
        ("rawUri", sv(raw_uri)),
    ]))
}

// Keeps js_object_assign imported for callers building node objects from
// external JSON; the function is part of the public util surface.
#[allow(dead_code)]
fn _assign_node(node: &mut Value, extra: &Value) {
    js_object_assign(node, extra);
}

// ---------------------------------------------------------------------------
// Profile list helpers from main.js: _ensureSubscriptionIds, _keepNodeOrder,
// _uniqueNodeId, _migrateNodeIds, parseAndAppendNodes
// ---------------------------------------------------------------------------

fn to_base36_u32(mut n: u32) -> String {
    if n == 0 {
        return "0".to_string();
    }
    let mut digits: Vec<u8> = Vec::new();
    while n > 0 {
        let d = (n % 36) as u8;
        digits.push(if d < 10 { b'0' + d } else { b'a' + d - 10 });
        n /= 36;
    }
    digits.reverse();
    String::from_utf8(digits).unwrap_or_default()
}

/// `_ensureSubscriptionIds()` with an injectable random source: every truthy
/// profile category gets a unique non-empty string `id` (`s_` + four base36
/// uint32 words). Returns whether any id was assigned/replaced.
pub fn ensure_subscription_ids_with<F: FnMut() -> [u32; 4]>(
    profiles: &mut Value,
    mut next_words: F,
) -> bool {
    let mut taken: Vec<String> = Vec::new();
    let mut changed = false;
    let Some(map) = profiles.as_object_mut() else {
        return false;
    };
    let keys: Vec<String> = js_ordered_keys(map).into_iter().cloned().collect();
    for key in keys {
        let Some(cat) = map.get_mut(&key) else {
            continue;
        };
        // `if (!cat) continue;`
        if !truthy(Some(cat)) {
            continue;
        }
        if !cat.is_object() {
            continue;
        }
        let valid = matches!(
            get(cat, "id"),
            Some(Value::String(s)) if !s.is_empty() && !taken.iter().any(|t| t == s)
        );
        if !valid {
            loop {
                let words = next_words();
                let mut id = String::from("s_");
                for w in words {
                    id.push_str(&to_base36_u32(w));
                }
                if !taken.iter().any(|t| t == &id) {
                    cat.as_object_mut()
                        .expect("checked object")
                        .insert("id".into(), sv(id));
                    changed = true;
                    break;
                }
            }
        }
        let assigned = get(cat, "id")
            .map(js_to_string)
            .unwrap_or_else(|| "undefined".to_string());
        taken.push(assigned);
    }
    changed
}

/// `_ensureSubscriptionIds()` using the platform random source.
pub fn ensure_subscription_ids(profiles: &mut Value) -> bool {
    ensure_subscription_ids_with(profiles, || {
        let mut buf = [0u8; 16];
        let _ = getrandom::fill(&mut buf);
        [
            u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
        ]
    })
}

fn js_json_key(v: Option<&Value>) -> String {
    match v {
        None => "undefined".to_string(),
        Some(val) => to_js_json(val),
    }
}

fn node_pair_key(n: &Value) -> String {
    let id = get(n, "id");
    let name = get(n, "name");
    let id = if id.is_some() {
        id.cloned()
    } else {
        Some(Value::Null)
    };
    let name = if name.is_some() {
        name.cloned()
    } else {
        Some(Value::Null)
    };
    // JSON.stringify([n.id, n.name]) — undefined entries become null in arrays.
    let arr_val = json_array_pair(id.unwrap_or(Value::Null), name.unwrap_or(Value::Null));
    to_js_json(&arr_val)
}

fn json_array_pair(a: Value, b: Value) -> Value {
    Value::Array(vec![a, b])
}

fn proto_name_key(n: &Value) -> String {
    let proto = get(n, "protocol");
    let name = get(n, "name");
    let proto = if proto.is_some() {
        proto.cloned()
    } else {
        Some(Value::Null)
    };
    let name = if name.is_some() {
        name.cloned()
    } else {
        Some(Value::Null)
    };
    to_js_json(&json_array_pair(
        proto.unwrap_or(Value::Null),
        name.unwrap_or(Value::Null),
    ))
}

/// `_keepNodeOrder(previous, nodes)`: sort freshly imported `nodes` back into
/// the order of `previous` (hand-sorted list). Matching passes: `[id, name]`,
/// then `id`, then unique `[protocol, name]`; new nodes keep provider order at
/// the end.
pub fn keep_node_order(previous: &[Value], nodes: &[Value]) -> Vec<Value> {
    let mut rank: Vec<Option<usize>> = vec![None; nodes.len()];
    let mut taken: Vec<bool> = vec![false; previous.len()];
    let run_pass = |key_of: &dyn Fn(&Value) -> String,
                    unique_only: bool,
                    rank: &mut Vec<Option<usize>>,
                    taken: &mut Vec<bool>| {
        let mut olds: Vec<(String, Vec<usize>)> = Vec::new();
        for (i, n) in previous.iter().enumerate() {
            if taken[i] {
                continue;
            }
            let key = key_of(n);
            if let Some((_, list)) = olds.iter_mut().find(|(k, _)| k == &key) {
                list.push(i);
            } else {
                olds.push((key, vec![i]));
            }
        }
        let mut news: Vec<(String, Vec<usize>)> = Vec::new();
        for (i, n) in nodes.iter().enumerate() {
            if rank[i].is_some() {
                continue;
            }
            let key = key_of(n);
            if let Some((_, list)) = news.iter_mut().find(|(k, _)| k == &key) {
                list.push(i);
            } else {
                news.push((key, vec![i]));
            }
        }
        for (key, list) in news {
            let Some((_, from)) = olds.iter().find(|(k, _)| k == &key) else {
                continue;
            };
            if unique_only && (from.len() > 1 || list.len() > 1) {
                continue;
            }
            for (j, node_idx) in list.iter().enumerate().take(from.len()) {
                rank[*node_idx] = Some(from[j]);
                taken[from[j]] = true;
            }
        }
    };
    run_pass(&node_pair_key, false, &mut rank, &mut taken);
    run_pass(&|n| js_json_key(get(n, "id")), false, &mut rank, &mut taken);
    run_pass(&proto_name_key, true, &mut rank, &mut taken);
    let prev_len = previous.len();
    let mut order: Vec<usize> = (0..nodes.len()).collect();
    order.sort_by_key(|&i| rank[i].unwrap_or(prev_len));
    order.into_iter().map(|i| nodes[i].clone()).collect()
}

fn hash_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^h_[0-9a-z]+(-[0-9]+)?$").unwrap())
}

fn is_hash_id(v: Option<&Value>) -> bool {
    match v {
        Some(val) => hash_id_re().is_match(&js_to_string(val)),
        None => false,
    }
}

/// `_uniqueNodeId(nodes, base)`: appends `-2`, `-3`, ... until the id is not
/// taken by a node in the same category (collisions compared as strings).
pub fn unique_node_id(nodes: &[Value], base: &str) -> String {
    let taken: Vec<&str> = nodes
        .iter()
        .filter_map(|n| match get(n, "id") {
            Some(Value::String(s)) => Some(s.as_str()),
            _ => None,
        })
        .collect();
    let mut id = base.to_string();
    let mut i = 2usize;
    while taken.iter().any(|t| *t == id) {
        id = format!("{}-{}", base, i);
        i += 1;
    }
    id
}

/// Result of [`migrate_node_ids`]: which side effects the original triggers
/// (`saveProfiles()` when `changed`, `saveActiveConfig()` when `active_changed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MigrateNodeIdsResult {
    pub changed: bool,
    pub active_changed: bool,
}

/// `_migrateNodeIds()`: converts non-hash node ids to stable
/// `h_<cyrb53(base36)>` ids per category, avoiding collisions with ids that
/// are already hash-shaped; policy-group nodes and already-migrated ids are
/// left alone. Also rewrites `active_config` if it pointed at a migrated node.
pub fn migrate_node_ids(
    profiles: &mut Value,
    active_config: &mut Option<String>,
) -> MigrateNodeIdsResult {
    let mut res = MigrateNodeIdsResult {
        changed: ensure_subscription_ids(profiles),
        ..Default::default()
    };
    let Some(pmap) = profiles.as_object_mut() else {
        return res;
    };
    let cats: Vec<String> = js_ordered_keys(pmap).into_iter().cloned().collect();
    for cat in cats {
        let Some(cat_obj) = pmap.get_mut(&cat).and_then(|v| v.as_object_mut()) else {
            continue;
        };
        let Some(Value::Array(nodes)) = cat_obj.get_mut("nodes") else {
            continue;
        };
        let mut taken: Vec<String> = nodes
            .iter()
            .filter_map(|n| match get(n, "id") {
                Some(Value::String(s)) if hash_id_re().is_match(s) => Some(s.clone()),
                _ => None,
            })
            .collect();
        for n in nodes.iter_mut() {
            if !truthy(Some(n)) || is_group_node(n) || is_hash_id(get(n, "id")) {
                continue;
            }
            let old_id = get(n, "id").cloned();
            let base = format!("h_{}", base36(cyrb53(&build_node_key(n)) as u64));
            let mut id = base.clone();
            let mut i = 2usize;
            while taken.iter().any(|t| t == &id) {
                id = format!("{}-{}", base, i);
                i += 1;
            }
            set(n, "id", sv(id.clone()));
            taken.push(id.clone());
            let old_str = match &old_id {
                Some(v) => js_to_string(v),
                None => "undefined".to_string(),
            };
            if active_config.as_deref() == Some(format!("{}:{}", cat, old_str).as_str()) {
                *active_config = Some(format!("{}:{}", cat, id));
                res.active_changed = true;
            }
            res.changed = true;
        }
    }
    res
}

/// Outcome of [`parse_and_append_nodes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AppendResult {
    /// `false` only when the input list was empty (the original returns false).
    pub ok: bool,
    pub imported: usize,
    pub active_cleared: bool,
}

/// `parseAndAppendNodes(category, xrayConfigs, url, isReload, silent)` pure
/// core: appends parsed nodes to a profile category with dedup (unless
/// `dedup === false`), stable hash ids, flag (`loc` / `locFail`) preservation
/// on reload, group-node preservation and `activeConfig` cleanup. UI side
/// effects (toasts, saving, rendering) are left to the caller.
pub fn parse_and_append_nodes(
    profiles: &mut Value,
    active_config: &mut Option<String>,
    category: &str,
    xray_configs: &[String],
    url: Option<&str>,
    is_reload: bool,
) -> AppendResult {
    let mut result = AppendResult::default();
    if xray_configs.is_empty() {
        return result;
    }
    let Some(pmap) = profiles.as_object_mut() else {
        return result;
    };
    let exists_truthy = pmap.get(category).map(|v| truthy(Some(v))).unwrap_or(false);
    // The order before this reload, for a category the user sorted by hand.
    let custom_order: Option<Vec<Value>> = if is_reload && exists_truthy {
        let cat = pmap.get(category);
        let has_custom = cat
            .and_then(|c| get(c, "customOrder"))
            .map(|v| truthy(Some(v)))
            .unwrap_or(false);
        if has_custom {
            match cat.and_then(|c| get(c, "nodes")).and_then(Value::as_array) {
                Some(nodes) => Some(nodes.clone()),
                None => Some(Vec::new()),
            }
        } else {
            None
        }
    } else {
        None
    };
    struct OldFlags {
        loc: Option<Value>,
        loc_fail: Option<Value>,
    }
    let mut old_flags: Vec<(String, OldFlags)> = Vec::new();
    if is_reload && exists_truthy {
        if let Some(cat_obj) = pmap.get_mut(category).and_then(|v| v.as_object_mut()) {
            if let Some(Value::Array(nodes)) = cat_obj.get_mut("nodes") {
                for n in nodes.iter() {
                    let loc = get(n, "loc").cloned();
                    let loc_fail = get(n, "locFail").cloned();
                    if (truthy(loc.as_ref()) || truthy(loc_fail.as_ref()))
                        && matches!(get(n, "id"), Some(Value::String(_)))
                    {
                        if let Some(Value::String(id)) = get(n, "id") {
                            if let Some(existing) = old_flags.iter_mut().find(|(k, _)| k == id) {
                                existing.1 = OldFlags { loc, loc_fail };
                            } else {
                                old_flags.push((id.clone(), OldFlags { loc, loc_fail }));
                            }
                        }
                    }
                }
                nodes.retain(is_group_node);
            }
        }
    }
    if !exists_truthy {
        let url_val = match url {
            Some(s) => sv(s),
            None => Value::Null,
        };
        pmap.insert(
            category.to_string(),
            obj(vec![("url", url_val), ("nodes", arr(vec![]))]),
        );
    } else if let Some(s) = url {
        if !s.is_empty() {
            if let Some(Value::Object(cat_obj)) = pmap.get_mut(category) {
                cat_obj.insert("url".into(), sv(s));
            }
        }
    }
    let Some(cat_obj) = pmap.get_mut(category).and_then(|v| v.as_object_mut()) else {
        return result;
    };
    let should_dedup = !matches!(cat_obj.get("dedup"), Some(Value::Bool(false)));
    let Some(Value::Array(nodes)) = cat_obj.get_mut("nodes") else {
        return result;
    };
    let mut existing_keys: Vec<String> = if should_dedup {
        nodes.iter().map(build_node_key).collect()
    } else {
        Vec::new()
    };
    let mut taken: Vec<String> = nodes
        .iter()
        .filter_map(|n| match get(n, "id") {
            Some(Value::String(s)) => Some(s.clone()),
            _ => None,
        })
        .collect();
    let mut imported = 0usize;
    for line in xray_configs {
        let Some(node) = parse_proxy_uri(line) else {
            continue;
        };
        let key = build_node_key(&node);
        if should_dedup && existing_keys.iter().any(|k| k == &key) {
            continue;
        }
        let id = hash_node_id(&node, &taken);
        taken.push(id.clone());
        // main.js parseProxyUri() gives every node a random `id` as its first
        // key; parseAndAppendNodes overwrites it in place, so the saved node
        // has `id` first followed by the parsed fields.
        let mut with_id = Map::new();
        with_id.insert("id".into(), sv(id.clone()));
        if let Value::Object(m) = &node {
            for (k, v) in m {
                with_id.insert(k.clone(), v.clone());
            }
        }
        let mut node = Value::Object(with_id);
        if let Some((_, flags)) = old_flags.iter().find(|(k, _)| k == &id) {
            if let Some(l) = &flags.loc {
                if truthy(Some(l)) {
                    set(&mut node, "loc", l.clone());
                }
            }
            if let Some(lf) = &flags.loc_fail {
                if truthy(Some(lf)) {
                    set(&mut node, "locFail", lf.clone());
                }
            }
        }
        nodes.push(node);
        if should_dedup {
            existing_keys.push(key);
        }
        imported += 1;
    }
    if let Some(prev_order) = custom_order {
        let ordered = keep_node_order(&prev_order, nodes.as_slice());
        *nodes = ordered;
    }
    if is_reload {
        if let Some(ac) = active_config.clone() {
            let prefix = format!("{}:", category);
            if ac.starts_with(&prefix) {
                let current_id = ac.split(':').nth(1).unwrap_or("");
                let still = nodes
                    .iter()
                    .any(|n| matches!(get(n, "id"), Some(Value::String(s)) if s == current_id));
                if !still {
                    *active_config = None;
                    result.active_cleared = true;
                }
            }
        }
    }
    result.ok = true;
    result.imported = imported;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extract_and_classify() {
        let vless = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#A";
        let trojan = "trojan://pw@example.com:443#B";
        let text = format!("{}\n{}\n", vless, trojan);
        assert_eq!(extract_uris_from_text(&text), vec![vless, trojan]);
        assert_eq!(
            classify_import_text(&text),
            ImportedText::Nodes(vec![vless.to_string(), trojan.to_string()])
        );
        assert_eq!(
            classify_import_text("https://sub.example.com/path"),
            ImportedText::Subscription {
                domain: "sub.example.com".into(),
                url: "https://sub.example.com/path".into()
            }
        );
        assert_eq!(classify_import_text("   "), ImportedText::Empty);
        assert_eq!(
            classify_import_text("hello world"),
            ImportedText::Nodes(vec![])
        );
        // base64-wrapped list
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
        assert_eq!(
            classify_import_text(&b64),
            ImportedText::Nodes(vec![vless.to_string(), trojan.to_string()])
        );
    }

    #[test]
    fn sub_userinfo_parsing() {
        let h =
            json!("upload=3227862256; download=49747199155; total=1073741824; expire=1798437240");
        let u = parse_sub_userinfo(Some(&h)).unwrap();
        assert_eq!(u.up, 3227862256.0);
        assert_eq!(u.down, 49747199155.0);
        assert_eq!(u.total, 1073741824.0);
        assert_eq!(u.expire, 1798437240.0);
        assert!(parse_sub_userinfo(Some(&json!("foo=bar; total=-1"))).is_none());
        assert!(parse_sub_userinfo(Some(&json!(""))).is_none());
        assert!(parse_sub_userinfo(Some(&json!(123))).is_none());
        assert!(parse_sub_userinfo(None).is_none());
        let mixed = parse_sub_userinfo(Some(&json!(" Upload = 1.5e3 ; junk; expire=abc; TOTAL=0")))
            .unwrap();
        assert_eq!(mixed.up, 1500.0);
        assert_eq!(mixed.total, 0.0);
    }

    #[test]
    fn cyrb53_is_deterministic_and_node_ids_are_stable() {
        // Values verified against main.js _cyrb53 in Node.
        assert_eq!(cyrb53(""), 3338908027751811.0);
        assert_eq!(cyrb53("hello"), 4625896200565286.0);
        assert_eq!(
            cyrb53("vless://u@example.com:443?security=tls"),
            7568717194733747.0
        );
        let node = json!({
            "protocol": "vless", "address": "example.com", "port": "443",
            "uuid": "u", "security": "tls", "rawUri": "vless://u@example.com:443?security=tls#Name"
        });
        let id = hash_node_id(&node, &[]);
        assert!(id.starts_with("h_"));
        // fragment (remark) is not part of the key
        let renamed = json!({
            "protocol": "vless", "address": "example.com", "port": "443",
            "uuid": "u", "security": "tls", "rawUri": "vless://u@example.com:443?security=tls#Other"
        });
        assert_eq!(hash_node_id(&renamed, &[]), id);
        let taken = vec![id.clone()];
        assert_eq!(hash_node_id(&node, &taken), format!("{}-2", id));
        assert_eq!(deduplicate_nodes(&[node.clone(), renamed]).len(), 1);
    }

    #[test]
    fn parse_proxy_uri_shapes() {
        let n =
            parse_proxy_uri("vless://uuid-1@example.com:8443?security=reality&type=tcp#My%20Node")
                .unwrap();
        assert_eq!(n["name"], "My Node");
        assert_eq!(n["protocol"], "vless");
        assert_eq!(n["address"], "example.com");
        assert_eq!(n["port"], "8443");
        assert_eq!(n["uuid"], "uuid-1");
        assert_eq!(n["security"], "reality");
        assert_eq!(
            n["rawUri"],
            "vless://uuid-1@example.com:8443?security=reality&type=tcp#My%20Node"
        );
        let n = parse_proxy_uri("socks5://user:pass@[2001:db8::1]:1080#S").unwrap();
        assert_eq!(n["protocol"], "socks");
        assert_eq!(n["address"], "2001:db8::1");
        assert_eq!(n["uuid"], "user");
        assert_eq!(n["rawUri"], "socks5://user:pass@[2001:db8::1]:1080#S");
        assert!(parse_proxy_uri("https://example.com").is_none());
        assert!(parse_proxy_uri("not a uri").is_none());
        assert!(parse_proxy_uri("vless://uuid@example.com:443#%E0%A4%A").is_none());
    }
}
