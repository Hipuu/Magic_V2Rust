//! Node editor helpers ported from the pure parts of `main.js`:
//! `getFullNodeDetails`, `serializeNodeDetailsToUri`, `_normalizeFinalMask`,
//! `_parseXrayWgGenkey` and `_warpReservedFromClientId`.

use crate::urlq::QueryParams;
use crate::util::{
    btoa_bytes, btoa_js, decode_base64, decode_uri_component, encode_uri_component, get,
    js_to_string, js_trim, normalize_uri_ipv6_host, number_value, parse_int_str_radix,
    parse_js_json, prop_or, sv, to_js_json, truthy, unwrap_ipv6,
};
use serde_json::{Map, Value};
use url::Url;

// ---------------------------------------------------------------------------
// Helpers for JS semantics used by the node editor
// ---------------------------------------------------------------------------

fn put(map: &mut Map<String, Value>, key: &str, value: Value) {
    map.insert(key.to_string(), value);
}

fn is_str(v: Option<&Value>, s: &str) -> bool {
    matches!(v, Some(Value::String(x)) if x == s)
}

fn truthy_opt(v: Option<&Value>) -> bool {
    truthy(v)
}

/// JS template-literal / `String(value)` conversion where a missing property
/// (`undefined`) becomes `"undefined"`.
fn jv(v: Option<&Value>) -> String {
    match v {
        None => "undefined".to_string(),
        Some(x) => js_to_string(x),
    }
}

/// `bracketIPv6(value)` followed by template-string conversion.
fn bracket_value(v: Option<&Value>) -> String {
    match v {
        None => "undefined".to_string(),
        Some(Value::String(s)) if s.contains(':') && !s.starts_with('[') => format!("[{}]", s),
        Some(other) => js_to_string(other),
    }
}

fn pct(v: Option<&Value>) -> String {
    encode_uri_component(&jv(v))
}

fn or_str(d: &Value, key: &str, default: &str) -> String {
    match get(d, key) {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => default.to_string(),
    }
}

fn or_truthy<'a>(a: Option<&'a Value>, b: Option<&'a Value>) -> Option<&'a Value> {
    if truthy(a) {
        a
    } else {
        b
    }
}

// ---------------------------------------------------------------------------
// _normalizeFinalMask
// ---------------------------------------------------------------------------

/// `_normalizeFinalMask(v)`: compact JSON of the FinalMask blob; an invalid
/// JSON string is kept verbatim, falsy values become `""`.
pub fn normalize_final_mask(v: Option<&Value>) -> String {
    let Some(val) = v else {
        return String::new();
    };
    if !truthy(Some(val)) {
        return String::new();
    }
    match val {
        Value::String(s) => match parse_js_json(s) {
            Ok(parsed) => to_js_json(&parsed),
            Err(_) => s.clone(),
        },
        other => to_js_json(other),
    }
}

fn normalize_final_mask_str(s: Option<&str>) -> String {
    match s {
        Some(text) if !text.is_empty() => match parse_js_json(text) {
            Ok(parsed) => to_js_json(&parsed),
            Err(_) => text.to_string(),
        },
        _ => String::new(),
    }
}

// ---------------------------------------------------------------------------
// URL / URLSearchParams helpers
// ---------------------------------------------------------------------------

fn replace_leading_scheme(uri: &str, schemes: &[&str]) -> Option<String> {
    let lower = uri.to_ascii_lowercase();
    for scheme in schemes {
        let prefix = format!("{}://", scheme);
        if lower.starts_with(&prefix) {
            return Some(format!("https://{}", &uri[prefix.len()..]));
        }
    }
    None
}

fn fake_http_uri(uri: &str, schemes: &[&str]) -> String {
    replace_leading_scheme(uri, schemes).unwrap_or_else(|| uri.to_string())
}

fn get_or2<'a>(p: &'a QueryParams, a: &str, b: &str) -> Option<&'a str> {
    p.get(a)
        .filter(|s| !s.is_empty())
        .or_else(|| p.get(b).filter(|s| !s.is_empty()))
}

/// `URLSearchParams` encoder/decoder subset to match `params.set` +
/// `params.toString()` byte for byte (WHATWG application/x-www-form-urlencoded).
#[derive(Clone, Default)]
struct JsSearchParams {
    pairs: Vec<(String, String)>,
}

impl JsSearchParams {
    fn new() -> Self {
        Self::default()
    }

    fn set(&mut self, key: &str, value: String) {
        if let Some(pair) = self.pairs.iter_mut().find(|(k, _)| k == key) {
            pair.1 = value;
        } else {
            self.pairs.push((key.to_string(), value));
        }
    }
}

impl std::fmt::Display for JsSearchParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let encoded = self
            .pairs
            .iter()
            .map(|(k, v)| format!("{}={}", encode_form(k), encode_form(v)))
            .collect::<Vec<_>>()
            .join("&");
        f.write_str(&encoded)
    }
}

fn encode_form(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
        }
    }
    out
}

/// JS `decodeURIComponent(u.username)` etc.: `None` means the JS call threw.
fn decode_url_part(s: &str) -> Option<String> {
    decode_uri_component(s).ok()
}

fn username_nonempty(u: &Url) -> bool {
    !u.username().is_empty()
}

fn password_nonempty(u: &Url) -> bool {
    u.password().map(|p| !p.is_empty()).unwrap_or(false)
}

// ---------------------------------------------------------------------------
// getFullNodeDetails
// ---------------------------------------------------------------------------

fn allow_insecure_vmess(c: &Value) -> bool {
    match get(c, "allowInsecure") {
        Some(Value::Bool(true)) => true,
        Some(Value::String(s)) => s == "1",
        Some(Value::Number(n)) => n.as_f64() == Some(1.0),
        _ => false,
    }
}

fn apply_vmess_details(uri: &str, d: &mut Map<String, Value>) -> Option<()> {
    let b64 = if let Some(pos) = uri.find("://") {
        let rest = &uri[pos + 3..];
        js_trim(rest.split("://").next().unwrap_or(""))
    } else {
        js_trim(uri)
    };
    let decoded = decode_base64(b64).ok()?;
    let c = parse_js_json(&decoded).ok()?;
    if c.is_null() {
        return None; // `c.add` throws before anything is assigned
    }
    put(d, "address", prop_or(get(&c, "add"), sv("")));
    put(d, "port", prop_or(get(&c, "port"), sv("443")));
    put(d, "uuid", prop_or(get(&c, "id"), sv("")));
    put(d, "encryption", prop_or(get(&c, "scy"), sv("none")));
    put(d, "network", prop_or(get(&c, "net"), sv("tcp")));
    put(d, "security", prop_or(get(&c, "tls"), sv("none")));
    put(d, "sni", prop_or(get(&c, "sni"), sv("")));
    put(d, "alpn", prop_or(get(&c, "alpn"), sv("")));
    put(d, "allowInsecure", Value::Bool(allow_insecure_vmess(&c)));
    put(d, "pcs", prop_or(get(&c, "pcs"), sv("")));
    put(d, "ech", prop_or(get(&c, "ech"), sv("")));
    put(d, "vcn", prop_or(get(&c, "vcn"), sv("")));
    let alter_id = match get(&c, "aid") {
        Some(v) => js_to_string(v),
        None => "0".to_string(),
    };
    put(d, "alterId", sv(alter_id));
    put(d, "headerType", prop_or(get(&c, "type"), sv("none")));
    let fm_val = or_truthy(get(&c, "fm"), get(&c, "finalmask"));
    put(d, "finalMask", sv(normalize_final_mask(fm_val)));

    let net = get(&c, "net").and_then(Value::as_str);
    match net {
        Some("tcp") => {
            put(d, "tcpHeaderType", prop_or(get(&c, "type"), sv("none")));
            if is_str(get(&c, "type"), "http") {
                put(d, "tcpHttpHost", prop_or(get(&c, "host"), sv("")));
                put(d, "tcpHttpPath", prop_or(get(&c, "path"), sv("/")));
            }
        }
        Some("kcp") | Some("mkcp") => {
            put(d, "kcpHeader", prop_or(get(&c, "type"), sv("none")));
            put(d, "kcpHost", prop_or(get(&c, "host"), sv("")));
            put(d, "kcpSeed", prop_or(get(&c, "seed"), sv("")));
        }
        Some("ws") => {
            put(d, "wsPath", prop_or(get(&c, "path"), sv("/")));
            put(d, "wsHost", prop_or(get(&c, "host"), sv("")));
        }
        Some("httpupgrade") => {
            put(d, "httpupgradeHost", prop_or(get(&c, "host"), sv("")));
            put(d, "httpupgradePath", prop_or(get(&c, "path"), sv("/")));
        }
        Some("xhttp") | Some("splithttp") => {
            put(d, "xhttpMode", prop_or(get(&c, "mode"), sv("auto")));
            put(d, "xhttpHost", prop_or(get(&c, "host"), sv("")));
            put(d, "xhttpPath", prop_or(get(&c, "path"), sv("/")));
            let extra = match get(&c, "extra") {
                Some(v) if truthy(Some(v)) => to_js_json(v),
                _ => String::new(),
            };
            put(d, "xhttpExtra", sv(extra));
        }
        Some("h2") | Some("http") => {
            put(d, "h2Host", prop_or(get(&c, "host"), sv("")));
            put(d, "h2Path", prop_or(get(&c, "path"), sv("/")));
        }
        Some("grpc") => {
            put(d, "grpcServiceName", prop_or(get(&c, "path"), sv("")));
            put(d, "grpcMode", prop_or(get(&c, "mode"), sv("gun")));
            put(d, "grpcAuth", prop_or(get(&c, "authority"), sv("")));
        }
        _ => {}
    }
    Some(())
}

fn apply_standard_query_fields(p: &QueryParams, d: &mut Map<String, Value>, with_xdrive: bool) {
    let network = p.get("type").filter(|s| !s.is_empty()).unwrap_or("tcp");
    put(d, "network", sv(network));
    put(
        d,
        "security",
        sv(p.get("security")
            .filter(|s| !s.is_empty())
            .unwrap_or("none")),
    );
    put(
        d,
        "flow",
        sv(p.get("flow").filter(|s| !s.is_empty()).unwrap_or("")),
    );
    put(
        d,
        "sni",
        sv(p.get("sni").filter(|s| !s.is_empty()).unwrap_or("")),
    );
    put(
        d,
        "alpn",
        sv(p.get("alpn").filter(|s| !s.is_empty()).unwrap_or("")),
    );
    put(
        d,
        "fingerprint",
        sv(p.get("fp").filter(|s| !s.is_empty()).unwrap_or("chrome")),
    );
    let insecure = p.get("insecure") == Some("1")
        || p.get("allowInsecure") == Some("1")
        || p.get("allowInsecure") == Some("true");
    put(d, "allowInsecure", Value::Bool(insecure));
    put(
        d,
        "pcs",
        sv(p.get("pcs").filter(|s| !s.is_empty()).unwrap_or("")),
    );
    put(
        d,
        "ech",
        sv(p.get("ech").filter(|s| !s.is_empty()).unwrap_or("")),
    );
    put(
        d,
        "vcn",
        sv(p.get("vcn").filter(|s| !s.is_empty()).unwrap_or("")),
    );
    put(
        d,
        "spoof",
        sv(p.get("spoof").filter(|s| !s.is_empty()).unwrap_or("")),
    );
    put(
        d,
        "spoofMethod",
        sv(p.get("spoofMethod")
            .filter(|s| !s.is_empty())
            .unwrap_or("wrong-sequence")),
    );
    put(
        d,
        "spoofCount",
        sv(p.get("spoofCount").filter(|s| !s.is_empty()).unwrap_or("1")),
    );
    put(
        d,
        "spoofTTL",
        sv(p.get("spoofTTL").filter(|s| !s.is_empty()).unwrap_or("")),
    );
    put(
        d,
        "finalMask",
        sv(normalize_final_mask_str(get_or2(p, "fm", "finalmask"))),
    );
    put(
        d,
        "vlessEncryption",
        sv(p.get("encryption")
            .filter(|s| !s.is_empty())
            .unwrap_or("none")),
    );
    match network {
        "tcp" => {
            let header = p
                .get("headerType")
                .filter(|s| !s.is_empty())
                .unwrap_or("none");
            put(d, "tcpHeaderType", sv(header));
            if header == "http" {
                put(
                    d,
                    "tcpHttpHost",
                    sv(p.get("host").filter(|s| !s.is_empty()).unwrap_or("")),
                );
                put(
                    d,
                    "tcpHttpPath",
                    sv(p.get("path").filter(|s| !s.is_empty()).unwrap_or("/")),
                );
            }
        }
        "kcp" | "mkcp" => {
            put(
                d,
                "kcpHeader",
                sv(p.get("headerType")
                    .filter(|s| !s.is_empty())
                    .unwrap_or("none")),
            );
            put(
                d,
                "kcpHost",
                sv(p.get("host").filter(|s| !s.is_empty()).unwrap_or("")),
            );
            put(
                d,
                "kcpSeed",
                sv(p.get("seed").filter(|s| !s.is_empty()).unwrap_or("")),
            );
        }
        "ws" => {
            put(
                d,
                "wsPath",
                sv(p.get("path").filter(|s| !s.is_empty()).unwrap_or("/")),
            );
            put(
                d,
                "wsHost",
                sv(p.get("host").filter(|s| !s.is_empty()).unwrap_or("")),
            );
        }
        "httpupgrade" => {
            put(
                d,
                "httpupgradeHost",
                sv(p.get("host").filter(|s| !s.is_empty()).unwrap_or("")),
            );
            put(
                d,
                "httpupgradePath",
                sv(p.get("path").filter(|s| !s.is_empty()).unwrap_or("/")),
            );
        }
        "xhttp" | "splithttp" => {
            put(
                d,
                "xhttpMode",
                sv(p.get("mode").filter(|s| !s.is_empty()).unwrap_or("auto")),
            );
            put(
                d,
                "xhttpHost",
                sv(p.get("host").filter(|s| !s.is_empty()).unwrap_or("")),
            );
            put(
                d,
                "xhttpPath",
                sv(p.get("path").filter(|s| !s.is_empty()).unwrap_or("/")),
            );
            put(d, "xhttpExtra", sv(parse_extra_param(p.get("extra"))));
        }
        "xdrive" if with_xdrive => {
            put(
                d,
                "xdriveService",
                sv(p.get("service")
                    .filter(|s| !s.is_empty())
                    .unwrap_or("google-drive")),
            );
            put(
                d,
                "xdriveFolder",
                sv(p.get("folder").filter(|s| !s.is_empty()).unwrap_or("")),
            );
            put(
                d,
                "xdriveSecrets",
                sv(p.get("secrets").filter(|s| !s.is_empty()).unwrap_or("")),
            );
            put(d, "xdriveExtra", sv(parse_extra_param(p.get("extra"))));
        }
        "h2" | "http" => {
            put(
                d,
                "h2Host",
                sv(p.get("host").filter(|s| !s.is_empty()).unwrap_or("")),
            );
            put(
                d,
                "h2Path",
                sv(p.get("path").filter(|s| !s.is_empty()).unwrap_or("/")),
            );
        }
        "grpc" => {
            put(
                d,
                "grpcServiceName",
                sv(get_or2(p, "serviceName", "path").unwrap_or("")),
            );
            put(
                d,
                "grpcMode",
                sv(p.get("mode").filter(|s| !s.is_empty()).unwrap_or("gun")),
            );
            put(
                d,
                "grpcAuth",
                sv(p.get("authority").filter(|s| !s.is_empty()).unwrap_or("")),
            );
        }
        _ => {}
    }
    if network_security_is(p, "reality") {
        put(
            d,
            "publicKey",
            sv(p.get("pbk").filter(|s| !s.is_empty()).unwrap_or("")),
        );
        put(
            d,
            "shortId",
            sv(p.get("sid").filter(|s| !s.is_empty()).unwrap_or("")),
        );
        put(
            d,
            "spiderX",
            sv(p.get("spx").filter(|s| !s.is_empty()).unwrap_or("")),
        );
        put(
            d,
            "pqv",
            sv(p.get("pqv").filter(|s| !s.is_empty()).unwrap_or("")),
        );
    }
}

fn network_security_is(p: &QueryParams, sec: &str) -> bool {
    p.get("security") == Some(sec)
}

fn parse_extra_param(extra: Option<&str>) -> String {
    match extra {
        Some(e) if !e.is_empty() => match parse_js_json(e) {
            Ok(v) => to_js_json(&v),
            Err(_) => e.to_string(),
        },
        _ => String::new(),
    }
}

fn apply_standard_details(
    uri: &str,
    protocol: Option<&str>,
    d: &mut Map<String, Value>,
) -> Option<()> {
    let normalized = normalize_uri_ipv6_host(uri);
    let fake = fake_http_uri(
        &normalized,
        &[
            "vless",
            "trojan",
            "wg",
            "wireguard",
            "hy2",
            "hysteria2",
            "masque",
            "socks5",
            "socks",
            "ss",
            "shadowsocks",
        ],
    );
    let u = Url::parse(&fake).ok()?;
    let p = QueryParams::from_url(&u);
    let uuid = decode_url_part(u.username())?;
    put(d, "uuid", sv(uuid));
    if protocol != Some("shadowsocks") && protocol != Some("ss") {
        let host = unwrap_ipv6(u.host_str().unwrap_or("")).to_string();
        put(d, "address", sv(host));
        let port = u.port().map(|x| x.to_string()).unwrap_or_default();
        put(
            d,
            "port",
            sv(if port.is_empty() {
                "443".to_string()
            } else {
                port
            }),
        );
    }
    apply_standard_query_fields(&p, d, true);
    // The generic branch fills the same query-derived fields; for xdrive it
    // DOES set xdriveExtra (only the shadowsocks query block skips xdrive).
    Some(())
}

fn apply_shadowsocks_details(
    uri: &str,
    protocol: Option<&str>,
    node: &Value,
    d: &mut Map<String, Value>,
) {
    if protocol == Some("shadowsocks") {
        // ssMethod from the URI userinfo (base64 first, then plain %-encoded)
        let method_try = (|| -> Option<()> {
            let at_idx = uri.find('@')?;
            let scheme_end = uri.find("://").map(|i| i + 3).unwrap_or(2);
            let raw_user = js_substring(uri, scheme_end, at_idx);
            let mut method: Option<String> = None;
            if let Ok(decoded) = decode_base64(&raw_user) {
                if !decoded.is_empty() {
                    if let Some(ci) = decoded.find(':') {
                        method = Some(decoded[..ci].to_string());
                    }
                }
            }
            if method.as_deref().map(|m| m.is_empty()).unwrap_or(true) {
                let plain = decode_url_part(&raw_user)?;
                if let Some(ci) = plain.find(':') {
                    method = Some(plain[..ci].to_string());
                } else {
                    method = None;
                }
            }
            if let Some(m) = method {
                if !m.is_empty() {
                    put(d, "ssMethod", sv(m));
                }
            }
            Some(())
        })();
        let _ = method_try;
        if !truthy(d.get("ssMethod")) {
            put(
                d,
                "ssMethod",
                prop_or(get(node, "security"), sv("aes-256-gcm")),
            );
        }
        put(d, "uuid", prop_or(get(node, "uuid"), sv("")));

        if let Some(q_idx) = uri.find('?') {
            let hash_idx = uri.find('#');
            let q_end = match hash_idx {
                Some(h) if h > q_idx => h,
                _ => uri.len(),
            };
            let sub = &uri[q_idx + 1..q_end];
            let p = QueryParams::parse(sub);
            if p.get("type").map(|s| !s.is_empty()).unwrap_or(false) {
                apply_standard_query_fields(&p, d, false);
            } else if let Some(plugin_str) = p.get("plugin").filter(|s| !s.is_empty()) {
                let parts: Vec<&str> = plugin_str.split(';').collect();
                if parts.first() == Some(&"v2ray-plugin") {
                    let mut opts: Vec<(String, Value)> = Vec::new();
                    for seg in parts.iter().skip(1) {
                        if seg.is_empty() {
                            continue;
                        }
                        let (k, v) = match seg.find('=') {
                            None => ((*seg).to_string(), Value::Bool(true)),
                            Some(eq) => (seg[..eq].to_string(), sv(&seg[eq + 1..])),
                        };
                        if let Some(existing) = opts.iter_mut().find(|(key, _)| key == &k) {
                            existing.1 = v;
                        } else {
                            opts.push((k, v));
                        }
                    }
                    let opt = |k: &str| -> Option<&Value> {
                        opts.iter().rev().find(|(key, _)| key == k).map(|(_, v)| v)
                    };
                    put(d, "network", sv("ws"));
                    let tls = opt("tls");
                    put(d, "security", sv(if truthy(tls) { "tls" } else { "none" }));
                    put(d, "wsHost", prop_or(opt("host"), sv("")));
                    put(d, "wsPath", prop_or(opt("path"), sv("/")));
                    if truthy(tls) {
                        put(d, "sni", prop_or(opt("host"), sv("")));
                    }
                }
            }
        }
    }
}

/// JS `uri.substring(start, end)` for byte-index inputs (swaps when
/// start > end, clamps to the string length).
fn js_substring(s: &str, start: usize, end: usize) -> String {
    let (a, b) = if start <= end {
        (start, end)
    } else {
        (end, start)
    };
    let units: Vec<u16> = s.encode_utf16().collect();
    let len = units.len();
    let a = a.min(len);
    let b = b.min(len);
    String::from_utf16_lossy(&units[a..b])
}

fn apply_wireguard_details(uri: &str, d: &mut Map<String, Value>) {
    let normalized = normalize_uri_ipv6_host(uri);
    let fixed = fake_http_uri(&normalized, &["wg", "wireguard"]);
    let Ok(u) = Url::parse(&fixed) else {
        return;
    };
    let apply = (|| -> Option<()> {
        let p = QueryParams::from_url(&u);
        let secret = if username_nonempty(&u) {
            decode_url_part(u.username())?
        } else {
            String::new()
        };
        put(d, "wgSecretKey", sv(secret));
        put(
            d,
            "wgPublicKey",
            sv(get_or2(&p, "publickey", "PublicKey").unwrap_or("")),
        );
        put(
            d,
            "wgPresharedKey",
            sv(get_or2(&p, "presharedkey", "PreSharedKey").unwrap_or("")),
        );
        put(
            d,
            "wgReserved",
            sv(p.get("reserved").filter(|s| !s.is_empty()).unwrap_or("")),
        );
        put(
            d,
            "wgLocalAddress",
            sv(get_or2(&p, "address", "ip").unwrap_or("172.16.0.2/32")),
        );
        let mtu = match p.get("mtu").filter(|s| !s.is_empty()) {
            Some(s) => sv(s),
            None => number_value(1420.0),
        };
        put(d, "wgMTU", mtu);
        Some(())
    })();
    let _ = apply;
}

fn apply_hysteria2_details(uri: &str, d: &mut Map<String, Value>) {
    let normalized = normalize_uri_ipv6_host(uri);
    let fixed = fake_http_uri(&normalized, &["hy2", "hysteria2"]);
    let Ok(u) = Url::parse(&fixed) else {
        return;
    };
    let apply = (|| -> Option<()> {
        let p = QueryParams::from_url(&u);
        let uuid = decode_url_part(u.username())?;
        put(d, "uuid", sv(uuid));
        let obfs = get_or2(&p, "obfs-password", "obfsPassword")
            .unwrap_or("")
            .to_string();
        put(d, "hy2ObfsPassword", sv(obfs.clone()));
        let obfs_t = p.get("obfs").unwrap_or("").to_lowercase();
        let obfs_type = if obfs.is_empty() {
            ""
        } else if obfs_t == "gecko" {
            "gecko"
        } else {
            "salamander"
        };
        put(d, "hy2ObfsType", sv(obfs_type));
        put(
            d,
            "hy2MinPacket",
            sv(p.get("minPacketSize")
                .filter(|s| !s.is_empty())
                .unwrap_or("")),
        );
        put(
            d,
            "hy2MaxPacket",
            sv(p.get("maxPacketSize")
                .filter(|s| !s.is_empty())
                .unwrap_or("")),
        );
        put(d, "pcs", sv(get_or2(&p, "pinSHA256", "pcs").unwrap_or("")));
        put(
            d,
            "allowInsecure",
            Value::Bool(p.get("insecure") == Some("1") || p.get("allowInsecure") == Some("1")),
        );
        put(d, "hy2Sni", sv(get_or2(&p, "sni", "peer").unwrap_or("")));
        put(
            d,
            "hy2BandwidthDown",
            sv(get_or2(&p, "down", "bandwidth").unwrap_or("")),
        );
        put(
            d,
            "hy2BandwidthUp",
            sv(p.get("up").filter(|s| !s.is_empty()).unwrap_or("")),
        );
        put(
            d,
            "hy2PortHopping",
            sv(p.get("mport").filter(|s| !s.is_empty()).unwrap_or("")),
        );
        put(
            d,
            "hy2HopInterval",
            sv(p.get("hopInterval").filter(|s| !s.is_empty()).unwrap_or("")),
        );
        put(
            d,
            "ech",
            sv(p.get("ech").filter(|s| !s.is_empty()).unwrap_or("")),
        );
        put(
            d,
            "finalMask",
            sv(normalize_final_mask_str(get_or2(&p, "fm", "finalmask"))),
        );
        Some(())
    })();
    let _ = apply;
}

fn apply_masque_details(uri: &str, d: &mut Map<String, Value>) {
    let normalized = normalize_uri_ipv6_host(uri);
    let fixed = fake_http_uri(&normalized, &["masque"]);
    let Ok(u) = Url::parse(&fixed) else {
        return;
    };
    put(d, "uuid", sv(""));
    put(d, "security", sv("tls"));
    let apply = (|d: &mut Map<String, Value>| -> Option<()> {
        let p = QueryParams::from_url(&u);
        let mq_wpub = get_or2(&p, "publickey", "wpub").unwrap_or("");
        let mq_wpk = match p.get("wpk").filter(|s| !s.is_empty()) {
            Some(s) => s.to_string(),
            None => {
                if !mq_wpub.is_empty() && username_nonempty(&u) {
                    decode_url_part(u.username())?
                } else {
                    String::new()
                }
            }
        };
        let mq_is_warp = !mq_wpk.is_empty();
        let proxy_user = if !mq_is_warp && username_nonempty(&u) {
            decode_url_part(u.username())?
        } else {
            String::new()
        };
        put(d, "proxyUsername", sv(proxy_user));
        let proxy_pass = if !mq_is_warp && password_nonempty(&u) {
            decode_url_part(u.password().unwrap_or(""))?
        } else {
            String::new()
        };
        put(d, "proxyPassword", sv(proxy_pass));
        put(d, "masqueHost", sv(p.get("host").unwrap_or("")));
        put(d, "masquePath", sv(p.get("path").unwrap_or("")));
        put(d, "masqueHeaders", sv(p.get("headers").unwrap_or("")));
        put(d, "masqueDns", sv(p.get("dns").unwrap_or("")));
        put(d, "masqueWarpPrivateKey", sv(mq_wpk));
        put(d, "masqueWarpPublicKey", sv(mq_wpub));
        put(d, "masqueAddress", sv(p.get("address").unwrap_or("")));
        put(d, "sni", sv(p.get("sni").unwrap_or("")));
        put(d, "alpn", sv(p.get("alpn").unwrap_or("")));
        put(
            d,
            "fingerprint",
            sv(p.get("fp").filter(|s| !s.is_empty()).unwrap_or("chrome")),
        );
        put(d, "pcs", sv(p.get("pcs").unwrap_or("")));
        put(d, "vcn", sv(p.get("vcn").unwrap_or("")));
        put(d, "ech", sv(""));
        put(
            d,
            "finalMask",
            sv(normalize_final_mask_str(get_or2(&p, "fm", "finalmask"))),
        );
        Some(())
    })(d);
    let _ = apply;
}

fn apply_proxy_auth_details(uri: &str, d: &mut Map<String, Value>) {
    let normalized = normalize_uri_ipv6_host(uri);
    let Ok(u) = Url::parse(&normalized) else {
        return;
    };
    let apply = (|| -> Option<()> {
        let user = if username_nonempty(&u) {
            decode_url_part(u.username())?
        } else {
            String::new()
        };
        put(d, "proxyUsername", sv(user));
        let pass = if password_nonempty(&u) {
            decode_url_part(u.password().unwrap_or(""))?
        } else {
            String::new()
        };
        put(d, "proxyPassword", sv(pass));
        Some(())
    })();
    let _ = apply;
}

/// `getFullNodeDetails(node)`: the editor form's values parsed back out of
/// `node.rawUri` (all protocol-specific branches mirrored from main.js).
/// Returns `Err` only when `node.rawUri` is not a string (the JS original
/// throws on `node.rawUri.trim()`).
pub fn get_full_node_details(node: &Value) -> Result<Value, String> {
    let uri = match get(node, "rawUri") {
        Some(Value::String(s)) => js_trim(s).to_string(),
        Some(Value::Null) => {
            return Err("Cannot read properties of null (reading 'trim')".to_string())
        }
        None => return Err("Cannot read properties of undefined (reading 'trim')".to_string()),
        Some(_) => return Err("node.rawUri.trim is not a function".to_string()),
    };
    let protocol_val = get(node, "protocol");
    let protocol = protocol_val.and_then(Value::as_str);

    let mut d: Map<String, Value> = Map::new();
    put(
        &mut d,
        "name",
        prop_or(get(node, "name"), sv("Unnamed Node")),
    );
    put(&mut d, "address", prop_or(get(node, "address"), sv("")));
    put(&mut d, "port", prop_or(get(node, "port"), sv("443")));
    put(&mut d, "uuid", prop_or(get(node, "uuid"), sv("")));
    put(&mut d, "encryption", sv("none"));
    put(&mut d, "vlessEncryption", sv("none"));
    put(&mut d, "flow", sv(""));
    put(&mut d, "network", sv("tcp"));
    put(&mut d, "tcpHeaderType", sv("none"));
    put(&mut d, "tcpHttpHost", sv(""));
    put(&mut d, "tcpHttpPath", sv("/"));
    put(&mut d, "kcpHeader", sv("none"));
    put(&mut d, "kcpHost", sv(""));
    put(&mut d, "kcpSeed", sv(""));
    put(&mut d, "wsPath", sv("/"));
    put(&mut d, "wsHost", sv(""));
    put(&mut d, "httpupgradeHost", sv(""));
    put(&mut d, "httpupgradePath", sv("/"));
    put(&mut d, "xhttpMode", sv("auto"));
    put(&mut d, "xhttpHost", sv(""));
    put(&mut d, "xhttpPath", sv("/"));
    put(&mut d, "xhttpExtra", sv(""));
    put(&mut d, "xdriveService", sv("google-drive"));
    put(&mut d, "xdriveFolder", sv(""));
    put(&mut d, "xdriveSecrets", sv(""));
    put(&mut d, "xdriveExtra", sv(""));
    put(&mut d, "finalMask", sv(""));
    put(&mut d, "h2Host", sv(""));
    put(&mut d, "h2Path", sv("/"));
    put(&mut d, "grpcMode", sv("gun"));
    put(&mut d, "grpcAuth", sv(""));
    put(&mut d, "grpcServiceName", sv(""));
    put(&mut d, "security", sv("none"));
    put(&mut d, "sni", sv(""));
    put(&mut d, "fingerprint", sv("chrome"));
    put(&mut d, "alpn", sv(""));
    put(&mut d, "publicKey", sv(""));
    put(&mut d, "shortId", sv(""));
    put(&mut d, "spiderX", sv(""));
    put(&mut d, "pqv", sv(""));
    put(&mut d, "allowInsecure", Value::Bool(false));
    put(&mut d, "pcs", sv(""));
    put(&mut d, "ech", sv(""));
    put(&mut d, "vcn", sv(""));
    put(&mut d, "spoof", sv(""));
    put(&mut d, "spoofMethod", sv("wrong-sequence"));
    put(&mut d, "spoofCount", sv("1"));
    put(&mut d, "spoofTTL", sv(""));
    put(&mut d, "alterId", sv("0"));
    put(&mut d, "headerType", sv("none"));
    put(&mut d, "wgSecretKey", sv(""));
    put(&mut d, "wgPublicKey", sv(""));
    put(&mut d, "wgPresharedKey", sv(""));
    put(&mut d, "wgReserved", sv(""));
    put(&mut d, "wgLocalAddress", sv("172.16.0.2/32"));
    put(&mut d, "hy2ObfsType", sv(""));
    put(&mut d, "hy2ObfsPassword", sv(""));
    put(&mut d, "hy2MinPacket", sv(""));
    put(&mut d, "hy2MaxPacket", sv(""));
    put(&mut d, "hy2PortHopping", sv(""));
    put(&mut d, "hy2HopInterval", sv(""));
    put(&mut d, "hy2BandwidthDown", sv(""));
    put(&mut d, "hy2BandwidthUp", sv(""));
    put(&mut d, "hy2Sni", sv(""));
    put(&mut d, "masqueHost", sv(""));
    put(&mut d, "masquePath", sv(""));
    put(&mut d, "masqueHeaders", sv(""));
    put(&mut d, "masqueDns", sv(""));
    put(&mut d, "masqueWarpPrivateKey", sv(""));
    put(&mut d, "masqueWarpPublicKey", sv(""));
    put(&mut d, "masqueAddress", sv(""));
    put(&mut d, "proxyUsername", sv(""));
    put(&mut d, "proxyPassword", sv(""));
    put(&mut d, "ssMethod", sv("aes-256-gcm"));

    if protocol == Some("vmess") {
        let _ = apply_vmess_details(&uri, &mut d);
    } else {
        let _ = apply_standard_details(&uri, protocol, &mut d);
    }

    apply_shadowsocks_details(&uri, protocol, node, &mut d);

    if protocol == Some("wireguard") {
        apply_wireguard_details(&uri, &mut d);
    }
    if protocol == Some("hysteria2") {
        apply_hysteria2_details(&uri, &mut d);
    }
    if protocol == Some("masque") {
        apply_masque_details(&uri, &mut d);
    }
    if protocol == Some("socks") || protocol == Some("http") {
        apply_proxy_auth_details(&uri, &mut d);
    }
    Ok(Value::Object(d))
}

// ---------------------------------------------------------------------------
// serializeNodeDetailsToUri
// ---------------------------------------------------------------------------

fn add_query_and_hash(mut url: String, params: &JsSearchParams, d: &Value) -> String {
    let p_str = params.to_string();
    if !p_str.is_empty() {
        url.push('?');
        url.push_str(&p_str);
    }
    if truthy(get(d, "name")) {
        url.push('#');
        url.push_str(&pct(get(d, "name")));
    }
    url
}

fn serialize_shadowsocks(d: &Value) -> Result<String, String> {
    let method = or_str(d, "ssMethod", "aes-256-gcm");
    let password = or_str(d, "uuid", "");
    let user_part = btoa_js(&format!("{}:{}", method, password))?;
    let url = format!(
        "ss://{}@{}:{}",
        user_part,
        bracket_value(get(d, "address")),
        jv(get(d, "port"))
    );
    let mut params = JsSearchParams::new();
    params.set("type", or_str(d, "network", "tcp"));
    params.set("security", or_str(d, "security", "none"));
    let security = get(d, "security");
    let is_tls = is_str(security, "tls");
    let is_reality = is_str(security, "reality");
    let network = get(d, "network");
    if is_tls || is_reality {
        if truthy_opt(get(d, "sni")) {
            params.set("sni", jv(get(d, "sni")));
        }
        if truthy_opt(get(d, "alpn")) {
            params.set("alpn", jv(get(d, "alpn")));
        }
        if truthy_opt(get(d, "fingerprint")) {
            params.set("fp", jv(get(d, "fingerprint")));
        }
        set_spoof_params(&mut params, d);
    }
    if is_tls {
        if truthy_opt(get(d, "pcs")) {
            params.set("pcs", jv(get(d, "pcs")));
        }
        if truthy_opt(get(d, "ech")) {
            params.set("ech", jv(get(d, "ech")));
        }
        if truthy_opt(get(d, "vcn")) {
            params.set("vcn", jv(get(d, "vcn")));
        }
    }
    serialize_network_params(d, network, &mut params);
    if is_reality {
        if truthy_opt(get(d, "publicKey")) {
            params.set("pbk", jv(get(d, "publicKey")));
        }
        if truthy_opt(get(d, "shortId")) {
            params.set("sid", jv(get(d, "shortId")));
        }
        if truthy_opt(get(d, "spiderX")) {
            params.set("spx", jv(get(d, "spiderX")));
        }
        if truthy_opt(get(d, "pqv")) {
            params.set("pqv", jv(get(d, "pqv")));
        }
    }
    if truthy_opt(get(d, "finalMask")) {
        params.set("fm", jv(get(d, "finalMask")));
    }
    Ok(add_query_and_hash(url, &params, d))
}

/// Spoof query params written by `serializeNodeDetailsToUri` for tls/reality.
fn set_spoof_params(params: &mut JsSearchParams, d: &Value) {
    if !truthy_opt(get(d, "spoof")) {
        return;
    }
    params.set("spoof", jv(get(d, "spoof")));
    params.set(
        "spoofMethod",
        if truthy_opt(get(d, "spoofMethod")) {
            jv(get(d, "spoofMethod"))
        } else {
            "wrong-sequence".to_string()
        },
    );
    params.set(
        "spoofCount",
        if truthy_opt(get(d, "spoofCount")) {
            jv(get(d, "spoofCount"))
        } else {
            "1".to_string()
        },
    );
    let method = get(d, "spoofMethod").and_then(Value::as_str);
    if method == Some("low-ttl") || method == Some("decoy222") {
        let raw_ttl = match get(d, "spoofTTL") {
            Some(v) => js_to_string(v),
            None => "undefined".to_string(),
        };
        if let Some(n) = parse_int_str_radix(&raw_ttl, 10) {
            if n > 0.0 {
                params.set("spoofTTL", crate::util::js_number_to_string(n));
            }
        }
    }
}

fn serialize_network_params(d: &Value, network: Option<&Value>, params: &mut JsSearchParams) {
    let net = |name: &str| is_str(network, name);
    if net("tcp") && truthy_opt(get(d, "tcpHeaderType")) && !is_str(get(d, "tcpHeaderType"), "none")
    {
        params.set("headerType", jv(get(d, "tcpHeaderType")));
        if is_str(get(d, "tcpHeaderType"), "http") {
            if truthy_opt(get(d, "tcpHttpHost")) {
                params.set("host", jv(get(d, "tcpHttpHost")));
            }
            if truthy_opt(get(d, "tcpHttpPath")) {
                params.set("path", jv(get(d, "tcpHttpPath")));
            }
        }
    } else if net("kcp") || net("mkcp") {
        if truthy_opt(get(d, "kcpHeader")) && !is_str(get(d, "kcpHeader"), "none") {
            params.set("headerType", jv(get(d, "kcpHeader")));
        }
        if truthy_opt(get(d, "kcpHost")) {
            params.set("host", jv(get(d, "kcpHost")));
        }
        if truthy_opt(get(d, "kcpSeed")) {
            params.set("seed", jv(get(d, "kcpSeed")));
        }
    } else if net("ws") {
        if truthy_opt(get(d, "wsPath")) {
            params.set("path", jv(get(d, "wsPath")));
        }
        if truthy_opt(get(d, "wsHost")) {
            params.set("host", jv(get(d, "wsHost")));
        }
    } else if net("httpupgrade") {
        if truthy_opt(get(d, "httpupgradeHost")) {
            params.set("host", jv(get(d, "httpupgradeHost")));
        }
        if truthy_opt(get(d, "httpupgradePath")) {
            params.set("path", jv(get(d, "httpupgradePath")));
        }
    } else if net("xhttp") || net("splithttp") {
        if truthy_opt(get(d, "xhttpMode")) && !is_str(get(d, "xhttpMode"), "auto") {
            params.set("mode", jv(get(d, "xhttpMode")));
        }
        if truthy_opt(get(d, "xhttpHost")) {
            params.set("host", jv(get(d, "xhttpHost")));
        }
        if truthy_opt(get(d, "xhttpPath")) {
            params.set("path", jv(get(d, "xhttpPath")));
        }
        if truthy_opt(get(d, "xhttpExtra")) {
            params.set("extra", jv(get(d, "xhttpExtra")));
        }
    } else if net("xdrive") {
        if truthy_opt(get(d, "xdriveService")) {
            params.set("service", jv(get(d, "xdriveService")));
        }
        if truthy_opt(get(d, "xdriveFolder")) {
            params.set("folder", jv(get(d, "xdriveFolder")));
        }
        if truthy_opt(get(d, "xdriveSecrets")) {
            params.set("secrets", jv(get(d, "xdriveSecrets")));
        }
        if truthy_opt(get(d, "xdriveExtra")) {
            params.set("extra", jv(get(d, "xdriveExtra")));
        }
    } else if net("h2") || net("http") {
        if truthy_opt(get(d, "h2Host")) {
            params.set("host", jv(get(d, "h2Host")));
        }
        if truthy_opt(get(d, "h2Path")) {
            params.set("path", jv(get(d, "h2Path")));
        }
    } else if net("grpc") {
        if truthy_opt(get(d, "grpcServiceName")) {
            params.set("serviceName", jv(get(d, "grpcServiceName")));
        }
        if truthy_opt(get(d, "grpcMode")) && !is_str(get(d, "grpcMode"), "gun") {
            params.set("mode", jv(get(d, "grpcMode")));
        }
        if truthy_opt(get(d, "grpcAuth")) {
            params.set("authority", jv(get(d, "grpcAuth")));
        }
    }
}

fn serialize_wireguard(d: &Value) -> String {
    let mut params = JsSearchParams::new();
    if truthy_opt(get(d, "wgPublicKey")) {
        params.set("publickey", jv(get(d, "wgPublicKey")));
    }
    if truthy_opt(get(d, "wgPresharedKey")) {
        params.set("presharedkey", jv(get(d, "wgPresharedKey")));
    }
    if truthy_opt(get(d, "wgReserved")) {
        params.set("reserved", jv(get(d, "wgReserved")));
    }
    if truthy_opt(get(d, "wgLocalAddress")) {
        params.set("address", jv(get(d, "wgLocalAddress")));
    }
    if truthy_opt(get(d, "wgMTU")) {
        params.set("mtu", jv(get(d, "wgMTU")));
    }
    let user = if truthy_opt(get(d, "wgSecretKey")) {
        pct(get(d, "wgSecretKey"))
    } else {
        String::new()
    };
    let url = format!(
        "wireguard://{}@{}:{}",
        user,
        bracket_value(get(d, "address")),
        jv(get(d, "port"))
    );
    add_query_and_hash(url, &params, d)
}

fn serialize_hysteria2(d: &Value) -> String {
    let mut params = JsSearchParams::new();
    params.set("security", "tls".to_string());
    params.set(
        "insecure",
        if truthy_opt(get(d, "allowInsecure")) {
            "1".to_string()
        } else {
            "0".to_string()
        },
    );
    if truthy_opt(get(d, "hy2ObfsPassword")) && !is_str(get(d, "hy2ObfsType"), "none") {
        let is_gecko = is_str(get(d, "hy2ObfsType"), "gecko");
        params.set(
            "obfs",
            if is_gecko { "gecko" } else { "salamander" }.to_string(),
        );
        params.set("obfs-password", jv(get(d, "hy2ObfsPassword")));
        if is_gecko {
            if truthy_opt(get(d, "hy2MinPacket")) {
                params.set("minPacketSize", jv(get(d, "hy2MinPacket")));
            }
            if truthy_opt(get(d, "hy2MaxPacket")) {
                params.set("maxPacketSize", jv(get(d, "hy2MaxPacket")));
            }
        }
    }
    if truthy_opt(get(d, "pcs")) {
        params.set("pinSHA256", jv(get(d, "pcs")));
    }
    if truthy_opt(get(d, "hy2Sni")) {
        params.set("sni", jv(get(d, "hy2Sni")));
    }
    if truthy_opt(get(d, "hy2BandwidthDown")) {
        params.set("down", jv(get(d, "hy2BandwidthDown")));
    }
    if truthy_opt(get(d, "hy2BandwidthUp")) {
        params.set("up", jv(get(d, "hy2BandwidthUp")));
    }
    if truthy_opt(get(d, "hy2PortHopping")) {
        params.set("mport", jv(get(d, "hy2PortHopping")));
    }
    if truthy_opt(get(d, "hy2HopInterval")) {
        params.set("hopInterval", jv(get(d, "hy2HopInterval")));
    }
    if truthy_opt(get(d, "ech")) {
        params.set("ech", jv(get(d, "ech")));
    }
    if truthy_opt(get(d, "finalMask")) {
        params.set("fm", jv(get(d, "finalMask")));
    }
    let user = if truthy_opt(get(d, "uuid")) {
        pct(get(d, "uuid"))
    } else {
        String::new()
    };
    let url = format!(
        "hysteria2://{}@{}:{}",
        user,
        bracket_value(get(d, "address")),
        jv(get(d, "port"))
    );
    add_query_and_hash(url, &params, d)
}

fn serialize_masque(d: &Value) -> String {
    let mut params = JsSearchParams::new();
    params.set("type", "masque".to_string());
    params.set("security", "tls".to_string());
    if truthy_opt(get(d, "masqueHost")) {
        params.set("host", jv(get(d, "masqueHost")));
    }
    if truthy_opt(get(d, "masquePath")) {
        params.set("path", jv(get(d, "masquePath")));
    }
    if truthy_opt(get(d, "masqueHeaders")) {
        params.set("headers", jv(get(d, "masqueHeaders")));
    }
    if truthy_opt(get(d, "masqueDns")) {
        params.set("dns", jv(get(d, "masqueDns")));
    }
    if truthy_opt(get(d, "masqueWarpPrivateKey")) {
        if truthy_opt(get(d, "masqueWarpPublicKey")) {
            params.set("publickey", jv(get(d, "masqueWarpPublicKey")));
        }
        if truthy_opt(get(d, "masqueAddress")) {
            params.set("address", jv(get(d, "masqueAddress")));
        }
    }
    if truthy_opt(get(d, "sni")) {
        params.set("sni", jv(get(d, "sni")));
    }
    params.set("alpn", or_str(d, "alpn", "h3"));
    if truthy_opt(get(d, "fingerprint")) && !is_str(get(d, "fingerprint"), "chrome") {
        params.set("fp", jv(get(d, "fingerprint")));
    }
    if truthy_opt(get(d, "pcs")) {
        params.set("pcs", jv(get(d, "pcs")));
    }
    if truthy_opt(get(d, "vcn")) {
        params.set("vcn", jv(get(d, "vcn")));
    }
    params.set("insecure", "0".to_string());
    params.set("allowInsecure", "0".to_string());
    if truthy_opt(get(d, "finalMask")) {
        params.set("fm", jv(get(d, "finalMask")));
    }
    let mut auth = String::new();
    if truthy_opt(get(d, "masqueWarpPrivateKey")) {
        auth = format!("{}@", pct(get(d, "masqueWarpPrivateKey")));
    } else if truthy_opt(get(d, "proxyUsername")) || truthy_opt(get(d, "proxyPassword")) {
        if truthy_opt(get(d, "proxyUsername")) {
            auth.push_str(&pct(get(d, "proxyUsername")));
        }
        if truthy_opt(get(d, "proxyPassword")) {
            auth.push(':');
            auth.push_str(&pct(get(d, "proxyPassword")));
        }
        auth.push('@');
    }
    let url = format!(
        "masque://{}{}:{}",
        auth,
        bracket_value(get(d, "address")),
        jv(get(d, "port"))
    );
    add_query_and_hash(url, &params, d)
}

fn serialize_socks_like(d: &Value, scheme: &str, with_auth: bool) -> String {
    let mut auth = String::new();
    if with_auth && truthy_opt(get(d, "proxyUsername")) {
        auth = pct(get(d, "proxyUsername"));
        if truthy_opt(get(d, "proxyPassword")) {
            auth.push(':');
            auth.push_str(&pct(get(d, "proxyPassword")));
        }
        auth.push('@');
    }
    let url = format!(
        "{}://{}{}:{}",
        scheme,
        auth,
        bracket_value(get(d, "address")),
        jv(get(d, "port"))
    );
    if truthy(get(d, "name")) {
        format!("{}#{}", url, pct(get(d, "name")))
    } else {
        url
    }
}

fn js_parse_int_or(v: Option<&Value>, digits_10: bool, default: f64) -> Value {
    debug_assert!(digits_10);
    let s = jv(v);
    let n = parse_int_str_radix(&s, 10);
    match n {
        Some(x) if x != 0.0 && !x.is_nan() => number_value(x),
        _ => number_value(default),
    }
}

fn set_optional(map: &mut Map<String, Value>, key: &str, v: Option<&Value>) {
    match v {
        Some(x) => {
            map.insert(key.to_string(), x.clone());
        }
        None => {
            // JS assignment of `undefined` to an existing property makes
            // JSON.stringify omit the key.
            map.shift_remove(key);
        }
    }
}

fn opt_assign(map: &mut Map<String, Value>, key: &str, v: Option<&Value>) {
    set_optional(map, key, v);
}

fn serialize_vmess(d: &Value) -> Result<String, String> {
    let mut c: Map<String, Value> = Map::new();
    put(&mut c, "v", sv("2"));
    set_optional(&mut c, "ps", get(d, "name"));
    set_optional(&mut c, "add", get(d, "address"));
    put(&mut c, "port", js_parse_int_or(get(d, "port"), true, 443.0));
    set_optional(&mut c, "id", get(d, "uuid"));
    put(&mut c, "aid", js_parse_int_or(get(d, "alterId"), true, 0.0));
    put(&mut c, "scy", prop_or(get(d, "encryption"), sv("none")));
    set_optional(&mut c, "net", get(d, "network"));
    let security = get(d, "security");
    let is_tls = is_str(security, "tls");
    put(&mut c, "tls", sv(if is_tls { "tls" } else { "none" }));
    if is_tls {
        set_optional(&mut c, "sni", get(d, "sni"));
        set_optional(&mut c, "alpn", get(d, "alpn"));
    } else {
        put(&mut c, "sni", sv(""));
        put(&mut c, "alpn", sv(""));
    }
    put(&mut c, "type", sv("none"));
    put(&mut c, "host", sv(""));
    put(&mut c, "path", sv(""));
    if is_tls {
        for key in ["pcs", "ech", "vcn"] {
            if truthy_opt(get(d, key)) {
                if let Some(v) = get(d, key) {
                    c.insert(key.to_string(), v.clone());
                }
            }
        }
        if truthy_opt(get(d, "spoof")) {
            c.insert(
                "spoof".into(),
                get(d, "spoof").cloned().unwrap_or(Value::Null),
            );
            let method = if truthy_opt(get(d, "spoofMethod")) {
                get(d, "spoofMethod").cloned().unwrap_or(Value::Null)
            } else {
                sv("wrong-sequence")
            };
            c.insert("spoofMethod".into(), method);
            c.insert(
                "spoofCount".into(),
                js_parse_int_or(get(d, "spoofCount"), true, 1.0),
            );
            let ttl = if truthy_opt(get(d, "spoofTTL")) {
                get(d, "spoofTTL").cloned().unwrap_or(Value::Null)
            } else {
                sv("")
            };
            c.insert("spoofTTL".into(), ttl);
        }
    }
    let network = get(d, "network");
    if is_str(network, "tcp") {
        put(&mut c, "type", prop_or(get(d, "tcpHeaderType"), sv("none")));
        if is_str(get(d, "tcpHeaderType"), "http") {
            opt_assign(&mut c, "host", get(d, "tcpHttpHost"));
            opt_assign(&mut c, "path", get(d, "tcpHttpPath"));
        }
    } else if is_str(network, "kcp") || is_str(network, "mkcp") {
        put(&mut c, "type", prop_or(get(d, "kcpHeader"), sv("none")));
        put(&mut c, "host", prop_or(get(d, "kcpHost"), sv("")));
        put(&mut c, "seed", prop_or(get(d, "kcpSeed"), sv("")));
    } else if is_str(network, "ws") {
        put(&mut c, "path", prop_or(get(d, "wsPath"), sv("/")));
        put(&mut c, "host", prop_or(get(d, "wsHost"), sv("")));
    } else if is_str(network, "httpupgrade") {
        put(&mut c, "host", prop_or(get(d, "httpupgradeHost"), sv("")));
        put(&mut c, "path", prop_or(get(d, "httpupgradePath"), sv("/")));
    } else if is_str(network, "xhttp") || is_str(network, "splithttp") {
        put(&mut c, "mode", prop_or(get(d, "xhttpMode"), sv("auto")));
        put(&mut c, "host", prop_or(get(d, "xhttpHost"), sv("")));
        put(&mut c, "path", prop_or(get(d, "xhttpPath"), sv("/")));
        if truthy_opt(get(d, "xhttpExtra")) {
            if let Ok(parsed) = parse_js_json(&jv(get(d, "xhttpExtra"))) {
                c.insert("extra".into(), parsed);
            }
        }
    } else if is_str(network, "h2") || is_str(network, "http") {
        put(&mut c, "host", prop_or(get(d, "h2Host"), sv("")));
        put(&mut c, "path", prop_or(get(d, "h2Path"), sv("/")));
    } else if is_str(network, "grpc") {
        put(&mut c, "path", prop_or(get(d, "grpcServiceName"), sv("")));
        put(&mut c, "mode", prop_or(get(d, "grpcMode"), sv("gun")));
        put(&mut c, "authority", prop_or(get(d, "grpcAuth"), sv("")));
    }
    if truthy_opt(get(d, "finalMask")) {
        if let Ok(parsed) = parse_js_json(&jv(get(d, "finalMask"))) {
            c.insert("fm".into(), parsed);
        }
    }
    let json = to_js_json(&Value::Object(c));
    Ok(format!("vmess://{}", btoa_bytes(json.as_bytes())))
}

/// `serializeNodeDetailsToUri(d, protocol)`: turns editor form values back
/// into a share URI. Key/parameter order, defaults and quirks follow main.js
/// (including leaving out fields that would be `undefined`). Returns `Err`
/// only where the JS original throws (`btoa` on non-Latin1 SS credentials).
pub fn serialize_node_details_to_uri(d: &Value, protocol: &str) -> Result<String, String> {
    if protocol == "shadowsocks" {
        return serialize_shadowsocks(d);
    }
    if protocol == "wireguard" {
        return Ok(serialize_wireguard(d));
    }
    if protocol == "hysteria2" {
        return Ok(serialize_hysteria2(d));
    }
    if protocol == "masque" {
        return Ok(serialize_masque(d));
    }
    if protocol == "socks" {
        return Ok(serialize_socks_like(d, "socks", true));
    }
    if protocol == "http" {
        return Ok(serialize_socks_like(d, "http", true));
    }
    if protocol == "vmess" {
        return serialize_vmess(d);
    }
    // vless / trojan / anything else
    let mut url = format!(
        "{}://{}@{}:{}",
        protocol,
        pct(get(d, "uuid")),
        bracket_value(get(d, "address")),
        jv(get(d, "port"))
    );
    let params = build_generic_params(d, protocol);
    let p_str = params.to_string();
    if !p_str.is_empty() {
        url.push('?');
        url.push_str(&p_str);
    }
    if truthy(get(d, "name")) {
        url.push('#');
        url.push_str(&pct(get(d, "name")));
    }
    Ok(url)
}

fn build_generic_params(d: &Value, protocol: &str) -> JsSearchParams {
    let mut params = JsSearchParams::new();
    let network = get(d, "network");
    if truthy_opt(network) && !is_str(network, "tcp") {
        params.set("type", jv(network));
    }
    let security = get(d, "security");
    if !is_str(security, "none") {
        params.set("security", jv(security));
    }
    let is_tls = is_str(security, "tls");
    let is_reality = is_str(security, "reality");
    if protocol == "vless" && truthy_opt(get(d, "flow")) && (is_tls || is_reality) {
        params.set("flow", jv(get(d, "flow")));
    }
    if is_tls || is_reality {
        if truthy_opt(get(d, "sni")) {
            params.set("sni", jv(get(d, "sni")));
        }
        if truthy_opt(get(d, "alpn")) {
            params.set("alpn", jv(get(d, "alpn")));
        }
        if truthy_opt(get(d, "fingerprint")) {
            params.set("fp", jv(get(d, "fingerprint")));
        }
        set_spoof_params(&mut params, d);
    }
    if is_tls {
        if truthy_opt(get(d, "pcs")) {
            params.set("pcs", jv(get(d, "pcs")));
        }
        if truthy_opt(get(d, "ech")) {
            params.set("ech", jv(get(d, "ech")));
        }
        if truthy_opt(get(d, "vcn")) {
            params.set("vcn", jv(get(d, "vcn")));
        }
    }
    serialize_network_params(d, network, &mut params);
    if is_reality {
        if truthy_opt(get(d, "publicKey")) {
            params.set("pbk", jv(get(d, "publicKey")));
        }
        if truthy_opt(get(d, "shortId")) {
            params.set("sid", jv(get(d, "shortId")));
        }
        if truthy_opt(get(d, "spiderX")) {
            params.set("spx", jv(get(d, "spiderX")));
        }
        if truthy_opt(get(d, "pqv")) {
            params.set("pqv", jv(get(d, "pqv")));
        }
    }
    if protocol == "vless"
        && truthy_opt(get(d, "vlessEncryption"))
        && !is_str(get(d, "vlessEncryption"), "none")
    {
        params.set("encryption", jv(get(d, "vlessEncryption")));
    }
    if truthy_opt(get(d, "finalMask")) {
        params.set("fm", jv(get(d, "finalMask")));
    }
    params
}

// ---------------------------------------------------------------------------
// WireGuard genkey / WARP reserved helpers
// ---------------------------------------------------------------------------

/// `_parseXrayWgGenkey(out)`: reads `PrivateKey:` and
/// `Password (PublicKey):` lines from `xray wg genkey` output.
/// Returns `(private_key, public_key)`.
pub fn parse_xray_wg_genkey(out: &str) -> (String, String) {
    let mut private_key = String::new();
    let mut public_key = String::new();
    for line in out.split('\n') {
        let trimmed = js_trim(line);
        if let Some(rest) = trimmed.strip_prefix("PrivateKey:") {
            private_key = js_trim(rest).to_string();
        } else if let Some(rest) = trimmed.strip_prefix("Password (PublicKey):") {
            public_key = js_trim(rest).to_string();
        }
    }
    (private_key, public_key)
}

/// Forgiving browser `atob` returning the decoded bytes (None on invalid
/// input). Mirrors WHATWG "forgiving-base64 decode".
fn browser_atob_bytes(input: &str) -> Option<Vec<u8>> {
    let cleaned: String = input
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\u{000C}' | '\r' | ' '))
        .collect();
    let mut body: &str = &cleaned;
    if body.len() % 4 == 0 {
        if let Some(stripped) = body.strip_suffix("==") {
            body = stripped;
        } else if let Some(stripped) = body.strip_suffix('=') {
            body = stripped;
        }
    }
    if body.len() % 4 == 1 {
        return None;
    }
    let mut bytes = Vec::with_capacity(body.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for c in body.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(bytes)
}

/// `_warpReservedFromClientId(clientId)`: base64 WARP client id -> its bytes
/// as comma-separated decimals (`""` when `atob` fails).
pub fn warp_reserved_from_client_id(client_id: &str) -> String {
    match browser_atob_bytes(client_id) {
        Some(bytes) => bytes
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(","),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn final_mask_normalization() {
        assert_eq!(normalize_final_mask(None), "");
        assert_eq!(normalize_final_mask(Some(&json!(null))), "");
        assert_eq!(
            normalize_final_mask(Some(&json!("{\"a\": 1}"))),
            "{\"a\":1}"
        );
        assert_eq!(normalize_final_mask(Some(&json!("not-json"))), "not-json");
        assert_eq!(
            normalize_final_mask(Some(&json!({"b": 2, "1": 1}))),
            "{\"1\":1,\"b\":2}"
        );
    }

    #[test]
    fn genkey_and_warp_helpers() {
        let (priv_k, pub_k) = parse_xray_wg_genkey("PrivateKey: abc\nPassword (PublicKey): def\n");
        assert_eq!(priv_k, "abc");
        assert_eq!(pub_k, "def");
        assert_eq!(warp_reserved_from_client_id("AQID"), "1,2,3");
        assert_eq!(warp_reserved_from_client_id("!!!"), "");
    }

    #[test]
    fn node_details_and_uri_round_trip() {
        let node = json!({
            "name": "My Node", "protocol": "vless", "address": "example.com", "port": "443",
            "uuid": "11111111-2222-3333-4444-555555555555", "security": "tls",
            "rawUri": "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com&type=ws&path=%2Fws&host=cdn.example.com#My%20Node"
        });
        let d = get_full_node_details(&node).unwrap();
        assert_eq!(d["name"], "My Node");
        assert_eq!(d["network"], "ws");
        assert_eq!(d["wsPath"], "/ws");
        assert_eq!(d["wsHost"], "cdn.example.com");
        let uri = serialize_node_details_to_uri(&d, "vless").unwrap();
        assert_eq!(uri, "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=ws&security=tls&sni=example.com&fp=chrome&path=%2Fws&host=cdn.example.com#My%20Node");
    }
}
