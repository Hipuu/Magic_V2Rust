//! JavaScript-compatible primitives used by the ported WebUI logic.
//!
//! `helper.js` leans on JS coercion rules (`||`, `String(x)`, `+x`,
//! `parseInt`, `encodeURIComponent`, `new URL`, `URLSearchParams`). The
//! functions here reproduce exactly the corners those helpers rely on so the
//! generated JSON matches the original byte for byte.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use regex::Regex;
use serde_json::{Map, Number, Value};
use std::sync::OnceLock;

/// JS `String.prototype.trim`: Unicode whitespace plus U+FEFF (BOM).
pub fn js_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}')
}

/// JS truthiness of a JSON value (`undefined` is represented by `None`).
pub fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0 && !f.is_nan()).unwrap_or(false),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

/// JS `a || b` where `b` is a `Value`.
pub fn or_value(a: Option<&Value>, b: Value) -> Value {
    if truthy(a) {
        a.cloned().unwrap_or(b)
    } else {
        b
    }
}

/// JS `a || "default"` followed by string use.
pub fn or_str(a: Option<&Value>, default: &str) -> String {
    if truthy(a) {
        a.map(js_to_string).unwrap_or_else(|| default.to_string())
    } else {
        default.to_string()
    }
}

/// JS `String(value)`.
pub fn js_to_string(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => js_number_to_string(n.as_f64().unwrap_or(f64::NAN)),
        Value::String(s) => s.clone(),
        Value::Array(items) => items
            .iter()
            .map(|x| {
                if x.is_null() {
                    String::new()
                } else {
                    js_to_string(x)
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".to_string(),
    }
}

/// JS `Number.prototype.toString()` (base 10), good enough for the values
/// that flow through URI/config handling.
pub fn js_number_to_string(n: f64) -> String {
    if n.is_nan() {
        return "NaN".to_string();
    }
    if n == 0.0 {
        return "0".to_string();
    }
    if n.is_infinite() {
        return if n > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
    }
    if n.fract() == 0.0 && n.abs() < 1e21 {
        return format!("{:.0}", n);
    }
    let abs = n.abs();
    if abs < 1e-6 || abs >= 1e21 {
        // JS switches to exponential notation and includes a '+' for positive exponents.
        let s = format!("{:e}", n);
        if let Some((m, e)) = s.split_once('e') {
            if e.starts_with('-') {
                return format!("{}e{}", m, e);
            }
            return format!("{}e+{}", m, e);
        }
        return s;
    }
    format!("{}", n)
}

/// JS unary `+value`; `None` represents `NaN`.
pub fn to_number(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Null => Some(0.0),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        Value::Number(n) => n.as_f64(),
        Value::String(s) => parse_js_number(s),
        Value::Array(_) | Value::Object(_) => None,
    }
}

/// JS `Number(string)`.
pub fn parse_js_number(s: &str) -> Option<f64> {
    let t = js_trim(s);
    if t.is_empty() {
        return Some(0.0);
    }
    if t == "Infinity" || t == "+Infinity" {
        return Some(f64::INFINITY);
    }
    if t == "-Infinity" {
        return Some(f64::NEG_INFINITY);
    }
    let lower = t.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("0x") {
        return u64::from_str_radix(hex, 16).ok().map(|x| x as f64);
    }
    if let Some(oct) = lower.strip_prefix("0o") {
        return u64::from_str_radix(oct, 8).ok().map(|x| x as f64);
    }
    if let Some(bin) = lower.strip_prefix("0b") {
        return u64::from_str_radix(bin, 2).ok().map(|x| x as f64);
    }
    // Reject the Rust-only spellings that JS does not accept.
    if lower.contains("inf") || lower.contains("nan") {
        return None;
    }
    t.parse::<f64>().ok()
}

/// JS `parseInt(value)` (radix 10 or auto). `None` represents NaN.
pub fn parse_int(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
        Value::Number(n) => n.as_f64(),
        Value::String(s) => parse_int_str(s),
    }
}

/// JS `parseInt(string)` without an explicit radix.
pub fn parse_int_str(s: &str) -> Option<f64> {
    let t = js_trim_start(s);
    let lower = t.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("0x") {
        let digits: String = hex.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
        if digits.is_empty() {
            return None;
        }
        return u64::from_str_radix(&digits, 16).ok().map(|x| x as f64);
    }
    let mut chars = t.chars().peekable();
    let mut sign = 1.0_f64;
    if let Some(&c) = chars.peek() {
        if c == '-' {
            sign = -1.0;
            chars.next();
        } else if c == '+' {
            chars.next();
        }
    }
    let digits: String = chars.take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<f64>().ok().map(|x| sign * x)
}

fn js_trim_start(s: &str) -> &str {
    s.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}')
}

/// JS `parseInt(x, 10)` truncated to i64 (for ports, MTUs, counters).
pub fn parse_int_i64(v: Option<&Value>) -> Option<i64> {
    parse_int(v).and_then(f64_to_i64_trunc)
}

pub fn parse_int_str_i64(s: &str) -> Option<i64> {
    parse_int_str(s).and_then(f64_to_i64_trunc)
}

/// ECMAScript ToInt32-ish truncation used for `parseInt` results in integer
/// contexts. Out-of-range values clamp instead of wrapping (callers validate).
pub fn f64_to_i64_trunc(f: f64) -> Option<i64> {
    if f.is_nan() || f.is_infinite() {
        return None;
    }
    let t = f.trunc();
    if t >= i64::MIN as f64 && t <= i64::MAX as f64 {
        Some(t as i64)
    } else {
        None
    }
}

/// Builds a JSON number from an `f64`; NaN becomes `Null` like JSON.stringify.
pub fn number_value(f: f64) -> Value {
    if f.is_finite() {
        if f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_992.0 {
            Value::Number(Number::from(f as i64))
        } else {
            Number::from_f64(f)
                .map(Value::Number)
                .unwrap_or(Value::Null)
        }
    } else {
        Value::Null
    }
}

/// js `+value` as a JSON value (NaN -> null).
pub fn to_number_value(v: Option<&Value>) -> Value {
    match to_number(v) {
        Some(f) => number_value(f),
        None => Value::Null,
    }
}

/// `value === true` in JS.
pub fn is_true(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Bool(true)))
}

/// `value === false` in JS (missing value is NOT false).
pub fn is_false(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Bool(false)))
}

/// `value === "string"` (takes `&Value` so it composes with `Option::and_then`).
pub fn as_str(v: &Value) -> Option<&str> {
    v.as_str()
}

/// Object property lookup (None for non-objects).
pub fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|o| o.get(key))
}

/// Nested property lookup path; None if any step is missing.
pub fn get_path<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut cur = v;
    for p in path {
        cur = get(cur, p)?;
    }
    Some(cur)
}

/// Shallow clone of a JSON object, or an empty object for non-objects.
pub fn object_or_empty(v: Option<&Value>) -> Map<String, Value> {
    v.and_then(Value::as_object).cloned().unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Percent encoding / decoding with JS semantics
// ---------------------------------------------------------------------------

/// JS `encodeURIComponent`.
pub fn encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        let c = b as char;
        if c.is_ascii_alphanumeric()
            || matches!(c, '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')')
        {
            out.push(c);
        } else {
            out.push('%');
            out.push_str(&format!("{:02X}", b));
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// JS `decodeURIComponent`; `Err("URI malformed")` matches the JS URIError.
pub fn decode_uri_component(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                // fewer than two characters after '%'
                return Err("URI malformed".to_string());
            }
            let h = hex_val(bytes[i + 1]).ok_or_else(|| "URI malformed".to_string())?;
            let l = hex_val(bytes[i + 2]).ok_or_else(|| "URI malformed".to_string())?;
            out.push((h << 4) | l);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "URI malformed".to_string())
}

/// Node `Buffer.from(str, "base64").toString("utf-8")` equivalent used by
/// `decodeBase64`: accepts URL-safe alphabet, tolerates missing padding and
/// ignores characters outside the alphabet.
pub fn decode_base64(s: &str) -> String {
    let mut cleaned = String::with_capacity(s.len() + 3);
    // Whitespace is ignored anywhere; '-' / '_' map to the standard alphabet.
    for c in js_trim(s).chars() {
        if c.is_whitespace() {
            continue;
        }
        match c {
            '-' => cleaned.push('+'),
            '_' => cleaned.push('/'),
            _ => cleaned.push(c),
        }
    }
    // Node stops at the first character outside the base64 alphabet.
    let valid: String = cleaned
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/' || *c == '=')
        .collect();
    let trimmed = valid.trim_end_matches('=');
    // Decode as many full quartets as possible; leftovers are ignored like Node.
    let mut bytes = Vec::with_capacity(trimmed.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for c in trimmed.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

pub fn try_decode_base64(s: &str) -> Option<String> {
    let out = decode_base64(s);
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Web `btoa(str)`: treats the JS string as Latin-1 code units. Callers pass
/// strings whose code units are bytes (vmess JSON) or ASCII.
pub fn btoa_bytes(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

/// Web `btoa` on a Rust UTF-8 string: encode each UTF-16 code unit <= 0xFF as a
/// byte; chars above 0xFF make btoa throw `InvalidCharacterError` (the caller
/// reports it through `Error: ...`).
pub fn btoa_js(s: &str) -> Result<String, String> {
    let mut bytes = Vec::with_capacity(s.len());
    for u in s.encode_utf16() {
        if u > 0xFF {
            return Err("InvalidCharacterError: The string to be encoded contains characters outside of the Latin1 range.".to_string());
        }
        bytes.push(u as u8);
    }
    Ok(B64.encode(bytes))
}

// ---------------------------------------------------------------------------
// IP helpers (ported regexes)
// ---------------------------------------------------------------------------

fn ipv4_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$").unwrap()
    })
}

fn ipv6_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^[0-9a-f:]+(\.[0-9.]+)?(%[A-Za-z0-9_.-]+)?$").unwrap())
}

pub fn is_ipv4_addr(s: &str) -> bool {
    ipv4_re().is_match(s)
}

pub fn is_ipv6_addr(s: &str) -> bool {
    s.contains(':') && ipv6_re().is_match(s)
}

pub fn is_ip_addr(s: &str) -> bool {
    is_ipv4_addr(s) || is_ipv6_addr(s)
}

pub fn unwrap_ipv6(host: &str) -> &str {
    if host.len() > 2 && host.starts_with('[') && host.ends_with(']') {
        &host[1..host.len() - 1]
    } else {
        host
    }
}

pub fn bracket_ipv6(address: &str) -> String {
    if address.contains(':') && !address.starts_with('[') {
        format!("[{}]", address)
    } else {
        address.to_string()
    }
}

fn uri_scheme_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^([a-zA-Z][a-zA-Z0-9+.-]*://(?:[^@/?#]*@)?)([^/?#]+)([/?#].*)?$").unwrap()
    })
}

fn trailing_port_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(.*):([0-9]{1,5})$").unwrap())
}

/// Adds brackets around a bare IPv6 host in the authority of a URI (see
/// `normalizeUriIPv6Host` in helper.js).
pub fn normalize_uri_ipv6_host(uri: &str) -> String {
    let Some(caps) = uri_scheme_re().captures(uri) else {
        return uri.to_string();
    };
    let prefix = caps.get(1).map(|m| m.as_str()).unwrap_or("");
    let authority = caps.get(2).map(|m| m.as_str()).unwrap_or("");
    let rest = caps.get(3).map(|m| m.as_str()).unwrap_or("");
    if authority.starts_with('[') || authority.matches(':').count() < 2 {
        return uri.to_string();
    }
    let (host, port) = match trailing_port_re().captures(authority) {
        Some(c) => (
            c.get(1).map(|m| m.as_str()).unwrap_or("").to_string(),
            format!(":{}", c.get(2).map(|m| m.as_str()).unwrap_or("")),
        ),
        None => (authority.to_string(), String::new()),
    };
    format!("{}[{}]{}{}", prefix, host, port, rest)
}

/// Splits text on `/\r?\n/` like JS `String.split`.
pub fn split_lines_js(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            let end = if i > start && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            out.push(&text[start..end]);
            start = i + 1;
        }
        i += 1;
    }
    out.push(&text[start..]);
    out
}

// ---------------------------------------------------------------------------
// JSON object builder helper (keeps JS insertion order with preserve_order)
// ---------------------------------------------------------------------------

pub fn obj(entries: Vec<(&str, Value)>) -> Value {
    let mut m = Map::new();
    for (k, v) in entries {
        m.insert(k.to_string(), v);
    }
    Value::Object(m)
}

pub fn arr(items: Vec<Value>) -> Value {
    Value::Array(items)
}

pub fn sv(s: impl Into<String>) -> Value {
    Value::String(s.into())
}

/// Inserts `key: value` into a JSON object value (no-op when not an object).
pub fn set(v: &mut Value, key: &str, val: Value) {
    if let Value::Object(m) = v {
        m.insert(key.to_string(), val);
    }
}

/// Removes a key from a JSON object value, if present, keeping the order of
/// the remaining keys (JS `delete obj.key`). `serde_json::Map::remove` is a
/// swap-remove with `preserve_order`, so `shift_remove` is required here.
pub fn remove(v: &mut Value, key: &str) {
    if let Value::Object(m) = v {
        m.shift_remove(key);
    }
}

/// `Object.assign(target, source)` for JSON objects.
pub fn assign(target: &mut Value, source: &Value) {
    if let (Value::Object(t), Value::Object(s)) = (target, source) {
        for (k, v) in s {
            t.insert(k.clone(), v.clone());
        }
    }
}

/// Appends encoded bytes as a hex string (for token generation).
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_helpers() {
        assert!(is_ipv4_addr("1.2.3.4"));
        assert!(is_ipv4_addr("0.0.0.0"));
        assert!(!is_ipv4_addr("256.1.1.1"));
        assert!(!is_ipv4_addr("01.2.3.4"));
        assert!(is_ipv6_addr("::1"));
        assert!(is_ipv6_addr("fe80::1%wlan0"));
        assert!(!is_ipv6_addr("abc"));
        assert!(is_ipv6_addr("::ffff:1.2.3.4"));
    }

    #[test]
    fn ipv6_host_normalization() {
        assert_eq!(
            normalize_uri_ipv6_host("vless://uuid@2001:db8::1:443?x=1#h"),
            "vless://uuid@[2001:db8::1]:443?x=1#h"
        );
        assert_eq!(
            normalize_uri_ipv6_host("wg://key@2606:4700::1:51820"),
            "wg://key@[2606:4700::1]:51820"
        );
        assert_eq!(
            normalize_uri_ipv6_host("http://example.com:8080/x"),
            "http://example.com:8080/x"
        );
        assert_eq!(normalize_uri_ipv6_host("not a uri"), "not a uri");
    }

    #[test]
    fn base64_tolerance() {
        assert_eq!(decode_base64("aGVsbG8="), "hello");
        assert_eq!(decode_base64("aGVsbG8"), "hello");
        assert_eq!(decode_base64("  aGVs bG8=  "), "hello");
        assert_eq!(decode_base64("!!!"), "");
    }

    #[test]
    fn decode_uri_component_matches_js() {
        assert_eq!(decode_uri_component("p%40ss").unwrap(), "p@ss");
        assert_eq!(decode_uri_component("%E2%9C%93").unwrap(), "✓");
        assert!(decode_uri_component("%E2%9C").is_err());
        assert!(decode_uri_component("%zz").is_err());
        assert!(decode_uri_component("abc%").is_err());
    }
}
