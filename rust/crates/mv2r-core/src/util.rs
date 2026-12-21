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

/// ECMAScript whitespace (`\s` / `trim`): Unicode WhiteSpace + line
/// terminators + U+FEFF, but **not** U+0085 NEL (which Rust's
/// `char::is_whitespace` includes and JS does not).
pub fn is_js_whitespace(c: char) -> bool {
    (c.is_whitespace() && c != '\u{0085}') || c == '\u{FEFF}'
}

/// JS `String.prototype.trim`.
pub fn js_trim(s: &str) -> &str {
    s.trim_matches(is_js_whitespace)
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
    let val = v?;
    match val {
        Value::Null => Some(0.0),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        Value::Number(n) => n.as_f64(),
        Value::String(s) => parse_js_number(s),
        // ToPrimitive: arrays become their comma-joined string (`+[]` = 0,
        // `+[443]` = 443); plain objects become "[object Object]" -> NaN.
        Value::Array(_) => parse_js_number(&js_to_string(val)),
        Value::Object(_) => None,
    }
}

/// Parses a base-N integer string as f64 (correctly rounded for decimal,
/// sequential for other radices like JS's digit accumulation).
fn parse_radix_digits(digits: &str, radix: u32) -> Option<f64> {
    if digits.is_empty() {
        return None;
    }
    if radix == 10 {
        return digits.parse::<f64>().ok();
    }
    let mut value = 0.0_f64;
    for c in digits.chars() {
        value = value * radix as f64 + c.to_digit(radix)? as f64;
    }
    Some(value)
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
        if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        return parse_radix_digits(hex, 16);
    }
    if let Some(oct) = lower.strip_prefix("0o") {
        if oct.is_empty() || !oct.chars().all(|c| ('0'..='7').contains(&c)) {
            return None;
        }
        return parse_radix_digits(oct, 8);
    }
    if let Some(bin) = lower.strip_prefix("0b") {
        if bin.is_empty() || !bin.chars().all(|c| c == '0' || c == '1') {
            return None;
        }
        return parse_radix_digits(bin, 2);
    }
    // Reject the Rust-only spellings that JS does not accept.
    if lower.contains("inf") || lower.contains("nan") {
        return None;
    }
    t.parse::<f64>().ok()
}

/// JS `parseInt(value, radix)`; radix 0 means "auto" (0x -> hex, else 10).
/// `None` represents NaN. Numbers go through `String(n)` first, so
/// `parseInt(1.9)` is 1, `parseInt(1e21)` is 1 and `parseInt(8.5)` is 8.
pub fn parse_int_radix(v: Option<&Value>, radix: u32) -> Option<f64> {
    match v? {
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
        Value::Number(n) => parse_int_str_radix(&js_number_to_string(n.as_f64()?), radix),
        Value::String(s) => parse_int_str_radix(s, radix),
    }
}

/// JS `parseInt(value)` (auto radix). `None` represents NaN.
pub fn parse_int(v: Option<&Value>) -> Option<f64> {
    parse_int_radix(v, 0)
}

/// JS `parseInt(string)` without an explicit radix.
pub fn parse_int_str(s: &str) -> Option<f64> {
    parse_int_str_radix(s, 0)
}

/// JS `parseInt(string, radix)`.
pub fn parse_int_str_radix(s: &str, radix: u32) -> Option<f64> {
    let t = js_trim_start(s);
    let mut rest = t;
    let mut sign = 1.0_f64;
    if let Some(r) = rest.strip_prefix('-') {
        sign = -1.0;
        rest = r;
    } else if let Some(r) = rest.strip_prefix('+') {
        rest = r;
    }
    let mut r = radix;
    fn strip_hex(x: &str) -> Option<&str> {
        x.strip_prefix("0x").or_else(|| x.strip_prefix("0X"))
    }
    if r == 0 {
        if let Some(h) = strip_hex(rest) {
            r = 16;
            rest = h;
        } else {
            r = 10;
        }
    } else if r == 16 {
        if let Some(h) = strip_hex(rest) {
            rest = h;
        }
    }
    if !(2..=36).contains(&r) {
        return None;
    }
    let digits: String = rest.chars().take_while(|c| c.is_digit(r)).collect();
    parse_radix_digits(&digits, r).map(|x| sign * x)
}

fn js_trim_start(s: &str) -> &str {
    s.trim_start_matches(is_js_whitespace)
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

/// `decodeBase64(str)` in the Android WebView: URL-safe alphabet mapped to
/// standard, ASCII whitespace ignored, missing padding tolerated, then
/// `atob` + UTF-8 `decodeURIComponent`. Invalid characters or invalid UTF-8
/// therefore return `Err` (the original throws; `tryDecodeBase64` returns
/// null).
pub fn decode_base64(s: &str) -> Result<String, String> {
    const BAD: &str = "InvalidCharacterError: The string to be decoded is not correctly encoded.";
    // helper.js: str.trim().replace(/-/g,'+').replace(/_/g,'/'); while (len % 4) str += '=';
    let mut padded: Vec<char> = js_trim(s)
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    while padded.len() % 4 != 0 {
        padded.push('=');
    }
    // atob strips ASCII whitespace anywhere, then applies forgiving-base64.
    let cleaned: String = padded
        .into_iter()
        .filter(|c| !matches!(c, '\t' | '\n' | '\u{000C}' | '\r' | ' '))
        .collect();
    if cleaned.chars().count() % 4 == 1 {
        return Err(BAD.to_string());
    }
    let mut body: &str = &cleaned;
    if let Some(stripped) = body.strip_suffix("==") {
        body = stripped;
    } else if let Some(stripped) = body.strip_suffix('=') {
        body = stripped;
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
            _ => return Err(BAD.to_string()),
        };
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    String::from_utf8(bytes).map_err(|_| "URIError: URI malformed".to_string())
}

pub fn try_decode_base64(s: &str) -> Option<String> {
    match decode_base64(s) {
        Ok(out) if !out.is_empty() => Some(out),
        _ => None,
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

/// JS `Object.assign(target, source)` with full JS own-enumerable-key
/// semantics for arbitrary JSON values: objects copy string keys, arrays copy
/// index keys, strings copy per-code-unit index keys, primitives copy nothing.
/// `__proto__` is skipped because `[[Set]]` on a plain object never creates an
/// own property for it.
pub fn js_object_assign(target: &mut Value, source: &Value) {
    let Value::Object(t) = target else {
        return;
    };
    let mut put = |k: String, v: Value| {
        if k != "__proto__" {
            t.insert(k, v);
        }
    };
    match source {
        Value::Object(map) => {
            for (k, v) in map {
                put(k.clone(), v.clone());
            }
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                put(i.to_string(), v.clone());
            }
        }
        Value::String(s) => {
            for (i, unit) in s.encode_utf16().enumerate() {
                let ch = String::from_utf16(&[unit]).unwrap_or_else(|_| "\u{FFFD}".to_string());
                put(i.to_string(), Value::String(ch));
            }
        }
        _ => {}
    }
}

/// JS truthiness of an object property value with a default `Value`.
pub fn prop_or(v: Option<&Value>, default: Value) -> Value {
    if truthy(v) {
        v.cloned().unwrap_or(default)
    } else {
        default
    }
}

// ---------------------------------------------------------------------------
// JS JSON.stringify-compatible serialization
// ---------------------------------------------------------------------------

/// Canonical array-index property name per ECMAScript OrdinaryOwnPropertyKeys:
/// "0", "1", ... up to 2^32 - 2 (no leading zeros, no sign, no decimals).
pub(crate) fn js_array_index(key: &str) -> Option<u32> {
    if key.is_empty() || key.len() > 10 {
        return None;
    }
    if key.len() > 1 && key.starts_with('0') {
        return None;
    }
    if !key.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = key.parse().ok()?;
    if n < 4_294_967_295 {
        Some(n as u32)
    } else {
        None
    }
}

/// Own keys of a JSON object in JavaScript enumeration order: integer-index
/// keys first in ascending numeric order, then all other keys in insertion
/// order. `JSON.stringify` (and `Object.keys`) always use this order.
pub fn js_ordered_keys(map: &Map<String, Value>) -> Vec<&String> {
    let mut indices: Vec<(u32, &String)> = Vec::new();
    let mut rest: Vec<&String> = Vec::new();
    for k in map.keys() {
        match js_array_index(k) {
            Some(n) => indices.push((n, k)),
            None => rest.push(k),
        }
    }
    indices.sort_by_key(|(n, _)| *n);
    indices.into_iter().map(|(_, k)| k).chain(rest).collect()
}

/// Property names present on `Object.prototype` (the `in` operator and plain
/// property reads see them on every `{}`). Used to keep `key in obj` and
/// `obj[key] || ...` quirks from main.js.
pub(crate) fn is_object_prototype_member(key: &str) -> bool {
    matches!(
        key,
        "__proto__"
            | "constructor"
            | "hasOwnProperty"
            | "isPrototypeOf"
            | "propertyIsEnumerable"
            | "toLocaleString"
            | "toString"
            | "valueOf"
            | "__defineGetter__"
            | "__defineSetter__"
            | "__lookupGetter__"
            | "__lookupSetter__"
    )
}

/// `JSON.parse(text)` with JS number normalization: parsed numbers are IEEE-754
/// doubles, so integral values (`1.0`, `1e3`, ...) stringify without a
/// fractional part (serde_json would keep `1.0`).
pub fn parse_js_json(text: &str) -> Result<Value, String> {
    let mut v: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    normalize_js_numbers(&mut v);
    Ok(v)
}

fn normalize_js_numbers(v: &mut Value) {
    match v {
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if f == 0.0 {
                    *n = Number::from(0);
                } else if f.is_finite() && f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_992.0 {
                    *n = Number::from(f as i64);
                }
            }
        }
        Value::Array(items) => {
            for x in items {
                normalize_js_numbers(x);
            }
        }
        Value::Object(map) => {
            for (_, x) in map.iter_mut() {
                normalize_js_numbers(x);
            }
        }
        _ => {}
    }
}

/// `serde::Serialize` adapter that emits objects in JavaScript key order.
struct JsOrdered<'a>(&'a Value);

impl serde::Serialize for JsOrdered<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};
        match self.0 {
            Value::Object(map) => {
                let mut m = serializer.serialize_map(Some(map.len()))?;
                for k in js_ordered_keys(map) {
                    m.serialize_entry(k, &JsOrdered(&map[k]))?;
                }
                m.end()
            }
            Value::Array(items) => {
                let mut a = serializer.serialize_seq(Some(items.len()))?;
                for v in items {
                    a.serialize_element(&JsOrdered(v))?;
                }
                a.end()
            }
            other => other.serialize(serializer),
        }
    }
}

/// `JSON.stringify(value, null, 2)` with JS property ordering (integer-index
/// keys first, ascending), matching order and whitespace of the original.
pub fn to_js_json_pretty(value: &Value) -> String {
    let mut buf = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b"  ");
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, formatter);
    match serde::Serialize::serialize(&JsOrdered(value), &mut ser) {
        Ok(()) => String::from_utf8(buf).unwrap_or_default(),
        Err(_) => String::new(),
    }
}

/// `JSON.stringify(value)` compact form with JS property ordering.
pub fn to_js_json(value: &Value) -> String {
    serde_json::to_string(&JsOrdered(value)).unwrap_or_default()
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
        assert_eq!(decode_base64("aGVsbG8=").unwrap(), "hello");
        assert_eq!(decode_base64("aGVsbG8").unwrap(), "hello");
        // helper.js pads before atob by string length, so inner whitespace
        // changes the padding count and the browser atob rejects the result.
        assert!(decode_base64("  aGVs bG8=  ").is_err());
        // Browser-faithful failures (atob + UTF-8 decodeURIComponent).
        assert!(decode_base64("!!!").is_err());
        assert!(decode_base64("aGVs!bG8=").is_err());
        assert!(decode_base64("aGVs=bG8").is_err());
        assert!(decode_base64("//8=").is_err());
        assert!(try_decode_base64("//8=").is_none());
    }

    #[test]
    fn js_object_key_order_puts_integer_indices_first() {
        let mut m = Map::new();
        m.insert("path".into(), Value::String("/x".into()));
        m.insert("2".into(), Value::String("b".into()));
        m.insert("1".into(), Value::String("a".into()));
        m.insert("01".into(), Value::String("kept-in-order".into()));
        m.insert("host".into(), Value::String("h".into()));
        m.insert("4294967295".into(), Value::String("not-an-index".into()));
        let s = to_js_json(&Value::Object(m));
        assert_eq!(
            s,
            r#"{"1":"a","2":"b","path":"/x","01":"kept-in-order","host":"h","4294967295":"not-an-index"}"#
        );
    }

    #[test]
    fn parse_int_matches_js_radix_and_truncation() {
        assert_eq!(parse_int_radix(Some(&Value::from(1.9)), 10), Some(1.0));
        assert_eq!(parse_int_radix(Some(&Value::from(1e21)), 10), Some(1.0));
        assert_eq!(parse_int_radix(Some(&Value::from("0x10")), 10), Some(0.0));
        assert_eq!(parse_int(Some(&Value::from("0x10"))), Some(16.0));
        assert_eq!(parse_int(Some(&Value::from(" 42xyz"))), Some(42.0));
        assert_eq!(parse_int(Some(&Value::from(true))), None);
        assert_eq!(to_number(Some(&Value::Array(vec![]))), Some(0.0));
        assert_eq!(
            to_number(Some(&Value::Array(vec![Value::from(443)]))),
            Some(443.0)
        );
        assert_eq!(
            to_number(Some(&Value::Array(vec![
                Value::from(443),
                Value::from(8443)
            ]))),
            None
        );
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
