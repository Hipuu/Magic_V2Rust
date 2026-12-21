//! Custom Hosts / `dns.hosts` logic ported from `helper.js` and `vars.js`.

use crate::util::{
    get, is_ip_addr, is_js_whitespace, js_to_string, js_trim, split_lines_js, sv, truthy,
};
use fancy_regex::Regex as FancyRegex;
use indexmap::IndexMap;
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

/// `HOSTS_HEADER_TEXT` from `vars.js` (classic Windows hosts sample header,
/// followed by the Magic V2ray managed marker).
pub const HOSTS_HEADER_TEXT: &str = "# Copyright (c) 1993-2009 Microsoft Corp.\n#\n# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\n#\n# This file contains the mappings of IP addresses to host names. Each\n# entry should be kept on an individual line. The IP address should\n# be placed in the first column followed by the corresponding host name.\n# The IP address and the host name should be separated by at least one\n# space.\n#\n# Additionally, comments (such as these) may be inserted on individual\n# lines or following the machine name denoted by a '#' symbol.\n#\n# For example:\n#\n#      102.54.94.97     rhino.acme.com          # source server\n#       38.25.63.10     x.acme.com              # x client host\n\n# localhost name resolution is handled within DNS itself.\n#\t127.0.0.1       localhost\n#\t::1             localhost\n\n# ==== Managed by Magic V2ray below this line — edit from the Custom Hosts tab ====";

/// A value of a `dns.hosts` entry: either a list of IPs or a domain alias.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostValue {
    Ips(Vec<String>),
    Alias(String),
}

impl HostValue {
    pub fn to_json(&self) -> Value {
        match self {
            HostValue::Ips(ips) => Value::Array(ips.iter().map(|ip| sv(ip.clone())).collect()),
            HostValue::Alias(alias) => sv(alias.clone()),
        }
    }
}

pub type HostsMap = IndexMap<String, HostValue>;
/// Custom hosts before merging: `None` is the JSON `null` (delete this key).
pub type CustomHosts = IndexMap<String, Option<HostValue>>;

/// Preset DNS pins merged into every generated config (`DEFAULT_DNS_HOSTS`).
pub fn default_dns_hosts() -> Vec<(&'static str, HostValue)> {
    let ips = |list: &[&str]| HostValue::Ips(list.iter().map(|s| s.to_string()).collect());
    vec![
        ("localhost", ips(&["127.0.0.1", "::1"])),
        ("ip6-localhost", ips(&["::1"])),
        (
            "domain:gateway-magic.huskydg.dpdns.org",
            ips(&["198.18.0.1", "fdfe:dcba:9876::1", "2001:db8:7872:6179::1"]),
        ),
        (
            "domain:googleapis.cn",
            HostValue::Alias("googleapis.com".into()),
        ),
        (
            "gateway.local",
            HostValue::Alias("gateway.magicv2ray.huskydg.internal".into()),
        ),
        (
            "hakumaworld.dpdns.org",
            ips(&["198.18.0.1", "2001:db8:7872:6179::1"]),
        ),
        (
            "dns.alidns.com",
            ips(&[
                "223.5.5.5",
                "223.6.6.6",
                "2400:3200::1",
                "2400:3200:baba::1",
            ]),
        ),
        (
            "dns.sse.cisco.com",
            ips(&[
                "208.67.220.220",
                "208.67.222.222",
                "2620:119:35::35",
                "2620:119:53::53",
            ]),
        ),
        (
            "dns.umbrella.com",
            ips(&[
                "208.67.220.220",
                "208.67.222.222",
                "2620:119:35::35",
                "2620:119:53::53",
            ]),
        ),
        (
            "one.one.one.one",
            ips(&[
                "1.1.1.1",
                "1.0.0.1",
                "2606:4700:4700::1111",
                "2606:4700:4700::1001",
            ]),
        ),
        (
            "1dot1dot1dot1.cloudflare-dns.com",
            ips(&[
                "1.1.1.1",
                "1.0.0.1",
                "2606:4700:4700::1111",
                "2606:4700:4700::1001",
            ]),
        ),
        (
            "dns.cloudflare.com",
            ips(&[
                "162.159.61.8",
                "172.64.41.8",
                "2a06:98c1:52::8",
                "2803:f800:53::8",
            ]),
        ),
        (
            "cloudflare-dns.com",
            ips(&[
                "104.16.248.249",
                "104.16.249.249",
                "2606:4700::6810:f8f9",
                "2606:4700::6810:f9f9",
            ]),
        ),
        (
            "engage.cloudflareclient.com",
            ips(&["162.159.192.1", "2606:4700:d0::a29f:c001"]),
        ),
        ("doh.pub", ips(&["1.12.12.12", "120.53.53.53"])),
        ("dot.pub", ips(&["1.12.12.12", "120.53.53.53"])),
        (
            "dns.google",
            ips(&[
                "8.8.8.8",
                "8.8.4.4",
                "2001:4860:4860::8888",
                "2001:4860:4860::8844",
            ]),
        ),
        (
            "dns.quad9.net",
            ips(&["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"]),
        ),
        (
            "dns.sb",
            ips(&["45.11.45.11", "185.222.222.222", "2a09::", "2a11::"]),
        ),
        (
            "common.dot.dns.yandex.net",
            ips(&[
                "77.88.8.8",
                "77.88.8.1",
                "2a02:6b8::feed:0ff",
                "2a02:6b8:0:1::feed:0ff",
            ]),
        ),
    ]
}

fn hosts_key_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(domain|full|keyword|regexp|geosite|ext):").unwrap())
}

/// JS `split(/[\s,]+/)` with ECMAScript whitespace semantics (includes
/// U+FEFF, excludes U+0085); empty fields are dropped like `.filter(Boolean)`.
fn split_hosts_tokens(text: &str) -> Vec<String> {
    text.split(|c: char| is_js_whitespace(c) || c == ',')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

/// JS `split(/\s+/)` with ECMAScript whitespace semantics.
fn split_whitespace(text: &str) -> Vec<&str> {
    text.split(is_js_whitespace)
        .filter(|s| !s.is_empty())
        .collect()
}

/// JS plain-object assignment `obj["__proto__"] = value` never creates an own
/// property, so hosts keyed `__proto__` never appear in `dns.hosts`.
fn is_proto_key(k: &str) -> bool {
    k == "__proto__"
}

/// `normalizeHostKey(key)`: trim, lowercase and drop one trailing dot,
/// keeping the `regexp:` pattern case-sensitive.
pub fn normalize_host_key(key: &str) -> String {
    let k = js_trim(key);
    if k.is_empty() {
        return String::new();
    }
    match hosts_key_prefix_re().find(k) {
        None => strip_one_trailing_dot(&k.to_lowercase()),
        Some(m) => {
            let prefix = m.as_str().to_lowercase();
            let rest = js_trim(&k[m.end()..]);
            if prefix == "regexp:" {
                format!("{}{}", prefix, rest)
            } else {
                format!("{}{}", prefix, strip_one_trailing_dot(&rest.to_lowercase()))
            }
        }
    }
}

fn strip_one_trailing_dot(s: &str) -> String {
    s.strip_suffix('.').unwrap_or(s).to_string()
}

/// `normalizeHostValue(value)`: IP list, single domain alias, or `None`
/// (= delete the key).
pub fn normalize_host_value(value: Option<&Value>) -> Option<HostValue> {
    let v = value?;
    if v.is_null() {
        return None;
    }
    let parts: Vec<String> = match v {
        Value::Array(items) => items
            .iter()
            .map(|x| js_trim(&js_to_string(x)).to_string())
            .filter(|x| !x.is_empty())
            .collect(),
        other => {
            let text = js_to_string(other);
            text.split(|c: char| is_js_whitespace(c) || c == ',')
                .map(|s| js_trim(s).to_string())
                .filter(|s| !s.is_empty())
                .collect()
        }
    };
    if parts.is_empty() {
        return None;
    }
    let mut ips: Vec<String> = Vec::new();
    let mut domains: Vec<String> = Vec::new();
    for item in parts {
        if is_ip_addr(&item) {
            if !ips.contains(&item) {
                ips.push(item);
            }
        } else {
            domains.push(item);
        }
    }
    if !ips.is_empty() {
        return Some(HostValue::Ips(ips));
    }
    domains.into_iter().next().map(HostValue::Alias)
}

/// Result of `parseCustomHosts`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedHosts {
    pub hosts: CustomHosts,
    pub errors: Vec<String>,
}

/// Removes `(^|\s)#.*$` and trims (text-format comments need whitespace or
/// line start before `#`).
fn strip_comment_needing_space(line: &str) -> &str {
    for (i, c) in line.char_indices() {
        if c == '#' {
            let after_space = line[..i]
                .chars()
                .next_back()
                .map(is_js_whitespace)
                .unwrap_or(false);
            if i == 0 || after_space {
                return js_trim(&line[..i]);
            }
        }
    }
    js_trim(line)
}

/// `parseCustomHosts(input)`: accepts an object, a JSON string or
/// `/etc/hosts`-style text. Errors are informational; broken lines are skipped.
pub fn parse_custom_hosts(input: Option<&Value>) -> ParsedHosts {
    let mut out = ParsedHosts::default();
    if !truthy(input) {
        return out;
    }
    let raw: Value = match input {
        Some(Value::String(s)) => {
            let trimmed = js_trim(s);
            if trimmed.is_empty() {
                return out;
            }
            if trimmed.starts_with('{') {
                match serde_json::from_str::<Value>(trimmed) {
                    Ok(v) => v,
                    Err(e) => {
                        // The original surfaces the JS engine's JSON.parse text; the exact
                        // wording differs between engines (Chrome/V8/Node), so the prefix is
                        // the contract and the serde detail is appended here.
                        out.errors.push(format!("JSON: {}", e));
                        return out;
                    }
                }
            } else {
                input.cloned().unwrap_or(Value::Null)
            }
        }
        Some(other) => other.clone(),
        None => return out,
    };

    // typeof raw === "object": plain objects and arrays (index keys) both take
    // this branch in JS (`Object.entries`).
    if let Value::Object(map) = &raw {
        for (k, v) in map {
            let key = normalize_host_key(k);
            if key.is_empty() || is_proto_key(&key) {
                continue;
            }
            out.hosts.insert(key, normalize_host_value(Some(v)));
        }
        return out;
    }
    if let Value::Array(items) = &raw {
        for (i, v) in items.iter().enumerate() {
            let key = normalize_host_key(&i.to_string());
            if key.is_empty() || is_proto_key(&key) {
                continue;
            }
            out.hosts.insert(key, normalize_host_value(Some(v)));
        }
        return out;
    }

    // --- Text format ---
    let text = js_to_string(&raw);
    for (i, raw_line) in split_lines_js(&text).iter().enumerate() {
        let line = strip_comment_needing_space(raw_line);
        if line.is_empty() {
            continue;
        }
        if line.starts_with('!') || line.starts_with('-') {
            let key = normalize_host_key(&line[1..]);
            if !key.is_empty() && !is_proto_key(&key) {
                out.hosts.insert(key, None);
            }
            continue;
        }
        let parts = split_hosts_tokens(line);
        if parts.len() < 2 {
            out.errors.push(format!("L{}: \"{}\"", i + 1, line));
            continue;
        }
        if is_ip_addr(&parts[0]) {
            let ip = parts[0].clone();
            for name in &parts[1..] {
                let key = normalize_host_key(name);
                if key.is_empty() || is_proto_key(&key) {
                    continue;
                }
                let mut prev: Vec<String> = match out.hosts.get(&key) {
                    Some(Some(HostValue::Ips(v))) => v.clone(),
                    _ => Vec::new(),
                };
                if !prev.contains(&ip) {
                    prev.push(ip.clone());
                }
                out.hosts.insert(key, Some(HostValue::Ips(prev)));
            }
        } else {
            let key = normalize_host_key(&parts[0]);
            if key.is_empty() {
                out.errors.push(format!("L{}: \"{}\"", i + 1, line));
                continue;
            }
            if is_proto_key(&key) {
                continue;
            }
            let value_parts: Vec<Value> = parts[1..].iter().map(|p| sv(p.clone())).collect();
            out.hosts
                .insert(key, normalize_host_value(Some(&Value::Array(value_parts))));
        }
    }
    out
}

/// Custom entries override defaults key-by-key; `None` deletes the key.
pub fn merge_dns_hosts(base: &[(String, HostValue)], custom: &CustomHosts) -> HostsMap {
    let mut out: HostsMap = IndexMap::new();
    for (k, v) in base {
        if !is_proto_key(k) {
            out.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in custom {
        if is_proto_key(k) {
            // `delete out["__proto__"]` / `out["__proto__"] = v` hit the
            // prototype accessor unless an own data key already exists (spread
            // of a base with an own __proto__ would create one).
            if out.contains_key(k) {
                match v {
                    None => {
                        out.shift_remove(k);
                    }
                    Some(val) => {
                        out.insert(k.clone(), val.clone());
                    }
                }
            }
            continue;
        }
        match v {
            None => {
                out.shift_remove(k);
            }
            Some(val) => {
                out.insert(k.clone(), val.clone());
            }
        }
    }
    out
}

fn default_hosts_vec() -> Vec<(String, HostValue)> {
    default_dns_hosts()
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
}

/// Merges `DEFAULT_DNS_HOSTS` with the user's hosts (the Custom Hosts file
/// when non-empty, otherwise the legacy `settings.customHosts` field).
pub fn build_dns_hosts(settings: Option<&Value>, hosts_file: Option<&str>) -> HostsMap {
    let defaults = default_hosts_vec();
    let file_text = hosts_file.filter(|s| !s.is_empty());
    let custom: CustomHosts = match file_text {
        Some(text) => parse_standard_hosts_file(text)
            .into_iter()
            .map(|(k, v)| (k, Some(v)))
            .collect(),
        None => {
            let legacy = settings.and_then(|s| get(s, "customHosts"));
            parse_custom_hosts(legacy).hosts
        }
    };
    merge_dns_hosts(&defaults, &custom)
}

/// Converts the merged map into the ordered JSON object for `dns.hosts`.
pub fn hosts_map_to_json(map: &HostsMap) -> Value {
    let mut entries: Vec<(String, Value)> = Vec::with_capacity(map.len());
    for (k, v) in map {
        entries.push((k.clone(), v.to_json()));
    }
    let mut m = serde_json::Map::new();
    for (k, v) in entries {
        m.insert(k, v);
    }
    Value::Object(m)
}

// ---------------------------------------------------------------------------
// Standard /etc/hosts-file helpers
// ---------------------------------------------------------------------------

fn is_hosts_name(k: &str) -> bool {
    if k.is_empty() {
        return false;
    }
    // JS `.` in the lookahead does not match line terminators.
    if k.contains('\n') || k.contains('\r') || k.contains('\u{2028}') || k.contains('\u{2029}') {
        return false;
    }
    if k.chars().count() > 253 {
        return false;
    }
    for label in k.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        let ok_edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
        if !ok_edge(bytes[0]) || !ok_edge(bytes[bytes.len() - 1]) {
            return false;
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            return false;
        }
    }
    true
}

/// Scans the pattern for group syntax that JS `RegExp` (no flags) rejects but
/// Rust/fancy regex accepts: inline flags `(?i)`, Python names `(?P<n>a)`,
/// comments `(?#...)`, etc. JS only knows `(?:`, `(?=`, `(?!`, `(?<=`, `(?<!`
/// and `(?<name>`.
fn js_group_syntax_ok(pattern: &str) -> bool {
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    let mut in_class = false;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            i += 2;
            continue;
        }
        if in_class {
            if c == ']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        if c == '[' {
            in_class = true;
            i += 1;
            continue;
        }
        if c == '(' && chars.get(i + 1) == Some(&'?') {
            let Some(&n) = chars.get(i + 2) else {
                return false;
            };
            match n {
                ':' | '=' | '!' => {
                    i += 3;
                    continue;
                }
                '<' => {
                    let Some(&m) = chars.get(i + 3) else {
                        return false;
                    };
                    if m == '=' || m == '!' {
                        i += 4;
                        continue;
                    }
                    if !(m.is_ascii_alphabetic() || m == '_' || m == '$') {
                        return false;
                    }
                    let mut j = i + 4;
                    while j < chars.len()
                        && (chars[j].is_ascii_alphanumeric() || chars[j] == '_' || chars[j] == '$')
                    {
                        j += 1;
                    }
                    if chars.get(j) != Some(&'>') {
                        return false;
                    }
                    i = j + 1;
                    continue;
                }
                _ => return false,
            }
        }
        i += 1;
    }
    true
}

/// Rewrites Annex-B-only JS regex syntax (identity escapes such as `\q`,
/// control escapes `\cA`, backreferences to nonexistent groups / legacy octal
/// escapes) into fancy-regex syntax. Used only as a retry after the direct
/// compile failed.
fn sanitize_js_regex(pattern: &str) -> Option<String> {
    let chars: Vec<char> = pattern.chars().collect();
    // Count capturing groups (escapes and classes skipped).
    let mut groups = 0usize;
    let mut in_class = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            i += 2;
            continue;
        }
        if in_class {
            if c == ']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        if c == '[' {
            in_class = true;
            i += 1;
            continue;
        }
        if c == '(' {
            if chars.get(i + 1) == Some(&'?') {
                if chars.get(i + 2) == Some(&'<')
                    && !matches!(chars.get(i + 3), Some('=') | Some('!'))
                {
                    groups += 1;
                }
            } else {
                groups += 1;
            }
        }
        i += 1;
    }

    let mut out = String::with_capacity(pattern.len() + 8);
    let mut in_class = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c != '\\' {
            if in_class {
                if c == ']' {
                    in_class = false;
                }
            } else if c == '[' {
                in_class = true;
            }
            out.push(c);
            i += 1;
            continue;
        }
        let Some(&n) = chars.get(i + 1) else {
            out.push('\\');
            break;
        };
        // \cX control escape (X an ASCII letter) -> \xHH
        if n == 'c'
            && chars
                .get(i + 2)
                .map(|x| x.is_ascii_alphabetic())
                .unwrap_or(false)
        {
            let x = chars[i + 2];
            out.push_str(&format!("\\x{:02x}", (x as u32) % 32));
            i += 3;
            continue;
        }
        if n.is_ascii_digit() {
            let mut j = i + 1;
            let mut num = 0usize;
            while j < chars.len() && chars[j].is_ascii_digit() {
                num = num * 10 + chars[j].to_digit(10).unwrap_or(0) as usize;
                j += 1;
                if num > 1_000_000 {
                    break;
                }
            }
            if !in_class && n != '0' && num <= groups && num > 0 {
                // Real backreference: keep the single-digit form (fancy-regex
                // resolves \1..\9; multi-digit refs are rare in hosts keys).
                out.push('\\');
                out.push(n);
                i += 2;
                continue;
            }
            if n == '8' || n == '9' {
                out.push(n);
                i += 2;
                continue;
            }
            // Legacy octal escape (outside a class only digits 0-7, max 3 digits, <= 0o377)
            let mut val = 0u32;
            let mut k = i + 1;
            let mut count = 0;
            while k < chars.len() && count < 3 && ('0'..='7').contains(&chars[k]) {
                let next = val * 8 + chars[k].to_digit(8).unwrap_or(0);
                if next > 0o377 {
                    break;
                }
                val = next;
                k += 1;
                count += 1;
            }
            out.push_str(&format!("\\x{{{:x}}}", val));
            i = k;
            continue;
        }
        // Escapes that both engines understand stay untouched.
        let keep = matches!(
            n,
            'd' | 'D' | 's' | 'S' | 'w' | 'W' | 'b' | 'B' | 'f' | 'n' | 'r' | 't' | 'v' | 'x' | 'u'
        ) || !n.is_ascii_alphanumeric();
        if keep {
            out.push('\\');
            out.push(n);
        } else {
            // JS identity escape (\q, \p, \k, \e, ...): the backslash is dropped.
            out.push(n);
        }
        i += 2;
    }
    Some(out)
}

/// JS-compatible `new RegExp(pattern)` validity check (no flags).
fn js_regexp_valid(pattern: &str) -> bool {
    if !js_group_syntax_ok(pattern) {
        return false;
    }
    if FancyRegex::new(pattern).is_ok() {
        return true;
    }
    if let Some(sanitized) = sanitize_js_regex(pattern) {
        if sanitized != pattern && FancyRegex::new(&sanitized).is_ok() {
            return true;
        }
    }
    false
}

/// Compiles a JS `new RegExp(pattern, flags)` subset (case-insensitive flag)
/// with the same JS-syntax validation + Annex-B sanitizing retry as
/// `is_usable_hosts_key`. Returns `None` for patterns JS would reject (and for
/// exotic patterns both engines cannot share).
pub(crate) fn compile_js_regexp(
    pattern: &str,
    case_insensitive: bool,
) -> Option<fancy_regex::Regex> {
    if !js_group_syntax_ok(pattern) {
        return None;
    }
    let build = |p: &str| {
        fancy_regex::RegexBuilder::new(p)
            .case_insensitive(case_insensitive)
            .build()
            .ok()
    };
    if let Some(r) = build(pattern) {
        return Some(r);
    }
    if let Some(sanitized) = sanitize_js_regex(pattern) {
        if sanitized != pattern {
            if let Some(r) = build(&sanitized) {
                return Some(r);
            }
        }
    }
    None
}

/// `isUsableHostsKey`: whether a normalized hosts key can be emitted into
/// `dns.hosts` without making Xray reject the whole config.
pub fn is_usable_hosts_key(key: &str) -> bool {
    if key.is_empty() {
        return false;
    }
    if let Some(m) = hosts_key_prefix_re().find(key) {
        let prefix = m.as_str().to_lowercase();
        let rest = &key[m.end()..];
        if rest.is_empty() {
            return false;
        }
        return match prefix.as_str() {
            "regexp:" => js_regexp_valid(rest),
            "geosite:" | "ext:" => true,
            _ => is_hosts_name(rest),
        };
    }
    is_hosts_name(key) && !is_ip_addr(key)
}

/// `isUsableHostsIp`: plain IPv4/IPv6 without a `%zone` suffix.
pub fn is_usable_hosts_ip(ip: &str) -> bool {
    !ip.contains('%') && is_ip_addr(ip)
}

fn strip_comment_any(line: &str) -> &str {
    match line.find('#') {
        Some(i) => js_trim(&line[..i]),
        None => js_trim(line),
    }
}

/// ICU `en-US` primary weights for the characters legal in normalized hosts
/// keys (UCA order: space, `_`, `-`, punctuation, `$`, digits, letters),
/// followed by an uppercase-before-lowercase tertiary pass. Mirrors
/// `String.prototype.localeCompare` used by `parseHostsEntries`.
fn collation_rank(c: char) -> u32 {
    match c {
        ' ' => 1,
        '_' => 2,
        '-' => 3,
        ',' => 4,
        ';' => 5,
        ':' => 6,
        '!' => 7,
        '?' => 8,
        '.' => 9,
        '\'' => 10,
        '"' => 11,
        '(' => 12,
        ')' => 13,
        '[' => 14,
        ']' => 15,
        '{' => 16,
        '}' => 17,
        '@' => 18,
        '*' => 19,
        '/' => 20,
        '\\' => 21,
        '&' => 22,
        '#' => 23,
        '%' => 24,
        '`' => 25,
        '^' => 26,
        '+' => 27,
        '<' => 28,
        '=' => 29,
        '>' => 30,
        '|' => 31,
        '~' => 32,
        '$' => 33,
        '0'..='9' => 40 + (c as u32 - '0' as u32),
        'a'..='z' => 60 + (c as u32 - 'a' as u32),
        'A'..='Z' => 60 + (c as u32 - 'A' as u32),
        _ => 200 + (c as u32),
    }
}

fn locale_compare_en(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let mut ia = a.chars();
    let mut ib = b.chars();
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => break,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(ca), Some(cb)) => {
                let ra = collation_rank(ca);
                let rb = collation_rank(cb);
                if ra != rb {
                    return ra.cmp(&rb);
                }
            }
        }
    }
    // Tertiary level: uppercase sorts before lowercase.
    for (ca, cb) in a.chars().zip(b.chars()) {
        if ca != cb {
            let ua = ca.is_ascii_uppercase();
            let ub = cb.is_ascii_uppercase();
            if ua != ub {
                return if ua {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
        }
    }
    Ordering::Equal
}

/// `parseStandardHostsFile`: parses a real hosts file into
/// `hostname -> [ip, ...]` for `dns.hosts`. Invalid lines are dropped.
pub fn parse_standard_hosts_file(text: &str) -> IndexMap<String, HostValue> {
    let mut hosts: IndexMap<String, HostValue> = IndexMap::new();
    for raw_line in split_lines_js(text) {
        let line = strip_comment_any(raw_line);
        if line.is_empty() {
            continue;
        }
        let parts = split_whitespace(line);
        if parts.len() < 2 {
            continue;
        }
        let ip = parts[0];
        if !is_usable_hosts_ip(ip) {
            continue;
        }
        for name in &parts[1..] {
            let key = normalize_host_key(name);
            if key.is_empty() || is_proto_key(&key) || !is_usable_hosts_key(&key) {
                continue;
            }
            match hosts.get_mut(&key) {
                Some(HostValue::Ips(prev)) => {
                    if !prev.iter().any(|x| x == ip) {
                        prev.push(ip.to_string());
                    }
                }
                _ => {
                    hosts.insert(key, HostValue::Ips(vec![ip.to_string()]));
                }
            }
        }
    }
    hosts
}

/// Parsed valid data line for the hosts list UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsDataLine {
    pub ip: String,
    pub hostnames: Vec<String>,
}

/// `parseStandardHostsDataLine`: `None` when the line is not a valid mapping.
pub fn parse_standard_hosts_data_line(line: &str) -> Option<HostsDataLine> {
    let clean = strip_comment_any(line);
    if clean.is_empty() {
        return None;
    }
    let parts = split_whitespace(clean);
    if parts.len() < 2 {
        return None;
    }
    let ip = parts[0];
    if !is_usable_hosts_ip(ip) {
        return None;
    }
    let hostnames: Vec<String> = parts[1..]
        .iter()
        .map(|n| normalize_host_key(n))
        .filter(|k| !k.is_empty() && is_usable_hosts_key(k))
        .collect();
    if hostnames.is_empty() {
        return None;
    }
    Some(HostsDataLine {
        ip: ip.to_string(),
        hostnames,
    })
}

/// `parseHostsEntries`: whole file -> sorted `(domain, ips)` entries.
pub fn parse_hosts_entries(text: &str) -> Vec<(String, Vec<String>)> {
    let mut map: IndexMap<String, Vec<String>> = IndexMap::new();
    for raw_line in split_lines_js(text) {
        let Some(parsed) = parse_standard_hosts_data_line(raw_line) else {
            continue;
        };
        for domain in parsed.hostnames {
            let ips = map.entry(domain).or_default();
            if !ips.iter().any(|x| x == &parsed.ip) {
                ips.push(parsed.ip.clone());
            }
        }
    }
    let mut entries: Vec<(String, Vec<String>)> = map.into_iter().collect();
    entries.sort_by(|a, b| locale_compare_en(&a.0, &b.0));
    entries
}

/// `serializeHostsFile`: entries back into the full file text under the
/// standard header, one `ip<TAB>domain` line per IP.
pub fn serialize_hosts_file(entries: &[(String, Vec<String>)]) -> String {
    let mut lines: Vec<String> = Vec::new();
    for (domain, ips) in entries {
        for ip in ips {
            lines.push(format!("{}\t{}", ip, domain));
        }
    }
    let mut out = String::from(HOSTS_HEADER_TEXT);
    out.push('\n');
    if !lines.is_empty() {
        out.push_str(&lines.join("\n"));
        out.push('\n');
    }
    out
}

/// Parsed `dns.hosts` JSON object for the final config.
pub fn build_dns_hosts_json(settings: Option<&Value>, hosts_file: Option<&str>) -> Value {
    let map = build_dns_hosts(settings, hosts_file);
    let mut m = serde_json::Map::new();
    for (k, v) in map {
        m.insert(k, v.to_json());
    }
    Value::Object(m)
}
