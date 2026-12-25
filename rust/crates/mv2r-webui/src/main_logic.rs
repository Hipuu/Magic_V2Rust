//! Pure logic extracted from `main.js` that was still unported after U8c:
//! custom-config validation, outbound / DNS host collection, edit-form JSON
//! checks, routing-rule helpers, reorder helpers, subscription usage
//! formatting, policy-group meta, Shizuku error text, About links.
//!
//! Everything here is host-testable and verified against the reference
//! `main.js` functions by `rust/tools/webui-oracle.mjs` (`main_logic.json`).
//! The DOM glue for these helpers lives in [`crate::main_shell`],
//! [`crate::hoststab`] and [`crate::logtab`].

use mv2r_core::hosts::{
    normalize_host_key, parse_custom_hosts, parse_hosts_entries, serialize_hosts_file, HostValue,
};
use mv2r_core::routing_ui::policy_group_nodes;
use mv2r_core::settings::dns_setting;
use mv2r_core::settings_migrate::strip_mark255;
use mv2r_core::util::{
    is_ip_addr, is_js_whitespace, js_to_string, js_trim, parse_int_str, parse_js_json, to_js_json,
    to_js_json_pretty, truthy,
};
use regex::Regex;
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::sync::OnceLock;
use wasm_bindgen::prelude::*;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::JsCast;

pub const LOCAL_DNS_HOST: &str = "localdns";
pub const RESERVED_LOCAL_NAMES: [&str; 4] = [
    "localhost",
    "localdns",
    "gateway.local",
    "dns-gateway.local",
];

// ---------------------------------------------------------------------------
// DNS / outbound domain collection
// ---------------------------------------------------------------------------

fn reserved_suffix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\.(?:local|localhost|localdomain)$").unwrap())
}

/// `_isReservedLocalName(name)`.
pub fn is_reserved_local_name(name: &str) -> bool {
    let h = js_trim(name).to_lowercase();
    let h = h.strip_suffix('.').unwrap_or(&h).to_string();
    if h.is_empty() {
        return false;
    }
    if RESERVED_LOCAL_NAMES.contains(&h.as_str()) {
        return true;
    }
    reserved_suffix_re().is_match(&h)
}

/// `_hostOf(v)`: host part of `"host"`, `"host:port"`, `"[v6]:port"` or a
/// URL-ish string.
pub fn host_of(v: &str) -> String {
    let mut h = js_trim(v).to_string();
    if h.is_empty() {
        return String::new();
    }
    if let Some(idx) = scheme_end(&h) {
        h = h[idx..].to_string();
    }
    if let Some(idx) = h.find(['/', '?', '#']) {
        h.truncate(idx);
    }
    if let Some(rest) = h.strip_prefix('[') {
        return match rest.find(']') {
            Some(i) if i > 0 => rest[..i].to_string(),
            _ => String::new(),
        };
    }
    if h.matches(':').count() == 1 {
        if let Some(i) = h.find(':') {
            h.truncate(i);
        }
    }
    h
}

/// `^[a-z][a-z0-9+.-]*://` (case-insensitive) — returns the byte offset after
/// the `://` when the string starts with a URI scheme.
fn scheme_end(h: &str) -> Option<usize> {
    let bytes = h.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    let mut i = 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphanumeric() || b == b'+' || b == b'.' || b == b'-' {
            i += 1;
        } else {
            break;
        }
    }
    if h[i..].starts_with("://") {
        Some(i + 3)
    } else {
        None
    }
}

fn sysdns_domain_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$",
        )
        .unwrap()
    })
}

/// `SYSDNS_DOMAIN_RE.test(h)`: regexp + `(?=.{1,253}$)` lookahead.
pub fn is_sysdns_domain(h: &str) -> bool {
    let len = h.chars().count();
    if !(1..=253).contains(&len) {
        return false;
    }
    sysdns_domain_re().is_match(h)
}

fn domain_candidate(h: &str) -> bool {
    !h.is_empty()
        && is_sysdns_domain(h)
        && !is_ip_addr(h)
        && h.find('.').map(|i| i > 0).unwrap_or(false)
        && !is_reserved_local_name(h)
}

/// `_collectOutboundDomains(cfg)`.
pub fn collect_outbound_domains(cfg: &Value) -> Vec<String> {
    const SKIP_PROTO: [&str; 4] = ["freedom", "blackhole", "dns", "loopback"];
    const KEYS: [&str; 4] = ["address", "endpoint", "server", "host"];
    fn walk(o: &Value, depth: i64, found: &mut Vec<String>) {
        if !truthy(Some(o)) || depth > 6 {
            return;
        }
        match o {
            Value::Array(items) => {
                for x in items {
                    walk(x, depth + 1, found);
                }
            }
            Value::Object(map) => {
                for k in mv2r_core::util::js_ordered_keys(map) {
                    let v = &map[k];
                    if let (Value::String(s), true) = (v, KEYS.contains(&k.as_str())) {
                        let h = host_of(s).to_lowercase();
                        if domain_candidate(&h) && !found.contains(&h) {
                            found.push(h);
                        }
                    } else if truthy(Some(v)) && (v.is_object() || v.is_array()) {
                        walk(v, depth + 1, found);
                    }
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    if let Some(Value::Array(outbounds)) = cfg.get("outbounds") {
        for ob in outbounds {
            if !truthy(Some(ob)) {
                continue;
            }
            let proto = ob.get("protocol").and_then(Value::as_str).unwrap_or("");
            if SKIP_PROTO.contains(&proto) {
                continue;
            }
            if let Some(settings) = ob.get("settings") {
                walk(settings, 0, &mut found);
            }
        }
    }
    found
}

/// `_collectDnsServerDomains(cfg)`.
pub fn collect_dns_server_domains(cfg: &Value) -> Vec<String> {
    let mut found = Vec::new();
    let Some(Value::Array(servers)) = cfg.get("dns").and_then(|d| d.get("servers")) else {
        return found;
    };
    for s in servers {
        let addr = match s {
            Value::String(s) => s.clone(),
            Value::Object(_) => match s.get("address") {
                Some(Value::String(a)) => a.clone(),
                _ => String::new(),
            },
            _ => String::new(),
        };
        if addr.is_empty() {
            continue;
        }
        let h = host_of(&addr).to_lowercase();
        if domain_candidate(&h) && h != "localhost" && h != "fakedns" && !found.contains(&h) {
            found.push(h);
        }
    }
    found
}

/// Parsed JSON value of `ksu.getSystemDnsServers()` -> usable server list
/// (the body of `_getSystemDnsServers` after `JSON.parse`).
pub fn system_dns_servers(v: Option<&Value>) -> Vec<String> {
    let Some(Value::Array(arr)) = v else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for x in arr {
        let raw = if truthy(Some(x)) {
            js_to_string(x)
        } else {
            String::new()
        };
        let trimmed = js_trim(&raw);
        let ip = match trimmed.find('%') {
            Some(i) => &trimmed[..i],
            None => trimmed,
        };
        if ip.is_empty() || ip == "0.0.0.0" || ip == "::" || !is_ip_addr(ip) {
            continue;
        }
        if !out.iter().any(|s| s == ip) {
            out.push(ip.to_string());
        }
    }
    out
}

/// `_getSystemDnsServers()` over the raw bridge return value (missing bridge /
/// thrown / invalid JSON all yield `[]`).
pub fn parse_system_dns_servers(json_text: &str) -> Vec<String> {
    match serde_json::from_str::<Value>(json_text) {
        Ok(v) => system_dns_servers(Some(&v)),
        Err(_) => Vec::new(),
    }
}

fn split_outbound_dns_entries(raw: &str) -> Vec<String> {
    raw.split(|c: char| is_js_whitespace(c) || c == ',' || c == ';')
        .map(js_trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// `_getOutboundResolverServers()`: resolver IPs for the pre-connect lookup.
/// `settings` is `advSettings`; `system_servers` is the already-filtered
/// result of `_getSystemDnsServers()`.
pub fn outbound_resolver_servers(settings: &Value, system_servers: &[String]) -> Vec<String> {
    if dns_setting(Some(settings), "dnsSystemResolveOutbound") != Value::Bool(false) {
        return system_servers.to_vec();
    }
    let raw = match dns_setting(Some(settings), "dnsOutboundDomain") {
        Value::String(s) => s,
        _ => String::new(),
    };
    let mut entries = split_outbound_dns_entries(&raw);
    if entries.is_empty() {
        entries.push(LOCAL_DNS_HOST.to_string());
    }
    let mut out: Vec<String> = Vec::new();
    let mut add = |ip: &str| {
        if !ip.is_empty() && !out.iter().any(|s| s == ip) {
            out.push(ip.to_string());
        }
    };
    for entry in &entries {
        if host_of(entry).to_lowercase() == LOCAL_DNS_HOST {
            for s in system_servers {
                add(s);
            }
            continue;
        }
        let host = host_of(entry);
        let host = match host.find('%') {
            Some(i) => host[..i].to_string(),
            None => host,
        };
        if host.is_empty() || host == "0.0.0.0" || host == "::" {
            continue;
        }
        if is_ip_addr(&host) {
            add(&host);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// validateCustomConfig
// ---------------------------------------------------------------------------

/// An i18n lookup with its interpolation variables (`t(key, params)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nMsg {
    pub key: &'static str,
    pub params: Vec<(String, String)>,
}

impl I18nMsg {
    pub fn new(key: &'static str) -> Self {
        I18nMsg {
            key,
            params: Vec::new(),
        }
    }

    pub fn param(key: &'static str, name: &str, value: impl Into<String>) -> Self {
        I18nMsg {
            key,
            params: vec![(name.to_string(), value.into())],
        }
    }

    pub fn render(&self, lang: &str) -> String {
        let owned: Vec<(&str, &str)> = self
            .params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        crate::i18n::tr_for(lang, self.key, &owned)
    }
}

#[derive(Debug, Clone)]
pub struct ValidateEnv {
    pub non_root: bool,
    pub socks_test_addr: String,
    pub socks_test_port: String,
}

impl Default for ValidateEnv {
    fn default() -> Self {
        ValidateEnv {
            non_root: false,
            socks_test_addr: "127.17.1.3".to_string(),
            socks_test_port: "808".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateResult {
    pub ok: bool,
    pub config: String,
    pub error: Option<I18nMsg>,
    pub warnings: Vec<I18nMsg>,
}

impl ValidateResult {
    fn err(key: &'static str, warnings: Vec<I18nMsg>) -> Self {
        ValidateResult {
            ok: false,
            config: String::new(),
            error: Some(I18nMsg::new(key)),
            warnings,
        }
    }
}

fn strict_str(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str)
}

/// JS `String(x || '')`.
fn string_or_empty(v: Option<&Value>) -> String {
    match v {
        Some(x) if truthy(Some(x)) => js_to_string(x),
        _ => String::new(),
    }
}

fn mark_is_255(o: &Value) -> bool {
    o.get("streamSettings")
        .and_then(|s| s.get("sockopt"))
        .and_then(|s| s.get("mark"))
        .and_then(Value::as_f64)
        == Some(255.0)
}

/// `customConfigTemplate()` (vars.js): the starting Pro-mode config, with the
/// page's `socks-test-in` endpoint substituted.
pub fn custom_config_template_default(socks_addr: &str, socks_port: &str) -> String {
    format!(
        r##"{{
  "log": {{
    "loglevel": "warning"
  }},
  "dns": {{
    "servers": ["1.1.1.1", "8.8.8.8"],
    "queryStrategy": "UseIPv4"
  }},
  "inbounds": [
    {{
      "tag": "socks-test-in",
      "port": {socks_port},
      "listen": "{socks_addr}",
      "protocol": "socks",
      "settings": {{ "auth": "noauth", "udp": true }},
      "sniffing": {{ "enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": false }}
    }},
    {{
      "tag": "tun-in",
      "protocol": "tun",
      "settings": {{ "name": "xraytun0", "mtu": 1350 }},
      "sniffing": {{ "enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": false }}
    }}
  ],
  "outbounds": [
    {{
      "tag": "proxy",
      "protocol": "vless",
      "settings": {{
        "vnext": [
          {{
            "address": "example.com",
            "port": 443,
            "users": [
              {{ "id": "00000000-0000-0000-0000-000000000000", "encryption": "none", "flow": "" }}
            ]
          }}
        ]
      }},
      "streamSettings": {{
        "network": "tcp",
        "security": "tls",
        "tlsSettings": {{ "serverName": "example.com" }},
        "sockopt": {{ "domainStrategy": "UseIP", "happyEyeballs": {{ "interleave": 2, "maxConcurrentTry": 4, "tryDelayMs": 250 }} }}
      }}
    }},
    {{
      "tag": "direct",
      "protocol": "freedom",
      "streamSettings": {{
        "sockopt": {{ "domainStrategy": "UseIP", "happyEyeballs": {{ "interleave": 2, "maxConcurrentTry": 4, "tryDelayMs": 250 }} }}
      }}
    }},
    {{
      "tag": "block",
      "protocol": "freedom",
      "settings": {{ "firewall": [{{ "action": "block", "delay": 0, "logLevel": "none", "reply": {{ "type": "http" }} }}] }}
    }}
  ],
  "routing": {{
    "domainStrategy": "IPIfNonMatch",
    "rules": [
      {{ "type": "field", "port": 53, "outboundTag": "direct" }},
      {{ "type": "field", "ip": ["geoip:private"], "domain": ["geosite:private"], "outboundTag": "direct" }},
      {{ "type": "field", "inboundTag": ["socks-test-in", "tun-in"], "network": "tcp,udp", "outboundTag": "proxy" }}
    ]
  }}
}}"##
    )
}

/// `validateCustomConfig(text)`: structural sanity check of a hand-written
/// `config.v3.json`. Errors/warnings carry i18n keys + params; the returned
/// config is the pretty-printed JSON with `sockopt.mark = 255` removed.
pub fn validate_custom_config(text: &str, env: &ValidateEnv) -> ValidateResult {
    let mut warnings: Vec<I18nMsg> = Vec::new();
    let raw = js_trim(text);
    if raw.is_empty() {
        return ValidateResult::err("pro_err_empty", warnings);
    }
    let mut cfg = match parse_js_json(raw) {
        Ok(v) => v,
        Err(reason) => {
            return ValidateResult {
                ok: false,
                config: String::new(),
                error: Some(I18nMsg::param("pro_err_json", "reason", reason)),
                warnings,
            }
        }
    };
    if !cfg.is_object() {
        return ValidateResult {
            ok: false,
            config: String::new(),
            error: Some(I18nMsg::param(
                "pro_err_json",
                "reason",
                "root is not an object",
            )),
            warnings,
        };
    }

    let inbounds: Vec<Value> = cfg
        .get("inbounds")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let outbounds: Vec<Value> = cfg
        .get("outbounds")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    if outbounds.is_empty() {
        return ValidateResult::err("pro_err_no_outbounds", warnings);
    }

    let tun_in = inbounds
        .iter()
        .find(|i| truthy(Some(i)) && strict_str(i.get("protocol")) == Some("tun"));
    let Some(tun_in) = tun_in else {
        return ValidateResult::err("pro_err_no_tun", warnings);
    };
    let tun_name_ok = tun_in
        .get("settings")
        .filter(|s| s.is_object())
        .and_then(|s| s.get("name"))
        .and_then(Value::as_str)
        == Some("xraytun0");
    if !tun_name_ok {
        return ValidateResult::err("pro_err_tun_name", warnings);
    }
    if strict_str(tun_in.get("tag")) != Some("tun-in") {
        warnings.push(I18nMsg::new("pro_warn_tun_tag"));
    }

    let dialing: Vec<&Value> = outbounds
        .iter()
        .filter(|o| {
            truthy(Some(o))
                && strict_str(o.get("protocol")) != Some("blackhole")
                && strict_str(o.get("protocol")) != Some("dns")
        })
        .collect();
    for o in dialing {
        if mark_is_255(o) {
            let tag = match o.get("tag") {
                Some(v) if truthy(Some(v)) => js_to_string(v),
                _ => match o.get("protocol") {
                    Some(v) if truthy(Some(v)) => js_to_string(v),
                    _ => "?".to_string(),
                },
            };
            warnings.push(I18nMsg::param("pro_warn_mark", "tag", tag));
        }
    }
    strip_mark255(&mut cfg);

    let socks_in = inbounds.iter().find(|i| {
        truthy(Some(i))
            && strict_str(i.get("protocol")) == Some("socks")
            && strict_str(i.get("tag")) == Some("socks-test-in")
    });
    let mut socks_listen = None;
    match socks_in {
        None => warnings.push(I18nMsg::new("pro_warn_no_socks")),
        Some(s) => {
            socks_listen = Some(s);
            if !env.non_root {
                let port = string_or_empty(s.get("port"));
                let listen_ok = strict_str(s.get("listen")) == Some(env.socks_test_addr.as_str());
                if port != env.socks_test_port || !listen_ok {
                    warnings.push(I18nMsg::new("pro_warn_socks_addr"));
                }
            }
        }
    }
    let _ = socks_listen;

    if !outbounds
        .iter()
        .any(|o| truthy(Some(o)) && strict_str(o.get("tag")) == Some("direct"))
    {
        warnings.push(I18nMsg::new("pro_warn_no_direct"));
    }
    if !outbounds
        .iter()
        .any(|o| truthy(Some(o)) && strict_str(o.get("tag")) == Some("block"))
    {
        warnings.push(I18nMsg::new("pro_warn_no_block"));
    }

    let rules = cfg.get("routing").and_then(|r| r.get("rules"));
    match rules {
        Some(Value::Array(list)) if !list.is_empty() => {
            let has_dns = list
                .iter()
                .any(|r| truthy(Some(r)) && string_or_empty(r.get("port")) == "53");
            if !has_dns {
                warnings.push(I18nMsg::new("pro_warn_no_dns_rule"));
            }
        }
        _ => warnings.push(I18nMsg::new("pro_warn_no_rules")),
    }

    ValidateResult {
        ok: true,
        config: to_js_json_pretty(&cfg),
        error: None,
        warnings,
    }
}

// ---------------------------------------------------------------------------
// Edit-form JSON fields
// ---------------------------------------------------------------------------

/// `_collectEditFormData` JSON textarea handling: empty stays empty, valid
/// JSON is stored minified (`JSON.stringify(JSON.parse(raw))`), anything else
/// stays as the trimmed raw text (and is later rejected by saveEditedNode).
pub fn edit_json_field(raw: &str) -> String {
    let trimmed = js_trim(raw);
    if trimmed.is_empty() {
        return String::new();
    }
    match parse_js_json(trimmed) {
        Ok(v) => to_js_json(&v),
        Err(_) => trimmed.to_string(),
    }
}

/// `JSON.parse(text)` succeeds and yields a non-null, non-array object.
pub fn is_json_object_text(text: &str) -> bool {
    matches!(parse_js_json(text), Ok(Value::Object(_)))
}

/// `saveEditedNode` checks: which toast key (if any) rejects the node.
pub fn edit_form_json_error(
    protocol: &str,
    final_mask: &str,
    masque_headers: &str,
) -> Option<&'static str> {
    if !final_mask.is_empty() && !is_json_object_text(final_mask) {
        return Some("toast_finalmask_invalid");
    }
    if protocol == "masque" && !masque_headers.is_empty() && !is_json_object_text(masque_headers) {
        return Some("toast_masque_headers_invalid");
    }
    None
}

/// `trim(raw) || default`.
pub fn edit_trim_default(raw: &str, default: &str) -> String {
    let t = js_trim(raw);
    if t.is_empty() {
        default.to_string()
    } else {
        t.to_string()
    }
}

/// `parseInt(raw, 10) || 1420` for the WireGuard MTU field.
pub fn edit_wg_mtu(raw: &str) -> i64 {
    match parse_int_str(js_trim(raw)) {
        Some(n) if n != 0.0 && !n.is_nan() => n as i64,
        _ => 1420,
    }
}

/// Hysteria2 obfs field cleanup applied by `_collectEditFormData`.
pub fn hy2_obfs_cleanup(
    obfs_type: &str,
    password: String,
    min_packet: String,
    max_packet: String,
) -> (String, String, String) {
    if obfs_type == "none" {
        (String::new(), String::new(), String::new())
    } else if obfs_type != "gecko" {
        (password, String::new(), String::new())
    } else {
        (password, min_packet, max_packet)
    }
}

// ---------------------------------------------------------------------------
// Routing / domain strategy / reorder
// ---------------------------------------------------------------------------

/// `_ruleMayNotWork(rule)`: a process rule needs Android 10+ (process rules
/// no longer require routeOnly). `sdk` is `Number(ksu.sdk())` (`NaN` when
/// the bridge is absent).
pub fn rule_may_not_work(rule: Option<&Value>, sdk: f64) -> bool {
    if !mv2r_core::webui_misc::rule_has_process(rule) {
        return false;
    }
    !sdk.is_nan() && sdk < 29.0
}

pub const DOMAIN_STRATEGY_VALUES: [&str; 3] = ["AsIs", "IPIfNonMatch", "IPOnDemand"];

/// `DOMAIN_STRATEGY_VALUES.includes(v) ? v : 'AsIs'`.
pub fn normalize_domain_strategy(v: &str) -> &'static str {
    match v {
        "AsIs" => "AsIs",
        "IPIfNonMatch" => "IPIfNonMatch",
        "IPOnDemand" => "IPOnDemand",
        _ => "AsIs",
    }
}

/// `DOMAIN_STRATEGY_HINT_KEYS[value]`.
pub fn domain_strategy_hint_key(strategy: &str) -> &'static str {
    match strategy {
        "IPIfNonMatch" => "hint_ds_ifnonmatch",
        "IPOnDemand" => "hint_ds_ondemand",
        _ => "hint_ds_asis",
    }
}

/// `_currentDomainStrategy()`.
pub fn current_domain_strategy(settings: &Value) -> &'static str {
    match settings.get("domainStrategy").and_then(Value::as_str) {
        Some(v) => normalize_domain_strategy(v),
        None => "AsIs",
    }
}

fn js_splice_start(start: i64, len: usize) -> usize {
    if start < 0 {
        let v = len as i64 + start;
        v.max(0) as usize
    } else {
        (start as usize).min(len)
    }
}

/// `dropRoutingRule(from, to)` array part: JS `splice` semantics.
pub fn reorder_routing_rules(settings: &mut Value, from: i64, to: i64) -> bool {
    let Some(rules) = settings
        .get_mut("routingRules")
        .and_then(Value::as_array_mut)
    else {
        return false;
    };
    if from < 0 || from as usize >= rules.len() || !truthy(Some(&rules[from as usize])) {
        return false;
    }
    let moved = rules.remove(from as usize);
    let start = js_splice_start(to, rules.len());
    rules.insert(start, moved);
    true
}

/// `dropCategory(order)`: reorders `profiles` keys in place; empty/unknown
/// categories keep their relative position at the end.
pub fn reorder_profiles(profiles: &mut Value, order: &[String]) -> bool {
    let Some(map) = profiles.as_object() else {
        return false;
    };
    let mut visible: Vec<String> = Vec::new();
    for c in order {
        if map.get(c).map(|v| truthy(Some(v))).unwrap_or(false) {
            visible.push(c.clone());
        }
    }
    let rest: Vec<String> = map
        .keys()
        .filter(|c| !visible.iter().any(|v| v == *c))
        .cloned()
        .collect();
    let mut final_order = visible;
    final_order.extend(rest);
    let entries: Vec<(String, Value)> = final_order
        .iter()
        .map(|c| (c.clone(), map.get(c).cloned().unwrap_or(Value::Null)))
        .collect();
    if let Some(map_mut) = profiles.as_object_mut() {
        map_mut.clear();
        for (c, v) in entries {
            map_mut.insert(c, v);
        }
    }
    true
}

/// `escapeHtml(str)`.
pub fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

// ---------------------------------------------------------------------------
// Subscription usage formatting
// ---------------------------------------------------------------------------

/// `_fmtBytesGB(n, nf)` unit selection: `(value passed to nf.format, unit)`.
pub fn bytes_gb_plan(n: f64) -> (f64, &'static str) {
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    if n < GB {
        (n / (1024.0 * 1024.0), "MB")
    } else if n >= GB * 1024.0 {
        (n / (GB * 1024.0), "TB")
    } else {
        (n / GB, "GB")
    }
}

/// `_fmtBytesGB(n, nf)` with an explicit number formatter.
pub fn fmt_bytes_gb_with<F: Fn(f64) -> String>(n: f64, format: F) -> String {
    let (v, unit) = bytes_gb_plan(n);
    format!("{} {}", format(v), unit)
}

/// Data shown by `_mkSubUsageRow(usage)`.
#[derive(Debug, Clone, PartialEq)]
pub struct SubUsageModel {
    pub has_bar: bool,
    pub used: f64,
    pub total: f64,
    pub pct: f64,
    pub danger: bool,
    pub expire: f64,
    /// `Some(expired)` only when `usage.expire > 0`.
    pub expired: Option<bool>,
}

fn usage_num(usage: &Value, key: &str) -> f64 {
    match usage.get(key) {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        _ => f64::NAN,
    }
}

/// Pure part of `_mkSubUsageRow`: totals, percentage bar state, danger and
/// expiry state relative to `now_ms`.
pub fn sub_usage_model(usage: &Value, now_ms: f64) -> SubUsageModel {
    let used = usage_num(usage, "up") + usage_num(usage, "down");
    let total = usage_num(usage, "total");
    let expire = usage_num(usage, "expire");
    let has_bar = total > 0.0;
    let pct = if has_bar {
        let raw = used / total * 100.0;
        if raw.is_nan() {
            f64::NAN
        } else if raw < 100.0 {
            raw
        } else {
            100.0
        }
    } else {
        f64::NAN
    };
    let danger = has_bar && pct >= 90.0;
    let expired = if expire > 0.0 {
        Some(expire * 1000.0 < now_ms)
    } else {
        None
    };
    SubUsageModel {
        has_bar,
        used,
        total,
        pct,
        danger,
        expire,
        expired,
    }
}

// ---------------------------------------------------------------------------
// Policy group meta / Shizuku error text
// ---------------------------------------------------------------------------

/// `_policyGroupMeta(g)`.
pub fn policy_group_meta(profiles: &Value, group: &Value, lang: &str) -> String {
    let type_key = match group.get("type").and_then(Value::as_str) {
        Some("roundRobin") => "pg_type_roundRobin",
        Some("leastPing") => "pg_type_leastPing",
        Some("leastLoad") => "pg_type_leastLoad",
        _ => "pg_type_random",
    };
    let mut parts: Vec<String> = vec![crate::i18n::tr_for(lang, type_key, &[])];
    let category = match group.get("category") {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => crate::i18n::tr_for(lang, "opt_pg_all", &[]),
    };
    parts.push(category);
    let filter = match group.get("filter") {
        Some(Value::String(s)) => js_trim(s).to_string(),
        Some(v) if truthy(Some(v)) => js_trim(&js_to_string(v)).to_string(),
        _ => String::new(),
    };
    if !filter.is_empty() {
        parts.push(format!("/{filter}/i"));
    }
    let count = policy_group_nodes(profiles, group).len().to_string();
    parts.push(crate::i18n::tr_for(
        lang,
        "pg_nodes_count",
        &[("count", &count)],
    ));
    format!("⚖ {}", parts.join(" | "))
}

/// `_shizukuErrorText(code, detail)`.
pub fn shizuku_error_text(lang: &str, code: Option<&Value>, detail: Option<&Value>) -> String {
    let code_str = match code {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => "failed".to_string(),
    };
    let sanitized: String = code_str
        .chars()
        .filter(|c| c.is_ascii_lowercase() || *c == '_')
        .collect();
    let key = format!("shizuku_err_{sanitized}");
    let known = crate::i18n::has_key(lang, &key) || crate::i18n::has_key("en", &key);
    let base = if known {
        crate::i18n::lookup(lang, &key)
    } else {
        crate::i18n::lookup(lang, "shizuku_err_failed")
    };
    match detail {
        Some(v) if truthy(Some(v)) => format!("{base} ({})", js_to_string(v)),
        _ => base,
    }
}

// ---------------------------------------------------------------------------
// About links
// ---------------------------------------------------------------------------

/// `ABOUT_LINKS` from `vars.js`.
pub fn about_link(key: &str) -> Option<&'static str> {
    match key {
        "author" => Some("https://github.com/vincentng295"),
        "telegram" => Some(""),
        "repo" => Some("https://github.com/vincentng295/Magic_V2Ray"),
        "releases" => Some("https://github.com/vincentng295/Magic_V2Ray/releases/latest"),
        "issues" => Some("https://github.com/vincentng295/Magic_V2Ray/issues"),
        "website" => Some("https://magicv2ray.duckdns.org/"),
        "paypal" => Some("https://paypal.me/huskydg"),
        "xray" => Some("https://github.com/XTLS/Xray-core"),
        "openxtun" => Some("https://github.com/vincentng295/openxtun"),
        "curl" => Some("https://github.com/vvb2060/curl-android"),
        "bpf2socks" => Some("https://github.com/Asterisk4Magisk/bpf2socks"),
        _ => None,
    }
}

fn http_scheme_rest(url: &str) -> Option<&str> {
    let b = url.as_bytes();
    if b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"http://") {
        Some(&url[7..])
    } else if b.len() >= 8 && b[..8].eq_ignore_ascii_case(b"https://") {
        Some(&url[8..])
    } else {
        None
    }
}

/// `/^https?:\/\/\S+$/i.test(url || '')` (About links row visibility).
/// JS `$` without the `m` flag only matches the very end of the input.
pub fn is_valid_about_link(url: &str) -> bool {
    let Some(rest) = http_scheme_rest(url) else {
        return false;
    };
    !rest.is_empty() && !rest.chars().any(is_js_whitespace)
}

/// `/^https?:\/\/[^\s'"]+$/i.test(url)` (openExternalLink guard).
pub fn is_valid_external_url(url: &str) -> bool {
    let Some(rest) = http_scheme_rest(url) else {
        return false;
    };
    !rest.is_empty()
        && !rest
            .chars()
            .any(|c| is_js_whitespace(c) || c == '\'' || c == '"')
}

/// `parseDonors(body)`: the donation JSON object as `[{name, amount, link}]`
/// in file order (`{ "name": "amount" }` or `{ "name": { donated, link } }`),
/// or `None` when the body is not a JSON object. `link` is kept only for
/// valid external URLs.
pub fn parse_donors(body: &str) -> Option<Vec<Value>> {
    let data: Value = serde_json::from_str(body).ok()?;
    let map = data.as_object()?;
    let mut out = Vec::with_capacity(map.len());
    for (name, value) in map {
        let info = match value {
            Value::Object(_) => value.clone(),
            other => {
                let mut m = serde_json::Map::new();
                m.insert("donated".into(), other.clone());
                Value::Object(m)
            }
        };
        let amount = match info.get("donated") {
            Some(Value::String(s)) => s.clone(),
            _ => String::new(),
        };
        let link = match info.get("link") {
            Some(Value::String(s)) if is_valid_external_url(s) => s.clone(),
            _ => String::new(),
        };
        out.push(json!({
            "name": name,
            "amount": amount,
            "link": link,
        }));
    }
    Some(out)
}

/// `onSpoofToggle()`: when Spoof SNI is switched on and the spoof field is
/// empty, suggests the server's own domain (anything with a dot that is not
/// an IP address; surrounding `[` `]` are stripped before the IP check).
/// Returns the value to put in `#edit-spoof`, or `None` to keep it.
pub fn spoof_toggle_suggestion(
    enabled: bool,
    spoof_value: &str,
    address_value: &str,
) -> Option<String> {
    if !enabled || !js_trim(spoof_value).is_empty() {
        return None;
    }
    let address = js_trim(address_value);
    if !address.contains('.') {
        return None;
    }
    let stripped = address
        .strip_prefix('[')
        .map(|s| s.strip_suffix(']').unwrap_or(s))
        .unwrap_or_else(|| address.strip_suffix(']').unwrap_or(address));
    if is_ip_addr(stripped) {
        return None;
    }
    Some(address.to_string())
}

// ---------------------------------------------------------------------------
// Hosts pure logic (the DOM flow lives in `hoststab`)
// ---------------------------------------------------------------------------

pub type HostEntry = (String, Vec<String>);

/// Matches the `localeCompare` ordering used by `hosts::parse_hosts_entries`.
pub fn locale_compare_domain(a: &str, b: &str) -> Ordering {
    fn rank(c: char) -> u32 {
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
    let mut ia = a.chars();
    let mut ib = b.chars();
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => break,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(ca), Some(cb)) => {
                let ra = rank(ca);
                let rb = rank(cb);
                if ra != rb {
                    return ra.cmp(&rb);
                }
            }
        }
    }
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

fn split_crlf_lines(text: &str) -> Vec<&str> {
    text.split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect()
}

/// Pure body of `initHostsFileIfNeeded(rawFromDisk, callback)`:
/// `legacy_custom_hosts` is `advSettings.customHosts` (used only when the
/// file is not in the standard format and nothing else parsed).
pub fn init_hosts_entries(raw: &str, legacy_custom_hosts: Option<&Value>) -> Vec<HostEntry> {
    use mv2r_core::hosts::HOSTS_HEADER_TEXT;
    let header_first = HOSTS_HEADER_TEXT.split('\n').next().unwrap_or("");
    let first_line = raw.split('\n').next().unwrap_or("");
    let already_standard = first_line == header_first;
    let mut entries = parse_hosts_entries(raw);
    if !already_standard {
        for raw_line in split_crlf_lines(raw) {
            let line = match raw_line.find('#') {
                Some(i) => &raw_line[..i],
                None => raw_line,
            };
            let line = js_trim(line);
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line
                .split(is_js_whitespace)
                .filter(|s| !s.is_empty())
                .collect();
            if parts.len() < 2 || is_ip_addr(parts[0]) {
                continue;
            }
            let domain = normalize_host_key(parts[0]);
            if domain.is_empty() {
                continue;
            }
            let joined = parts[1..].join(" ");
            let ips: Vec<String> = joined
                .split(|c: char| is_js_whitespace(c) || c == ',')
                .filter(|s| !s.is_empty())
                .filter(|s| is_ip_addr(s))
                .map(str::to_string)
                .collect();
            if ips.is_empty() {
                continue;
            }
            if let Some(existing) = entries.iter_mut().find(|e| e.0 == domain) {
                for ip in ips {
                    if !existing.1.contains(&ip) {
                        existing.1.push(ip);
                    }
                }
            } else {
                entries.push((domain, ips));
            }
        }
        if entries.is_empty() {
            if let Some(v) = legacy_custom_hosts {
                if truthy(Some(v)) {
                    let parsed = parse_custom_hosts(Some(v));
                    for (domain, value) in parsed.hosts {
                        if let Some(HostValue::Ips(ips)) = value {
                            entries.push((
                                domain,
                                ips.into_iter().filter(|ip| is_ip_addr(ip)).collect(),
                            ));
                        }
                    }
                }
            }
        }
    }
    entries.sort_by(|a, b| locale_compare_domain(&a.0, &b.0));
    entries
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsInitResult {
    pub entries: Vec<HostEntry>,
    /// Full serialized hosts file text.
    pub text: String,
    /// `text != raw` — the file must be rewritten.
    pub changed: bool,
}

/// `initHostsFileIfNeeded` pure result (entries + final text + whether the
/// file changed).
pub fn hosts_init_result(raw: &str, legacy_custom_hosts: Option<&Value>) -> HostsInitResult {
    let entries = init_hosts_entries(raw, legacy_custom_hosts);
    let text = serialize_hosts_file(&entries);
    let changed = text != raw;
    HostsInitResult {
        entries,
        text,
        changed,
    }
}

/// `loadHostsDomainList` filter: case-insensitive domain substring or an IP
/// containing the lowercased query.
pub fn filter_hosts_entries(entries: &[HostEntry], query: &str) -> Vec<HostEntry> {
    let q = query.to_lowercase();
    if q.is_empty() {
        return entries.to_vec();
    }
    entries
        .iter()
        .filter(|(domain, ips)| {
            domain.to_lowercase().contains(&q) || ips.iter().any(|ip| ip.contains(&q))
        })
        .cloned()
        .collect()
}

/// `_mergeHostsText(text)` array part: merges parsed entries into `entries`,
/// sorts, and returns `incoming.length` (0 = nothing valid).
pub fn merge_hosts_entries(entries: &mut Vec<HostEntry>, text: &str) -> usize {
    let incoming = parse_hosts_entries(text);
    if incoming.is_empty() {
        return 0;
    }
    let count = incoming.len();
    for (domain, ips) in incoming {
        if let Some(cur) = entries.iter_mut().find(|e| e.0 == domain) {
            for ip in ips {
                if !cur.1.contains(&ip) {
                    cur.1.push(ip);
                }
            }
        } else {
            entries.push((domain, ips));
        }
    }
    entries.sort_by(|a, b| locale_compare_domain(&a.0, &b.0));
    count
}

/// `saveHostEntry` validation: normalized domain + de-duplicated IPs.
pub fn validate_host_entry(domain_raw: &str, ips_raw: &str) -> Result<HostEntry, &'static str> {
    let domain = normalize_host_key(js_trim(domain_raw));
    let trimmed = js_trim(ips_raw);
    let mut ips: Vec<String> = Vec::new();
    for part in trimmed
        .split(|c: char| is_js_whitespace(c) || c == ',')
        .map(js_trim)
        .filter(|s| !s.is_empty())
    {
        if !ips.iter().any(|x| x == part) {
            ips.push(part.to_string());
        }
    }
    if domain.is_empty() || ips.is_empty() || ips.iter().any(|ip| !is_ip_addr(ip)) {
        return Err("toast_host_needs_fields");
    }
    Ok((domain, ips))
}

/// Replaces (or adds) a domain entry and re-sorts.
pub fn upsert_host_entry(entries: &mut Vec<HostEntry>, domain: &str, ips: Vec<String>) {
    entries.retain(|e| e.0 != domain);
    entries.push((domain.to_string(), ips));
    entries.sort_by(|a, b| locale_compare_domain(&a.0, &b.0));
}

/// Removes a domain entry.
pub fn remove_host_entry(entries: &mut Vec<HostEntry>, domain: &str) {
    entries.retain(|e| e.0 != domain);
}

// ---------------------------------------------------------------------------
// wasm-bindgen exports: pure helpers also callable by inline JS
// ---------------------------------------------------------------------------

fn js_to_string_any(v: &JsValue) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        crate::dom::js_to_string(v)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        v.as_string().unwrap_or_default()
    }
}

fn js_string_falsy_empty(v: &JsValue) -> String {
    if !v.is_truthy() {
        return String::new();
    }
    js_to_string_any(v)
}

#[wasm_bindgen(js_name = _hostOf)]
pub fn host_of_js(v: JsValue) -> String {
    host_of(&js_string_falsy_empty(&v))
}

#[wasm_bindgen(js_name = _isReservedLocalName)]
pub fn is_reserved_local_name_js(name: JsValue) -> bool {
    is_reserved_local_name(&js_string_falsy_empty(&name))
}

#[wasm_bindgen(js_name = escapeHtml)]
pub fn escape_html_js(value: JsValue) -> String {
    let s = if value.is_undefined() {
        "undefined".to_string()
    } else if value.is_null() {
        "null".to_string()
    } else {
        js_to_string_any(&value)
    };
    escape_html(&s)
}

#[wasm_bindgen(js_name = _collectOutboundDomains)]
pub fn collect_outbound_domains_js(cfg: JsValue) -> JsValue {
    let cfg = crate::from_js(cfg).unwrap_or(Value::Null);
    crate::to_js(json!(collect_outbound_domains(&cfg)))
}

#[wasm_bindgen(js_name = _collectDnsServerDomains)]
pub fn collect_dns_server_domains_js(cfg: JsValue) -> JsValue {
    let cfg = crate::from_js(cfg).unwrap_or(Value::Null);
    crate::to_js(json!(collect_dns_server_domains(&cfg)))
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn page_system_dns_servers() -> Vec<String> {
    use crate::dom;
    if !dom::ksu_has("getSystemDnsServers") {
        return Vec::new();
    }
    let Some(ret) = dom::ksu_call("getSystemDnsServers", &[]) else {
        return Vec::new();
    };
    let text = if ret.is_truthy() {
        dom::js_to_string(&ret)
    } else {
        "[]".to_string()
    };
    parse_system_dns_servers(&text)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn page_system_dns_servers() -> Vec<String> {
    Vec::new()
}

#[wasm_bindgen(js_name = _getSystemDnsServers)]
pub fn get_system_dns_servers_js() -> JsValue {
    crate::to_js(json!(page_system_dns_servers()))
}

fn page_adv_settings() -> Value {
    #[cfg(target_arch = "wasm32")]
    {
        crate::app_state::adv()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        json!({})
    }
}

fn page_system_servers_for_resolver() -> Vec<String> {
    #[cfg(target_arch = "wasm32")]
    {
        let g = crate::dom::global_prop("_getSystemDnsServers");
        if let Ok(f) = g.dyn_into::<js_sys::Function>() {
            if let Some(ret) = crate::dom::call_function(&f, &JsValue::UNDEFINED, &[]) {
                if let Some(Value::Array(items)) = crate::from_js(ret) {
                    return items.iter().map(js_to_string).collect();
                }
            }
        }
    }
    page_system_dns_servers()
}

#[wasm_bindgen(js_name = _getOutboundResolverServers)]
pub fn get_outbound_resolver_servers_js() -> JsValue {
    let settings = page_adv_settings();
    let system = page_system_servers_for_resolver();
    crate::to_js(json!(outbound_resolver_servers(&settings, &system)))
}

pub(crate) fn page_validate_env() -> ValidateEnv {
    let non_root = crate::paths::run_paths().non_root;
    #[cfg(target_arch = "wasm32")]
    let (addr, port) = {
        use crate::dom;
        let addr =
            dom::lexical_string("typeof SOCKS_TEST_ADDR === 'string' ? SOCKS_TEST_ADDR : ''")
                .or_else(|| dom::global_prop("SOCKS_TEST_ADDR").as_string())
                .or_else(|| dom::global_prop("__mvSocksAddr").as_string())
                .unwrap_or_else(|| "127.17.1.3".to_string());
        let port = dom::lexical_string(
            "typeof SOCKS_TEST_PORT !== 'undefined' ? String(SOCKS_TEST_PORT) : ''",
        )
        .or_else(|| {
            dom::global_prop("SOCKS_TEST_PORT")
                .as_f64()
                .map(|p| mv2r_core::util::js_number_to_string(p))
        })
        .unwrap_or_else(|| "808".to_string());
        (addr, port)
    };
    #[cfg(not(target_arch = "wasm32"))]
    let (addr, port) = ("127.17.1.3".to_string(), "808".to_string());
    ValidateEnv {
        non_root,
        socks_test_addr: addr,
        socks_test_port: port,
    }
}

/// `validateCustomConfig(text)` as called by the page: returns
/// `{ok:true, config, warnings}` or `{ok:false, error, warnings}` with
/// strings translated in the current language.
#[wasm_bindgen(js_name = validateCustomConfig)]
pub fn validate_custom_config_js(text: JsValue) -> JsValue {
    let raw = if text.is_undefined() || text.is_null() || !text.is_truthy() {
        String::new()
    } else {
        js_to_string_any(&text)
    };
    let res = validate_custom_config(&raw, &page_validate_env());
    let lang = crate::i18n::effective_lang();
    let warnings: Vec<Value> = res
        .warnings
        .iter()
        .map(|m| Value::String(m.render(&lang)))
        .collect();
    let out = if res.ok {
        json!({ "ok": true, "config": res.config, "warnings": warnings })
    } else {
        let err = res.error.map(|m| m.render(&lang)).unwrap_or_default();
        json!({ "ok": false, "error": err, "warnings": warnings })
    };
    crate::to_js(out)
}

#[wasm_bindgen(js_name = _policyGroupMeta)]
pub fn policy_group_meta_js(g: JsValue) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        let profiles =
            crate::dom::lexical_json("JSON.stringify(profiles)").unwrap_or_else(|| json!({}));
        let group = crate::from_js(g).unwrap_or(Value::Null);
        let lang = crate::i18n::effective_lang();
        policy_group_meta(&profiles, &group, &lang)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = g;
        String::new()
    }
}

#[wasm_bindgen(js_name = _shizukuErrorText)]
pub fn shizuku_error_text_js(code: JsValue, detail: JsValue) -> String {
    let code_v = crate::from_js(code);
    let detail_v = crate::from_js(detail);
    let lang = crate::i18n::effective_lang();
    shizuku_error_text(&lang, code_v.as_ref(), detail_v.as_ref())
}

#[wasm_bindgen(js_name = _ruleMayNotWork)]
pub fn rule_may_not_work_js(rule: JsValue) -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        use crate::dom;
        let rule_val = crate::from_js(rule);
        let sdk = match dom::ksu() {
            Some(k) if dom::has_method(&k, "sdk") => match dom::call_method(&k, "sdk", &[]) {
                Some(v) => dom::to_number_js(&v),
                None => f64::NAN,
            },
            _ => f64::NAN,
        };
        rule_may_not_work(rule_val.as_ref(), sdk)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = rule;
        false
    }
}

#[wasm_bindgen(js_name = _fmtBytesGB)]
pub fn fmt_bytes_gb_js(n: f64, nf: JsValue) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        let (v, unit) = bytes_gb_plan(n);
        let formatted = crate::dom::call_method(&nf, "format", &[JsValue::from_f64(v)])
            .map(|x| crate::dom::js_to_string(&x))
            .unwrap_or_else(|| mv2r_core::util::js_number_to_string(v));
        format!("{formatted} {unit}")
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = nf;
        let (_, unit) = bytes_gb_plan(n);
        unit.to_string()
    }
}

#[wasm_bindgen(js_name = _mkSubUsageRow)]
pub fn mk_sub_usage_row_js(usage: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let usage = crate::from_js(usage).unwrap_or(Value::Null);
        web_usage::mk_sub_usage_row(&usage)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = usage;
        JsValue::NULL
    }
}

#[cfg(target_arch = "wasm32")]
mod web_usage {
    use super::*;
    use crate::dom;
    use wasm_bindgen::JsCast;

    fn intl_number_format(locale: &str) -> Option<JsValue> {
        let intl = dom::global_prop("Intl");
        let ctor = dom::get_prop(&intl, "NumberFormat")
            .dyn_into::<js_sys::Function>()
            .ok()?;
        let opts = js_sys::Object::new();
        dom::set_prop(&opts, "minimumFractionDigits", JsValue::from_f64(1.0));
        dom::set_prop(&opts, "maximumFractionDigits", JsValue::from_f64(1.0));
        let args = js_sys::Array::of2(&JsValue::from_str(locale), &opts.into());
        js_sys::Reflect::construct(&ctor, &args).ok()
    }

    fn locale_date_string(ms: f64, locale: &str) -> String {
        let ctor = dom::global_prop("Date");
        let Ok(ctor) = ctor.dyn_into::<js_sys::Function>() else {
            return String::new();
        };
        let args = js_sys::Array::of1(&JsValue::from_f64(ms));
        let Ok(date) = js_sys::Reflect::construct(&ctor, &args) else {
            return String::new();
        };
        let opts = js_sys::Object::new();
        dom::set_prop(&opts, "dateStyle", JsValue::from_str("medium"));
        dom::set_prop(&opts, "timeStyle", JsValue::from_str("short"));
        dom::call_method(
            &date,
            "toLocaleString",
            &[JsValue::from_str(locale), opts.into()],
        )
        .map(|v| dom::js_to_string(&v))
        .unwrap_or_default()
    }

    pub fn mk_sub_usage_row(usage: &Value) -> JsValue {
        let lang = crate::i18n::effective_lang();
        let locale = if lang == "zh-tw" {
            "zh-TW".to_string()
        } else {
            lang.clone()
        };
        let nf = intl_number_format(&locale);
        let fmt = |n: f64| -> String {
            match &nf {
                Some(nf) => dom::call_method(nf, "format", &[JsValue::from_f64(n)])
                    .map(|x| dom::js_to_string(&x))
                    .unwrap_or_else(|| mv2r_core::util::js_number_to_string(n)),
                None => mv2r_core::util::js_number_to_string(n),
            }
        };
        let model = sub_usage_model(usage, js_sys::Date::now());
        let Some(row) = dom::create("div") else {
            return JsValue::NULL;
        };
        dom::set_class(&row, "sub-usage-row");
        if model.has_bar {
            let mut bar_class = "sub-usage-bar".to_string();
            if model.danger {
                bar_class.push_str(" danger");
            }
            if let Some(bar) = dom::create("div") {
                dom::set_class(&bar, &bar_class);
                if let Some(fill) = dom::create("div") {
                    dom::set_class(&fill, "sub-usage-fill");
                    dom::set_style(
                        &fill,
                        "width",
                        &format!("{}%", mv2r_core::util::js_number_to_string(model.pct)),
                    );
                    dom::append(&bar, &fill);
                }
                if let Some(label) = dom::create("span") {
                    dom::set_text(&label, &format!("{}/{}", fmt(model.used), fmt(model.total)));
                    dom::append(&bar, &label);
                }
                dom::append(&row, &bar);
            }
        } else if let Some(label) = dom::create("span") {
            dom::set_class(&label, "sub-usage-text");
            dom::set_text(&label, &fmt(model.used));
            dom::append(&row, &label);
        }
        if model.expire > 0.0 {
            let expired = model.expired.unwrap_or(false);
            let mut cls = "sub-usage-expire".to_string();
            if expired {
                cls.push_str(" expired");
            }
            if let Some(exp) = dom::create("small") {
                dom::set_class(&exp, &cls);
                let when = locale_date_string(model.expire * 1000.0, &locale);
                let key = if expired {
                    "sub_expired_at"
                } else {
                    "sub_valid_until"
                };
                let text = crate::i18n::tr_for(&lang, key, &[("date", &when)]);
                dom::set_text(&exp, &text);
                dom::append(&row, &exp);
            }
        }
        JsValue::from(row)
    }
}

/// `_mkSubUsageRow(usage)` returning the DOM element (used by `renderProfiles`).
#[cfg(target_arch = "wasm32")]
pub(crate) fn mk_sub_usage_row_value(usage: &Value) -> Option<web_sys::Element> {
    let v = web_usage::mk_sub_usage_row(usage);
    v.dyn_into::<web_sys::Element>().ok()
}

/// JS helper used by `main_shell`/tests: a JSON value -> plain map.
pub fn entries_to_json(entries: &[HostEntry]) -> Value {
    Value::Array(
        entries
            .iter()
            .map(|(domain, ips)| json!({ "domain": domain, "ips": ips }))
            .collect(),
    )
}

pub fn entries_from_value(v: &Value) -> Vec<HostEntry> {
    let mut out = Vec::new();
    let Some(items) = v.as_array() else {
        return out;
    };
    for item in items {
        let Some(domain) = item.get("domain").and_then(Value::as_str) else {
            continue;
        };
        let ips = item
            .get("ips")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(js_to_string).collect())
            .unwrap_or_default();
        out.push((domain.to_string(), ips));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_of_parses_forms() {
        assert_eq!(host_of("example.com"), "example.com");
        assert_eq!(host_of("example.com:443"), "example.com");
        assert_eq!(host_of("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(host_of("https://Foo.COM:8443/path?q=1"), "Foo.COM");
        assert_eq!(host_of("quic+local://223.5.5.5"), "223.5.5.5");
        assert_eq!(host_of("  [::1]  "), "::1");
        assert_eq!(host_of("2606:4700::1111"), "2606:4700::1111");
        assert_eq!(host_of(""), "");
        assert_eq!(host_of("[broken"), "");
    }

    #[test]
    fn reserved_local_names_match_js() {
        for s in [
            "localhost",
            "LOCALHOST.",
            "gateway.local",
            "a.local",
            "x.localdomain",
            "foo.localhost",
            "localdns",
            "gateway.local.",
            "dns-gateway.local",
        ] {
            assert!(is_reserved_local_name(s), "{s}");
        }
        // Leading/trailing whitespace is trimmed and one trailing dot dropped
        // before the suffix test (`a.b.local. ` -> `a.b.local`).
        assert!(is_reserved_local_name("a.b.local. "));
        for s in ["", "local", "example.com", "localdns.example.com"] {
            assert!(!is_reserved_local_name(s), "{s}");
        }
    }

    #[test]
    fn validate_custom_config_minimal_ok() {
        let cfg = r#"{
            "inbounds": [
                {"tag": "socks-test-in", "protocol": "socks", "port": 808, "listen": "127.17.1.3"},
                {"tag": "tun-in", "protocol": "tun", "settings": {"name": "xraytun0"}}
            ],
            "outbounds": [
                {"tag": "proxy", "protocol": "vless"},
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"}
            ],
            "routing": {"rules": [{"port": 53, "outboundTag": "direct"}]}
        }"#;
        let res = validate_custom_config(cfg, &ValidateEnv::default());
        assert!(res.ok, "{:?}", res.error);
        assert!(res.warnings.is_empty());
        assert!(res.config.contains("\"protocol\": \"tun\""));
    }

    #[test]
    fn edit_json_helpers() {
        assert_eq!(
            edit_json_field(" { \"b\": 1, \"a\": [1, 2] } "),
            r#"{"b":1,"a":[1,2]}"#
        );
        assert_eq!(edit_json_field(" {bad "), "{bad");
        assert_eq!(edit_json_field("   "), "");
        assert!(is_json_object_text(r#"{"a":1}"#));
        assert!(!is_json_object_text("[1]"));
        assert!(!is_json_object_text("null"));
        assert_eq!(
            edit_form_json_error("vless", "[]", ""),
            Some("toast_finalmask_invalid")
        );
        assert_eq!(
            edit_form_json_error("masque", "{}", "[]"),
            Some("toast_masque_headers_invalid")
        );
        assert_eq!(edit_form_json_error("masque", "{}", "{\"a\":\"b\"}"), None);
        assert_eq!(edit_wg_mtu(""), 1420);
        assert_eq!(edit_wg_mtu("0"), 1420);
        assert_eq!(edit_wg_mtu(" 1400 "), 1400);
    }

    #[test]
    fn reorder_rules_and_profiles() {
        let mut settings = json!({"routingRules": [1, 2, 3, 4]});
        assert!(reorder_routing_rules(&mut settings, 0, 2));
        assert_eq!(settings["routingRules"], json!([2, 3, 1, 4]));
        assert!(reorder_routing_rules(&mut settings, 3, -1));
        assert_eq!(settings["routingRules"], json!([2, 3, 4, 1]));
        let mut with_falsy = json!({"routingRules": [1, null, 3]});
        assert!(!reorder_routing_rules(&mut with_falsy, 1, 0));
        assert!(!reorder_routing_rules(&mut with_falsy, 9, 0));

        let mut profiles = json!({"A": {"nodes": []}, "B": {"nodes": []}, "C": {"nodes": []}});
        reorder_profiles(&mut profiles, &["C".into(), "missing".into(), "A".into()]);
        let order: Vec<String> = profiles.as_object().unwrap().keys().cloned().collect();
        assert_eq!(order, vec!["C", "A", "B"]);
    }

    #[test]
    fn bytes_gb_units() {
        let f = |x: f64| mv2r_core::util::js_number_to_string(x);
        assert_eq!(fmt_bytes_gb_with(1024.0 * 1024.0, f), "1 MB");
        assert_eq!(fmt_bytes_gb_with(1024.0_f64.powi(3), f), "1 GB");
        assert_eq!(fmt_bytes_gb_with(1024.0_f64.powi(4), f), "1 TB");
        assert_eq!(fmt_bytes_gb_with(1024.0_f64.powi(4) * 1024.0, f), "1024 TB");
    }

    #[test]
    fn sub_usage_model_cases() {
        let m = sub_usage_model(
            &json!({"up": 100, "down": 200, "total": 1000, "expire": 2000}),
            2_500_000.0,
        );
        assert!(m.has_bar);
        assert_eq!(m.used, 300.0);
        assert_eq!(m.pct, 30.0);
        assert!(!m.danger);
        assert_eq!(m.expired, Some(true));
        let m2 = sub_usage_model(&json!({"up": 0, "down": 0, "total": 0, "expire": 0}), 1.0);
        assert!(!m2.has_bar);
        assert!(!m2.danger);
        assert_eq!(m2.expired, None);
    }

    #[test]
    fn hosts_merge_and_validate() {
        let mut entries = vec![("a.com".to_string(), vec!["1.1.1.1".to_string()])];
        assert_eq!(
            merge_hosts_entries(&mut entries, "1.1.1.1 a.com\n2.2.2.2 a.com\n3.3.3.3 b.com"),
            2
        );
        assert_eq!(
            entries,
            vec![
                (
                    "a.com".to_string(),
                    vec!["1.1.1.1".to_string(), "2.2.2.2".to_string()]
                ),
                ("b.com".to_string(), vec!["3.3.3.3".to_string()])
            ]
        );
        assert_eq!(
            validate_host_entry(" Example.COM. ", "1.1.1.1, ::1 1.1.1.1"),
            Ok(("example.com".into(), vec!["1.1.1.1".into(), "::1".into()]))
        );
        assert!(validate_host_entry("", "1.1.1.1").is_err());
        assert!(validate_host_entry("a.com", "nope").is_err());
    }
}
