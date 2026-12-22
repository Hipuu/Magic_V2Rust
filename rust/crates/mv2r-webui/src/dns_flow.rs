//! `main.js` network-dependent DNS/config flows: local address discovery,
//! `gateway.local` / `localdns` host injection, `dnsjson` lookups, the
//! outbound-domain resolver with its probe cache, and `finalizeConfigDns`.
//!
//! Exported page globals: `_sleep`, `_socksIfRunning`, `_dnsjsonQuery`,
//! `_resolveDomainViaServers`, `_resolveDomainCached`,
//! `resolveOutboundViaSystemDns`, `finalizeConfigDns`, `getLocalAddresses`,
//! `injectGatewayLocalHosts`, `injectLocalDnsHost`.
//!
//! Pure config-injection helpers are host-testable and pinned by
//! `tests/fixtures/batch5.json`.

use mv2r_core::util::{js_to_string, js_trim, to_js_json, truthy};
use serde_json::Value;
use std::sync::OnceLock;
use wasm_bindgen::prelude::*;

pub const GATEWAY_LOCAL_HOST: &str = "gateway.local";
pub const LOCAL_DNS_HOST: &str = "localdns";
pub const LOCAL_DNS_HOST_DOTTED: &str = "dns-gateway.local";
pub const LOCAL_DNS_NO_RESOLVER_HOSTS: [&str; 1] = ["#3"];
pub const DYN_DNS_KEY: &str = "_mv2r_dyn";
pub const SYSDNS_MAX_SERVERS: usize = 3;
pub const SYSDNS_TOTAL_TIMEOUT_MS: i32 = 8000;
pub const SYSDNS_PROBE_TTL_MS: f64 = 30000.0;

fn parse_json_text(text: &str) -> Option<Value> {
    let t = js_trim(text);
    if t.is_empty() {
        None
    } else {
        serde_json::from_str(t).ok()
    }
}

/// `_dnsjsonQuery` output parsing: `{ipv4:[], ipv6:[]}` -> non-empty strings,
/// v4 first then v6; error / invalid JSON -> `[]`.
pub fn parse_dnsjson_output(out: &str) -> Vec<String> {
    let Some(v) = parse_json_text(out) else {
        return Vec::new();
    };
    if !truthy(Some(&v)) {
        return Vec::new();
    }
    if let Some(err) = v.get("error") {
        if truthy(Some(err)) {
            return Vec::new();
        }
    }
    let mut ips = Vec::new();
    for key in ["ipv4", "ipv6"] {
        if let Some(Value::Array(items)) = v.get(key) {
            for x in items {
                if let Value::String(s) = x {
                    if !s.is_empty() {
                        ips.push(s.clone());
                    }
                }
            }
        } else if let Some(Value::String(s)) = v.get(key) {
            // `[].concat(x)`: a non-array string still contributes one value.
            if !s.is_empty() {
                ips.push(s.clone());
            }
        }
    }
    ips
}

/// Keys of `(JSON.parse(s).dns.hosts) || {}` (empty when unparsable).
pub fn config_host_keys(s: &str) -> Vec<String> {
    let Ok(cfg) = serde_json::from_str::<Value>(s) else {
        return Vec::new();
    };
    match cfg.get("dns").and_then(|d| d.get("hosts")) {
        Some(Value::Object(m)) => m.keys().cloned().collect(),
        _ => Vec::new(),
    }
}

/// `injectGatewayLocalHosts(configStr)` body given the discovered addresses.
pub fn inject_gateway_local_hosts_pure(config_str: &str, addrs: &[Value]) -> String {
    if addrs.is_empty() {
        return config_str.to_string();
    }
    let Ok(mut cfg) = serde_json::from_str::<Value>(config_str) else {
        return config_str.to_string();
    };
    if !cfg.is_object() {
        return config_str.to_string();
    }
    let dns_is_object = ctx_object(&cfg, "dns");
    if !dns_is_object {
        return config_str.to_string();
    }
    let mut hosts = match cfg
        .get("dns")
        .and_then(|d| d.get("hosts"))
        .filter(|h| h.is_object() || h.is_array())
        .cloned()
    {
        Some(h) => h,
        None => Value::Object(serde_json::Map::new()),
    };
    let has_own = hosts
        .as_object()
        .map(|m| m.contains_key(GATEWAY_LOCAL_HOST))
        .unwrap_or(false);
    if has_own {
        return config_str.to_string();
    }
    let list: Vec<Value> = addrs
        .iter()
        .map(|a| match a.get("addr") {
            Some(Value::String(s)) => Value::String(s.clone()),
            Some(other) if other.is_string() => other.clone(),
            _ => Value::Null,
        })
        .collect();
    if let Some(m) = hosts.as_object_mut() {
        m.insert(GATEWAY_LOCAL_HOST.to_string(), Value::Array(list));
    }
    if let Some(dns) = cfg.get_mut("dns").and_then(|d| d.as_object_mut()) {
        dns.insert("hosts".to_string(), hosts);
    }
    to_js_json(&cfg)
}

fn ctx_object(v: &Value, key: &str) -> bool {
    matches!(v.get(key), Some(Value::Object(_)) | Some(Value::Array(_)))
}

/// `injectLocalDnsHost(configStr)` body given the resolved system servers
/// (`found`); empty falls back to `["#3"]`.
pub fn inject_local_dns_host_pure(config_str: &str, found: &[String]) -> String {
    let servers: Vec<String> = if found.is_empty() {
        LOCAL_DNS_NO_RESOLVER_HOSTS
            .iter()
            .map(|s| s.to_string())
            .collect()
    } else {
        found.to_vec()
    };
    let Ok(mut cfg) = serde_json::from_str::<Value>(config_str) else {
        return config_str.to_string();
    };
    if !cfg.is_object() || !ctx_object(&cfg, "dns") {
        return config_str.to_string();
    }
    let mut hosts = match cfg
        .get("dns")
        .and_then(|d| d.get("hosts"))
        .filter(|h| h.is_object() || h.is_array())
        .cloned()
    {
        Some(h) => h,
        None => Value::Object(serde_json::Map::new()),
    };
    let Some(map) = hosts.as_object_mut() else {
        return config_str.to_string();
    };
    let mut added = 0;
    for name in [LOCAL_DNS_HOST, LOCAL_DNS_HOST_DOTTED] {
        if map.contains_key(name) {
            continue;
        }
        map.insert(
            name.to_string(),
            Value::Array(servers.iter().cloned().map(Value::String).collect()),
        );
        added += 1;
    }
    if added == 0 {
        return config_str.to_string();
    }
    if let Some(dns) = cfg.get_mut("dns").and_then(|d| d.as_object_mut()) {
        dns.insert("hosts".to_string(), hosts);
    }
    to_js_json(&cfg)
}

/// Tail of `resolveOutboundViaSystemDns`: add resolved `(domain, ips)` pairs to
/// `dns.hosts` (existing entries win); unchanged when nothing was added.
pub fn apply_resolved_outbound_dns(config_str: &str, results: &[(String, Vec<String>)]) -> String {
    let Ok(mut cfg) = serde_json::from_str::<Value>(config_str) else {
        return config_str.to_string();
    };
    if !cfg.is_object() {
        return config_str.to_string();
    }
    if !ctx_object(&cfg, "dns") {
        if let Some(m) = cfg.as_object_mut() {
            m.insert("dns".to_string(), Value::Object(serde_json::Map::new()));
        }
    }
    let mut hosts = match cfg
        .get("dns")
        .and_then(|d| d.get("hosts"))
        .filter(|h| h.is_object() || h.is_array())
        .cloned()
    {
        Some(h) => h,
        None => Value::Object(serde_json::Map::new()),
    };
    let Some(map) = hosts.as_object_mut() else {
        return config_str.to_string();
    };
    let mut added = 0;
    for (domain, ips) in results {
        if ips.is_empty() {
            continue;
        }
        if map.contains_key(domain) {
            continue;
        }
        map.insert(
            domain.clone(),
            Value::Array(ips.iter().cloned().map(Value::String).collect()),
        );
        added += 1;
    }
    if added == 0 {
        return config_str.to_string();
    }
    if let Some(dns) = cfg.get_mut("dns").and_then(|d| d.as_object_mut()) {
        dns.insert("hosts".to_string(), hosts);
    }
    to_js_json(&cfg)
}

/// `finalizeConfigDns` meta step on the injected config `s2` (given the host
/// keys `k0` before injection). `None` when `s2` is not JSON.
pub fn finalize_dns_meta_from(k0: &[String], s2: &str) -> Option<String> {
    let mut cfg = serde_json::from_str::<Value>(s2).ok()?;
    if !cfg.is_object() {
        return Some(s2.to_string());
    }
    let k2 = config_host_keys(s2);
    let gw: Vec<String> = k2
        .into_iter()
        .filter(|k| k == GATEWAY_LOCAL_HOST && !k0.iter().any(|x| x == k))
        .collect();
    if gw.is_empty() {
        return Some(s2.to_string());
    }
    let mut meta = serde_json::Map::new();
    meta.insert("v".into(), Value::from(1));
    meta.insert(
        "gateway".into(),
        Value::Array(gw.into_iter().map(Value::String).collect()),
    );
    if let Some(m) = cfg.as_object_mut() {
        m.insert(DYN_DNS_KEY.to_string(), Value::Object(meta));
    }
    Some(to_js_json(&cfg))
}

/// `LOCAL_ADDR_SKIP_IFACE_RE`: loopback and Xray/VPN tun interfaces.
pub fn local_addr_iface_skipped(iface: &str) -> bool {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"(?i)^(lo|xraytun[0-9]*|tun[0-9]*)$").unwrap());
    re.is_match(iface)
}

/// Maps the bridge's `ksu.localAddresses()` JSON array into
/// `{iface, addr, v6}` entries (None when not a JSON array).
pub fn parse_bridge_local_addresses(json_text: &str) -> Option<Vec<Value>> {
    let Value::Array(arr) = parse_json_text(json_text)? else {
        return None;
    };
    let mut out = Vec::new();
    for x in &arr {
        let Some(addr) = x.get("addr").filter(|v| truthy(Some(v))) else {
            continue;
        };
        let iface = match x.get("iface") {
            Some(v) if truthy(Some(v)) => js_to_string(v),
            _ => String::new(),
        };
        if local_addr_iface_skipped(&iface) {
            continue;
        }
        let addr_s = js_to_string(addr);
        let mut m = serde_json::Map::new();
        m.insert("iface".into(), Value::String(iface));
        m.insert("addr".into(), Value::String(addr_s.clone()));
        m.insert("v6".into(), Value::Bool(addr_s.contains(':')));
        out.push(Value::Object(m));
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// wasm glue + exports
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = _sleep)]
pub fn sleep_js(ms: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let n = crate::dom::to_number_js(&ms);
        let ms_i = if n.is_finite() && n > 0.0 {
            n as i32
        } else {
            0
        };
        crate::js_async::spawn_promise(async move {
            crate::js_async::sleep(ms_i).await;
            Ok(JsValue::UNDEFINED)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = ms;
        js_sys::Promise::resolve(&JsValue::UNDEFINED)
    }
}

#[wasm_bindgen(js_name = _socksIfRunning)]
pub fn socks_if_running_js() -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn_promise(async move {
            let s = crate::web_common::socks_if_running().await;
            Ok(JsValue::from_str(&s))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        js_sys::Promise::resolve(&JsValue::from_str(""))
    }
}

#[wasm_bindgen(js_name = _dnsjsonQuery)]
pub fn dnsjson_query_js(domain: JsValue, server: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let d = value_string(&domain);
        let s = value_string(&server);
        crate::js_async::spawn_promise(async move {
            let ips = web::dnsjson_query_impl(&d, &s).await;
            Ok(strings_to_js(&ips))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (domain, server);
        js_sys::Promise::resolve(&JsValue::from(js_sys::Array::new()))
    }
}

#[wasm_bindgen(js_name = _resolveDomainViaServers)]
pub fn resolve_domain_via_servers_js(domain: JsValue, servers: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let d = value_string(&domain);
        let s = js_string_list(&servers);
        crate::js_async::spawn_promise(async move {
            let ips = web::resolve_domain_via_servers_impl(&d, &s).await;
            Ok(strings_to_js(&ips))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (domain, servers);
        js_sys::Promise::resolve(&JsValue::from(js_sys::Array::new()))
    }
}

#[wasm_bindgen(js_name = _resolveDomainCached)]
pub fn resolve_domain_cached_js(domain: JsValue, servers: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let d = value_string(&domain);
        let s = js_string_list(&servers);
        crate::js_async::spawn_promise(async move {
            let ips = web::resolve_domain_cached_impl(&d, &s).await;
            Ok(strings_to_js(&ips))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (domain, servers);
        js_sys::Promise::resolve(&JsValue::from(js_sys::Array::new()))
    }
}

#[wasm_bindgen(js_name = resolveOutboundViaSystemDns)]
pub fn resolve_outbound_via_system_dns_js(config_str: JsValue, opts: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let cfg = value_string(&config_str);
        let o = crate::from_js(opts).unwrap_or(Value::Null);
        crate::js_async::spawn_promise(async move {
            let out = web::resolve_outbound_via_system_dns_impl(cfg, o).await;
            Ok(JsValue::from_str(&out))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = opts;
        js_sys::Promise::resolve(&config_str)
    }
}

#[wasm_bindgen(js_name = finalizeConfigDns)]
pub fn finalize_config_dns_js(config_str: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let cfg = value_string(&config_str);
        crate::js_async::spawn_promise(async move {
            let out = web::finalize_config_dns_impl(&cfg).await;
            Ok(JsValue::from_str(&out))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        js_sys::Promise::resolve(&config_str)
    }
}

#[wasm_bindgen(js_name = getLocalAddresses)]
pub fn get_local_addresses_js() -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn_promise(async move {
            let addrs = web::get_local_addresses_impl().await;
            Ok(crate::to_js(Value::Array(addrs)))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        js_sys::Promise::resolve(&JsValue::from(js_sys::Array::new()))
    }
}

#[wasm_bindgen(js_name = injectGatewayLocalHosts)]
pub fn inject_gateway_local_hosts_js(config_str: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let cfg = value_string(&config_str);
        crate::js_async::spawn_promise(async move {
            let out = web::inject_gateway_local_hosts_impl(&cfg).await;
            Ok(JsValue::from_str(&out))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        js_sys::Promise::resolve(&config_str)
    }
}

#[wasm_bindgen(js_name = injectLocalDnsHost)]
pub fn inject_local_dns_host_js(config_str: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let cfg = value_string(&config_str);
        crate::js_async::spawn_promise(async move {
            let servers = crate::main_logic::page_system_dns_servers();
            let out = inject_local_dns_host_pure(&cfg, &servers);
            Ok(JsValue::from_str(&out))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        js_sys::Promise::resolve(&config_str)
    }
}

#[cfg(target_arch = "wasm32")]
fn value_string(v: &JsValue) -> String {
    match crate::from_js(v.clone()) {
        Some(Value::String(s)) => s,
        Some(x) if truthy(Some(&x)) => js_to_string(&x),
        _ => String::new(),
    }
}

#[cfg(target_arch = "wasm32")]
fn strings_to_js(items: &[String]) -> JsValue {
    let arr = js_sys::Array::new();
    for s in items {
        arr.push(&JsValue::from_str(s));
    }
    arr.into()
}

#[cfg(target_arch = "wasm32")]
fn js_string_list(v: &JsValue) -> Vec<String> {
    match crate::from_js(v.clone()) {
        Some(Value::Array(items)) => items.iter().map(js_to_string).collect(),
        _ => Vec::new(),
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) mod web {
    use super::*;
    use crate::app_state as st;
    use crate::dom;
    use crate::web_common as wc;
    use mv2r_core::settings as core_settings;
    use std::collections::HashMap;
    use std::sync::Mutex;

    static LOCAL_ADDR_CACHE: OnceLock<Mutex<Vec<Value>>> = OnceLock::new();
    static PROBE_CACHE: OnceLock<Mutex<HashMap<String, (f64, Vec<String>)>>> = OnceLock::new();

    fn addr_cache() -> &'static Mutex<Vec<Value>> {
        LOCAL_ADDR_CACHE.get_or_init(|| Mutex::new(Vec::new()))
    }

    pub(crate) fn cached_local_addrs() -> Vec<Value> {
        addr_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn set_local_addr_cache(v: Vec<Value>) {
        *addr_cache().lock().unwrap_or_else(|e| e.into_inner()) = v;
    }

    fn probe_cache() -> &'static Mutex<HashMap<String, (f64, Vec<String>)>> {
        PROBE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub(crate) async fn get_local_addresses_impl() -> Vec<Value> {
        if let Some(k) = dom::ksu() {
            if dom::has_method(&k, "localAddresses") {
                let raw = dom::call_method_result(&k, "localAddresses", &[])
                    .ok()
                    .map(|v| {
                        if v.is_truthy() {
                            dom::js_to_string(&v)
                        } else {
                            String::new()
                        }
                    })
                    .unwrap_or_default();
                if let Some(list) = parse_bridge_local_addresses(&raw) {
                    return list;
                }
            }
        }
        let out = wc::exec_shell_async("ip -o addr show 2>/dev/null").await;
        mv2r_core::webui_misc::parse_local_addrs(&out)
    }

    pub(crate) async fn dnsjson_query_impl(domain: &str, server: &str) -> Vec<String> {
        if crate::main_logic::is_reserved_local_name(domain) {
            return Vec::new();
        }
        let cmd = format!(
            "{} dnsjson {} {}",
            crate::paths::sh_quote(&wc::helper_bin()),
            crate::paths::sh_quote(domain),
            crate::paths::sh_quote(server)
        );
        let (out, _, _) = crate::js_async::exec_shell_raw(&cmd).await;
        parse_dnsjson_output(&out)
    }

    pub(crate) async fn resolve_domain_via_servers_impl(
        domain: &str,
        servers: &[String],
    ) -> Vec<String> {
        if crate::main_logic::is_reserved_local_name(domain) {
            return Vec::new();
        }
        for server in servers.iter().take(SYSDNS_MAX_SERVERS) {
            let ips = dnsjson_query_impl(domain, server).await;
            if !ips.is_empty() {
                let mut out: Vec<String> = Vec::new();
                for ip in ips {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
                return out;
            }
        }
        Vec::new()
    }

    /// `_resolveDomainViaServers` bounded by a shared deadline. Returns
    /// `None` when the timeout wins (the caller then records no IPs).
    async fn resolve_domain_via_servers_deadline(
        domain: &str,
        servers: &[String],
        deadline_ms: f64,
    ) -> Option<Vec<String>> {
        if crate::main_logic::is_reserved_local_name(domain) {
            return Some(Vec::new());
        }
        for server in servers.iter().take(SYSDNS_MAX_SERVERS) {
            if js_sys::Date::now() >= deadline_ms {
                return None;
            }
            let ips = dnsjson_query_impl(domain, server).await;
            if js_sys::Date::now() >= deadline_ms {
                return None;
            }
            if !ips.is_empty() {
                let mut out: Vec<String> = Vec::new();
                for ip in ips {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
                return Some(out);
            }
        }
        Some(Vec::new())
    }

    async fn resolve_domain_cached_deadline(
        domain: &str,
        servers: &[String],
        deadline_ms: f64,
    ) -> Option<Vec<String>> {
        let key = format!("{}|{}", domain, servers.join(","));
        let now = js_sys::Date::now();
        {
            let cache = probe_cache().lock().unwrap_or_else(|e| e.into_inner());
            if let Some((at, ips)) = cache.get(&key) {
                if now - *at < SYSDNS_PROBE_TTL_MS {
                    return Some(ips.clone());
                }
            }
        }
        let ips = resolve_domain_via_servers_deadline(domain, servers, deadline_ms).await?;
        let mut cache = probe_cache().lock().unwrap_or_else(|e| e.into_inner());
        if ips.is_empty() {
            cache.remove(&key);
        } else {
            cache.insert(key, (js_sys::Date::now(), ips.clone()));
        }
        Some(ips)
    }

    pub(crate) async fn resolve_domain_cached_impl(
        domain: &str,
        servers: &[String],
    ) -> Vec<String> {
        resolve_domain_cached_deadline(domain, servers, f64::INFINITY)
            .await
            .unwrap_or_default()
    }

    pub(crate) async fn resolve_outbound_via_system_dns_impl(
        config_str: String,
        opts: Value,
    ) -> String {
        let adv = st::adv();
        if core_settings::dns_setting(Some(&adv), "dnsSystemResolveOutbound") == Value::Bool(false)
        {
            return config_str;
        }
        let Ok(cfg) = serde_json::from_str::<Value>(&config_str) else {
            return config_str;
        };
        let mut domains = crate::main_logic::collect_outbound_domains(&cfg);
        for d in crate::main_logic::collect_dns_server_domains(&cfg) {
            if !domains.contains(&d) {
                domains.push(d);
            }
        }
        if domains.is_empty() {
            return config_str;
        }
        let sys = crate::main_logic::page_system_dns_servers();
        let servers = crate::main_logic::outbound_resolver_servers(&adv, &sys);
        if servers.is_empty() {
            return config_str;
        }
        let use_cache = opts.get("cache").map(|v| truthy(Some(v))).unwrap_or(false);
        let timeout_ms = opts
            .get("timeoutMs")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(SYSDNS_TOTAL_TIMEOUT_MS as f64);
        // One deadline, applied per domain: a slow DoH server name must not throw
        // away the node's own answer.
        let deadline = js_sys::Date::now() + timeout_ms;
        let mut results: Vec<(String, Vec<String>)> = Vec::new();
        for d in &domains {
            let ips = if use_cache {
                resolve_domain_cached_deadline(d, &servers, deadline).await
            } else if js_sys::Date::now() >= deadline {
                None
            } else {
                resolve_domain_via_servers_deadline(d, &servers, deadline).await
            };
            results.push((d.clone(), ips.unwrap_or_default()));
        }
        apply_resolved_outbound_dns(&config_str, &results)
    }

    pub(crate) async fn inject_gateway_local_hosts_impl(config_str: &str) -> String {
        let addrs = get_local_addresses_impl().await;
        let cache = addrs.clone();
        set_local_addr_cache(cache);
        if addrs.is_empty() {
            return config_str.to_string();
        }
        inject_gateway_local_hosts_pure(config_str, &addrs)
    }

    pub(crate) async fn finalize_config_dns_impl(config_str: &str) -> String {
        let k0 = config_host_keys(config_str);
        let s2 = inject_gateway_local_hosts_impl(config_str).await;
        match finalize_dns_meta_from(&k0, &s2) {
            Some(s) => s,
            None => config_str.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dnsjson_output_parsing() {
        assert_eq!(
            parse_dnsjson_output(r#"{"ipv4":["1.1.1.1"],"ipv6":["::1",""]}"#),
            vec!["1.1.1.1".to_string(), "::1".to_string()]
        );
        assert!(parse_dnsjson_output(r#"{"error":"nxdomain"}"#).is_empty());
        assert!(parse_dnsjson_output("not json").is_empty());
        assert!(parse_dnsjson_output("").is_empty());
    }

    #[test]
    fn gateway_local_injection_rules() {
        let cfg = r#"{"dns":{"hosts":{"a.com":["1.2.3.4"]}},"outbounds":[]}"#;
        let addrs = vec![json!({"iface":"wlan0","addr":"192.168.1.5","v6":false})];
        let out = inject_gateway_local_hosts_pure(cfg, &addrs);
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["dns"]["hosts"]["gateway.local"],
            json!(["192.168.1.5"])
        );
        // Existing user entry wins -> untouched input string.
        let user = r#"{"dns":{"hosts":{"gateway.local":["10.0.0.1"]}}}"#;
        assert_eq!(inject_gateway_local_hosts_pure(user, &addrs), user);
        // No addresses -> untouched.
        assert_eq!(inject_gateway_local_hosts_pure(cfg, &[]), cfg);
        // No dns object -> untouched.
        assert_eq!(
            inject_gateway_local_hosts_pure(r#"{"outbounds":[]}"#, &addrs),
            r#"{"outbounds":[]}"#
        );
    }

    #[test]
    fn local_dns_injection_and_fallback() {
        let cfg = r#"{"dns":{}}"#;
        let out = inject_local_dns_host_pure(cfg, &[]);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["dns"]["hosts"]["localdns"], json!(["#3"]));
        assert_eq!(v["dns"]["hosts"]["dns-gateway.local"], json!(["#3"]));
        let out2 = inject_local_dns_host_pure(cfg, &["1.1.1.1".to_string()]);
        let v2: Value = serde_json::from_str(&out2).unwrap();
        assert_eq!(v2["dns"]["hosts"]["localdns"], json!(["1.1.1.1"]));
        // User overrides both -> unchanged.
        let both = r#"{"dns":{"hosts":{"localdns":["8.8.8.8"],"dns-gateway.local":["8.8.4.4"]}}}"#;
        assert_eq!(
            inject_local_dns_host_pure(both, &["1.1.1.1".to_string()]),
            both
        );
    }

    #[test]
    fn outbound_dns_application_and_meta() {
        let cfg = r#"{"dns":{"servers":["https://dns.example.com/dns-query"]},"outbounds":[]}"#;
        let out = apply_resolved_outbound_dns(
            cfg,
            &[("dns.example.com".to_string(), vec!["1.2.3.4".to_string()])],
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["dns"]["hosts"]["dns.example.com"], json!(["1.2.3.4"]));
        // Existing entry wins.
        let existing = r#"{"dns":{"hosts":{"dns.example.com":["9.9.9.9"]}}}"#;
        assert_eq!(
            apply_resolved_outbound_dns(
                existing,
                &[("dns.example.com".to_string(), vec!["1.2.3.4".to_string()])]
            ),
            existing
        );
        // finalize meta
        let s2 = r#"{"dns":{"hosts":{"gateway.local":["192.168.1.5"]}}}"#;
        let meta = finalize_dns_meta_from(&[], s2).unwrap();
        let mv: Value = serde_json::from_str(&meta).unwrap();
        assert_eq!(
            mv["_mv2r_dyn"],
            json!({"v": 1, "gateway": ["gateway.local"]})
        );
        // Already present before -> no meta.
        assert_eq!(
            finalize_dns_meta_from(&["gateway.local".to_string()], s2).unwrap(),
            s2
        );
    }

    #[test]
    fn bridge_address_filtering() {
        let raw = r#"[{"iface":"wlan0","addr":"192.168.1.5"},{"iface":"lo","addr":"127.0.0.1"},{"iface":"xraytun0","addr":"172.19.0.1"},{"iface":"tun0","addr":"10.0.0.2"},{"iface":"rmnet0","addr":"2001:db8::1"}]"#;
        let out = parse_bridge_local_addresses(raw).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0]["v6"], json!(false));
        assert_eq!(out[1]["v6"], json!(true));
        assert!(parse_bridge_local_addresses("nope").is_none());
        assert!(local_addr_iface_skipped("XrayTun12"));
        assert!(!local_addr_iface_skipped("wlan0"));
    }
}
