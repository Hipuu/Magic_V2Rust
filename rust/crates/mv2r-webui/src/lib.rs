//! # mv2r-webui
//!
//! Rust → WebAssembly replacement for the WebUI scripts in
//! `app/src/main/assets/webroot/*.js` (ADR-004).
//!
//! Migration strategy: the existing `index.html` and `style.css` call global
//! JavaScript functions (including inline `onclick=` handlers). This crate
//! exports the same function names from WebAssembly with the same argument
//! and return shapes, so HTML call sites keep working while each JS module is
//! deleted. `helper.js` is already fully ported in `mv2r-core`; this crate
//! wraps those functions for JS interop and reads the same browser globals
//! (`window.ksu`, `localStorage`, `MV_REMOTE`, `hostsFileText`) that the
//! original read.
//!
//! Non-wasm builds (`cargo test -p mv2r-webui` on the host) compile against
//! inert JS shims so the pure conversion helpers can be unit-tested; the
//! JS-bound entry points are only functional on `wasm32`.
#![recursion_limit = "512"]

use mv2r_core::context::ConvertContext;
use mv2r_core::hosts::{
    build_dns_hosts, is_usable_hosts_ip, is_usable_hosts_key, merge_dns_hosts, normalize_host_key,
    normalize_host_value, parse_custom_hosts, parse_hosts_entries, parse_standard_hosts_data_line,
    parse_standard_hosts_file, serialize_hosts_file, CustomHosts, HostValue,
};
use mv2r_core::util::{
    bracket_ipv6, decode_base64, encode_uri_component, is_ip_addr, is_ipv4_addr, is_ipv6_addr,
    js_to_string, js_trim, normalize_uri_ipv6_host, try_decode_base64, unwrap_ipv6,
};
use serde_json::{json, Map, Value};
use wasm_bindgen::prelude::*;

/// wasm32-only bridge to the page state owned by still-JS `vars.js`/`main.js`.
#[cfg(target_arch = "wasm32")]
pub(crate) mod app_state;
pub mod appsettings;
pub mod backnav;
pub mod core_exports;
pub mod dashboard;
pub mod dns_flow;
/// wasm32-only browser helpers used by the DOM glue of ported JS modules.
#[cfg(target_arch = "wasm32")]
mod dom;
pub mod excludeapps;
pub mod exportlogs;
pub mod external;
pub mod geoassets;
pub mod hoststab;
pub mod i18n;
#[cfg(target_arch = "wasm32")]
mod js_async;
pub mod logtab;
pub mod main_logic;
pub mod main_shell;
pub mod monitors;
pub mod native_shim;
pub mod node_modal;
pub mod paths;
pub mod probes;
pub mod providers;
pub mod remote_login;
pub mod remote_override;
pub mod remote_shim;
pub mod remotewebui;
pub mod routing_tab;
pub mod settings_tabs;
pub mod settingsio;
pub mod state_flow;
pub mod theme;
pub mod updatecheck;
#[cfg(target_arch = "wasm32")]
pub(crate) mod web_common;

/// Initializes the Rust-implemented WebUI modules (DOM listeners, theme
/// apply, modal watchers, ...). Called by the page loader after the WASM
/// exports have been installed on `window`.
#[wasm_bindgen(js_name = webuiInit)]
pub fn webui_init() {
    #[cfg(target_arch = "wasm32")]
    {
        // The remote login page (login.html) only wires the login form: none of
        // the main app bootstrap (remote shim XHR, loadState, pollers) may run
        // there.
        if remote_login::web::is_login_page() {
            remote_login::init();
            return;
        }
        // Remote mode first: the shim must be installed before anything reads
        // `window.ksu`; remote-override replaces `writeFileB64` before the
        // external-session overlay guard wraps it (same order as the scripts
        // in the original page: remote-shim, main.js, remote-override.js,
        // external.js, geoassets.js, backnav.js).
        remote_shim::install();
        remote_override::init();
        native_shim::install();
        theme::init();
        updatecheck::init();
        exportlogs::init();
        settingsio::init();
        appsettings::init();
        main_shell::init();
        state_flow::init();
        geoassets::init();
        external::init();
        backnav::init_back_nav();
        remotewebui::init();
        remote_login::init();
        monitors::init();
    }
}

/// `pcBackend()`: `window.MV_REMOTE.info` when `platform === 'pc'`, else None.
#[cfg(target_arch = "wasm32")]
pub(crate) fn pc_backend_info() -> Option<Value> {
    let g = js_sys::global();
    let remote = js_sys::Reflect::get(&g, &JsValue::from_str("MV_REMOTE")).ok()?;
    if !remote.is_object() {
        return None;
    }
    let info = js_sys::Reflect::get(&remote, &JsValue::from_str("info")).ok()?;
    if !info.is_object() {
        return None;
    }
    let json = dom::js_to_json(&info)?;
    if json.get("platform").and_then(Value::as_str) == Some("pc") {
        Some(json)
    } else {
        None
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn pc_backend_info() -> Option<Value> {
    None
}

/// `pcBackend() != null`: true when `window.MV_REMOTE.info.platform === 'pc'`.
pub(crate) fn pc_backend() -> bool {
    pc_backend_info().is_some()
}

// ---------------------------------------------------------------------------
// Browser globals -> ConvertContext (wasm only)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
mod browser {
    use super::*;
    use wasm_bindgen::JsCast;

    fn global() -> js_sys::Object {
        js_sys::global()
    }

    fn get_prop(obj: &js_sys::Object, key: &str) -> JsValue {
        js_sys::Reflect::get(obj, &JsValue::from_str(key)).unwrap_or(JsValue::UNDEFINED)
    }

    /// Reads `globalThis.hostsFileText` (the Custom Hosts file cache the
    /// original WebUI keeps in sync with disk).
    pub fn hosts_file_text() -> Option<String> {
        let v = get_prop(&global(), "hostsFileText");
        v.as_string()
    }

    /// Reads `globalThis.__mvSocksAddr` / `__mvSocksPort` (mirrored from
    /// vars.js's `SOCKS_TEST_*` bindings once vars.js is ported to Rust; the
    /// values are the APK's `ksu.socksLoopback()` endpoint).
    fn socks_endpoint() -> (Option<String>, Option<u16>) {
        let g = global();
        let addr = get_prop(&g, "SOCKS_TEST_ADDR")
            .as_string()
            .or_else(|| get_prop(&g, "__mvSocksAddr").as_string());
        let port = get_prop(&g, "SOCKS_TEST_PORT")
            .as_f64()
            .or_else(|| get_prop(&g, "__mvSocksPort").as_f64())
            .map(|p| p as u16);
        (addr, port)
    }

    pub(crate) fn remote_is_pc() -> bool {
        let g = global();
        let remote = get_prop(&g, "MV_REMOTE");
        if !remote.is_object() {
            return false;
        }
        let info = get_prop(&remote.unchecked_into::<js_sys::Object>(), "info");
        if !info.is_object() {
            return false;
        }
        get_prop(&info.unchecked_into::<js_sys::Object>(), "platform")
            .as_string()
            .as_deref()
            == Some("pc")
    }

    fn user_uid_cache() -> std::collections::HashMap<String, i64> {
        let mut out = std::collections::HashMap::new();
        let g = global();
        let in_memory = get_prop(&g, "__mvUserUids");
        let source: Option<String> = if in_memory.is_object() {
            js_sys::JSON::stringify(&in_memory)
                .ok()
                .and_then(|s| s.as_string())
        } else {
            // localStorage.getItem("mv_user_uid_cache")
            let storage = get_prop(&g, "localStorage");
            if storage.is_object() {
                let storage_obj: js_sys::Object = storage.clone().unchecked_into();
                let get_item = get_prop(&storage_obj, "getItem");
                match get_item.dyn_into::<js_sys::Function>() {
                    Ok(f) => f
                        .call1(&storage, &JsValue::from_str("mv_user_uid_cache"))
                        .ok()
                        .and_then(|v| v.as_string()),
                    Err(_) => None,
                }
            } else {
                None
            }
        };
        if let Some(text) = source {
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) {
                for (k, v) in map {
                    if let Some(n) = v.as_i64() {
                        out.insert(k, n);
                    }
                }
            }
        }
        out
    }

    /// Calls `window.ksu.getPackagesInfo(JSON.stringify(wanted))` exactly like
    /// `_resolveProcessUids` does and collects `{packageName, uid}` pairs.
    fn packages(wanted: &[String]) -> Vec<(String, i64)> {
        let mut out = Vec::new();
        if wanted.is_empty() {
            return out;
        }
        let g = global();
        let ksu = get_prop(&g, "ksu");
        if !ksu.is_object() {
            return out;
        }
        let ksu_obj: js_sys::Object = ksu.clone().unchecked_into();
        let func = get_prop(&ksu_obj, "getPackagesInfo");
        let Ok(func) = func.dyn_into::<js_sys::Function>() else {
            return out;
        };
        let req = js_sys::Array::new();
        for w in wanted {
            req.push(&JsValue::from_str(w));
        }
        let req_json = js_sys::JSON::stringify(&req)
            .ok()
            .and_then(|s| s.as_string())
            .unwrap_or_else(|| "[]".to_string());
        let Ok(ret) = func.call1(&ksu, &JsValue::from_str(&req_json)) else {
            return out;
        };
        let text = if let Some(s) = ret.as_string() {
            s
        } else {
            js_sys::JSON::stringify(&ret)
                .ok()
                .and_then(|s| s.as_string())
                .unwrap_or_default()
        };
        if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&text) {
            for x in items {
                if let (Some(name), Some(uid)) = (
                    x.get("packageName").and_then(Value::as_str),
                    x.get("uid").and_then(Value::as_i64),
                ) {
                    out.push((name.to_string(), uid));
                }
            }
        }
        out
    }

    /// Process tokens referenced by enabled routing rules (JS `splitCsv`).
    fn routing_process_tokens(settings: Option<&Value>) -> Vec<String> {
        let mut wanted: Vec<String> = Vec::new();
        let Some(Value::Array(rules)) = settings.and_then(|s| s.get("routingRules")) else {
            return wanted;
        };
        for r in rules {
            if !r.is_object() || r.get("enabled") == Some(&Value::Bool(false)) {
                continue;
            }
            let Some(process) = r.get("process").and_then(Value::as_str) else {
                continue;
            };
            for tok in process.split(',') {
                let tok = js_trim(tok);
                if tok.is_empty() {
                    continue;
                }
                // Plain package names and `pkg@user` instances need a lookup.
                if tok == "__unknown_apps__" || tok == "__unknown_app__" || tok == "-1" {
                    continue;
                }
                if tok.chars().all(|c| c.is_ascii_digit()) {
                    continue;
                }
                let pkg = tok.split('@').next().unwrap_or(tok);
                if !wanted.iter().any(|w| w == pkg) {
                    wanted.push(pkg.to_string());
                }
            }
        }
        wanted
    }

    pub fn context_for(settings: Option<&Value>) -> ConvertContext {
        let mut ctx = ConvertContext::new();
        ctx.hosts_file = hosts_file_text();
        ctx.is_pc = remote_is_pc();
        let (addr, port) = socks_endpoint();
        ctx.socks_addr = addr;
        ctx.socks_port = port;
        if !ctx.is_pc {
            let wanted = routing_process_tokens(settings);
            ctx.packages = packages(&wanted);
            ctx.user_uid_cache = user_uid_cache();
        }
        ctx
    }

    pub fn call_packages_info(wanted: &[String]) -> Vec<(String, i64)> {
        packages(wanted)
    }

    /// `rememberUserUid(token, uid)` from `helper.js`: persists the
    /// `pkg@user -> uid` cache in `window.__mvUserUids` and localStorage.
    pub fn remember_uid(token: &str, uid: i64) {
        let mut cache = user_uid_cache();
        if !mv2r_core::context::remember_user_uid(token, uid, &mut cache) {
            return;
        }
        let mut map = Map::new();
        for (k, v) in &cache {
            map.insert(k.clone(), json!(v));
        }
        let val = Value::Object(map);
        let g = global();
        let _ = js_sys::Reflect::set(
            &g,
            &JsValue::from_str("__mvUserUids"),
            &crate::dom::json_to_js(&val),
        );
        crate::dom::store_set("mv_user_uid_cache", &mv2r_core::util::to_js_json(&val));
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod browser {
    use super::*;

    pub fn hosts_file_text() -> Option<String> {
        None
    }

    pub fn context_for(_settings: Option<&Value>) -> ConvertContext {
        ConvertContext::new()
    }

    pub fn call_packages_info(_wanted: &[String]) -> Vec<(String, i64)> {
        Vec::new()
    }
}

pub(crate) fn from_js(v: JsValue) -> Option<Value> {
    serde_wasm_bindgen::from_value(v).ok()
}

pub(crate) fn to_js(v: Value) -> JsValue {
    // JS `JSON.parse`: keeps plain objects in JS key order. (serde-wasm-bindgen's
    // default serializer would turn serde_json objects into JS `Map`s, which the
    // page call sites do not expect.)
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::JSON::parse(&mv2r_core::util::to_js_json(&v)).unwrap_or(JsValue::NULL)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        serde_wasm_bindgen::to_value(&v).unwrap_or(JsValue::NULL)
    }
}

fn host_value_json(v: &HostValue) -> Value {
    v.to_json()
}

fn custom_hosts_to_json(hosts: &CustomHosts) -> Value {
    let mut m = Map::new();
    for (k, v) in hosts {
        m.insert(
            k.clone(),
            match v {
                Some(hv) => host_value_json(hv),
                None => Value::Null,
            },
        );
    }
    Value::Object(m)
}

fn hosts_map_to_json(map: &mv2r_core::hosts::HostsMap) -> Value {
    let mut m = Map::new();
    for (k, v) in map {
        m.insert(k.clone(), host_value_json(v));
    }
    Value::Object(m)
}

// ---------------------------------------------------------------------------
// helper.js — config generation
// ---------------------------------------------------------------------------

/// `convert_uri_to_xray_json(uri, optional_settings, is_nonroot)`.
#[wasm_bindgen(js_name = convert_uri_to_xray_json)]
pub fn convert_uri_to_xray_json(
    uri: &str,
    optional_settings: JsValue,
    is_nonroot: Option<bool>,
) -> String {
    let settings = from_js(optional_settings);
    let ctx = browser::context_for(settings.as_ref());
    mv2r_core::convert_uri_to_xray_json(uri, settings.as_ref(), is_nonroot.unwrap_or(false), &ctx)
}

/// `convert_chain_hops_to_xray_json(hops, optional_settings, is_nonroot)`.
#[wasm_bindgen(js_name = convert_chain_hops_to_xray_json)]
pub fn convert_chain_hops_to_xray_json(
    hops: JsValue,
    optional_settings: JsValue,
    is_nonroot: Option<bool>,
) -> String {
    let hops: Vec<String> = from_js(hops)
        .and_then(|v| v.as_array().cloned())
        .map(|a| a.iter().map(js_to_string).collect())
        .unwrap_or_default();
    let settings = from_js(optional_settings);
    let ctx = browser::context_for(settings.as_ref());
    mv2r_core::convert_chain_hops_to_xray_json(
        &hops,
        settings.as_ref(),
        is_nonroot.unwrap_or(false),
        &ctx,
    )
}

/// `convert_chain_uris_to_xray_json(hop1Uri, hop2Uri, optional_settings, is_nonroot)`.
#[wasm_bindgen(js_name = convert_chain_uris_to_xray_json)]
pub fn convert_chain_uris_to_xray_json(
    hop1: &str,
    hop2: &str,
    optional_settings: JsValue,
    is_nonroot: Option<bool>,
) -> String {
    let settings = from_js(optional_settings);
    let ctx = browser::context_for(settings.as_ref());
    mv2r_core::convert_chain_uris_to_xray_json(
        hop1,
        hop2,
        settings.as_ref(),
        is_nonroot.unwrap_or(false),
        &ctx,
    )
}

/// `convert_outbound_to_uri(outbound)`.
#[wasm_bindgen(js_name = convert_outbound_to_uri)]
pub fn convert_outbound_to_uri(outbound: JsValue) -> String {
    match from_js(outbound) {
        Some(v) => mv2r_core::convert_outbound_to_uri(&v),
        None => "Error: invalid outbound".to_string(),
    }
}

// ---------------------------------------------------------------------------
// helper.js — pure helpers
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = normalizeUriIPv6Host)]
pub fn normalize_uri_ipv6_host_js(uri: &str) -> String {
    normalize_uri_ipv6_host(uri)
}

#[wasm_bindgen(js_name = parseCustomHosts)]
pub fn parse_custom_hosts_js(input: JsValue) -> JsValue {
    let parsed = parse_custom_hosts(from_js(input).as_ref());
    to_js(json!({
        "hosts": custom_hosts_to_json(&parsed.hosts),
        "errors": parsed.errors,
    }))
}

#[wasm_bindgen(js_name = normalizeHostKey)]
pub fn normalize_host_key_js(key: &str) -> String {
    normalize_host_key(key)
}

#[wasm_bindgen(js_name = normalizeHostValue)]
pub fn normalize_host_value_js(value: JsValue) -> JsValue {
    match normalize_host_value(from_js(value).as_ref()) {
        Some(v) => to_js(host_value_json(&v)),
        None => JsValue::NULL,
    }
}

#[wasm_bindgen(js_name = isUsableHostsKey)]
pub fn is_usable_hosts_key_js(key: &str) -> bool {
    is_usable_hosts_key(key)
}

#[wasm_bindgen(js_name = isUsableHostsIp)]
pub fn is_usable_hosts_ip_js(ip: &str) -> bool {
    is_usable_hosts_ip(ip)
}

#[wasm_bindgen(js_name = parseStandardHostsFile)]
pub fn parse_standard_hosts_file_js(text: &str) -> JsValue {
    to_js(hosts_map_to_json(&parse_standard_hosts_file(text)))
}

#[wasm_bindgen(js_name = parseStandardHostsDataLine)]
pub fn parse_standard_hosts_data_line_js(line: &str) -> JsValue {
    match parse_standard_hosts_data_line(line) {
        Some(d) => to_js(json!({ "ip": d.ip, "hostnames": d.hostnames })),
        None => JsValue::NULL,
    }
}

#[wasm_bindgen(js_name = parseHostsEntries)]
pub fn parse_hosts_entries_js(text: &str) -> JsValue {
    let entries: Vec<Value> = parse_hosts_entries(text)
        .into_iter()
        .map(|(domain, ips)| json!({ "domain": domain, "ips": ips }))
        .collect();
    to_js(Value::Array(entries))
}

#[wasm_bindgen(js_name = serializeHostsFile)]
pub fn serialize_hosts_file_js(entries: JsValue) -> String {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    if let Some(Value::Array(arr)) = from_js(entries) {
        for e in arr {
            let domain = e
                .get("domain")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let ips = e
                .get("ips")
                .and_then(Value::as_array)
                .map(|a| a.iter().map(js_to_string).collect())
                .unwrap_or_default();
            out.push((domain, ips));
        }
    }
    serialize_hosts_file(&out)
}

#[wasm_bindgen(js_name = mergeDnsHosts)]
pub fn merge_dns_hosts_js(base: JsValue, custom: JsValue) -> JsValue {
    let mut base_vec: Vec<(String, HostValue)> = Vec::new();
    if let Some(Value::Object(o)) = from_js(base) {
        for (k, v) in o {
            if let Some(hv) = normalize_host_value(Some(&v)) {
                base_vec.push((k, hv));
            }
        }
    }
    let mut custom_map: CustomHosts = CustomHosts::new();
    if let Some(Value::Object(o)) = from_js(custom) {
        for (k, v) in o {
            custom_map.insert(k, normalize_host_value(Some(&v)));
        }
    }
    to_js(hosts_map_to_json(&merge_dns_hosts(&base_vec, &custom_map)))
}

/// `buildDnsHosts(settings)`: reads `hostsFileText` from the page like the original.
#[wasm_bindgen(js_name = buildDnsHosts)]
pub fn build_dns_hosts_js(settings: JsValue) -> JsValue {
    let s = from_js(settings);
    let hosts_file = browser::hosts_file_text();
    to_js(hosts_map_to_json(&build_dns_hosts(
        s.as_ref(),
        hosts_file.as_deref(),
    )))
}

#[wasm_bindgen(js_name = parseChainHops)]
pub fn parse_chain_hops_js(uri: &str) -> JsValue {
    to_js(json!(mv2r_core::chain::parse_chain_hops(uri)))
}

#[wasm_bindgen(js_name = buildChainUri)]
pub fn build_chain_uri_js(hops: JsValue) -> String {
    let hops: Vec<String> = from_js(hops)
        .and_then(|v| v.as_array().cloned())
        .map(|a| a.iter().map(js_to_string).collect())
        .unwrap_or_default();
    mv2r_core::chain::build_chain_uri(&hops)
}

#[wasm_bindgen(js_name = isPlainVlessUri)]
pub fn is_plain_vless_uri_js(uri: &str) -> bool {
    mv2r_core::chain::is_plain_vless_uri(uri)
}

#[wasm_bindgen(js_name = isPlainTrojanUri)]
pub fn is_plain_trojan_uri_js(uri: &str) -> bool {
    mv2r_core::chain::is_plain_trojan_uri(uri)
}

#[wasm_bindgen(js_name = resolveDnsQueryStrategy)]
pub fn resolve_dns_query_strategy_js(settings: JsValue) -> String {
    let s = from_js(settings);
    mv2r_core::dns::resolve_dns_query_strategy(s.as_ref())
}

#[wasm_bindgen(js_name = buildDnsEngineOptions)]
pub fn build_dns_engine_options_js(settings: JsValue) -> JsValue {
    let s = from_js(settings);
    to_js(mv2r_core::dns::build_dns_engine_options(s.as_ref()))
}

#[wasm_bindgen(js_name = _extractFinalMaskFromUri)]
pub fn extract_final_mask_from_uri_js(uri: &str) -> JsValue {
    match mv2r_core::convert::extract_final_mask_from_uri(uri) {
        Some(v) => to_js(v),
        None => JsValue::NULL,
    }
}

#[wasm_bindgen(js_name = _mergeFinalMask)]
pub fn merge_final_mask_js(stream_settings: JsValue, user_mask: JsValue) -> JsValue {
    let mut ss = from_js(stream_settings).unwrap_or_else(|| json!({}));
    let mask = from_js(user_mask);
    mv2r_core::convert::merge_final_mask(&mut ss, mask.as_ref());
    // The original mutates the object in place and returns undefined; we
    // return the updated object so both call styles work.
    to_js(ss)
}

#[wasm_bindgen(js_name = _dnsServerRouteTarget)]
pub fn dns_server_route_target_js(addr: &str) -> JsValue {
    use mv2r_core::dns::DnsRouteTarget;
    match mv2r_core::dns::dns_server_route_target(addr) {
        Some(DnsRouteTarget::Ip(ip)) => to_js(json!({ "ip": ip })),
        Some(DnsRouteTarget::Domain(d)) => to_js(json!({ "domain": d })),
        None => JsValue::NULL,
    }
}

#[wasm_bindgen(js_name = _buildOutboundDnsServers)]
pub fn build_outbound_dns_servers_js(settings: JsValue) -> JsValue {
    let s = from_js(settings);
    to_js(Value::Array(mv2r_core::dns::build_outbound_dns_servers(
        s.as_ref(),
    )))
}

#[wasm_bindgen(js_name = _buildOutboundDnsRoutingRules)]
pub fn build_outbound_dns_routing_rules_js(settings: JsValue) -> JsValue {
    let s = from_js(settings);
    to_js(Value::Array(
        mv2r_core::dns::build_outbound_dns_routing_rules(s.as_ref()),
    ))
}

#[wasm_bindgen(js_name = _buildDnsUpstreamRoutingRules)]
pub fn build_dns_upstream_routing_rules_js(settings: JsValue) -> JsValue {
    let s = from_js(settings);
    to_js(Value::Array(
        mv2r_core::dns::build_dns_upstream_routing_rules(s.as_ref()),
    ))
}

#[wasm_bindgen(js_name = buildExposedSocksInbounds)]
pub fn build_exposed_socks_inbounds_js(settings: JsValue, sniffing: JsValue) -> JsValue {
    let s = from_js(settings);
    let sn = from_js(sniffing).unwrap_or(Value::Null);
    to_js(Value::Array(mv2r_core::dns::build_exposed_socks_inbounds(
        s.as_ref(),
        sn,
    )))
}

/// `_resolveProcessUids(tokens)`: reads packages from `window.ksu` and the
/// `mv_user_uid_cache` in localStorage, mirroring the original helper.
/// `rememberUserUid(token, uid)` from `helper.js`: remembers a
/// `"<pkg>@<user>"` UID in the local cache (`localStorage["mv_user_uid_cache"]`
/// / `window.__mvUserUids`). Non-integer / negative / invalid tokens are
/// ignored like the original.
#[wasm_bindgen(js_name = rememberUserUid)]
pub fn remember_user_uid_js(token: &str, uid: JsValue) {
    let Some(n) = uid.as_f64() else {
        return;
    };
    if !n.is_finite() || n.fract() != 0.0 || n < 0.0 {
        return;
    }
    #[cfg(target_arch = "wasm32")]
    {
        browser::remember_uid(token, n as i64);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = token;
    }
}

#[wasm_bindgen(js_name = _resolveProcessUids)]
pub fn resolve_process_uids_js(tokens: JsValue) -> JsValue {
    let tokens: Vec<String> = from_js(tokens)
        .and_then(|v| v.as_array().cloned())
        .map(|a| a.iter().map(js_to_string).collect())
        .unwrap_or_default();
    let ctx = browser::context_for(None);
    let _ = browser::call_packages_info(&tokens);
    to_js(json!(mv2r_core::routing::resolve_process_uids(
        &tokens, &ctx
    )))
}

#[wasm_bindgen(js_name = _buildCustomRoutingRules)]
pub fn build_custom_routing_rules_js(
    routing_rules: JsValue,
    node_tag_by_remark: JsValue,
    balancer_tag_by_id: JsValue,
    ext_tag_by_name: JsValue,
) -> JsValue {
    let ctx = browser::context_for(None);
    let map_vec = |v: JsValue| -> Vec<(String, String)> {
        from_js(v)
            .and_then(|v| v.as_object().cloned())
            .map(|o| o.into_iter().map(|(k, v)| (k, js_to_string(&v))).collect())
            .unwrap_or_default()
    };
    let rules = from_js(routing_rules).unwrap_or(Value::Null);
    let out = mv2r_core::routing::build_custom_routing_rules(
        if rules.is_null() { None } else { Some(&rules) },
        &map_vec(node_tag_by_remark),
        &map_vec(balancer_tag_by_id),
        &map_vec(ext_tag_by_name),
        &ctx,
    );
    to_js(Value::Array(out))
}

#[wasm_bindgen(js_name = splitDnsList)]
pub fn split_dns_list_js(s: JsValue) -> JsValue {
    let v = from_js(s);
    to_js(json!(mv2r_core::dns::split_dns_list(v.as_ref())))
}

/// `decodeBase64(str)`: throws in JS on invalid base64 / non-UTF-8 output,
/// like the original (browser `atob` + `decodeURIComponent`).
#[wasm_bindgen(js_name = decodeBase64)]
pub fn decode_base64_js(s: &str) -> Result<String, JsValue> {
    decode_base64(s).map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen(js_name = tryDecodeBase64)]
pub fn try_decode_base64_js(s: &str) -> JsValue {
    match try_decode_base64(s) {
        Some(v) => JsValue::from_str(&v),
        None => JsValue::NULL,
    }
}

/// `utoa(str)`: UTF-8 bytes -> base64 (what TextEncoder + btoa produces).
#[wasm_bindgen(js_name = utoa)]
pub fn utoa_js(s: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
}

/// `setSocksTestEndpoint(spec)` from vars.js: accepts "127.x.y.z:port" in
/// 1024..=65535. Kept here so the Rust WebUI owns the SOCKS endpoint once
/// vars.js is ported.
#[wasm_bindgen(js_name = setSocksTestEndpoint)]
pub fn set_socks_test_endpoint(spec: &str) -> bool {
    let s = js_trim(spec);
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    let host_ok = host.starts_with("127.") && {
        let parts: Vec<&str> = host.split('.').collect();
        parts.len() == 4
            && parts[0] == "127"
            && parts[1..]
                .iter()
                .all(|p| !p.is_empty() && p.len() <= 3 && p.chars().all(|c| c.is_ascii_digit()))
    };
    if !host_ok || port.is_empty() || port.len() > 5 || !port.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let Ok(p) = port.parse::<u32>() else {
        return false;
    };
    #[cfg(not(target_arch = "wasm32"))]
    {
        (1024..=65535).contains(&p)
    }
    #[cfg(target_arch = "wasm32")]
    {
        if !(1024..=65535).contains(&p) {
            return false;
        }
        let g = js_sys::global();
        let _ = js_sys::Reflect::set(
            &g,
            &JsValue::from_str("__mvSocksAddr"),
            &JsValue::from_str(host),
        );
        let _ = js_sys::Reflect::set(
            &g,
            &JsValue::from_str("__mvSocksPort"),
            &JsValue::from_f64(p as f64),
        );
        let _ = js_sys::eval(
            "try { if (typeof SOCKS_TEST_ADDR !== 'undefined') SOCKS_TEST_ADDR = __mvSocksAddr; } catch (e) {}",
        );
        let _ = js_sys::eval(
            "try { if (typeof SOCKS_TEST_PORT !== 'undefined') SOCKS_TEST_PORT = __mvSocksPort; } catch (e) {}",
        );
        true
    }
}

#[wasm_bindgen(js_name = isIpv4Addr)]
pub fn is_ipv4_addr_js(s: &str) -> bool {
    is_ipv4_addr(s)
}

#[wasm_bindgen(js_name = isIpv6Addr)]
pub fn is_ipv6_addr_js(s: &str) -> bool {
    is_ipv6_addr(s)
}

#[wasm_bindgen(js_name = isIpAddr)]
pub fn is_ip_addr_js(s: &str) -> bool {
    is_ip_addr(s)
}

#[wasm_bindgen(js_name = unwrapIPv6)]
pub fn unwrap_ipv6_js(host: &str) -> String {
    unwrap_ipv6(host).to_string()
}

#[wasm_bindgen(js_name = bracketIPv6)]
pub fn bracket_ipv6_js(address: &str) -> String {
    bracket_ipv6(address)
}

/// `encodeURIComponent` for Rust-side UI formatting needs.
#[wasm_bindgen(js_name = pctEncode)]
pub fn pct_encode(s: &str) -> String {
    encode_uri_component(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks_endpoint_validation_matches_vars_js() {
        assert!(set_socks_test_endpoint("127.0.0.1:23456"));
        assert!(set_socks_test_endpoint(" 127.17.1.3:1024 "));
        assert!(set_socks_test_endpoint("127.255.255.255:65535"));
        assert!(!set_socks_test_endpoint("127.0.0.1:1023"));
        assert!(!set_socks_test_endpoint("127.0.0.1:70000"));
        assert!(!set_socks_test_endpoint("128.0.0.1:2000"));
        assert!(!set_socks_test_endpoint("127.0.0:2000"));
        assert!(!set_socks_test_endpoint("127.0.0.1"));
        assert!(!set_socks_test_endpoint("localhost:2000"));
    }

    #[test]
    fn utoa_is_base64_of_utf8() {
        assert_eq!(utoa_js("hello"), "aGVsbG8=");
        assert_eq!(utoa_js("✓"), "4pyT");
    }

    #[test]
    fn host_helpers_are_exposed_with_js_semantics() {
        let parsed = parse_custom_hosts(Some(&json!("1.2.3.4 a.com b.com\n!doh.pub")));
        assert_eq!(parsed.hosts.len(), 3);
        assert_eq!(parsed.hosts.get("doh.pub"), Some(&None));
        assert_eq!(
            normalize_host_key_js("Domain:Example.COM."),
            "domain:example.com"
        );
        assert!(is_usable_hosts_key_js("domain:example.com"));
        assert!(!is_usable_hosts_ip_js("fe80::1%lo0"));
        // JS-bound wrappers that return JsValue need wasm32; the pure logic is
        // covered by mv2r-core's oracle tests.
        assert!(mv2r_core::chain::parse_chain_hops("vless://x").is_empty());
    }
}
