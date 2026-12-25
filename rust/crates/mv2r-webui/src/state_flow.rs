//! `main.js` state / save / apply / subscription orchestration (U9 batch 4).
//!
//! Exported page globals (identical names to the original `main.js`):
//! `loadState`, `saveProfiles`, `syncProviderNodesToNative`, `_providerNodeList`,
//! `saveActiveConfig`, `resolveXrayConfigChecked`, `_resolveXrayConfig`,
//! `_forceRestart`, `applyActiveConfig`, `writeProConfigAndReload`,
//! `bindProModeToFormView`, `toggleImportCard`, `updateProModeVisibility`,
//! `validateCustomConfigUi`, `formatCustomConfig`, `loadCustomConfigTemplate`,
//! `applyCustomConfig`, `toggleProMode`, `selectNode`, `selectDirectNode`,
//! `removeCategory`, `deleteNode`, `deduplicateCategory`, `reloadCategory`,
//! `fetchSubscription`, `processImport`, `importFromText`, `importFromClipboard`,
//! `importFromFile`, `handleFileImport`, `parseAndAppendNodes`,
//! `_refreshIfPolicyGroupsUsed`, `_migrateNodeIds`, `syncAutocheckList`,
//! `getActiveNodeLabel`, `_setStatusBadge`, `updateStatusDisplay`,
//! `toggleService`, `_markStatusPending`, `bindSettingsToFormView`,
//! `saveAdvancedSettingsForm`, `readExposeSocksForm`,
//! `toggleSubSettingField`, `updateDnsGroupVisibility`, `updateDnsSummary`,
//! `syncDnsEngineOptions`, `syncQueryStrategyHint`, `updateExposeSocksVisibility`,
//! `_bridgeHttp`, `httpRequest`, `httpDownload`.
//!
//! The pure state transitions live at the top of this module and are verified
//! against the reference `main.js` functions by `tests/fixtures/state_flow.json`
//! (`rust/tools/webui-oracle.mjs`). The DOM/shell glue is `wasm32`-only.

use mv2r_core::chain::{is_plain_trojan_uri, is_plain_vless_uri};
use mv2r_core::context::ConvertContext;
use mv2r_core::profiles as core_profiles;
use mv2r_core::routing_ui;
use mv2r_core::settings::DIRECT_NODE_URI;
use mv2r_core::settings_migrate;
#[cfg(target_arch = "wasm32")]
use mv2r_core::util::js_ordered_keys;
#[cfg(target_arch = "wasm32")]
use mv2r_core::util::to_js_json;
use mv2r_core::util::{
    is_js_whitespace, js_to_string, js_trim, number_value, parse_int_str, parse_int_str_radix,
    parse_js_json, parse_js_number, to_js_json_pretty, truthy,
};
use regex::Regex;
#[cfg(any(target_arch = "wasm32", test))]
use serde_json::Map;
use serde_json::{json, Value};
use std::sync::OnceLock;
use wasm_bindgen::prelude::*;

pub const PROXY_CONTROL_ACTIONS: [&str; 12] = [
    "start",
    "stop",
    "restart",
    "reload",
    "status",
    "reapply",
    "start_monitor_latency",
    "stop_monitor_latency",
    "reset_mobile_network",
    "gateway_start",
    "gateway_stop",
    "gateway_status",
];

// ---------------------------------------------------------------------------
// URL / import classification
// ---------------------------------------------------------------------------

fn http_full_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^https?://\S+$").unwrap())
}

fn b64ish_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9+/=_-]+$").unwrap())
}

/// `new URL(url).hostname` (lower-case domain, IPv4, or `[IPv6]`); `None`
/// when the URL parser rejects the input.
pub fn url_hostname(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    Some(match parsed.host() {
        Some(url::Host::Domain(d)) => d.to_string(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => format!("[{ip}]"),
        None => String::new(),
    })
}

/// `new URL(raw).href`: normalized absolute URL used to compare subscription
/// links; `None` when the URL parser rejects the input.
pub fn normalized_url_href(raw: &str) -> Option<String> {
    url::Url::parse(raw).ok().map(|u| u.as_str().to_string())
}

/// Whether `name in profiles` is true for a plain JSON-parsed object: own
/// keys plus the inherited `Object.prototype` members.
pub fn js_in_profiles(profiles: &Value, name: &str) -> bool {
    if profiles
        .as_object()
        .map(|m| m.contains_key(name))
        .unwrap_or(false)
    {
        return true;
    }
    matches!(
        name,
        "constructor"
            | "__defineGetter__"
            | "__defineSetter__"
            | "hasOwnProperty"
            | "__lookupGetter__"
            | "__lookupSetter__"
            | "isPrototypeOf"
            | "propertyIsEnumerable"
            | "toString"
            | "valueOf"
            | "__proto__"
            | "toLocaleString"
    )
}

/// `_freeSubscriptionName(host)`: a suggested display name not used by any
/// profile or in-flight fetch, appending `" (2)"`, `" (3)"`, ...
pub fn free_subscription_name(host: &str, profiles: &Value, fetching_names: &[String]) -> String {
    let mut name = host.to_string();
    let mut i = 2usize;
    while js_in_profiles(profiles, &name) || fetching_names.iter().any(|n| n == &name) {
        name = format!("{host} ({i})");
        i += 1;
    }
    name
}

fn decode_compact_uris(text: &str) -> Option<Vec<String>> {
    let compact: String = text.chars().filter(|c| !is_js_whitespace(*c)).collect();
    if compact.is_empty() || !b64ish_re().is_match(&compact) {
        return None;
    }
    let decoded = mv2r_core::util::try_decode_base64(&compact)?;
    if decoded.contains("://") {
        Some(core_profiles::extract_uris_from_text(&decoded))
    } else {
        None
    }
}

/// Plan of `importFromText(raw)`: what the shell/DOM caller must do.
/// Returns one of
/// `{kind:'empty'}`, `{kind:'invalid_url'}`, `{kind:'subscription', url, domain}`,
/// `{kind:'no_configs'}`, `{kind:'uris', uris:[...]}`.
pub fn import_text_plan(raw: &str) -> Value {
    let text = js_trim(raw);
    if text.is_empty() {
        return json!({ "kind": "empty" });
    }
    if http_full_url_re().is_match(text) {
        return match url_hostname(text) {
            Some(domain) => json!({ "kind": "subscription", "url": text, "domain": domain }),
            None => json!({ "kind": "invalid_url" }),
        };
    }
    let mut uris = core_profiles::extract_uris_from_text(text);
    if uris.is_empty() {
        if let Some(more) = decode_compact_uris(text) {
            uris = more;
        }
    }
    if uris.is_empty() {
        json!({ "kind": "no_configs" })
    } else {
        json!({ "kind": "uris", "uris": uris })
    }
}

/// Plan of `processImport()` (`#import-input` trimmed value). The URL branch
/// is the original case-sensitive `startsWith('http://') || startsWith('https://')`.
pub fn process_import_plan(input_trimmed: &str) -> Value {
    if input_trimmed.is_empty() {
        return json!({ "kind": "empty" });
    }
    if input_trimmed.starts_with("http://") || input_trimmed.starts_with("https://") {
        return match url_hostname(input_trimmed) {
            Some(domain) => json!({
                "kind": "subscription",
                "url": input_trimmed,
                "domain": domain
            }),
            None => json!({ "kind": "invalid_url" }),
        };
    }
    let uris = core_profiles::extract_uris_from_text(input_trimmed);
    json!({ "kind": "uris", "uris": uris })
}

// ---------------------------------------------------------------------------
// node helpers
// ---------------------------------------------------------------------------

/// `profiles[category]?.nodes?.find(n => n.id === id)` (strict string compare).
pub fn find_node<'a>(profiles: &'a Value, category: &str, id: &str) -> Option<&'a Value> {
    let nodes = profiles.get(category)?.get("nodes")?.as_array()?;
    nodes
        .iter()
        .find(|n| matches!(n.get("id"), Some(Value::String(s)) if s == id))
}

pub fn node_raw_uri(node: &Value) -> String {
    match node.get("rawUri") {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    }
}

/// `node.name || node.address || id`.
pub fn node_display_name(node: &Value, fallback: &str) -> String {
    for key in ["name", "address"] {
        if let Some(v) = node.get(key) {
            if truthy(Some(v)) {
                return js_to_string(v);
            }
        }
    }
    fallback.to_string()
}

/// UTF-16 `slice(0, -1)`.
fn slice_without_last_utf16(s: &str) -> String {
    let units: Vec<u16> = s.encode_utf16().collect();
    if units.is_empty() {
        return String::new();
    }
    String::from_utf16_lossy(&units[..units.len() - 1])
}

/// `const [category, id] = s.split(':')`.
fn split_colon_first_two(s: &str) -> (String, Option<String>) {
    match s.find(':') {
        None => (s.to_string(), None),
        Some(i) => {
            let rest = &s[i + 1..];
            let id = match rest.find(':') {
                Some(j) => rest[..j].to_string(),
                None => rest.to_string(),
            };
            (s[..i].to_string(), Some(id))
        }
    }
}

/// `nodeLabel` used by `getActiveNodeLabel`: returns `''` when the referenced
/// node does not exist.
pub fn active_node_label(
    profiles: &Value,
    adv: &Value,
    active_config: Option<&str>,
    ext: &Value,
    lang: &str,
) -> String {
    if truthy(ext.get("active")) {
        if let Some(v) = ext.get("name").filter(|v| truthy(Some(v))) {
            return js_to_string(v);
        }
        if let Some(v) = ext.get("callerLabel").filter(|v| truthy(Some(v))) {
            return js_to_string(v);
        }
        return crate::i18n::tr_for(lang, "ext_unnamed", &[]);
    }
    if truthy(adv.get("proMode")) {
        return crate::i18n::tr_for(lang, "status_node_pro", &[]);
    }
    let Some(ac) = active_config.filter(|s| !s.is_empty()) else {
        return crate::i18n::tr_for(lang, "builtin_direct_name", &[]);
    };
    // const sep = activeConfig.indexOf(':'); slice(0, sep) / slice(sep + 1)
    let (category, id) = match ac.find(':') {
        Some(i) => (ac[..i].to_string(), ac[i + 1..].to_string()),
        None => (slice_without_last_utf16(ac), ac.to_string()),
    };
    let Some(category_val) = profiles.get(&category) else {
        return String::new();
    };
    let Some(Value::Array(nodes)) = category_val.get("nodes") else {
        return String::new();
    };
    let node = nodes
        .iter()
        .find(|n| matches!(n.get("id"), Some(Value::String(s)) if s == &id));
    match node {
        Some(n) => node_display_name(n, &id),
        None => String::new(),
    }
}

/// `_providerNodeList(cat)`.
pub fn provider_node_list(cat: &Value) -> Value {
    let nodes = cat
        .get("nodes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut out = Vec::new();
    for n in &nodes {
        if core_profiles::is_group_node(n) {
            continue;
        }
        let remark = routing_ui::node_remark(n);
        let protocol = match n.get("protocol") {
            Some(v) if truthy(Some(v)) => js_to_string(v),
            _ => String::new(),
        };
        let address = match n.get("address") {
            Some(v) if truthy(Some(v)) => js_to_string(v),
            _ => String::new(),
        };
        let a = if address.is_empty() {
            String::new()
        } else {
            let port = match n.get("port") {
                Some(v) if truthy(Some(v)) => format!(":{}", js_to_string(v)),
                _ => String::new(),
            };
            format!("{address}{port}")
        };
        let id = n.get("id").cloned().unwrap_or(Value::Null);
        out.push(json!({ "n": remark, "i": id, "p": protocol, "a": a }));
    }
    Value::Array(out)
}

// ---------------------------------------------------------------------------
// status badge
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusBadgeModel {
    pub text: String,
    pub node: String,
    pub external: bool,
    pub active: bool,
}

/// `_setStatusBadge(t('status_prefix') + s.toUpperCase(), errno === 0 ? label : '', errno === 0 && extActive)`
/// together with the badge class (`status-badge active|inactive`).
pub fn status_badge_model(
    status_raw: &str,
    errno_zero: bool,
    node_label: &str,
    ext_active: bool,
) -> StatusBadgeModel {
    let lang = crate::i18n::effective_lang();
    let s = if status_raw.is_empty() {
        "stopped"
    } else {
        status_raw
    };
    let text = format!(
        "{}{}",
        crate::i18n::tr_for(&lang, "status_prefix", &[]),
        s.to_uppercase()
    );
    StatusBadgeModel {
        text,
        node: if errno_zero {
            node_label.to_string()
        } else {
            String::new()
        },
        external: errno_zero && ext_active,
        active: errno_zero,
    }
}

// ---------------------------------------------------------------------------
// plain-node connect warnings
// ---------------------------------------------------------------------------

/// `plainWarnings` of `selectNode` (translated), and the confirm dialog to show.
pub fn plain_node_warnings(raw_uri: &str, node_name: &str, lang: &str) -> Vec<String> {
    let mut out = Vec::new();
    if is_plain_vless_uri(raw_uri) {
        out.push(crate::i18n::tr_for(
            lang,
            "warn_plain_vless",
            &[("name", node_name)],
        ));
    }
    if is_plain_trojan_uri(raw_uri) {
        out.push(crate::i18n::tr_for(
            lang,
            "warn_plain_trojan",
            &[("name", node_name)],
        ));
    }
    out
}

/// Returns `(message, okText)` for `selectNode`'s `showConfirm` call.
pub fn connect_confirm_plan(
    raw_uri: &str,
    node_name: &str,
    lang: &str,
) -> (String, Option<String>) {
    let warnings = plain_node_warnings(raw_uri, node_name, lang);
    if warnings.is_empty() {
        (
            crate::i18n::tr_for(lang, "confirm_connect_node", &[("name", node_name)]),
            None,
        )
    } else {
        (
            warnings.join("\n\n"),
            Some(crate::i18n::tr_for(lang, "warn_plain_vless_ok", &[])),
        )
    }
}

// ---------------------------------------------------------------------------
// generated-config validation (`resolveXrayConfigChecked`)
// ---------------------------------------------------------------------------

/// Body of `resolveXrayConfigChecked` after `_resolveXrayConfig(rawUri)`
/// returned `Ok(config)` or threw `Err(message)`.
pub fn check_resolved_config(result: Result<String, String>) -> Result<String, String> {
    let config_str = result?;
    if config_str.is_empty() {
        return Err("empty config".to_string());
    }
    let parsed = match parse_js_json(&config_str) {
        Ok(v) => v,
        Err(_) => return Err("generated config is not valid JSON".to_string()),
    };
    if let Some(err) = parsed.get("error").filter(|v| truthy(Some(v))) {
        return Err(js_to_string(err));
    }
    let ok_outbounds = matches!(parsed.get("outbounds"), Some(Value::Array(a)) if !a.is_empty());
    if !ok_outbounds {
        return Err("generated config has no outbounds".to_string());
    }
    Ok(config_str)
}

/// Full `resolveXrayConfigChecked(rawUri)` over the ported config generator.
pub fn resolve_xray_config_checked(
    settings: &Value,
    profiles: &Value,
    raw_uri: &str,
    is_nonroot: bool,
    ext_group: Option<&Value>,
    ctx: &ConvertContext,
    lang: &str,
) -> Result<String, String> {
    let res =
        routing_ui::resolve_xray_config(settings, profiles, raw_uri, is_nonroot, ext_group, ctx)
            .map_err(|_| crate::i18n::tr_for(lang, "toast_pg_empty", &[]));
    check_resolved_config(res)
}

/// Pure part of `applyActiveConfig` choosing the URI:
/// `None` = the active node is missing (`onDone(false)`), `Some(uri)` otherwise.
pub fn active_raw_uri(profiles: &Value, active_config: Option<&str>) -> Option<String> {
    let Some(ac) = active_config.filter(|s| !s.is_empty()) else {
        return Some(DIRECT_NODE_URI.to_string());
    };
    let (category, id) = split_colon_first_two(ac);
    let id = id?;
    let node = find_node(profiles, &category, &id)?;
    Some(node_raw_uri(node))
}

// ---------------------------------------------------------------------------
// category / node state transitions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DedupOutcome {
    pub removed: usize,
    pub total: usize,
    pub active_cleared: bool,
}

/// Pure `deduplicateCategory(category)` mutation. Returns `None` when the
/// category or its `nodes` is missing (the original returns early without a
/// toast).
pub fn dedup_category_state(
    profiles: &mut Value,
    active_config: &mut Option<String>,
    category: &str,
) -> Option<DedupOutcome> {
    let nodes = profiles
        .get(category)
        .and_then(|c| c.get("nodes"))
        .filter(|v| truthy(Some(v)))
        .and_then(Value::as_array)
        .cloned()?;
    let before = nodes.len();
    let mut seen: Vec<String> = Vec::new();
    let mut kept: Vec<Value> = Vec::new();
    for n in &nodes {
        let key = core_profiles::build_node_key(n);
        if seen.iter().any(|k| k == &key) {
            continue;
        }
        seen.push(key);
        kept.push(n.clone());
    }
    let total = kept.len();
    let removed = before - total;
    if let Some(cat) = profiles.get_mut(category).and_then(Value::as_object_mut) {
        cat.insert("nodes".to_string(), Value::Array(kept.clone()));
    }
    let mut active_cleared = false;
    if let Some(ac) = active_config.clone() {
        let prefix = format!("{category}:");
        if ac.starts_with(&prefix) {
            let current_id = ac.split(':').nth(1).unwrap_or("");
            let still = kept
                .iter()
                .any(|n| matches!(n.get("id"), Some(Value::String(s)) if s == current_id));
            if !still {
                *active_config = None;
                active_cleared = true;
            }
        }
    }
    Some(DedupOutcome {
        removed,
        total,
        active_cleared,
    })
}

/// Pure `removeCategory(category)` mutation: deletes the category and clears
/// `activeConfig` when it pointed inside it. Returns whether active was cleared.
pub fn remove_category_state(
    profiles: &mut Value,
    active_config: &mut Option<String>,
    category: &str,
) -> bool {
    if let Some(map) = profiles.as_object_mut() {
        map.shift_remove(category);
    }
    let prefix = format!("{category}:");
    if let Some(ac) = active_config.as_deref() {
        if ac.starts_with(&prefix) {
            *active_config = None;
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeleteNodeOutcome {
    pub removed: usize,
    pub active_cleared: bool,
}

/// Pure part of `deleteNode` after the confirmation dialog (the category and
/// node are re-read after the await in the original): removes nodes with
/// `n.id !== id` (strict string compare) and clears `activeConfig` when it was
/// exactly `category:id`. Returns `None` when the category or node is gone.
pub fn delete_node_state(
    profiles: &mut Value,
    active_config: &mut Option<String>,
    category: &str,
    id: &str,
) -> Option<DeleteNodeOutcome> {
    if !truthy(profiles.get(category)) {
        return None;
    }
    let node = find_node(profiles, category, id)?;
    let _ = node;
    let nodes = profiles.get(category)?.get("nodes")?.as_array()?.clone();
    let before = nodes.len();
    let kept: Vec<Value> = nodes
        .into_iter()
        .filter(|n| !matches!(n.get("id"), Some(Value::String(s)) if s == id))
        .collect();
    let removed = before - kept.len();
    if let Some(cat) = profiles.get_mut(category).and_then(Value::as_object_mut) {
        cat.insert("nodes".to_string(), Value::Array(kept));
    }
    let mut active_cleared = false;
    if active_config.as_deref() == Some(format!("{category}:{id}").as_str()) {
        *active_config = None;
        active_cleared = true;
    }
    Some(DeleteNodeOutcome {
        removed,
        active_cleared,
    })
}

// ---------------------------------------------------------------------------
// settings form (`saveAdvancedSettingsForm` / `bindSettingsToFormView`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct AdvancedFormResult {
    pub ok: bool,
    pub error: Option<&'static str>,
    pub adv: Value,
}

fn form_value(form: &Value, id: &str) -> String {
    match form.get(id).and_then(|e| e.get("value")) {
        Some(Value::String(s)) => s.clone(),
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    }
}

fn form_checked(form: &Value, id: &str) -> bool {
    form.get(id)
        .and_then(|e| e.get("checked"))
        .map(|v| truthy(Some(v)))
        .unwrap_or(false)
}

/// Pure core of `saveAdvancedSettingsForm(isLangOnly)`: reads the form
/// snapshot (`{ "<element-id>": { "value": "...", "checked": bool } }`),
/// validates the Expose SOCKS5 fields and applies every owned field to
/// `advSettings`. The caller persists the result, shows toasts and calls
/// `applyActiveConfig` / `markTabClean`.
pub fn apply_advanced_settings_form(
    adv: &Value,
    form: &Value,
    is_lang_only: bool,
) -> AdvancedFormResult {
    let mut a = if adv.is_object() {
        adv.clone()
    } else {
        json!({})
    };
    if !is_lang_only {
        let on = form_checked(form, "set-exposesocks");
        let auth = form_checked(form, "set-exposesocks-auth");
        let port_raw = js_trim(&form_value(form, "set-exposesocks-port")).to_string();
        let port_num = parse_js_number(&port_raw).unwrap_or(f64::NAN);
        let user = js_trim(&form_value(form, "set-exposesocks-user")).to_string();
        let pass = form_value(form, "set-exposesocks-pass");
        if on {
            let all_digits = !port_raw.is_empty() && port_raw.chars().all(|c| c.is_ascii_digit());
            if !all_digits || !(1024.0..=65535.0).contains(&port_num) {
                return AdvancedFormResult {
                    ok: false,
                    error: Some("toast_exposesocks_port_invalid"),
                    adv: adv.clone(),
                };
            }
            if auth && (user.is_empty() || pass.is_empty()) {
                return AdvancedFormResult {
                    ok: false,
                    error: Some("toast_exposesocks_auth_empty"),
                    adv: adv.clone(),
                };
            }
        }
        let sanitized = mv2r_core::webui_misc::sanitize_expose_socks_port(Some(&Value::String(
            port_raw.clone(),
        )));
        let map = a.as_object_mut().expect("object");
        map.insert("exposeSocks".into(), Value::Bool(on));
        map.insert("exposeSocksPort".into(), sanitized);
        map.insert("exposeSocksAuth".into(), Value::Bool(auth));
        map.insert("exposeSocksUser".into(), Value::String(user));
        map.insert("exposeSocksPass".into(), Value::String(pass));
    }
    let map = a.as_object_mut().expect("object");
    map.insert(
        "loglevel".into(),
        Value::String(form_value(form, "set-loglevel")),
    );
    map.insert(
        "sniffing".into(),
        Value::Bool(form_checked(form, "set-sniffing")),
    );
    map.insert(
        "routeOnly".into(),
        Value::Bool(form_checked(form, "set-routeonly")),
    );
    let qs = form_value(form, "set-query-strategy");
    let qs_val = if mv2r_core::dns::DNS_QUERY_STRATEGIES.contains(&qs.as_str()) {
        qs
    } else {
        "UseIPv4".to_string()
    };
    map.insert("queryStrategy".into(), Value::String(qs_val));
    map.shift_remove("preferIpv6");
    map.insert(
        "dnsViaProxy".into(),
        Value::Bool(form_checked(form, "set-dnsviaproxy")),
    );
    map.insert(
        "hijackDns".into(),
        Value::Bool(form_checked(form, "set-hijackdns")),
    );
    map.insert(
        "dnsDisableCache".into(),
        Value::Bool(form_checked(form, "set-dns-disablecache")),
    );
    map.insert(
        "dnsServeStale".into(),
        Value::Bool(form_checked(form, "set-dns-servestale")),
    );
    let ttl = parse_int_str_radix(&form_value(form, "set-dns-servettl"), 10)
        .filter(|n| !n.is_nan() && *n != 0.0)
        .unwrap_or(0.0);
    let ttl = if ttl > 0.0 { ttl } else { 0.0 };
    map.insert("dnsServeExpiredTTL".into(), number_value(ttl));
    map.insert(
        "dnsDisableFallback".into(),
        Value::Bool(form_checked(form, "set-dns-disablefallback")),
    );
    map.insert(
        "dnsDisableFallbackIfMatch".into(),
        Value::Bool(form_checked(form, "set-dns-disablefallbackifmatch")),
    );
    map.insert(
        "dnsParallelQuery".into(),
        Value::Bool(form_checked(form, "set-dns-parallel")),
    );
    map.insert(
        "dnsUseSystemHosts".into(),
        Value::Bool(form_checked(form, "set-dns-systemhosts")),
    );
    map.insert(
        "dnsSystemResolveOutbound".into(),
        Value::Bool(form_checked(form, "set-dns-sysresolve")),
    );
    map.insert(
        "localDns".into(),
        Value::Bool(form_checked(form, "set-localdns")),
    );
    map.insert(
        "fakeDnsLocal".into(),
        Value::Bool(form_checked(form, "set-fakedns-local")),
    );
    map.insert(
        "dnsPreset".into(),
        Value::String(form_value(form, "set-dns-preset")),
    );
    map.shift_remove("vpnDns");
    map.insert("mux".into(), Value::Bool(form_checked(form, "set-mux")));
    let mux_conn = parse_int_str(&form_value(form, "set-mux-connections"))
        .filter(|n| !n.is_nan() && *n != 0.0)
        .unwrap_or(8.0);
    map.insert("mux_connections".into(), number_value(mux_conn));
    map.insert(
        "auto_spoof_sni".into(),
        Value::Bool(form_checked(form, "set-auto-spoof")),
    );
    map.insert(
        "fragment".into(),
        Value::Bool(form_checked(form, "set-fragment")),
    );
    map.insert(
        "fragment_packets".into(),
        Value::String(form_value(form, "set-fragment-packets")),
    );
    let fl = form_value(form, "set-fragment-length");
    map.insert(
        "fragment_length".into(),
        Value::String(if fl.is_empty() {
            "50-100".to_string()
        } else {
            fl
        }),
    );
    let fi = form_value(form, "set-fragment-interval");
    map.insert(
        "fragment_interval".into(),
        Value::String(if fi.is_empty() {
            "10-20".to_string()
        } else {
            fi
        }),
    );
    let fm = form_value(form, "set-fragment-maxsplit");
    map.insert(
        "fragment_maxsplit".into(),
        Value::String(js_trim(&fm).to_string()),
    );
    map.insert(
        "tcpFastOpen".into(),
        Value::Bool(form_checked(form, "set-tcpfastopen")),
    );
    let mtu = parse_int_str_radix(&form_value(form, "set-mtu"), 10);
    let mtu_val = match mtu {
        Some(m) if !m.is_nan() && (1280.0..=9000.0).contains(&m) => number_value(m),
        _ => number_value(1350.0),
    };
    map.insert("mtu".into(), mtu_val);
    AdvancedFormResult {
        ok: true,
        error: None,
        adv: a,
    }
}

/// Pure migrations `bindSettingsToFormView` applies before filling the form
/// (`migrateDnsSettings`, legacy `preferIpv6` -> `queryStrategy`,
/// `migrateLanBypassSetting`, default `routingRules` array).
pub fn prepare_settings_for_form(adv: &Value) -> Value {
    let mut a = if adv.is_object() {
        adv.clone()
    } else {
        json!({})
    };
    settings_migrate::migrate_dns_settings(&mut a);
    let qs = mv2r_core::dns::resolve_dns_query_strategy(Some(&a));
    if let Some(map) = a.as_object_mut() {
        map.insert("queryStrategy".into(), Value::String(qs));
        map.shift_remove("preferIpv6");
    }
    settings_migrate::migrate_lan_bypass_setting(&mut a);
    // null/missing: never had rules (built from the country preset). An empty
    // array is the user's choice and stays.
    if a.get("routingRules").map(|v| v.is_null()).unwrap_or(true) {
        let preset = mv2r_core::settings::build_routing_preset("auto", None);
        if let Some(map) = a.as_object_mut() {
            map.insert("routingRules".into(), preset);
        }
    } else if !matches!(a.get("routingRules"), Some(Value::Array(_))) {
        if let Some(map) = a.as_object_mut() {
            map.insert("routingRules".into(), Value::Array(vec![]));
        }
    }
    a
}

/// `Math.max(0, parseInt(v, 10) || 0)` (form binding + save share it).
pub fn parse_ttl_value(raw: &str) -> f64 {
    let n = parse_int_str_radix(raw, 10)
        .filter(|n| !n.is_nan() && *n != 0.0)
        .unwrap_or(0.0);
    if n > 0.0 {
        n
    } else {
        0.0
    }
}

/// `formatted` value of a settings field assigned to a DOM control with
/// `el.value = adv[key] || fallback` / `el.value = adv[key]`.
pub fn adv_value_or(adv: &Value, key: &str, fallback: Option<&str>) -> String {
    match adv.get(key) {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        Some(_) | None => match fallback {
            Some(f) => f.to_string(),
            None => match adv.get(key) {
                None => "undefined".to_string(),
                Some(Value::Null) => "null".to_string(),
                Some(Value::Bool(b)) => b.to_string(),
                Some(Value::Number(n)) => {
                    mv2r_core::util::js_number_to_string(n.as_f64().unwrap_or(f64::NAN))
                }
                Some(_) => String::new(),
            },
        },
    }
}

/// `advSettings[key] ?? fallback` (nullish coalescing, e.g. `networkMode ?? 0`).
pub fn adv_value_nullish(adv: &Value, key: &str, fallback: &str) -> String {
    match adv.get(key) {
        None | Some(Value::Null) => fallback.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => {
            mv2r_core::util::js_number_to_string(n.as_f64().unwrap_or(f64::NAN))
        }
        Some(Value::String(s)) => s.clone(),
        Some(v) => js_to_string(v),
    }
}

/// `validateCustomConfig` rendered for the page (strings in the current
/// language); `warnings.join(' • ')` helpers are applied by the DOM glue.
pub fn validate_custom_config_rendered(
    text: &str,
    env: &crate::main_logic::ValidateEnv,
    lang: &str,
) -> (bool, Option<String>, Vec<String>, String) {
    let res = crate::main_logic::validate_custom_config(text, env);
    let render = |m: &crate::main_logic::I18nMsg| -> String {
        let owned: Vec<(&str, &str)> = m
            .params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        crate::i18n::tr_for(lang, m.key, &owned)
    };
    let warnings: Vec<String> = res.warnings.iter().map(render).collect();
    let error = res.error.as_ref().map(render);
    (res.ok, error, warnings, res.config)
}

pub fn pretty_json_text(text: &str, fallback_error: &str) -> Result<String, String> {
    match parse_js_json(text) {
        Ok(v) => Ok(to_js_json_pretty(&v)),
        Err(_) => Err(fallback_error.to_string()),
    }
}

// ---------------------------------------------------------------------------
// wasm32 exports + DOM/shell glue
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
macro_rules! write_cb {
    ($path:expr, $content:expr, $cb:expr) => {{
        let __cb = wasm_bindgen::closure::Closure::once_into_js($cb);
        crate::main_shell::web::write_file_b64_global($path, $content, __cb);
    }};
}

// ---- loadState ------------------------------------------------------------

#[wasm_bindgen(js_name = loadState)]
pub fn load_state_js(callback: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::load_state(callback);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = callback;
}

// ---- profiles / active config persistence --------------------------------

#[wasm_bindgen(js_name = saveProfiles)]
pub fn save_profiles_js(callback: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::save_profiles_cb(callback);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = callback;
}

#[wasm_bindgen(js_name = syncProviderNodesToNative)]
pub fn sync_provider_nodes_to_native_js() {
    #[cfg(target_arch = "wasm32")]
    web::sync_provider_nodes_to_native();
}

/// `_endSubFetch(category, render = true)`: drops a category from the
/// in-flight subscription set and re-renders the profile list.
#[wasm_bindgen(js_name = _endSubFetch)]
pub fn end_sub_fetch_js(category: JsValue, render: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        let do_render = if render.is_undefined() {
            true
        } else {
            render.is_truthy()
        };
        web::end_sub_fetch(&cat, do_render);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (category, render);
}

#[wasm_bindgen(js_name = _providerNodeList)]
pub fn provider_node_list_js(cat: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::from_js(cat).unwrap_or(Value::Null);
        crate::to_js(provider_node_list(&cat))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = cat;
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = saveActiveConfig)]
pub fn save_active_config_js(callback: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::save_active_config_cb(callback);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = callback;
}

#[wasm_bindgen(js_name = resolveXrayConfigChecked)]
pub fn resolve_xray_config_checked_js(raw_uri: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let raw = if raw_uri.is_undefined() || raw_uri.is_null() {
            String::new()
        } else {
            crate::dom::js_to_string(&raw_uri)
        };
        let out = match web::resolve_xray_config_checked_impl(&raw) {
            Ok(config) => json!({ "ok": true, "config": config }),
            Err(error) => json!({ "ok": false, "error": error }),
        };
        crate::to_js(out)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = raw_uri;
        crate::to_js(json!({ "ok": false, "error": "unavailable" }))
    }
}

#[wasm_bindgen(js_name = _resolveXrayConfig)]
pub fn resolve_xray_config_js(raw_uri: JsValue) -> Result<String, JsValue> {
    #[cfg(target_arch = "wasm32")]
    {
        let raw = if raw_uri.is_undefined() || raw_uri.is_null() {
            String::new()
        } else {
            crate::dom::js_to_string(&raw_uri)
        };
        web::resolve_xray_config_impl(&raw).map_err(|e| JsValue::from_str(&e))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = raw_uri;
        Err(JsValue::from_str("unavailable"))
    }
}

// ---- apply / restart / pro mode ------------------------------------------

#[wasm_bindgen(js_name = _forceRestart)]
pub fn force_restart_js(options: JsValue, on_done: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::force_restart_js(&options, on_done);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (options, on_done);
}

#[wasm_bindgen(js_name = applyActiveConfig)]
pub fn apply_active_config_js(options: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::apply_active_config_js(&options);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = options;
}

#[wasm_bindgen(js_name = writeProConfigAndReload)]
pub fn write_pro_config_and_reload_js(text: JsValue, options: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::write_pro_config_and_reload_js(&text, &options);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (text, options);
}

#[wasm_bindgen(js_name = bindProModeToFormView)]
pub fn bind_pro_mode_to_form_view_js() {
    #[cfg(target_arch = "wasm32")]
    web::bind_pro_mode_to_form_view();
}

#[wasm_bindgen(js_name = updateProModeVisibility)]
pub fn update_pro_mode_visibility_js() {
    #[cfg(target_arch = "wasm32")]
    web::update_pro_mode_visibility();
}

#[wasm_bindgen(js_name = toggleImportCard)]
pub fn toggle_import_card_js() {
    #[cfg(target_arch = "wasm32")]
    web::toggle_import_card();
}

#[wasm_bindgen(js_name = validateCustomConfigUi)]
pub fn validate_custom_config_ui_js() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        web::validate_custom_config_ui()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

#[wasm_bindgen(js_name = formatCustomConfig)]
pub fn format_custom_config_js() {
    #[cfg(target_arch = "wasm32")]
    web::format_custom_config();
}

#[wasm_bindgen(js_name = loadCustomConfigTemplate)]
pub fn load_custom_config_template_js() -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn_promise(async move {
            web::load_custom_config_template_impl().await;
            Ok(JsValue::UNDEFINED)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        js_sys::Promise::resolve(&JsValue::UNDEFINED)
    }
}

#[wasm_bindgen(js_name = applyCustomConfig)]
pub fn apply_custom_config_js() {
    #[cfg(target_arch = "wasm32")]
    web::apply_custom_config();
}

#[wasm_bindgen(js_name = toggleProMode)]
pub fn toggle_pro_mode_js(checkbox: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::toggle_pro_mode(&checkbox);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = checkbox;
}

// ---- select / delete / dedup / category ----------------------------------

#[wasm_bindgen(js_name = selectNode)]
pub fn select_node_js(category: JsValue, id: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        let id = crate::dom::js_to_string(&id);
        crate::js_async::spawn_promise(async move {
            let ok = web::select_node_impl(cat, id).await;
            Ok(JsValue::from_bool(ok))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (category, id);
        js_sys::Promise::resolve(&JsValue::FALSE)
    }
}

#[wasm_bindgen(js_name = selectDirectNode)]
pub fn select_direct_node_js() -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn_promise(async move {
            web::select_direct_node_impl().await;
            Ok(JsValue::UNDEFINED)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        js_sys::Promise::resolve(&JsValue::UNDEFINED)
    }
}

#[wasm_bindgen(js_name = removeCategory)]
pub fn remove_category_js(category: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        crate::js_async::spawn_promise(async move {
            web::remove_category_impl(cat).await;
            Ok(JsValue::UNDEFINED)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = category;
        js_sys::Promise::resolve(&JsValue::UNDEFINED)
    }
}

#[wasm_bindgen(js_name = deleteNode)]
pub fn delete_node_js(event: JsValue, category: JsValue, id: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        let id = crate::dom::js_to_string(&id);
        crate::js_async::spawn_promise(async move {
            web::delete_node_impl(&event, cat, id).await;
            Ok(JsValue::UNDEFINED)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (event, category, id);
        js_sys::Promise::resolve(&JsValue::UNDEFINED)
    }
}

#[wasm_bindgen(js_name = deduplicateCategory)]
pub fn deduplicate_category_js(category: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        web::deduplicate_category(&cat);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = category;
}

#[wasm_bindgen(js_name = _refreshIfPolicyGroupsUsed)]
pub fn refresh_if_policy_groups_used_js() {
    #[cfg(target_arch = "wasm32")]
    web::refresh_if_policy_groups_used();
}

#[wasm_bindgen(js_name = _validCategoryName)]
pub fn valid_category_name_js(name: JsValue) -> bool {
    if !name.is_truthy() {
        return false;
    }
    #[cfg(target_arch = "wasm32")]
    let s = name
        .as_string()
        .unwrap_or_else(|| crate::dom::js_to_string(&name));
    #[cfg(not(target_arch = "wasm32"))]
    let s = name.as_string().unwrap_or_default();
    mv2r_core::webui_misc::valid_category_name(&s)
}

#[wasm_bindgen(js_name = openAddCategoryModal)]
pub fn open_add_category_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::open_add_category_modal();
}

#[wasm_bindgen(js_name = closeAddCategoryModal)]
pub fn close_add_category_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_add_category_modal();
}

#[wasm_bindgen(js_name = saveNewCategory)]
pub fn save_new_category_js() {
    #[cfg(target_arch = "wasm32")]
    web::save_new_category();
}

#[wasm_bindgen(js_name = _migrateNodeIds)]
pub fn migrate_node_ids_js() {
    #[cfg(target_arch = "wasm32")]
    web::migrate_node_ids();
}

#[wasm_bindgen(js_name = syncAutocheckList)]
pub fn sync_autocheck_list_js() {
    #[cfg(target_arch = "wasm32")]
    web::sync_autocheck_list();
}

// ---- subscriptions / import ----------------------------------------------

#[wasm_bindgen(js_name = reloadCategory)]
pub fn reload_category_js(category: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        web::reload_category(&cat);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = category;
}

#[wasm_bindgen(js_name = fetchSubscription)]
pub fn fetch_subscription_js(
    category: JsValue,
    url: JsValue,
    is_reload: JsValue,
) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        let url = if url.is_undefined() || url.is_null() {
            String::new()
        } else {
            crate::dom::js_to_string(&url)
        };
        let reload = is_reload.is_truthy();
        crate::js_async::spawn_promise(async move {
            web::fetch_subscription_impl(cat, url, reload).await;
            Ok(JsValue::UNDEFINED)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (category, url, is_reload);
        js_sys::Promise::resolve(&JsValue::UNDEFINED)
    }
}

#[wasm_bindgen(js_name = processImport)]
pub fn process_import_js() {
    #[cfg(target_arch = "wasm32")]
    web::process_import();
}

#[wasm_bindgen(js_name = importFromText)]
pub fn import_from_text_js(raw: JsValue) -> f64 {
    #[cfg(target_arch = "wasm32")]
    {
        let text = if raw.is_undefined() || raw.is_null() || !raw.is_truthy() {
            String::new()
        } else {
            crate::dom::js_to_string(&raw)
        };
        web::import_from_text_impl(&text) as f64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = raw;
        0.0
    }
}

#[wasm_bindgen(js_name = importFromClipboard)]
pub fn import_from_clipboard_js() -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn_promise(async move {
            web::import_from_clipboard_impl().await;
            Ok(JsValue::UNDEFINED)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        js_sys::Promise::resolve(&JsValue::UNDEFINED)
    }
}

#[wasm_bindgen(js_name = importFromFile)]
pub fn import_from_file_js() {
    #[cfg(target_arch = "wasm32")]
    web::import_from_file();
}

#[wasm_bindgen(js_name = handleFileImport)]
pub fn handle_file_import_js(event: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::handle_file_import(event);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = event;
}

#[wasm_bindgen(js_name = parseAndAppendNodes)]
pub fn parse_and_append_nodes_js(
    category: JsValue,
    xray_configs: JsValue,
    url: JsValue,
    is_reload: JsValue,
    silent: JsValue,
) -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        let list: Vec<String> = crate::from_js(xray_configs.clone())
            .and_then(|v| match v {
                Value::Array(items) => Some(
                    items
                        .iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect::<Vec<String>>(),
                ),
                _ => None,
            })
            .unwrap_or_default();
        let url_s = if url.is_undefined() || url.is_null() || !url.is_truthy() {
            None
        } else {
            Some(crate::dom::js_to_string(&url))
        };
        web::parse_and_append_nodes_impl(
            &cat,
            &list,
            url_s.as_deref(),
            is_reload.is_truthy(),
            silent.is_truthy(),
        )
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (category, xray_configs, url, is_reload, silent);
        false
    }
}

// ---- dashboard status / service ------------------------------------------

#[wasm_bindgen(js_name = getActiveNodeLabel)]
pub fn get_active_node_label_js() -> String {
    #[cfg(target_arch = "wasm32")]
    {
        web::get_active_node_label_impl()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        String::new()
    }
}

#[wasm_bindgen(js_name = _setStatusBadge)]
pub fn set_status_badge_js(text: JsValue, node_name: JsValue, is_external: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let text = if text.is_undefined() || text.is_null() {
            String::new()
        } else {
            crate::dom::js_to_string(&text)
        };
        let node = if node_name.is_undefined() || node_name.is_null() || !node_name.is_truthy() {
            String::new()
        } else {
            crate::dom::js_to_string(&node_name)
        };
        web::set_status_badge(&text, &node, is_external.is_truthy());
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (text, node_name, is_external);
}

#[wasm_bindgen(js_name = updateStatusDisplay)]
pub fn update_status_display_js(done: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cb = if done.is_function() { Some(done) } else { None };
        web::update_status_display_impl(cb);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = done;
}

#[wasm_bindgen(js_name = _markStatusPending)]
pub fn mark_status_pending_js(expect: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let exp = if expect.is_undefined() {
            Some("running".to_string())
        } else if expect.is_truthy() {
            Some(crate::dom::js_to_string(&expect))
        } else {
            None
        };
        web::mark_status_pending_with(exp);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = expect;
}

#[wasm_bindgen(js_name = toggleService)]
pub fn toggle_service_js(action: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let action = if action.is_undefined() || action.is_null() {
            String::new()
        } else {
            crate::dom::js_to_string(&action)
        };
        crate::js_async::spawn_promise(async move {
            web::toggle_service_impl(action).await;
            Ok(JsValue::UNDEFINED)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = action;
        js_sys::Promise::resolve(&JsValue::UNDEFINED)
    }
}

// ---- settings forms -------------------------------------------------------

#[wasm_bindgen(js_name = bindSettingsToFormView)]
pub fn bind_settings_to_form_view_js() {
    #[cfg(target_arch = "wasm32")]
    web::bind_settings_to_form_view();
}

#[wasm_bindgen(js_name = saveAdvancedSettingsForm)]
pub fn save_advanced_settings_form_js(is_lang_only: JsValue) -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        web::save_advanced_settings_form(is_lang_only.is_truthy())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = is_lang_only;
        false
    }
}

#[wasm_bindgen(js_name = readExposeSocksForm)]
pub fn read_expose_socks_form_js() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        web::read_expose_socks_form_impl()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

#[wasm_bindgen(js_name = toggleSubSettingField)]
pub fn toggle_sub_setting_field_js(trigger_id: JsValue, sub_panel_id: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let a = crate::dom::js_to_string(&trigger_id);
        let b = crate::dom::js_to_string(&sub_panel_id);
        web::toggle_sub_setting_field(&a, &b);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (trigger_id, sub_panel_id);
}

#[wasm_bindgen(js_name = updateDnsGroupVisibility)]
pub fn update_dns_group_visibility_js() {
    #[cfg(target_arch = "wasm32")]
    web::update_dns_group_visibility();
}

#[wasm_bindgen(js_name = updateDnsSummary)]
pub fn update_dns_summary_js() {
    #[cfg(target_arch = "wasm32")]
    web::update_dns_summary();
}

#[wasm_bindgen(js_name = syncDnsPreset)]
pub fn sync_dns_preset_js() {
    #[cfg(target_arch = "wasm32")]
    web::sync_dns_preset();
}

#[wasm_bindgen(js_name = syncDnsEngineOptions)]
pub fn sync_dns_engine_options_js() {
    #[cfg(target_arch = "wasm32")]
    web::sync_dns_engine_options();
}

#[wasm_bindgen(js_name = syncQueryStrategyHint)]
pub fn sync_query_strategy_hint_js() {
    #[cfg(target_arch = "wasm32")]
    web::sync_query_strategy_hint();
}

#[wasm_bindgen(js_name = updateExposeSocksVisibility)]
pub fn update_expose_socks_visibility_js() {
    #[cfg(target_arch = "wasm32")]
    web::update_expose_socks_visibility();
}

// ---- HTTP bridge ----------------------------------------------------------

#[wasm_bindgen(js_name = _bridgeHttp)]
pub fn bridge_http_js(fn_name: JsValue, opts: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let fname = crate::dom::js_to_string(&fn_name);
        web::bridge_http(&fname, opts)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (fn_name, opts);
        js_sys::Promise::resolve(&crate::to_js(json!({
            "ok": false, "status": 0, "body": "", "path": "", "finalUrl": "",
            "ttfbMs": null, "totalMs": null, "size": 0, "error": "HTTP bridge not available"
        })))
    }
}

#[wasm_bindgen(js_name = httpRequest)]
pub fn http_request_js(opts: JsValue) -> js_sys::Promise {
    bridge_http_js(JsValue::from_str("httpRequest"), opts)
}

#[wasm_bindgen(js_name = httpDownload)]
pub fn http_download_js(opts: JsValue) -> js_sys::Promise {
    bridge_http_js(JsValue::from_str("httpDownload"), opts)
}

// ---- bootstrap ------------------------------------------------------------

/// Called from `webuiInit()`. When the reference `main.js` is gone (its own
/// functions like `checkDeepLink` are absent from the page) this registers
/// the DOM-ready -> `loadState()` startup sequence, the visibility/pagehide
/// log-timer hooks that `main_shell::init` used to own, and runs it.
pub fn init() {
    #[cfg(target_arch = "wasm32")]
    web::init();
}

#[cfg(target_arch = "wasm32")]
pub(crate) mod web {
    use super::*;
    use crate::app_state as st;
    use crate::dom;
    use crate::js_async;
    use crate::main_shell::web as shell;
    use crate::paths::{run_paths, sh_quote};
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock};
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::JsCast;

    // `_subFetching`: category -> URL, including imports that haven't created
    // a profile yet (insertion ordered like the JS Map).
    static SUB_FETCHING: OnceLock<Mutex<Vec<(String, String)>>> = OnceLock::new();
    static STATUS_PENDING_SEQ: AtomicU64 = AtomicU64::new(0);
    static IMPORT_CARD_OPEN: AtomicBool = AtomicBool::new(false);

    fn sub_fetching() -> &'static Mutex<Vec<(String, String)>> {
        SUB_FETCHING.get_or_init(|| Mutex::new(Vec::new()))
    }

    pub(crate) fn sub_fetching_list() -> Vec<String> {
        sub_fetching()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(c, _)| c.clone())
            .collect()
    }

    fn sub_fetching_urls() -> Vec<String> {
        sub_fetching()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(_, u)| u.clone())
            .collect()
    }

    fn sub_fetching_names() -> Vec<String> {
        sub_fetching_list()
    }

    fn same_link(other: Option<&str>, href: &str) -> bool {
        match other {
            Some(o) if !o.is_empty() => {
                crate::state_flow::normalized_url_href(o).as_deref() == Some(href)
            }
            _ => false,
        }
    }

    fn t(key: &str) -> String {
        crate::i18n::tr(key, &[])
    }

    fn toast(msg: &str, kind: &str) {
        shell::toast_impl(msg, kind);
    }

    pub(crate) fn config_json_path() -> String {
        format!("{}/config.v3.json", run_paths().datadir)
    }

    pub(crate) fn legacy_config_json_path() -> String {
        format!("{}/config.v2.json", run_paths().datadir)
    }

    fn helper_cmd(verb: &str) -> String {
        format!(
            "{}/bin/xhuskydg_helper proxy_control {verb}",
            run_paths().moddir
        )
    }

    fn call_on_done(on_done: &Option<JsValue>, ok: bool) {
        if let Some(f) = on_done {
            if let Ok(func) = f.clone().dyn_into::<js_sys::Function>() {
                let _ = func.call1(&JsValue::UNDEFINED, &JsValue::from_bool(ok));
            }
        }
    }

    fn options_bool(options: &JsValue, key: &str) -> bool {
        dom::get_prop(options, key).is_truthy()
    }

    fn options_on_done(options: &JsValue) -> Option<JsValue> {
        let v = dom::get_prop(options, "onDone");
        if v.is_function() {
            Some(v)
        } else {
            None
        }
    }

    pub(crate) fn ext_state() -> Value {
        crate::external::web::ext_state()
    }

    pub(crate) fn ext_active() -> bool {
        truthy(ext_state().get("active"))
    }

    // ---- exec helpers (async, global execShell / writeFileB64) ------------

    pub(crate) async fn exec_shell(cmd: &str) -> (String, String, f64) {
        js_async::exec_shell_raw(cmd).await
    }

    pub(crate) async fn exec_shell_out(cmd: &str) -> String {
        let (out, _, _) = exec_shell(cmd).await;
        out
    }

    pub(crate) async fn prompt_confirm(message: String, ok_text: Option<String>) -> bool {
        let options = js_sys::Object::new();
        if let Some(t) = ok_text {
            dom::set_prop(&options, "okText", JsValue::from_str(&t));
        }
        let p = shell::show_confirm(JsValue::from_str(&message), options.into());
        match js_async::JsFuture::new(p).await {
            Ok(v) => v.is_truthy(),
            Err(_) => false,
        }
    }

    // ---- profiles / active / autocheck / provider sync --------------------

    pub fn load_state(callback: JsValue) {
        let cb = if callback.is_function() {
            Some(callback)
        } else {
            None
        };
        js_async::spawn(async move {
            let paths = run_paths();
            let profiles_cmd = format!(
                "cat {} 2>/dev/null || echo '{{}}'",
                sh_quote(&paths.profiles_file)
            );
            let profiles_raw = exec_shell_out(&profiles_cmd).await;
            let profiles = settings_migrate::parse_stored_profiles(&profiles_raw);
            st::set_profiles(&profiles);

            let active_cmd = format!(
                "cat {} 2>/dev/null || echo ''",
                sh_quote(&paths.active_file)
            );
            let active_raw = exec_shell_out(&active_cmd).await;
            let active_trim = js_trim(&active_raw).to_string();
            st::set_active_config(if active_trim.is_empty() {
                None
            } else {
                Some(&active_trim)
            });

            let settings_cmd = format!(
                "cat {} 2>/dev/null || echo ''",
                sh_quote(&paths.settings_file)
            );
            let settings_raw = exec_shell_out(&settings_cmd).await;
            if !js_trim(&settings_raw).is_empty() {
                let current = st::adv();
                let next = settings_migrate::parse_stored_settings(&settings_raw, &current);
                st::set_adv(&next);
            }

            let config_json = config_json_path();
            let legacy_json = legacy_config_json_path();
            let cfg_cmd = format!(
                "if [ -s {} ]; then echo V4; cat {}; else echo V2; cat {} 2>/dev/null; fi",
                sh_quote(&config_json),
                sh_quote(&config_json),
                sh_quote(&legacy_json)
            );
            let config_out = exec_shell_out(&cfg_cmd).await;
            let (legacy, mut config_text) = settings_migrate::parse_config_load_output(&config_out);
            st::set_custom_config_text(&config_text);
            if legacy && !config_text.is_empty() {
                config_text = settings_migrate::drop_mark255_text(&config_text);
                st::set_custom_config_text(&config_text);
                let p = config_json.clone();
                let text = config_text.clone();
                js_async::spawn(async move {
                    let _ = js_async::write_file_b64(&p, &text).await;
                });
            }

            let hosts_cmd = format!("cat {} 2>/dev/null || echo ''", sh_quote(&paths.hosts_file));
            let hosts_raw = exec_shell_out(&hosts_cmd).await;
            let cb2 = cb.clone();
            let on_hosts = Closure::once_into_js(move |_final_text: JsValue| {
                sync_provider_nodes_to_native();
                bind_settings_to_form_view();
                if let Some(cb) = &cb2 {
                    if let Ok(f) = cb.clone().dyn_into::<js_sys::Function>() {
                        let _ = f.call0(&JsValue::UNDEFINED);
                    }
                }
            });
            crate::hoststab::web::init_hosts_file_if_needed_impl(
                &hosts_raw,
                Some(on_hosts.unchecked_into()),
            );
        });
    }

    pub fn save_profiles() {
        save_profiles_cb(JsValue::UNDEFINED);
    }

    /// `saveProfiles(callback)`: `callback` (optional) runs once the file is
    /// written; the write is asynchronous.
    pub fn save_profiles_cb(callback: JsValue) {
        let mut profiles = st::profiles();
        if core_profiles::ensure_subscription_ids(&mut profiles) {
            st::set_profiles(&profiles);
        }
        let b64 = crate::utoa_js(&to_js_json(&profiles));
        let paths = run_paths();
        shell::write_file_b64_global(&paths.profiles_file, &b64, callback);
        sync_autocheck_list();
        sync_provider_nodes_to_native();
    }

    pub fn sync_provider_nodes_to_native() {
        let Some(k) = dom::ksu() else { return };
        if !dom::has_method(&k, "storeProviderNodes") {
            return;
        }
        let profiles = st::profiles();
        if let Some(map) = profiles.as_object() {
            for name in mv2r_core::util::js_ordered_keys(map) {
                let cat = &map[name];
                if truthy(Some(cat)) && truthy(cat.get("website")) {
                    let list = provider_node_list(cat);
                    let _ = dom::call_method(
                        &k,
                        "storeProviderNodes",
                        &[
                            JsValue::from_str(name),
                            JsValue::from_str(&to_js_json(&list)),
                        ],
                    );
                }
            }
        }
    }

    pub fn save_active_config() {
        save_active_config_cb(JsValue::UNDEFINED);
    }

    /// `saveActiveConfig(callback)`: writes `activeConfig` or removes the file
    /// when it is empty; `callback` runs once done.
    pub fn save_active_config_cb(callback: JsValue) {
        let paths = run_paths();
        match st::active_config() {
            Some(ac) => {
                shell::write_file_b64_global(&paths.active_file, &ac, callback);
            }
            None => {
                let cmd = format!("rm -f {}", sh_quote(&paths.active_file));
                let cb = if callback.is_undefined() || callback.is_null() {
                    Closure::once_into_js(|| {})
                } else {
                    callback
                };
                shell::exec_shell_impl(&cmd, cb);
            }
        }
    }

    pub fn sync_autocheck_list() {
        let profiles = st::profiles();
        let autocheck = format!("{}/autocheck_sublist.txt", run_paths().datadir);
        match settings_migrate::autocheck_file_content(&profiles) {
            None => {
                let cmd = format!("rm -f {}", sh_quote(&autocheck));
                shell::exec_shell_impl(&cmd, JsValue::UNDEFINED);
            }
            Some(content) => {
                shell::write_file_b64_global(&autocheck, &content, JsValue::UNDEFINED);
            }
        }
    }

    pub fn migrate_node_ids() {
        let mut profiles = st::profiles();
        let mut active = st::active_config();
        let res = core_profiles::migrate_node_ids(&mut profiles, &mut active);
        if !res.changed && !res.active_changed {
            return;
        }
        if res.changed {
            st::set_profiles(&profiles);
            save_profiles();
        }
        if res.active_changed {
            st::set_active_config(active.as_deref());
            save_active_config();
        }
    }

    // ---- xray config resolution -------------------------------------------

    pub fn resolve_xray_config_impl(raw_uri: &str) -> Result<String, String> {
        let adv = st::adv();
        let profiles = st::profiles();
        let non_root = run_paths().non_root;
        let ext_raw = dom::global_prop("_extGroup");
        let ext_group = if ext_raw.is_undefined() || ext_raw.is_null() {
            None
        } else {
            dom::js_to_json(&ext_raw)
        };
        let mut ctx_settings = mv2r_core::settings::dns_settings_for(Some(&adv));
        if !ctx_settings.is_object() {
            ctx_settings = json!({});
        }
        let ctx = crate::browser::context_for(Some(&ctx_settings));
        let lang = crate::i18n::effective_lang();
        routing_ui::resolve_xray_config(
            &adv,
            &profiles,
            raw_uri,
            non_root,
            ext_group.as_ref(),
            &ctx,
        )
        .map_err(|_| crate::i18n::tr_for(&lang, "toast_pg_empty", &[]))
    }

    pub fn resolve_xray_config_checked_impl(raw_uri: &str) -> Result<String, String> {
        check_resolved_config(resolve_xray_config_impl(raw_uri))
    }

    // ---- force restart / apply / pro config -------------------------------

    pub async fn force_restart_async(only_if_running: bool, on_done: Option<JsValue>) {
        if !only_if_running {
            let _ = exec_shell(&helper_cmd("restart")).await;
            shell::hide_loading();
            call_on_done(&on_done, true);
            return;
        }
        let status = exec_shell_out(&helper_cmd("status")).await;
        if status == "running" {
            let _ = exec_shell(&helper_cmd("restart")).await;
        }
        shell::hide_loading();
        call_on_done(&on_done, true);
    }

    pub fn force_restart_js(options: &JsValue, on_done: JsValue) {
        let only_if_running = options_bool(options, "onlyIfRunning");
        let cb = if on_done.is_function() {
            Some(on_done)
        } else {
            None
        };
        js_async::spawn(async move {
            force_restart_async(only_if_running, cb).await;
        });
    }

    pub async fn finalize_config_dns(config: &str) -> String {
        match js_async::call_global_async("finalizeConfigDns", vec![JsValue::from_str(config)])
            .await
        {
            Ok(v) => {
                if v.is_string() {
                    v.as_string().unwrap_or_default()
                } else {
                    dom::js_to_string(&v)
                }
            }
            Err(_) => config.to_string(),
        }
    }

    async fn write_and_reload(
        config_text: String,
        force: bool,
        only_if_running: bool,
        on_done: Option<JsValue>,
    ) {
        let config_json = config_json_path();
        let _ = js_async::write_file_b64(&config_json, &config_text).await;
        if force {
            force_restart_async(only_if_running, on_done).await;
            return;
        }
        let status = exec_shell_out(&helper_cmd("status")).await;
        if status == "running" {
            let _ = exec_shell(&helper_cmd("reload")).await;
            shell::hide_loading();
            mark_status_pending_with(Some("running".to_string()));
        } else {
            shell::hide_loading();
        }
        call_on_done(&on_done, true);
    }

    pub fn apply_active_config_impl(force: bool, only_if_running: bool, on_done: Option<JsValue>) {
        let adv = st::adv();
        if truthy(adv.get("proMode")) {
            let text = st::custom_config_text();
            write_pro_config_and_reload_impl(&text, force, only_if_running, on_done);
            return;
        }
        let session_on = ext_active();
        let profiles = st::profiles();
        let active = st::active_config();
        let Some(raw_uri) = active_raw_uri(&profiles, active.as_deref()) else {
            call_on_done(&on_done, false);
            return;
        };
        let config = match resolve_xray_config_checked_impl(&raw_uri) {
            Ok(c) => c,
            Err(err) => {
                let lang = crate::i18n::effective_lang();
                toast(
                    &crate::i18n::tr_for(&lang, "toast_config_invalid", &[("reason", &err)]),
                    "error",
                );
                call_on_done(&on_done, false);
                return;
            }
        };
        shell::show_loading(JsValue::from_str(&t("toast_reload_xray")));
        js_async::spawn(async move {
            let final_config = finalize_config_dns(&config).await;
            let text = settings_migrate::drop_mark255_text(&final_config);
            if session_on {
                let config_json = config_json_path();
                let _ = js_async::write_file_b64(&config_json, &text).await;
                shell::hide_loading();
                toast(&t("ext_select_deferred"), "info");
                call_on_done(&on_done, true);
                return;
            }
            write_and_reload(text, force, only_if_running, on_done).await;
        });
    }

    pub fn apply_active_config_js(options: &JsValue) {
        let force = options_bool(options, "force");
        let only_if_running = options_bool(options, "onlyIfRunning");
        let on_done = options_on_done(options);
        apply_active_config_impl(force, only_if_running, on_done);
    }

    fn write_pro_config_and_reload_impl(
        text: &str,
        force: bool,
        only_if_running: bool,
        on_done: Option<JsValue>,
    ) {
        let lang = crate::i18n::effective_lang();
        let env = crate::main_logic::page_validate_env();
        let (ok, error, _warnings, config) = validate_custom_config_rendered(text, &env, &lang);
        if !ok {
            let reason = error.unwrap_or_default();
            toast(
                &crate::i18n::tr_for(&lang, "toast_pro_invalid", &[("reason", &reason)]),
                "error",
            );
            call_on_done(&on_done, false);
            return;
        }
        shell::show_loading(JsValue::from_str(&t("toast_reload_xray")));
        js_async::spawn(async move {
            write_and_reload(config, force, only_if_running, on_done).await;
        });
    }

    pub fn write_pro_config_and_reload_js(text: &JsValue, options: &JsValue) {
        let text_s = if text.is_undefined() || text.is_null() {
            String::new()
        } else {
            dom::js_to_string(text)
        };
        let force = options_bool(options, "force");
        let only_if_running = options_bool(options, "onlyIfRunning");
        let on_done = options_on_done(options);
        write_pro_config_and_reload_impl(&text_s, force, only_if_running, on_done);
    }

    // ---- pro mode UI ------------------------------------------------------

    pub fn update_pro_mode_visibility() {
        let on = st::adv()
            .get("proMode")
            .map(|v| truthy(Some(v)))
            .unwrap_or(false);
        let card_open = IMPORT_CARD_OPEN.load(Ordering::Relaxed);
        if let Some(sec) = dom::el("pro-config-section") {
            dom::set_style(&sec, "display", if on { "block" } else { "none" });
        }
        if let Some(sec) = dom::el("import-section") {
            dom::set_style(
                &sec,
                "display",
                if on || !card_open { "none" } else { "block" },
            );
        }
        if let Some(items) = dom::el("dash-import-items") {
            dom::set_style(&items, "display", if on { "none" } else { "" });
        }
        if let Some(sec) = dom::el("profiles-section") {
            dom::set_style(&sec, "display", if on { "none" } else { "block" });
        }
        if let Some(title) = dom::el("dash-title") {
            let key = if on { "pro_title" } else { "categories_title" };
            dom::set_attr(&title, "data-i18n", key);
            dom::set_text(&title, &t(key));
        }
        if let Some(btn) = dom::el("dash-more-btn") {
            dom::toggle_class(&btn, "is-on", on);
        }
    }

    pub fn bind_pro_mode_to_form_view() {
        let adv = st::adv();
        let on = adv.get("proMode").map(|v| truthy(Some(v))).unwrap_or(false);
        if let Some(toggle) = dom::el("set-promode") {
            dom::set_checked(&toggle, on);
        }
        if let Some(area) = dom::el("pro-config-input") {
            if dom::get_value(&area).is_empty() {
                let text = st::custom_config_text();
                if !text.is_empty() {
                    dom::set_value(&area, &text);
                }
            }
        }
        update_pro_mode_visibility();
    }

    pub fn toggle_import_card() {
        let open = !IMPORT_CARD_OPEN.load(Ordering::Relaxed);
        IMPORT_CARD_OPEN.store(open, Ordering::Relaxed);
        update_pro_mode_visibility();
        if open {
            if let Some(sec) = dom::el("import-section") {
                let opts = js_sys::Object::new();
                dom::set_prop(&opts, "block", JsValue::from_str("nearest"));
                dom::set_prop(&opts, "behavior", JsValue::from_str("smooth"));
                let _ = dom::call_method(&sec, "scrollIntoView", &[opts.into()]);
            }
            if let Some(input) = dom::el("import-input") {
                dom::focus(&input);
            }
        }
    }

    pub fn validate_custom_config_ui() -> bool {
        let text = dom::el("pro-config-input")
            .map(|a| dom::get_value(&a))
            .unwrap_or_else(st::custom_config_text);
        let lang = crate::i18n::effective_lang();
        let env = crate::main_logic::page_validate_env();
        let (ok, error, warnings, _config) = validate_custom_config_rendered(&text, &env, &lang);
        if !ok {
            let reason = error.unwrap_or_default();
            toast(
                &crate::i18n::tr_for(&lang, "toast_pro_invalid", &[("reason", &reason)]),
                "error",
            );
            return false;
        }
        if !warnings.is_empty() {
            toast(&warnings.join(" • "), "error");
            return true;
        }
        toast(&t("toast_pro_valid"), "success");
        true
    }

    pub fn format_custom_config() {
        let Some(area) = dom::el("pro-config-input") else {
            return;
        };
        let raw = dom::get_value(&area);
        match parse_js_json(&raw) {
            Ok(v) => {
                dom::set_value(&area, &to_js_json_pretty(&v));
                toast(&t("toast_pro_formatted"), "success");
            }
            Err(e) => {
                let lang = crate::i18n::effective_lang();
                toast(
                    &crate::i18n::tr_for(&lang, "toast_pro_invalid", &[("reason", &e)]),
                    "error",
                );
            }
        }
    }

    fn custom_config_template() -> String {
        let from_js = dom::lexical_string(
            "typeof customConfigTemplate === 'function' ? customConfigTemplate() : ''",
        )
        .unwrap_or_default();
        if !from_js.is_empty() {
            return from_js;
        }
        let (addr, port) = st::socks_endpoint();
        crate::main_logic::custom_config_template_default(&addr, &port)
    }

    pub async fn load_custom_config_template_impl() {
        let Some(area) = dom::el("pro-config-input") else {
            return;
        };
        if !js_trim(&dom::get_value(&area)).is_empty() {
            let ok = prompt_confirm(t("confirm_pro_template"), None).await;
            if !ok {
                return;
            }
        }
        dom::set_value(&area, &custom_config_template());
    }

    pub fn apply_custom_config() {
        let area = dom::el("pro-config-input");
        let text = match &area {
            Some(a) => dom::get_value(a),
            None => st::custom_config_text(),
        };
        let lang = crate::i18n::effective_lang();
        let env = crate::main_logic::page_validate_env();
        let (ok, error, warnings, config) = validate_custom_config_rendered(&text, &env, &lang);
        if !ok {
            let reason = error.unwrap_or_default();
            toast(
                &crate::i18n::tr_for(&lang, "toast_pro_invalid", &[("reason", &reason)]),
                "error",
            );
            return;
        }
        if let Some(a) = &area {
            dom::set_value(a, &config);
        }
        st::set_custom_config_text(&config);
        let warnings2 = warnings.clone();
        let on_done = Closure::once_into_js(move |ok_flag: JsValue| {
            if !ok_flag.is_truthy() {
                return;
            }
            if !warnings2.is_empty() {
                toast(&warnings2.join(" • "), "error");
            } else {
                toast(&t("toast_pro_applied"), "success");
            }
        });
        write_pro_config_and_reload_impl(&st::custom_config_text(), false, false, Some(on_done));
    }

    pub fn toggle_pro_mode(checkbox: &JsValue) {
        let on = dom::get_prop(checkbox, "checked").is_truthy();
        let mut adv = st::adv();
        if !adv.is_object() {
            adv = json!({});
        }
        if let Some(map) = adv.as_object_mut() {
            map.insert("proMode".into(), Value::Bool(on));
        }
        st::set_adv(&adv);
        if on {
            if let Some(area) = dom::el("pro-config-input") {
                if js_trim(&dom::get_value(&area)).is_empty() {
                    let text = st::custom_config_text();
                    let value = if text.is_empty() {
                        custom_config_template()
                    } else {
                        text
                    };
                    dom::set_value(&area, &value);
                }
            }
        }
        update_pro_mode_visibility();
        let b64 = crate::utoa_js(&to_js_json(&adv));
        let settings_file = run_paths().settings_file;
        write_cb!(
            &settings_file,
            &b64,
            move |_: JsValue, _: JsValue, _: JsValue| {
                if on {
                    toast(&t("toast_pro_on"), "success");
                } else {
                    toast(&t("toast_pro_off"), "success");
                    if st::active_config().is_some() {
                        apply_active_config_impl(false, false, None);
                    }
                }
            }
        );
    }

    // ---- status badge / updateStatusDisplay / markStatusPending -----------

    pub fn set_status_badge(text: &str, node_name: &str, is_external: bool) {
        let Some(badge) = dom::el("service-status") else {
            return;
        };
        dom::set_text(&badge, "");
        if let Some(text_el) = dom::create("span") {
            dom::set_class(&text_el, "status-text");
            dom::set_text(&text_el, text);
            dom::append(&badge, &text_el);
        }
        if !node_name.is_empty() {
            if let Some(node_el) = dom::create("span") {
                let cls = if is_external {
                    "status-node ext"
                } else {
                    "status-node"
                };
                dom::set_class(&node_el, cls);
                dom::set_text(&node_el, node_name);
                dom::append(&badge, &node_el);
            }
            dom::set_prop(&badge, "title", JsValue::from_str(node_name));
        } else {
            dom::remove_attr(&badge, "title");
        }
    }

    pub fn get_active_node_label_impl() -> String {
        let profiles = st::profiles();
        let adv = st::adv();
        let active = st::active_config();
        let ext = ext_state();
        let lang = crate::i18n::effective_lang();
        active_node_label(&profiles, &adv, active.as_deref(), &ext, &lang)
    }

    pub fn update_status_display_impl(done: Option<JsValue>) {
        let cmd = helper_cmd("status");
        let cb = Closure::once_into_js(move |status: JsValue, _stderr: JsValue, errno: JsValue| {
            let status_raw = if status.is_truthy() {
                dom::js_to_string(&status)
            } else {
                String::new()
            };
            let errno_zero = errno.as_f64() == Some(0.0);
            let ext = ext_state();
            let ext_on = truthy(ext.get("active"));
            let full_label = get_active_node_label_impl();
            let model = status_badge_model(&status_raw, errno_zero, &full_label, ext_on);
            set_status_badge(&model.text, &model.node, model.external);
            crate::external::web::render_ext_banner_impl();
            if !errno_zero {
                js_async::spawn(crate::external::web::ext_reconcile_impl());
            }
            if let Some(badge) = dom::el("service-status") {
                dom::set_class(
                    &badge,
                    &format!(
                        "status-badge {}",
                        if errno_zero { "active" } else { "inactive" }
                    ),
                );
            }
            if let Some(k) = dom::ksu() {
                if dom::has_method(&k, "syncStatus") {
                    let _ = dom::call_method(
                        &k,
                        "syncStatus",
                        &[
                            JsValue::from_bool(errno_zero),
                            JsValue::from_str(&get_active_node_label_impl()),
                        ],
                    );
                }
            }
            if errno.as_f64() == Some(2.0) {
                toast(&t("toast_xray_core_crash"), "error");
            }
            if let Some(f) = &done {
                if let Ok(func) = f.clone().dyn_into::<js_sys::Function>() {
                    let s_val = if status_raw.is_empty() {
                        "stopped".to_string()
                    } else {
                        status_raw
                    };
                    let _ = func.call2(&JsValue::UNDEFINED, &JsValue::from_str(&s_val), &errno);
                }
            }
        });
        shell::exec_shell_impl(&cmd, cb);
    }

    fn poll_status_pending(seq: u64, expect: Option<String>, tries: Rc<Cell<u32>>) {
        if seq != STATUS_PENDING_SEQ.load(Ordering::Relaxed) {
            return;
        }
        let cb = Closure::once_into_js(move |s: JsValue| {
            if seq != STATUS_PENDING_SEQ.load(Ordering::Relaxed) {
                return;
            }
            let sv = if s.is_undefined() || s.is_null() {
                String::new()
            } else {
                dom::js_to_string(&s)
            };
            if let Some(exp) = &expect {
                if sv != *exp {
                    let n = tries.get() + 1;
                    tries.set(n);
                    if n < 12 {
                        let tries3 = tries.clone();
                        let exp3 = expect.clone();
                        let cb2 = Closure::once_into_js(move || {
                            poll_status_pending(seq, exp3.clone(), tries3.clone());
                        });
                        let _ = dom::call_global("setTimeout", &[cb2, JsValue::from_f64(1000.0)]);
                    }
                }
            }
        });
        update_status_display_impl(Some(cb));
    }

    pub fn mark_status_pending_with(expect: Option<String>) {
        let Some(badge) = dom::el("service-status") else {
            return;
        };
        set_status_badge(&t("status_loading"), "", false);
        dom::set_class(&badge, "status-badge active");
        let seq = STATUS_PENDING_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
        let tries = Rc::new(Cell::new(0u32));
        let exp = expect;
        let tries2 = tries;
        let cb = Closure::once_into_js(move || {
            poll_status_pending(seq, exp.clone(), tries2.clone());
        });
        let _ = dom::call_global("setTimeout", &[cb, JsValue::from_f64(1200.0)]);
    }

    // ---- selectNode / direct / categories / delete ------------------------

    pub async fn select_node_impl(category: String, id: String) -> bool {
        let profiles = st::profiles();
        let Some(node) = find_node(&profiles, &category, &id).cloned() else {
            return false;
        };
        let raw_uri = node_raw_uri(&node);
        if let Err(err) = resolve_xray_config_checked_impl(&raw_uri) {
            let lang = crate::i18n::effective_lang();
            toast(
                &crate::i18n::tr_for(&lang, "toast_config_invalid", &[("reason", &err)]),
                "error",
            );
            return false;
        }
        let node_name = node_display_name(&node, &id);
        let lang = crate::i18n::effective_lang();
        let (message, ok_text) = connect_confirm_plan(&raw_uri, &node_name, &lang);
        let confirmed = prompt_confirm(message, ok_text).await;
        if !confirmed {
            return false;
        }
        st::set_active_config(Some(&format!("{category}:{id}")));
        save_active_config();
        crate::dashboard::web::render_profiles_impl();
        if ext_active() {
            st::call_or("extRefreshBase", &[], || {});
            toast(&t("ext_select_deferred"), "info");
            return true;
        }
        apply_active_config_impl(false, false, None);
        true
    }

    pub async fn select_direct_node_impl() {
        if st::active_config().is_none() {
            return;
        }
        let confirmed = prompt_confirm(t("confirm_connect_direct"), None).await;
        if !confirmed {
            return;
        }
        st::set_active_config(None);
        save_active_config();
        crate::dashboard::web::render_profiles_impl();
        apply_active_config_impl(false, false, None);
    }

    pub async fn remove_category_impl(category: String) {
        let profiles = st::profiles();
        let count = profiles
            .get(&category)
            .and_then(|c| c.get("nodes"))
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0);
        let msg = crate::i18n::tr(
            "confirm_delete_category",
            &[("name", &category), ("count", &count.to_string())],
        );
        if !prompt_confirm(msg, None).await {
            return;
        }
        let mut profiles = st::profiles();
        let mut active = st::active_config();
        let cleared = remove_category_state(&mut profiles, &mut active, &category);
        st::set_profiles(&profiles);
        refresh_if_policy_groups_used();
        if cleared {
            st::set_active_config(None);
            save_active_config();
        }
        save_profiles();
        crate::dashboard::web::render_profiles_impl();
    }

    pub async fn delete_node_impl(event: &JsValue, category: String, id: String) {
        stop_propagation(event);
        shell::close_all_menus();
        let profiles = st::profiles();
        if !truthy(profiles.get(&category)) {
            return;
        }
        let Some(node) = find_node(&profiles, &category, &id).cloned() else {
            return;
        };
        let remark = routing_ui::node_remark(&node);
        let msg = crate::i18n::tr("confirm_delete_node", &[("name", &remark)]);
        if !prompt_confirm(msg, None).await {
            return;
        }
        let mut profiles = st::profiles();
        if !truthy(profiles.get(&category)) {
            return;
        }
        let mut active = st::active_config();
        let Some(out) = delete_node_state(&mut profiles, &mut active, &category, &id) else {
            return;
        };
        let _ = out;
        st::set_profiles(&profiles);
        refresh_if_policy_groups_used();
        if out.active_cleared {
            st::set_active_config(None);
            save_active_config();
        }
        save_profiles();
        crate::dashboard::web::render_profiles_impl();
    }

    pub fn deduplicate_category(category: &str) {
        let mut profiles = st::profiles();
        let mut active = st::active_config();
        let Some(out) = dedup_category_state(&mut profiles, &mut active, category) else {
            return;
        };
        st::set_profiles(&profiles);
        if out.active_cleared {
            st::set_active_config(None);
            save_active_config();
        }
        save_profiles();
        crate::dashboard::web::render_profiles_impl();
        let lang = crate::i18n::effective_lang();
        let msg = crate::i18n::tr_for(
            &lang,
            "toast_dedup_done",
            &[
                ("removed", &out.removed.to_string()),
                ("total", &out.total.to_string()),
            ],
        );
        toast(&msg, if out.removed > 0 { "success" } else { "info" });
    }

    pub fn refresh_if_policy_groups_used() {
        let profiles = st::profiles();
        if routing_ui::all_policy_groups(&profiles).is_empty() {
            return;
        }
        let adv = st::adv();
        let active = st::active_config();
        if routing_ui::active_is_group(&profiles, active.as_deref())
            || !routing_ui::enabled_group_rule_ids(&adv).is_empty()
        {
            apply_active_config_impl(false, false, None);
        }
    }

    pub fn open_add_category_modal() {
        if let Some(input) = dom::el("add-category-name") {
            dom::set_value(&input, "");
        }
        if let Some(modal) = dom::el("add-category-modal") {
            dom::set_style(&modal, "display", "block");
        }
        let cb = Closure::once_into_js(|| {
            if let Some(input) = dom::el("add-category-name") {
                dom::focus(&input);
            }
        });
        let _ = dom::call_global("setTimeout", &[cb, JsValue::from_f64(50.0)]);
    }

    pub fn close_add_category_modal() {
        if let Some(modal) = dom::el("add-category-modal") {
            dom::set_style(&modal, "display", "none");
        }
    }

    pub fn save_new_category() {
        let name = dom::el("add-category-name")
            .map(|e| js_trim(&dom::get_value(&e)).to_string())
            .unwrap_or_default();
        if !mv2r_core::webui_misc::valid_category_name(&name) {
            toast(&t("toast_category_bad_name"), "error");
            return;
        }
        let mut profiles = st::profiles();
        if !profiles.is_object() {
            profiles = json!({});
        }
        if truthy(profiles.get(&name)) {
            toast(&t("toast_category_exists"), "error");
            return;
        }
        if let Some(map) = profiles.as_object_mut() {
            map.insert(
                name.clone(),
                json!({ "url": null, "nodes": [], "custom": true }),
            );
        }
        st::set_profiles(&profiles);
        let mut expanded = st::expanded();
        st::expanded_set(&mut expanded, &name, true);
        st::set_expanded(&expanded);
        save_profiles();
        close_add_category_modal();
        crate::dashboard::web::render_profiles_impl();
        let msg = crate::i18n::tr("toast_category_created", &[("name", &name)]);
        toast(&msg, "success");
    }

    // ---- subscriptions / import -------------------------------------------

    fn gen_cb_id() -> String {
        let now = js_sys::Date::now() as u64;
        let mut x = js_sys::Math::random();
        let mut suffix = String::new();
        for _ in 0..5 {
            x *= 36.0;
            let d = x.floor() as u32;
            suffix.push(b"0123456789abcdefghijklmnopqrstuvwxyz"[(d % 36) as usize] as char);
            x -= d as f64;
        }
        format!("cb_{now}_{suffix}")
    }

    /// `_bridgeHttp(fn, opts)`: resolves with the `{ok, status, body, path,
    /// finalUrl, userinfo, ttfbMs, totalMs, size, error}` contract.
    pub fn bridge_http(fn_name: &str, opts: JsValue) -> js_sys::Promise {
        let fn_name = fn_name.to_string();
        js_sys::Promise::new(&mut |resolve, _reject| {
            let fail = {
                let resolve = resolve.clone();
                let fn_name = fn_name.clone();
                move |error: String| {
                    let out = json!({
                        "ok": false, "status": 0, "body": "", "path": "",
                        "finalUrl": "", "ttfbMs": null, "totalMs": null, "size": 0,
                        "error": error
                    });
                    let _ = resolve.call1(&JsValue::UNDEFINED, &crate::to_js(out));
                    let _ = &fn_name;
                }
            };
            let Some(k) = dom::ksu() else {
                fail("HTTP bridge not available".to_string());
                return;
            };
            if !dom::has_method(&k, fn_name.as_str()) {
                fail("HTTP bridge not available".to_string());
                return;
            }
            let cb_id = gen_cb_id();
            let cb_id_c = cb_id.clone();
            let fn_name_c = fn_name.clone();
            let resolve_c = resolve.clone();
            let cb = Closure::once_into_js(
                move |code: JsValue, body: JsValue, meta_json: JsValue| {
                    st::delete_global_callback(&cb_id_c);
                    let meta_text = if meta_json.is_truthy() {
                        dom::js_to_string(&meta_json)
                    } else {
                        "{}".to_string()
                    };
                    let meta = serde_json::from_str::<Value>(&meta_text)
                        .ok()
                        .filter(Value::is_object)
                        .unwrap_or_else(|| json!({}));
                    let ok =
                        code.as_f64() == Some(0.0) && meta.get("ok") != Some(&Value::Bool(false));
                    let body_str = if body.is_truthy() {
                        dom::js_to_string(&body)
                    } else {
                        String::new()
                    };
                    let status = meta
                        .get("status")
                        .filter(|v| truthy(Some(v)))
                        .cloned()
                        .unwrap_or_else(|| json!(0));
                    let str_field = |key: &str| -> Value {
                        meta.get(key)
                            .filter(|v| truthy(Some(v)))
                            .cloned()
                            .unwrap_or_else(|| json!(""))
                    };
                    let num_field = |key: &str| -> Value {
                        match meta.get(key) {
                            Some(v) if v.is_number() => v.clone(),
                            _ => Value::Null,
                        }
                    };
                    let size = meta
                        .get("size")
                        .filter(|v| truthy(Some(v)))
                        .cloned()
                        .unwrap_or_else(|| json!(0));
                    let error = if ok {
                        json!("")
                    } else {
                        meta.get("error")
                            .filter(|v| truthy(Some(v)))
                            .cloned()
                            .unwrap_or_else(|| json!("request failed"))
                    };
                    let out = json!({
                        "ok": ok,
                        "status": status,
                        "body": if fn_name_c == "httpDownload" { String::new() } else { body_str.clone() },
                        "path": if fn_name_c == "httpDownload" && ok { body_str } else { String::new() },
                        "finalUrl": str_field("finalUrl"),
                        "userinfo": str_field("userinfo"),
                        "ttfbMs": num_field("ttfbMs"),
                        "totalMs": num_field("totalMs"),
                        "size": size,
                        "error": error
                    });
                    let _ = resolve_c.call1(&JsValue::UNDEFINED, &crate::to_js(out));
                },
            );
            st::set_global_callback(&cb_id, &cb);
            let opts_json = if !opts.is_truthy() {
                "{}".to_string()
            } else {
                js_sys::JSON::stringify(&opts)
                    .ok()
                    .and_then(|s| s.as_string())
                    .unwrap_or_else(|| "{}".to_string())
            };
            if dom::call_method_result(
                &k,
                &fn_name,
                &[JsValue::from_str(&opts_json), JsValue::from_str(&cb_id)],
            )
            .is_err()
            {
                st::delete_global_callback(&cb_id);
                fail("request failed".to_string());
            }
        })
    }

    pub async fn http_request_value(opts: Value) -> Value {
        let promise = bridge_http("httpRequest", crate::to_js(opts));
        match js_async::JsFuture::new(promise).await {
            Ok(v) => crate::from_js(v).unwrap_or_else(|| json!({})),
            Err(_) => json!({}),
        }
    }

    async fn socks_if_running() -> String {
        let status = js_async::exec_shell_async(&helper_cmd("status")).await;
        if status == "running" {
            let (addr, port) = st::socks_endpoint();
            format!("{addr}:{port}")
        } else {
            String::new()
        }
    }

    pub(crate) fn write_settings_b64(b64: &str) {
        let paths = run_paths();
        shell::write_file_b64_global(&paths.settings_file, b64, JsValue::UNDEFINED);
    }

    pub(crate) fn free_subscription_name_pub(host: &str) -> String {
        let profiles = st::profiles();
        let fetching = sub_fetching_names();
        free_subscription_name(host, &profiles, &fetching)
    }

    pub(crate) fn end_sub_fetch(category: &str, render: bool) {
        sub_fetching()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(c, _)| c != category);
        if render {
            crate::dashboard::web::render_profiles_impl();
        }
    }

    /// `_importSubscriptionUrl(url)`: validates the link, dedupes against
    /// in-flight fetches and existing subscriptions (refreshing after a
    /// confirm), otherwise starts a fetch under a free display name.
    pub fn import_subscription_url_impl(url: &str) -> bool {
        let Some(link) = url::Url::parse(url).ok() else {
            toast(&t("toast_invalid_sub"), "error");
            return false;
        };
        let href = link.as_str().to_string();
        for pending in sub_fetching_urls() {
            if same_link(Some(&pending), &href) {
                return true;
            }
        }
        let profiles = st::profiles();
        let existing = profiles.as_object().and_then(|m| {
            js_ordered_keys(m).into_iter().find_map(|c| {
                let u = profiles
                    .get(c.as_str())
                    .and_then(|cat| cat.get("url"))
                    .filter(|v| truthy(Some(v)))
                    .map(js_to_string)
                    .unwrap_or_default();
                if !u.is_empty() && same_link(Some(&u), &href) {
                    Some(c.clone())
                } else {
                    None
                }
            })
        });
        if let Some(existing) = existing {
            let msg = crate::i18n::tr("confirm_refresh_sub", &[("name", &existing)]);
            let opts = js_sys::Object::new();
            dom::set_prop(&opts, "okText", JsValue::from_str(&t("menu_reload")));
            js_async::spawn(async move {
                let p = shell::show_confirm(JsValue::from_str(&msg), opts.into());
                let ok = js_async::JsFuture::new(p)
                    .await
                    .map(|v| v.is_truthy())
                    .unwrap_or(false);
                if ok {
                    let current = st::profiles();
                    let cur_url = current
                        .get(&existing)
                        .and_then(|c| c.get("url"))
                        .filter(|v| truthy(Some(v)))
                        .map(js_to_string);
                    if same_link(cur_url.as_deref(), &href) {
                        reload_category(&existing);
                    }
                }
            });
        } else {
            let host = crate::state_flow::url_hostname(link.as_str()).unwrap_or_default();
            let name = free_subscription_name_pub(&host);
            start_fetch_subscription(name, url.to_string(), false);
        }
        true
    }

    fn begin_sub_fetch(category: &str, url: &str) -> Option<(Option<Value>, Option<Value>)> {
        let profiles = st::profiles();
        let original = profiles.get(category).cloned().filter(|v| truthy(Some(v)));
        let original_url = original.as_ref().and_then(|c| c.get("url")).cloned();
        {
            let mut list = sub_fetching().lock().unwrap_or_else(|e| e.into_inner());
            if list.iter().any(|(c, _)| c == category) {
                return None;
            }
            list.push((category.to_string(), url.to_string()));
        }
        crate::dashboard::web::render_profiles_impl();
        Some((original, original_url))
    }

    pub(crate) fn start_fetch_subscription(category: String, url: String, is_reload: bool) {
        let Some((original, original_url)) = begin_sub_fetch(&category, &url) else {
            return;
        };
        js_async::spawn(async move {
            fetch_subscription_tail(category, url, is_reload, original, original_url).await;
        });
    }

    pub async fn fetch_subscription_impl(category: String, url: String, is_reload: bool) {
        let Some((original, original_url)) = begin_sub_fetch(&category, &url) else {
            return;
        };
        fetch_subscription_tail(category, url, is_reload, original, original_url).await;
    }

    async fn fetch_subscription_tail(
        category: String,
        url: String,
        is_reload: bool,
        original: Option<Value>,
        original_url: Option<Value>,
    ) {
        let socks = socks_if_running().await;
        let allow_insecure = original
            .as_ref()
            .and_then(|c| c.get("insecure"))
            .map(|v| v == &Value::Bool(true))
            .unwrap_or(false);
        if allow_insecure {
            toast(&t("toast_sub_insecure_warn"), "info");
        }
        let ua = original
            .as_ref()
            .and_then(|c| c.get("useragent"))
            .filter(|v| truthy(Some(v)))
            .map(js_to_string)
            .unwrap_or_default();
        let ua_trim = js_trim(&ua);
        let user_agent = if ua_trim.is_empty() {
            mv2r_core::settings::DEFAULT_SUB_USERAGENT.to_string()
        } else {
            ua_trim.to_string()
        };
        let opts = json!({
            "url": url,
            "socks": socks,
            "headers": { "User-Agent": user_agent },
            "schemes": "http,https",
            "maxRedirects": 3,
            "timeoutMs": 15000,
            "maxBytes": 16 * 1024 * 1024,
            "allowInsecureTls": allow_insecure
        });
        let r = http_request_value(opts).await;
        let ok = r.get("ok").map(|v| truthy(Some(v))).unwrap_or(false);
        let res_body = if ok {
            r.get("body").map(js_to_string).unwrap_or_default()
        } else {
            String::new()
        };
        let stderr = r
            .get("error")
            .filter(|v| truthy(Some(v)))
            .map(js_to_string)
            .unwrap_or_default();
        let errno = if ok { 0 } else { 1 };
        if res_body.is_empty() || js_trim(&res_body).is_empty() {
            end_sub_fetch(&category, true);
            let why = stderr
                .split('\n')
                .filter(|l| !l.is_empty())
                .next_back()
                .map(str::to_string)
                .unwrap_or_else(|| {
                    if errno != 0 {
                        format!("exit {errno}")
                    } else {
                        String::new()
                    }
                });
            let msg = if why.is_empty() {
                t("toast_fetch_failed")
            } else {
                format!("{} — {}", t("toast_fetch_failed"), why)
            };
            toast(&msg, "error");
            return;
        }

        let mut parsed_content = js_trim(&res_body).to_string();
        let clean: String = parsed_content
            .chars()
            .filter(|c| !is_js_whitespace(*c))
            .collect();
        if b64ish_re().is_match(&clean) {
            if let Some(decoded) = mv2r_core::util::try_decode_base64(&clean) {
                if decoded.contains("://") {
                    parsed_content = decoded;
                }
            }
        }

        end_sub_fetch(&category, false);
        let mut category = category;
        if original.is_some() {
            // The user can rename, replace or delete a category while the request is in flight.
            let current = st::profiles();
            let cur = current.get(&category).filter(|v| truthy(Some(v))).cloned();
            let cur_url = cur.as_ref().and_then(|c| c.get("url")).cloned();
            if cur.is_none() || cur_url != original_url {
                crate::dashboard::web::render_profiles_impl();
                return;
            }
        } else {
            let current = st::profiles();
            if current
                .get(&category)
                .map(|v| truthy(Some(v)))
                .unwrap_or(false)
            {
                category = free_subscription_name_pub(&category);
            }
        }
        {
            let mut expanded = st::expanded();
            st::expanded_set(&mut expanded, &category, true);
            st::set_expanded(&expanded);
        }
        let uris = core_profiles::extract_uris_from_text(&parsed_content);
        if !parse_and_append_nodes_impl(&category, &uris, Some(&url), is_reload, false) {
            let mut expanded = st::expanded();
            st::expanded_set(&mut expanded, &category, false);
            st::set_expanded(&expanded);
            crate::dashboard::web::render_profiles_impl();
        }
        let mut profiles = st::profiles();
        if truthy(profiles.get(&category)) {
            let userinfo_val = r.get("userinfo").cloned().unwrap_or(Value::Null);
            let usage = core_profiles::parse_sub_userinfo(Some(&userinfo_val));
            if let Some(cat) = profiles.get_mut(&category).and_then(Value::as_object_mut) {
                match usage {
                    Some(u) => {
                        cat.insert("usage".to_string(), u.to_json());
                    }
                    None => {
                        cat.shift_remove("usage");
                    }
                }
            }
            st::set_profiles(&profiles);
            save_profiles();
            crate::dashboard::web::render_profiles_impl();
        }
    }

    pub fn reload_category(category: &str) {
        let profiles = st::profiles();
        let cat = profiles.get(category);
        let url = cat
            .and_then(|c| c.get("url"))
            .filter(|v| truthy(Some(v)))
            .map(js_to_string);
        let Some(url) = url else {
            toast(&t("toast_no_sub_url"), "info");
            return;
        };
        start_fetch_subscription(category.to_string(), url, true);
    }

    pub fn parse_and_append_nodes_impl(
        category: &str,
        xray_configs: &[String],
        url: Option<&str>,
        is_reload: bool,
        silent: bool,
    ) -> bool {
        if xray_configs.is_empty() {
            if !silent {
                toast(&t("toast_no_configs_extracted"), "error");
            }
            return false;
        }
        let mut profiles = st::profiles();
        let previous: Option<Vec<Value>> = if is_reload && !silent {
            profiles
                .get(category)
                .and_then(|c| c.get("nodes"))
                .and_then(Value::as_array)
                .cloned()
        } else {
            None
        };
        let mut active = st::active_config();
        let res = core_profiles::parse_and_append_nodes(
            &mut profiles,
            &mut active,
            category,
            xray_configs,
            url,
            is_reload,
        );
        if !res.ok {
            if !silent {
                toast(&t("toast_no_configs_extracted"), "error");
            }
            return false;
        }
        let total_nodes = profiles
            .get(category)
            .and_then(|c| c.get("nodes"))
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0);
        st::set_profiles(&profiles);
        if is_reload {
            if !silent {
                let msg = crate::i18n::tr(
                    "toast_reload_success",
                    &[("count", &total_nodes.to_string()), ("cat", category)],
                );
                toast(&msg, "success");
            }
            if res.active_cleared {
                st::set_active_config(None);
                save_active_config();
            }
        } else if !silent {
            if res.imported == 0 {
                toast(&t("toast_no_new_configs"), "info");
            } else {
                let msg = crate::i18n::tr(
                    "toast_imported_count",
                    &[("count", &res.imported.to_string()), ("cat", category)],
                );
                toast(&msg, "info");
            }
        }
        if !silent {
            let mut route_changes = routing_ui::SyncRouteNodesResult::default();
            let mut route_adv: Option<Value> = None;
            if let Some(prev) = &previous {
                if let Some(cat) = profiles.get(category) {
                    let mut adv = st::adv();
                    route_changes =
                        routing_ui::sync_route_nodes(&mut adv, cat, &Value::Array(prev.clone()));
                    if route_changes.changed {
                        st::set_adv(&adv);
                        route_adv = Some(adv);
                    }
                }
            }
            save_profiles();
            crate::dashboard::web::render_profiles_impl();
            refresh_if_policy_groups_used();
            if let Some(adv) = route_adv {
                let b64 = crate::utoa_js(&to_js_json(&adv));
                let paths = run_paths();
                shell::write_file_b64_global(&paths.settings_file, &b64, JsValue::UNDEFINED);
            }
            if route_changes.missing {
                toast(&t("toast_route_node_invalid"), "error");
            } else if route_changes.changed {
                toast(&t("toast_route_node_updated"), "info");
            }
            auto_fetch_flags(category);
        }
        true
    }

    fn auto_fetch_flags(category: &str) {
        st::call_or("autoFetchFlags", &[JsValue::from_str(category)], || {});
        if !st::has_global_fn("autoFetchFlags") {
            // Flag lookup needs the probe pipeline (still JS); nothing else to do.
        }
    }

    pub fn process_import() {
        let Some(input_el) = dom::el("import-input") else {
            return;
        };
        let input = js_trim(&dom::get_value(&input_el)).to_string();
        if input.is_empty() {
            toast(&t("toast_empty_import"), "error");
            return;
        }
        if input.starts_with("http://") || input.starts_with("https://") {
            if !import_subscription_url_impl(&input) {
                return;
            }
        } else {
            let uris = core_profiles::extract_uris_from_text(&input);
            parse_and_append_nodes_impl("Manual", &uris, None, false, false);
        }
        dom::set_value(&input_el, "");
    }

    pub fn import_from_text_impl(raw: &str) -> usize {
        let text = js_trim(raw).to_string();
        if text.is_empty() {
            toast(&t("toast_clipboard_empty"), "error");
            return 0;
        }
        if http_full_url_re().is_match(&text) {
            import_subscription_url_impl(&text);
            return 0;
        }
        let mut uris = core_profiles::extract_uris_from_text(&text);
        if uris.is_empty() {
            if let Some(more) = decode_compact_uris(&text) {
                uris = more;
            }
        }
        if uris.is_empty() {
            toast(&t("toast_no_configs_extracted"), "error");
            return 0;
        }
        let count = uris.len();
        parse_and_append_nodes_impl("Manual", &uris, None, false, false);
        count
    }

    pub async fn import_from_clipboard_impl() {
        let nav = dom::global_prop("navigator");
        let clip = dom::get_prop(&nav, "clipboard");
        let res = match dom::call_method(&clip, "readText", &[]) {
            Some(v) => js_async::await_value(v).await,
            None => Err(JsValue::from_str("no clipboard")),
        };
        match res {
            Ok(v) => {
                let text = if v.is_undefined() || v.is_null() {
                    String::new()
                } else {
                    dom::js_to_string(&v)
                };
                if text.is_empty() || js_trim(&text).is_empty() {
                    toast(&t("toast_clipboard_empty"), "error");
                    return;
                }
                let count = import_from_text_impl(&text);
                if count > 0 {
                    let msg = crate::i18n::tr(
                        "toast_clipboard_imported",
                        &[("count", &count.to_string())],
                    );
                    toast(&msg, "success");
                }
            }
            Err(_) => toast(&t("toast_clipboard_empty"), "error"),
        }
    }

    pub fn import_from_file() {
        if let Some(input) = dom::el("import-file-input") {
            let _ = dom::call_method(&input, "click", &[]);
        }
    }

    pub fn handle_file_import(event: JsValue) {
        let target = dom::get_prop(&event, "target");
        let files = dom::get_prop(&target, "files");
        let file = dom::get_prop(&files, "0");
        if !file.is_truthy() {
            return;
        }
        let ctor = dom::global_prop("FileReader");
        let Ok(ctor) = ctor.dyn_into::<js_sys::Function>() else {
            return;
        };
        let Ok(reader) = js_sys::Reflect::construct(&ctor, &js_sys::Array::new()) else {
            return;
        };
        let onload = Closure::once_into_js(move |e: JsValue| {
            let t = dom::get_prop(&e, "target");
            let result = dom::get_prop(&t, "result");
            let text = if result.is_undefined() || result.is_null() {
                String::new()
            } else {
                dom::js_to_string(&result)
            };
            import_from_text_impl(&text);
        });
        dom::set_prop(&reader, "onload", onload);
        let _ = dom::call_method(&reader, "readAsText", &[file]);
        dom::set_prop(&target, "value", JsValue::from_str(""));
    }

    // ---- toggleService ----------------------------------------------------

    pub async fn toggle_service_impl(action: String) {
        if action == "stop" && ext_active() {
            js_async::spawn(crate::external::web::end_external_session_impl());
            return;
        }
        if action == "start" || action == "restart" {
            let adv = st::adv();
            if truthy(adv.get("proMode")) {
                let lang = crate::i18n::effective_lang();
                let env = crate::main_logic::page_validate_env();
                let text = st::custom_config_text();
                let (ok, error, _warnings, _config) =
                    validate_custom_config_rendered(&text, &env, &lang);
                if !ok {
                    let reason = error.unwrap_or_default();
                    toast(
                        &crate::i18n::tr_for(&lang, "toast_pro_invalid", &[("reason", &reason)]),
                        "error",
                    );
                    return;
                }
            }
            shell::show_loading(JsValue::from_str(&t("toast_reload_xray")));
            let cmd = helper_cmd("reapply");
            let cb = Closure::once_into_js(move || {
                let on_done = Closure::once_into_js(move |ok: JsValue| {
                    if ok.is_truthy() {
                        mark_status_pending_with(Some("running".to_string()));
                    }
                });
                apply_active_config_impl(true, false, Some(on_done));
            });
            shell::exec_shell_impl(&cmd, cb);
            shell::hide_loading();
            return;
        }
        if !PROXY_CONTROL_ACTIONS.contains(&action.as_str()) {
            return;
        }
        let expect = match action.as_str() {
            "stop" => Some("stopped".to_string()),
            "reload" => Some("running".to_string()),
            _ => None,
        };
        let cmd = helper_cmd(&action);
        let cb = Closure::once_into_js(move || {
            mark_status_pending_with(expect.clone());
        });
        shell::exec_shell_impl(&cmd, cb);
    }

    fn stop_propagation(evt: &JsValue) {
        if let Ok(f) = dom::get_prop(evt, "stopPropagation").dyn_into::<js_sys::Function>() {
            let _ = f.call0(evt);
        }
    }

    // ---- settings forms ---------------------------------------------------

    const SETTINGS_CHECK_IDS: [&str; 19] = [
        "set-exposesocks",
        "set-exposesocks-auth",
        "set-sniffing",
        "set-routeonly",
        "set-dnsviaproxy",
        "set-hijackdns",
        "set-dns-disablecache",
        "set-dns-servestale",
        "set-dns-disablefallback",
        "set-dns-disablefallbackifmatch",
        "set-dns-parallel",
        "set-dns-systemhosts",
        "set-dns-sysresolve",
        "set-localdns",
        "set-fakedns-local",
        "set-mux",
        "set-auto-spoof",
        "set-fragment",
        "set-tcpfastopen",
    ];

    const SETTINGS_VALUE_IDS: [&str; 13] = [
        "set-exposesocks-port",
        "set-exposesocks-user",
        "set-exposesocks-pass",
        "set-loglevel",
        "set-query-strategy",
        "set-dns-servettl",
        "set-mux-connections",
        "set-fragment-packets",
        "set-fragment-length",
        "set-fragment-interval",
        "set-fragment-maxsplit",
        "set-mtu",
        "set-dns-preset",
    ];

    fn collect_settings_form() -> Value {
        let mut form = Map::new();
        for id in SETTINGS_CHECK_IDS.iter().chain(SETTINGS_VALUE_IDS.iter()) {
            let mut entry = Map::new();
            let mut value = String::new();
            let mut checked = false;
            if let Some(el) = dom::el(id) {
                value = dom::get_value(&el);
                checked = dom::get_prop(&el, "checked").is_truthy();
            }
            entry.insert("value".into(), Value::String(value));
            entry.insert("checked".into(), Value::Bool(checked));
            form.insert((*id).to_string(), Value::Object(entry));
        }
        Value::Object(form)
    }

    pub fn save_advanced_settings_form(is_lang_only: bool) -> bool {
        let adv = st::adv();
        let form = collect_settings_form();
        let res = apply_advanced_settings_form(&adv, &form, is_lang_only);
        if !res.ok {
            if let Some(key) = res.error {
                toast(&t(key), "error");
            }
            return false;
        }
        st::set_adv(&res.adv);
        let b64 = crate::utoa_js(&to_js_json(&res.adv));
        let settings_file = run_paths().settings_file;
        write_cb!(
            &settings_file,
            &b64,
            move |_: JsValue, _: JsValue, _: JsValue| {
                if is_lang_only {
                    return;
                }
                toast(&t("toast_settings_saved"), "success");
                apply_active_config_impl(false, false, None);
            }
        );
        if !is_lang_only {
            shell::mark_tab_clean_impl("tab-settings");
        }
        true
    }

    pub fn read_expose_socks_form_impl() -> bool {
        let form = collect_settings_form();
        let on = form_checked(&form, "set-exposesocks");
        let auth = form_checked(&form, "set-exposesocks-auth");
        let port_raw = js_trim(&form_value(&form, "set-exposesocks-port")).to_string();
        let port_num = parse_js_number(&port_raw).unwrap_or(f64::NAN);
        let user = js_trim(&form_value(&form, "set-exposesocks-user")).to_string();
        let pass = form_value(&form, "set-exposesocks-pass");
        if on {
            let all_digits = !port_raw.is_empty() && port_raw.chars().all(|c| c.is_ascii_digit());
            if !all_digits || !(1024.0..=65535.0).contains(&port_num) {
                toast(&t("toast_exposesocks_port_invalid"), "error");
                return false;
            }
            if auth && (user.is_empty() || pass.is_empty()) {
                toast(&t("toast_exposesocks_auth_empty"), "error");
                return false;
            }
        }
        let mut adv = st::adv();
        if !adv.is_object() {
            adv = json!({});
        }
        let sanitized =
            mv2r_core::webui_misc::sanitize_expose_socks_port(Some(&Value::String(port_raw)));
        if let Some(map) = adv.as_object_mut() {
            map.insert("exposeSocks".into(), Value::Bool(on));
            map.insert("exposeSocksPort".into(), sanitized);
            map.insert("exposeSocksAuth".into(), Value::Bool(auth));
            map.insert("exposeSocksUser".into(), Value::String(user));
            map.insert("exposeSocksPass".into(), Value::String(pass));
        }
        st::set_adv(&adv);
        true
    }

    pub fn toggle_sub_setting_field(trigger_id: &str, sub_panel_id: &str) {
        let checked = dom::el(trigger_id)
            .map(|el| dom::get_prop(&el, "checked").is_truthy())
            .unwrap_or(false);
        if let Some(panel) = dom::el(sub_panel_id) {
            dom::set_style(&panel, "display", if checked { "block" } else { "none" });
        }
    }

    pub fn update_dns_summary() {
        let Some(el) = dom::el("dns-servers-summary") else {
            return;
        };
        let adv = st::adv();
        let mut s = if adv.is_object() {
            adv.clone()
        } else {
            json!({})
        };
        if let Some(select) = dom::el("set-dns-preset") {
            if let Some(map) = s.as_object_mut() {
                map.insert("dnsPreset".into(), Value::String(dom::get_value(&select)));
            }
        }
        let applied = mv2r_core::dns::apply_dns_preset(&s);
        let count = |key: &str| -> String {
            let v = match applied.get(key) {
                Some(Value::String(s)) => s.clone(),
                Some(v) if truthy(Some(v)) => js_to_string(v),
                _ => String::new(),
            };
            settings_migrate::parse_dns_entries(Some(&Value::String(v)))
                .len()
                .to_string()
        };
        let auto = dom::el("set-dns-preset")
            .map(|e| dom::get_value(&e) == "auto")
            .unwrap_or(false);
        let mut msg = String::new();
        if auto {
            let resolved = mv2r_core::dns::resolve_dns_preset_name("auto", None);
            msg.push_str(&crate::i18n::tr(&format!("dns_preset_{resolved}"), &[]));
            msg.push_str(" \u{00b7} ");
        }
        msg.push_str(&crate::i18n::tr(
            "dns_summary",
            &[
                ("direct", &count("directDns")),
                ("domains", &count("directDnsDomains")),
                ("proxy", &count("foreignDns")),
                ("outbound", &count("dnsOutboundDomain")),
            ],
        ));
        dom::set_text(&el, &msg);
    }

    /// `syncDnsPreset()`: Configure is for Custom only; updates the summary.
    pub fn sync_dns_preset() {
        let custom = dom::el("set-dns-preset")
            .map(|e| dom::get_value(&e) == "custom")
            .unwrap_or(false);
        if let Some(btn) = dom::el("btn-dns-configure") {
            dom::set_style(&btn, "display", if custom { "" } else { "none" });
        }
        update_dns_summary();
    }

    pub fn update_dns_group_visibility() {
        let checked = |id: &str| -> bool {
            dom::el(id)
                .map(|e| dom::get_prop(&e, "checked").is_truthy())
                .unwrap_or(false)
        };
        let local_dns = checked("set-localdns");
        let hijack = checked("set-hijackdns");
        let via_proxy = checked("set-dnsviaproxy");
        if let Some(warn) = dom::el("dns-leak-warning") {
            dom::set_style(
                &warn,
                "display",
                if local_dns && (!hijack || !via_proxy) {
                    ""
                } else {
                    "none"
                },
            );
        }
        if let Some(sub) = dom::el("dns-sub-fields") {
            dom::set_style(&sub, "display", if local_dns { "" } else { "none" });
        }
        let fake_row = dom::el("dns-row-fakedns-local");
        let fake_hint = dom::el("fakedns-hijack-hint");
        let fake_cb = dom::el("set-fakedns-local");
        if local_dns && hijack {
            if let Some(row) = &fake_row {
                let _ = row.class_list().remove_1("setting-row-disabled");
            }
            if let Some(cb) = &fake_cb {
                dom::set_bool_prop(cb, "disabled", false);
            }
            if let Some(h) = &fake_hint {
                dom::set_style(h, "display", "none");
            }
        } else {
            if let Some(row) = &fake_row {
                let _ = row.class_list().add_1("setting-row-disabled");
            }
            if let Some(cb) = &fake_cb {
                dom::set_bool_prop(cb, "disabled", true);
            }
            if let Some(h) = &fake_hint {
                if local_dns && !hijack {
                    dom::set_style(h, "display", "");
                } else {
                    dom::set_style(h, "display", "none");
                }
            }
        }
    }

    pub fn sync_dns_engine_options() {
        let on = |id: &str| -> bool {
            dom::el(id)
                .map(|e| dom::get_prop(&e, "checked").is_truthy())
                .unwrap_or(false)
        };
        let set_disabled = |row_id: &str, input_id: &str, disabled: bool| {
            if let Some(row) = dom::el(row_id) {
                dom::toggle_class(&row, "setting-row-disabled", disabled);
            }
            if let Some(inp) = dom::el(input_id) {
                dom::set_bool_prop(&inp, "disabled", disabled);
            }
        };
        let no_cache = on("set-dns-disablecache");
        let no_stale = no_cache || !on("set-dns-servestale");
        set_disabled("row-dns-servestale", "set-dns-servestale", no_cache);
        set_disabled("row-dns-servettl", "set-dns-servettl", no_stale);
        set_disabled(
            "row-dns-disablefallbackifmatch",
            "set-dns-disablefallbackifmatch",
            on("set-dns-disablefallback"),
        );
    }

    pub fn sync_query_strategy_hint() {
        let Some(select) = dom::el("set-query-strategy") else {
            return;
        };
        let Some(hint) = dom::el("query-strategy-hint") else {
            return;
        };
        let value = dom::get_value(&select);
        let key = match value.as_str() {
            "UseIP" => "hint_qs_useip",
            "UseIPv6" => "hint_qs_useipv6",
            "UseSystem" => "hint_qs_usesystem",
            _ => "hint_qs_useipv4",
        };
        dom::set_attr(&hint, "data-i18n", key);
        dom::set_inner_html(&hint, &t(key));
    }

    pub fn update_expose_socks_visibility() {
        let on = dom::el("set-exposesocks")
            .map(|e| dom::get_prop(&e, "checked").is_truthy())
            .unwrap_or(false);
        let auth = dom::el("set-exposesocks-auth")
            .map(|e| dom::get_prop(&e, "checked").is_truthy())
            .unwrap_or(false);
        if let Some(sub) = dom::el("exposesocks-sub-fields") {
            dom::set_style(&sub, "display", if on { "block" } else { "none" });
        }
        if let Some(auth_fields) = dom::el("exposesocks-auth-fields") {
            dom::set_style(
                &auth_fields,
                "display",
                if on && auth { "block" } else { "none" },
            );
        }
        if on {
            st::call_or("refreshExposeSocksInfo", &[], || {});
        }
    }

    pub fn bind_settings_to_form_view() {
        let prepared = prepare_settings_for_form(&st::adv());
        st::set_adv(&prepared);
        let adv = st::adv();

        // currentLang = resolveLanguage(); applyI18n();
        let lang = match adv.get("lang").and_then(Value::as_str) {
            Some(l) if crate::i18n::has_language(l) => l.to_string(),
            _ => crate::i18n::detect_system_language_js(),
        };
        st::set_current_lang(&lang);
        shell::apply_i18n();

        let set_v = |id: &str, val: &str| {
            if let Some(el) = dom::el(id) {
                dom::set_value(&el, val);
            }
        };
        let set_c = |id: &str, val: bool| {
            if let Some(el) = dom::el(id) {
                dom::set_checked(&el, val);
            }
        };
        let truthy_key = |key: &str| adv.get(key).map(|v| truthy(Some(v))).unwrap_or(false);
        let is_true = |key: &str| adv.get(key) == Some(&Value::Bool(true));

        set_v(
            "set-loglevel",
            &adv_value_or(&adv, "loglevel", Some("none")),
        );
        set_c("set-sniffing", truthy_key("sniffing"));
        set_c("set-routeonly", truthy_key("routeOnly"));
        set_c("set-enableipv6", truthy_key("enableIPv6"));
        set_c("set-enableipv6ula", is_true("enableIPv6ULA"));
        toggle_sub_setting_field("set-enableipv6", "enableipv6ula-sub-fields");
        set_v(
            "set-query-strategy",
            &adv_value_or(&adv, "queryStrategy", None),
        );
        sync_query_strategy_hint();
        set_c(
            "set-dnsviaproxy",
            adv.get("dnsViaProxy") != Some(&Value::Bool(false)),
        );
        set_c(
            "set-hijackdns",
            adv.get("hijackDns") != Some(&Value::Bool(false)),
        );
        set_c("set-dns-disablecache", is_true("dnsDisableCache"));
        set_c("set-dns-servestale", is_true("dnsServeStale"));
        let ttl_raw = adv_value_or(&adv, "dnsServeExpiredTTL", None);
        let ttl = parse_ttl_value(&ttl_raw);
        set_v(
            "set-dns-servettl",
            &mv2r_core::util::js_number_to_string(ttl),
        );
        set_c("set-dns-disablefallback", is_true("dnsDisableFallback"));
        set_c(
            "set-dns-disablefallbackifmatch",
            is_true("dnsDisableFallbackIfMatch"),
        );
        set_c(
            "set-dns-parallel",
            adv.get("dnsParallelQuery") != Some(&Value::Bool(false)),
        );
        set_c("set-dns-systemhosts", is_true("dnsUseSystemHosts"));
        set_c(
            "set-dns-sysresolve",
            adv.get("dnsSystemResolveOutbound") != Some(&Value::Bool(false)),
        );
        sync_dns_engine_options();
        set_c("set-localdns", truthy_key("localDns"));
        set_c("set-fakedns-local", truthy_key("fakeDnsLocal"));
        let preset_val = match adv.get("dnsPreset").and_then(Value::as_str) {
            Some(p) if p == "auto" || mv2r_core::dns::has_dns_preset(p) => p.to_string(),
            _ => "custom".to_string(),
        };
        set_v("set-dns-preset", &preset_val);
        sync_dns_preset();
        update_dns_group_visibility();

        set_c("set-mux", truthy_key("mux"));
        set_v(
            "set-mux-connections",
            &adv_value_or(&adv, "mux_connections", None),
        );
        toggle_sub_setting_field("set-mux", "mux-sub-fields");

        set_c("set-auto-spoof", truthy_key("auto_spoof_sni"));
        set_c("set-fragment", truthy_key("fragment"));
        set_v(
            "set-fragment-packets",
            &adv_value_or(&adv, "fragment_packets", Some("tlshello")),
        );
        set_v(
            "set-fragment-length",
            &adv_value_or(&adv, "fragment_length", Some("50-100")),
        );
        set_v(
            "set-fragment-interval",
            &adv_value_or(&adv, "fragment_interval", Some("10-20")),
        );
        set_v(
            "set-fragment-maxsplit",
            &adv_value_or(&adv, "fragment_maxsplit", Some("")),
        );
        toggle_sub_setting_field("set-fragment", "fragment-sub-fields");
        set_c("set-tcpfastopen", truthy_key("tcpFastOpen"));

        set_v("set-mtu", &adv_value_or(&adv, "mtu", Some("1350")));

        set_c("set-exposesocks", is_true("exposeSocks"));
        let port = mv2r_core::webui_misc::sanitize_expose_socks_port(adv.get("exposeSocksPort"));
        set_v(
            "set-exposesocks-port",
            &js_to_string(&sanitized_to_string_value(&port)),
        );
        set_c("set-exposesocks-auth", is_true("exposeSocksAuth"));
        set_v(
            "set-exposesocks-user",
            &adv_value_or(&adv, "exposeSocksUser", Some("")),
        );
        set_v(
            "set-exposesocks-pass",
            &adv_value_or(&adv, "exposeSocksPass", Some("")),
        );
        update_expose_socks_visibility();

        set_v(
            "set-networkmode",
            &adv_value_nullish(&adv, "networkMode", "0"),
        );
        let upstream_js = match adv.get("upstreamIface") {
            Some(v) => crate::to_js(v.clone()),
            None => JsValue::UNDEFINED,
        };
        st::call_or("refreshUpstreamIfaceOptions", &[upstream_js], || {});
        set_c(
            "set-allowtether",
            adv.get("allowTether") != Some(&Value::Bool(false)),
        );
        st::call_or("updateTetherOffloadWarning", &[], || {});
        let re = match adv.get("rootEngine").and_then(Value::as_str) {
            Some(r @ ("bpf2socks" | "tproxy")) => r,
            _ => "tun",
        };
        set_v("set-rootengine", re);
        set_c(
            "set-bypassvpn",
            adv.get("bypassVpnService") != Some(&Value::Bool(false)),
        );
        st::call_or("renderLanBypassList", &[], || {});
        st::call_or("renderRoutingRules", &[], || {});
        shell::sync_domain_strategy_form();
        st::call_or("syncBypassIfaceState", &[], || {});
        bind_pro_mode_to_form_view();
        shell::mark_tab_clean_impl("tab-settings");
        shell::mark_tab_clean_impl("tab-network");
    }

    fn sanitized_to_string_value(v: &Value) -> Value {
        Value::String(js_to_string(v))
    }

    // ---- DOM-ready startup fallback (when reference main.js is absent) ----

    fn run_post_load() {
        match dom::global_prop("applyI18n").dyn_into::<js_sys::Function>() {
            Ok(f) => {
                let _ = f.call0(&JsValue::UNDEFINED);
            }
            Err(_) => shell::apply_i18n(),
        }
        st::call_or("applyRunModeUi", &[], || {});
        update_status_display_impl(None);
        migrate_node_ids();
        crate::dashboard::web::render_profiles_impl();
        sync_autocheck_list();
        st::call_or("sioAfterReload", &[], || {});
        st::call_or("importPendingSublist", &[], || {});
        st::call_or("checkDeepLink", &[], || {});
        st::call_or("checkProviderSync", &[], || {});
        st::call_or("checkProviderAdd", &[], || {});
        st::call_or("checkProviderInfo", &[], || {});
        st::call_or("checkProviderConnect", &[], || {});
        st::call_or("checkExternalRequest", &[], || {
            js_async::spawn(crate::external::web::check_external_request_impl());
        });
        js_async::spawn(crate::external::web::ext_reconcile_impl());
        crate::external::web::render_ext_banner_impl();
    }

    pub fn init() {
        // The reference main.js still owns the DOMContentLoaded startup while
        // its classic script tag is on the page (its own listener calls the
        // exported loadState). After cut-over the WASM bundle runs it.
        if crate::web_common::reference_main_present() {
            return;
        }
        if let Some(doc) = dom::document() {
            let doc_vis = doc.clone();
            dom::add_listener(&doc, "visibilitychange", move |_| {
                if doc_vis.hidden() {
                    crate::logtab::visibility_changed(true);
                    crate::monitors::web::suspend_background_work();
                } else {
                    crate::logtab::visibility_changed(false);
                    crate::monitors::web::resume_background_work();
                    update_status_display_impl(None);
                }
            });
            if let Some(win) = dom::window() {
                let target: &web_sys::EventTarget = win.unchecked_ref();
                dom::add_listener(target, "pagehide", |_| {
                    crate::monitors::web::suspend_background_work();
                    if crate::monitors::web::is_latency_tab_active() {
                        let cmd = crate::web_common::helper_cmd("stop_monitor_latency");
                        dom::exec_shell(&cmd, |_o, _e, _n| {});
                    }
                });
            }
            let start = || {
                let cb = Closure::once_into_js(run_post_load);
                load_state(cb);
            };
            if doc.ready_state() == "loading" {
                dom::add_listener(&doc, "DOMContentLoaded", move |_| {
                    let cb = Closure::once_into_js(start);
                    let _ = dom::call_global("setTimeout", &[cb, JsValue::from_f64(0.0)]);
                });
            } else {
                let cb = Closure::once_into_js(start);
                let _ = dom::call_global("setTimeout", &[cb, JsValue::from_f64(0.0)]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn import_plan_classifies_text() {
        assert_eq!(import_text_plan("   "), json!({"kind":"empty"}));
        assert_eq!(
            import_text_plan("https://sub.example.com/api?token=1"),
            json!({"kind":"subscription","url":"https://sub.example.com/api?token=1","domain":"sub.example.com"})
        );
        assert_eq!(
            import_text_plan("https://[::1"),
            json!({"kind":"invalid_url"})
        );
        let plan = import_text_plan("vless://u@h:443#A\nnot a node");
        assert_eq!(plan["kind"], "uris");
        assert_eq!(plan["uris"].as_array().unwrap().len(), 1);
        assert_eq!(import_text_plan("plain text"), json!({"kind":"no_configs"}));
    }

    #[test]
    fn subscription_names_and_url_normalization() {
        assert_eq!(
            normalized_url_href("HTTPS://Sub.Example.COM:443/x"),
            Some("https://sub.example.com/x".to_string())
        );
        assert_eq!(normalized_url_href("https://[::1"), None);
        let profiles = json!({ "example.com": {}, "example.com (2)": {} });
        assert_eq!(
            free_subscription_name("example.com", &profiles, &[]),
            "example.com (3)"
        );
        assert_eq!(
            free_subscription_name("example.com", &profiles, &["example.com (3)".to_string()]),
            "example.com (4)"
        );
        assert_eq!(
            free_subscription_name("other.com", &profiles, &[]),
            "other.com"
        );
        // JS `name in profiles` sees Object.prototype members too.
        assert_eq!(
            free_subscription_name("constructor", &json!({}), &[]),
            "constructor (2)"
        );
    }

    #[test]
    fn active_raw_uri_splits_first_two_colons() {
        let profiles = json!({
            "Manual": { "nodes": [ { "id": "n1", "rawUri": "vless://u@h:443" }, { "id": "n2", "rawUri": "trojan://p@h:443" } ] }
        });
        assert_eq!(
            active_raw_uri(&profiles, None).as_deref(),
            Some("freedom://direct")
        );
        assert_eq!(
            active_raw_uri(&profiles, Some("Manual:n1")).as_deref(),
            Some("vless://u@h:443")
        );
        assert_eq!(
            active_raw_uri(&profiles, Some("Manual:n1:extra")).as_deref(),
            Some("vless://u@h:443")
        );
        assert_eq!(active_raw_uri(&profiles, Some("Manual:missing")), None);
        assert_eq!(active_raw_uri(&profiles, Some("nocolon")), None);
    }

    #[test]
    fn active_label_matches_resolution_order() {
        let profiles = json!({
            "Manual": { "nodes": [ { "id": "n1", "name": "HK", "address": "a" }, { "id": "n2", "address": "b" } ] }
        });
        assert_eq!(
            active_node_label(
                &profiles,
                &json!({}),
                Some("Manual:n1"),
                &json!({"active": true, "name": "Ext"}),
                "en"
            ),
            "Ext"
        );
        assert_eq!(
            active_node_label(
                &profiles,
                &json!({"proMode": true}),
                Some("Manual:n1"),
                &json!({"active": false}),
                "en"
            ),
            crate::i18n::tr_for("en", "status_node_pro", &[])
        );
        assert_eq!(
            active_node_label(&profiles, &json!({}), None, &json!({"active": false}), "en"),
            crate::i18n::tr_for("en", "builtin_direct_name", &[])
        );
        assert_eq!(
            active_node_label(
                &profiles,
                &json!({}),
                Some("Manual:n2"),
                &json!({"active": false}),
                "en"
            ),
            "b"
        );
        assert_eq!(
            active_node_label(
                &profiles,
                &json!({}),
                Some("Manual:missing"),
                &json!({"active": false}),
                "en"
            ),
            ""
        );
    }

    #[test]
    fn dedup_and_delete_state_transitions() {
        let mut profiles = json!({
            "Manual": { "url": null, "nodes": [
                {"id": "a", "protocol": "vless", "address": "h", "port": 443, "uuid": "u", "rawUri": "vless://u@h:443#a"},
                {"id": "b", "protocol": "vless", "address": "h", "port": 443, "uuid": "u", "rawUri": "vless://u@h:443#b"}
            ] }
        });
        let mut active = Some("Manual:b".to_string());
        let out = dedup_category_state(&mut profiles, &mut active, "Manual").unwrap();
        assert_eq!(out.removed, 1);
        assert_eq!(out.total, 1);
        assert!(out.active_cleared);
        assert_eq!(active, None);
        assert_eq!(profiles["Manual"]["nodes"].as_array().unwrap().len(), 1);

        let mut profiles = json!({"Manual": {"nodes": [{"id": "x"}, {"id": "y"}]}});
        let mut active = Some("Manual:x".to_string());
        let cleared = remove_category_state(&mut profiles, &mut active, "Manual");
        assert!(cleared);
        assert_eq!(active, None);
        assert!(profiles.get("Manual").is_none());

        let mut profiles = json!({"Manual": {"nodes": [{"id": "x"}, {"id": "y"}]}});
        let mut active = Some("Manual:x".to_string());
        let out = delete_node_state(&mut profiles, &mut active, "Manual", "x").unwrap();
        assert_eq!(out.removed, 1);
        assert!(out.active_cleared);
        assert_eq!(active, None);
        assert_eq!(profiles["Manual"]["nodes"], json!([{"id": "y"}]));
        assert!(delete_node_state(&mut profiles, &mut active, "Manual", "gone").is_none());
    }

    #[test]
    fn check_resolved_config_errors() {
        assert_eq!(
            check_resolved_config(Err("boom".into())),
            Err("boom".into())
        );
        assert_eq!(
            check_resolved_config(Ok(String::new())),
            Err("empty config".into())
        );
        assert_eq!(
            check_resolved_config(Ok("not json".into())),
            Err("generated config is not valid JSON".into())
        );
        assert_eq!(
            check_resolved_config(Ok("{\"error\":\"bad uri\"}".into())),
            Err("bad uri".into())
        );
        assert_eq!(
            check_resolved_config(Ok("{\"outbounds\":[]}".into())),
            Err("generated config has no outbounds".into())
        );
        assert_eq!(
            check_resolved_config(Ok("{\"outbounds\":[{}]}".into())),
            Ok("{\"outbounds\":[{}]}".into())
        );
    }

    #[test]
    fn advanced_settings_form_applies_fields_and_validates() {
        let adv = json!({"loglevel": "warning", "preferIpv6": true, "vpnDns": "x"});
        let mut form = Map::new();
        for (id, val) in [
            ("set-loglevel", "info"),
            ("set-query-strategy", "UseIPv6"),
            ("set-dns-servettl", "120"),
            ("set-mux-connections", "16"),
            ("set-fragment-packets", "tlshello"),
            ("set-fragment-length", ""),
            ("set-fragment-interval", ""),
            ("set-mtu", "1400"),
            ("set-exposesocks-port", "10808"),
            ("set-exposesocks-user", "u"),
            ("set-exposesocks-pass", "p"),
        ] {
            form.insert(id.into(), json!({"value": val, "checked": false}));
        }
        for id in ["set-sniffing", "set-mux", "set-fragment"] {
            form.insert(id.into(), json!({"value": "", "checked": true}));
        }
        let form = Value::Object(form);
        let res = apply_advanced_settings_form(&adv, &form, false);
        assert!(res.ok);
        assert_eq!(res.adv["loglevel"], "info");
        assert_eq!(res.adv["queryStrategy"], "UseIPv6");
        assert_eq!(res.adv["dnsServeExpiredTTL"], 120);
        assert_eq!(res.adv["mux_connections"], 16);
        assert_eq!(res.adv["fragment_length"], "50-100");
        assert_eq!(res.adv["fragment_interval"], "10-20");
        assert_eq!(res.adv["mtu"], 1400);
        assert!(res.adv.get("preferIpv6").is_none());
        assert!(res.adv.get("vpnDns").is_none());
        assert_eq!(res.adv["exposeSocks"], false);
        assert_eq!(res.adv["exposeSocksPort"], 10808);

        let mut bad = form.clone();
        if let Some(m) = bad.as_object_mut() {
            m.insert("set-exposesocks".into(), json!({"value":"","checked":true}));
            m.insert(
                "set-exposesocks-port".into(),
                json!({"value":"80","checked":false}),
            );
        }
        let res = apply_advanced_settings_form(&adv, &bad, false);
        assert!(!res.ok);
        assert_eq!(res.error, Some("toast_exposesocks_port_invalid"));
        // lang-only save skips validation and leaves expose fields untouched
        let res = apply_advanced_settings_form(&adv, &bad, true);
        assert!(res.ok);
        assert!(res.adv.get("exposeSocks").is_none());
    }

    #[test]
    fn prepare_settings_for_form_migrates() {
        let adv = json!({
            "localDns": true,
            "domesticDns": "1.2.3.4",
            "preferIpv6": true,
            "includeLan": true
        });
        let prepared = prepare_settings_for_form(&adv);
        assert_eq!(prepared["directDns"], "1.2.3.4");
        assert!(prepared.get("domesticDns").is_none());
        assert_eq!(prepared["directDnsDomains"], "geosite:cn, geosite:private");
        assert_eq!(
            prepared["foreignDns"],
            "https://one.one.one.one/dns-query, https://dns.google/dns-query"
        );
        assert_eq!(prepared["queryStrategy"], "UseIPv6");
        assert!(prepared.get("preferIpv6").is_none());
        assert!(prepared.get("includeLan").is_none());
        // null/missing routingRules: built from the auto country preset; [] stays [].
        assert_eq!(
            prepared["routingRules"],
            mv2r_core::settings::build_routing_preset("auto", None)
        );
        assert!(prepared["routingRules"].as_array().unwrap().len() >= 7);
        let empty = json!({"routingRules": []});
        assert_eq!(prepare_settings_for_form(&empty)["routingRules"], json!([]));
        let custom = json!({"routingRules": "bad"});
        assert_eq!(
            prepare_settings_for_form(&custom)["routingRules"],
            json!([])
        );
        // non-localDns keeps DNS settings at defaults for the config
        let adv2 = json!({"localDns": false, "directDns": "9.9.9.9"});
        let prepared2 = prepare_settings_for_form(&adv2);
        assert_eq!(prepared2["queryStrategy"], "UseIPv4");
        assert_eq!(prepared2["directDns"], "9.9.9.9");
    }

    #[test]
    fn status_badge_and_ttl_helpers() {
        let lang = "en";
        let model = status_badge_model("running", true, "HK 1", true);
        assert_eq!(
            model.text,
            format!(
                "{}{}",
                crate::i18n::tr_for(lang, "status_prefix", &[]),
                "RUNNING"
            )
        );
        assert_eq!(model.node, "HK 1");
        assert!(model.external && model.active);
        let model = status_badge_model("", false, "HK 1", true);
        assert!(model.text.ends_with("STOPPED"));
        assert_eq!(model.node, "");
        assert!(!model.external && !model.active);
        assert_eq!(parse_ttl_value("42"), 42.0);
        assert_eq!(parse_ttl_value("-5"), 0.0);
        assert_eq!(parse_ttl_value("abc"), 0.0);
        assert_eq!(parse_ttl_value(" 12 "), 12.0);
        assert_eq!(adv_value_or(&json!({}), "x", Some("d")), "d");
        assert_eq!(adv_value_or(&json!({"x": 0}), "x", Some("d")), "d");
        assert_eq!(adv_value_or(&json!({"x": false}), "x", None), "false");
        assert_eq!(adv_value_nullish(&json!({}), "n", "0"), "0");
        assert_eq!(adv_value_nullish(&json!({"n": null}), "n", "0"), "0");
        assert_eq!(adv_value_nullish(&json!({"n": 5}), "n", "0"), "5");
    }

    #[test]
    fn provider_node_list_shape() {
        let cat = json!({"nodes": [
            {"id": "n1", "name": "HK 1", "protocol": "vless", "address": "a.com", "port": 443},
            {"id": "n2", "address": "b.com", "port": "", "protocol": ""},
            {"id": "g1", "rawUri": "pgroup://g1", "pg": {"type": "random"}}
        ]});
        let list = provider_node_list(&cat);
        assert_eq!(
            list,
            json!([
                {"n": "HK 1", "i": "n1", "p": "vless", "a": "a.com:443"},
                {"n": "b.com", "i": "n2", "p": "", "a": "b.com"}
            ])
        );
    }
}
