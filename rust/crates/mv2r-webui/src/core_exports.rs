//! Page globals from `main.js` whose logic already lives in `mv2r-core`
//! (U8b/U8c pure helpers) plus a few small pure wrappers, exported under the
//! original JS names so the reference script can be removed.
//!
//! State-dependent wrappers read/write the lexical page state (`advSettings`,
//! `profiles`, `activeConfig`) through [`crate::app_state`] on wasm32 and are
//! inert on host builds. Pure functions stay host-testable and are pinned by
//! `tests/fixtures/batch5.json` (`rust/tools/webui-oracle.mjs`).

use mv2r_core::node_config;
use mv2r_core::profiles as core_profiles;
use mv2r_core::routing_ui;
use mv2r_core::settings as core_settings;
use mv2r_core::settings_migrate;
use mv2r_core::util::{js_to_string, truthy};
use mv2r_core::webui_misc;
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

fn or_string(v: JsValue) -> String {
    match crate::from_js(v) {
        Some(x) if truthy(Some(&x)) => js_to_string(&x),
        _ => String::new(),
    }
}

fn plain_string(v: JsValue) -> String {
    match crate::from_js(v) {
        Some(Value::String(s)) => s,
        Some(x) if truthy(Some(&x)) => js_to_string(&x),
        _ => String::new(),
    }
}

fn value_arg(v: JsValue) -> Value {
    crate::from_js(v).unwrap_or(Value::Null)
}

// ---------------------------------------------------------------------------
// profiles / nodes (mv2r-core::profiles + node_config)
// ---------------------------------------------------------------------------

/// `extractUrisFromText(text)`.
#[wasm_bindgen(js_name = extractUrisFromText)]
pub fn extract_uris_from_text_js(text: JsValue) -> JsValue {
    let s = or_string(text);
    let uris = core_profiles::extract_uris_from_text(&s);
    crate::to_js(Value::Array(uris.into_iter().map(Value::String).collect()))
}

/// `parseSubUserinfo(header)`.
#[wasm_bindgen(js_name = parseSubUserinfo)]
pub fn parse_sub_userinfo_js(header: JsValue) -> JsValue {
    let v = value_arg(header);
    match core_profiles::parse_sub_userinfo(Some(&v)) {
        Some(u) => crate::to_js(u.to_json()),
        None => JsValue::NULL,
    }
}

/// `buildNodeKey(node)`.
#[wasm_bindgen(js_name = buildNodeKey)]
pub fn build_node_key_js(node: JsValue) -> String {
    core_profiles::build_node_key(&value_arg(node))
}

/// `parseProxyUri(uri)`.
#[wasm_bindgen(js_name = parseProxyUri)]
pub fn parse_proxy_uri_js(uri: JsValue) -> JsValue {
    let s = plain_string(uri);
    match core_profiles::parse_proxy_uri(&s) {
        Some(v) => crate::to_js(v),
        None => JsValue::NULL,
    }
}

/// `getFullNodeDetails(node)`.
#[wasm_bindgen(js_name = getFullNodeDetails)]
pub fn get_full_node_details_js(node: JsValue) -> JsValue {
    let v = value_arg(node);
    match node_config::get_full_node_details(&v) {
        Ok(d) => crate::to_js(d),
        Err(_) => crate::to_js(json!({})),
    }
}

/// `serializeNodeDetailsToUri(d, protocol)`.
#[wasm_bindgen(js_name = serializeNodeDetailsToUri)]
pub fn serialize_node_details_to_uri_js(details: JsValue, protocol: JsValue) -> String {
    let d = value_arg(details);
    let proto = plain_string(protocol);
    node_config::serialize_node_details_to_uri(&d, &proto).unwrap_or_default()
}

/// `_normalizeFinalMask(v)`.
#[wasm_bindgen(js_name = _normalizeFinalMask)]
pub fn normalize_final_mask_js(v: JsValue) -> String {
    let val = crate::from_js(v);
    node_config::normalize_final_mask(val.as_ref())
}

/// `_nodeRemark(node)`.
#[wasm_bindgen(js_name = _nodeRemark)]
pub fn node_remark_js(node: JsValue) -> String {
    routing_ui::node_remark(&value_arg(node))
}

/// `_findNodeByRemark(remark)` over the current `profiles`.
#[wasm_bindgen(js_name = _findNodeByRemark)]
pub fn find_node_by_remark_js(remark: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let profiles = crate::app_state::profiles();
        let r = value_arg(remark);
        match routing_ui::find_node_by_remark_value(&profiles, &r) {
            Some(n) => crate::to_js(n),
            None => JsValue::NULL,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = remark;
        JsValue::NULL
    }
}

#[cfg(any(target_arch = "wasm32", test))]
fn collect_route_node_uris_state(adv: &Value, profiles: &Value) -> Value {
    routing_ui::collect_route_node_uris(adv, profiles)
}

/// `_collectRouteNodeUris()` over the current settings/profiles.
#[wasm_bindgen(js_name = _collectRouteNodeUris)]
pub fn collect_route_node_uris_js() -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let adv = crate::app_state::adv();
        let profiles = crate::app_state::profiles();
        crate::to_js(collect_route_node_uris_state(&adv, &profiles))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        crate::to_js(json!({}))
    }
}

/// `dnsSettingsFor(settings)`.
#[wasm_bindgen(js_name = dnsSettingsFor)]
pub fn dns_settings_for_js(settings: JsValue) -> JsValue {
    let s = value_arg(settings);
    crate::to_js(core_settings::dns_settings_for(Some(&s)))
}

/// `dnsSetting(key)` over the current `advSettings`.
#[wasm_bindgen(js_name = dnsSetting)]
pub fn dns_setting_js(key: JsValue) -> JsValue {
    let k = plain_string(key);
    #[cfg(target_arch = "wasm32")]
    {
        let adv = crate::app_state::adv();
        crate::to_js(core_settings::dns_setting(Some(&adv), &k))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = k;
        JsValue::NULL
    }
}

// ---------------------------------------------------------------------------
// mark-255 helpers
// ---------------------------------------------------------------------------

/// `_dropMark255Text(text)`.
#[wasm_bindgen(js_name = _dropMark255Text)]
pub fn drop_mark255_text_js(text: JsValue) -> String {
    let s = plain_string(text);
    settings_migrate::drop_mark255_text(&s)
}

/// `_stripMark255(o)`: mutates the JS object in place, returns the count.
#[wasm_bindgen(js_name = _stripMark255)]
pub fn strip_mark255_js(o: JsValue) -> f64 {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast;
        fn walk(o: &JsValue) -> usize {
            if let Some(arr) = o.dyn_ref::<js_sys::Array>() {
                let mut n = 0;
                for i in 0..arr.length() {
                    n += walk(&arr.get(i));
                }
                return n;
            }
            if !o.is_object() {
                return 0;
            }
            let mut n = 0;
            let sockopt = crate::dom::get_prop(o, "sockopt");
            if sockopt.is_object() {
                let mark = crate::dom::get_prop(&sockopt, "mark");
                if mark.as_f64() == Some(255.0) {
                    let _ = js_sys::Reflect::delete_property(
                        sockopt.unchecked_ref::<js_sys::Object>(),
                        &JsValue::from_str("mark"),
                    );
                    n += 1;
                }
            }
            let obj: &js_sys::Object = o.unchecked_ref();
            let keys = js_sys::Object::keys(obj);
            for i in 0..keys.length() {
                let k = keys.get(i);
                if let Ok(v) = js_sys::Reflect::get(obj, &k) {
                    n += walk(&v);
                }
            }
            n
        }
        walk(&o) as f64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut v = value_arg(o);
        settings_migrate::strip_mark255(&mut v) as f64
    }
}

/// `_stripSockoptMarks(o)`: deletes every `sockopt.mark` in place.
#[wasm_bindgen(js_name = _stripSockoptMarks)]
pub fn strip_sockopt_marks_js(o: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast;
        fn walk(o: &JsValue) {
            if let Some(arr) = o.dyn_ref::<js_sys::Array>() {
                for i in 0..arr.length() {
                    walk(&arr.get(i));
                }
                return;
            }
            if !o.is_object() {
                return;
            }
            let sockopt = crate::dom::get_prop(o, "sockopt");
            if sockopt.is_object() {
                let _ = js_sys::Reflect::delete_property(
                    sockopt.unchecked_ref::<js_sys::Object>(),
                    &JsValue::from_str("mark"),
                );
            }
            let obj: &js_sys::Object = o.unchecked_ref();
            let keys = js_sys::Object::keys(obj);
            for i in 0..keys.length() {
                let k = keys.get(i);
                if let Ok(v) = js_sys::Reflect::get(obj, &k) {
                    walk(&v);
                }
            }
        }
        walk(&o);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut v = value_arg(o);
        settings_migrate::strip_sockopt_marks(&mut v);
    }
}

// ---------------------------------------------------------------------------
// policy groups / stable node ids
// ---------------------------------------------------------------------------

/// `_isGroupNode(n)`.
#[wasm_bindgen(js_name = _isGroupNode)]
pub fn is_group_node_js(n: JsValue) -> bool {
    core_profiles::is_group_node(&value_arg(n))
}

pub fn to_group(cat: &str, n: &Value) -> Value {
    let s = |key: &str| -> Value {
        n.get(key)
            .filter(|v| truthy(Some(v)))
            .cloned()
            .unwrap_or_else(|| Value::String(String::new()))
    };
    let pg = n.get("pg").cloned().unwrap_or_else(|| json!({}));
    let pg_str = |key: &str| -> Value {
        pg.get(key)
            .filter(|v| truthy(Some(v)))
            .cloned()
            .unwrap_or_else(|| Value::String(String::new()))
    };
    let mut m = serde_json::Map::new();
    m.insert("id".into(), s("id"));
    m.insert("name".into(), s("name"));
    m.insert("container".into(), Value::String(cat.to_string()));
    m.insert(
        "type".into(),
        pg.get("type").cloned().unwrap_or(Value::Null),
    );
    m.insert("category".into(), pg_str("source"));
    m.insert("filter".into(), pg_str("filter"));
    Value::Object(m)
}

/// `_toGroup(cat, n)`: policy-group pseudo node -> group descriptor.
#[wasm_bindgen(js_name = _toGroup)]
pub fn to_group_js(cat: JsValue, n: JsValue) -> JsValue {
    let c = plain_string(cat);
    let node = value_arg(n);
    crate::to_js(to_group(&c, &node))
}

/// `_allPolicyGroups()` over the current `profiles`.
#[wasm_bindgen(js_name = _allPolicyGroups)]
pub fn all_policy_groups_js() -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let profiles = crate::app_state::profiles();
        crate::to_js(Value::Array(routing_ui::all_policy_groups(&profiles)))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        crate::to_js(json!([]))
    }
}

/// `_findPolicyGroup(id)`.
#[wasm_bindgen(js_name = _findPolicyGroup)]
pub fn find_policy_group_js(id: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let profiles = crate::app_state::profiles();
        match routing_ui::find_policy_group(&profiles, &plain_string(id)) {
            Some(g) => crate::to_js(g),
            None => JsValue::NULL,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = id;
        JsValue::NULL
    }
}

/// `_policyGroupNodes(group)` over the current `profiles`.
#[wasm_bindgen(js_name = _policyGroupNodes)]
pub fn policy_group_nodes_js(group: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let profiles = crate::app_state::profiles();
        let g = value_arg(group);
        crate::to_js(Value::Array(routing_ui::policy_group_nodes(&profiles, &g)))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = group;
        crate::to_js(json!([]))
    }
}

/// `_enabledGroupRuleIds()`: a JS `Set` on wasm, an array on host.
#[wasm_bindgen(js_name = _enabledGroupRuleIds)]
pub fn enabled_group_rule_ids_js() -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let adv = crate::app_state::adv();
        let ids = routing_ui::enabled_group_rule_ids(&adv);
        let arr = js_sys::Array::new();
        for id in ids {
            arr.push(&JsValue::from_str(&id));
        }
        js_sys::Set::new(&arr).into()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        crate::to_js(json!([]))
    }
}

/// `_collectPolicyGroupsResolved(alsoId)`.
#[wasm_bindgen(js_name = _collectPolicyGroupsResolved)]
pub fn collect_policy_groups_resolved_js(also_id: JsValue) -> JsValue {
    let also = match crate::from_js(also_id) {
        Some(Value::String(s)) if !s.is_empty() => Some(s),
        Some(x) if truthy(Some(&x)) => Some(js_to_string(&x)),
        _ => None,
    };
    #[cfg(target_arch = "wasm32")]
    {
        let adv = crate::app_state::adv();
        let profiles = crate::app_state::profiles();
        let out = routing_ui::collect_policy_groups_resolved(&profiles, &adv, also.as_deref());
        crate::to_js(Value::Array(out))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = also;
        crate::to_js(json!([]))
    }
}

/// `_activeIsGroup()`.
#[wasm_bindgen(js_name = _activeIsGroup)]
pub fn active_is_group_js() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        let profiles = crate::app_state::profiles();
        let active = crate::app_state::active_config();
        routing_ui::active_is_group(&profiles, active.as_deref())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

/// `_migrateLegacyPolicyGroups()`: moves `advSettings.policyGroups` into
/// `profiles.Manual` and persists.
#[wasm_bindgen(js_name = _migrateLegacyPolicyGroups)]
pub fn migrate_legacy_policy_groups_js() {
    #[cfg(target_arch = "wasm32")]
    {
        let mut adv = crate::app_state::adv();
        let mut profiles = crate::app_state::profiles();
        if routing_ui::migrate_legacy_policy_groups(&mut adv, &mut profiles) {
            crate::app_state::set_adv(&adv);
            crate::app_state::set_profiles(&profiles);
            crate::state_flow::web::save_profiles();
            crate::app_state::call_or("persistRoutingRules", &[], || {});
        }
    }
}

/// `_cyrb53(str)`.
#[wasm_bindgen(js_name = _cyrb53)]
pub fn cyrb53_js(s: JsValue) -> f64 {
    core_profiles::cyrb53(&plain_string(s))
}

/// `_uniqueNodeId(nodes, base)`.
#[wasm_bindgen(js_name = _uniqueNodeId)]
pub fn unique_node_id_js(nodes: JsValue, base: JsValue) -> String {
    let Value::Array(items) = value_arg(nodes) else {
        return plain_string(base);
    };
    core_profiles::unique_node_id(&items, &plain_string(base))
}

fn js_string_vec(v: JsValue) -> Vec<String> {
    match crate::from_js(v) {
        Some(Value::Array(items)) => items.iter().map(js_to_string).collect(),
        _ => Vec::new(),
    }
}

/// `_hashNodeId(node, takenIds)`.
#[wasm_bindgen(js_name = _hashNodeId)]
pub fn hash_node_id_js(node: JsValue, taken_ids: JsValue) -> String {
    let n = value_arg(node);
    let taken = js_string_vec(taken_ids);
    core_profiles::hash_node_id(&n, &taken)
}

// ---------------------------------------------------------------------------
// routing helpers
// ---------------------------------------------------------------------------

/// `_ruleHasProcess(rule)`.
#[wasm_bindgen(js_name = _ruleHasProcess)]
pub fn rule_has_process_js(rule: JsValue) -> bool {
    webui_misc::rule_has_process(Some(&value_arg(rule)))
}

/// `_summarizeRoutingRule(rule)`.
#[wasm_bindgen(js_name = _summarizeRoutingRule)]
pub fn summarize_routing_rule_js(rule: JsValue) -> String {
    let no_cond = crate::i18n::tr("rule_no_conditions", &[]);
    webui_misc::summarize_routing_rule(&value_arg(rule), &no_cond)
}

/// `_normalizeProcessInput(raw)`.
#[wasm_bindgen(js_name = _normalizeProcessInput)]
pub fn normalize_process_input_js(raw: JsValue) -> JsValue {
    let v = crate::from_js(raw);
    crate::to_js(webui_misc::normalize_process_input(v.as_ref()))
}

/// `_rtSplitCsv(v)`.
#[wasm_bindgen(js_name = _rtSplitCsv)]
pub fn rt_split_csv_js(v: JsValue) -> JsValue {
    let val = crate::from_js(v);
    let out = webui_misc::rt_split_csv(val.as_ref());
    crate::to_js(Value::Array(out.into_iter().map(Value::String).collect()))
}

/// `_rtToCsv(v)`.
#[wasm_bindgen(js_name = _rtToCsv)]
pub fn rt_to_csv_js(v: JsValue) -> String {
    let val = crate::from_js(v);
    webui_misc::rt_to_csv(val.as_ref())
}

// ---------------------------------------------------------------------------
// form / traffic / geo helpers
// ---------------------------------------------------------------------------

/// `sanitizeExposeSocksPort(v)`.
#[wasm_bindgen(js_name = sanitizeExposeSocksPort)]
pub fn sanitize_expose_socks_port_js(v: JsValue) -> JsValue {
    let val = crate::from_js(v);
    crate::to_js(webui_misc::sanitize_expose_socks_port(val.as_ref()))
}

/// `parseLocalAddrs(raw)`.
#[wasm_bindgen(js_name = parseLocalAddrs)]
pub fn parse_local_addrs_js(raw: JsValue) -> JsValue {
    let s = or_string(raw);
    crate::to_js(Value::Array(webui_misc::parse_local_addrs(&s)))
}

/// `sanitizeUpstreamIface(raw)`.
#[wasm_bindgen(js_name = sanitizeUpstreamIface)]
pub fn sanitize_upstream_iface_js(raw: JsValue) -> String {
    let v = crate::from_js(raw);
    webui_misc::sanitize_upstream_iface(v.as_ref())
}

/// `sanitizeBypassIfaceList(raw)`.
#[wasm_bindgen(js_name = sanitizeBypassIfaceList)]
pub fn sanitize_bypass_iface_list_js(raw: JsValue) -> String {
    webui_misc::sanitize_bypass_iface_list(&or_string(raw))
}

/// `sanitizeIpHunterPrefixes(raw)`.
#[wasm_bindgen(js_name = sanitizeIpHunterPrefixes)]
pub fn sanitize_ip_hunter_prefixes_js(raw: JsValue) -> String {
    webui_misc::sanitize_ip_hunter_prefixes(&or_string(raw))
}

/// `parseDnsEntries(str)`.
#[wasm_bindgen(js_name = parseDnsEntries)]
pub fn parse_dns_entries_js(text: JsValue) -> JsValue {
    let v = crate::from_js(text);
    let entries = settings_migrate::parse_dns_entries(v.as_ref());
    crate::to_js(Value::Array(
        entries.into_iter().map(Value::String).collect(),
    ))
}

/// `_normalizeProviderUrl(raw)`.
#[wasm_bindgen(js_name = _normalizeProviderUrl)]
pub fn normalize_provider_url_js(raw: JsValue) -> JsValue {
    match webui_misc::normalize_provider_url(&or_string(raw)) {
        Some(u) => JsValue::from_str(&u),
        None => JsValue::NULL,
    }
}

/// `_iconMime(b64)`.
#[wasm_bindgen(js_name = _iconMime)]
pub fn icon_mime_js(b64: JsValue) -> JsValue {
    match webui_misc::icon_mime(&plain_string(b64)) {
        Some(m) => JsValue::from_str(m),
        None => JsValue::NULL,
    }
}

/// `_normGeoIpSb(d)`.
#[wasm_bindgen(js_name = _normGeoIpSb)]
pub fn norm_geo_ip_sb_js(d: JsValue) -> JsValue {
    let v = crate::from_js(d);
    let out = webui_misc::normalize_geo_ip_sb(v.as_ref());
    if out.is_null() {
        JsValue::NULL
    } else {
        crate::to_js(out)
    }
}

/// `_normGeoIpWho(d)`.
#[wasm_bindgen(js_name = _normGeoIpWho)]
pub fn norm_geo_ip_who_js(d: JsValue) -> JsValue {
    let v = crate::from_js(d);
    let out = webui_misc::normalize_geo_ip_who(v.as_ref());
    if out.is_null() {
        JsValue::NULL
    } else {
        crate::to_js(out)
    }
}

/// `_geoComplete(d)`.
#[wasm_bindgen(js_name = _geoComplete)]
pub fn geo_complete_js(d: JsValue) -> bool {
    let v = crate::from_js(d);
    webui_misc::geo_complete(v.as_ref())
}

/// `_parseTraceLoc(text)`.
#[wasm_bindgen(js_name = _parseTraceLoc)]
pub fn parse_trace_loc_js(text: JsValue) -> String {
    let v = crate::from_js(text);
    webui_misc::parse_trace_loc(v.as_ref())
}

/// `fmtTrafficBytes(n)`.
#[wasm_bindgen(js_name = fmtTrafficBytes)]
pub fn fmt_traffic_bytes_js(n: f64) -> String {
    webui_misc::fmt_traffic_bytes(n)
}

/// `fmtTrafficRate(n)`.
#[wasm_bindgen(js_name = fmtTrafficRate)]
pub fn fmt_traffic_rate_js(n: f64) -> String {
    webui_misc::fmt_traffic_rate(n)
}

/// `_tmonParse(out)`.
#[wasm_bindgen(js_name = _tmonParse)]
pub fn tmon_parse_js(out: JsValue) -> JsValue {
    crate::to_js(webui_misc::tmon_parse(&or_string(out)))
}

/// `parseAddrInfo(raw)`.
#[wasm_bindgen(js_name = parseAddrInfo)]
pub fn parse_addr_info_js(raw: JsValue) -> JsValue {
    crate::to_js(webui_misc::parse_addr_info(&or_string(raw)))
}

/// `_shizukuFmtBytes(n)`.
#[wasm_bindgen(js_name = _shizukuFmtBytes)]
pub fn shizuku_fmt_bytes_js(n: JsValue) -> String {
    let v = crate::from_js(n);
    webui_misc::shizuku_fmt_bytes(v.as_ref())
}

/// `_nodeProbeTarget(cfg)`.
#[wasm_bindgen(js_name = _nodeProbeTarget)]
pub fn node_probe_target_js(cfg: JsValue) -> JsValue {
    let v = value_arg(cfg);
    match webui_misc::node_probe_target(&v) {
        Some(t) => crate::to_js(t),
        None => JsValue::NULL,
    }
}

/// `shQuote(str)`.
#[wasm_bindgen(js_name = shQuote)]
pub fn sh_quote_js(v: JsValue) -> String {
    crate::paths::sh_quote(&plain_string(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_group_keeps_key_order_and_defaults() {
        let n = json!({
            "id": "g1", "name": "Auto", "protocol": "policygroup",
            "rawUri": "pgroup://g1", "pg": { "type": "leastPing" }
        });
        let g = to_group("Manual", &n);
        let keys: Vec<&String> = g.as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            vec!["id", "name", "container", "type", "category", "filter"]
        );
        assert_eq!(g["container"], "Manual");
        assert_eq!(g["type"], "leastPing");
        assert_eq!(g["category"], "");
        assert_eq!(g["filter"], "");
    }

    #[test]
    fn collect_route_node_uris_uses_profiles() {
        let adv = json!({
            "routingRules": [
                { "outboundTag": "HK 1", "enabled": true },
                { "outboundTag": "group:g1", "enabled": true },
                { "outboundTag": "Missing", "enabled": true }
            ]
        });
        let profiles = json!({
            "Manual": { "nodes": [ { "id": "n1", "name": "HK 1", "rawUri": "vless://u@h:443" } ] }
        });
        let out = collect_route_node_uris_state(&adv, &profiles);
        assert_eq!(out, json!({ "HK 1": "vless://u@h:443" }));
    }
}
