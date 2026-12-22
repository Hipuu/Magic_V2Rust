//! `external.js`: external control (`magicv2ray://connect` / disconnect),
//! temporary session overrides (never persisted), the confirmation dialog
//! and the "Access permissions" tab (running session, trusted apps, app
//! activity log).
//!
//! Pure logic (URI/policy-group resolution, display name, exclusions,
//! warnings, override merge/slimming/log projection, session.json shape,
//! trusted-app badges/filtering) is host-testable and checked against the
//! reference JS. The wasm glue (`mod web`) drives the DOM modals, the
//! `window.ksu` callbacks and the overlay swap of the still-JS lexical
//! `advSettings` / `hostsFileText` globals.

use mv2r_core::chain::{
    build_chain_uri, is_plain_trojan_uri, is_plain_vless_uri, parse_chain_hops,
};
use mv2r_core::profiles::parse_proxy_uri;
use mv2r_core::util::{encode_uri_component, is_js_whitespace, js_to_string, js_trim, truthy};
use regex::Regex;
use serde_json::{json, Map, Value};
use wasm_bindgen::prelude::*;

pub const EXT_SELF_PKG: &str = "com.huskydg.magicv2ray";
pub const EXT_NAME_MAX: usize = 60;
pub const EXT_GENERIC_REMARKS: [&str; 5] =
    ["SOCKS", "HTTP Proxy", "Unnamed Node", "Hysteria2", "MASQUE"];
pub const EXT_PG_ID: &str = "mvext";
pub const EXT_PG_MIN: usize = 2;
pub const EXT_PG_MAX: usize = 256;
pub const EXT_SETTINGS_SLIM_AT: usize = 1_000_000;
pub const EXT_OV_LOG_MAX: usize = 65536;
pub const DIRECT_NODE_URI: &str = "freedom://direct";
pub const POLICY_GROUP_TYPES: [&str; 5] =
    ["random", "roundRobin", "leastPing", "leastLoad", "failover"];
pub const VPN_IFACE_PATTERN: &str = "tun+";
pub const APP_LOG_BAD: [&str; 4] = [
    "connect_denied",
    "connect_failed",
    "nodes_denied",
    "revoked",
];
pub const OV_SECTIONS: [&str; 6] = [
    "traffic", "network", "exclude", "routing", "hosts", "assets",
];

fn truncate_utf16(s: &str, max: usize) -> String {
    let mut units = 0usize;
    let mut out = String::new();
    for c in s.chars() {
        let n = c.len_utf16();
        if units + n > max {
            break;
        }
        units += n;
        out.push(c);
    }
    out
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

fn prop_str(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    }
}

// ---------------------------------------------------------------------------
// extState / display / exclusions
// ---------------------------------------------------------------------------

/// `extState()` over the raw `ksu.extState()` JSON text.
pub fn ext_state_from_json(raw: &str) -> Value {
    match serde_json::from_str::<Value>(raw) {
        Ok(s) if s.is_object() && truthy(s.get("active")) => s,
        _ => json!({ "active": false }),
    }
}

/// `_extRemark(node)`.
pub fn ext_remark(node: &Value) -> String {
    let raw_uri = prop_str(node, "rawUri");
    let has_hash = Regex::new(r"#[^#]+$")
        .map(|re| re.is_match(&raw_uri))
        .unwrap_or(false);
    let name_raw = node.get("name");
    let name = js_trim(&prop_str(node, "name")).to_string();
    let vmess = node.get("protocol").and_then(Value::as_str) == Some("vmess")
        && truthy(name_raw)
        && js_to_string(name_raw.unwrap_or(&Value::Null)) != "Unnamed Node";
    if (has_hash || vmess) && !name.is_empty() && !EXT_GENERIC_REMARKS.contains(&name.as_str()) {
        name
    } else {
        String::new()
    }
}

/// `_extDisplayName(req, node)`.
pub fn ext_display_name(req: &Value, node: Option<&Value>, lang: &str) -> String {
    let raw_name = match req.get("name") {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    };
    let given = Regex::new(r"\s+")
        .map(|re| js_trim(&re.replace_all(&raw_name, " ")).to_string())
        .unwrap_or_else(|_| js_trim(&raw_name).to_string());
    let remark = node.map(ext_remark).unwrap_or_default();
    let address = node
        .and_then(|n| n.get("address"))
        .filter(|v| truthy(Some(v)))
        .map(js_to_string)
        .unwrap_or_default();
    let raw = if !given.is_empty() {
        given
    } else {
        let caller_label = match req.get("callerLabel") {
            Some(v) if truthy(Some(v)) => js_to_string(v),
            _ => String::new(),
        };
        if !caller_label.is_empty() {
            caller_label
        } else if !remark.is_empty() {
            remark
        } else if !address.is_empty() {
            address
        } else {
            crate::i18n::lookup(lang, "ext_unnamed")
        }
    };
    truncate_utf16(&raw, EXT_NAME_MAX)
}

/// `_extIsLocalTarget(address)` with the parsed `ksu.localAddresses()` JSON
/// (`[{addr: "..."}]`).
pub fn ext_is_local_target(address: &str, local_addresses: Option<&Value>) -> bool {
    let raw = address.to_lowercase();
    let a = raw.strip_prefix('[').unwrap_or(&raw);
    let a = a.strip_suffix(']').unwrap_or(a);
    if a.is_empty() {
        return false;
    }
    if a == "localhost" || a == "::1" || a == "::" || a == "0.0.0.0" || a.starts_with("127.") {
        return true;
    }
    match local_addresses {
        Some(Value::Array(items)) => items
            .iter()
            .any(|x| x.get("addr").and_then(Value::as_str) == Some(a)),
        _ => false,
    }
}

/// `_extExcludes(req, entry)`.
pub fn ext_excludes(
    req: &Value,
    entry: Option<&Value>,
    local_addresses: Option<&Value>,
) -> Vec<String> {
    let mut set: Vec<String> = Vec::new();
    if let Some(Value::Array(arr)) = req.get("exclude") {
        for x in arr {
            let s = js_to_string(x);
            if !set.contains(&s) {
                set.push(s);
            }
        }
    }
    let caller = req.get("caller").filter(|v| truthy(Some(v)));
    let browser = truthy(req.get("browser"));
    if let Some(entry) = entry {
        if let Some(caller) = caller {
            if !browser {
                let addr = prop_str(entry, "address");
                if ext_is_local_target(&addr, local_addresses) {
                    let c = js_to_string(caller);
                    if !set.contains(&c) {
                        set.push(c);
                    }
                }
            }
        }
    }
    set.retain(|p| p != EXT_SELF_PKG);
    set
}

/// `_isGroupNode(n)` (main.js).
pub fn is_group_node(n: &Value) -> bool {
    n.is_object()
        && n.get("rawUri")
            .and_then(Value::as_str)
            .map(|s| s.starts_with("pgroup://"))
            .unwrap_or(false)
        && truthy(n.get("pg"))
}

/// `_extFindNodeById(id)`: first non-group node with that id across the
/// profile categories.
pub fn find_node_by_id(profiles: &Value, id: &str) -> Option<Value> {
    let obj = profiles.as_object()?;
    for (_cat, cat_data) in obj {
        let Some(nodes) = cat_data.get("nodes").and_then(Value::as_array) else {
            continue;
        };
        for n in nodes {
            if n.get("id").and_then(Value::as_str) == Some(id) && !is_group_node(n) {
                return Some(n.clone());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// policygroup://
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyGroup {
    pub kind: String,
    pub members: Vec<String>,
}

/// `_extParsePolicyGroup(uri)`.
pub fn parse_policy_group(uri: &str) -> Option<PolicyGroup> {
    let trimmed = js_trim(uri);
    let re = Regex::new(r"(?i)^policygroup://").ok()?;
    let https_uri = re.replace(trimmed, "https://").into_owned();
    let u = url::Url::parse(&https_uri).ok()?;
    let mut params: Vec<(String, String)> = u
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let mut get = |name: &str| -> Option<String> {
        params
            .iter_mut()
            .find(|(k, _)| k == name)
            .map(|(_, v)| std::mem::take(v))
    };
    let type_raw = get("type").unwrap_or_default();
    let kind = if type_raw.is_empty() {
        "random".to_string()
    } else {
        type_raw
    };
    if !POLICY_GROUP_TYPES.contains(&kind.as_str()) {
        return None;
    }
    let members_raw = get("members").unwrap_or_default();
    let members_json = if members_raw.is_empty() {
        "null"
    } else {
        &members_raw
    };
    let arr: Value = serde_json::from_str(members_json).ok()?;
    let arr = arr.as_array()?;
    if arr.len() < EXT_PG_MIN || arr.len() > EXT_PG_MAX {
        return None;
    }
    let mut members = Vec::with_capacity(arr.len());
    for x in arr {
        let s = x.as_str()?;
        members.push(js_trim(s).to_string());
    }
    Some(PolicyGroup { kind, members })
}

/// `_extBuildPolicyGroupUri(type, uris)`.
pub fn build_policy_group_uri(kind: &str, uris: &[String]) -> String {
    let json = serde_json::to_string(
        &uris
            .iter()
            .map(|s| Value::String(s.clone()))
            .collect::<Vec<_>>(),
    )
    .unwrap_or_else(|_| "[]".to_string());
    format!(
        "policygroup://localhost/?type={}&members={}",
        encode_uri_component(kind),
        encode_uri_component(&json)
    )
}

// ---------------------------------------------------------------------------
// _extResolveUri
// ---------------------------------------------------------------------------

/// `_extChainEntry(rawUri)`.
fn ext_chain_entry(raw_uri: &str) -> Option<Value> {
    let first = parse_chain_hops(raw_uri).into_iter().next()?;
    parse_proxy_uri(&first)
}

fn protocol_of(node: &Value) -> String {
    match node.get("protocol") {
        Some(Value::String(s)) => s.clone(),
        Some(v) => js_to_string(v),
        None => String::new(),
    }
}

fn raw_uri_of(node: &Value) -> String {
    prop_str(node, "rawUri")
}

fn resolve_one(
    u: &str,
    in_chain: bool,
    profiles: &Value,
    may_use_nodes: bool,
    lang: &str,
) -> Result<Value, String> {
    let nodeid_re = Regex::new(r"(?i)^nodeid://").unwrap();
    if nodeid_re.is_match(u) {
        if !may_use_nodes {
            return Err(crate::i18n::lookup(lang, "ext_err_nodeid_denied"));
        }
        let id = js_trim(u.get(9..).unwrap_or(""));
        let Some(n) = find_node_by_id(profiles, id) else {
            return Err(crate::i18n::lookup(lang, "ext_err_nodeid_unknown"));
        };
        if in_chain && protocol_of(&n) == "chain" {
            return Err(crate::i18n::lookup(lang, "ext_err_bad_uri"));
        }
        return Ok(n);
    }
    parse_proxy_uri(u).ok_or_else(|| crate::i18n::lookup(lang, "ext_err_bad_uri"))
}

/// `_extResolveUri(req)`. `may_use_nodes` is the already-checked
/// `native && ksu.nodeAccessLevel(caller)` condition; `local_addresses` is the
/// parsed `ksu.localAddresses()` JSON (or `None`).
pub fn ext_resolve_uri(
    req: &Value,
    profiles: &Value,
    local_addresses: Option<&Value>,
    may_use_nodes: bool,
    lang: &str,
) -> Value {
    let uri_raw = match req.get("uri") {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    };
    let uri = js_trim(&uri_raw).to_string();
    let bad = || json!({ "ok": false, "error": crate::i18n::lookup(lang, "ext_err_bad_uri") });
    let freedom_re = Regex::new(r"(?i)^freedom://").unwrap();
    let chain_re = Regex::new(r"(?i)^chain://").unwrap();
    let pgroup_re = Regex::new(r"(?i)^policygroup://").unwrap();
    let forbidden_chain_hop = Regex::new(r"(?i)^(chain|freedom)://").unwrap();
    let forbidden_pg_member = Regex::new(r"(?i)^(chain|freedom|policygroup|pgroup)://").unwrap();

    if freedom_re.is_match(&uri) {
        return json!({
            "ok": true,
            "rawUri": DIRECT_NODE_URI,
            "node": { "protocol": "freedom", "address": "", "port": "" },
            "entry": Value::Null,
            "text": crate::i18n::lookup(lang, "ext_node_direct"),
        });
    }
    if chain_re.is_match(&uri) {
        let hops = parse_chain_hops(&uri);
        if hops.len() < mv2r_core::chain::CHAIN_MIN_HOPS
            || hops.len() > mv2r_core::chain::CHAIN_MAX_HOPS
        {
            return bad();
        }
        let mut nodes: Vec<Value> = Vec::new();
        for h in &hops {
            if forbidden_chain_hop.is_match(h) {
                return bad();
            }
            match resolve_one(h, true, profiles, may_use_nodes, lang) {
                Ok(n) => nodes.push(n),
                Err(e) => return json!({ "ok": false, "error": e }),
            }
        }
        let raw_uris: Vec<String> = nodes.iter().map(raw_uri_of).collect();
        let protos: Vec<String> = nodes
            .iter()
            .map(|n| protocol_of(n).to_uppercase())
            .collect();
        let text = crate::i18n::tr_for(
            lang,
            "ext_node_chain",
            &[
                ("n", &nodes.len().to_string()),
                ("protos", &protos.join(" → ")),
            ],
        );
        return json!({
            "ok": true,
            "rawUri": build_chain_uri(&raw_uris),
            "node": nodes.last().cloned().unwrap_or(Value::Null),
            "entry": nodes.first().cloned().unwrap_or(Value::Null),
            "text": text,
        });
    }
    if pgroup_re.is_match(&uri) {
        let Some(g) = parse_policy_group(&uri) else {
            return bad();
        };
        let mut nodes: Vec<Value> = Vec::new();
        for m in &g.members {
            if forbidden_pg_member.is_match(m) {
                return bad();
            }
            match resolve_one(m, true, profiles, may_use_nodes, lang) {
                Ok(n) => nodes.push(n),
                Err(e) => return json!({ "ok": false, "error": e }),
            }
        }
        let uris: Vec<String> = nodes.iter().map(raw_uri_of).collect();
        let entry = nodes
            .iter()
            .find(|n| ext_is_local_target(&prop_str(n, "address"), local_addresses))
            .cloned()
            .or_else(|| nodes.first().cloned())
            .unwrap_or(Value::Null);
        let log_uri = build_policy_group_uri(&g.kind, &uris);
        let text = crate::i18n::tr_for(
            lang,
            "ext_node_policygroup",
            &[("type", &g.kind), ("n", &nodes.len().to_string())],
        );
        return json!({
            "ok": true,
            "rawUri": format!("pgroup://{EXT_PG_ID}"),
            "node": nodes.first().cloned().unwrap_or(Value::Null),
            "entry": entry,
            "group": { "id": EXT_PG_ID, "type": g.kind, "uris": uris },
            "logUri": log_uri,
            "text": text,
        });
    }
    let node = match resolve_one(&uri, false, profiles, may_use_nodes, lang) {
        Ok(n) => n,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    let proto = protocol_of(&node);
    let raw_uri = raw_uri_of(&node);
    let entry = if proto == "chain" {
        ext_chain_entry(&raw_uri).unwrap_or_else(|| node.clone())
    } else {
        node.clone()
    };
    let text = if proto == "chain" {
        let hops = parse_chain_hops(&raw_uri);
        let protos: Vec<String> = hops
            .iter()
            .map(|h| h.split("://").next().unwrap_or("").to_uppercase())
            .collect();
        crate::i18n::tr_for(
            lang,
            "ext_node_chain",
            &[
                ("n", &hops.len().to_string()),
                ("protos", &protos.join(" → ")),
            ],
        )
    } else {
        format!(
            "{} · {}:{}",
            proto,
            js_to_string(node.get("address").unwrap_or(&Value::Null)),
            js_to_string(node.get("port").unwrap_or(&Value::Null))
        )
    };
    json!({
        "ok": true,
        "rawUri": raw_uri,
        "node": node,
        "entry": entry,
        "text": text,
    })
}

// ---------------------------------------------------------------------------
// overrides / settings merging
// ---------------------------------------------------------------------------

/// `_extOvSections(ov)`.
pub fn ext_ov_sections(ov: &Value) -> Vec<&'static str> {
    OV_SECTIONS
        .iter()
        .copied()
        .filter(|k| match ov.get(*k) {
            Some(v) if truthy(Some(v)) => match v.as_array() {
                Some(a) => !a.is_empty(),
                None => true,
            },
            _ => false,
        })
        .collect()
}

fn assign_object(target: &mut Map<String, Value>, src: &Value) {
    if let Some(o) = src.as_object() {
        for (k, v) in o {
            target.insert(k.clone(), v.clone());
        }
    } else if let Some(a) = src.as_array() {
        for (i, v) in a.iter().enumerate() {
            target.insert(i.to_string(), v.clone());
        }
    }
}

/// `_extSettingsText(merged)`.
pub fn ext_settings_text(merged: &Value) -> String {
    let mut m: Map<String, Value> = merged.as_object().cloned().unwrap_or_default();
    if m.get("extOutbounds")
        .map(|v| truthy(Some(v)))
        .unwrap_or(false)
    {
        m.remove("extOutbounds");
    }
    let mut text = mv2r_core::util::to_js_json(&Value::Object(m.clone()));
    if utf16_len(&text) > EXT_SETTINGS_SLIM_AT {
        if let Some(rules) = m.get("routingRules").and_then(Value::as_array) {
            let count = rules.len();
            m.insert("routingRulesCount".to_string(), json!(count));
            m.remove("routingRules");
            text = mv2r_core::util::to_js_json(&Value::Object(m));
        }
    }
    text
}

/// `^([A-Za-z][A-Za-z0-9+.-]*:\/\/).*$` with the `s` flag, replaced by
/// `$1***`.
pub fn mask_outbound_uri(uri: &str) -> String {
    let re = Regex::new(r"(?s)^([A-Za-z][A-Za-z0-9+.-]*://).*$").unwrap();
    if let Some(caps) = re.captures(uri) {
        format!("{}***", &caps[1])
    } else {
        uri.to_string()
    }
}

/// `_extOvForLog(ov)`.
pub fn ext_ov_for_log(ov: &Value) -> Value {
    let mut current = ov.clone();
    let routing = current.get("routing").cloned().unwrap_or(Value::Null);
    if truthy(Some(&routing)) {
        if let Some(outbounds) = routing.get("outbounds").and_then(Value::as_array) {
            let masked: Vec<Value> = outbounds
                .iter()
                .map(|o| {
                    let mut m = Map::new();
                    if let Some(name) = o.get("name") {
                        m.insert("name".to_string(), name.clone());
                    }
                    let uri = match o.get("uri") {
                        Some(v) if truthy(Some(v)) => js_to_string(v),
                        _ => String::new(),
                    };
                    m.insert("uri".to_string(), Value::String(mask_outbound_uri(&uri)));
                    Value::Object(m)
                })
                .collect();
            let mut r: Map<String, Value> = routing.as_object().cloned().unwrap_or_default();
            r.insert("outbounds".to_string(), Value::Array(masked));
            let mut top: Map<String, Value> = current.as_object().cloned().unwrap_or_default();
            top.insert("routing".to_string(), Value::Object(r));
            current = Value::Object(top);
        }
    }
    let full = mv2r_core::util::to_js_json(&current);
    if utf16_len(&full) <= EXT_OV_LOG_MAX {
        return current;
    }
    let routing_rules = current
        .get("routing")
        .filter(|r| truthy(Some(r)))
        .and_then(|r| r.get("rules"))
        .and_then(Value::as_array)
        .map(|a| a.len())
        .unwrap_or(0);
    let hosts = current
        .get("hosts")
        .filter(|h| truthy(Some(h)))
        .and_then(|h| h.get("entries"))
        .filter(|e| truthy(Some(e)))
        .and_then(|e| e.as_object())
        .map(|o| o.len())
        .unwrap_or(0);
    let assets = current
        .get("assets")
        .filter(|a| a.is_array())
        .cloned()
        .unwrap_or_else(|| json!([]));
    json!({
        "large": true,
        "routingRules": routing_rules,
        "hosts": hosts,
        "assets": assets,
    })
}

/// `_extMergeSettings(ov)` against an explicit user settings object.
pub fn ext_merge_settings(adv: &Value, ov: &Value) -> Value {
    let mut m: Map<String, Value> = match adv.as_object() {
        Some(o) => o.clone(),
        None => {
            let mut m = Map::new();
            assign_object(&mut m, adv);
            m
        }
    };
    if truthy(ov.get("traffic")) {
        if let Some(t) = ov.get("traffic") {
            // Overridden DNS lists must beat a built-in set: materialize the set,
            // then continue as Custom.
            let dns_keys = [
                "foreignDns",
                "directDns",
                "directDnsDomains",
                "dnsOutboundDomain",
            ];
            let has_dns = t
                .as_object()
                .map(|o| dns_keys.iter().any(|k| o.contains_key(*k)))
                .unwrap_or(false);
            if has_dns {
                let applied = mv2r_core::dns::apply_dns_preset(&Value::Object(m.clone()));
                if let Some(applied_map) = applied.as_object() {
                    m = applied_map.clone();
                    m.insert("dnsPreset".to_string(), Value::String("custom".to_string()));
                }
            }
            assign_object(&mut m, t);
        }
    }
    if truthy(ov.get("network")) {
        if let Some(n) = ov.get("network") {
            if let Some(no) = n.as_object() {
                for (k, v) in no {
                    if k != "bypassIfaces" {
                        m.insert(k.clone(), v.clone());
                    }
                }
            } else {
                assign_object(&mut m, n);
                m.remove("bypassIfaces");
            }
        }
    }
    if truthy(ov.get("exclude")) {
        let enabled = ov
            .get("exclude")
            .and_then(|e| e.get("enabled"))
            .map(|v| v != &Value::Bool(false))
            .unwrap_or(true);
        m.insert("excludeApps".to_string(), Value::Bool(enabled));
    }
    if truthy(ov.get("routing")) {
        if let Some(r) = ov.get("routing") {
            if let Some(ds) = r.get("domainStrategy").filter(|v| truthy(Some(v))) {
                m.insert("domainStrategy".to_string(), ds.clone());
            }
            if let Some(rules) = r.get("rules").and_then(Value::as_array) {
                let rules_val = if r.get("mode").and_then(Value::as_str) == Some("prepend") {
                    let mut out = rules.clone();
                    let existing = m.get("routingRules").cloned().unwrap_or(Value::Null);
                    match existing {
                        Value::Array(base) => out.extend(base),
                        v if truthy(Some(&v)) => out.push(v),
                        _ => {}
                    }
                    Value::Array(out)
                } else {
                    Value::Array(rules.clone())
                };
                m.insert("routingRules".to_string(), rules_val);
            }
            if let Some(outbounds) = r.get("outbounds").and_then(Value::as_array) {
                if !outbounds.is_empty() {
                    let mut ex = Map::new();
                    for o in outbounds {
                        let name_v = o.get("name");
                        let uri_v = o.get("uri");
                        if truthy(name_v) && truthy(uri_v) {
                            let name = js_to_string(name_v.unwrap_or(&Value::Null));
                            // JS `obj["__proto__"] = "string"` sets no own property.
                            if name != "__proto__" {
                                ex.insert(name, uri_v.cloned().unwrap_or(Value::Null));
                            }
                        }
                    }
                    m.insert("extOutbounds".to_string(), Value::Object(ex));
                }
            }
        }
    }
    Value::Object(m)
}

/// `_extMergeHostsText(ov)`; `hosts_file_text` is the current `hostsFileText`
/// (empty/missing treated as falsy).
pub fn ext_merge_hosts_text(ov: &Value, hosts_file_text: Option<&str>) -> Option<String> {
    let hosts = ov.get("hosts").filter(|h| truthy(Some(h)))?;
    let entries = hosts.get("entries").filter(|e| truthy(Some(e)))?;
    let entries_obj = entries.as_object()?;
    let mut pairs: Vec<(String, Vec<String>)> = Vec::new();
    for (domain, ips) in entries_obj {
        let list: Vec<String> = match ips {
            Value::Array(a) => a.iter().map(js_to_string).collect(),
            other => vec![js_to_string(other)],
        };
        pairs.push((domain.clone(), list));
    }
    if hosts.get("mode").and_then(Value::as_str) != Some("merge") {
        return Some(mv2r_core::hosts::serialize_hosts_file(&pairs));
    }
    let mut lines: Vec<String> = Vec::new();
    for (domain, ips) in &pairs {
        for ip in ips {
            lines.push(format!("{ip}\t{domain}"));
        }
    }
    let base = match hosts_file_text {
        Some(t) if !t.is_empty() => t.to_string(),
        _ => mv2r_core::hosts::serialize_hosts_file(&[]),
    };
    let trimmed = base.trim_end_matches('\n');
    let mut out = format!("{trimmed}\n");
    out.push_str(&lines.join("\n"));
    if !lines.is_empty() {
        out.push('\n');
    }
    Some(out)
}

/// `sanitizeBypassIfaceList(raw)` from main.js.
pub fn sanitize_bypass_iface_list(raw: &str) -> String {
    let re = Regex::new(r"[,\s]+").unwrap();
    re.split(raw)
        .map(js_trim)
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(",")
}

/// Pure part of `_extBypassContent(ov)`. `existing_text` is the current
/// `bypassIface.txt` content (only read when `bypassIfaces` is undefined);
/// `current_bypass_vpn` is `advSettings.bypassVpnService`.
pub fn ext_bypass_content(
    ov: &Value,
    existing_text: &str,
    current_bypass_vpn: bool,
) -> Option<String> {
    let n = ov.get("network").filter(|v| truthy(Some(v)))?;
    let has_ifaces = n.get("bypassIfaces").is_some();
    let has_vpn = n.get("bypassVpnService").is_some();
    if !has_ifaces && !has_vpn {
        return None;
    }
    let mut list: Vec<String> = if has_ifaces {
        match n.get("bypassIfaces") {
            Some(Value::Array(a)) => a.iter().map(js_to_string).collect(),
            // Sanitized overrides always carry an array; a non-array would
            // throw in JS (`.filter` on the sliced value) — refuse instead.
            _ => return None,
        }
    } else {
        let sanitized = sanitize_bypass_iface_list(existing_text);
        sanitized
            .split(',')
            .filter(|x| !x.is_empty() && *x != VPN_IFACE_PATTERN)
            .map(|s| s.to_string())
            .collect()
    };
    let vpn = match n.get("bypassVpnService") {
        Some(v) => truthy(Some(v)),
        None => current_bypass_vpn,
    };
    list.retain(|x| x != VPN_IFACE_PATTERN);
    if vpn {
        list.push(VPN_IFACE_PATTERN.to_string());
    }
    if list.is_empty() {
        Some("-".to_string())
    } else {
        Some(list.join(","))
    }
}

/// Pure part of `_extExcludeListContent(ov)`. `current_text` is the user's
/// `excludelist.txt` (only read in `add` mode).
pub fn ext_exclude_list_content(ov: &Value, current_text: &str) -> Option<String> {
    let e = ov.get("exclude").filter(|v| truthy(Some(v)))?;
    let mut apps: Vec<String> = match e.get("apps") {
        Some(Value::Array(a)) => a.iter().map(js_to_string).collect(),
        _ => Vec::new(),
    };
    if e.get("mode").and_then(Value::as_str) == Some("add") {
        let have: Vec<String> = current_text
            .split('\n')
            .map(|x| js_trim(x).to_string())
            .filter(|x| !x.is_empty())
            .collect();
        let mut out = have.clone();
        for a in apps {
            if !have.contains(&a) {
                out.push(a);
            }
        }
        apps = out;
    }
    if apps.is_empty() {
        Some(String::new())
    } else {
        Some(format!("{}\n", apps.join("\n")))
    }
}

/// `_extHandleConnectInner`'s warning list.
#[allow(clippy::too_many_arguments)]
pub fn ext_warnings(
    req: &Value,
    resolved: Option<&Value>,
    raw_uri: &str,
    has_uri: bool,
    name: &str,
    entry: Option<&Value>,
    excludes: &[String],
    ov: &Value,
    local_addresses: Option<&Value>,
    lang: &str,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let plain_of = |f: fn(&str) -> bool| -> bool {
        if let Some(group) = resolved
            .and_then(|r| r.get("group"))
            .filter(|g| truthy(Some(g)))
        {
            if let Some(uris) = group.get("uris").and_then(Value::as_array) {
                return uris.iter().any(|u| f(&js_to_string(u)));
            }
            return false;
        }
        f(raw_uri)
    };
    if has_uri && plain_of(is_plain_vless_uri) {
        warnings.push(crate::i18n::tr_for(
            lang,
            "warn_plain_vless",
            &[("name", name)],
        ));
    }
    if has_uri && plain_of(is_plain_trojan_uri) {
        warnings.push(crate::i18n::tr_for(
            lang,
            "warn_plain_trojan",
            &[("name", name)],
        ));
    }
    if let Some(entry) = entry {
        if ext_is_local_target(&prop_str(entry, "address"), local_addresses) && excludes.is_empty()
        {
            warnings.push(crate::i18n::lookup(lang, "ext_warn_loop"));
        }
    }
    let sections = ext_ov_sections(ov);
    if !sections.is_empty() && req.get("trusted") != Some(&Value::Bool(true)) {
        warnings.push(crate::i18n::tr_for(
            lang,
            "ext_warn_overrides",
            &[("sections", &sections.join(", "))],
        ));
    }
    if let Some(routing) = ov.get("routing").filter(|r| truthy(Some(r))) {
        if let Some(outbounds) = routing.get("outbounds").and_then(Value::as_array) {
            for o in outbounds {
                let oname = js_to_string(o.get("name").unwrap_or(&Value::Null));
                let label = format!("{name} / {oname}");
                let uri = js_to_string(o.get("uri").unwrap_or(&Value::Null));
                if is_plain_vless_uri(&uri) {
                    warnings.push(crate::i18n::tr_for(
                        lang,
                        "warn_plain_vless",
                        &[("name", &label)],
                    ));
                }
                if is_plain_trojan_uri(&uri) {
                    warnings.push(crate::i18n::tr_for(
                        lang,
                        "warn_plain_trojan",
                        &[("name", &label)],
                    ));
                }
            }
        }
    }
    if let Some(Value::Array(assets)) = ov.get("assets") {
        if !assets.is_empty() && req.get("trusted") != Some(&Value::Bool(true)) {
            let files: Vec<String> = assets
                .iter()
                .map(|a| {
                    let name = js_to_string(a.get("name").unwrap_or(&Value::Null));
                    let sha = match a.get("sha256") {
                        Some(v) if truthy(Some(v)) => truncate_utf16(&js_to_string(v), 12),
                        _ => "?".to_string(),
                    };
                    format!("{name} ({sha})")
                })
                .collect();
            warnings.push(crate::i18n::tr_for(
                lang,
                "ext_warn_assets",
                &[("files", &files.join(", "))],
            ));
        }
    }
    warnings
}

/// `auto = silent || (req.trusted === true && !warnings.length &&
/// excludes.every(p => p === req.caller))`.
pub fn ext_is_auto(silent: bool, req: &Value, warnings_len: usize, excludes: &[String]) -> bool {
    if silent {
        return true;
    }
    let caller = req.get("caller");
    req.get("trusted") == Some(&Value::Bool(true))
        && warnings_len == 0
        && excludes
            .iter()
            .all(|p| caller == Some(&Value::String(p.clone())))
}

/// `logWhat` for the app log.
pub fn ext_log_what(resolved: Option<&Value>, name: &str, ov: &Value) -> String {
    let base = resolved
        .and_then(|r| r.get("text"))
        .filter(|t| truthy(Some(t)))
        .map(js_to_string)
        .unwrap_or_else(|| name.to_string());
    let ov_names = ext_ov_sections(ov).join(", ");
    if ov_names.is_empty() {
        base
    } else {
        format!("{base} · {ov_names}")
    }
}

/// `session.json` document written into `OVERRIDE_DIR`.
#[allow(clippy::too_many_arguments)]
pub fn ext_session_json(
    req: &Value,
    raw_uri: &str,
    node_from_app: bool,
    name: &str,
    excludes: &[String],
    sections: &[&str],
    ov: &Value,
) -> Value {
    json!({
        "rawUri": raw_uri,
        "nodeFromApp": node_from_app,
        "name": name,
        "caller": prop_str(req, "caller"),
        "callerLabel": prop_str(req, "callerLabel"),
        "source": prop_str(req, "source"),
        "sections": sections,
        "overrides": ext_ov_for_log(ov),
        "exclude": excludes,
    })
}

// ---------------------------------------------------------------------------
// Access permissions tab helpers
// ---------------------------------------------------------------------------

/// `hasGrant` in renderAccessTab.
pub fn access_has_grant(app: &Value) -> bool {
    app.get("connect") != Some(&Value::Bool(false)) || truthy(app.get("nodes"))
}

/// Badges of an app card (without the locale-dependent "since" badge).
pub fn access_badges_base(app: &Value, lang: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let nodes = app.get("nodes");
    if app.get("connect") != Some(&Value::Bool(false)) {
        out.push(("ok", crate::i18n::lookup(lang, "access_badge_allowed")));
    } else if !truthy(nodes) {
        out.push(("", crate::i18n::lookup(lang, "access_badge_ask")));
    }
    if nodes == Some(&Value::String("full".to_string())) {
        out.push(("warn", crate::i18n::lookup(lang, "access_badge_nodes_full")));
    } else if nodes == Some(&Value::String("anonymous".to_string())) {
        out.push((
            "ok",
            crate::i18n::lookup(lang, "access_badge_nodes_anonymous"),
        ));
    }
    if app.get("installed") == Some(&Value::Bool(false)) {
        out.push(("warn", crate::i18n::lookup(lang, "access_not_installed")));
    }
    out
}

/// `list.sort((a, b) => String(a.label).localeCompare(String(b.label)))`
/// approximation (case-insensitive) followed by the search filter.
pub fn filter_trusted(list: &mut [Value], query: &str) -> Vec<Value> {
    list.sort_by(|a, b| {
        let la = js_to_string(a.get("label").unwrap_or(&Value::Null)).to_lowercase();
        let lb = js_to_string(b.get("label").unwrap_or(&Value::Null)).to_lowercase();
        la.cmp(&lb)
    });
    let q = js_trim(query).to_lowercase();
    if q.is_empty() {
        return list.to_vec();
    }
    list.iter()
        .filter(|a| {
            let label = match a.get("label") {
                Some(v) if truthy(Some(v)) => js_to_string(v),
                _ => String::new(),
            };
            let pkg = js_to_string(a.get("pkg").unwrap_or(&Value::Null));
            format!("{label} {pkg}").to_lowercase().contains(&q)
        })
        .cloned()
        .collect()
}

/// `_APPLOG_BAD.has(kind)`.
pub fn applog_is_bad(kind: &str) -> bool {
    APP_LOG_BAD.contains(&kind)
}

/// Text of an app-log entry: the localized `applog_<kind>` string when the
/// current language has that key, else the raw kind.
pub fn applog_text(kind: &str, lang: &str) -> String {
    let key = format!("applog_{kind}");
    if crate::i18n::has_key(lang, &key) {
        crate::i18n::lookup(lang, &key)
    } else {
        kind.to_string()
    }
}

#[allow(dead_code)]
fn _is_ws(c: char) -> bool {
    is_js_whitespace(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node_uri(uri: &str) -> Value {
        parse_proxy_uri(uri).expect("valid node uri")
    }

    #[test]
    fn state_parsing_defaults_to_inactive() {
        assert_eq!(
            ext_state_from_json("{\"active\":true,\"name\":\"n\"}")["name"],
            json!("n")
        );
        assert_eq!(
            ext_state_from_json("{\"active\":false}"),
            json!({"active": false})
        );
        assert_eq!(ext_state_from_json("null"), json!({"active": false}));
        assert_eq!(ext_state_from_json("not json"), json!({"active": false}));
    }

    #[test]
    fn remark_and_display_name_rules() {
        let vless = node_uri("vless://uuid@example.com:443?security=tls#My%20Node");
        assert_eq!(ext_remark(&vless), "My Node");
        assert_eq!(ext_display_name(&json!({}), Some(&vless), "en"), "My Node");
        assert_eq!(
            ext_display_name(&json!({ "name": "  a   b  " }), Some(&vless), "en"),
            "a b"
        );
        // generic remarks are ignored; address falls back
        let socks = node_uri("socks://127.0.0.1:1080#SOCKS");
        assert_eq!(ext_remark(&socks), "");
        assert_eq!(
            ext_display_name(&json!({}), Some(&socks), "en"),
            "127.0.0.1"
        );
        // callerLabel wins over remark; unnamed fallback
        assert_eq!(
            ext_display_name(&json!({ "callerLabel": "App X" }), Some(&vless), "en"),
            "App X"
        );
        let empty_addr = json!({"protocol": "freedom", "address": "", "port": ""});
        assert_eq!(
            ext_display_name(&json!({}), Some(&empty_addr), "en"),
            crate::i18n::lookup("en", "ext_unnamed")
        );
        // without a remark or given name the node address is shown
        let unnamed = node_uri("vless://uuid@example.com:443?security=tls");
        assert_eq!(
            ext_display_name(&json!({}), Some(&unnamed), "en"),
            "example.com"
        );
        // 60-char cap
        let long = "x".repeat(100);
        assert_eq!(
            ext_display_name(&json!({ "name": long }), None, "en").len(),
            60
        );
    }

    #[test]
    fn local_target_and_excludes() {
        let locals = json!([{"addr": "192.168.1.5"}, {"addr": "127.0.0.2"}]);
        assert!(ext_is_local_target("127.0.0.1", None));
        assert!(ext_is_local_target("[::1]", None));
        assert!(ext_is_local_target("LOCALHOST", None));
        assert!(ext_is_local_target("192.168.1.5", Some(&locals)));
        assert!(!ext_is_local_target("192.168.1.6", Some(&locals)));
        assert!(!ext_is_local_target("", None));
        // entry using local address adds native caller
        let entry = json!({"address": "127.0.0.1"});
        let req = json!({"exclude": ["com.a", "com.huskydg.magicv2ray"], "caller": "com.b", "browser": false});
        assert_eq!(
            ext_excludes(&req, Some(&entry), None),
            vec!["com.a", "com.b"]
        );
        // browser callers are not auto-excluded
        let req_b = json!({"exclude": ["com.a", "com.a"], "caller": "com.b", "browser": true});
        assert_eq!(ext_excludes(&req_b, Some(&entry), None), vec!["com.a"]);
        // remote target does not add caller
        let remote = json!({"address": "example.com"});
        assert_eq!(ext_excludes(&req, Some(&remote), None), vec!["com.a"]);
    }

    #[test]
    fn policy_group_parse_and_build() {
        let members = json!([
            "vless://uuid@example.com:443?security=tls#A",
            "trojan://pass@example.org:443?security=tls#B"
        ]);
        let uri = build_policy_group_uri(
            "leastPing",
            &[
                members[0].as_str().unwrap().into(),
                members[1].as_str().unwrap().into(),
            ],
        );
        let g = parse_policy_group(&uri).expect("parses");
        assert_eq!(g.kind, "leastPing");
        assert_eq!(g.members.len(), 2);
        assert_eq!(g.members[0], members[0].as_str().unwrap());
        // default type
        let g2 =
            parse_policy_group("policygroup://localhost/?members=%5B%22a%22%2C%22b%22%5D").unwrap();
        assert_eq!(g2.kind, "random");
        // bad type, count, type of member
        assert!(parse_policy_group(
            "policygroup://localhost/?type=bogus&members=%5B%22a%22%2C%22b%22%5D"
        )
        .is_none());
        assert!(parse_policy_group("policygroup://localhost/?members=%5B%22a%22%5D").is_none());
        assert!(parse_policy_group("policygroup://localhost/?members=nope").is_none());
        assert!(parse_policy_group("policygroup://localhost/?members=%5B1%2C2%5D").is_none());
        let many: Vec<String> = (0..257).map(|i| format!("\"n{i}\"")).collect();
        let too_many = format!(
            "policygroup://localhost/?members=%5B{}%5D",
            encode_uri_component(&format!("[{}]", many.join(",")))
        );
        assert!(parse_policy_group(&too_many).is_none());
    }

    #[test]
    fn resolve_uri_variants() {
        let profiles = json!({
            "main": { "nodes": [
                {"id": "n1", "name": "Saved", "protocol": "vless", "address": "saved.example", "port": "443", "rawUri": "vless://uuid@saved.example:443?security=tls#Saved"},
                {"id": "g1", "name": "Group", "protocol": "vless", "rawUri": "pgroup://x", "pg": {"type": "random"}}
            ]}
        });
        let req = json!({"uri": "vless://uuid@example.com:443?security=tls#A"});
        let r = ext_resolve_uri(&req, &profiles, None, false, "en");
        assert_eq!(r["ok"], json!(true));
        assert_eq!(r["text"], json!("vless · example.com:443"));
        assert_eq!(
            r["rawUri"],
            json!("vless://uuid@example.com:443?security=tls#A")
        );

        let freed = ext_resolve_uri(
            &json!({"uri": "freedom://localhost"}),
            &profiles,
            None,
            false,
            "en",
        );
        assert_eq!(freed["rawUri"], json!(DIRECT_NODE_URI));
        assert_eq!(freed["entry"], Value::Null);
        assert_eq!(freed["node"]["protocol"], json!("freedom"));

        // chain of two hops
        let hop1 = "vless://uuid@a.example:443?security=tls#H1";
        let hop2 = "trojan://pass@b.example:443?security=tls#H2";
        let chain_uri = build_chain_uri(&[hop1.to_string(), hop2.to_string()]);
        let chain = ext_resolve_uri(&json!({"uri": chain_uri}), &profiles, None, false, "en");
        assert_eq!(chain["ok"], json!(true));
        assert_eq!(
            chain["text"],
            json!(crate::i18n::tr_for(
                "en",
                "ext_node_chain",
                &[("n", "2"), ("protos", "VLESS → TROJAN")]
            ))
        );
        assert_eq!(chain["entry"]["protocol"], json!("vless"));
        assert_eq!(chain["node"]["protocol"], json!("trojan"));
        // forbidden hops
        let bad_chain = build_chain_uri(&["freedom://x".into(), hop2.into()]);
        assert_eq!(
            ext_resolve_uri(&json!({"uri": bad_chain}), &profiles, None, false, "en")["ok"],
            json!(false)
        );

        // policygroup with local member first -> entry is the local one
        let pg = build_policy_group_uri(
            "roundRobin",
            &[hop1.to_string(), "socks://127.0.0.1:4311".to_string()],
        );
        let pg_res = ext_resolve_uri(&json!({"uri": pg}), &profiles, None, false, "en");
        assert_eq!(pg_res["ok"], json!(true));
        assert_eq!(pg_res["rawUri"], json!("pgroup://mvext"));
        assert_eq!(pg_res["entry"]["protocol"], json!("socks"));
        assert_eq!(pg_res["group"]["type"], json!("roundRobin"));
        assert_eq!(pg_res["group"]["uris"].as_array().unwrap().len(), 2);
        assert!(pg_res["logUri"]
            .as_str()
            .unwrap()
            .starts_with("policygroup://localhost/?type=roundRobin&members="));

        // nodeid:// denied without permission, allowed with it, unknown id
        let denied = ext_resolve_uri(&json!({"uri": "nodeid://n1"}), &profiles, None, false, "en");
        assert_eq!(denied["ok"], json!(false));
        assert_eq!(
            denied["error"],
            json!(crate::i18n::lookup("en", "ext_err_nodeid_denied"))
        );
        let ok = ext_resolve_uri(&json!({"uri": "nodeid://n1"}), &profiles, None, true, "en");
        assert_eq!(ok["ok"], json!(true));
        assert_eq!(ok["text"], json!("vless · saved.example:443"));
        let unknown = ext_resolve_uri(&json!({"uri": "nodeid://zz"}), &profiles, None, true, "en");
        assert_eq!(
            unknown["error"],
            json!(crate::i18n::lookup("en", "ext_err_nodeid_unknown"))
        );
        // group node is not a node
        assert!(find_node_by_id(&profiles, "g1").is_none());
        assert!(find_node_by_id(&profiles, "n1").is_some());
        // bad uri
        let bad = ext_resolve_uri(&json!({"uri": "nope://x"}), &profiles, None, false, "en");
        assert_eq!(bad["ok"], json!(false));
    }

    #[test]
    fn settings_text_and_override_log_projection() {
        let merged =
            json!({"a": 1, "extOutbounds": {"x": "vless://u@h:1"}, "routingRules": [{"x": 1}]});
        let text = ext_settings_text(&merged);
        assert!(!text.contains("extOutbounds"));
        assert!(text.contains("\"a\":1"));
        // slim path (> 1 MB text)
        let big: Vec<Value> = (0..40_000)
            .map(|i| json!({"remarks": format!("rule-number-{i:06}-padding-padding-padding")}))
            .collect();
        let merged_big = json!({"a": 1, "routingRules": big, "extOutbounds": {"k": "v"}});
        let text_big = ext_settings_text(&merged_big);
        assert!(text_big.len() < 1000, "slimmed: {}", text_big.len());
        assert!(text_big.contains("\"routingRulesCount\":40000"));
        assert!(!text_big.contains("routingRules\""));
        assert!(!text_big.contains("extOutbounds"));

        let ov = json!({
            "traffic": {"mux": false},
            "routing": {"outbounds": [
                {"name": "out1", "uri": "vless://secret@host:443?x=1"},
                {"name": "out2", "uri": "not a uri"},
                {"uri": "trojan://pw@h:443"}
            ]}
        });
        let logged = ext_ov_for_log(&ov);
        assert_eq!(
            logged["routing"]["outbounds"][0]["uri"],
            json!("vless://***")
        );
        assert_eq!(logged["routing"]["outbounds"][1]["uri"], json!("not a uri"));
        assert_eq!(logged["routing"]["outbounds"][1]["name"], json!("out2"));
        assert!(logged["routing"]["outbounds"][2].get("name").is_none());
        assert_eq!(
            logged["routing"]["outbounds"][2]["uri"],
            json!("trojan://***")
        );

        // large collapse
        let big_rules: Vec<Value> = (0..3000)
            .map(|i| json!({"remarks": format!("rule-{i:05}-padding-padding-padding-padding")}))
            .collect();
        let big_ov = json!({
            "routing": {"rules": big_rules.clone()},
            "hosts": {"entries": {"a.com": ["1.1.1.1"], "b.com": ["2.2.2.2"]}},
            "assets": [{"name": "geoip.dat"}]
        });
        let log = ext_ov_for_log(&big_ov);
        assert_eq!(
            log,
            json!({
                "large": true,
                "routingRules": 3000,
                "hosts": 2,
                "assets": [{"name": "geoip.dat"}]
            })
        );
    }

    #[test]
    fn merge_settings_and_hosts() {
        let adv = json!({
            "mux": true, "bypassIfaces": "old", "excludeApps": false,
            "routingRules": [{"r": "base1"}, {"r": "base2"}], "domainStrategy": "AsIs"
        });
        let ov = json!({
            "traffic": {"mux": false, "sniffing": true},
            "network": {"bypassIfaces": "wlan0", "bypassVpnService": true, "enableIPv6": false},
            "exclude": {"enabled": false, "apps": ["com.a"]},
            "routing": {"domainStrategy": "IPIfNonMatch", "mode": "prepend", "rules": [{"r": "new"}],
                        "outbounds": [{"name": "o1", "uri": "vless://x"}, {"name": "__proto__", "uri": "trojan://y"}]}
        });
        let m = ext_merge_settings(&adv, &ov);
        assert_eq!(m["mux"], json!(false));
        assert_eq!(m["sniffing"], json!(true));
        assert_eq!(m["bypassIfaces"], json!("old")); // destructured away, not copied
        assert_eq!(m["bypassVpnService"], json!(true));
        assert_eq!(m["enableIPv6"], json!(false));
        assert_eq!(m["excludeApps"], json!(false));
        assert_eq!(m["domainStrategy"], json!("IPIfNonMatch"));
        assert_eq!(
            m["routingRules"],
            json!([{"r": "new"}, {"r": "base1"}, {"r": "base2"}])
        );
        assert_eq!(m["extOutbounds"], json!({"o1": "vless://x"}));
        // replace mode + missing enabled => true
        let ov2 = json!({"exclude": {}, "routing": {"rules": [{"r": "only"}]}});
        let m2 = ext_merge_settings(&adv, &ov2);
        assert_eq!(m2["routingRules"], json!([{"r": "only"}]));
        assert_eq!(m2["excludeApps"], json!(true));
        // outbounds only set when non-empty array
        let m3 = ext_merge_settings(&adv, &json!({"routing": {"outbounds": []}}));
        assert!(m3.get("extOutbounds").is_none());

        // hosts: replace and merge
        let hov =
            json!({"hosts": {"entries": {"a.com": "1.2.3.4", "b.com": ["5.6.7.8", "9.9.9.9"]}}});
        let replace = ext_merge_hosts_text(&hov, Some("existing\n")).unwrap();
        assert_eq!(
            replace,
            mv2r_core::hosts::serialize_hosts_file(&[
                ("a.com".to_string(), vec!["1.2.3.4".to_string()]),
                (
                    "b.com".to_string(),
                    vec!["5.6.7.8".to_string(), "9.9.9.9".to_string()]
                ),
            ])
        );
        assert!(replace.contains("1.2.3.4\ta.com\n5.6.7.8\tb.com\n9.9.9.9\tb.com\n"));
        let merge = ext_merge_hosts_text(
            &json!({"hosts": {"mode": "merge", "entries": {"c.com": ["1.1.1.1"]}}}),
            Some("base\n\n"),
        )
        .unwrap();
        assert_eq!(merge, "base\n1.1.1.1\tc.com\n");
        let merge_empty = ext_merge_hosts_text(
            &json!({"hosts": {"mode": "merge", "entries": {"c.com": []}}}),
            Some("base"),
        )
        .unwrap();
        assert_eq!(merge_empty, "base\n");
        assert!(ext_merge_hosts_text(&json!({"hosts": {"entries": null}}), None).is_none());
        assert!(ext_merge_hosts_text(&json!({}), None).is_none());
    }

    #[test]
    fn bypass_and_exclude_content() {
        // no network section -> None
        assert!(ext_bypass_content(&json!({}), "x", true).is_none());
        // explicit bypassIfaces list, vpn inherited from adv
        let ov = json!({"network": {"bypassIfaces": ["wlan0", "tun+"]}});
        assert_eq!(ext_bypass_content(&ov, "", true).unwrap(), "wlan0,tun+");
        assert_eq!(ext_bypass_content(&ov, "", false).unwrap(), "wlan0");
        // only bypassVpnService -> reads existing file
        let ov2 = json!({"network": {"bypassVpnService": false}});
        assert_eq!(
            ext_bypass_content(&ov2, "eth0, tun+ ,wlan1", true).unwrap(),
            "eth0,wlan1"
        );
        // empty list -> "-"
        assert_eq!(ext_bypass_content(&ov2, "", false).unwrap(), "-");
        let ov3 = json!({"network": {"bypassIfaces": [], "bypassVpnService": false}});
        assert_eq!(ext_bypass_content(&ov3, "", true).unwrap(), "-");

        // exclude list
        assert!(ext_exclude_list_content(&json!({}), "").is_none());
        assert_eq!(
            ext_exclude_list_content(&json!({"exclude": {"apps": ["com.a", "com.b"]}}), "com.c")
                .unwrap(),
            "com.a\ncom.b\n"
        );
        assert_eq!(
            ext_exclude_list_content(&json!({"exclude": {"apps": []}}), "").unwrap(),
            ""
        );
        // add mode merges existing lines, dedupes only against existing
        let add_ov = json!({"exclude": {"mode": "add", "apps": ["com.b", "com.c", "com.c"]}});
        assert_eq!(
            ext_exclude_list_content(&add_ov, "com.a\n\ncom.b\n").unwrap(),
            "com.a\ncom.b\ncom.c\ncom.c\n"
        );
    }

    #[test]
    fn warnings_and_auto_trust() {
        let resolved = json!({"text": "vless · h:1"});
        let req = json!({"trusted": false});
        let ov = json!({"traffic": {"mux": false}, "assets": [{"name": "geoip.dat", "sha256": "abcdef0123456789"}]});
        let entry_local = json!({"address": "127.0.0.1", "protocol": "socks"});
        let w = ext_warnings(
            &req,
            Some(&resolved),
            "vless://u@h:1",
            true,
            "Node",
            Some(&entry_local),
            &[],
            &ov,
            None,
            "en",
        );
        assert_eq!(w.len(), 4, "{w:?}");
        assert!(w[0].contains("VLESS"));
        assert_eq!(w[1], crate::i18n::lookup("en", "ext_warn_loop"));
        assert!(w[2].contains("traffic"));
        assert!(w[3].contains("geoip.dat (abcdef012345)"));

        // trojan plain with custom outbound
        let ov2 = json!({"routing": {"outbounds": [{"name": "o", "uri": "trojan://p@h:443"}]}});
        let w2 = ext_warnings(
            &json!({"trusted": true}),
            Some(&resolved),
            "trojan://p@h:443",
            true,
            "N",
            None,
            &["com.caller".to_string()],
            &ov2,
            None,
            "en",
        );
        assert_eq!(w2.len(), 2, "{w2:?}");
        assert!(w2[0].contains("N"));
        assert!(w2[1].contains("N / o"));

        // group plain check uses group.uris
        let group = json!({"group": {"uris": ["vless://u@h:1", "socks://127.0.0.1:1"]}});
        let w3 = ext_warnings(
            &json!({"trusted": true}),
            Some(&group),
            "pgroup://mvext",
            true,
            "G",
            None,
            &[],
            &json!({}),
            None,
            "en",
        );
        assert_eq!(w3.len(), 1);
        assert!(w3[0].contains("G"));

        // auto trust
        let caller_req = json!({"trusted": true, "caller": "com.a"});
        assert!(ext_is_auto(true, &req, 5, &[]));
        assert!(ext_is_auto(false, &caller_req, 0, &["com.a".to_string()]));
        assert!(!ext_is_auto(false, &caller_req, 1, &["com.a".to_string()]));
        assert!(!ext_is_auto(false, &caller_req, 0, &["com.b".to_string()]));
        assert!(!ext_is_auto(false, &json!({"trusted": "true"}), 0, &[]));

        assert_eq!(
            ext_log_what(Some(&resolved), "N", &json!({"traffic": {}, "network": {}})),
            "vless · h:1 · traffic, network"
        );
        assert_eq!(ext_log_what(None, "N", &json!({})), "N");
    }

    #[test]
    fn session_json_shape() {
        let req =
            json!({"caller": "com.a", "callerLabel": "App A", "source": "link", "browser": false});
        let s = ext_session_json(
            &req,
            "vless://x",
            true,
            "Node",
            &["com.a".to_string()],
            &["traffic", "hosts"],
            &json!({"traffic": {"mux": false}}),
        );
        assert_eq!(s["name"], json!("Node"));
        assert_eq!(s["nodeFromApp"], json!(true));
        assert_eq!(s["sections"], json!(["traffic", "hosts"]));
        assert_eq!(s["overrides"], json!({"traffic": {"mux": false}}));
        assert_eq!(s["exclude"], json!(["com.a"]));
        assert_eq!(s["source"], json!("link"));
    }

    #[test]
    fn access_tab_helpers() {
        let app = json!({"pkg": "com.a", "label": "Alpha", "connect": true, "nodes": "full", "installed": false});
        assert!(access_has_grant(&app));
        let badges = access_badges_base(&app, "en");
        assert_eq!(badges.len(), 3);
        assert_eq!(badges[0].0, "ok");
        assert_eq!(badges[1].0, "warn");
        let app2 = json!({"pkg": "com.b", "label": "Beta", "connect": false, "nodes": "anonymous"});
        assert!(access_has_grant(&app2));
        let b2 = access_badges_base(&app2, "en");
        assert_eq!(b2.len(), 1);
        assert_eq!(b2[0].0, "ok");
        let app3 = json!({"pkg": "com.c", "label": "Gamma", "connect": false});
        assert!(!access_has_grant(&app3));
        let b3 = access_badges_base(&app3, "en");
        assert_eq!(b3.len(), 1);
        assert_eq!(b3[0].0, "");

        let mut list = vec![
            json!({"pkg": "com.b", "label": "beta"}),
            json!({"pkg": "com.a", "label": "Alpha"}),
            json!({"pkg": "com.c", "label": "gamma"}),
        ];
        let sorted = filter_trusted(&mut list, "  ALP ");
        assert_eq!(sorted.len(), 1);
        assert_eq!(sorted[0]["pkg"], json!("com.a"));
        let all = filter_trusted(&mut list, "");
        assert_eq!(all.len(), 3);
        assert_eq!(all[0]["label"], json!("Alpha"));
        assert_eq!(all[1]["label"], json!("beta"));
        assert!(applog_is_bad("connect_denied"));
        assert!(!applog_is_bad("connected"));
        assert_eq!(
            applog_text("connected", "en"),
            crate::i18n::lookup("en", "applog_connected")
        );
        assert_eq!(applog_text("unknown_kind", "en"), "unknown_kind");
    }
}

// ---------------------------------------------------------------------------
// wasm32 DOM / bridge glue
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
pub mod web {
    use super::*;
    use crate::dom;
    use crate::i18n;
    use crate::js_async;
    use crate::paths::{run_paths, sh_quote, EXT_SESSION_EXCLUDE_NAME};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use wasm_bindgen::JsCast;

    static EXT_BUSY: AtomicBool = AtomicBool::new(false);
    static EXT_RECONCILING: AtomicBool = AtomicBool::new(false);
    static OVERLAY_DEPTH: AtomicUsize = AtomicUsize::new(0);
    static GUARD_INSTALLED: AtomicBool = AtomicBool::new(false);
    static GUARD_ORIG: Mutex<Option<js_sys::Function>> = Mutex::new(None);

    const APP_LOG_SVG: &str = "<svg width=\"22\" height=\"22\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" aria-hidden=\"true\"><path d=\"M8 6h12M8 12h12M8 18h12\"/><circle cx=\"4\" cy=\"6\" r=\"1\"/><circle cx=\"4\" cy=\"12\" r=\"1\"/><circle cx=\"4\" cy=\"18\" r=\"1\"/></svg>";

    fn toast(msg: &str, kind: &str) {
        if let Ok(f) = dom::global_prop("showToast").dyn_into::<js_sys::Function>() {
            let _ = dom::call_function(
                &f,
                &JsValue::UNDEFINED,
                &[JsValue::from_str(msg), JsValue::from_str(kind)],
            );
        }
    }

    fn call_global(name: &str, args: &[JsValue]) {
        if let Ok(f) = dom::global_prop(name).dyn_into::<js_sys::Function>() {
            let _ = dom::call_function(&f, &JsValue::UNDEFINED, args);
        }
    }

    fn show_loading(key: &str) {
        call_global("showLoading", &[JsValue::from_str(&i18n::tr(key, &[]))]);
    }

    fn hide_loading() {
        call_global("hideLoading", &[]);
    }

    fn mark_status_pending() {
        call_global("_markStatusPending", &[]);
    }

    fn update_status_display() {
        call_global("updateStatusDisplay", &[]);
    }

    fn truthy_prop(v: &Value, key: &str) -> bool {
        truthy(v.get(key))
    }

    // ---- lexical bridge (advSettings / hostsFileText / profiles / activeConfig)

    fn set_tmp(value: JsValue) {
        dom::set_prop(&dom::global(), "__mvExtTmp", value);
    }

    fn set_lexical_adv(v: &Value) {
        set_tmp(dom::json_to_js(v));
        let _ = js_sys::eval("advSettings = __mvExtTmp");
    }

    fn set_lexical_hosts(text: &str) {
        set_tmp(JsValue::from_str(text));
        let _ = js_sys::eval("hostsFileText = __mvExtTmp");
    }

    fn lexical_adv() -> Value {
        dom::lexical_json("JSON.stringify(advSettings)").unwrap_or_else(|| json!({}))
    }

    fn lexical_hosts() -> String {
        dom::lexical_string("typeof hostsFileText === 'string' ? hostsFileText : ''")
            .unwrap_or_default()
    }

    fn lexical_profiles() -> Value {
        dom::lexical_json("JSON.stringify(profiles)").unwrap_or_else(|| json!({}))
    }

    fn active_config_lexical() -> String {
        dom::lexical_string("typeof activeConfig === 'string' ? activeConfig : ''")
            .unwrap_or_default()
    }

    fn local_addresses() -> Option<Value> {
        let k = dom::ksu()?;
        if !dom::has_method(&k, "localAddresses") {
            return None;
        }
        let ret = dom::call_method(&k, "localAddresses", &[])?;
        let text = if ret.is_string() {
            ret.as_string().unwrap_or_default()
        } else {
            dom::js_to_string(&ret)
        };
        serde_json::from_str(&text).ok()
    }

    fn node_access(caller: &str) -> bool {
        let Some(k) = dom::ksu() else { return false };
        if !dom::has_method(&k, "nodeAccessLevel") {
            return false;
        }
        dom::call_method(&k, "nodeAccessLevel", &[JsValue::from_str(caller)])
            .map(|v| v.is_truthy())
            .unwrap_or(false)
    }

    fn native_of(req: &Value) -> bool {
        truthy_prop(req, "caller") && !truthy_prop(req, "browser")
    }

    pub fn ext_state() -> Value {
        let Some(k) = dom::ksu() else {
            return json!({ "active": false });
        };
        if !dom::has_method(&k, "extState") {
            return json!({ "active": false });
        }
        let Some(ret) = dom::call_method(&k, "extState", &[]) else {
            return json!({ "active": false });
        };
        let text = if ret.is_string() {
            ret.as_string().unwrap_or_default()
        } else {
            dom::js_to_string(&ret)
        };
        ext_state_from_json(&text)
    }

    fn ext_log(req: &Value, kind: &str, detail: &str) {
        let Some(caller) = req.get("caller").filter(|v| truthy(Some(v))) else {
            return;
        };
        if truthy_prop(req, "browser") {
            return;
        }
        if let Some(k) = dom::ksu() {
            if dom::has_method(&k, "appLogAdd") {
                let _ = dom::call_method(
                    &k,
                    "appLogAdd",
                    &[
                        JsValue::from_str(&js_to_string(caller)),
                        JsValue::from_str(kind),
                        JsValue::from_str(detail),
                    ],
                );
            }
        }
    }

    fn ext_msg(req: &Value, text: &str, kind: &str) {
        if kind == "error" {
            ext_log(req, "connect_failed", text);
        }
        if req.get("approved") == Some(&Value::Bool(true)) {
            if let Some(k) = dom::ksu() {
                if dom::has_method(&k, "toast") {
                    let _ = dom::call_method(&k, "toast", &[JsValue::from_str(text)]);
                    return;
                }
            }
        }
        toast(text, kind);
    }

    fn headless_idle() {
        if let Some(k) = dom::ksu() {
            if dom::has_method(&k, "headlessIdle") {
                let _ = dom::call_method(&k, "headlessIdle", &[]);
            }
        }
    }

    async fn build_config(raw_uri: &str) -> Result<String, String> {
        let f = dom::global_prop("resolveXrayConfigChecked");
        let Ok(f) = f.dyn_into::<js_sys::Function>() else {
            return Err("resolveXrayConfigChecked missing".to_string());
        };
        let res = dom::call_function(&f, &JsValue::UNDEFINED, &[JsValue::from_str(raw_uri)])
            .ok_or_else(|| "resolveXrayConfigChecked failed".to_string())?;
        if !dom::get_prop(&res, "ok").is_truthy() {
            return Err(dom::string_prop(&res, "error"));
        }
        let config = dom::get_prop(&res, "config");
        let text = js_async::call_global_async("finalizeConfigDns", vec![config]).await?;
        Ok(dom::js_to_string(&text))
    }

    fn resolve_ext(req: &Value) -> Value {
        let lang = i18n::effective_lang();
        let profiles = lexical_profiles();
        let locals = local_addresses();
        let native = native_of(req);
        let may = native
            && req
                .get("caller")
                .map(|c| node_access(&js_to_string(c)))
                .unwrap_or(false);
        ext_resolve_uri(req, &profiles, locals.as_ref(), may, &lang)
    }

    fn base_raw_uri() -> String {
        let active = active_config_lexical();
        if !active.is_empty() {
            if let Some(i) = active.find(':') {
                let cat = &active[..i];
                let id = &active[i + 1..];
                let profiles = lexical_profiles();
                if let Some(nodes) = profiles
                    .get(cat)
                    .and_then(|c| c.get("nodes"))
                    .and_then(Value::as_array)
                {
                    if let Some(n) = nodes
                        .iter()
                        .find(|n| n.get("id").and_then(Value::as_str) == Some(id))
                    {
                        if let Some(raw) = n.get("rawUri").filter(|v| truthy(Some(v))) {
                            return js_to_string(raw);
                        }
                    }
                }
            }
        }
        DIRECT_NODE_URI.to_string()
    }

    // ---- confirmation dialog

    struct ConfirmInfo {
        req: Value,
        node: Option<Value>,
        #[allow(dead_code)]
        name: String,
        #[allow(dead_code)]
        excludes: Vec<String>,
        warnings: Vec<String>,
        node_text: String,
    }

    fn modal_cleanup(
        overlay: &web_sys::Element,
        always: &web_sys::Element,
        once: &web_sys::Element,
        deny: &web_sys::Element,
        resolve: &js_sys::Function,
        ok: bool,
        trust: bool,
    ) {
        dom::set_display(overlay, "none");
        dom::set_prop(always, "onclick", JsValue::NULL);
        dom::set_prop(once, "onclick", JsValue::NULL);
        dom::set_prop(deny, "onclick", JsValue::NULL);
        dom::set_prop(overlay, "onclick", JsValue::NULL);
        let arr = js_sys::Array::of2(&JsValue::from_bool(ok), &JsValue::from_bool(trust));
        let _ = resolve.call1(&JsValue::UNDEFINED, &arr);
    }

    async fn ext_confirm(info: ConfirmInfo) -> (bool, bool) {
        let Some(overlay) = dom::el("ext-modal-overlay") else {
            return (false, false);
        };
        let Some(always) = dom::el("ext-modal-always") else {
            return (false, false);
        };
        let Some(once) = dom::el("ext-modal-ok") else {
            return (false, false);
        };
        let Some(deny) = dom::el("ext-modal-cancel") else {
            return (false, false);
        };
        let req = &info.req;
        let native = native_of(req);
        let who = if native {
            let l = prop_str(req, "callerLabel");
            if !l.is_empty() {
                l
            } else {
                prop_str(req, "caller")
            }
        } else if truthy_prop(req, "caller") {
            i18n::tr("ext_who_web", &[])
        } else {
            i18n::tr("ext_who_unknown", &[])
        };
        if let Some(q) = dom::el("ext-question") {
            dom::set_text(&q, "");
            let text = i18n::tr("ext_question", &[("app", "\u{1}")]);
            let parts: Vec<&str> = text.split('\u{1}').collect();
            for (i, part) in parts.iter().enumerate() {
                if let Some(doc) = dom::document() {
                    let doc_val: &JsValue = doc.as_ref();
                    if let Some(tn) =
                        dom::call_method(doc_val, "createTextNode", &[JsValue::from_str(part)])
                    {
                        if let Ok(node) = tn.dyn_into::<web_sys::Node>() {
                            let _ = q.append_child(&node);
                        }
                    }
                }
                if i + 1 < parts.len() {
                    if let Some(b) = dom::create("strong") {
                        dom::set_text(&b, &who);
                        let _ = q.append_child(&b);
                    }
                }
            }
        }
        if let Some(el) = dom::el("ext-caller-pkg") {
            dom::set_text(
                &el,
                &if native {
                    prop_str(req, "caller")
                } else {
                    String::new()
                },
            );
            dom::set_display(&el, if native { "" } else { "none" });
        }
        if let Some(el) = dom::el("ext-node") {
            let text = if !info.node_text.is_empty() {
                info.node_text.clone()
            } else if let Some(n) = &info.node {
                format!(
                    "{} · {}:{}",
                    js_to_string(n.get("protocol").unwrap_or(&Value::Null)),
                    js_to_string(n.get("address").unwrap_or(&Value::Null)),
                    js_to_string(n.get("port").unwrap_or(&Value::Null))
                )
            } else {
                String::new()
            };
            dom::set_text(&el, &text);
        }
        if let Some(icon) = dom::el("ext-icon") {
            if let Some(fallback) = dom::el("ext-icon-fallback") {
                dom::set_display(&icon, "none");
                dom::set_display(&fallback, "");
                let icon_load = icon.clone();
                let fb_load = fallback.clone();
                let onload = wasm_bindgen::closure::Closure::once_into_js(move || {
                    dom::set_display(&icon_load, "");
                    dom::set_display(&fb_load, "none");
                });
                dom::set_prop(&icon, "onload", onload);
                let icon_err = icon.clone();
                let fb_err = fallback.clone();
                let onerror = wasm_bindgen::closure::Closure::once_into_js(move || {
                    dom::set_display(&icon_err, "none");
                    dom::set_display(&fb_err, "");
                    dom::set_prop(&icon_err, "onerror", JsValue::NULL);
                });
                dom::set_prop(&icon, "onerror", onerror);
                dom::remove_attr(&icon, "src");
                if native {
                    dom::set_prop(
                        &icon,
                        "src",
                        JsValue::from_str(&format!("ksu://icon/{}", prop_str(req, "caller"))),
                    );
                }
            }
        }
        if let Some(warn) = dom::el("ext-warnings") {
            dom::set_text(&warn, &info.warnings.join("\n\n"));
            dom::set_display(&warn, if info.warnings.is_empty() { "none" } else { "" });
        }
        dom::set_display(
            &always,
            if truthy_prop(req, "trustable") && truthy_prop(req, "caller") {
                ""
            } else {
                "none"
            },
        );
        dom::set_display(&overlay, "flex");
        dom::set_prop(&overlay, "scrollTop", JsValue::from_f64(0.0));

        let promise = js_sys::Promise::new(&mut |resolve, _reject| {
            let (ov, al, on, de, rs) = (
                overlay.clone(),
                always.clone(),
                once.clone(),
                deny.clone(),
                resolve.clone(),
            );
            let c_always = wasm_bindgen::closure::Closure::once_into_js(move || {
                modal_cleanup(&ov, &al, &on, &de, &rs, true, true);
            });
            dom::set_prop(&always, "onclick", c_always);

            let (ov, al, on, de, rs) = (
                overlay.clone(),
                always.clone(),
                once.clone(),
                deny.clone(),
                resolve.clone(),
            );
            let c_once = wasm_bindgen::closure::Closure::once_into_js(move || {
                modal_cleanup(&ov, &al, &on, &de, &rs, true, false);
            });
            dom::set_prop(&once, "onclick", c_once);

            let (ov, al, on, de, rs) = (
                overlay.clone(),
                always.clone(),
                once.clone(),
                deny.clone(),
                resolve.clone(),
            );
            let c_deny = wasm_bindgen::closure::Closure::once_into_js(move || {
                modal_cleanup(&ov, &al, &on, &de, &rs, false, false);
            });
            dom::set_prop(&deny, "onclick", c_deny);

            let (ov, al, on, de, rs) = (
                overlay.clone(),
                always.clone(),
                once.clone(),
                deny.clone(),
                resolve.clone(),
            );
            let c_overlay = wasm_bindgen::closure::Closure::<dyn FnMut(web_sys::Event)>::new(
                move |e: web_sys::Event| {
                    let target = dom::get_prop(&e, "target");
                    let ov_val: &JsValue = ov.unchecked_ref();
                    if js_sys::Object::is(&target, ov_val) {
                        modal_cleanup(&ov, &al, &on, &de, &rs, false, false);
                    }
                },
            );
            let f: &JsValue = c_overlay.as_ref().unchecked_ref();
            dom::set_prop(&overlay, "onclick", f.clone());
            c_overlay.forget();
        });
        match js_async::JsFuture::new(promise).await {
            Ok(v) => {
                if let Some(arr) = v.dyn_ref::<js_sys::Array>() {
                    (arr.get(0).is_truthy(), arr.get(1).is_truthy())
                } else {
                    (false, false)
                }
            }
            Err(_) => (false, false),
        }
    }

    // ---- connect flow

    pub async fn handle_connect(req: Value) {
        handle_connect_inner(req.clone()).await;
        dom::set_prop(&dom::global(), "_extGroup", JsValue::NULL);
        if let Some(stage) = req.get("stageId").filter(|v| truthy(Some(v))) {
            if let Some(k) = dom::ksu() {
                if dom::has_method(&k, "extDiscardStage") {
                    let _ = dom::call_method(
                        &k,
                        "extDiscardStage",
                        &[JsValue::from_str(&js_to_string(stage))],
                    );
                }
            }
        }
    }

    async fn handle_connect_inner(req: Value) {
        let lang = i18n::effective_lang();
        let silent = req.get("approved") == Some(&Value::Bool(true));
        let adv = lexical_adv();
        if truthy(adv.get("proMode")) {
            ext_msg(&req, &i18n::tr_for(&lang, "ext_err_promode", &[]), "error");
            return;
        }
        let ov = match req.get("overrides") {
            Some(v) if v.is_object() => v.clone(),
            _ => json!({}),
        };
        let uri_s = match req.get("uri") {
            Some(v) if truthy(Some(v)) => js_to_string(v),
            _ => String::new(),
        };
        let has_uri = !js_trim(&uri_s).is_empty();
        let resolved: Option<Value> = if has_uri {
            Some(resolve_ext(&req))
        } else {
            None
        };
        if let Some(r) = &resolved {
            if r.get("ok") != Some(&Value::Bool(true)) {
                ext_msg(&req, &prop_str(r, "error"), "error");
                return;
            }
        }
        let node = resolved
            .as_ref()
            .and_then(|r| r.get("node"))
            .filter(|v| !v.is_null())
            .cloned();
        let entry = resolved
            .as_ref()
            .and_then(|r| r.get("entry"))
            .filter(|v| !v.is_null())
            .cloned();
        let raw_uri = resolved
            .as_ref()
            .and_then(|r| r.get("rawUri"))
            .filter(|v| truthy(Some(v)))
            .map(js_to_string)
            .unwrap_or_else(base_raw_uri);
        let group_val = resolved
            .as_ref()
            .and_then(|r| r.get("group"))
            .filter(|v| truthy(Some(v)))
            .cloned();
        dom::set_prop(
            &dom::global(),
            "_extGroup",
            match &group_val {
                Some(g) => dom::json_to_js(g),
                None => JsValue::NULL,
            },
        );

        let sections = ext_ov_sections(&ov);
        let built = if sections.is_empty() {
            build_config(&raw_uri).await
        } else {
            let saved_adv = adv.clone();
            let saved_hosts = lexical_hosts();
            let merged = ext_merge_settings(&saved_adv, &ov);
            let hosts_opt = ext_merge_hosts_text(&ov, Some(&saved_hosts));
            OVERLAY_DEPTH.fetch_add(1, Ordering::SeqCst);
            set_lexical_adv(&merged);
            if let Some(h) = &hosts_opt {
                set_lexical_hosts(h);
            }
            let b = build_config(&raw_uri).await;
            set_lexical_adv(&saved_adv);
            set_lexical_hosts(&saved_hosts);
            OVERLAY_DEPTH.fetch_sub(1, Ordering::SeqCst);
            b
        };
        let built_text = match built {
            Ok(t) => t,
            Err(e) => {
                ext_msg(
                    &req,
                    &i18n::tr_for(&lang, "toast_config_invalid", &[("reason", &e)]),
                    "error",
                );
                return;
            }
        };
        let name = ext_display_name(&req, node.as_ref(), &lang);
        let locals = local_addresses();
        let excludes = ext_excludes(&req, entry.as_ref(), locals.as_ref());
        let warnings = ext_warnings(
            &req,
            resolved.as_ref(),
            &raw_uri,
            has_uri,
            &name,
            entry.as_ref(),
            &excludes,
            &ov,
            locals.as_ref(),
            &lang,
        );
        let auto = ext_is_auto(silent, &req, warnings.len(), &excludes);
        let ov_names = sections.join(", ");
        let resolved_text = resolved
            .as_ref()
            .and_then(|r| r.get("text"))
            .filter(|v| truthy(Some(v)))
            .map(js_to_string);
        let base_log = resolved_text.clone().unwrap_or_else(|| name.clone());
        let log_what = if ov_names.is_empty() {
            base_log
        } else {
            format!("{base_log} · {ov_names}")
        };
        let mut trust = false;
        if !auto {
            let info = ConfirmInfo {
                req: req.clone(),
                node: node.clone(),
                name: name.clone(),
                excludes: excludes.clone(),
                warnings: warnings.clone(),
                node_text: resolved
                    .as_ref()
                    .and_then(|r| r.get("text"))
                    .map(js_to_string)
                    .unwrap_or_default(),
            };
            let (ok, tr) = ext_confirm(info).await;
            if !ok {
                ext_log(&req, "connect_denied", &log_what);
                return;
            }
            trust = tr;
            ext_log(
                &req,
                if trust {
                    "connect_always"
                } else {
                    "connect_once"
                },
                &log_what,
            );
        } else if !silent {
            ext_log(&req, "connect_auto", &log_what);
        }
        let log_uri = resolved
            .as_ref()
            .and_then(|r| r.get("logUri"))
            .filter(|v| truthy(Some(v)))
            .map(js_to_string)
            .unwrap_or_else(|| raw_uri.clone());
        if !ext_start(&req, &ov, &name, &excludes, &built_text, &log_uri, has_uri).await {
            return;
        }
        if trust && truthy_prop(&req, "trustable") && truthy_prop(&req, "caller") {
            if let Some(k) = dom::ksu() {
                if dom::has_method(&k, "trustAdd") {
                    let _ = dom::call_method(
                        &k,
                        "trustAdd",
                        &[JsValue::from_str(&js_to_string(
                            req.get("caller").unwrap_or(&Value::Null),
                        ))],
                    );
                }
            }
        }
        ext_log(&req, "connected", &name);
        mark_status_pending();
        render_ext_banner_impl();
        ext_msg(
            &req,
            &i18n::tr_for(&lang, "ext_connected", &[("name", &name)]),
            "success",
        );
        let should_back = if silent {
            req.get("cold") == Some(&Value::Bool(true))
        } else {
            truthy_prop(&req, "caller") && !truthy_prop(&req, "browser")
        };
        if should_back {
            if let Some(k) = dom::ksu() {
                if dom::has_method(&k, "moveToBack") {
                    let _ = dom::call_method(&k, "moveToBack", &[]);
                }
            }
        }
    }

    async fn clean_files(override_dir: &str) {
        let _ = js_async::exec_shell_async(&format!("rm -rf {}", sh_quote(override_dir))).await;
    }

    async fn bypass_content_async(ov: &Value) -> Option<String> {
        let n = ov.get("network").filter(|v| truthy(Some(v)))?;
        let has_ifaces = n.get("bypassIfaces").is_some();
        let has_vpn = n.get("bypassVpnService").is_some();
        if !has_ifaces && !has_vpn {
            return None;
        }
        let existing = if has_ifaces {
            String::new()
        } else {
            let file = format!("{}/bypassIface.txt", run_paths().datadir);
            let q = sh_quote(&file);
            js_async::exec_shell_async(&format!("if [ -f {q} ]; then cat {q}; fi")).await
        };
        let adv = lexical_adv();
        let current_vpn = truthy(adv.get("bypassVpnService"));
        ext_bypass_content(ov, &existing, current_vpn)
    }

    async fn exclude_list_content_async(ov: &Value) -> Option<String> {
        let e = ov.get("exclude").filter(|v| truthy(Some(v)))?;
        let current = if e.get("mode").and_then(Value::as_str) == Some("add") {
            let file = format!("{}/excludelist.txt", run_paths().datadir);
            js_async::exec_shell_async(&format!("cat {} 2>/dev/null", sh_quote(&file))).await
        } else {
            String::new()
        };
        ext_exclude_list_content(ov, &current)
    }

    #[allow(clippy::too_many_arguments)]
    async fn ext_start(
        req: &Value,
        ov: &Value,
        name: &str,
        excludes: &[String],
        config_text: &str,
        raw_uri: &str,
        node_from_app: bool,
    ) -> bool {
        let silent = req.get("approved") == Some(&Value::Bool(true));
        if !silent {
            show_loading("toast_reload_xray");
        }
        let res =
            ext_start_inner(req, ov, name, excludes, config_text, raw_uri, node_from_app).await;
        if !silent {
            hide_loading();
        }
        res
    }

    async fn ext_start_inner(
        req: &Value,
        ov: &Value,
        name: &str,
        excludes: &[String],
        config_text: &str,
        raw_uri: &str,
        node_from_app: bool,
    ) -> bool {
        let prev = ext_state();
        let paths = run_paths();
        let helper = format!("{}/bin/xhuskydg_helper", paths.moddir);
        let prev_active = truthy(prev.get("active"));
        let was_running = if prev_active {
            truthy(prev.get("wasRunning"))
        } else {
            let (out, _, _) =
                js_async::exec_shell_raw(&format!("{helper} proxy_control status")).await;
            out == "running"
        };
        let sections = ext_ov_sections(ov);
        let adv = lexical_adv();
        let merged = ext_merge_settings(&adv, ov);
        let bypass = bypass_content_async(ov).await;
        let ex_list = exclude_list_content_async(ov).await;
        let dir = sh_quote(&paths.override_dir);
        let (_, _, errno) = js_async::exec_shell_raw(&format!(
            "umask 077; rm -rf {dir}; mkdir -p {dir} && chmod 700 {dir}"
        ))
        .await;
        let mut ok = errno == 0.0;
        if ok {
            ok = js_async::write_file_b64(
                &format!("{}/config.v3.json", paths.override_dir),
                config_text,
            )
            .await;
        }
        if ok {
            let settings_text = ext_settings_text(&merged);
            let b64 = crate::utoa_js(&settings_text);
            ok = js_async::write_file_b64(&format!("{}/settings.base64", paths.override_dir), &b64)
                .await;
        }
        if ok {
            let session =
                ext_session_json(req, raw_uri, node_from_app, name, excludes, &sections, ov);
            ok = js_async::write_file_b64(
                &format!("{}/session.json", paths.override_dir),
                &mv2r_core::util::to_js_json(&session),
            )
            .await;
        }
        if ok && !excludes.is_empty() {
            ok = js_async::write_file_b64(
                &format!("{}/{EXT_SESSION_EXCLUDE_NAME}", paths.override_dir),
                &format!("{}\n", excludes.join("\n")),
            )
            .await;
        }
        if ok {
            if let Some(ex) = &ex_list {
                ok = js_async::write_file_b64(
                    &format!("{}/excludelist.txt", paths.override_dir),
                    ex,
                )
                .await;
            }
        }
        if ok {
            if let Some(bp) = &bypass {
                ok = js_async::write_file_b64(
                    &format!("{}/bypassIface.txt", paths.override_dir),
                    bp,
                )
                .await;
            }
        }
        let assets_present = ov
            .get("assets")
            .and_then(Value::as_array)
            .map(|a| !a.is_empty())
            .unwrap_or(false);
        if ok && assets_present {
            let stage = match req.get("stageId") {
                Some(v) if truthy(Some(v)) => js_to_string(v),
                _ => String::new(),
            };
            let (code, _out, err) =
                js_async::ksu_callback_call("extInstallAssets", vec![JsValue::from_str(&stage)])
                    .await;
            if code.as_f64() != Some(0.0) {
                clean_files(&paths.override_dir).await;
                if prev_active {
                    let _ = js_async::ksu_callback_call("extEnd", vec![]).await;
                }
                let err_s = if err.is_truthy() {
                    dom::js_to_string(&err)
                } else {
                    String::new()
                };
                ext_msg(
                    req,
                    &i18n::tr("ext_err_assets", &[("reason", &err_s)]),
                    "error",
                );
                return false;
            }
        }
        if !ok {
            clean_files(&paths.override_dir).await;
            if prev_active {
                let _ = js_async::ksu_callback_call("extEnd", vec![]).await;
            }
            ext_msg(req, &i18n::tr("ext_err_write", &[]), "error");
            return false;
        }
        let begun = match dom::ksu() {
            Some(k) if dom::has_method(&k, "extBegin") => {
                let obj = json!({
                    "name": name,
                    "caller": prop_str(req, "caller"),
                    "callerLabel": prop_str(req, "callerLabel"),
                    "exclude": excludes,
                    "sections": sections,
                    "wasRunning": was_running,
                });
                dom::call_method(
                    &k,
                    "extBegin",
                    &[JsValue::from_str(&mv2r_core::util::to_js_json(&obj))],
                )
                .map(|v| v.is_truthy())
                .unwrap_or(false)
            }
            _ => false,
        };
        if !begun {
            clean_files(&paths.override_dir).await;
            ext_msg(req, &i18n::tr("ext_err_write", &[]), "error");
            return false;
        }
        let (out_r, err_r, errno_r) =
            js_async::exec_shell_raw(&format!("{helper} proxy_control restart")).await;
        let mut up = false;
        let mut i = 0;
        while i < 4 && !up && errno_r == 0.0 {
            let (st, _, _) =
                js_async::exec_shell_raw(&format!("{helper} proxy_control status")).await;
            up = st == "running";
            if !up {
                js_async::sleep(1500).await;
            }
            i += 1;
        }
        if !up {
            let _ = js_async::ksu_callback_call("extEnd", vec![]).await;
            let reason = if !err_r.is_empty() { &err_r } else { &out_r };
            ext_msg(
                req,
                &i18n::tr("ext_err_start", &[("reason", reason)]),
                "error",
            );
            mark_status_pending();
            render_ext_banner_impl();
            return false;
        }
        true
    }

    pub async fn check_external_request_impl() {
        let Some(k) = dom::ksu() else { return };
        if !dom::has_method(&k, "takeExternalRequest") || EXT_BUSY.load(Ordering::SeqCst) {
            return;
        }
        let raw = dom::call_method(&k, "takeExternalRequest", &[]);
        let text = match raw {
            Some(v) if v.is_truthy() => dom::js_to_string(&v),
            _ => String::new(),
        };
        let req: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => {
                headless_idle();
                return;
            }
        };
        if !req.is_object() || req.get("action").and_then(Value::as_str) != Some("connect") {
            headless_idle();
            return;
        }
        EXT_BUSY.store(true, Ordering::SeqCst);
        handle_connect(req).await;
        EXT_BUSY.store(false, Ordering::SeqCst);
        let cb = wasm_bindgen::closure::Closure::once_into_js(move || {
            js_async::spawn(check_external_request_impl());
        });
        if let Some(win) = dom::window() {
            let _ =
                win.set_timeout_with_callback_and_timeout_and_arguments_0(cb.unchecked_ref(), 300);
        }
    }

    pub async fn end_external_session_impl() {
        if !truthy(ext_state().get("active")) {
            return;
        }
        show_loading("ext_disconnecting");
        let _ = js_async::ksu_callback_call("extEnd", vec![]).await;
        hide_loading();
        mark_status_pending();
        render_ext_banner_impl();
        toast(&i18n::tr("ext_ended", &[]), "success");
    }

    pub async fn ext_reconcile_impl() {
        if EXT_RECONCILING.load(Ordering::SeqCst) || !truthy(ext_state().get("active")) {
            return;
        }
        EXT_RECONCILING.store(true, Ordering::SeqCst);
        let paths = run_paths();
        let helper = format!("{}/bin/xhuskydg_helper", paths.moddir);
        let (st, _, _) = js_async::exec_shell_raw(&format!("{helper} proxy_control status")).await;
        let (base_out, _, _) = js_async::exec_shell_raw(&format!(
            "[ -s {} ] && echo y",
            sh_quote(&format!("{}/config.v3.json", paths.override_dir))
        ))
        .await;
        let has_base = base_out == "y";
        if !(st == "running" && has_base) {
            let (code, _out, _err) = js_async::ksu_callback_call("extAbandon", vec![]).await;
            if code.as_f64() == Some(0.0) {
                render_ext_banner_impl();
                update_status_display();
            }
        }
        EXT_RECONCILING.store(false, Ordering::SeqCst);
    }

    pub fn render_ext_banner_impl() {
        let s = ext_state();
        let Some(box_el) = dom::el("ext-banner") else {
            return;
        };
        let active = truthy(s.get("active"));
        dom::set_display(&box_el, if active { "" } else { "none" });
        if !active {
            return;
        }
        if let Some(n) = dom::el("ext-banner-name") {
            let name = match s.get("name") {
                Some(v) if truthy(Some(v)) => js_to_string(v),
                _ => i18n::tr("ext_unnamed", &[]),
            };
            dom::set_text(&n, &name);
        }
        if let Some(f) = dom::el("ext-banner-from") {
            let text = match s.get("callerLabel") {
                Some(v) if truthy(Some(v)) => {
                    i18n::tr("ext_banner_from", &[("app", &js_to_string(v))])
                }
                _ => i18n::tr("ext_banner_unknown", &[]),
            };
            dom::set_text(&f, &text);
        }
    }

    // ---- Access permissions tab

    fn date_call(arg: JsValue, method: &str) -> String {
        let ctor = dom::global_prop("Date");
        let Ok(ctor) = ctor.dyn_into::<js_sys::Function>() else {
            return String::new();
        };
        let Ok(date) = js_sys::Reflect::construct(&ctor, &js_sys::Array::of1(&arg)) else {
            return String::new();
        };
        dom::call_method(&date, method, &[])
            .map(|v| dom::js_to_string(&v))
            .unwrap_or_default()
    }

    pub fn render_access_tab_impl() {
        let Some(k) = dom::ksu() else { return };
        if !dom::has_method(&k, "trustList") {
            return;
        }
        let s = ext_state();
        if let Some(sess) = dom::el("access-session-box") {
            let active = truthy(s.get("active"));
            dom::set_display(&sess, if active { "" } else { "none" });
            if active {
                if let Some(n) = dom::el("access-session-name") {
                    let name = match s.get("name") {
                        Some(v) if truthy(Some(v)) => js_to_string(v),
                        _ => i18n::tr("ext_unnamed", &[]),
                    };
                    dom::set_text(&n, &name);
                }
                if let Some(f) = dom::el("access-session-from") {
                    let text = match s.get("callerLabel") {
                        Some(v) if truthy(Some(v)) => {
                            i18n::tr("ext_banner_from", &[("app", &js_to_string(v))])
                        }
                        _ => i18n::tr("ext_banner_unknown", &[]),
                    };
                    dom::set_text(&f, &text);
                }
            }
        }
        let raw = dom::call_method(&k, "trustList", &[]);
        let mut list: Vec<Value> = match raw.and_then(|v| v.as_string()) {
            Some(text) => match serde_json::from_str::<Value>(&text) {
                Ok(Value::Array(a)) => a,
                _ => Vec::new(),
            },
            None => Vec::new(),
        };
        let Some(box_el) = dom::el("access-trusted-list") else {
            return;
        };
        let empty = dom::el("access-trusted-empty");
        dom::set_text(&box_el, "");
        let q_raw = dom::el("access-search-input")
            .map(|e| dom::get_value(&e))
            .unwrap_or_default();
        let q = js_trim(&q_raw).to_lowercase();
        let shown = filter_trusted(&mut list, &q);
        if let Some(empty) = &empty {
            dom::set_display(empty, if shown.is_empty() { "" } else { "none" });
        }
        let lang = i18n::effective_lang();
        for app in shown {
            let Some(row) = dom::create("div") else {
                continue;
            };
            dom::set_class(&row, "setting-item-row access-card");
            let Some(icon) = dom::create("img") else {
                continue;
            };
            dom::set_class(&icon, "access-icon");
            dom::set_attr(&icon, "alt", "");
            let pkg = js_to_string(app.get("pkg").unwrap_or(&Value::Null));
            dom::set_prop(
                &icon,
                "src",
                JsValue::from_str(&format!("ksu://icon/{pkg}")),
            );
            let icon_err = icon.clone();
            let onerror = wasm_bindgen::closure::Closure::once_into_js(move || {
                dom::set_style(&icon_err, "visibility", "hidden");
                dom::set_prop(&icon_err, "onerror", JsValue::NULL);
            });
            dom::set_prop(&icon, "onerror", onerror);
            let label = match app.get("label") {
                Some(v) if truthy(Some(v)) => js_to_string(v),
                _ => pkg.clone(),
            };
            let text = dom::create("div");
            let name = dom::create("div");
            let pkg_el = dom::create("div");
            let badges = dom::create("div");
            if let (Some(text), Some(name), Some(pkg_el), Some(badges)) =
                (text, name, pkg_el, badges)
            {
                dom::set_class(&text, "access-text");
                dom::set_class(&name, "access-name");
                dom::set_text(&name, &label);
                dom::set_class(&pkg_el, "access-pkg");
                dom::set_text(&pkg_el, &pkg);
                dom::set_class(&badges, "access-badges");
                let mut badge_list = access_badges_base(&app, &lang);
                if truthy(app.get("since")) {
                    let since = date_call(
                        dom::json_to_js(app.get("since").unwrap_or(&Value::Null)),
                        "toLocaleDateString",
                    );
                    if !since.is_empty() {
                        badge_list.push(("", i18n::tr("access_since", &[("date", &since)])));
                    }
                }
                for (cls, txt) in badge_list {
                    if let Some(b) = dom::create("span") {
                        dom::set_class(&b, &format!("access-badge {cls}"));
                        dom::set_text(&b, &txt);
                        dom::append(&badges, &b);
                    }
                }
                dom::append(&text, &name);
                dom::append(&text, &pkg_el);
                dom::append(&text, &badges);

                if let Some(log_btn) = dom::create("button") {
                    dom::set_prop(&log_btn, "type", JsValue::from_str("button"));
                    dom::set_class(&log_btn, "access-log-btn");
                    let log_title = i18n::tr("applog_title", &[]);
                    dom::set_attr(&log_btn, "title", &log_title);
                    dom::set_attr(&log_btn, "aria-label", &format!("{log_title}: {label}"));
                    dom::set_inner_html(&log_btn, APP_LOG_SVG);
                    let app_c = app.clone();
                    dom::on_event(&log_btn, "click", move |_| {
                        open_app_log_impl(app_c.clone());
                    });
                    dom::append(&row, &icon);
                    dom::append(&row, &text);
                    dom::append(&row, &log_btn);
                }
                if access_has_grant(&app) {
                    if let Some(sw) = dom::create("input") {
                        dom::set_prop(&sw, "type", JsValue::from_str("checkbox"));
                        dom::set_checked(&sw, true);
                        dom::set_attr(&sw, "aria-label", &label);
                        let sw_c = sw.clone();
                        let row_c = row.clone();
                        let pkg_c = pkg.clone();
                        let label_c = label.clone();
                        dom::on_event(&sw, "change", move |_| {
                            if dom::get_checked(&sw_c) {
                                dom::set_checked(&sw_c, false);
                                return;
                            }
                            if let Some(k) = dom::ksu() {
                                if dom::has_method(&k, "trustRemove") {
                                    let _ = dom::call_method(
                                        &k,
                                        "trustRemove",
                                        &[JsValue::from_str(&pkg_c)],
                                    );
                                }
                            }
                            toast(
                                &i18n::tr("access_revoked", &[("name", &label_c)]),
                                "success",
                            );
                            dom::toggle_class(&row_c, "access-card-leaving", true);
                            js_async::spawn(async move {
                                js_async::sleep(220).await;
                                render_access_tab_impl();
                            });
                        });
                        dom::append(&row, &sw);
                    }
                }
            }
            dom::append(&box_el, &row);
        }
    }

    fn render_app_log_list(pkg: &str) {
        let Some(k) = dom::ksu() else { return };
        let mut list: Vec<Value> = Vec::new();
        if let Some(ret) = dom::call_method(&k, "appLog", &[JsValue::from_str(pkg)]) {
            let text = ret.as_string().unwrap_or_else(|| dom::js_to_string(&ret));
            if let Ok(Value::Array(a)) = serde_json::from_str::<Value>(&text) {
                list = a;
            }
        }
        let Some(box_el) = dom::el("access-log-list") else {
            return;
        };
        dom::set_text(&box_el, "");
        let lang = i18n::effective_lang();
        for e in &list {
            let Some(item) = dom::create("div") else {
                continue;
            };
            let kind = js_to_string(e.get("k").unwrap_or(&Value::Null));
            dom::set_class(
                &item,
                &format!(
                    "access-log-item{}",
                    if applog_is_bad(&kind) { " bad" } else { "" }
                ),
            );
            let Some(time) = dom::create("div") else {
                continue;
            };
            dom::set_class(&time, "access-log-time");
            let ts = match e.get("ts") {
                Some(v) => dom::json_to_js(v),
                None => JsValue::UNDEFINED,
            };
            dom::set_text(&time, &date_call(ts, "toLocaleString"));
            let Some(text) = dom::create("div") else {
                continue;
            };
            dom::set_class(&text, "access-log-text");
            dom::set_text(&text, &applog_text(&kind, &lang));
            if let Some(d) = e.get("d").filter(|v| truthy(Some(v))) {
                if let Some(small) = dom::create("small") {
                    dom::set_text(&small, &js_to_string(d));
                    dom::append(&text, &small);
                }
            }
            dom::append(&item, &time);
            dom::append(&item, &text);
            dom::append(&box_el, &item);
        }
        if let Some(empty) = dom::el("access-log-empty") {
            dom::set_display(&empty, if list.is_empty() { "" } else { "none" });
        }
        if let Some(clear) = dom::el("access-log-clear") {
            dom::set_display(&clear, if list.is_empty() { "none" } else { "" });
        }
    }

    fn close_app_log(o: &web_sys::Element) {
        dom::set_display(o, "none");
        dom::set_prop(o, "onclick", JsValue::NULL);
        render_access_tab_impl();
    }

    pub fn open_app_log_impl(app: Value) {
        let Some(k) = dom::ksu() else { return };
        let Some(o) = dom::el("access-log-overlay") else {
            return;
        };
        if !dom::has_method(&k, "appLog") {
            return;
        }
        let pkg = js_to_string(app.get("pkg").unwrap_or(&Value::Null));
        let label = match app.get("label") {
            Some(v) if truthy(Some(v)) => js_to_string(v),
            _ => pkg.clone(),
        };
        let title = format!("{}: {label}", i18n::tr("applog_title", &[]));
        if let Some(t) = dom::el("access-log-title") {
            dom::set_text(&t, &title);
        }
        if let Some(p) = dom::el("access-log-pkg") {
            dom::set_text(&p, &pkg);
        }
        render_app_log_list(&pkg);
        if let Some(btn) = dom::el("access-log-close") {
            let o_c = o.clone();
            let onclick = wasm_bindgen::closure::Closure::once_into_js(move || {
                close_app_log(&o_c);
            });
            dom::set_prop(&btn, "onclick", onclick);
        }
        if let Some(clear) = dom::el("access-log-clear") {
            let pkg_c = pkg.clone();
            let onclick = wasm_bindgen::closure::Closure::once_into_js(move || {
                if let Some(k) = dom::ksu() {
                    if dom::has_method(&k, "appLogClear") {
                        let _ = dom::call_method(&k, "appLogClear", &[JsValue::from_str(&pkg_c)]);
                    }
                }
                toast(&i18n::tr("applog_cleared", &[]), "success");
                render_app_log_list(&pkg_c);
            });
            dom::set_prop(&clear, "onclick", onclick);
        }
        let o_c = o.clone();
        let overlay_click = wasm_bindgen::closure::Closure::<dyn FnMut(web_sys::Event)>::new(
            move |e: web_sys::Event| {
                let target = dom::get_prop(&e, "target");
                let o_val: &JsValue = o_c.unchecked_ref();
                if js_sys::Object::is(&target, o_val) {
                    close_app_log(&o_c);
                }
            },
        );
        let f: &JsValue = overlay_click.as_ref().unchecked_ref();
        dom::set_prop(&o, "onclick", f.clone());
        overlay_click.forget();
        dom::set_display(&o, "flex");
    }

    pub fn open_access_help_impl() {
        let Some(o) = dom::el("access-help-overlay") else {
            return;
        };
        let o_close = o.clone();
        let close = wasm_bindgen::closure::Closure::once_into_js(move || {
            dom::set_display(&o_close, "none");
            dom::set_prop(&o_close, "onclick", JsValue::NULL);
        });
        if let Some(btn) = dom::el("access-help-close") {
            dom::set_prop(&btn, "onclick", close);
        }
        let o_c = o.clone();
        let overlay_click = wasm_bindgen::closure::Closure::<dyn FnMut(web_sys::Event)>::new(
            move |e: web_sys::Event| {
                let target = dom::get_prop(&e, "target");
                let o_val: &JsValue = o_c.unchecked_ref();
                if js_sys::Object::is(&target, o_val) {
                    dom::set_display(&o_c, "none");
                    dom::set_prop(&o_c, "onclick", JsValue::NULL);
                }
            },
        );
        let f: &JsValue = overlay_click.as_ref().unchecked_ref();
        dom::set_prop(&o, "onclick", f.clone());
        overlay_click.forget();
        dom::set_display(&o, "flex");
    }

    // ---- guarded writeFileB64 during overlay

    fn guarded_path(path: &str) -> bool {
        let p = run_paths();
        path == p.settings_file
            || path == p.hosts_file
            || path == p.exclude_list_file
            || path == format!("{}/bypassIface.txt", p.datadir)
            || path == format!("{}/config.v3.json", p.datadir)
    }

    pub fn init() {
        if GUARD_INSTALLED.swap(true, Ordering::SeqCst) {
            return;
        }
        let orig = dom::global_prop("writeFileB64");
        let Ok(orig_fn) = orig.dyn_into::<js_sys::Function>() else {
            GUARD_INSTALLED.store(false, Ordering::SeqCst);
            return;
        };
        *GUARD_ORIG.lock().unwrap_or_else(|e| e.into_inner()) = Some(orig_fn);
        let wrapper = wasm_bindgen::closure::Closure::<
            dyn FnMut(JsValue, JsValue, JsValue) -> JsValue,
        >::new(move |path: JsValue, content: JsValue, callback: JsValue| {
            let p = if let Some(s) = path.as_string() {
                s
            } else {
                dom::js_to_string(&path)
            };
            if OVERLAY_DEPTH.load(Ordering::SeqCst) > 0 && guarded_path(&p) {
                if callback.is_truthy() {
                    if let Ok(cb) = callback.clone().dyn_into::<js_sys::Function>() {
                        let _ = dom::call_function(
                            &cb,
                            &JsValue::UNDEFINED,
                            &[
                                JsValue::from_str(""),
                                JsValue::from_str(""),
                                JsValue::from_f64(0.0),
                            ],
                        );
                    }
                }
                return JsValue::UNDEFINED;
            }
            let orig = GUARD_ORIG.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(f) = orig {
                let args = js_sys::Array::of3(&path, &content, &callback);
                return f
                    .apply(&JsValue::UNDEFINED, &args)
                    .unwrap_or(JsValue::UNDEFINED);
            }
            JsValue::UNDEFINED
        });
        let _ = js_sys::Reflect::set(
            &dom::global(),
            &JsValue::from_str("writeFileB64"),
            wrapper.as_ref(),
        );
        wrapper.forget();
    }
}

/// Bootstrap hook: installs the overlay write guard (the original script
/// replaced `writeFileB64` at load time).
pub fn init() {
    #[cfg(target_arch = "wasm32")]
    web::init();
}

// ---------------------------------------------------------------------------
// wasm-bindgen exports (same global names as the original JS)
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = extState)]
pub fn ext_state_js() -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        crate::dom::json_to_js(&web::ext_state())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = checkExternalRequest)]
pub fn check_external_request_js() {
    #[cfg(target_arch = "wasm32")]
    crate::js_async::spawn(web::check_external_request_impl());
}

#[wasm_bindgen(js_name = endExternalSession)]
pub fn end_external_session_js() {
    #[cfg(target_arch = "wasm32")]
    crate::js_async::spawn(web::end_external_session_impl());
}

#[wasm_bindgen(js_name = extReconcile)]
pub fn ext_reconcile_js() {
    #[cfg(target_arch = "wasm32")]
    crate::js_async::spawn(web::ext_reconcile_impl());
}

#[wasm_bindgen(js_name = renderExtBanner)]
pub fn render_ext_banner_js() {
    #[cfg(target_arch = "wasm32")]
    web::render_ext_banner_impl();
}

#[wasm_bindgen(js_name = onExtSessionChanged)]
pub fn on_ext_session_changed_js() {
    #[cfg(target_arch = "wasm32")]
    {
        if let Ok(f) = crate::dom::global_prop("updateStatusDisplay").dyn_into::<js_sys::Function>()
        {
            let _ = crate::dom::call_function(&f, &JsValue::UNDEFINED, &[]);
        }
        web::render_ext_banner_impl();
        if crate::dom::el_has_class("tab-access", "active") {
            web::render_access_tab_impl();
        }
    }
}

#[wasm_bindgen(js_name = renderAccessTab)]
pub fn render_access_tab_js() {
    #[cfg(target_arch = "wasm32")]
    web::render_access_tab_impl();
}

#[wasm_bindgen(js_name = openAppLog)]
pub fn open_app_log_js(app: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let val = crate::dom::js_to_json(&app).unwrap_or(Value::Null);
        web::open_app_log_impl(val);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = app;
}

#[wasm_bindgen(js_name = openAccessHelp)]
pub fn open_access_help_js() {
    #[cfg(target_arch = "wasm32")]
    web::open_access_help_impl();
}

#[wasm_bindgen(js_name = extRefreshBase)]
pub fn ext_refresh_base_js() {}

/// Kept for `exportlogs` (`_extParsePolicyGroup(uri)` -> `{type, members}` or
/// null).
#[wasm_bindgen(js_name = _extParsePolicyGroup)]
pub fn ext_parse_policy_group_js(uri: &str) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        match parse_policy_group(uri) {
            Some(g) => crate::dom::json_to_js(&json!({ "type": g.kind, "members": g.members })),
            None => JsValue::NULL,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = uri;
        JsValue::NULL
    }
}
