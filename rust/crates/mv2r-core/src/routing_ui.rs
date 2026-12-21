//! Routing-rule / policy-group plumbing and active-config assembly, ported
//! from the pure parts of `main.js` (`_collectRouteNodeUris`,
//! `_findNodeByRemark`, `_allPolicyGroups`, `_policyGroupNodes`,
//! `_collectPolicyGroupsResolved`, `_activeIsGroup`,
//! `_migrateLegacyPolicyGroups`, `_resolveXrayConfig`).
//!
//! `main.js` reads `profiles` / `advSettings` globals; here settings and
//! profiles are explicit arguments so the same code serves the wasm UI and
//! host tests.

use crate::chain::parse_chain_hops;
use crate::config::{convert_chain_hops_to_xray_json, convert_uri_to_xray_json};
use crate::context::ConvertContext;
use crate::profiles::is_group_node;
use crate::settings::dns_settings_for;
use crate::util::{
    arr, get, is_false, is_object_prototype_member, js_ordered_keys, js_to_string, js_trim, obj,
    set, sv, truthy,
};
use serde_json::{Map, Value};

pub const POLICY_GROUP_PREFIX: &str = "group:";
pub const ROUTING_BUILTIN_TAGS_UI: [&str; 3] = ["proxy", "direct", "block"];

/// Error of `_resolveXrayConfig` (`main.js` throws `new Error(t(key))`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveConfigError {
    EmptyPolicyGroup,
}

impl ResolveConfigError {
    /// i18n key the UI passes to `t()`.
    pub fn i18n_key(self) -> &'static str {
        match self {
            ResolveConfigError::EmptyPolicyGroup => "toast_pg_empty",
        }
    }
}

impl std::fmt::Display for ResolveConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.i18n_key())
    }
}

impl std::error::Error for ResolveConfigError {}

fn own_keys(v: &Value) -> Vec<String> {
    match v {
        Value::Object(map) => js_ordered_keys(map).into_iter().cloned().collect(),
        Value::Array(items) => (0..items.len()).map(|i| i.to_string()).collect(),
        Value::String(s) => (0..s.encode_utf16().count())
            .map(|i| i.to_string())
            .collect(),
        _ => Vec::new(),
    }
}

/// `_nodeRemark(node)` raw value: `(node && (node.name || node.address)) || ''`.
pub fn node_remark_value(node: &Value) -> Value {
    if !truthy(Some(node)) {
        return sv("");
    }
    if let Some(name) = get(node, "name") {
        if truthy(Some(name)) {
            return name.clone();
        }
    }
    if let Some(addr) = get(node, "address") {
        if truthy(Some(addr)) {
            return addr.clone();
        }
    }
    sv("")
}

/// `_nodeRemark(node)` coerced to text.
pub fn node_remark(node: &Value) -> String {
    js_to_string(&node_remark_value(node))
}

/// Strict-equality variant of [`find_node_by_remark`] taking the raw remark
/// value (a numeric node name only matches a numeric rule tag, as in JS).
pub fn find_node_by_remark_value(profiles: &Value, remark: &Value) -> Option<Value> {
    for cat in own_keys(profiles) {
        let Some(cat_val) = profiles.as_object().and_then(|m| m.get(&cat)) else {
            continue;
        };
        let Some(Value::Array(nodes)) = get(cat_val, "nodes") else {
            continue;
        };
        for n in nodes {
            if !is_group_node(n) && &node_remark_value(n) == remark {
                return Some(n.clone());
            }
        }
    }
    None
}

/// `_findNodeByRemark(remark)`: first non-group node in profile order whose
/// remark equals `remark` (strict string equality, as in JS).
pub fn find_node_by_remark(profiles: &Value, remark: &str) -> Option<Value> {
    find_node_by_remark_value(profiles, &sv(remark))
}

/// `_collectRouteNodeUris()`: `{ remark: rawUri }` for every enabled rule
/// targeting a saved node by remark (first matching node wins). Remarks that
/// are built-in tags, already present, or inherited `Object.prototype`
/// properties (the original `remark in map` check) are skipped.
pub fn collect_route_node_uris(settings: &Value, profiles: &Value) -> Value {
    let mut out: Vec<(String, Value)> = Vec::new();
    let Some(Value::Array(rules)) = get(settings, "routingRules") else {
        return obj(vec![]);
    };
    for r in rules {
        if !truthy(Some(r)) {
            continue;
        }
        if is_false(get(r, "enabled")) {
            continue;
        }
        let Some(remark_val) = get(r, "outboundTag") else {
            continue;
        };
        if !truthy(Some(remark_val)) {
            continue;
        }
        if let Some(s) = remark_val.as_str() {
            if ROUTING_BUILTIN_TAGS_UI.contains(&s) {
                continue;
            }
            if s.starts_with(POLICY_GROUP_PREFIX) {
                continue;
            }
        }
        let key = js_to_string(remark_val);
        if out.iter().any(|(k, _)| k == &key) || is_object_prototype_member(&key) {
            continue;
        }
        let Some(node) = find_node_by_remark_value(profiles, remark_val) else {
            continue;
        };
        let Some(uri) = get(&node, "rawUri") else {
            continue;
        };
        if truthy(Some(uri)) {
            out.push((key, uri.clone()));
        }
    }
    let mut map = Map::new();
    for (k, v) in out {
        map.insert(k, v);
    }
    Value::Object(map)
}

fn to_group(cat: &str, n: &Value) -> Value {
    let pg = get(n, "pg");
    let mut entries: Vec<(&str, Value)> = Vec::new();
    if let Some(id) = get(n, "id") {
        entries.push(("id", id.clone()));
    }
    if let Some(name) = get(n, "name") {
        entries.push(("name", name.clone()));
    }
    entries.push(("container", sv(cat)));
    if let Some(t) = pg.and_then(|p| get(p, "type")) {
        entries.push(("type", t.clone()));
    }
    let category = pg
        .and_then(|p| get(p, "source"))
        .filter(|v| truthy(Some(v)))
        .cloned()
        .unwrap_or_else(|| sv(""));
    entries.push(("category", category));
    let filter = pg
        .and_then(|p| get(p, "filter"))
        .filter(|v| truthy(Some(v)))
        .cloned()
        .unwrap_or_else(|| sv(""));
    entries.push(("filter", filter));
    obj(entries)
}

/// `_allPolicyGroups()`: `{id, name, container, type, category, filter}` for
/// every policy-group pseudo node, in profile order.
pub fn all_policy_groups(profiles: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    for cat in own_keys(profiles) {
        let Some(cat_val) = profiles.as_object().and_then(|m| m.get(&cat)) else {
            continue;
        };
        let Some(Value::Array(nodes)) = get(cat_val, "nodes") else {
            continue;
        };
        for n in nodes {
            if is_group_node(n) {
                out.push(to_group(&cat, n));
            }
        }
    }
    out
}

/// `_findPolicyGroup(id)`: group descriptor or `None`.
pub fn find_policy_group(profiles: &Value, id: &str) -> Option<Value> {
    all_policy_groups(profiles)
        .into_iter()
        .find(|g| get(g, "id").and_then(Value::as_str) == Some(id))
}

/// `_policyGroupNodes(group)`: saved non-group nodes matching the group's
/// optional category and case-insensitive remark filter, de-duplicated by
/// `rawUri` (`first seen wins`). An invalid filter regex yields no members.
pub fn policy_group_nodes(profiles: &Value, group: &Value) -> Vec<Value> {
    let filter_text = match get(group, "filter") {
        Some(Value::String(s)) if !s.is_empty() => js_trim(s).to_string(),
        Some(v) if truthy(Some(v)) => {
            // `(group.filter || '').trim()` throws for non-string filters in
            // JS; treat that malformed state like an unusable filter.
            let _ = v;
            return Vec::new();
        }
        _ => String::new(),
    };
    let re = if filter_text.is_empty() {
        None
    } else {
        match crate::hosts::compile_js_regexp(&filter_text, true) {
            Some(r) => Some(r),
            None => return Vec::new(),
        }
    };
    let cats: Vec<String> = match get(group, "category") {
        Some(c) if truthy(Some(c)) => {
            let key = js_to_string(c);
            let exists = profiles
                .as_object()
                .and_then(|m| m.get(&key))
                .map(|v| truthy(Some(v)))
                .unwrap_or(false);
            if exists {
                vec![key]
            } else {
                Vec::new()
            }
        }
        _ => own_keys(profiles),
    };
    let mut seen: Vec<Value> = Vec::new();
    let mut out = Vec::new();
    for c in cats {
        let Some(cat_val) = profiles.as_object().and_then(|m| m.get(&c)) else {
            continue;
        };
        let Some(Value::Array(nodes)) = get(cat_val, "nodes") else {
            continue;
        };
        for n in nodes {
            if !truthy(Some(n)) {
                continue;
            }
            let Some(raw) = get(n, "rawUri") else {
                continue;
            };
            if !truthy(Some(raw)) || is_group_node(n) || seen.iter().any(|s| s == raw) {
                continue;
            }
            if let Some(rx) = &re {
                let remark = js_to_string(&node_remark_value(n));
                if !matches!(rx.is_match(&remark), Ok(true)) {
                    continue;
                }
            }
            seen.push(raw.clone());
            out.push(n.clone());
        }
    }
    out
}

/// `_enabledGroupRuleIds()`: ids of policy groups referenced by enabled
/// rules (`outboundTag` starting with `group:`), de-duplicated in rule order.
pub fn enabled_group_rule_ids(settings: &Value) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    let Some(Value::Array(rules)) = get(settings, "routingRules") else {
        return ids;
    };
    for r in rules {
        if !truthy(Some(r)) || is_false(get(r, "enabled")) {
            continue;
        }
        let tag = match get(r, "outboundTag") {
            Some(v) if truthy(Some(v)) => js_to_string(v),
            _ => String::new(),
        };
        if let Some(id) = tag.strip_prefix(POLICY_GROUP_PREFIX) {
            if !ids.iter().any(|x| x == id) {
                ids.push(id.to_string());
            }
        }
    }
    ids
}

/// `_collectPolicyGroupsResolved(alsoId)`: `[{id, type, uris}]` for groups
/// used by enabled rules (or `also_id`), in profile order.
pub fn collect_policy_groups_resolved(
    profiles: &Value,
    settings: &Value,
    also_id: Option<&str>,
) -> Vec<Value> {
    let mut wanted = enabled_group_rule_ids(settings);
    if let Some(id) = also_id {
        if !id.is_empty() && !wanted.iter().any(|x| x == id) {
            wanted.push(id.to_string());
        }
    }
    if wanted.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for g in all_policy_groups(profiles) {
        let Some(Value::String(gid)) = get(&g, "id") else {
            continue;
        };
        if !wanted.iter().any(|w| w == gid) {
            continue;
        }
        let uris: Vec<Value> = policy_group_nodes(profiles, &g)
            .iter()
            .filter_map(|n| get(n, "rawUri").cloned())
            .collect();
        let mut entries: Vec<(&str, Value)> = vec![("id", sv(gid.clone()))];
        if let Some(t) = get(&g, "type") {
            entries.push(("type", t.clone()));
        }
        entries.push(("uris", arr(uris)));
        out.push(obj(entries));
    }
    out
}

fn slice_without_last_utf16(s: &str) -> String {
    let units: Vec<u16> = s.encode_utf16().collect();
    if units.is_empty() {
        return String::new();
    }
    String::from_utf16_lossy(&units[..units.len() - 1])
}

/// `_activeIsGroup()`: whether `activeConfig` (`"<category>:<id>"`) points at
/// a policy-group node. Without a colon JS `slice(0, -1)` drops the last
/// character from the category and `slice(0)` keeps the whole string as id.
pub fn active_is_group(profiles: &Value, active_config: Option<&str>) -> bool {
    let Some(ac) = active_config else {
        return false;
    };
    if ac.is_empty() {
        return false;
    }
    let (cat, id) = match ac.find(':') {
        Some(i) => (ac[..i].to_string(), ac[i + 1..].to_string()),
        None => (slice_without_last_utf16(ac), ac.to_string()),
    };
    let Some(cat_val) = profiles.as_object().and_then(|m| m.get(&cat)) else {
        return false;
    };
    let Some(Value::Array(nodes)) = get(cat_val, "nodes") else {
        return false;
    };
    nodes
        .iter()
        .find(|x| matches!(get(x, "id"), Some(Value::String(s)) if s == &id))
        .map(is_group_node)
        .unwrap_or(false)
}

/// Pure part of `_migrateLegacyPolicyGroups`: moves `advSettings.policyGroups`
/// into the `Manual` category as policy-group nodes and clears the setting.
/// Returns `true` when the legacy array was migrated (caller persists
/// profiles/settings like the original).
pub fn migrate_legacy_policy_groups(settings: &mut Value, profiles: &mut Value) -> bool {
    let legacy = match get(settings, "policyGroups") {
        Some(Value::Array(a)) if !a.is_empty() => a.clone(),
        _ => return false,
    };
    let Some(pmap) = profiles.as_object_mut() else {
        return false;
    };
    if !pmap.get("Manual").map(|v| truthy(Some(v))).unwrap_or(false) {
        pmap.insert(
            "Manual".into(),
            obj(vec![("url", Value::Null), ("nodes", arr(vec![]))]),
        );
    }
    for g in &legacy {
        if !truthy(Some(g)) {
            continue;
        }
        let Some(id) = get(g, "id") else {
            continue;
        };
        if !truthy(Some(id)) {
            continue;
        }
        let mut entries: Vec<(&str, Value)> = Vec::new();
        entries.push(("id", id.clone()));
        if let Some(name) = get(g, "name") {
            entries.push(("name", name.clone()));
        }
        entries.push(("protocol", sv("policygroup")));
        entries.push(("address", sv("")));
        entries.push(("port", sv("")));
        entries.push(("rawUri", sv(format!("pgroup://{}", js_to_string(id)))));
        let mut pg_entries: Vec<(&str, Value)> = Vec::new();
        if let Some(t) = get(g, "type") {
            pg_entries.push(("type", t.clone()));
        }
        let category = get(g, "category")
            .filter(|v| truthy(Some(v)))
            .cloned()
            .unwrap_or_else(|| sv(""));
        pg_entries.push(("source", category));
        let filter = get(g, "filter")
            .filter(|v| truthy(Some(v)))
            .cloned()
            .unwrap_or_else(|| sv(""));
        pg_entries.push(("filter", filter));
        entries.push(("pg", obj(pg_entries)));
        let node = obj(entries);
        if let Some(nodes) = profiles
            .as_object_mut()
            .and_then(|m| m.get_mut("Manual"))
            .and_then(|v| v.as_object_mut())
            .and_then(|m| m.get_mut("nodes"))
            .and_then(|v| v.as_array_mut())
        {
            nodes.push(node);
        }
    }
    set(settings, "policyGroups", arr(vec![]));
    true
}

fn uri_value_to_string(v: &Value) -> String {
    if truthy(Some(v)) {
        js_to_string(v)
    } else {
        String::new()
    }
}

/// Pure part of `_resolveXrayConfig(rawUri)`: builds the settings copy
/// (`dnsSettingsFor(advSettings)` + `routeNodeUris` + `policyGroupsResolved`),
/// resolves an active `pgroup://` group (saved or `ext_group` from an
/// external session), then generates the Xray config via the helper.js port.
///
/// Returns the generated config text, or `EmptyPolicyGroup` when an active
/// saved group has no members (the original throws `t('toast_pg_empty')`).
pub fn resolve_xray_config(
    settings: &Value,
    profiles: &Value,
    raw_uri: &str,
    is_nonroot: bool,
    ext_group: Option<&Value>,
    ctx: &ConvertContext,
) -> Result<String, ResolveConfigError> {
    let mut gen = dns_settings_for(Some(settings));
    if !gen.is_object() {
        gen = obj(vec![]);
    }
    let route_uris = collect_route_node_uris(settings, profiles);
    let collected = collect_policy_groups_resolved(profiles, settings, None);
    set(&mut gen, "routeNodeUris", route_uris);
    set(
        &mut gen,
        "policyGroupsResolved",
        Value::Array(collected.clone()),
    );
    let mut raw = raw_uri.to_string();
    if let Some(gid) = raw.strip_prefix("pgroup://") {
        let gid = gid.to_string();
        let ext = ext_group.filter(|eg| {
            truthy(Some(eg))
                && get(eg, "id").and_then(Value::as_str) == Some(gid.as_str())
                && matches!(get(eg, "uris"), Some(Value::Array(a)) if !a.is_empty())
        });
        if let Some(eg) = ext {
            let eg_uris = get(eg, "uris").cloned().unwrap_or_else(|| arr(vec![]));
            let mut entries: Vec<(&str, Value)> = vec![("id", sv(gid.clone()))];
            if let Some(t) = get(eg, "type") {
                entries.push(("type", t.clone()));
            }
            entries.push(("uris", eg_uris.clone()));
            let ext_item = obj(entries);
            let mut list = vec![ext_item];
            for item in collected {
                if matches!(get(&item, "id"), Some(Value::String(s)) if s == &gid) {
                    continue;
                }
                list.push(item);
            }
            set(&mut gen, "policyGroupsResolved", Value::Array(list));
            set(&mut gen, "activeGroupId", sv(gid.clone()));
            let first = eg_uris
                .as_array()
                .and_then(|a| a.first())
                .cloned()
                .unwrap_or(Value::Null);
            raw = uri_value_to_string(&first);
        } else {
            let members = match find_policy_group(profiles, &gid) {
                Some(g) => policy_group_nodes(profiles, &g),
                None => Vec::new(),
            };
            if members.is_empty() {
                return Err(ResolveConfigError::EmptyPolicyGroup);
            }
            let resolved = collect_policy_groups_resolved(profiles, settings, Some(&gid));
            set(&mut gen, "policyGroupsResolved", Value::Array(resolved));
            set(&mut gen, "activeGroupId", sv(gid.clone()));
            let first_uri = get(&members[0], "rawUri").unwrap_or(&Value::Null);
            raw = uri_value_to_string(first_uri);
        }
    }
    if raw.starts_with("chain://") {
        let hops = parse_chain_hops(&raw);
        Ok(convert_chain_hops_to_xray_json(
            &hops,
            Some(&gen),
            is_nonroot,
            ctx,
        ))
    } else {
        Ok(convert_uri_to_xray_json(&raw, Some(&gen), is_nonroot, ctx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn remarks_and_group_membership() {
        let profiles = json!({
            "Manual": { "url": null, "nodes": [
                {"id": "n1", "name": "HK 1", "rawUri": "vless://u@a:443#A", "protocol": "vless"},
                {"id": "g1", "name": "G", "rawUri": "pgroup://g1", "pg": {"type": "random", "source": "", "filter": "^hk"}},
                {"id": "n2", "name": "", "address": "SG 2", "rawUri": "trojan://p@b:443#B", "protocol": "trojan"}
            ]}
        });
        let groups = all_policy_groups(&profiles);
        assert_eq!(groups.len(), 1);
        let g = find_policy_group(&profiles, "g1").unwrap();
        let members = policy_group_nodes(&profiles, &g);
        assert_eq!(members.len(), 1);
        assert_eq!(members[0]["id"], "n1");
        assert_eq!(node_remark(&json!({"name": "", "address": "A"})), "A");
        assert_eq!(node_remark(&json!({})), "");
        assert!(active_is_group(&profiles, Some("Manual:g1")));
        assert!(!active_is_group(&profiles, Some("Manual:n1")));
        assert!(!active_is_group(&profiles, None));
    }

    #[test]
    fn legacy_policy_groups_move_to_manual() {
        let mut settings = json!({"policyGroups": [{"id": "g1", "name": "Old", "type": "leastPing", "category": "Work", "filter": "^A"}]});
        let mut profiles = json!({});
        assert!(migrate_legacy_policy_groups(&mut settings, &mut profiles));
        assert_eq!(settings["policyGroups"], json!([]));
        let node = &profiles["Manual"]["nodes"][0];
        assert_eq!(node["rawUri"], "pgroup://g1");
        assert_eq!(node["pg"]["source"], "Work");
        assert!(is_group_node(node));
        assert!(!migrate_legacy_policy_groups(&mut settings, &mut profiles));
    }
}
