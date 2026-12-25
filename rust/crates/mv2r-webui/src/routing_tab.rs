//! `main.js` Routing tab UI (U9 batch 5): routing rule list rendering,
//! add/edit modal, import/export presets, process picker, drag-sort pointer
//! helper, policy-group modal and the move-node modal.
//!
//! Exported page globals: `renderRoutingRules`, `moveRoutingRule`,
//! `_populateRuleOutboundSelect`, `openAddRoutingRuleModal`, `editRoutingRule`,
//! `closeRoutingRuleModal`, `saveRoutingRule`, `addUnknownAppsToProcess`,
//! `openProcessPicker`, `closeProcessPicker`, `confirmProcessPicker`,
//! `setProcessPickerFilter`, `onProcessPickerSearch`, `renderProcessPicker`,
//! `loadProcessPickerPage`, `onProcessPickerScroll`, `_buildProcessPickerRow`,
//! `toggleRoutingRuleEnabled`, `deleteRoutingRule`, `persistRoutingRules`,
//! `resetRoutingRulesToDefault`, `openImportRoutingModal`,
//! `closeImportRoutingModal`, `fetchRoutingPresetFromUrl`,
//! `importRoutingRulesFromJson`, `exportRoutingRulesToClipboard`,
//! `_scrollParentOf`, `_startDragSort`, `openMoveNodeModal`,
//! `closeMoveNodeModal`, `confirmMoveNode`, `openPolicyGroupModal`,
//! `closePolicyGroupModal`, `savePolicyGroup`.

use mv2r_core::profiles as core_profiles;
use mv2r_core::routing_ui;
use mv2r_core::util::{js_ordered_keys, js_to_string, js_trim, to_js_json, truthy};
use mv2r_core::webui_misc;
use serde_json::{json, Map, Value};
use wasm_bindgen::prelude::*;

pub const ROUTING_BUILTIN_TAGS_UI: [&str; 4] = ["proxy", "direct", "block", "drop"];
pub const POLICY_GROUP_PREFIX: &str = "group:";
pub const POLICY_GROUP_TYPES: [&str; 5] =
    ["random", "roundRobin", "leastPing", "leastLoad", "failover"];
pub const EXCLUDE_PAGE_SIZE: usize = 40;
pub const RULE_PROCESS_UNKNOWN: &str = "__unknown_apps__";

pub fn policy_group_type_key(t: &str) -> Option<&'static str> {
    match t {
        "random" => Some("pg_type_random"),
        "roundRobin" => Some("pg_type_roundRobin"),
        "leastPing" => Some("pg_type_leastPing"),
        "leastLoad" => Some("pg_type_leastLoad"),
        "failover" => Some("pg_type_failover"),
        _ => None,
    }
}

fn tr_for(lang: &str, key: &str, params: &[(&str, &str)]) -> String {
    crate::i18n::tr_for(lang, key, params)
}

fn rule_str_field(rule: &Value, key: &str) -> String {
    match rule.get(key) {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    }
}

// ---------------------------------------------------------------------------
// pure routing rule / modal models
// ---------------------------------------------------------------------------

fn js_member(obj: &Value, key: &str) -> Option<Value> {
    // Distinguishes a missing/undefined property (JS object spread / JSON.stringify
    // drops it) from an explicit null (kept).
    obj.as_object()
        .and_then(|m| m.get(key))
        .filter(|v| !v.is_null())
        .cloned()
}

fn outbound_choice(tag: Value, subscription_id: Option<Value>, node_id: Option<Value>) -> Value {
    let mut m = Map::new();
    m.insert("outboundTag".into(), tag);
    if let Some(sid) = subscription_id {
        m.insert("subscriptionId".into(), sid);
    }
    if let Some(nid) = node_id {
        m.insert("nodeId".into(), nid);
    }
    Value::Object(m)
}

fn picker_button(label: &str, value: Value, active: bool, prefix: &str) -> Value {
    json!({
        "tag": "button",
        "class": "btn-menu-trigger",
        "text": label,
        "pressed": active,
        "value": value,
        "prefix": prefix,
    })
}

/// Alpha `_populateRuleOutboundSelect(rule)`: the `<details id="rule-outbound">`
/// outbound picker model (summary text + top-level buttons + collapsible
/// category / policy-group sections, each option carrying its selection object).
pub fn rule_outbound_picker_model(rule: &Value, profiles: &Value, lang: &str) -> Value {
    let fields = routing_ui::rule_outbound_fields(rule);
    let selected = fields
        .get("outboundTag")
        .cloned()
        .unwrap_or_else(|| json!("proxy"));
    let selected_str = js_to_string(&selected);
    let kind = routing_ui::rule_outbound_type(&fields);
    let groups = routing_ui::all_policy_groups(profiles);
    let group = if kind == "group" {
        groups.iter().find(|g| {
            format!(
                "{POLICY_GROUP_PREFIX}{}",
                g.get("id").map(js_to_string).unwrap_or_default()
            ) == selected_str
        })
    } else {
        None
    };
    let target = if kind == "node" {
        routing_ui::resolve_route_node(profiles, &fields)
    } else {
        None
    };
    let target_cat = target.as_ref().map(|(c, _)| c.clone());
    let target_idx: Option<usize> = target.as_ref().and_then(|(cat, node)| {
        profiles
            .get(cat)
            .and_then(|c| c.get("nodes"))
            .and_then(Value::as_array)
            .and_then(|nodes| nodes.iter().position(|n| n == node))
    });

    let mut summary = if kind == "group" {
        tr_for(lang, "opt_outbound_group_missing", &[])
    } else {
        tr_for(
            lang,
            "opt_outbound_node_missing",
            &[("name", &selected_str)],
        )
    };
    let mut children: Vec<Value> = Vec::new();
    let builtin = if kind == "builtin" {
        Some(selected_str.clone())
    } else {
        None
    };
    let push_button = |children: &mut Vec<Value>,
                       label: &str,
                       value: Value,
                       active: bool,
                       prefix: &str,
                       summary: &mut String| {
        if active {
            *summary = format!("{prefix}{label}");
        }
        children.push(picker_button(label, value, active, prefix));
    };
    push_button(
        &mut children,
        &tr_for(lang, "opt_outbound_proxy", &[]),
        outbound_choice(json!("proxy"), None, None),
        builtin.as_deref() == Some("proxy"),
        "",
        &mut summary,
    );
    push_button(
        &mut children,
        &tr_for(lang, "opt_outbound_direct", &[]),
        outbound_choice(json!("direct"), None, None),
        builtin.as_deref() == Some("direct"),
        "",
        &mut summary,
    );
    push_button(
        &mut children,
        &tr_for(lang, "opt_outbound_block", &[]),
        outbound_choice(json!("block"), None, None),
        builtin.as_deref() == Some("block"),
        "",
        &mut summary,
    );
    push_button(
        &mut children,
        &tr_for(lang, "opt_outbound_drop", &[]),
        outbound_choice(json!("drop"), None, None),
        builtin.as_deref() == Some("drop"),
        "",
        &mut summary,
    );

    if let Some(map) = profiles.as_object() {
        for category in js_ordered_keys(map) {
            let Some(cat) = map.get(category.as_str()) else {
                continue;
            };
            let nodes = cat
                .get("nodes")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let count = nodes
                .iter()
                .filter(|n| !core_profiles::is_group_node(n))
                .count();
            if count == 0 {
                continue;
            }
            let expanded = target_cat.as_deref() == Some(category.as_str());
            let mut options: Vec<Value> = Vec::new();
            let labels = routing_ui::route_node_labels(profiles, category.as_str());
            let cat_id = js_member(cat, "id");
            for (idx, label_val) in labels {
                let Some(node) = nodes.get(idx) else {
                    continue;
                };
                let label = js_to_string(&label_val);
                let active = expanded && target_idx == Some(idx);
                let prefix = format!("[{category}] ");
                if active {
                    summary = format!("{prefix}{label}");
                }
                let value = outbound_choice(
                    routing_ui::node_remark_value(node),
                    cat_id.clone(),
                    js_member(node, "id"),
                );
                options.push(picker_button(&label, value, active, &prefix));
            }
            children.push(json!({
                "tag": "details",
                "label": format!("{category} ({count})"),
                "open": expanded,
                "options": options,
            }));
        }
    }
    if !groups.is_empty() {
        let expanded = group.is_some();
        let mut options: Vec<Value> = Vec::new();
        for g in &groups {
            let id = g.get("id").map(js_to_string).unwrap_or_default();
            let name = g.get("name").map(js_to_string).unwrap_or_default();
            let active = group
                .and_then(|cur| cur.get("id").map(js_to_string))
                .as_deref()
                == Some(id.as_str());
            let value = outbound_choice(json!(format!("{POLICY_GROUP_PREFIX}{id}")), None, None);
            if active {
                summary = name.clone();
            }
            options.push(picker_button(&name, value, active, ""));
        }
        children.push(json!({
            "tag": "details",
            "label": tr_for(lang, "opt_outbound_group_label", &[]),
            "open": expanded,
            "options": options,
        }));
    }
    json!({ "summary": summary, "children": children, "selected": fields })
}

pub struct RuleBadge {
    pub class: String,
    pub text: String,
    pub title: Option<String>,
}

fn node_label_for_target(
    profiles: &Value,
    category: &str,
    node: &Value,
    cache: &mut std::collections::HashMap<String, Vec<(usize, Value)>>,
) -> Option<String> {
    if !cache.contains_key(category) {
        let labels = routing_ui::route_node_labels(profiles, category);
        cache.insert(category.to_string(), labels);
    }
    let nodes = profiles
        .get(category)
        .and_then(|c| c.get("nodes"))
        .and_then(Value::as_array);
    let idx = nodes.and_then(|ns| ns.iter().position(|n| n == node))?;
    cache
        .get(category)
        .and_then(|l| l.iter().find(|(i, _)| *i == idx))
        .map(|(_, v)| js_to_string(v))
}

/// Badge of one routing rule's outbound target (`renderRoutingRules`).
pub fn rule_outbound_badge(
    rule: &Value,
    profiles: &Value,
    lang: &str,
    cache: &mut std::collections::HashMap<String, Vec<(usize, Value)>>,
) -> RuleBadge {
    let tag = match rule.get("outboundTag") {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => "proxy".to_string(),
    };
    let kind = routing_ui::rule_outbound_type(rule);
    if kind == "builtin" {
        return RuleBadge {
            class: format!("routing-rule-outbound-badge tag-{tag}"),
            text: tag,
            title: None,
        };
    }
    if kind == "group" {
        let gid = tag.strip_prefix(POLICY_GROUP_PREFIX).unwrap_or("");
        let g = routing_ui::find_policy_group(profiles, gid);
        let class = format!(
            "routing-rule-outbound-badge tag-group{}",
            if g.is_some() { "" } else { " tag-missing" }
        );
        let text = match &g {
            Some(g) => g.get("name").map(js_to_string).unwrap_or_default(),
            None => tr_for(lang, "opt_outbound_group_missing", &[]),
        };
        return RuleBadge {
            class,
            text,
            title: None,
        };
    }
    let target = routing_ui::resolve_route_node(profiles, rule);
    let class = format!(
        "routing-rule-outbound-badge tag-node{}",
        if target.is_some() { "" } else { " tag-missing" }
    );
    let mut text = tag.clone();
    let mut title = None;
    match &target {
        None => {
            title = Some(tr_for(lang, "opt_outbound_node_missing", &[("name", &tag)]));
        }
        Some((category, node)) => {
            let sub_truthy = rule
                .get("subscriptionId")
                .map(|v| truthy(Some(v)))
                .unwrap_or(false);
            if sub_truthy {
                if let Some(label) = node_label_for_target(profiles, category, node, cache) {
                    text = format!("[{category}] {label}");
                } else {
                    text = format!("[{category}] {}", routing_ui::node_remark(node));
                }
            }
        }
    }
    RuleBadge { class, text, title }
}

/// View model behind `renderRoutingRules`.
pub fn routing_rules_view(
    rules: &Value,
    profiles: &Value,
    sdk: f64,
    _route_only: bool,
    lang: &str,
) -> Value {
    let empty = !rules.as_array().map(|a| !a.is_empty()).unwrap_or(false);
    let mut rows = Vec::new();
    let mut label_cache = std::collections::HashMap::new();
    if let Some(arr) = rules.as_array() {
        for (index, rule) in arr.iter().enumerate() {
            let remarks = rule_str_field(rule, "remarks");
            let remarks_trim = js_trim(&remarks);
            let name = if !remarks_trim.is_empty() {
                remarks_trim.to_string()
            } else {
                tr_for(lang, "rule_untitled", &[])
            };
            let meta =
                webui_misc::summarize_routing_rule(rule, &tr_for(lang, "rule_no_conditions", &[]));
            let warn = crate::main_logic::rule_may_not_work(Some(rule), sdk);
            let badge = rule_outbound_badge(rule, profiles, lang, &mut label_cache);
            let enabled = rule.get("enabled") != Some(&Value::Bool(false));
            rows.push(json!({
                "index": index,
                "disabled": !enabled,
                "name": name,
                "meta": meta,
                "warn": warn,
                "warn_text": tr_for(lang, "rule_may_not_work", &[]),
                "warn_hint": tr_for(lang, "rule_may_not_work_hint", &[]),
                "badge": {
                    "class": badge.class,
                    "text": badge.text,
                    "title": badge.title,
                },
                "enabled": enabled,
                "edit_title": tr_for(lang, "menu_edit", &[]),
                "delete_title": tr_for(lang, "btn_delete", &[]),
            }));
        }
    }
    json!({ "empty": empty, "rows": rows })
}

#[allow(clippy::too_many_arguments)]
pub fn routing_rule_from_fields(
    remarks: &str,
    locked: bool,
    domain: &str,
    ip: &str,
    port: &str,
    source_ip: &str,
    source_port: &str,
    process: &str,
    protocol: &str,
    network: &str,
    outbound_fields: &Value,
    enabled: bool,
) -> Value {
    let mut m = Map::new();
    m.insert("remarks".into(), Value::String(remarks.to_string()));
    m.insert("locked".into(), Value::Bool(locked));
    m.insert("domain".into(), Value::String(domain.to_string()));
    m.insert("ip".into(), Value::String(ip.to_string()));
    m.insert("port".into(), Value::String(port.to_string()));
    m.insert("sourceIP".into(), Value::String(source_ip.to_string()));
    m.insert("sourcePort".into(), Value::String(source_port.to_string()));
    m.insert("process".into(), Value::String(process.to_string()));
    m.insert("protocol".into(), Value::String(protocol.to_string()));
    m.insert("network".into(), Value::String(network.to_string()));
    // `..._ruleOutbound` spread (outboundTag, subscriptionId?, nodeId?).
    if let Some(obj) = outbound_fields.as_object() {
        for (k, v) in obj {
            m.insert(k.clone(), v.clone());
        }
    }
    m.insert("enabled".into(), Value::Bool(enabled));
    Value::Object(m)
}

/// `_normalizeProcessInput(raw)` as `(tokens, invalid)`.
pub fn normalize_process_raw(raw: &str) -> (Vec<String>, Vec<String>) {
    let v = webui_misc::normalize_process_input(Some(&Value::String(raw.to_string())));
    let tokens = v
        .get("tokens")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(js_to_string).collect())
        .unwrap_or_default();
    let invalid = v
        .get("invalid")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(js_to_string).collect())
        .unwrap_or_default();
    (tokens, invalid)
}

fn value_to_rule_str(v: Option<&Value>) -> String {
    match v {
        Some(x) if truthy(Some(x)) => js_to_string(x),
        _ => String::new(),
    }
}

/// One rule imported from a preset JSON object (`importRoutingRulesFromJson`).
pub fn imported_rule_from_raw(raw: &Value) -> Value {
    let remarks = match raw.get("remarks") {
        Some(v) if truthy(Some(v)) => v.clone(),
        _ => Value::String(String::new()),
    };
    let locked = raw.get("locked").map(|v| truthy(Some(v))).unwrap_or(false);
    let domain = webui_misc::rt_to_csv(raw.get("domain"));
    let ip = webui_misc::rt_to_csv(raw.get("ip"));
    let port = match raw.get("port") {
        Some(v) if !v.is_null() => js_to_string(v),
        _ => String::new(),
    };
    let source_val = match raw.get("sourceIP") {
        Some(v) => Some(v),
        None => raw.get("source"),
    };
    let source_ip = webui_misc::rt_to_csv(source_val);
    let source_port = match raw.get("sourcePort") {
        Some(v) if !v.is_null() => js_to_string(v),
        _ => String::new(),
    };
    let proc_csv = webui_misc::rt_to_csv(raw.get("process"));
    let (tokens, _) = normalize_process_raw(&proc_csv);
    let protocol = webui_misc::rt_to_csv(raw.get("protocol"));
    let network = match raw.get("network") {
        Some(v) if truthy(Some(v)) => v.clone(),
        _ => Value::String(String::new()),
    };
    let outbound_fields = routing_ui::rule_outbound_fields(raw);
    let enabled = raw.get("enabled") != Some(&Value::Bool(false));
    let mut m = Map::new();
    m.insert("remarks".into(), remarks);
    m.insert("locked".into(), Value::Bool(locked));
    m.insert("domain".into(), Value::String(domain));
    m.insert("ip".into(), Value::String(ip));
    m.insert("port".into(), Value::String(port));
    m.insert("sourceIP".into(), Value::String(source_ip));
    m.insert("sourcePort".into(), Value::String(source_port));
    m.insert("process".into(), Value::String(tokens.join(",")));
    m.insert("protocol".into(), Value::String(protocol));
    m.insert("network".into(), network);
    if let Some(obj) = outbound_fields.as_object() {
        for (k, v) in obj {
            m.insert(k.clone(), v.clone());
        }
    }
    m.insert("enabled".into(), Value::Bool(enabled));
    Value::Object(m)
}

/// `importRoutingRulesFromJson` merge: preset replaces unlocked rules, keeps
/// locked ones. `None` when `parsed` is not an array.
pub fn import_routing_rules_plan(current: Option<&Value>, parsed: &Value) -> Option<Vec<Value>> {
    let Value::Array(items) = parsed else {
        return None;
    };
    let imported: Vec<Value> = items.iter().map(imported_rule_from_raw).collect();
    let mut out: Vec<Value> = Vec::new();
    if let Some(Value::Array(cur)) = current {
        for r in cur {
            if r.get("locked").map(|v| truthy(Some(v))).unwrap_or(false) {
                out.push(r.clone());
            }
        }
    }
    out.extend(imported);
    Some(out)
}

/// `exportRoutingRulesToClipboard` export array.
pub fn export_routing_rules_model(rules: &Value) -> Value {
    let arr = rules.as_array().cloned().unwrap_or_default();
    let mut out: Vec<Value> = Vec::new();
    for rule in &arr {
        let mut obj = Map::new();
        if let Some(remarks) = rule.get("remarks") {
            if truthy(Some(remarks)) {
                obj.insert("remarks".into(), remarks.clone());
            }
        }
        obj.insert(
            "enabled".into(),
            Value::Bool(rule.get("enabled") != Some(&Value::Bool(false))),
        );
        obj.insert(
            "locked".into(),
            Value::Bool(rule.get("locked").map(|v| truthy(Some(v))).unwrap_or(false)),
        );
        let domain = webui_misc::rt_split_csv(rule.get("domain"));
        if !domain.is_empty() {
            obj.insert(
                "domain".into(),
                Value::Array(domain.into_iter().map(Value::String).collect()),
            );
        }
        let ip = webui_misc::rt_split_csv(rule.get("ip"));
        if !ip.is_empty() {
            obj.insert(
                "ip".into(),
                Value::Array(ip.into_iter().map(Value::String).collect()),
            );
        }
        let port = value_to_rule_str(rule.get("port"));
        if !js_trim(&port).is_empty() {
            obj.insert("port".into(), Value::String(js_trim(&port).to_string()));
        }
        let source_ip = webui_misc::rt_split_csv(rule.get("sourceIP"));
        if !source_ip.is_empty() {
            obj.insert(
                "sourceIP".into(),
                Value::Array(source_ip.into_iter().map(Value::String).collect()),
            );
        }
        let source_port = value_to_rule_str(rule.get("sourcePort"));
        if !js_trim(&source_port).is_empty() {
            obj.insert(
                "sourcePort".into(),
                Value::String(js_trim(&source_port).to_string()),
            );
        }
        let proc = webui_misc::rt_split_csv(rule.get("process"));
        if !proc.is_empty() {
            obj.insert(
                "process".into(),
                Value::Array(proc.into_iter().map(Value::String).collect()),
            );
        }
        let protocol = webui_misc::rt_split_csv(rule.get("protocol"));
        if !protocol.is_empty() {
            obj.insert(
                "protocol".into(),
                Value::Array(protocol.into_iter().map(Value::String).collect()),
            );
        }
        let network = value_to_rule_str(rule.get("network"));
        if !js_trim(&network).is_empty() {
            obj.insert(
                "network".into(),
                Value::String(js_trim(&network).to_string()),
            );
        }
        let outbound_fields = routing_ui::rule_outbound_fields(rule);
        if let Some(fields) = outbound_fields.as_object() {
            for (k, v) in fields {
                obj.insert(k.clone(), v.clone());
            }
        }
        out.push(Value::Object(obj));
    }
    Value::Array(out)
}

pub fn export_routing_rules_json(rules: &Value) -> String {
    to_js_json(&export_routing_rules_model(rules))
}

/// Process picker filter rows (`renderProcessPicker`).
pub fn process_picker_rows(
    apps: &[crate::excludeapps::App],
    filter: &str,
    query: &str,
    picked: &[String],
) -> Vec<(usize, crate::excludeapps::Instance)> {
    let q = query.to_lowercase();
    let mut rows = Vec::new();
    for (ai, a) in apps.iter().enumerate() {
        if filter == "user" && a.is_system {
            continue;
        }
        if filter == "system" && !a.is_system {
            continue;
        }
        if !q.is_empty() {
            let label = a.app_label.to_lowercase();
            let pkg = a.package_name.to_lowercase();
            if !label.contains(&q) && !pkg.contains(&q) {
                continue;
            }
        }
        for inst in crate::excludeapps::instances(a) {
            if filter == "picked" && !picked.iter().any(|k| k == &inst.key) {
                continue;
            }
            rows.push((ai, inst));
        }
    }
    rows
}

/// `confirmProcessPicker`: keep already-typed tokens, drop unticked installed
/// apps, append newly ticked ones.
pub fn confirm_process_picker_tokens(
    input: &str,
    apps: &[crate::excludeapps::App],
    picked: &[String],
) -> Vec<String> {
    let mut installed: Vec<String> = Vec::new();
    for a in apps {
        for inst in crate::excludeapps::instances(a) {
            if !installed.iter().any(|k| k == &inst.key) {
                installed.push(inst.key);
            }
        }
    }
    let (tokens, _) = normalize_process_raw(input);
    let mut out: Vec<String> = Vec::new();
    for x in tokens {
        let keep = x == RULE_PROCESS_UNKNOWN || !installed.contains(&x) || picked.contains(&x);
        if keep && !out.contains(&x) {
            out.push(x);
        }
    }
    for x in picked {
        if !out.iter().any(|k| k == x) {
            out.push(x.clone());
        }
    }
    out
}

/// Policy-group filter validity (`new RegExp(filter, 'i')`).
pub fn policy_group_filter_valid(filter: &str) -> bool {
    if filter.is_empty() {
        return true;
    }
    fancy_regex::RegexBuilder::new(filter)
        .case_insensitive(true)
        .build()
        .is_ok()
}

/// `savePolicyGroup` duplicate-name check over `_allPolicyGroups()`.
pub fn policy_group_name_taken(groups: &[Value], name: &str, editing_id: Option<&str>) -> bool {
    groups.iter().any(|g| {
        g.get("name").map(js_to_string).as_deref() == Some(name)
            && g.get("id").map(js_to_string).as_deref() != editing_id
    })
}

#[derive(Debug)]
pub struct MoveOutcome {
    pub dest: String,
    pub active_changed: bool,
    pub active_value: String,
}

/// `confirmMoveNode` mutation on `profiles` / `activeConfig`.
/// `Ok(None)` = nothing to do (same/empty dest or node missing);
/// `Err(key)` = toast key (bad category name).
pub fn move_node_in_profiles(
    profiles: &mut Value,
    active: &mut Option<String>,
    category: &str,
    id: &str,
    new_cat_raw: &str,
    target_raw: &str,
) -> Result<Option<MoveOutcome>, &'static str> {
    let idx = profiles
        .get(category)
        .and_then(|c| c.get("nodes"))
        .and_then(Value::as_array)
        .and_then(|nodes| {
            nodes
                .iter()
                .position(|n| n.get("id").and_then(Value::as_str) == Some(id))
        });
    let Some(idx) = idx else {
        return Ok(None);
    };
    let new_cat = js_trim(new_cat_raw).to_string();
    let dest = if !new_cat.is_empty() {
        new_cat.clone()
    } else {
        target_raw.to_string()
    };
    if dest.is_empty() || dest == category {
        return Ok(None);
    }
    if !new_cat.is_empty() && !webui_misc::valid_category_name(&new_cat) {
        return Err("toast_category_bad_name");
    }
    let dest_missing = !profiles
        .as_object()
        .map(|m| m.contains_key(&dest))
        .unwrap_or(false);
    if dest_missing || !truthy(profiles.get(&dest)) {
        let mut m = Map::new();
        m.insert("url".into(), Value::Null);
        m.insert("nodes".into(), json!([]));
        m.insert("custom".into(), Value::Bool(true));
        if !profiles.is_object() {
            *profiles = json!({});
        }
        if let Some(pm) = profiles.as_object_mut() {
            pm.insert(dest.clone(), Value::Object(m));
        }
    }
    let Some(node) = profiles
        .get(category)
        .and_then(|c| c.get("nodes"))
        .and_then(Value::as_array)
        .and_then(|nodes| nodes.get(idx))
        .cloned()
    else {
        return Ok(None);
    };
    let mut node = node;
    let was_active = active.as_deref() == Some(format!("{category}:{id}").as_str());
    let existing_ids: Vec<String> = profiles
        .get(&dest)
        .and_then(|c| c.get("nodes"))
        .and_then(Value::as_array)
        .map(|nodes| {
            nodes
                .iter()
                .filter_map(|n| n.get("id").map(js_to_string))
                .collect()
        })
        .unwrap_or_default();
    let node_id = node.get("id").map(js_to_string).unwrap_or_default();
    if existing_ids.iter().any(|x| x == &node_id) {
        let unique = core_profiles::unique_node_id(
            profiles
                .get(&dest)
                .and_then(|c| c.get("nodes"))
                .and_then(Value::as_array)
                .map(|v| v.as_slice())
                .unwrap_or(&[]),
            &node_id,
        );
        let is_group = core_profiles::is_group_node(&node);
        if let Some(m) = node.as_object_mut() {
            m.insert("id".into(), Value::String(unique.clone()));
            if is_group {
                m.insert("rawUri".into(), Value::String(format!("pgroup://{unique}")));
            }
        }
    }
    if let Some(nodes) = profiles
        .get_mut(category)
        .and_then(|c| c.get_mut("nodes"))
        .and_then(Value::as_array_mut)
    {
        if idx < nodes.len() {
            nodes.remove(idx);
        }
    }
    if let Some(nodes) = profiles
        .get_mut(&dest)
        .and_then(|c| c.get_mut("nodes"))
        .and_then(Value::as_array_mut)
    {
        nodes.push(node.clone());
    }
    let mut active_changed = false;
    let mut active_value = String::new();
    if was_active {
        let final_id = node.get("id").map(js_to_string).unwrap_or_default();
        active_value = format!("{dest}:{final_id}");
        *active = Some(active_value.clone());
        active_changed = true;
    }
    Ok(Some(MoveOutcome {
        dest,
        active_changed,
        active_value,
    }))
}

// ---------------------------------------------------------------------------
// wasm-bindgen exports
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = renderRoutingRules)]
pub fn render_routing_rules_js() {
    #[cfg(target_arch = "wasm32")]
    web::render_routing_rules_impl();
}

#[wasm_bindgen(js_name = moveRoutingRule)]
pub fn move_routing_rule_js(index: JsValue, delta: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let i = crate::dom::to_number_js(&index) as i64;
        let d = crate::dom::to_number_js(&delta) as i64;
        web::move_routing_rule_impl(i, d);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (index, delta);
}

#[wasm_bindgen(js_name = _populateRuleOutboundSelect)]
pub fn populate_rule_outbound_select_js(rule: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let r = match crate::from_js(rule.clone()) {
            Some(v) if truthy(Some(&v)) && v.is_object() => v,
            _ => json!({}),
        };
        web::populate_rule_outbound_select(&r);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = rule;
}

#[wasm_bindgen(js_name = openAddRoutingRuleModal)]
pub fn open_add_routing_rule_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::open_add_routing_rule_modal();
}

#[wasm_bindgen(js_name = editRoutingRule)]
pub fn edit_routing_rule_js(index: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let i = crate::dom::to_number_js(&index) as usize;
        web::edit_routing_rule(i);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = index;
}

#[wasm_bindgen(js_name = closeRoutingRuleModal)]
pub fn close_routing_rule_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_routing_rule_modal();
}

#[wasm_bindgen(js_name = saveRoutingRule)]
pub fn save_routing_rule_js() {
    #[cfg(target_arch = "wasm32")]
    web::save_routing_rule_impl();
}

#[wasm_bindgen(js_name = addUnknownAppsToProcess)]
pub fn add_unknown_apps_to_process_js() {
    #[cfg(target_arch = "wasm32")]
    web::add_unknown_apps_to_process();
}

#[wasm_bindgen(js_name = openProcessPicker)]
pub fn open_process_picker_js() {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn(web::open_process_picker());
    }
}

#[wasm_bindgen(js_name = closeProcessPicker)]
pub fn close_process_picker_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_process_picker();
}

#[wasm_bindgen(js_name = confirmProcessPicker)]
pub fn confirm_process_picker_js() {
    #[cfg(target_arch = "wasm32")]
    web::confirm_process_picker();
}

#[wasm_bindgen(js_name = setProcessPickerFilter)]
pub fn set_process_picker_filter_js(filter: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let f = match crate::from_js(filter.clone()) {
            Some(Value::String(s)) => s,
            Some(v) if truthy(Some(&v)) => js_to_string(&v),
            _ => String::new(),
        };
        web::set_process_picker_filter(&f);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = filter;
}

#[wasm_bindgen(js_name = onProcessPickerSearch)]
pub fn on_process_picker_search_js() {
    #[cfg(target_arch = "wasm32")]
    web::on_process_picker_search();
}

#[wasm_bindgen(js_name = renderProcessPicker)]
pub fn render_process_picker_js() {
    #[cfg(target_arch = "wasm32")]
    web::render_process_picker();
}

#[wasm_bindgen(js_name = loadProcessPickerPage)]
pub fn load_process_picker_page_js() {
    #[cfg(target_arch = "wasm32")]
    web::load_process_picker_page();
}

#[wasm_bindgen(js_name = onProcessPickerScroll)]
pub fn on_process_picker_scroll_js() {
    #[cfg(target_arch = "wasm32")]
    web::on_process_picker_scroll();
}

#[wasm_bindgen(js_name = _buildProcessPickerRow)]
pub fn build_process_picker_row_js(app: JsValue, inst: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let a = app_from_js(&app);
        let inst = inst_from_js(&inst);
        match a
            .zip(inst)
            .and_then(|(a, i)| web::build_process_picker_row(&a, &i))
        {
            Some(el) => el.into(),
            None => JsValue::NULL,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (app, inst);
        JsValue::NULL
    }
}

#[cfg(target_arch = "wasm32")]
fn app_from_js(v: &JsValue) -> Option<crate::excludeapps::App> {
    let val = crate::from_js(v.clone())?;
    let package_name = val.get("packageName")?.as_str()?.to_string();
    let app_label = val
        .get("appLabel")
        .and_then(Value::as_str)
        .unwrap_or(&package_name)
        .to_string();
    let is_system = val.get("isSystem") == Some(&Value::Bool(true));
    Some(crate::excludeapps::App {
        package_name,
        app_label,
        is_system,
        owner: None,
        users: Vec::new(),
    })
}

#[cfg(target_arch = "wasm32")]
fn inst_from_js(v: &JsValue) -> Option<crate::excludeapps::Instance> {
    let val = crate::from_js(v.clone())?;
    if let Some(k) = val.get("key").and_then(Value::as_str) {
        return Some(crate::excludeapps::Instance {
            user: val
                .get("user")
                .and_then(Value::as_str)
                .unwrap_or("0")
                .to_string(),
            name: val
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            key: k.to_string(),
        });
    }
    None
}

#[wasm_bindgen(js_name = toggleRoutingRuleEnabled)]
pub fn toggle_routing_rule_enabled_js(index: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let i = crate::dom::to_number_js(&index) as usize;
        web::toggle_routing_rule_enabled(i);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = index;
}

#[wasm_bindgen(js_name = deleteRoutingRule)]
pub fn delete_routing_rule_js(index: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let i = crate::dom::to_number_js(&index) as usize;
        crate::js_async::spawn(web::delete_routing_rule(i));
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = index;
}

#[wasm_bindgen(js_name = persistRoutingRules)]
pub fn persist_routing_rules_js() {
    #[cfg(target_arch = "wasm32")]
    web::persist_routing_rules_impl();
}

/// Rust-side caller used by the debounced reorder timer.
#[cfg(target_arch = "wasm32")]
pub(crate) fn persist_routing_rules_impl() {
    web::persist_routing_rules_impl();
}

#[wasm_bindgen(js_name = resetRoutingRulesToDefault)]
pub fn reset_routing_rules_to_default_js() {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn(web::reset_routing_rules_to_default());
    }
}

#[wasm_bindgen(js_name = openImportRoutingModal)]
pub fn open_import_routing_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::open_import_routing_modal();
}

#[wasm_bindgen(js_name = closeImportRoutingModal)]
pub fn close_import_routing_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_import_routing_modal();
}

#[wasm_bindgen(js_name = fetchRoutingPresetFromUrl)]
pub fn fetch_routing_preset_from_url_js() {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn(web::fetch_routing_preset_from_url());
    }
}

#[wasm_bindgen(js_name = importRoutingRulesFromJson)]
pub fn import_routing_rules_from_json_js() {
    #[cfg(target_arch = "wasm32")]
    web::import_routing_rules_from_json();
}

#[wasm_bindgen(js_name = exportRoutingRulesToClipboard)]
pub fn export_routing_rules_to_clipboard_js() {
    #[cfg(target_arch = "wasm32")]
    web::export_routing_rules_to_clipboard();
}

#[wasm_bindgen(js_name = _scrollParentOf)]
pub fn scroll_parent_of_js(el: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        match web::scroll_parent_of_js(&el) {
            Some(e) => e.into(),
            None => JsValue::NULL,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = el;
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = _startDragSort)]
pub fn start_drag_sort_js(
    e: JsValue,
    container: JsValue,
    item: JsValue,
    item_selector: JsValue,
    opts: JsValue,
) {
    #[cfg(target_arch = "wasm32")]
    web::start_drag_sort(&e, &container, &item, &item_selector, &opts);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (e, container, item, item_selector, opts);
}

#[wasm_bindgen(js_name = openMoveNodeModal)]
pub fn open_move_node_modal_js(event: JsValue, category: JsValue, id: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = js_arg(&category);
        let id_s = js_arg(&id);
        web::open_move_node_modal(&event, &cat, &id_s);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (event, category, id);
}

#[wasm_bindgen(js_name = closeMoveNodeModal)]
pub fn close_move_node_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_move_node_modal();
}

#[wasm_bindgen(js_name = confirmMoveNode)]
pub fn confirm_move_node_js() {
    #[cfg(target_arch = "wasm32")]
    web::confirm_move_node();
}

#[wasm_bindgen(js_name = openPolicyGroupModal)]
pub fn open_policy_group_modal_js(id: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let s = if id.is_undefined() || id.is_null() || !id.is_truthy() {
            None
        } else {
            Some(crate::dom::js_to_string(&id))
        };
        web::open_policy_group_modal(s.as_deref());
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = id;
}

#[wasm_bindgen(js_name = closePolicyGroupModal)]
pub fn close_policy_group_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_policy_group_modal();
}

#[wasm_bindgen(js_name = savePolicyGroup)]
pub fn save_policy_group_js() {
    #[cfg(target_arch = "wasm32")]
    web::save_policy_group();
}

#[cfg(target_arch = "wasm32")]
fn js_arg(v: &JsValue) -> String {
    if v.is_undefined() || v.is_null() {
        String::new()
    } else {
        crate::dom::js_to_string(v)
    }
}

// ---------------------------------------------------------------------------
// wasm DOM glue
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
pub(crate) mod web {
    use super::*;
    use crate::app_state as st;
    use crate::dom;
    use crate::js_async;
    use crate::paths::{run_paths, sh_quote};
    use crate::state_flow;
    use crate::web_common as wc;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::JsCast;
    use web_sys::Element;

    const EDIT_SVG: &str = "<svg width=\"16\" height=\"16\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z\"/></svg>";
    const DELETE_SVG: &str = "<svg width=\"16\" height=\"16\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><polyline points=\"3 6 5 6 21 6\"/><path d=\"M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6\"/><path d=\"M10 11v6\"/><path d=\"M14 11v6\"/><path d=\"M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2\"/></svg>";

    thread_local! {
        static CURRENT_EDITING_RULE: RefCell<Option<usize>> = RefCell::new(None);
        static CURRENT_EDITING_GROUP: RefCell<Option<String>> = RefCell::new(None);
        static MOVING_NODE: RefCell<Option<(String, String)>> = RefCell::new(None);
        static PROC_PICK: RefCell<ProcPick> = RefCell::new(ProcPick::new());
        static CURRENT_RULE_OUTBOUND: RefCell<Value> =
            RefCell::new(json!({ "outboundTag": "proxy" }));
    }

    fn t(key: &str) -> String {
        crate::i18n::tr(key, &[])
    }

    fn t_params(key: &str, params: &[(&str, &str)]) -> String {
        crate::i18n::tr(key, params)
    }

    fn toast(msg: &str, kind: &str) {
        dom::show_toast(msg, Some(kind));
    }

    fn prof_str(v: Option<&Value>) -> String {
        match v {
            Some(x) => js_to_string(x),
            None => String::new(),
        }
    }

    // ---- routing rules list ---------------------------------------------------

    fn ksu_sdk_number() -> f64 {
        match dom::ksu() {
            Some(k) if dom::has_method(&k, "sdk") => dom::call_method(&k, "sdk", &[])
                .map(|v| dom::to_number_js(&v))
                .unwrap_or(f64::NAN),
            _ => f64::NAN,
        }
    }

    fn routing_rules_array(adv: &Value) -> Vec<Value> {
        adv.get("routingRules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    }

    pub fn render_routing_rules_impl() {
        let Some(container) = dom::el("routing-rules-container") else {
            return;
        };
        let empty_state = dom::el("routing-empty-state");
        let adv = st::adv();
        let rules = adv.get("routingRules").cloned().unwrap_or(Value::Null);
        let rules_empty = !rules.as_array().map(|a| !a.is_empty()).unwrap_or(false);
        dom::set_inner_html(&container, "");
        if rules_empty {
            if let Some(e) = empty_state {
                dom::set_style(&e, "display", "block");
            }
            return;
        }
        if let Some(e) = empty_state {
            dom::set_style(&e, "display", "none");
        }
        let profiles = st::profiles();
        let sdk = ksu_sdk_number();
        let lang = crate::i18n::effective_lang();
        // Process rules no longer need routeOnly (Android 10+ only), so the
        // RouteOnly checkbox no longer feeds the warning.
        let view = routing_rules_view(&rules, &profiles, sdk, false, &lang);
        let rows = view
            .get("rows")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for row_view in rows {
            let index = row_view["index"].as_u64().unwrap_or(0) as usize;
            let disabled = row_view["disabled"].as_bool().unwrap_or(false);
            let Some(row) = dom::create("div") else {
                continue;
            };
            dom::set_class(
                &row,
                &format!(
                    "routing-rule-row{}",
                    if disabled { " rule-disabled" } else { "" }
                ),
            );

            // drag grip
            let Some(reorder) = dom::create("div") else {
                continue;
            };
            dom::set_class(&reorder, "routing-rule-reorder");
            if let Some(grip) = crate::dashboard::web::mk_drag_handle_el() {
                let container_c = container.clone();
                let row_c = row.clone();
                dom::on_event(&grip, "pointerdown", move |e: web_sys::Event| {
                    let ev: JsValue = e.into();
                    let opts = js_sys::Object::new();
                    let on_drop = Closure::once_into_js(move |from: JsValue, to: JsValue| {
                        let f = crate::dom::to_number_js(&from) as i64;
                        let to = crate::dom::to_number_js(&to) as i64;
                        if let Ok(func) =
                            dom::global_prop("dropRoutingRule").dyn_into::<js_sys::Function>()
                        {
                            let _ = dom::call_function(
                                &func,
                                &JsValue::UNDEFINED,
                                &[JsValue::from_f64(f as f64), JsValue::from_f64(to as f64)],
                            );
                        } else {
                            crate::main_shell::web::drop_routing_rule(f, to);
                        }
                    });
                    dom::set_prop(&opts, "onDrop", on_drop);
                    let on_cancel = Closure::once_into_js(move || {
                        render_routing_rules_impl();
                    });
                    dom::set_prop(&opts, "onCancel", on_cancel);
                    let cont: JsValue = container_c.clone().into();
                    let item: JsValue = row_c.clone().into();
                    start_drag_sort(
                        &ev,
                        &cont,
                        &item,
                        &JsValue::from_str(".routing-rule-row"),
                        opts.as_ref(),
                    );
                });
                dom::append(&reorder, &grip);
            }
            dom::append(&row, &reorder);

            let Some(info) = dom::create("div") else {
                continue;
            };
            dom::set_class(&info, "routing-rule-info");
            dom::on_event(&info, "click", move |_e: web_sys::Event| {
                edit_routing_rule(index);
            });
            if let Some(name) = dom::create("div") {
                dom::set_class(&name, "routing-rule-name");
                dom::set_text(&name, row_view["name"].as_str().unwrap_or(""));
                dom::append(&info, &name);
            }
            if let Some(meta) = dom::create("div") {
                dom::set_class(&meta, "routing-rule-meta");
                dom::set_text(&meta, row_view["meta"].as_str().unwrap_or(""));
                dom::append(&info, &meta);
            }
            if row_view["warn"].as_bool().unwrap_or(false) {
                if let Some(warn) = dom::create("div") {
                    dom::set_class(&warn, "routing-rule-warn");
                    dom::set_text(&warn, row_view["warn_text"].as_str().unwrap_or(""));
                    dom::set_prop(
                        &warn,
                        "title",
                        JsValue::from_str(row_view["warn_hint"].as_str().unwrap_or("")),
                    );
                    dom::append(&info, &warn);
                }
            }
            if let Some(badge) = dom::create("span") {
                let bview = &row_view["badge"];
                dom::set_class(&badge, bview["class"].as_str().unwrap_or(""));
                dom::set_text(&badge, bview["text"].as_str().unwrap_or(""));
                if let Some(title) = bview["title"].as_str() {
                    dom::set_prop(&badge, "title", JsValue::from_str(title));
                }
                dom::append(&info, &badge);
            }
            dom::append(&row, &info);

            let Some(actions) = dom::create("div") else {
                continue;
            };
            dom::set_class(&actions, "routing-rule-actions");
            if let Some(edit_btn) = dom::create("button") {
                dom::set_class(&edit_btn, "routing-rule-icon-btn");
                dom::set_prop(
                    &edit_btn,
                    "title",
                    JsValue::from_str(row_view["edit_title"].as_str().unwrap_or("")),
                );
                dom::set_inner_html(&edit_btn, EDIT_SVG);
                dom::on_event(&edit_btn, "click", move |e: web_sys::Event| {
                    let ev: JsValue = e.into();
                    wc::stop_propagation(&ev);
                    edit_routing_rule(index);
                });
                dom::append(&actions, &edit_btn);
            }
            if let Some(del_btn) = dom::create("button") {
                dom::set_class(&del_btn, "routing-rule-icon-btn btn-delete-item");
                dom::set_prop(
                    &del_btn,
                    "title",
                    JsValue::from_str(row_view["delete_title"].as_str().unwrap_or("")),
                );
                dom::set_inner_html(&del_btn, DELETE_SVG);
                dom::on_event(&del_btn, "click", move |e: web_sys::Event| {
                    let ev: JsValue = e.into();
                    wc::stop_propagation(&ev);
                    js_async::spawn(delete_routing_rule(index));
                });
                dom::append(&actions, &del_btn);
            }
            if let Some(toggle) = dom::create("input") {
                dom::set_prop(&toggle, "type", JsValue::from_str("checkbox"));
                dom::set_checked(&toggle, row_view["enabled"].as_bool().unwrap_or(true));
                dom::on_event(&toggle, "change", move |_e: web_sys::Event| {
                    toggle_routing_rule_enabled(index);
                });
                dom::append(&actions, &toggle);
            }
            dom::append(&row, &actions);
            dom::append(&container, &row);
        }
    }

    pub fn move_routing_rule_impl(index: i64, delta: i64) {
        let mut adv = st::adv();
        let Some(rules) = adv.get_mut("routingRules").and_then(Value::as_array_mut) else {
            return;
        };
        let target = index + delta;
        let len = rules.len() as i64;
        if index < 0 || index >= len || target < 0 || target >= len {
            return;
        }
        let i = index as usize;
        let j = target as usize;
        if !truthy(rules.get(i)) {
            return;
        }
        rules.swap(i, j);
        st::set_adv(&adv);
        render_routing_rules_impl();
        let rows = dom::doc_query_all("#routing-rules-container .routing-rule-row");
        if let Some(row) = rows.get(j) {
            let opts = js_sys::Object::new();
            dom::set_prop(&opts, "block", JsValue::from_str("nearest"));
            dom::set_prop(&opts, "behavior", JsValue::from_str("smooth"));
            let _ = dom::call_method(row.as_ref(), "scrollIntoView", &[opts.into()]);
        }
        crate::main_shell::web::schedule_routing_persist(800);
    }

    fn append_picker_buttons(
        parent: &Element,
        list: &Element,
        summary: &Element,
        picker: &Element,
        options: &[Value],
    ) {
        for opt in options {
            let Some(btn) = dom::create("button") else {
                continue;
            };
            dom::set_class(&btn, "btn-menu-trigger");
            dom::set_text(&btn, opt["text"].as_str().unwrap_or(""));
            dom::set_prop(&btn, "type", JsValue::from_str("button"));
            dom::set_attr(
                &btn,
                "aria-pressed",
                if opt["pressed"].as_bool().unwrap_or(false) {
                    "true"
                } else {
                    "false"
                },
            );
            let value = opt["value"].clone();
            let full_label = format!(
                "{}{}",
                opt["prefix"].as_str().unwrap_or(""),
                opt["text"].as_str().unwrap_or("")
            );
            let btn_c = btn.clone();
            let summary_c = summary.clone();
            let list_c = list.clone();
            let picker_c = picker.clone();
            dom::on_event(&btn, "click", move |_e: web_sys::Event| {
                CURRENT_RULE_OUTBOUND.with(|c| *c.borrow_mut() = value.clone());
                dom::set_text(&summary_c, &full_label);
                if let Some(prev) = dom::query_one(&list_c, "[aria-pressed=\"true\"]") {
                    dom::set_attr(&prev, "aria-pressed", "false");
                }
                dom::set_attr(&btn_c, "aria-pressed", "true");
                dom::set_prop(picker_c.as_ref(), "open", JsValue::FALSE);
                dom::focus(&summary_c);
            });
            dom::append(parent, &btn);
        }
    }

    fn build_picker_section(
        list: &Element,
        summary: &Element,
        picker: &Element,
        section_def: &Value,
    ) {
        let Some(section) = dom::create("details") else {
            return;
        };
        let Some(header) = dom::create("summary") else {
            return;
        };
        dom::set_text(&header, section_def["label"].as_str().unwrap_or(""));
        dom::append(&section, &header);
        let expanded = section_def["open"].as_bool().unwrap_or(false);
        let options = section_def["options"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        // Lazy fill on first open (same as alpha addGroup's section.ontoggle).
        {
            let section_c = section.clone();
            let list_c = list.clone();
            let summary_c = summary.clone();
            let picker_c = picker.clone();
            let opts = options.clone();
            let closure = Closure::<dyn FnMut()>::new(move || {
                let open = dom::get_prop(section_c.as_ref(), "open").is_truthy();
                let count = dom::get_prop(section_c.as_ref(), "childElementCount")
                    .as_f64()
                    .unwrap_or(0.0);
                if open && (count - 1.0).abs() < f64::EPSILON {
                    append_picker_buttons(&section_c, &list_c, &summary_c, &picker_c, &opts);
                }
            });
            dom::set_prop(section.as_ref(), "ontoggle", closure.into_js_value());
        }
        if expanded {
            dom::set_prop(section.as_ref(), "open", JsValue::TRUE);
            append_picker_buttons(&section, list, summary, picker, &options);
        }
        dom::append(list, &section);
    }

    pub fn populate_rule_outbound_select(rule: &Value) {
        let fields = routing_ui::rule_outbound_fields(rule);
        CURRENT_RULE_OUTBOUND.with(|c| *c.borrow_mut() = fields.clone());
        let Some(picker) = dom::el("rule-outbound") else {
            return;
        };
        let Some(summary) = dom::query_one(&picker, "summary") else {
            return;
        };
        let Some(list) = dom::query_one(&picker, ".outbound-options") else {
            return;
        };
        dom::set_prop(picker.as_ref(), "open", JsValue::FALSE);
        let _ = dom::call_method(list.as_ref(), "replaceChildren", &[]);
        let profiles = st::profiles();
        let lang = crate::i18n::effective_lang();
        let model = rule_outbound_picker_model(&fields, &profiles, &lang);
        dom::set_text(&summary, model["summary"].as_str().unwrap_or(""));
        for child in model["children"].as_array().cloned().unwrap_or_default() {
            if child["tag"].as_str() == Some("details") {
                build_picker_section(&list, &summary, &picker, &child);
            } else {
                append_picker_buttons(&list, &list, &summary, &picker, &[child]);
            }
        }
        {
            let picker_c = picker.clone();
            let list_c = list.clone();
            let closure = Closure::<dyn FnMut()>::new(move || {
                if !dom::get_prop(picker_c.as_ref(), "open").is_truthy() {
                    return;
                }
                let opts = js_sys::Object::new();
                dom::set_prop(&opts, "block", JsValue::from_str("nearest"));
                let _ = dom::call_method(picker_c.as_ref(), "scrollIntoView", &[opts.into()]);
                if let Some(pressed) = dom::query_one(&list_c, "[aria-pressed=\"true\"]") {
                    let opts2 = js_sys::Object::new();
                    dom::set_prop(&opts2, "block", JsValue::from_str("nearest"));
                    let _ = dom::call_method(pressed.as_ref(), "scrollIntoView", &[opts2.into()]);
                }
            });
            dom::set_prop(picker.as_ref(), "ontoggle", closure.into_js_value());
        }
    }

    fn set_field(id: &str, value: &str) {
        if let Some(el) = dom::el(id) {
            dom::set_value(&el, value);
        }
    }

    pub fn open_add_routing_rule_modal() {
        CURRENT_EDITING_RULE.with(|c| *c.borrow_mut() = None);
        if let Some(title) = dom::el("routing-rule-modal-title") {
            dom::set_attr(&title, "data-i18n", "modal_add_rule_title");
            dom::set_inner_html(&title, &t("modal_add_rule_title"));
        }
        set_field("rule-remarks", "");
        wc::set_checked_id("rule-locked", false);
        set_field("rule-domain", "");
        set_field("rule-ip", "");
        set_field("rule-port", "");
        set_field("rule-source-ip", "");
        set_field("rule-source-port", "");
        set_field("rule-process", "");
        set_field("rule-protocol", "");
        set_field("rule-network", "");
        populate_rule_outbound_select(&json!({}));
        wc::set_display("routing-rule-modal", "block");
    }

    fn rule_input_str(rule: &Value, key: &str) -> String {
        match rule.get(key) {
            Some(v) if truthy(Some(v)) => js_to_string(v),
            _ => String::new(),
        }
    }

    pub fn edit_routing_rule(index: usize) {
        let adv = st::adv();
        let rules = routing_rules_array(&adv);
        let Some(rule) = rules.get(index) else {
            return;
        };
        CURRENT_EDITING_RULE.with(|c| *c.borrow_mut() = Some(index));
        if let Some(title) = dom::el("routing-rule-modal-title") {
            dom::set_attr(&title, "data-i18n", "modal_edit_rule_title");
            dom::set_inner_html(&title, &t("modal_edit_rule_title"));
        }
        set_field("rule-remarks", &rule_input_str(rule, "remarks"));
        wc::set_checked_id(
            "rule-locked",
            rule.get("locked").map(|v| truthy(Some(v))).unwrap_or(false),
        );
        set_field("rule-domain", &rule_input_str(rule, "domain"));
        set_field("rule-ip", &rule_input_str(rule, "ip"));
        set_field("rule-port", &rule_input_str(rule, "port"));
        set_field("rule-source-ip", &rule_input_str(rule, "sourceIP"));
        set_field("rule-source-port", &rule_input_str(rule, "sourcePort"));
        set_field("rule-process", &rule_input_str(rule, "process"));
        set_field("rule-protocol", &rule_input_str(rule, "protocol"));
        set_field("rule-network", &rule_input_str(rule, "network"));
        populate_rule_outbound_select(rule);
        wc::set_display("routing-rule-modal", "block");
    }

    pub fn close_routing_rule_modal() {
        wc::set_display("routing-rule-modal", "none");
        CURRENT_EDITING_RULE.with(|c| *c.borrow_mut() = None);
    }

    pub fn save_routing_rule_impl() {
        let domain = js_trim(&wc::input_value("rule-domain")).to_string();
        let ip = js_trim(&wc::input_value("rule-ip")).to_string();
        let port = js_trim(&wc::input_value("rule-port")).to_string();
        let source_ip = js_trim(&wc::input_value("rule-source-ip")).to_string();
        let source_port = js_trim(&wc::input_value("rule-source-port")).to_string();
        let protocol = js_trim(&wc::input_value("rule-protocol")).to_string();
        let proc_raw = wc::input_value("rule-process");
        let (tokens, invalid) = normalize_process_raw(&proc_raw);
        if let Some(first) = invalid.first() {
            let msg = t_params("toast_rule_process_invalid", &[("name", first)]);
            toast(&msg, "error");
            return;
        }
        let process = tokens.join(",");
        if domain.is_empty()
            && ip.is_empty()
            && port.is_empty()
            && source_ip.is_empty()
            && source_port.is_empty()
            && protocol.is_empty()
            && process.is_empty()
        {
            toast(&t("toast_rule_needs_condition"), "error");
            return;
        }
        let mut adv = st::adv();
        let editing = CURRENT_EDITING_RULE.with(|c| *c.borrow());
        let enabled = match editing {
            Some(idx) => routing_rules_array(&adv)
                .get(idx)
                .map(|r| r.get("enabled") != Some(&Value::Bool(false)))
                .unwrap_or(true),
            None => true,
        };
        let outbound_fields = CURRENT_RULE_OUTBOUND.with(|c| c.borrow().clone());
        let rule = routing_rule_from_fields(
            js_trim(&wc::input_value("rule-remarks")),
            wc::checked("rule-locked"),
            &domain,
            &ip,
            &port,
            &source_ip,
            &source_port,
            &process,
            &protocol,
            &wc::input_value("rule-network"),
            &outbound_fields,
            enabled,
        );
        if !adv
            .get("routingRules")
            .map(|v| v.is_array())
            .unwrap_or(false)
        {
            if let Some(m) = adv.as_object_mut() {
                m.insert("routingRules".into(), json!([]));
            }
        }
        if let Some(rules) = adv.get_mut("routingRules").and_then(Value::as_array_mut) {
            match editing {
                None => rules.push(rule),
                Some(idx) => {
                    if idx < rules.len() {
                        rules[idx] = rule;
                    } else {
                        rules.push(rule);
                    }
                }
            }
        }
        st::set_adv(&adv);
        close_routing_rule_modal();
        render_routing_rules_impl();
        persist_routing_rules_impl();
        toast(&t("toast_rule_saved"), "success");
    }

    // ---- process picker -------------------------------------------------------

    struct ProcPick {
        apps: Vec<crate::excludeapps::App>,
        loaded: bool,
        loading: bool,
        set: Vec<String>,
        filter: String,
        query: String,
        search_timer: Option<i32>,
        filtered: Vec<(usize, crate::excludeapps::Instance)>,
        loaded_count: usize,
        end_reached: bool,
    }

    impl ProcPick {
        const fn new() -> Self {
            ProcPick {
                apps: Vec::new(),
                loaded: false,
                loading: false,
                set: Vec::new(),
                filter: String::new(),
                query: String::new(),
                search_timer: None,
                filtered: Vec::new(),
                loaded_count: 0,
                end_reached: false,
            }
        }
    }

    pub fn add_unknown_apps_to_process() {
        let Some(input) = dom::el("rule-process") else {
            return;
        };
        let (mut tokens, _) = normalize_process_raw(&dom::get_value(&input));
        if !tokens.iter().any(|x| x == RULE_PROCESS_UNKNOWN) {
            tokens.push(RULE_PROCESS_UNKNOWN.to_string());
        }
        dom::set_value(&input, &tokens.join(", "));
    }

    pub async fn open_process_picker() {
        let initial = {
            let (tokens, _) = normalize_process_raw(&wc::input_value("rule-process"));
            tokens
                .into_iter()
                .filter(|x| x != RULE_PROCESS_UNKNOWN)
                .collect::<Vec<_>>()
        };
        let (already_loaded, already_loading) = PROC_PICK.with(|p| {
            let mut st_p = p.borrow_mut();
            st_p.set = initial;
            st_p.query = String::new();
            (st_p.loaded, st_p.loading)
        });
        wc::set_value_id("process-picker-search", "");
        wc::set_display("process-picker-modal", "block");
        if already_loaded {
            render_process_picker();
            return;
        }
        if already_loading {
            return;
        }
        PROC_PICK.with(|p| p.borrow_mut().loading = true);
        wc::set_display("process-picker-loading", "block");
        js_async::sleep(50).await;
        let apps = crate::excludeapps::web::load_installed_apps().await;
        let mut sorted = apps;
        crate::excludeapps::sort_apps(&mut sorted);
        PROC_PICK.with(|p| {
            let mut st_p = p.borrow_mut();
            st_p.apps = sorted;
            st_p.loaded = true;
            st_p.loading = false;
        });
        wc::set_display("process-picker-loading", "none");
        render_process_picker();
    }

    pub fn close_process_picker() {
        wc::set_display("process-picker-modal", "none");
    }

    pub fn confirm_process_picker() {
        let Some(input) = dom::el("rule-process") else {
            return;
        };
        let value = dom::get_value(&input);
        let out = PROC_PICK.with(|p| {
            let st_p = p.borrow();
            confirm_process_picker_tokens(&value, &st_p.apps, &st_p.set)
        });
        dom::set_value(&input, &out.join(", "));
        close_process_picker();
    }

    pub fn set_process_picker_filter(f: &str) {
        PROC_PICK.with(|p| p.borrow_mut().filter = f.to_string());
        for el in dom::doc_query_all("#process-picker-filter .log-filter-chip") {
            let ds = dom::get_prop(el.as_ref(), "dataset");
            let on = dom::string_prop(&ds, "filter") == f;
            dom::toggle_class(&el, "active", on);
        }
        render_process_picker();
    }

    fn process_picker_search_fire() {
        let value = wc::input_value("process-picker-search");
        let trimmed = js_trim(&value);
        let cleaned: String = trimmed
            .chars()
            .filter(|c| !matches!(c, '<' | '>' | '"' | '\'' | '&'))
            .collect();
        let query = wc::truncate_utf16(&cleaned, 100);
        PROC_PICK.with(|p| p.borrow_mut().query = query);
        render_process_picker();
    }

    pub fn on_process_picker_search() {
        let old = PROC_PICK.with(|p| p.borrow_mut().search_timer.take());
        if let Some(id) = old {
            let _ = dom::call_global("clearTimeout", &[JsValue::from_f64(id as f64)]);
        }
        let cb = Closure::once_into_js(process_picker_search_fire);
        let id = dom::call_global("setTimeout", &[cb, JsValue::from_f64(250.0)])
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0) as i32;
        if id != 0 {
            PROC_PICK.with(|p| p.borrow_mut().search_timer = Some(id));
        }
    }

    pub fn render_process_picker() {
        let (rows, loading) = PROC_PICK.with(|p| {
            let mut st_p = p.borrow_mut();
            let rows = process_picker_rows(&st_p.apps, &st_p.filter, &st_p.query, &st_p.set);
            st_p.filtered = rows.clone();
            st_p.loaded_count = 0;
            st_p.end_reached = false;
            (rows, st_p.loading)
        });
        let Some(bbox) = dom::el("process-picker-list") else {
            return;
        };
        dom::set_inner_html(&bbox, "");
        dom::set_prop(&bbox, "scrollTop", JsValue::from_f64(0.0));
        wc::set_display(
            "process-picker-empty",
            if !loading && rows.is_empty() {
                "block"
            } else {
                "none"
            },
        );
        load_process_picker_page();
    }

    pub fn load_process_picker_page() {
        let end = PROC_PICK.with(|p| p.borrow().end_reached);
        if end {
            return;
        }
        let page: Vec<(crate::excludeapps::App, crate::excludeapps::Instance)> =
            PROC_PICK.with(|p| {
                let mut st_p = p.borrow_mut();
                if st_p.end_reached {
                    return Vec::new();
                }
                let start = st_p.loaded_count;
                let end_i = (start + EXCLUDE_PAGE_SIZE).min(st_p.filtered.len());
                if start >= end_i {
                    st_p.end_reached = true;
                    return Vec::new();
                }
                let slice = &st_p.filtered[start..end_i];
                let rows: Vec<_> = slice
                    .iter()
                    .map(|(ai, inst)| (st_p.apps[*ai].clone(), inst.clone()))
                    .collect();
                st_p.loaded_count = end_i;
                if st_p.loaded_count >= st_p.filtered.len() {
                    st_p.end_reached = true;
                }
                rows
            });
        if page.is_empty() {
            return;
        }
        let Some(bbox) = dom::el("process-picker-list") else {
            return;
        };
        for (app, inst) in page {
            if let Some(row) = build_process_picker_row(&app, &inst) {
                dom::append(&bbox, &row);
            }
        }
    }

    pub fn on_process_picker_scroll() {
        let Some(c) = dom::el("process-picker-list") else {
            return;
        };
        let scroll_top = dom::get_prop(c.as_ref(), "scrollTop")
            .as_f64()
            .unwrap_or(0.0);
        let client_h = dom::get_prop(c.as_ref(), "clientHeight")
            .as_f64()
            .unwrap_or(0.0);
        let scroll_h = dom::get_prop(c.as_ref(), "scrollHeight")
            .as_f64()
            .unwrap_or(0.0);
        if scroll_top + client_h >= scroll_h - 160.0 {
            load_process_picker_page();
        }
    }

    pub fn build_process_picker_row(
        app: &crate::excludeapps::App,
        inst: &crate::excludeapps::Instance,
    ) -> Option<Element> {
        let row = dom::create("div")?;
        dom::set_class(&row, "setting-item-row toggle-row exclude-row");
        let suffix = crate::excludeapps::inst_suffix(inst);
        let label = dom::create("label")?;
        dom::set_class(&label, "exclude-label");
        let icon = dom::create("img")?;
        dom::set_class(&icon, "exclude-icon");
        dom::set_prop(&icon, "loading", JsValue::from_str("lazy"));
        dom::set_prop(&icon, "alt", JsValue::from_str(""));
        dom::set_prop(
            &icon,
            "src",
            JsValue::from_str(&format!("ksu://icon/{}", app.package_name)),
        );
        {
            let icon_c = icon.clone();
            let on_err = Closure::once_into_js(move || {
                dom::set_style(&icon_c, "visibility", "hidden");
                dom::set_prop(&icon_c, "onerror", JsValue::NULL);
            });
            let opts = js_sys::Object::new();
            dom::set_prop(&opts, "once", JsValue::TRUE);
            let _ = dom::call_method(
                icon.as_ref(),
                "addEventListener",
                &[JsValue::from_str("error"), on_err, opts.into()],
            );
        }
        let text = dom::create("span")?;
        dom::set_class(&text, "exclude-text");
        let name = dom::create("span")?;
        dom::set_class(&name, "exclude-name");
        dom::set_text(&name, &format!("{}{}", app.app_label, suffix));
        let pkg = dom::create("small")?;
        dom::set_text(&pkg, &format!("{}{}", app.package_name, suffix));
        dom::append(&text, &name);
        dom::append(&text, &pkg);
        dom::append(&label, &icon);
        dom::append(&label, &text);

        let cb = dom::create("input")?;
        dom::set_prop(&cb, "type", JsValue::from_str("checkbox"));
        let checked = PROC_PICK.with(|p| p.borrow().set.iter().any(|k| k == &inst.key));
        dom::set_checked(&cb, checked);
        dom::set_attr(&cb, "aria-label", &format!("{}{}", app.app_label, suffix));
        {
            let key = inst.key.clone();
            let cb_c = cb.clone();
            dom::on_event(&cb, "change", move |_e: web_sys::Event| {
                let on = dom::get_prop(cb_c.as_ref(), "checked").is_truthy();
                PROC_PICK.with(|p| {
                    let mut st_p = p.borrow_mut();
                    if on {
                        if !st_p.set.iter().any(|k| k == &key) {
                            st_p.set.push(key.clone());
                        }
                    } else {
                        st_p.set.retain(|k| k != &key);
                    }
                });
            });
        }
        {
            let cb_c = cb.clone();
            dom::on_event(&label, "click", move |e: web_sys::Event| {
                e.prevent_default();
                let _ = dom::call_method(cb_c.as_ref(), "click", &[]);
            });
        }
        dom::append(&row, &label);
        dom::append(&row, &cb);
        Some(row)
    }

    // ---- rule toggle / delete / persist ---------------------------------------

    pub fn toggle_routing_rule_enabled(index: usize) {
        let mut adv = st::adv();
        let Some(rules) = adv.get_mut("routingRules").and_then(Value::as_array_mut) else {
            return;
        };
        let Some(rule) = rules.get_mut(index) else {
            return;
        };
        let Some(obj) = rule.as_object_mut() else {
            return;
        };
        let was_disabled = obj.get("enabled") == Some(&Value::Bool(false));
        obj.insert("enabled".into(), Value::Bool(was_disabled));
        st::set_adv(&adv);
        render_routing_rules_impl();
        persist_routing_rules_impl();
    }

    pub async fn delete_routing_rule(index: usize) {
        let adv = st::adv();
        if routing_rules_array(&adv).get(index).is_none() {
            return;
        }
        let msg = t("confirm_delete_rule");
        let p = crate::main_shell::web::show_confirm(JsValue::from_str(&msg), JsValue::UNDEFINED);
        let ok = js_async::JsFuture::new(p)
            .await
            .map(|v| v.is_truthy())
            .unwrap_or(false);
        if !ok {
            return;
        }
        let mut adv = st::adv();
        if let Some(rules) = adv.get_mut("routingRules").and_then(Value::as_array_mut) {
            if index < rules.len() {
                rules.remove(index);
            }
        }
        st::set_adv(&adv);
        render_routing_rules_impl();
        persist_routing_rules_impl();
        toast(&t("toast_rule_deleted"), "success");
    }

    pub fn persist_routing_rules_impl() {
        crate::main_shell::web::clear_routing_persist_timer();
        let adv = st::adv();
        let paths = run_paths();
        let content = crate::utoa_js(&to_js_json(&adv));
        dom::write_file_b64(&paths.settings_file, &content, move |_ok| {
            state_flow::web::apply_active_config_impl(false, false, None);
        });
    }

    pub async fn reset_routing_rules_to_default() {
        // The preset picker lives in the confirm dialog only for this question.
        // Built through the `Option`/DOM constructors like the original so the
        // `<select id="reset-rules-preset">` is a real HTMLSelectElement.
        let select = dom::create("select");
        if let Some(sel) = &select {
            dom::set_attr(sel, "id", "reset-rules-preset");
            dom::set_prop(
                sel.as_ref(),
                "style",
                JsValue::from_str(
                    "width:100%; margin-top:14px; padding:10px 14px; font:inherit; font-size:14px;\
color:var(--md-on-surface); background:var(--md-surface-3); border:1px solid var(--md-outline); border-radius:var(--md-shape-md);",
                ),
            );
            let opt_ctor = dom::global_prop("Option");
            if let Ok(ctor) = opt_ctor.dyn_into::<js_sys::Function>() {
                for (value, label) in [
                    ("auto", t("dns_preset_auto")),
                    ("global", t("dns_preset_global")),
                    ("china", t("dns_preset_chinese")),
                    ("russia", t("dns_preset_russian")),
                    ("iran", t("dns_preset_iranian")),
                ] {
                    let args =
                        js_sys::Array::of2(&JsValue::from_str(&label), &JsValue::from_str(value));
                    if let Ok(opt) = js_sys::Reflect::construct(&ctor, &args) {
                        let _ = dom::call_method(sel.as_ref(), "add", &[opt]);
                    }
                }
            }
        }
        let msg = t("confirm_reset_rules");
        let p = crate::main_shell::web::show_confirm(JsValue::from_str(&msg), JsValue::UNDEFINED);
        if let (Some(sel), Some(msg_el)) = (&select, dom::el("confirm-modal-message")) {
            let _ = dom::call_method(msg_el.as_ref(), "after", &[JsValue::from(sel.clone())]);
        }
        let ok = js_async::JsFuture::new(p)
            .await
            .map(|v| v.is_truthy())
            .unwrap_or(false);
        let preset = select
            .as_ref()
            .map(|s| dom::get_value(s))
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "auto".to_string());
        if let Some(sel) = &select {
            let _ = dom::call_method(sel.as_ref(), "remove", &[]);
        }
        if !ok {
            return;
        }
        let mut adv = st::adv();
        mv2r_core::settings::reset_routing_rules(&mut adv, &preset);
        st::set_adv(&adv);
        render_routing_rules_impl();
        persist_routing_rules_impl();
        toast(&t("toast_rules_reset"), "success");
    }

    // ---- import / export ------------------------------------------------------

    pub fn open_import_routing_modal() {
        wc::set_value_id("import-routing-textarea", "");
        if let Some(url_input) = dom::el("import-routing-url") {
            dom::set_value(&url_input, "");
        }
        wc::set_display("import-routing-modal", "block");
    }

    pub fn close_import_routing_modal() {
        wc::set_display("import-routing-modal", "none");
    }

    pub async fn fetch_routing_preset_from_url() {
        let url = js_trim(&wc::input_value("import-routing-url")).to_string();
        if url.is_empty() {
            toast(&t("toast_empty_import"), "error");
            return;
        }
        if !url.starts_with("http://") && !url.starts_with("https://") {
            toast(&t("toast_invalid_sub"), "error");
            return;
        }
        let socks = wc::socks_if_running().await;
        crate::main_shell::web::show_loading(JsValue::from_str("toast_fetch_sub"));
        js_async::sleep(100).await;
        let opts = json!({
            "url": url,
            "socks": socks,
            "schemes": "http,https",
            "maxRedirects": 3,
            "timeoutMs": 15000,
            "maxBytes": 8 * 1024 * 1024
        });
        let r = state_flow::web::http_request_value(opts).await;
        let ok = r.get("ok").map(|v| truthy(Some(v))).unwrap_or(false);
        let body = r.get("body").and_then(Value::as_str).unwrap_or("");
        let res = if ok { body.to_string() } else { String::new() };
        crate::main_shell::web::hide_loading();
        if js_trim(&res).is_empty() {
            let err = r.get("error").and_then(Value::as_str).unwrap_or("");
            let msg = if err.is_empty() {
                t("toast_fetch_failed")
            } else {
                format!("{} — {}", t("toast_fetch_failed"), err)
            };
            toast(&msg, "error");
            return;
        }
        let parsed = serde_json::from_str::<Value>(js_trim(&res));
        match parsed {
            Ok(v @ Value::Array(_)) => {
                if let Some(area) = dom::el("import-routing-textarea") {
                    dom::set_value(&area, &mv2r_core::util::to_js_json_pretty(&v));
                }
                toast(&t("toast_rules_fetch_ok"), "success");
            }
            _ => toast(&t("toast_rules_import_invalid"), "error"),
        }
    }

    pub fn import_routing_rules_from_json() {
        let raw = js_trim(&wc::input_value("import-routing-textarea")).to_string();
        if raw.is_empty() {
            return;
        }
        let parsed = match serde_json::from_str::<Value>(&raw) {
            Ok(v) => v,
            Err(_) => {
                toast(&t("toast_rules_import_invalid"), "error");
                return;
            }
        };
        let mut adv = st::adv();
        let current = adv.get("routingRules").cloned();
        let Some(merged) = import_routing_rules_plan(current.as_ref(), &parsed) else {
            toast(&t("toast_rules_import_invalid"), "error");
            return;
        };
        if let Some(m) = adv.as_object_mut() {
            m.insert("routingRules".into(), Value::Array(merged));
        }
        st::set_adv(&adv);
        close_import_routing_modal();
        render_routing_rules_impl();
        persist_routing_rules_impl();
        toast(&t("toast_rules_imported"), "success");
    }

    pub fn export_routing_rules_to_clipboard() {
        let adv = st::adv();
        let rules = adv.get("routingRules").cloned().unwrap_or(Value::Null);
        let json_str = export_routing_rules_json(&rules);
        let nav = dom::global_prop("navigator");
        let clip = dom::get_prop(&nav, "clipboard");
        let ok = t("toast_rules_exported");
        let fail = t("toast_rules_export_fail");
        let Some(p) = dom::call_method(&clip, "writeText", &[JsValue::from_str(&json_str)]) else {
            toast(&fail, "error");
            return;
        };
        let fail2 = fail.clone();
        dom::promise_then(
            &p,
            move |_| toast(&ok, "success"),
            move |_| toast(&fail2, "error"),
        );
    }

    // ---- drag sort pointer helper ---------------------------------------------

    fn list_elements(list: &JsValue) -> Vec<Element> {
        let mut out = Vec::new();
        let len = dom::get_prop(list, "length").as_f64().unwrap_or(0.0) as i64;
        for i in 0..len {
            let v = dom::get_prop(list, &i.to_string());
            if let Ok(e) = v.dyn_into::<Element>() {
                out.push(e);
            }
        }
        out
    }

    fn children_of(el: &Element) -> Vec<Element> {
        let ch = dom::get_prop(el.as_ref(), "children");
        list_elements(&ch)
    }

    fn document_scrolling_element() -> Option<Element> {
        let doc = dom::document()?;
        let se = dom::get_prop(doc.as_ref(), "scrollingElement");
        if let Ok(e) = se.dyn_into::<Element>() {
            return Some(e);
        }
        doc.document_element()
    }

    pub fn scroll_parent_of_el(el: &Element) -> Option<Element> {
        let doc = dom::document()?;
        let body = doc.body();
        let mut cur = dom::get_prop(el.as_ref(), "parentElement");
        while cur.is_object() {
            if let Some(b) = &body {
                if js_sys::Object::is(&cur, b.as_ref()) {
                    break;
                }
            }
            let Ok(pel) = cur.clone().dyn_into::<Element>() else {
                break;
            };
            let oy = dom::window()
                .and_then(|w| w.get_computed_style(&pel).ok().flatten())
                .and_then(|s| s.get_property_value("overflowY").ok())
                .unwrap_or_default();
            let sh = dom::get_prop(pel.as_ref(), "scrollHeight")
                .as_f64()
                .unwrap_or(0.0);
            let ch = dom::get_prop(pel.as_ref(), "clientHeight")
                .as_f64()
                .unwrap_or(0.0);
            if (oy == "auto" || oy == "scroll") && sh > ch {
                return Some(pel);
            }
            cur = dom::get_prop(pel.as_ref(), "parentElement");
        }
        document_scrolling_element()
    }

    pub fn scroll_parent_of_js(el: &JsValue) -> Option<Element> {
        let el: Element = el.clone().dyn_into::<Element>().ok()?;
        scroll_parent_of_el(&el)
    }

    struct DragShared {
        container: Element,
        item: Element,
        handle: JsValue,
        selector: String,
        opts: JsValue,
        from_index: i64,
        pointer_id: f64,
        last_y: Cell<f64>,
        scroller: Element,
        raf_id: Cell<i32>,
        finished: Cell<bool>,
    }

    struct DragFns {
        move_cb: Closure<dyn FnMut(web_sys::Event)>,
        up_cb: Closure<dyn FnMut(web_sys::Event)>,
        cancel_cb: Closure<dyn FnMut(web_sys::Event)>,
        tick_cb: Closure<dyn FnMut()>,
    }

    fn drag_siblings(shared: &DragShared) -> Vec<Element> {
        children_of(&shared.container)
            .into_iter()
            .filter(|c| {
                dom::call_method(
                    c.as_ref(),
                    "matches",
                    &[JsValue::from_str(&shared.selector)],
                )
                .map(|v| v.is_truthy())
                .unwrap_or(false)
            })
            .collect()
    }

    fn drag_recapture(shared: &DragShared) {
        if !dom::get_prop(&shared.handle, "isConnected").is_truthy() {
            return;
        }
        let has = dom::call_method(
            &shared.handle,
            "hasPointerCapture",
            &[JsValue::from_f64(shared.pointer_id)],
        )
        .map(|v| v.is_truthy())
        .unwrap_or(false);
        if !has {
            let _ = dom::call_method(
                &shared.handle,
                "setPointerCapture",
                &[JsValue::from_f64(shared.pointer_id)],
            );
        }
    }

    fn drag_place(shared: &DragShared) {
        let siblings = drag_siblings(shared);
        let others: Vec<Element> = siblings
            .into_iter()
            .filter(|s| !js_sys::Object::is(s.as_ref(), shared.item.as_ref()))
            .collect();
        let last_y = shared.last_y.get();
        let mut before: Option<Element> = None;
        for s in &others {
            let Some(r) = dom::call_method(s.as_ref(), "getBoundingClientRect", &[]) else {
                continue;
            };
            let top = dom::get_prop(&r, "top").as_f64().unwrap_or(0.0);
            let height = dom::get_prop(&r, "height").as_f64().unwrap_or(0.0);
            if last_y < top + height / 2.0 {
                before = Some(s.clone());
                break;
            }
        }
        if let Some(before) = before {
            let next = dom::get_prop(shared.item.as_ref(), "nextElementSibling");
            if !js_sys::Object::is(&next, before.as_ref()) {
                let _ = dom::call_method(
                    shared.container.as_ref(),
                    "insertBefore",
                    &[shared.item.clone().into(), before.clone().into()],
                );
            }
        } else if let Some(last) = others.last() {
            let next = dom::get_prop(last.as_ref(), "nextElementSibling");
            if !js_sys::Object::is(&next, shared.item.as_ref()) {
                let _ = dom::call_method(last.as_ref(), "after", &[shared.item.clone().into()]);
            }
        }
        drag_recapture(shared);
    }

    fn call_opts(shared: &DragShared, commit: bool, to_index: i64) {
        let callback = if commit && to_index != shared.from_index && to_index >= 0 {
            dom::get_prop(&shared.opts, "onDrop")
        } else if to_index != shared.from_index {
            dom::get_prop(&shared.opts, "onCancel")
        } else {
            JsValue::UNDEFINED
        };
        if let Ok(f) = callback.dyn_into::<js_sys::Function>() {
            if commit && to_index != shared.from_index && to_index >= 0 {
                let _ = dom::call_function(
                    &f,
                    &JsValue::UNDEFINED,
                    &[
                        JsValue::from_f64(shared.from_index as f64),
                        JsValue::from_f64(to_index as f64),
                    ],
                );
            } else {
                let _ = dom::call_function(&f, &JsValue::UNDEFINED, &[]);
            }
        }
    }

    fn drag_finish(shared: &Rc<DragShared>, fns_cell: &Rc<RefCell<Option<DragFns>>>, commit: bool) {
        if shared.finished.replace(true) {
            return;
        }
        let raf = shared.raf_id.get();
        if raf != 0 {
            let _ = dom::call_global("cancelAnimationFrame", &[JsValue::from_f64(raf as f64)]);
        }
        if let Some(doc) = dom::document() {
            if let Some(fns) = fns_cell.borrow().as_ref() {
                let mv: &js_sys::Function = fns.move_cb.as_ref().unchecked_ref();
                let up: &js_sys::Function = fns.up_cb.as_ref().unchecked_ref();
                let cc: &js_sys::Function = fns.cancel_cb.as_ref().unchecked_ref();
                let target: &web_sys::EventTarget = doc.unchecked_ref();
                let _ =
                    target.remove_event_listener_with_callback_and_bool("pointermove", mv, true);
                let _ = target.remove_event_listener_with_callback_and_bool("pointerup", up, true);
                let _ =
                    target.remove_event_listener_with_callback_and_bool("pointercancel", cc, true);
            }
        }
        let _ = dom::call_method(
            &shared.handle,
            "releasePointerCapture",
            &[JsValue::from_f64(shared.pointer_id)],
        );
        let _ = shared.item.class_list().remove_1("drag-sorting");
        if let Some(cls) = dom::get_prop(&shared.opts, "containerClass").as_string() {
            let _ = shared.container.class_list().remove_1(&cls);
        }
        let siblings = drag_siblings(shared);
        let to_index = siblings
            .iter()
            .position(|s| js_sys::Object::is(s.as_ref(), shared.item.as_ref()))
            .map(|i| i as i64)
            .unwrap_or(-1);
        call_opts(shared, commit, to_index);
        let on_end = dom::get_prop(&shared.opts, "onEnd");
        if let Ok(f) = on_end.dyn_into::<js_sys::Function>() {
            let _ = dom::call_function(&f, &JsValue::UNDEFINED, &[]);
        }
        let taken = fns_cell.borrow_mut().take();
        if let Some(fns) = taken {
            let cleanup = Closure::once_into_js(move || {
                drop(fns);
            });
            let _ = dom::call_global("setTimeout", &[cleanup, JsValue::from_f64(0.0)]);
        }
    }

    pub fn start_drag_sort(
        e: &JsValue,
        container: &JsValue,
        item: &JsValue,
        item_selector: &JsValue,
        opts: &JsValue,
    ) {
        if dom::document().is_none() {
            return;
        }
        let button = dom::get_prop(e, "button");
        if !button.is_undefined() {
            let b = dom::to_number_js(&button);
            let ptype = dom::string_prop(e, "pointerType");
            if b != 0.0 && ptype == "mouse" {
                return;
            }
        }
        wc::prevent_default(e);
        wc::stop_propagation(e);
        crate::main_shell::web::close_all_menus();
        let Ok(container_el) = container.clone().dyn_into::<Element>() else {
            return;
        };
        let Ok(item_el) = item.clone().dyn_into::<Element>() else {
            return;
        };
        let selector = dom::string_prop(item_selector, "self");
        let selector = if let Some(s) = item_selector.as_string() {
            s
        } else {
            selector
        };
        let handle = dom::get_prop(e, "currentTarget");
        let pointer_id = dom::get_prop(e, "pointerId").as_f64().unwrap_or(0.0);
        let last_y0 = dom::get_prop(e, "clientY").as_f64().unwrap_or(0.0);
        let from_index = {
            let shared_probe = DragShared {
                container: container_el.clone(),
                item: item_el.clone(),
                handle: handle.clone(),
                selector: selector.clone(),
                opts: opts.clone(),
                from_index: 0,
                pointer_id,
                last_y: Cell::new(last_y0),
                scroller: item_el.clone(),
                raf_id: Cell::new(0),
                finished: Cell::new(false),
            };
            let sibs = drag_siblings(&shared_probe);
            match sibs
                .iter()
                .position(|s| js_sys::Object::is(s.as_ref(), item_el.as_ref()))
            {
                Some(i) => i as i64,
                None => return,
            }
        };
        let _ = dom::call_method(
            &handle,
            "setPointerCapture",
            &[JsValue::from_f64(pointer_id)],
        );
        let _ = item_el.class_list().add_1("drag-sorting");
        if let Some(cls) = dom::get_prop(opts, "containerClass").as_string() {
            let _ = container_el.class_list().add_1(&cls);
        }
        let scroller = scroll_parent_of_el(&item_el)
            .or_else(document_scrolling_element)
            .unwrap_or_else(|| item_el.clone());
        let shared = Rc::new(DragShared {
            container: container_el,
            item: item_el,
            handle,
            selector,
            opts: opts.clone(),
            from_index,
            pointer_id,
            last_y: Cell::new(last_y0),
            scroller,
            raf_id: Cell::new(0),
            finished: Cell::new(false),
        });
        let fns_cell: Rc<RefCell<Option<DragFns>>> = Rc::new(RefCell::new(None));

        let s_move = shared.clone();
        let f_move = fns_cell.clone();
        let move_cb = Closure::<dyn FnMut(web_sys::Event)>::new(move |ev: web_sys::Event| {
            let id = dom::get_prop(&ev, "pointerId").as_f64().unwrap_or(0.0);
            if id != s_move.pointer_id {
                return;
            }
            let _ = &f_move;
            s_move
                .last_y
                .set(dom::get_prop(&ev, "clientY").as_f64().unwrap_or(0.0));
            drag_place(&s_move);
        });
        let s_up = shared.clone();
        let f_up = fns_cell.clone();
        let up_cb = Closure::<dyn FnMut(web_sys::Event)>::new(move |ev: web_sys::Event| {
            let id = dom::get_prop(&ev, "pointerId").as_f64().unwrap_or(0.0);
            if id == s_up.pointer_id {
                drag_finish(&s_up, &f_up, true);
            }
        });
        let s_cancel = shared.clone();
        let f_cancel = fns_cell.clone();
        let cancel_cb = Closure::<dyn FnMut(web_sys::Event)>::new(move |ev: web_sys::Event| {
            let id = dom::get_prop(&ev, "pointerId").as_f64().unwrap_or(0.0);
            if id == s_cancel.pointer_id {
                drag_finish(&s_cancel, &f_cancel, true);
            }
        });
        let s_tick = shared.clone();
        let f_tick = fns_cell.clone();
        let tick_cb = Closure::<dyn FnMut()>::new(move || {
            if s_tick.finished.get() {
                return;
            }
            // The list was rebuilt underneath the drag (e.g. a background subscription update).
            if !dom::get_prop(s_tick.item.as_ref(), "isConnected").is_truthy() {
                drag_finish(&s_tick, &f_tick, false);
                return;
            }
            let window_height = dom::window()
                .map(|w| {
                    w.inner_height()
                        .ok()
                        .and_then(|v| v.as_f64())
                        .unwrap_or(0.0)
                })
                .unwrap_or(0.0);
            let is_doc_scroller = document_scrolling_element()
                .map(|se| js_sys::Object::is(se.as_ref(), s_tick.scroller.as_ref()))
                .unwrap_or(false)
                || dom::document()
                    .and_then(|d| d.document_element())
                    .map(|de| js_sys::Object::is(de.as_ref(), s_tick.scroller.as_ref()))
                    .unwrap_or(false);
            let (top, bottom) = if is_doc_scroller {
                (0.0, window_height)
            } else {
                let top = dom::call_method(s_tick.scroller.as_ref(), "getBoundingClientRect", &[])
                    .map(|r| dom::get_prop(&r, "top").as_f64().unwrap_or(0.0))
                    .unwrap_or(0.0);
                let bottom =
                    dom::call_method(s_tick.scroller.as_ref(), "getBoundingClientRect", &[])
                        .map(|r| dom::get_prop(&r, "bottom").as_f64().unwrap_or(0.0))
                        .unwrap_or(0.0);
                (top, bottom)
            };
            let zone = 70.0;
            let max_step = 18.0;
            let last_y = s_tick.last_y.get();
            let mut dy = 0.0;
            if last_y < top + zone {
                dy = -max_step * (1.0 - (last_y - top).max(0.0) / zone);
            } else if last_y > bottom - zone {
                dy = max_step * (1.0 - (bottom - last_y).max(0.0) / zone);
            }
            if dy != 0.0 {
                let cur = dom::get_prop(s_tick.scroller.as_ref(), "scrollTop")
                    .as_f64()
                    .unwrap_or(0.0);
                dom::set_prop(
                    s_tick.scroller.as_ref(),
                    "scrollTop",
                    JsValue::from_f64(cur + dy),
                );
                drag_place(&s_tick);
            }
            let next_fn = f_tick.borrow().as_ref().map(|f| {
                let fun: &js_sys::Function = f.tick_cb.as_ref().unchecked_ref();
                JsValue::from(fun.clone())
            });
            if let Some(fun) = next_fn {
                let id = dom::call_global("requestAnimationFrame", &[fun])
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0) as i32;
                s_tick.raf_id.set(id);
            }
        });
        *fns_cell.borrow_mut() = Some(DragFns {
            move_cb,
            up_cb,
            cancel_cb,
            tick_cb,
        });
        if let Some(doc) = dom::document() {
            let target: &web_sys::EventTarget = doc.unchecked_ref();
            if let Some(fns) = fns_cell.borrow().as_ref() {
                let mv: &js_sys::Function = fns.move_cb.as_ref().unchecked_ref();
                let up: &js_sys::Function = fns.up_cb.as_ref().unchecked_ref();
                let cc: &js_sys::Function = fns.cancel_cb.as_ref().unchecked_ref();
                let _ = target.add_event_listener_with_callback_and_bool("pointermove", mv, true);
                let _ = target.add_event_listener_with_callback_and_bool("pointerup", up, true);
                let _ = target.add_event_listener_with_callback_and_bool("pointercancel", cc, true);
            }
        }
        let tick_fn = fns_cell.borrow().as_ref().map(|f| {
            let fun: &js_sys::Function = f.tick_cb.as_ref().unchecked_ref();
            JsValue::from(fun.clone())
        });
        if let Some(fun) = tick_fn {
            let id = dom::call_global("requestAnimationFrame", &[fun])
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0) as i32;
            shared.raf_id.set(id);
        }
    }

    // ---- move node modal ------------------------------------------------------

    pub fn open_move_node_modal(event: &JsValue, category: &str, id: &str) {
        wc::stop_propagation(event);
        crate::main_shell::web::close_all_menus();
        let profiles = st::profiles();
        let exists = profiles
            .get(category)
            .and_then(|c| c.get("nodes"))
            .and_then(Value::as_array)
            .map(|nodes| {
                nodes
                    .iter()
                    .any(|n| n.get("id").and_then(Value::as_str) == Some(id))
            })
            .unwrap_or(false);
        if !exists {
            return;
        }
        MOVING_NODE.with(|m| *m.borrow_mut() = Some((category.to_string(), id.to_string())));
        let Some(sel) = dom::el("move-node-target") else {
            return;
        };
        dom::set_inner_html(&sel, "");
        if let Some(map) = profiles.as_object() {
            for c in js_ordered_keys(map) {
                if c == category {
                    continue;
                }
                if let Some(o) = dom::create("option") {
                    dom::set_value(&o, c);
                    dom::set_text(&o, c);
                    dom::append(&sel, &o);
                }
            }
        }
        wc::set_value_id("move-node-newcat", "");
        wc::set_display("move-node-modal", "block");
    }

    pub fn close_move_node_modal() {
        wc::set_display("move-node-modal", "none");
        MOVING_NODE.with(|m| *m.borrow_mut() = None);
    }

    pub fn confirm_move_node() {
        let Some((category, id)) = MOVING_NODE.with(|m| m.borrow().clone()) else {
            return;
        };
        let new_cat = wc::input_value("move-node-newcat");
        let target = wc::input_value("move-node-target");
        let mut profiles = st::profiles();
        let mut active = st::active_config();
        let res = move_node_in_profiles(
            &mut profiles,
            &mut active,
            &category,
            &id,
            &new_cat,
            &target,
        );
        match res {
            Err(key) => {
                toast(&t(key), "error");
            }
            Ok(None) => close_move_node_modal(),
            Ok(Some(outcome)) => {
                st::set_profiles(&profiles);
                let mut exp = st::expanded();
                st::expanded_set(&mut exp, &outcome.dest, true);
                st::set_expanded(&exp);
                if outcome.active_changed {
                    st::set_active_config(Some(&outcome.active_value));
                    state_flow::web::save_active_config();
                }
                state_flow::web::save_profiles();
                close_move_node_modal();
                crate::dashboard::web::render_profiles_impl();
                let msg = t_params("toast_node_moved", &[("cat", &outcome.dest)]);
                toast(&msg, "success");
                state_flow::web::refresh_if_policy_groups_used();
            }
        }
    }

    // ---- policy group modal ---------------------------------------------------

    pub fn open_policy_group_modal(id: Option<&str>) {
        let profiles = st::profiles();
        let g = id.and_then(|i| routing_ui::find_policy_group(&profiles, i));
        let editing_id = g.as_ref().and_then(|gv| gv.get("id").map(js_to_string));
        CURRENT_EDITING_GROUP.with(|c| *c.borrow_mut() = editing_id.clone());
        if let Some(title) = dom::el("pg-modal-title") {
            let key = if g.is_some() {
                "modal_edit_pg_title"
            } else {
                "modal_add_pg_title"
            };
            dom::set_attr(&title, "data-i18n", key);
            dom::set_text(&title, &t(key));
        }
        let g_name = g
            .as_ref()
            .map(|gv| prof_str(gv.get("name")))
            .unwrap_or_default();
        wc::set_value_id("pg-name", &g_name);
        let g_type = g
            .as_ref()
            .and_then(|gv| gv.get("type").and_then(Value::as_str))
            .filter(|t| policy_group_type_key(t).is_some())
            .unwrap_or("leastPing");
        wc::set_value_id("pg-type", g_type);
        let g_filter = g
            .as_ref()
            .map(|gv| prof_str(gv.get("filter")))
            .unwrap_or_default();
        wc::set_value_id("pg-filter", &g_filter);
        let mut cats: Vec<String> = profiles
            .as_object()
            .map(|m| js_ordered_keys(m).into_iter().cloned().collect())
            .unwrap_or_default();
        if !cats.iter().any(|c| c == "Manual") {
            cats.insert(0, "Manual".to_string());
        }
        if let Some(cont) = dom::el("pg-container") {
            dom::set_inner_html(&cont, "");
            for c in &cats {
                if let Some(o) = dom::create("option") {
                    dom::set_value(&o, c);
                    dom::set_text(&o, c);
                    dom::append(&cont, &o);
                }
            }
            let g_container = g
                .as_ref()
                .and_then(|gv| gv.get("container"))
                .map(js_to_string);
            let cont_val = match &g_container {
                Some(c) => c.clone(),
                None => {
                    if cats.iter().any(|c| c == "Manual") {
                        "Manual".to_string()
                    } else {
                        cats.first().cloned().unwrap_or_default()
                    }
                }
            };
            dom::set_value(&cont, &cont_val);
        }
        wc::set_display("pg-container-field", if g.is_some() { "none" } else { "" });
        if let Some(sel) = dom::el("pg-category") {
            dom::set_inner_html(&sel, "");
            if let Some(all) = dom::create("option") {
                dom::set_value(&all, "");
                dom::set_text(&all, &t("opt_pg_all"));
                dom::append(&sel, &all);
            }
            if let Some(map) = profiles.as_object() {
                for c in js_ordered_keys(map) {
                    if let Some(o) = dom::create("option") {
                        dom::set_value(&o, c);
                        dom::set_text(&o, c);
                        dom::append(&sel, &o);
                    }
                }
            }
            let g_cat = g
                .as_ref()
                .map(|gv| prof_str(gv.get("category")))
                .unwrap_or_default();
            if g.is_some() {
                if !g_cat.is_empty()
                    && !profiles
                        .as_object()
                        .map(|m| m.contains_key(&g_cat))
                        .unwrap_or(false)
                {
                    if let Some(o) = dom::create("option") {
                        dom::set_value(&o, &g_cat);
                        dom::set_text(&o, &g_cat);
                        dom::append(&sel, &o);
                    }
                }
            }
            let sel_val = if g.is_some() { g_cat } else { String::new() };
            dom::set_value(&sel, &sel_val);
        }
        wc::set_display("policy-group-modal", "block");
    }

    pub fn close_policy_group_modal() {
        wc::set_display("policy-group-modal", "none");
        CURRENT_EDITING_GROUP.with(|c| *c.borrow_mut() = None);
    }

    fn random_group_id(profiles: &Value, dest: &str) -> String {
        let taken: Vec<String> = profiles
            .get(dest)
            .and_then(|c| c.get("nodes"))
            .and_then(Value::as_array)
            .map(|nodes| {
                nodes
                    .iter()
                    .filter_map(|n| n.get("id").map(js_to_string))
                    .collect()
            })
            .unwrap_or_default();
        loop {
            let r = js_sys::Math::random();
            let n = (r * 36.0_f64.powi(6)).floor() as u64;
            let mut s = String::new();
            let mut x = n % 36_u64.pow(6);
            let digits = b"0123456789abcdefghijklmnopqrstuvwxyz";
            for _ in 0..6 {
                s.push(digits[(x % 36) as usize] as char);
                x /= 36;
            }
            let id = format!("g{s}");
            if !taken.iter().any(|t| t == &id) {
                return id;
            }
        }
    }

    pub fn save_policy_group() {
        let name = js_trim(&wc::input_value("pg-name")).to_string();
        let type_ = wc::input_value("pg-type");
        let source = wc::input_value("pg-category");
        let filter = js_trim(&wc::input_value("pg-filter")).to_string();
        if name.is_empty() {
            toast(&t("toast_pg_name_required"), "error");
            return;
        }
        if policy_group_type_key(&type_).is_none() {
            return;
        }
        if !policy_group_filter_valid(&filter) {
            toast(&t("toast_pg_bad_regex"), "error");
            return;
        }
        let mut profiles = st::profiles();
        let editing_id = CURRENT_EDITING_GROUP.with(|c| c.borrow().clone());
        let groups = routing_ui::all_policy_groups(&profiles);
        if policy_group_name_taken(&groups, &name, editing_id.as_deref()) {
            toast(&t("toast_pg_name_exists"), "error");
            return;
        }
        let mut active_affected = false;
        let mut adv = st::adv();
        if let Some(id) = editing_id.clone() {
            let Some(g) = routing_ui::find_policy_group(&profiles, &id) else {
                return;
            };
            let container = g.get("container").map(js_to_string).unwrap_or_default();
            let mut found = false;
            if let Some(nodes) = profiles
                .get_mut(&container)
                .and_then(|c| c.get_mut("nodes"))
                .and_then(Value::as_array_mut)
            {
                if let Some(node) = nodes
                    .iter_mut()
                    .find(|n| n.get("id").and_then(Value::as_str) == Some(id.as_str()))
                {
                    if let Some(m) = node.as_object_mut() {
                        m.insert("name".into(), Value::String(name.clone()));
                        m.insert(
                            "pg".into(),
                            json!({ "type": type_, "source": source, "filter": filter }),
                        );
                    }
                    found = true;
                }
            }
            if !found {
                return;
            }
            active_affected =
                st::active_config().as_deref() == Some(format!("{container}:{id}").as_str());
        } else {
            let dest_raw = wc::input_value("pg-container");
            let dest = if dest_raw.is_empty() {
                "Manual".to_string()
            } else {
                dest_raw
            };
            if !profiles
                .as_object()
                .map(|m| m.contains_key(&dest))
                .unwrap_or(false)
                || !truthy(profiles.get(&dest))
            {
                if !profiles.is_object() {
                    profiles = json!({});
                }
                if let Some(pm) = profiles.as_object_mut() {
                    let mut c = Map::new();
                    c.insert("url".into(), Value::Null);
                    c.insert("nodes".into(), json!([]));
                    pm.insert(dest.clone(), Value::Object(c));
                }
            }
            let id = random_group_id(&profiles, &dest);
            let mut n = Map::new();
            n.insert("id".into(), Value::String(id.clone()));
            n.insert("name".into(), Value::String(name.clone()));
            n.insert("protocol".into(), Value::String("policygroup".into()));
            n.insert("address".into(), Value::String(String::new()));
            n.insert("port".into(), Value::String(String::new()));
            n.insert("rawUri".into(), Value::String(format!("pgroup://{id}")));
            n.insert(
                "pg".into(),
                json!({ "type": type_, "source": source, "filter": filter }),
            );
            if let Some(nodes) = profiles
                .get_mut(&dest)
                .and_then(|c| c.get_mut("nodes"))
                .and_then(Value::as_array_mut)
            {
                nodes.push(Value::Object(n));
            }
            st::set_profiles(&profiles);
            let mut exp = st::expanded();
            st::expanded_set(&mut exp, &dest, true);
            st::set_expanded(&exp);
        }
        if editing_id.is_some() {
            st::set_profiles(&profiles);
        }
        state_flow::web::save_profiles();
        close_policy_group_modal();
        crate::dashboard::web::render_profiles_impl();
        toast(&t("toast_pg_saved"), "success");
        let has_rules = !routing_ui::enabled_group_rule_ids(&adv).is_empty();
        if active_affected || has_rules {
            let _ = &mut adv;
            state_flow::web::apply_active_config_impl(false, false, None);
        }
    }

    #[allow(dead_code)]
    fn _unused_paths_keep() -> String {
        sh_quote("")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_rules_view_matches_reference_shape() {
        let profiles = json!({
            "Manual": { "nodes": [
                { "id": "n1", "name": "HK 1", "rawUri": "vless://u@h:443" },
                { "id": "g1", "name": "Auto", "rawUri": "pgroup://g1", "pg": { "type": "leastPing" } }
            ] }
        });
        let rules = json!([
            { "remarks": "  ", "domain": "geosite:cn", "ip": "1.1.1.1", "outboundTag": "HK 1", "enabled": true },
            { "remarks": "Grouped", "process": "com.a", "outboundTag": "group:g1" },
            { "remarks": "Missing", "network": "tcp", "outboundTag": "Nope", "enabled": false }
        ]);
        let view = routing_rules_view(&rules, &profiles, f64::NAN, false, "en");
        assert_eq!(view["empty"], json!(false));
        let rows = view["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["name"], json!("Unnamed rule"));
        assert_eq!(rows[0]["meta"], json!("domain: geosite:cn  ·  ip: 1.1.1.1"));
        assert_eq!(rows[0]["warn"], json!(false));
        assert_eq!(
            rows[0]["badge"]["class"],
            json!("routing-rule-outbound-badge tag-node")
        );
        assert_eq!(rows[0]["badge"]["text"], json!("HK 1"));
        assert_eq!(rows[0]["badge"]["title"], json!(null));
        assert_eq!(rows[1]["name"], json!("Grouped"));
        // Process rules no longer require routeOnly; unknown sdk never warns.
        assert_eq!(rows[1]["warn"], json!(false));
        assert_eq!(
            rows[1]["badge"]["class"],
            json!("routing-rule-outbound-badge tag-group")
        );
        assert_eq!(rows[1]["badge"]["text"], json!("Auto"));
        assert_eq!(rows[2]["disabled"], json!(true));
        assert_eq!(
            rows[2]["badge"]["class"],
            json!("routing-rule-outbound-badge tag-node tag-missing")
        );
        assert_eq!(rows[2]["badge"]["title"], json!("Node not found: Nope"));
        // sdk < 29 + process rule warns even with routeOnly off
        let v2 = routing_rules_view(&rules, &profiles, 28.0, false, "en");
        assert_eq!(v2["rows"][1]["warn"], json!(true));
        let v3 = routing_rules_view(&rules, &profiles, 29.0, false, "en");
        assert_eq!(v3["rows"][1]["warn"], json!(false));
        let empty_v = routing_rules_view(&json!([]), &profiles, f64::NAN, false, "en");
        assert_eq!(empty_v["empty"], json!(true));
    }

    #[test]
    fn outbound_picker_model_sections_and_values() {
        let profiles = json!({
            "2": { "id": "s_2", "nodes": [ { "id": "b", "name": "B" } ] },
            "Manual": { "id": "s_manual", "nodes": [
                { "id": "n1", "name": "A" }, { "id": "n2", "name": "A" },
                { "id": "n3", "name": "proxy" },
                { "id": "g", "name": "Group", "rawUri": "pgroup://g", "pg": { "type": "random" } }
            ] }
        });
        let m =
            rule_outbound_picker_model(&json!({"outboundTag": "group:missing"}), &profiles, "en");
        assert_eq!(m["summary"], json!("(deleted policy group)"));
        let children = m["children"].as_array().unwrap();
        assert_eq!(children[0]["tag"], json!("button"));
        assert_eq!(children[0]["pressed"], json!(false));
        assert_eq!(children[0]["value"], json!({"outboundTag": "proxy"}));
        // Four built-in buttons (proxy, direct, block, drop).
        assert_eq!(children[3]["text"], json!("drop"));
        assert_eq!(children[3]["value"], json!({"outboundTag": "drop"}));
        assert_eq!(children[3]["pressed"], json!(false));
        // Object integer-like key order: "2" before "Manual"
        assert_eq!(children[4]["label"], json!("2 (1)"));
        assert_eq!(children[4]["open"], json!(false));
        assert_eq!(children[5]["label"], json!("Manual (3)"));
        let opts = children[5]["options"].as_array().unwrap();
        assert_eq!(opts.len(), 3);
        assert_eq!(opts[0]["text"], json!("A (1)"));
        assert_eq!(opts[1]["text"], json!("A (2)"));
        assert_eq!(
            opts[1]["value"],
            json!({"outboundTag": "A", "subscriptionId": "s_manual", "nodeId": "n2"})
        );
        assert_eq!(opts[2]["value"]["outboundTag"], json!("proxy"));
        assert_eq!(opts[2]["prefix"], json!("[Manual] "));
        assert_eq!(children[6]["label"], json!("Policy groups"));
        assert_eq!(
            children[6]["options"][0]["value"],
            json!({"outboundTag": "group:g"})
        );
        assert_eq!(children[6]["options"][0]["pressed"], json!(false));
        let drop_pick =
            rule_outbound_picker_model(&json!({"outboundTag": "drop"}), &profiles, "en");
        assert_eq!(drop_pick["summary"], json!("drop"));
        assert_eq!(drop_pick["selected"], json!({"outboundTag": "drop"}));
        assert_eq!(drop_pick["children"][3]["pressed"], json!(true));

        let bound = rule_outbound_picker_model(
            &json!({"outboundTag": "A", "subscriptionId": "s_manual", "nodeId": "n2"}),
            &profiles,
            "en",
        );
        assert_eq!(bound["summary"], json!("[Manual] A (2)"));
        let bchildren = bound["children"].as_array().unwrap();
        assert_eq!(bchildren[5]["open"], json!(true));
        assert_eq!(bchildren[5]["options"][1]["pressed"], json!(true));

        let m2 = rule_outbound_picker_model(&json!({}), &profiles, "en");
        assert_eq!(m2["summary"], json!("proxy"));
        assert_eq!(m2["selected"], json!({"outboundTag": "proxy"}));
    }

    #[test]
    fn rule_import_and_export_round_trip() {
        let current = json!([
            { "remarks": "keep", "locked": true, "domain": "a.com", "outboundTag": "direct" },
            { "remarks": "drop", "locked": false, "domain": "b.com", "outboundTag": "proxy" }
        ]);
        let parsed = json!([
            {
                "remarks": "Preset", "locked": true,
                "domain": ["x.com", " y.com ", ""], "source": ["10.0.0.0/8"],
                "port": 443, "sourcePort": 8443, "process": ["-1", "com.app", "__unknown_app__"],
                "protocol": ["tls"], "network": "tcp", "outboundTag": "HK 1"
            },
            { "domain": "z.com", "enabled": false }
        ]);
        let merged = import_routing_rules_plan(Some(&current), &parsed).unwrap();
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0]["remarks"], json!("keep"));
        assert_eq!(merged[1]["domain"], json!("x.com,y.com"));
        assert_eq!(merged[1]["sourceIP"], json!("10.0.0.0/8"));
        assert_eq!(merged[1]["port"], json!("443"));
        assert_eq!(merged[1]["sourcePort"], json!("8443"));
        assert_eq!(merged[1]["process"], json!("__unknown_apps__,com.app"));
        assert_eq!(merged[1]["protocol"], json!("tls"));
        assert_eq!(merged[1]["network"], json!("tcp"));
        assert_eq!(merged[1]["outboundTag"], json!("HK 1"));
        assert_eq!(merged[1]["enabled"], json!(true));
        assert_eq!(merged[2]["outboundTag"], json!("proxy"));
        assert_eq!(merged[2]["enabled"], json!(false));
        assert!(import_routing_rules_plan(Some(&current), &json!({"a": 1})).is_none());

        let exported = export_routing_rules_model(&json!([
            { "remarks": "R", "domain": "a.com, b.com", "port": "443", "process": "com.a,-1", "outboundTag": "direct" },
            { "remarks": "", "domain": "", "ip": ["1.1.1.1"], "network": "tcp" }
        ]));
        let first = &exported[0];
        assert_eq!(first["remarks"], json!("R"));
        assert_eq!(first["enabled"], json!(true));
        assert_eq!(first["locked"], json!(false));
        assert_eq!(first["domain"], json!(["a.com", "b.com"]));
        assert_eq!(first["port"], json!("443"));
        assert_eq!(first["process"], json!(["com.a", "-1"]));
        assert_eq!(first["outboundTag"], json!("direct"));
        assert!(first.get("ip").is_none());
        let second = &exported[1];
        assert!(second.get("remarks").is_none());
        // _rtSplitCsv only accepts strings, so an array ip is dropped like JS.
        assert!(second.get("ip").is_none());
        assert_eq!(second["network"], json!("tcp"));
        assert_eq!(second["outboundTag"], json!("proxy"));
        // key order of the first exported object
        let keys: Vec<&String> = first.as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            vec![
                "remarks",
                "enabled",
                "locked",
                "domain",
                "port",
                "process",
                "outboundTag"
            ]
        );
    }

    #[test]
    fn move_node_plan_handles_collisions_groups_and_active() {
        let mut profiles = json!({
            "A": { "nodes": [
                { "id": "n1", "name": "N", "rawUri": "vless://u@h:443" },
                { "id": "g1", "name": "G", "rawUri": "pgroup://g1", "pg": { "type": "random" } }
            ] },
            "B": { "nodes": [ { "id": "n1", "name": "Other", "rawUri": "trojan://p@h:443" } ] }
        });
        let mut active = Some("A:n1".to_string());
        let out = move_node_in_profiles(&mut profiles, &mut active, "A", "n1", "", "B")
            .unwrap()
            .unwrap();
        assert_eq!(out.dest, "B");
        assert!(out.active_changed);
        assert_eq!(active.as_deref(), Some("B:n1-2"));
        assert_eq!(profiles["B"]["nodes"][1]["id"], json!("n1-2"));
        assert_eq!(profiles["A"]["nodes"].as_array().unwrap().len(), 1);
        // Group id collision updates rawUri.
        let mut active2 = Some("A:g1".to_string());
        let out2 = move_node_in_profiles(&mut profiles, &mut active2, "A", "g1", "C", "")
            .unwrap()
            .unwrap();
        assert_eq!(out2.dest, "C");
        assert_eq!(profiles["C"]["nodes"][0]["id"], json!("g1"));
        // New category with colon is rejected.
        let err = move_node_in_profiles(&mut profiles, &mut active2, "B", "n1", "bad:name", "")
            .unwrap_err();
        assert_eq!(err, "toast_category_bad_name");
        // Same destination does nothing.
        assert!(
            move_node_in_profiles(&mut profiles, &mut active2, "B", "n1", "", "B")
                .unwrap()
                .is_none()
        );
        // Missing node does nothing.
        assert!(
            move_node_in_profiles(&mut profiles, &mut active2, "B", "nope", "", "C")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn process_picker_helpers() {
        use crate::excludeapps::{App, Instance, OtherUser};
        let apps = vec![
            App {
                package_name: "com.a".into(),
                app_label: "Alpha".into(),
                is_system: false,
                owner: None,
                users: vec![OtherUser {
                    id: "10".into(),
                    name: "Work".into(),
                }],
            },
            App {
                package_name: "com.sys".into(),
                app_label: "System".into(),
                is_system: true,
                owner: None,
                users: vec![],
            },
        ];
        let rows = process_picker_rows(&apps, "user", "", &[]);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].1.key, "com.a");
        assert_eq!(rows[1].1.key, "com.a@10");
        let rows = process_picker_rows(&apps, "system", "", &[]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1.key, "com.sys");
        let rows = process_picker_rows(&apps, "all", "al", &[]);
        assert_eq!(rows.len(), 2);
        let picked = vec!["com.a".to_string()];
        let rows = process_picker_rows(&apps, "picked", "", &picked);
        assert_eq!(rows.len(), 1);
        let out = confirm_process_picker_tokens("com.a, unknown.pkg, -1", &apps, &picked);
        assert_eq!(out, vec!["com.a", "unknown.pkg", "__unknown_apps__"]);
        let out2 = confirm_process_picker_tokens("com.a", &apps, &["com.a@10".to_string()]);
        assert_eq!(out2, vec!["com.a@10"]);
        let _ = Instance {
            user: "10".into(),
            name: "Work".into(),
            key: "com.a@10".into(),
        };
    }

    #[test]
    fn policy_group_validation() {
        assert!(policy_group_filter_valid(""));
        assert!(policy_group_filter_valid("^HK.*"));
        assert!(!policy_group_filter_valid("["));
        assert!(policy_group_type_key("leastLoad").is_some());
        assert!(policy_group_type_key("bogus").is_none());
        let groups = vec![json!({"id":"g1","name":"A"}), json!({"id":"g2","name":"B"})];
        assert!(policy_group_name_taken(&groups, "A", None));
        assert!(!policy_group_name_taken(&groups, "A", Some("g1")));
        assert!(!policy_group_name_taken(&groups, "C", None));
    }
}
