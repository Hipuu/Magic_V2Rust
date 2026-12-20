//! User-editable routing rules -> Xray "field" rules (`_buildCustomRoutingRules`
//! and `_resolveProcessUids` from helper.js).

use crate::context::ConvertContext;
use crate::util::{
    arr, get, is_false, is_true, js_to_string, js_trim, obj, parse_int_str_i64, sv, truthy,
};
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

pub const ROUTING_BUILTIN_TAGS: [&str; 3] = ["proxy", "direct", "block"];
pub const ROUTING_PROCESS_UNKNOWN: &str = "__unknown_apps__";
pub const ANDROID_PER_USER_RANGE: i64 = 100_000;
pub const EXT_OUTBOUND_PREFIX: &str = "ext:";
pub const POLICY_GROUP_PREFIX: &str = "group:";

fn digits_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9]+$").unwrap())
}

fn inst_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([A-Za-z0-9_.]+)@([0-9]+)$").unwrap())
}

/// `splitCsv(v)`: only strings are split; everything else is empty.
pub fn split_csv(v: Option<&Value>) -> Vec<String> {
    match v.and_then(Value::as_str) {
        None => Vec::new(),
        Some(s) => s
            .split(',')
            .map(|x| js_trim(x).to_string())
            .filter(|x| !x.is_empty())
            .collect(),
    }
}

fn push_unique(out: &mut Vec<String>, v: String) {
    if !out.iter().any(|x| x == &v) {
        out.push(v);
    }
}

/// `_resolveProcessUids(tokens)`: package names / `pkg@user` instances -> UID
/// strings; `__unknown_apps__` becomes `-1` (always last). PC passes tokens
/// through unchanged.
pub fn resolve_process_uids(tokens: &[String], ctx: &ConvertContext) -> Vec<String> {
    if ctx.is_pc {
        let mut out = Vec::new();
        for t in tokens {
            push_unique(&mut out, t.clone());
        }
        return out;
    }
    let mut out: Vec<String> = Vec::new();
    let mut plain: Vec<String> = Vec::new();
    let mut inst: Vec<(String, String, i64)> = Vec::new(); // (token, pkg, user)
    let mut unknown = false;

    for tk in tokens {
        if tk == ROUTING_PROCESS_UNKNOWN || tk == "__unknown_app__" || tk == "-1" {
            unknown = true;
            continue;
        }
        if digits_re().is_match(tk) {
            out.push(tk.clone());
            continue;
        }
        if let Some(c) = inst_re().captures(tk) {
            let pkg = c.get(1).map(|m| m.as_str()).unwrap_or("").to_string();
            let user = c
                .get(2)
                .and_then(|m| parse_int_str_i64(m.as_str()))
                .unwrap_or(0);
            inst.push((tk.clone(), pkg, user));
        } else {
            plain.push(tk.clone());
        }
    }

    let mut wanted: Vec<String> = Vec::new();
    for p in &plain {
        push_unique(&mut wanted, p.clone());
    }
    for (_, pkg, _) in &inst {
        push_unique(&mut wanted, pkg.clone());
    }
    if !wanted.is_empty() {
        let mut uid_by_pkg: Vec<(String, i64)> = Vec::new();
        for p in &wanted {
            if let Some(uid) = ctx.package_uid(p) {
                if let Some(slot) = uid_by_pkg.iter_mut().find(|(n, _)| n == p) {
                    slot.1 = uid;
                } else {
                    uid_by_pkg.push((p.clone(), uid));
                }
            }
        }
        let uid_of = |p: &str| uid_by_pkg.iter().find(|(n, _)| n == p).map(|(_, u)| *u);
        for p in &plain {
            if let Some(uid) = uid_of(p) {
                push_unique(&mut out, uid.to_string());
            }
        }
        for (tk, pkg, user) in &inst {
            if let Some(uid) = uid_of(pkg) {
                let derived = user * ANDROID_PER_USER_RANGE + (uid % ANDROID_PER_USER_RANGE);
                push_unique(&mut out, derived.to_string());
            } else if *user != 0 {
                if let Some(uid) = ctx.user_uid_cache.get(tk) {
                    push_unique(&mut out, uid.to_string());
                }
            }
        }
    }
    if unknown {
        out.push("-1".to_string());
    }
    out
}

/// `_buildCustomRoutingRules(routingRules, nodeTagByRemark, balancerTagById,
/// extTagByName)`. Maps are lookup tables built by the callers.
pub fn build_custom_routing_rules(
    routing_rules: Option<&Value>,
    node_tag_by_remark: &[(String, String)],
    balancer_tag_by_id: &[(String, String)],
    ext_tag_by_name: &[(String, String)],
    ctx: &ConvertContext,
) -> Vec<Value> {
    let Some(Value::Array(rules)) = routing_rules else {
        return Vec::new();
    };
    let lookup = |map: &[(String, String)], key: &str| -> Option<String> {
        map.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    };
    let mut out: Vec<Value> = Vec::new();
    for r in rules {
        if !truthy(Some(r)) || is_false(get(r, "enabled")) {
            continue;
        }
        let wanted = {
            let raw = get(r, "outboundTag");
            if truthy(raw) {
                js_to_string(raw.unwrap_or(&Value::Null))
            } else {
                "proxy".to_string()
            }
        };
        let mut out_tag: Option<String> = None;
        let mut balancer_tag: Option<String> = None;
        if is_true(get(r, "ext")) {
            let name = wanted.strip_prefix(EXT_OUTBOUND_PREFIX).unwrap_or("");
            let Some(tag) = lookup(ext_tag_by_name, name) else {
                continue;
            };
            out_tag = Some(tag);
        } else if ROUTING_BUILTIN_TAGS.contains(&wanted.as_str()) {
            out_tag = Some(wanted.clone());
        } else if let Some(id) = wanted.strip_prefix(POLICY_GROUP_PREFIX) {
            let Some(tag) = lookup(balancer_tag_by_id, id) else {
                continue;
            };
            balancer_tag = Some(tag);
        } else if let Some(tag) = lookup(node_tag_by_remark, &wanted) {
            out_tag = Some(tag);
        } else {
            continue;
        }

        let process_tokens = split_csv(get(r, "process"));
        let mut process_uids: Option<Vec<String>> = None;
        if !process_tokens.is_empty() {
            let resolved = resolve_process_uids(&process_tokens, ctx);
            if resolved.is_empty() {
                continue;
            }
            process_uids = Some(resolved);
        }

        let mut rule = obj(vec![("type", sv("field"))]);
        let domain = split_csv(get(r, "domain"));
        let ip = split_csv(get(r, "ip"));
        let protocol = split_csv(get(r, "protocol"));
        let source_ip = split_csv(get(r, "sourceIP"));
        // `r.port && String(r.port).trim()`: truthiness on the raw value, then trim.
        let truthy_trimmed = |key: &str| -> Option<String> {
            let v = get(r, key)?;
            if !truthy(Some(v)) {
                return None;
            }
            let s = js_trim(&js_to_string(v)).to_string();
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        };
        let port = truthy_trimmed("port");
        let source_port = truthy_trimmed("sourcePort");
        let network = truthy_trimmed("network");

        if !domain.is_empty() {
            crate::util::set(
                &mut rule,
                "domain",
                arr(domain.iter().map(|s| sv(s.clone())).collect()),
            );
        }
        if !ip.is_empty() {
            crate::util::set(
                &mut rule,
                "ip",
                arr(ip.iter().map(|s| sv(s.clone())).collect()),
            );
        }
        if let Some(p) = &port {
            crate::util::set(&mut rule, "port", sv(p.clone()));
        }
        if !source_ip.is_empty() {
            crate::util::set(
                &mut rule,
                "source",
                arr(source_ip.iter().map(|s| sv(s.clone())).collect()),
            );
        }
        if let Some(p) = &source_port {
            crate::util::set(&mut rule, "sourcePort", sv(p.clone()));
        }
        if let Some(n) = &network {
            crate::util::set(&mut rule, "network", sv(n.clone()));
        }
        if !protocol.is_empty() {
            crate::util::set(
                &mut rule,
                "protocol",
                arr(protocol.iter().map(|s| sv(s.clone())).collect()),
            );
        }
        if let Some(uids) = &process_uids {
            crate::util::set(
                &mut rule,
                "process",
                arr(uids.iter().map(|s| sv(s.clone())).collect()),
            );
        }
        match &balancer_tag {
            Some(tag) => crate::util::set(&mut rule, "balancerTag", sv(tag.clone())),
            None => crate::util::set(&mut rule, "outboundTag", sv(out_tag.unwrap_or_default())),
        }

        // Drop rules with no matching conditions (network alone is not enough,
        // mirroring the original filter).
        let has_any = [
            "domain",
            "ip",
            "port",
            "protocol",
            "process",
            "source",
            "sourcePort",
        ]
        .iter()
        .any(|k| get(&rule, k).is_some());
        if has_any {
            out.push(rule);
        }
    }
    out
}
