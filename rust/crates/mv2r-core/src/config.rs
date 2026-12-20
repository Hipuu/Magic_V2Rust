//! Full Xray config generation: assembly of `convert_uri_to_xray_json` and
//! `convert_chain_hops_to_xray_json` from helper.js.

use crate::chain::{parse_chain_hops, CHAIN_MAX_HOPS, CHAIN_MIN_HOPS};
use crate::context::ConvertContext;
use crate::convert::{
    direct_sockopt, extract_final_mask_from_uri, merge_final_mask, num, parse_outbound,
};
use crate::dns::{
    build_dns_engine_options, build_dns_upstream_routing_rules, build_exposed_socks_inbounds,
    build_fake_dns_pools, build_outbound_dns_routing_rules, build_outbound_dns_servers,
    is_local_dns_entry, resolve_dns_query_strategy, split_dns_list, DNS_DIRECT_LOCALDNS_TAG,
    DNS_MODULE_TAG, DNS_PROXY_LOCALDNS_TAG, EXPOSE_SOCKS_TAG, LEGACY_DNS,
};
use crate::hosts::build_dns_hosts_json;
use crate::routing::{build_custom_routing_rules, EXT_OUTBOUND_PREFIX, ROUTING_BUILTIN_TAGS};
use crate::util::{
    arr, as_str, assign, get, get_path, hex_encode, is_false, is_true, js_to_string, js_trim,
    normalize_uri_ipv6_host, number_value, obj, or_str, parse_int, parse_int_radix, remove, set,
    sv, truthy,
};
use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;

pub const NONROOT_PORT_OFFSET: i64 = 50_000;
pub const POLICY_GROUP_TYPES: [&str; 4] = ["random", "roundRobin", "leastPing", "leastLoad"];
pub const POLICY_PROBE_URL: &str = "https://www.google.com/generate_204";
pub const ROUTING_DOMAIN_STRATEGIES: [&str; 3] = ["AsIs", "IPIfNonMatch", "IPOnDemand"];

fn chain_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^chain://").unwrap())
}

fn group_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_-]+$").unwrap())
}

fn bpf_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-f]{32}$").unwrap())
}

fn error_json(msg: &str) -> String {
    serde_json::to_string_pretty(&obj(vec![("error", sv(msg))]))
        .unwrap_or_else(|_| format!("{{\n  \"error\": \"{}\"\n}}", msg.replace('"', "\\\"")))
}

fn to_pretty(v: &Value) -> String {
    crate::util::to_js_json_pretty(v)
}

/// The generator's built-in defaults when no settings object is passed
/// (`optional_settings || { ... }` in `convert_uri_to_xray_json`).
pub fn default_settings() -> Value {
    obj(vec![
        ("loglevel", sv("none")),
        ("sniffing", Value::Bool(true)),
        ("routeOnly", Value::Bool(false)),
        ("queryStrategy", sv("UseIPv4")),
        ("mux", Value::Bool(false)),
        ("mux_connections", num(8)),
        ("fragment", Value::Bool(false)),
        ("fragment_packets", sv("tlshello")),
        ("fragment_length", sv("50-100")),
        ("fragment_interval", sv("10-20")),
        ("mtu", num(1350)),
        ("dnsViaProxy", Value::Bool(true)),
        ("hijackDns", Value::Bool(true)),
        ("dnsDisableCache", Value::Bool(false)),
        ("dnsServeStale", Value::Bool(false)),
        ("dnsServeExpiredTTL", num(0)),
        ("dnsDisableFallback", Value::Bool(false)),
        ("dnsDisableFallbackIfMatch", Value::Bool(false)),
        ("dnsParallelQuery", Value::Bool(false)),
        ("dnsUseSystemHosts", Value::Bool(false)),
        (
            "dnsOutboundDomain",
            sv("localdns, https://one.one.one.one/dns-query, https://dns.google/dns-query"),
        ),
        ("localDns", Value::Bool(false)),
        ("fakeDnsLocal", Value::Bool(false)),
        ("domainStrategy", sv("AsIs")),
        ("foreignDns", sv(crate::dns::DEFAULT_FOREIGN_DNS)),
        ("directDns", sv("quic+local://223.5.5.5")),
        (
            "directDnsDomains",
            sv(crate::dns::DEFAULT_DIRECT_DNS_DOMAINS),
        ),
        ("routingRules", arr(vec![])),
    ])
}

/// `_bpfFlowToken(settings)`: returns the 32-hex token, generating and
/// storing a fresh one when missing or malformed.
///
/// The JS original mutates the caller's `settings.bpfToken` so later
/// regenerations reuse the same token. `convert_uri_to_xray_json` takes an
/// immutable `&Value`, so hosts that need the generated token to persist must
/// call this function on their mutable settings object first (a valid token
/// in the settings is always reused as-is).
pub fn bpf_flow_token(settings: &mut Value) -> String {
    if let Some(tok) = get(settings, "bpfToken").and_then(Value::as_str) {
        if bpf_token_re().is_match(tok) {
            return tok.to_string();
        }
    }
    let mut bytes = [0u8; 16];
    let _ = getrandom::fill(&mut bytes);
    let token = hex_encode(&bytes);
    set(settings, "bpfToken", sv(token.clone()));
    token
}

fn ensure_stream_sockopt(o: &mut Value) {
    if !get(o, "streamSettings")
        .map(|v| truthy(Some(v)))
        .unwrap_or(false)
    {
        set(o, "streamSettings", obj(vec![]));
    }
    let has_sockopt = get_path(o, &["streamSettings", "sockopt"])
        .map(|v| truthy(Some(v)))
        .unwrap_or(false);
    if !has_sockopt {
        if let Some(ss) = o.get_mut("streamSettings") {
            set(ss, "sockopt", obj(vec![]));
        }
    }
}

/// `_setChainDialer(o, prevTag)`: hop 1 dials the network with directSockopt,
/// later hops use `dialerProxy` pointing at the previous hop's tag.
pub fn set_chain_dialer(o: &mut Value, prev_tag: Option<&str>) {
    ensure_stream_sockopt(o);
    let Some(so) = o
        .get_mut("streamSettings")
        .and_then(|ss| ss.get_mut("sockopt"))
    else {
        return;
    };
    match prev_tag {
        None => {
            remove(so, "dialerProxy");
            let direct = direct_sockopt();
            assign(so, &direct);
        }
        Some(tag) => {
            remove(so, "domainStrategy");
            remove(so, "happyEyeballs");
            set(so, "dialerProxy", sv(tag));
        }
    }
}

/// `convert_chain_hops_to_xray_json(hops, optional_settings, is_nonroot)`.
pub fn convert_chain_hops_to_xray_json(
    hops: &[String],
    optional_settings: Option<&Value>,
    is_nonroot: bool,
    ctx: &ConvertContext,
) -> String {
    if hops.len() < CHAIN_MIN_HOPS {
        return error_json(&format!(
            "A proxy chain needs at least {} hops",
            CHAIN_MIN_HOPS
        ));
    }
    if hops.len() > CHAIN_MAX_HOPS {
        return error_json(&format!(
            "A proxy chain supports at most {} hops",
            CHAIN_MAX_HOPS
        ));
    }

    let mut configs: Vec<Value> = Vec::with_capacity(hops.len());
    for (i, hop) in hops.iter().enumerate() {
        let uri = js_trim(hop);
        if uri.is_empty() {
            return error_json(&format!("Hop {} is empty", i + 1));
        }
        if chain_prefix_re().is_match(uri) {
            return error_json(&format!(
                "Hop {}: a proxy chain cannot be used as a hop",
                i + 1
            ));
        }
        let s = convert_uri_to_xray_json(uri, optional_settings, is_nonroot, ctx);
        let Ok(cfg) = serde_json::from_str::<Value>(&s) else {
            return s;
        };
        if truthy(get(&cfg, "error")) {
            return s;
        }
        let has_first = get(&cfg, "outbounds")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .is_some();
        if !has_first {
            return error_json(&format!("Hop {} has no outbound", i + 1));
        }
        configs.push(cfg);
    }

    let mut outs: Vec<Value> = configs
        .iter()
        .filter_map(|c| {
            c.get("outbounds")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .cloned()
        })
        .collect();
    let last = outs.len().saturating_sub(1);
    for i in 0..outs.len() {
        let tag = if i == last {
            "proxy".to_string()
        } else {
            format!("proxy-hop{}", i + 1)
        };
        set(&mut outs[i], "tag", sv(tag));
        ensure_stream_sockopt(&mut outs[i]);
        let prev = if i == 0 {
            None
        } else {
            get(&outs[i - 1], "tag")
                .and_then(as_str)
                .map(|s| s.to_string())
        };
        set_chain_dialer(&mut outs[i], prev.as_deref());
    }

    let mut final_config = configs.last().cloned().unwrap_or_else(|| obj(vec![]));
    let mut new_outbounds: Vec<Value> = outs.into_iter().rev().collect();
    if let Some(rest) = final_config
        .get("outbounds")
        .and_then(Value::as_array)
        .map(|a| a.iter().skip(1).cloned().collect::<Vec<_>>())
    {
        new_outbounds.extend(rest);
    }
    set(&mut final_config, "outbounds", arr(new_outbounds));
    to_pretty(&final_config)
}

/// `convert_chain_uris_to_xray_json(hop1Uri, hop2Uri, optional_settings, is_nonroot)`.
pub fn convert_chain_uris_to_xray_json(
    hop1: &str,
    hop2: &str,
    optional_settings: Option<&Value>,
    is_nonroot: bool,
    ctx: &ConvertContext,
) -> String {
    convert_chain_hops_to_xray_json(
        &[hop1.to_string(), hop2.to_string()],
        optional_settings,
        is_nonroot,
        ctx,
    )
}

/// `_chainTaggedOutbounds`: convert a chain URI into its outbounds, exit hop
/// first, re-tagging hops with `tag` / `hop_tag_fn(k)`.
fn chain_tagged_outbounds<F: Fn(usize) -> String>(
    raw_uri: &str,
    tag: &str,
    hop_tag_fn: F,
    inner: &Value,
    ctx: &ConvertContext,
) -> Option<Vec<Value>> {
    let hops = parse_chain_hops(raw_uri);
    let s = convert_chain_hops_to_xray_json(&hops, Some(inner), false, ctx);
    let cfg: Value = serde_json::from_str(&s).ok()?;
    if truthy(get(&cfg, "error")) {
        return None;
    }
    let n = hops.len();
    let outbounds = cfg.get("outbounds")?.as_array()?;
    let mut chain_outs: Vec<Value> = outbounds.iter().take(n).cloned().collect();
    chain_outs.reverse(); // entry ... exit
    let len = chain_outs.len();
    for i in 0..len {
        let new_tag = if i == len - 1 {
            tag.to_string()
        } else {
            hop_tag_fn(i)
        };
        set(&mut chain_outs[i], "tag", sv(new_tag));
        ensure_stream_sockopt(&mut chain_outs[i]);
        let prev = if i == 0 {
            None
        } else {
            get(&chain_outs[i - 1], "tag")
                .and_then(as_str)
                .map(|s| s.to_string())
        };
        set_chain_dialer(&mut chain_outs[i], prev.as_deref());
    }
    chain_outs.reverse();
    Some(chain_outs)
}

/// `_nodeUriToTaggedOutbounds(rawUri, tag, hopTag, inner)`.
fn node_uri_to_tagged_outbounds(
    raw_uri: &str,
    tag: &str,
    hop_tag: &str,
    inner: &Value,
    ctx: &ConvertContext,
) -> Option<Vec<Value>> {
    let raw_uri = js_trim(raw_uri);
    if raw_uri.is_empty() {
        return None;
    }
    if chain_prefix_re().is_match(raw_uri) {
        let hop_tag_owned = hop_tag.to_string();
        let ht = hop_tag_owned.clone();
        return chain_tagged_outbounds(
            raw_uri,
            tag,
            move |k| {
                if k == 0 {
                    ht.clone()
                } else {
                    format!("{}-{}", ht, k + 1)
                }
            },
            inner,
            ctx,
        );
    }
    let s = convert_uri_to_xray_json(raw_uri, Some(inner), false, ctx);
    let Ok(mut cfg) = serde_json::from_str::<Value>(&s) else {
        return None;
    };
    if truthy(get(&cfg, "error")) {
        return None;
    }
    let first = cfg
        .get_mut("outbounds")
        .and_then(Value::as_array_mut)
        .and_then(|a| a.first_mut())?;
    set(first, "tag", sv(tag));
    Some(vec![first.clone()])
}

fn inner_settings(settings: &Value) -> Value {
    let mut inner = settings.clone();
    if !inner.is_object() {
        inner = obj(vec![]);
    }
    set(&mut inner, "routingRules", arr(vec![]));
    set(&mut inner, "routeNodeUris", Value::Null);
    set(&mut inner, "policyGroupsResolved", Value::Null);
    inner
}

struct ExtraOutbounds {
    outbounds: Vec<Value>,
    tag_map: Vec<(String, String)>,
}

/// `_buildRuleNodeOutbounds(settings)`.
fn build_rule_node_outbounds(settings: &Value, ctx: &ConvertContext) -> ExtraOutbounds {
    let mut result = ExtraOutbounds {
        outbounds: Vec::new(),
        tag_map: Vec::new(),
    };
    let Some(uris) = get(settings, "routeNodeUris").and_then(Value::as_object) else {
        return result;
    };
    let Some(Value::Array(rules)) = get(settings, "routingRules") else {
        return result;
    };
    let inner = inner_settings(settings);
    for r in rules {
        if !truthy(Some(r)) || is_false(get(r, "enabled")) {
            continue;
        }
        let remark_val = get(r, "outboundTag");
        if !truthy(remark_val) {
            continue;
        }
        let remark = js_to_string(remark_val.unwrap_or(&Value::Null));
        if ROUTING_BUILTIN_TAGS.contains(&remark.as_str()) {
            continue;
        }
        if result.tag_map.iter().any(|(k, _)| k == &remark) {
            continue;
        }
        let Some(uri_val) = uris.get(&remark) else {
            continue;
        };
        let tag = format!("node:{}", remark);
        let raw_uri = if truthy(Some(uri_val)) {
            js_trim(&js_to_string(uri_val)).to_string()
        } else {
            String::new()
        };
        if raw_uri.is_empty() {
            continue;
        }
        let outs = if chain_prefix_re().is_match(&raw_uri) {
            let tag_c = tag.clone();
            let t = tag.clone();
            chain_tagged_outbounds(
                &raw_uri,
                &tag,
                move |k| format!("{}-hop{}", tag_c, k + 1),
                &inner,
                ctx,
            )
            .map(|o| (o, t))
        } else {
            let s = convert_uri_to_xray_json(&raw_uri, Some(&inner), false, ctx);
            let parsed = serde_json::from_str::<Value>(&s).ok();
            parsed.and_then(|mut cfg| {
                if truthy(get(&cfg, "error")) {
                    return None;
                }
                let first = cfg
                    .get_mut("outbounds")
                    .and_then(Value::as_array_mut)
                    .and_then(|a| a.first_mut())?;
                set(first, "tag", sv(tag.clone()));
                let ob = first.clone();
                Some((vec![ob], tag.clone()))
            })
        };
        if let Some((outs, t)) = outs {
            result.outbounds.extend(outs);
            // JS: result.tagByRemark[remark] = tag — assigning "__proto__" on a
            // plain object mutates the prototype instead of adding an own key.
            if remark != "__proto__" {
                result.tag_map.push((remark, t));
            }
        }
    }
    result
}

/// `_buildExtRuleOutbounds(settings)`.
fn build_ext_rule_outbounds(settings: &Value, ctx: &ConvertContext) -> ExtraOutbounds {
    let mut result = ExtraOutbounds {
        outbounds: Vec::new(),
        tag_map: Vec::new(),
    };
    let Some(uris) = get(settings, "extOutbounds").and_then(Value::as_object) else {
        return result;
    };
    let Some(Value::Array(rules)) = get(settings, "routingRules") else {
        return result;
    };
    let mut inner = inner_settings(settings);
    set(&mut inner, "extOutbounds", Value::Null);
    set(&mut inner, "activeGroupId", Value::Null);
    for r in rules {
        if !truthy(Some(r)) || is_false(get(r, "enabled")) || !is_true(get(r, "ext")) {
            continue;
        }
        let wanted = {
            let raw = get(r, "outboundTag");
            if truthy(raw) {
                js_to_string(raw.unwrap_or(&Value::Null))
            } else {
                String::new()
            }
        };
        let Some(name) = wanted.strip_prefix(EXT_OUTBOUND_PREFIX) else {
            continue;
        };
        if result.tag_map.iter().any(|(k, _)| k == name) {
            continue;
        }
        let Some(uri_val) = uris.get(name) else {
            continue;
        };
        let tag = format!("{}{}", EXT_OUTBOUND_PREFIX, name);
        let raw_uri = if truthy(Some(uri_val)) {
            js_trim(&js_to_string(uri_val)).to_string()
        } else {
            String::new()
        };
        if raw_uri.is_empty() {
            continue;
        }
        let outs = if chain_prefix_re().is_match(&raw_uri) {
            let tag_c = tag.clone();
            chain_tagged_outbounds(
                &raw_uri,
                &tag,
                move |k| format!("{}-hop{}", tag_c, k + 1),
                &inner,
                ctx,
            )
            .map(|o| (o, tag.clone()))
        } else {
            let s = convert_uri_to_xray_json(&raw_uri, Some(&inner), false, ctx);
            serde_json::from_str::<Value>(&s).ok().and_then(|mut cfg| {
                if truthy(get(&cfg, "error")) {
                    return None;
                }
                let first = cfg
                    .get_mut("outbounds")
                    .and_then(Value::as_array_mut)
                    .and_then(|a| a.first_mut())?;
                set(first, "tag", sv(tag.clone()));
                let ob = first.clone();
                Some((vec![ob], tag.clone()))
            })
        };
        if let Some((outs, t)) = outs {
            result.outbounds.extend(outs);
            if name != "__proto__" {
                result.tag_map.push((name.to_string(), t));
            }
        }
    }
    result
}

struct PolicyGroupResult {
    outbounds: Vec<Value>,
    balancers: Vec<Value>,
    balancer_tag_by_id: Vec<(String, String)>,
    observatory: Option<Value>,
    burst_observatory: Option<Value>,
}

/// `_buildPolicyGroupOutbounds(settings)`.
fn build_policy_group_outbounds(settings: &Value, ctx: &ConvertContext) -> PolicyGroupResult {
    let mut result = PolicyGroupResult {
        outbounds: Vec::new(),
        balancers: Vec::new(),
        balancer_tag_by_id: Vec::new(),
        observatory: None,
        burst_observatory: None,
    };
    let Some(Value::Array(groups)) = get(settings, "policyGroupsResolved") else {
        return result;
    };
    if groups.is_empty() {
        return result;
    }
    let inner = inner_settings(settings);
    let mut ping_subjects: Vec<Value> = Vec::new();
    let mut load_subjects: Vec<Value> = Vec::new();
    for g in groups {
        if !truthy(Some(g)) {
            continue;
        }
        let id = {
            let raw = get(g, "id");
            if truthy(raw) {
                js_to_string(raw.unwrap_or(&Value::Null))
            } else {
                String::new()
            }
        };
        if !group_id_re().is_match(&id) {
            continue;
        }
        let Some(Value::Array(uris)) = get(g, "uris") else {
            continue;
        };
        let prefix = format!("pg-{}-", id);
        let mut count = 0usize;
        for uri in uris {
            let raw_uri = if uri.is_null() {
                String::new()
            } else {
                js_to_string(uri)
            };
            let tag = format!("{}{}", prefix, count);
            let hop_tag = format!("pghop-{}-{}", id, count);
            if let Some(outs) = node_uri_to_tagged_outbounds(&raw_uri, &tag, &hop_tag, &inner, ctx)
            {
                result.outbounds.extend(outs);
                count += 1;
            }
        }
        if count == 0 {
            continue;
        }
        let gtype_raw = get(g, "type").and_then(as_str);
        let gtype = match gtype_raw {
            Some(t) if POLICY_GROUP_TYPES.contains(&t) => t,
            _ => "random",
        };
        let tag = format!("pgb-{}", id);
        result.balancers.push(obj(vec![
            ("tag", sv(tag.clone())),
            ("selector", arr(vec![sv(prefix.clone())])),
            ("fallbackTag", sv("proxy")),
            ("strategy", obj(vec![("type", sv(gtype))])),
        ]));
        // Assigning "__proto__" on the plain balancerTagById object does not
        // create an own key in JS, so it never resolves as a balancer id.
        if id != "__proto__" {
            result.balancer_tag_by_id.push((id.clone(), tag));
        }
        if gtype == "leastPing" {
            ping_subjects.push(sv(prefix.clone()));
        }
        if gtype == "leastLoad" {
            load_subjects.push(sv(prefix));
        }
    }
    if !ping_subjects.is_empty() {
        result.observatory = Some(obj(vec![
            ("subjectSelector", arr(ping_subjects)),
            ("probeUrl", sv(POLICY_PROBE_URL)),
            ("probeInterval", sv("1m")),
            ("enableConcurrency", Value::Bool(true)),
        ]));
    }
    if !load_subjects.is_empty() {
        result.burst_observatory = Some(obj(vec![
            ("subjectSelector", arr(load_subjects)),
            (
                "pingConfig",
                obj(vec![
                    ("destination", sv(POLICY_PROBE_URL)),
                    ("connectivity", sv("")),
                    ("interval", sv("5m")),
                    ("sampling", num(10)),
                    ("timeout", sv("5s")),
                ]),
            ),
        ]));
    }
    result
}

fn sniffing_json(settings: &Value, dest_override: &[&str]) -> Value {
    let mut sn = Map::new();
    if let Some(enabled) = get(settings, "sniffing") {
        sn.insert("enabled".into(), enabled.clone());
    }
    sn.insert(
        "destOverride".into(),
        arr(dest_override.iter().map(|s| sv(*s)).collect()),
    );
    if let Some(route_only) = get(settings, "routeOnly") {
        sn.insert("routeOnly".into(), route_only.clone());
    }
    Value::Object(sn)
}

/// `convert_uri_to_xray_json(uri, optional_settings, is_nonroot)`.
pub fn convert_uri_to_xray_json(
    uri: &str,
    optional_settings: Option<&Value>,
    is_nonroot: bool,
    ctx: &ConvertContext,
) -> String {
    let mut settings_val: Value = match optional_settings {
        Some(v) if truthy(Some(v)) => v.clone(),
        _ => default_settings(),
    };
    // Logical copy of the settings; `settings_val` is kept mutable only for
    // `bpfToken` generation (helper.js mutates the passed settings object).
    let settings_owned = settings_val.clone();
    let settings = &settings_owned;

    let trimmed = js_trim(uri);
    let normalized = normalize_uri_ipv6_host(trimmed);

    let parsed = match parse_outbound(&normalized, settings) {
        Ok(p) => p,
        Err(msg) if msg.is_empty() => return error_json("Unsupported or malformed URI"),
        Err(msg) => return error_json(&format!("Unable to parse URI: {}", msg)),
    };
    let is_direct_only = parsed.is_direct_only;
    let mut outbound = parsed.outbound;

    // FinalMask â€” applied after every protocol branch, skipped for freedom.
    if !is_direct_only
        && outbound
            .get("streamSettings")
            .map(|v| truthy(Some(v)))
            .unwrap_or(false)
    {
        let fm = extract_final_mask_from_uri(&normalized);
        if let Some(ss) = outbound.get_mut("streamSettings") {
            merge_final_mask(ss, fm.as_ref());
        }
    }

    let has_stream = outbound
        .get("streamSettings")
        .map(|v| truthy(Some(v)))
        .unwrap_or(false);
    let network = get_path(&outbound, &["streamSettings", "network"])
        .and_then(as_str)
        .unwrap_or("")
        .to_string();
    let protocol = outbound
        .get("protocol")
        .and_then(as_str)
        .unwrap_or("")
        .to_string();
    let mux_concurrency = || -> Value {
        match parse_int(get(settings, "mux_connections")) {
            Some(n) if n != 0.0 && !n.is_nan() => number_value(n),
            _ => num(8),
        }
    };

    if has_stream && network == "xdrive" && !is_direct_only {
        set(
            &mut outbound,
            "mux",
            obj(vec![
                ("enabled", Value::Bool(true)),
                ("concurrency", mux_concurrency()),
                ("xudpConcurrency", num(8)),
                ("xudpProxyUDP443", sv("reject")),
            ]),
        );
    } else if truthy(get(settings, "mux")) && !is_direct_only && protocol != "masque" {
        set(
            &mut outbound,
            "mux",
            obj(vec![
                ("enabled", Value::Bool(true)),
                ("concurrency", mux_concurrency()),
            ]),
        );
    }

    if truthy(get(settings, "fragment")) && !is_direct_only {
        let fragment = obj(vec![
            (
                "packets",
                sv(or_str(get(settings, "fragment_packets"), "tlshello")),
            ),
            (
                "length",
                sv(or_str(get(settings, "fragment_length"), "50-100")),
            ),
            (
                "interval",
                sv(or_str(get(settings, "fragment_interval"), "10-20")),
            ),
        ]);
        ensure_stream_sockopt(&mut outbound);
        if let Some(so) = outbound
            .get_mut("streamSettings")
            .and_then(|ss| ss.get_mut("sockopt"))
        {
            set(so, "fragment", fragment);
        }
    }

    let dns_outbound_tag = if truthy(get(settings, "dnsViaProxy")) {
        "proxy"
    } else {
        "direct"
    };
    let hijack_dns = !is_false(get(settings, "hijackDns"));
    let expose_socks_on = !build_exposed_socks_inbounds(Some(settings), Value::Null).is_empty();

    let mut dns_inbound_tags: Vec<Value> = vec![sv("socks-test-in"), sv("tun-in")];
    if expose_socks_on {
        dns_inbound_tags.push(sv(EXPOSE_SOCKS_TAG));
    }
    let client_dns_rule = obj(vec![
        ("type", sv("field")),
        ("inboundTag", arr(dns_inbound_tags.clone())),
        ("port", num(53)),
        (
            "outboundTag",
            sv(if hijack_dns {
                "dns-out"
            } else {
                dns_outbound_tag
            }),
        ),
    ]);

    let use_fake_ip = truthy(get(settings, "localDns"))
        && !is_direct_only
        && truthy(get(settings, "fakeDnsLocal"));
    let sniff_dest: &[&str] = if use_fake_ip {
        &["http", "tls", "quic", "fakedns"]
    } else {
        &["http", "tls", "quic"]
    };

    // --- DNS servers ---
    let mut dns_servers: Vec<Value> = Vec::new();
    if truthy(get(settings, "localDns")) {
        if use_fake_ip {
            dns_servers.push(obj(vec![
                ("address", sv("fakedns")),
                ("domains", arr(vec![sv("regexp:.+")])),
            ]));
        }
        let direct_dns_list = split_dns_list(get(settings, "directDns"));
        let direct_domains = split_dns_list(get(settings, "directDnsDomains"));
        if !direct_dns_list.is_empty() && !direct_domains.is_empty() {
            let geo_only = direct_domains
                .iter()
                .all(|d| d == "geosite:cn" || d == "geosite:private");
            let expect_ips: Option<Vec<Value>> = if geo_only {
                Some(
                    direct_domains
                        .iter()
                        .map(|d| {
                            sv(if d == "geosite:cn" {
                                "geoip:cn"
                            } else {
                                "geoip:private"
                            })
                        })
                        .collect(),
                )
            } else {
                None
            };
            for addr in &direct_dns_list {
                let mut entry = Map::new();
                entry.insert("address".into(), sv(addr.clone()));
                if is_local_dns_entry(addr) {
                    entry.insert("tag".into(), sv(DNS_DIRECT_LOCALDNS_TAG));
                }
                entry.insert(
                    "domains".into(),
                    arr(direct_domains.iter().map(|d| sv(d.clone())).collect()),
                );
                if let Some(ips) = &expect_ips {
                    entry.insert("expectIPs".into(), arr(ips.clone()));
                }
                entry.insert("skipFallback".into(), Value::Bool(true));
                dns_servers.push(Value::Object(entry));
            }
        }
        let proxy_dns_list = split_dns_list(get(settings, "foreignDns"));
        for addr in &proxy_dns_list {
            if is_local_dns_entry(addr) {
                dns_servers.push(obj(vec![
                    ("address", sv(addr.clone())),
                    ("tag", sv(DNS_PROXY_LOCALDNS_TAG)),
                ]));
            } else {
                dns_servers.push(sv(addr.clone()));
            }
        }
        if proxy_dns_list.is_empty() {
            dns_servers.push(sv("1.1.1.1"));
        }
    } else {
        for s in LEGACY_DNS {
            dns_servers.push(sv(s));
        }
        if use_fake_ip {
            dns_servers.insert(
                0,
                obj(vec![
                    ("address", sv("fakedns")),
                    ("domains", arr(vec![sv("regexp:.+")])),
                ]),
            );
        }
    }
    let fake_lead = match dns_servers.first() {
        Some(Value::Object(m)) if m.get("address").and_then(Value::as_str) == Some("fakedns") => 1,
        _ => 0,
    };
    let outbound_dns = build_outbound_dns_servers(Some(settings));
    for (i, item) in outbound_dns.into_iter().enumerate() {
        let idx = (fake_lead + i).min(dns_servers.len());
        dns_servers.insert(idx, item);
    }

    let routing_domain_strategy = match get(settings, "domainStrategy").and_then(as_str) {
        Some(s) if ROUTING_DOMAIN_STRATEGIES.contains(&s) => s.to_string(),
        _ => "AsIs".to_string(),
    };

    let rule_nodes = build_rule_node_outbounds(settings, ctx);
    let ext_outs = build_ext_rule_outbounds(settings, ctx);
    let policy_groups = build_policy_group_outbounds(settings, ctx);

    let use_bpf = !is_nonroot && get(settings, "rootEngine").and_then(as_str) == Some("bpf2socks");

    // --- inbounds ---
    let sniff = sniffing_json(settings, sniff_dest);
    let socks_port = if is_nonroot {
        match ctx.socks_port {
            Some(p) => num(p as i64),
            None => num(808 + NONROOT_PORT_OFFSET),
        }
    } else {
        num(808)
    };
    let socks_listen = if is_nonroot {
        ctx.socks_addr
            .clone()
            .unwrap_or_else(|| "127.17.1.3".to_string())
    } else {
        "127.17.1.3".to_string()
    };
    let socks_test_in = obj(vec![
        ("tag", sv("socks-test-in")),
        ("port", socks_port),
        ("listen", sv(socks_listen)),
        ("protocol", sv("socks")),
        (
            "settings",
            obj(vec![("auth", sv("noauth")), ("udp", Value::Bool(true))]),
        ),
        ("sniffing", sniff.clone()),
    ]);

    let tun_in = if use_bpf {
        let token = bpf_flow_token(&mut settings_val);
        obj(vec![
            ("tag", sv("tun-in")),
            ("port", num(809)),
            ("listen", sv("127.17.1.3")),
            ("protocol", sv("socks")),
            (
                "settings",
                obj(vec![
                    ("auth", sv("password")),
                    ("udp", Value::Bool(true)),
                    (
                        "accounts",
                        arr(vec![obj(vec![
                            ("user", sv("__asterisk_flow_v1")),
                            ("pass", sv(token)),
                        ])]),
                    ),
                ]),
            ),
            ("sniffing", sniff.clone()),
        ])
    } else {
        // JS: const m = parseInt(settings.mtu, 10); return (m >= 1280 && m <= 9000) ? m : 1350;
        let mtu = match parse_int_radix(get(settings, "mtu"), 10) {
            Some(m) if (1280.0..=9000.0).contains(&m) => number_value(m),
            _ => num(1350),
        };
        obj(vec![
            ("tag", sv("tun-in")),
            ("protocol", sv("tun")),
            (
                "settings",
                obj(vec![("name", sv("xraytun0")), ("mtu", mtu)]),
            ),
            ("sniffing", sniff.clone()),
        ])
    };
    let exposed = build_exposed_socks_inbounds(Some(&settings_val), sniff.clone());
    let mut inbounds = vec![socks_test_in, tun_in];
    inbounds.extend(exposed);

    // --- outbounds ---
    let mut outbounds = vec![
        outbound,
        obj(vec![
            ("protocol", sv("freedom")),
            ("tag", sv("direct")),
            ("streamSettings", obj(vec![("sockopt", direct_sockopt())])),
        ]),
        obj(vec![
            ("protocol", sv("blackhole")),
            ("tag", sv("block")),
            (
                "settings",
                obj(vec![("response", obj(vec![("type", sv("http"))]))]),
            ),
        ]),
    ];
    if hijack_dns {
        outbounds.push(obj(vec![("protocol", sv("dns")), ("tag", sv("dns-out"))]));
    }
    outbounds.extend(rule_nodes.outbounds.iter().cloned());
    outbounds.extend(ext_outs.outbounds.iter().cloned());
    outbounds.extend(policy_groups.outbounds.iter().cloned());

    // --- routing rules ---
    let mut rules: Vec<Value> = Vec::new();
    if hijack_dns {
        rules.push(client_dns_rule.clone());
    }
    rules.extend(build_custom_routing_rules(
        get(settings, "routingRules"),
        &rule_nodes.tag_map,
        &policy_groups.balancer_tag_by_id,
        &ext_outs.tag_map,
        ctx,
    ));
    rules.push(obj(vec![
        ("type", sv("field")),
        ("ip", arr(vec![sv("geoip:private")])),
        ("domain", arr(vec![sv("geosite:private")])),
        ("outboundTag", sv("direct")),
    ]));
    if !hijack_dns {
        rules.push(client_dns_rule);
    }
    rules.extend(build_outbound_dns_routing_rules(Some(settings)));
    if hijack_dns {
        rules.extend(build_dns_upstream_routing_rules(Some(settings)));
    }
    rules.push(obj(vec![
        ("type", sv("field")),
        ("port", num(53)),
        (
            "outboundTag",
            sv(if hijack_dns {
                dns_outbound_tag
            } else {
                "direct"
            }),
        ),
    ]));
    if use_fake_ip {
        let pools: Vec<Value> = build_fake_dns_pools()
            .into_iter()
            .filter_map(|p| get(&p, "ipPool").cloned())
            .collect();
        rules.push(obj(vec![
            ("type", sv("field")),
            ("ip", arr(pools)),
            ("outboundTag", sv("proxy")),
        ]));
    }
    rules.push(obj(vec![
        ("type", sv("field")),
        ("inboundTag", arr(dns_inbound_tags)),
        ("network", sv("tcp,udp")),
        ("outboundTag", sv("proxy")),
    ]));

    // Active policy group: every rule sending traffic to `proxy` uses the
    // balancer. The original reads `balancerTagById[activeGroupId]` without an
    // own-property guard, so Object.prototype members ("toString",
    // "constructor", "__proto__", ...) are observable when no real group with
    // that id exists. Reproduce that lookup (`undefined`/function values are
    // dropped by JSON.stringify, `__proto__` yields Object.prototype = {}).
    enum ActiveBal {
        None,
        Tag(String),
        Function,
        EmptyObject,
    }
    let active_bal: ActiveBal = {
        let raw = get(settings, "activeGroupId");
        if !truthy(raw) {
            ActiveBal::None
        } else {
            let key = js_to_string(raw.unwrap_or(&Value::Null));
            if let Some((_, tag)) = policy_groups
                .balancer_tag_by_id
                .iter()
                .find(|(id, _)| id == &key)
            {
                ActiveBal::Tag(tag.clone())
            } else {
                match key.as_str() {
                    "__proto__" => ActiveBal::EmptyObject,
                    "constructor"
                    | "toString"
                    | "toLocaleString"
                    | "valueOf"
                    | "hasOwnProperty"
                    | "isPrototypeOf"
                    | "propertyIsEnumerable"
                    | "__defineGetter__"
                    | "__defineSetter__"
                    | "__lookupGetter__"
                    | "__lookupSetter__" => ActiveBal::Function,
                    _ => ActiveBal::None,
                }
            }
        }
    };
    if !matches!(active_bal, ActiveBal::None) {
        for r in rules.iter_mut() {
            if get(r, "outboundTag").and_then(as_str) == Some("proxy") {
                remove(r, "outboundTag");
                match &active_bal {
                    ActiveBal::Tag(tag) => set(r, "balancerTag", sv(tag.clone())),
                    ActiveBal::EmptyObject => set(r, "balancerTag", obj(vec![])),
                    ActiveBal::Function | ActiveBal::None => {}
                }
            }
        }
    }

    if use_bpf && !is_true(get(settings, "enableIPv6")) {
        rules.insert(
            0,
            obj(vec![
                ("type", sv("field")),
                ("inboundTag", arr(vec![sv("tun-in")])),
                ("ip", arr(vec![sv("::/0")])),
                ("outboundTag", sv("block")),
            ]),
        );
    }

    let mut routing_entries = vec![("domainStrategy", sv(routing_domain_strategy))];
    if !policy_groups.balancers.is_empty() {
        routing_entries.push(("balancers", arr(policy_groups.balancers.clone())));
    }
    routing_entries.push(("rules", arr(rules)));

    // --- full config (key order mirrors the JS object literal) ---
    let hosts = build_dns_hosts_json(Some(settings), ctx.hosts_file.as_deref());
    let mut dns_map = Map::new();
    dns_map.insert("hosts".into(), hosts);
    dns_map.insert("servers".into(), arr(dns_servers));
    dns_map.insert(
        "queryStrategy".into(),
        sv(resolve_dns_query_strategy(Some(settings))),
    );
    if let Value::Object(engine_opts) = build_dns_engine_options(Some(settings)) {
        for (k, v) in engine_opts {
            dns_map.insert(k, v);
        }
    }
    dns_map.insert("tag".into(), sv(DNS_MODULE_TAG));

    let mut full = Map::new();
    full.insert(
        "log".into(),
        obj(vec![(
            "loglevel",
            sv(or_str(get(settings, "loglevel"), "none")),
        )]),
    );
    full.insert("dns".into(), Value::Object(dns_map));
    if use_fake_ip {
        full.insert("fakedns".into(), arr(build_fake_dns_pools()));
    }
    full.insert("inbounds".into(), arr(inbounds));
    full.insert("outbounds".into(), arr(outbounds));
    full.insert("routing".into(), obj(routing_entries));
    if let Some(obs) = policy_groups.observatory {
        full.insert("observatory".into(), obs);
    }
    if let Some(burst) = policy_groups.burst_observatory {
        full.insert("burstObservatory".into(), burst);
    }

    // WireGuard always uses the in-process stack on Android.
    if let Some(Value::Array(obs)) = full.get_mut("outbounds") {
        for o in obs.iter_mut() {
            if o.get("protocol").and_then(as_str) == Some("wireguard") && truthy(o.get("settings"))
            {
                if let Some(s) = o.get_mut("settings") {
                    if get(s, "noKernelTun").is_none() {
                        set(s, "noKernelTun", Value::Bool(true));
                    }
                }
            }
        }
    }

    to_pretty(&Value::Object(full))
}

/// Convenience wrapper with an empty [`ConvertContext`].
pub fn convert_uri(uri: &str, optional_settings: Option<&Value>, is_nonroot: bool) -> String {
    convert_uri_to_xray_json(
        uri,
        optional_settings,
        is_nonroot,
        &ConvertContext::default(),
    )
}
