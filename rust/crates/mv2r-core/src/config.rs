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
    is_local_dns_entry, proxy_dns_server, resolve_dns_query_strategy, split_dns_list,
    DNS_DIRECT_LOCALDNS_TAG, DNS_MODULE_TAG, DNS_PROXY_LOCALDNS_TAG, EXPOSE_SOCKS_TAG, LEGACY_DNS,
};
use crate::hosts::build_dns_hosts_json;
use crate::routing::{build_custom_routing_rules, EXT_OUTBOUND_PREFIX, ROUTING_BUILTIN_TAGS};
use crate::util::{
    arr, as_str, assign, get, get_path, hex_encode, is_false, is_true, js_to_string, js_trim,
    normalize_uri_ipv6_host, number_value, obj, or_str, parse_int, parse_int_radix,
    parse_int_str_radix, remove, set, sv, truthy,
};
use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;

pub const NONROOT_PORT_OFFSET: i64 = 50_000;
pub const POLICY_GROUP_TYPES: [&str; 5] =
    ["random", "roundRobin", "leastPing", "leastLoad", "failover"];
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
fn index_zero(v: &Value) -> Option<&Value> {
    match v {
        Value::Array(a) => a.first(),
        Value::Object(o) => o.get("0"),
        _ => None,
    }
}

/// `_addAutoSpoof(outbound)`: when Auto Spoof SNI is on and the TLS node
/// connects to a domain that differs from its SNI, that domain becomes the
/// decoy222 spoof.
fn add_auto_spoof(outbound: &mut Value) {
    let ss = match get(outbound, "streamSettings") {
        Some(s) if truthy(Some(s)) => s.clone(),
        _ => return,
    };
    if get(&ss, "security").and_then(as_str) != Some("tls") {
        return;
    }
    let tls = match get(&ss, "tlsSettings") {
        Some(t) if truthy(Some(t)) => t,
        _ => return,
    };
    if truthy(get(tls, "spoof")) {
        return;
    }
    // decoy222 needs a plain TCP connection
    let network = match get(&ss, "network") {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    };
    static NON_TCP_NET_RE: OnceLock<Regex> = OnceLock::new();
    let net_re = NON_TCP_NET_RE.get_or_init(|| Regex::new(r"^(kcp|mkcp|quic|hysteria)$").unwrap());
    if net_re.is_match(&network) || get(outbound, "protocol").and_then(as_str) == Some("masque") {
        return;
    }
    let alpn_joined = match get(tls, "alpn").filter(|v| truthy(Some(v))) {
        None => String::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|x| {
                if x.is_null() {
                    String::new()
                } else {
                    js_to_string(x)
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Some(v) => js_to_string(v),
    };
    if alpn_joined == "h3" {
        return;
    }
    if let Some(fm) = get(&ss, "finalmask").filter(|v| truthy(Some(v))) {
        if let Some(tcp) = get(fm, "tcp").filter(|v| truthy(Some(v))) {
            let has_len = match tcp {
                Value::Array(a) => !a.is_empty(),
                Value::String(s) => !s.is_empty(),
                Value::Object(o) => o.get("length").map(|l| truthy(Some(l))).unwrap_or(false),
                _ => false,
            };
            if has_len {
                return;
            }
        }
    }
    if let Some(so) = get(&ss, "sockopt").filter(|v| truthy(Some(v))) {
        if let Some(dp) = get(so, "dialerProxy").filter(|v| truthy(Some(v))) {
            if dp.as_str() != Some("direct") {
                return;
            }
        }
    }

    let st = match get(outbound, "settings") {
        Some(s) if truthy(Some(s)) => s.clone(),
        _ => obj(vec![]),
    };
    let server = get(&st, "vnext")
        .filter(|v| truthy(Some(v)))
        .and_then(index_zero)
        .filter(|v| truthy(Some(v)))
        .or_else(|| {
            get(&st, "servers")
                .filter(|v| truthy(Some(v)))
                .and_then(index_zero)
                .filter(|v| truthy(Some(v)))
        })
        .cloned()
        .unwrap_or_else(|| st.clone());
    let addr_raw = match get(&server, "address") {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    };
    let trimmed = js_trim(&addr_raw);
    let no_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    let name = no_dot.to_lowercase();
    // a domain, not an IP address
    if !crate::convert::domain_re().is_match(&name) {
        return;
    }
    let server_name = match get(tls, "serverName") {
        Some(v) if truthy(Some(v)) => js_to_string(v).to_lowercase(),
        _ => String::new(),
    };
    if server_name.is_empty() || name == server_name {
        return;
    }

    if let Some(t) = outbound
        .get_mut("streamSettings")
        .and_then(|ss| ss.get_mut("tlsSettings"))
        .and_then(|t| t.as_object_mut())
    {
        t.insert("spoof".into(), sv(name));
        t.insert("spoofMethod".into(), sv("decoy222"));
    }
}

fn fragment_range_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9]+(-[0-9]+)?$").unwrap())
}

/// `_fragmentRanges(value, fallback)`.
fn fragment_ranges(value: Option<&Value>, fallback: &str) -> Vec<String> {
    let raw = match value {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    };
    let list: Vec<String> = raw
        .split(',')
        .map(|v| js_trim(v).to_string())
        .filter(|v| fragment_range_re().is_match(v))
        .collect();
    if list.is_empty() {
        vec![fallback.to_string()]
    } else {
        list
    }
}

/// `_addFragmentMask(streamSettings, settings)`: the global Fragment setting as
/// a finalmask TCP layer (xray-core no longer reads `sockopt.fragment`).
fn add_fragment_mask(stream_settings: &mut Value, settings: &Value) {
    let tcp = get(stream_settings, "finalmask")
        .filter(|v| truthy(Some(v)))
        .and_then(|fm| get(fm, "tcp"))
        .filter(|v| truthy(Some(v)));
    if let Some(Value::Array(items)) = tcp {
        // the node's own fragment mask wins
        if items
            .iter()
            .any(|m| truthy(Some(m)) && get(m, "type").and_then(as_str) == Some("fragment"))
        {
            return;
        }
    }
    // decoy222 writes on the bare TCP connection itself
    let sec = match get(stream_settings, "tlsSettings").filter(|v| truthy(Some(v))) {
        Some(v) => v.clone(),
        None => match get(stream_settings, "realitySettings").filter(|v| truthy(Some(v))) {
            Some(v) => v.clone(),
            None => obj(vec![]),
        },
    };
    if truthy(get(&sec, "spoof")) && get(&sec, "spoofMethod").and_then(as_str) == Some("decoy222") {
        return;
    }

    let mut lengths = fragment_ranges(get(settings, "fragment_length"), "50-100");
    // xray-core refuses to start when the last length can be 0
    let last_zero = lengths
        .last()
        .map(|s| parse_int_str_radix(s, 10) == Some(0.0))
        .unwrap_or(false);
    if last_zero {
        lengths.push("50-100".to_string());
    }
    let max_split = match get(settings, "fragment_maxsplit") {
        Some(v) if truthy(Some(v)) => js_trim(&js_to_string(v)).to_string(),
        _ => String::new(),
    };
    let packets = get(settings, "fragment_packets")
        .filter(|v| truthy(Some(v)))
        .cloned()
        .unwrap_or_else(|| sv("tlshello"));
    let delays = fragment_ranges(get(settings, "fragment_interval"), "10-20");
    let mut fsettings = obj(vec![
        ("packets", packets),
        (
            "lengths",
            arr(lengths.into_iter().map(|s| sv(&s)).collect()),
        ),
        ("delays", arr(delays.into_iter().map(|s| sv(&s)).collect())),
    ]);
    if fragment_range_re().is_match(&max_split) {
        set(&mut fsettings, "maxSplit", sv(max_split));
    }
    let mask = obj(vec![(
        "tcp",
        arr(vec![obj(vec![
            ("type", sv("fragment")),
            ("settings", fsettings),
        ])]),
    )]);
    merge_final_mask(stream_settings, Some(&mask));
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
        ("fragment_maxsplit", sv("")),
        ("auto_spoof_sni", Value::Bool(false)),
        ("tcpFastOpen", Value::Bool(false)),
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
    rules: Vec<Value>,
    observatory: Option<Value>,
    burst_observatory: Option<Value>,
}

/// `_buildPolicyGroupOutbounds(settings)`.
fn build_policy_group_outbounds(settings: &Value, ctx: &ConvertContext) -> PolicyGroupResult {
    let mut result = PolicyGroupResult {
        outbounds: Vec::new(),
        balancers: Vec::new(),
        balancer_tag_by_id: Vec::new(),
        rules: Vec::new(),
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
    // Xray has a single observer feature: every group shares one.
    let mut subjects: Vec<Value> = Vec::new();
    let mut has_load = false;
    let mut has_failover = false;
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
        let failover = matches!(get(g, "type"), Some(Value::String(s)) if s == "failover");
        let mut member_tags: Vec<String> = Vec::new();
        let mut count = 0usize;
        for uri in uris {
            let raw_uri = if uri.is_null() {
                String::new()
            } else {
                js_to_string(uri)
            };
            // failover selects one member per balancer; the trailing dash stops "-1" matching "-10"
            let tag = if failover {
                format!("{}{}-", prefix, count)
            } else {
                format!("{}{}", prefix, count)
            };
            let hop_tag = format!("pghop-{}-{}", id, count);
            if let Some(outs) = node_uri_to_tagged_outbounds(&raw_uri, &tag, &hop_tag, &inner, ctx)
            {
                member_tags.push(tag);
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
        // Assigning "__proto__" on the plain balancerTagById object does not
        // create an own key in JS, so it never resolves as a balancer id.
        if id != "__proto__" {
            result.balancer_tag_by_id.push((id.clone(), tag.clone()));
        }
        subjects.push(sv(&prefix));
        if gtype == "leastLoad" {
            has_load = true;
        }
        if !failover {
            result.balancers.push(obj(vec![
                ("tag", sv(tag)),
                ("selector", arr(vec![sv(prefix)])),
                ("fallbackTag", sv("proxy")),
                ("strategy", obj(vec![("type", sv(gtype))])),
            ]));
            continue;
        }
        // failover: one balancer per member. A dead member falls back to a
        // loopback outbound that re-enters routing and hits the next balancer.
        has_failover = true;
        let last_idx = member_tags.len().saturating_sub(1);
        for (i, member_tag) in member_tags.iter().enumerate() {
            let last = i == last_idx;
            let hop = format!("pgl-{}-{}", id, i + 1);
            let bal_tag = if i == 0 {
                tag.clone()
            } else {
                format!("{}-f{}", tag, i)
            };
            result.balancers.push(obj(vec![
                ("tag", sv(bal_tag.clone())),
                ("selector", arr(vec![sv(member_tag.clone())])),
                (
                    "fallbackTag",
                    sv(if last {
                        "proxy".to_string()
                    } else {
                        hop.clone()
                    }),
                ),
                ("strategy", obj(vec![("type", sv("random"))])),
            ]));
            if last {
                continue;
            }
            result.outbounds.push(obj(vec![
                ("protocol", sv("loopback")),
                ("tag", sv(hop.clone())),
                (
                    "settings",
                    obj(vec![("inboundTag", sv(format!("{}-in", hop)))]),
                ),
            ]));
            result.rules.push(obj(vec![
                ("type", sv("field")),
                ("inboundTag", arr(vec![sv(format!("{}-in", hop))])),
                ("balancerTag", sv(format!("{}-f{}", tag, i + 1))),
            ]));
        }
    }
    if subjects.is_empty() {
        return result;
    }
    // random / roundRobin also need an observer because they have a fallbackTag.
    if has_load {
        result.burst_observatory = Some(obj(vec![
            ("subjectSelector", arr(subjects)),
            (
                "pingConfig",
                obj(vec![
                    ("destination", sv(POLICY_PROBE_URL)),
                    ("connectivity", sv("")),
                    ("interval", sv(if has_failover { "10s" } else { "5m" })),
                    ("sampling", num(if has_failover { 3 } else { 10 })),
                    ("timeout", sv("5s")),
                ]),
            ),
        ]));
    } else {
        result.observatory = Some(obj(vec![
            ("subjectSelector", arr(subjects)),
            ("probeUrl", sv(POLICY_PROBE_URL)),
            ("probeInterval", sv(if has_failover { "10s" } else { "1m" })),
            ("enableConcurrency", Value::Bool(true)),
        ]));
    }
    result
}

fn sniffing_json(_settings: &Value, dest_override: &[&str], sniff_enabled: bool) -> Value {
    let mut sn = Map::new();
    sn.insert("enabled".into(), Value::Bool(sniff_enabled));
    sn.insert(
        "destOverride".into(),
        arr(dest_override.iter().map(|s| sv(*s)).collect()),
    );
    if let Some(route_only) = get(_settings, "routeOnly") {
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

    let network = get_path(&outbound, &["streamSettings", "network"])
        .and_then(as_str)
        .unwrap_or("")
        .to_string();
    let protocol = outbound
        .get("protocol")
        .and_then(as_str)
        .unwrap_or("")
        .to_string();
    // Multiplex lives in "settings" and exists for VLESS and VMess only (Xray
    // ignores the old outbound-level "mux"). XDRIVE needs no entry here: Xray
    // turns multiplex on for it by itself.
    if truthy(get(settings, "mux"))
        && !is_direct_only
        && (protocol == "vless" || protocol == "vmess")
        && network != "xdrive"
    {
        let flow = get_path(&outbound, &["settings", "flow"])
            .map(js_to_string)
            .unwrap_or_default();
        let n = match parse_int(get(settings, "mux_connections")) {
            Some(n) if n > 0.0 => number_value(n),
            _ => num(8),
        };
        let multiplex = if flow.starts_with("xtls-rprx-vision") {
            obj(vec![
                ("xudpMaxInnerConns", n),
                (
                    "xudpProxyUDP443",
                    sv(if flow.ends_with("-udp443") {
                        "allow"
                    } else {
                        "reject"
                    }),
                ),
            ])
        } else {
            obj(vec![
                ("maxInnerConns", n),
                ("xudpProxyUDP443", sv("reject")),
            ])
        };
        let mut so = outbound
            .get("settings")
            .cloned()
            .unwrap_or_else(|| obj(vec![]));
        set(&mut so, "multiplex", multiplex);
        set(&mut outbound, "settings", so);
    }

    // before Fragment and TCP Fast Open, which step aside for decoy222
    if truthy(get(settings, "auto_spoof_sni")) && !is_direct_only {
        add_auto_spoof(&mut outbound);
    }

    if truthy(get(settings, "fragment"))
        && !is_direct_only
        && outbound
            .get("streamSettings")
            .map(|v| truthy(Some(v)))
            .unwrap_or(false)
    {
        let mut ss = outbound
            .get("streamSettings")
            .cloned()
            .unwrap_or_else(|| obj(vec![]));
        add_fragment_mask(&mut ss, settings);
        set(&mut outbound, "streamSettings", ss);
    }

    // TCP Fast Open: streamSettings.sockopt.tcpFastOpen = true on every proxy
    // outbound (not on `direct`)
    let tls_opts = get_path(&outbound, &["streamSettings", "tlsSettings"])
        .filter(|v| truthy(Some(v)))
        .cloned()
        .unwrap_or(Value::Null);
    if truthy(get(settings, "tcpFastOpen"))
        && !is_direct_only
        && get(&tls_opts, "spoofMethod").and_then(as_str) != Some("decoy222")
    {
        ensure_stream_sockopt(&mut outbound);
        if let Some(so) = outbound
            .get_mut("streamSettings")
            .and_then(|ss| ss.get_mut("sockopt"))
        {
            set(so, "tcpFastOpen", Value::Bool(true));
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
    // With sniffing switched off, Fake DNS still needs the sniffer: keep it on for "fakedns" only.
    let sniff_setting = truthy(get(settings, "sniffing"));
    let sniff_enabled = sniff_setting || use_fake_ip;
    let sniff_dest: &[&str] = if !use_fake_ip {
        &["http", "tls", "quic"]
    } else if sniff_setting {
        &["http", "tls", "quic", "fakedns"]
    } else {
        &["fakedns"]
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
            let lookups: Vec<Option<Value>> = direct_domains
                .iter()
                .map(|d| crate::dns::dns_domain_expect_ip(d))
                .collect();
            let expect_ips: Option<Vec<Value>> = if lookups.iter().all(|x| x.is_some()) {
                Some(lookups.into_iter().flatten().collect())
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
                entry.insert("purpose".into(), arr(vec![sv("hijack"), sv("routing")]));
                dns_servers.push(Value::Object(entry));
            }
        }
        let proxy_dns_list = split_dns_list(get(settings, "foreignDns"));
        for addr in &proxy_dns_list {
            dns_servers.push(proxy_dns_server(
                addr,
                is_local_dns_entry(addr).then_some(DNS_PROXY_LOCALDNS_TAG),
            ));
        }
        if proxy_dns_list.is_empty() {
            dns_servers.push(proxy_dns_server("1.1.1.1", None));
        }
    } else {
        for s in LEGACY_DNS {
            dns_servers.push(proxy_dns_server(s, None));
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
    let use_tproxy = !is_nonroot && get(settings, "rootEngine").and_then(as_str) == Some("tproxy");

    // --- inbounds ---
    let sniff = sniffing_json(settings, sniff_dest, sniff_enabled);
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
    } else if use_tproxy {
        obj(vec![
            ("tag", sv("tun-in")),
            ("port", num(810)),
            ("protocol", sv("dokodemo-door")),
            (
                "settings",
                obj(vec![
                    ("network", sv("tcp,udp")),
                    ("followRedirect", Value::Bool(true)),
                ]),
            ),
            ("sniffing", sniff.clone()),
            (
                "streamSettings",
                obj(vec![("sockopt", obj(vec![("tproxy", sv("tproxy"))]))]),
            ),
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
            ("protocol", sv("freedom")),
            ("tag", sv("block")),
            (
                "settings",
                obj(vec![(
                    "firewall",
                    arr(vec![obj(vec![
                        ("action", sv("block")),
                        ("delay", num(0)),
                        ("logLevel", sv("none")),
                        ("reply", obj(vec![("type", sv("http"))])),
                    ])]),
                )]),
            ),
        ]),
        obj(vec![
            ("protocol", sv("freedom")),
            ("tag", sv("drop")),
            (
                "settings",
                obj(vec![(
                    "firewall",
                    // silent drop: delay 0, no log, no reply (block answers with HTTP 403; drop sends nothing back)
                    arr(vec![obj(vec![
                        ("action", sv("block")),
                        ("delay", num(0)),
                        ("logLevel", sv("none")),
                    ])]),
                )]),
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

    // Failover hops go first so that no other rule (e.g. port 53) catches the
    // re-dispatched traffic.
    if !policy_groups.rules.is_empty() {
        let pg_rules = policy_groups.rules.clone();
        let tail = std::mem::take(&mut rules);
        rules = pg_rules;
        rules.extend(tail);
    }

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
                ("outboundTag", sv("drop")),
            ]),
        );
    } else if use_tproxy && !is_true(get(settings, "enableIPv6")) {
        let blk6 = obj(vec![
            ("type", sv("field")),
            ("inboundTag", arr(vec![sv("tun-in")])),
            ("ip", arr(vec![sv("::/0")])),
            ("outboundTag", sv("drop")),
        ]);
        if hijack_dns && !rules.is_empty() {
            rules.insert(1, blk6);
        } else {
            rules.insert(0, blk6);
        }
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
