//! Parity tests against the original JavaScript generator.
//!
//! `tests/fixtures/oracle.json` is written by `node rust/tools/helper-oracle.mjs`
//! from the reference `helper.js` + `vars.js` (v7.1.6). Every fixture is an
//! input/output pair captured from the original; a failure here is a port bug
//! unless the test says the difference is cross-engine noise.

use mv2r_core::chain::{
    build_chain_uri, is_plain_trojan_uri, is_plain_vless_uri, parse_chain_hops,
};
use mv2r_core::config::convert_chain_hops_to_xray_json;
use mv2r_core::context::ConvertContext;
use mv2r_core::convert::{
    extract_final_mask_from_uri, merge_final_mask, spoof_fields, spoof_ttl_value,
};
use mv2r_core::dns::{
    apply_dns_preset, build_dns_engine_options, build_dns_upstream_routing_rules,
    build_exposed_socks_inbounds, build_outbound_dns_routing_rules, build_outbound_dns_servers,
    dns_server_route_target, resolve_dns_query_strategy, split_dns_list, DnsRouteTarget,
};
use mv2r_core::hosts::{
    build_dns_hosts, is_usable_hosts_ip, is_usable_hosts_key, merge_dns_hosts, normalize_host_key,
    normalize_host_value, parse_custom_hosts, parse_hosts_entries, parse_standard_hosts_data_line,
    parse_standard_hosts_file, serialize_hosts_file, HostValue,
};
use mv2r_core::routing::{build_custom_routing_rules, resolve_process_uids};
use mv2r_core::uri::convert_outbound_to_uri;
use mv2r_core::util::{
    bracket_ipv6, decode_base64, is_ip_addr, is_ipv4_addr, is_ipv6_addr, normalize_uri_ipv6_host,
    try_decode_base64, unwrap_ipv6,
};
use mv2r_core::{convert_uri_to_xray_json, ConvertContext as Ctx};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

fn load_oracle() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/oracle.json");
    let text =
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {}", path.display(), e));
    serde_json::from_str(&text).expect("oracle.json is valid JSON")
}

fn host_value_json(v: &HostValue) -> Value {
    v.to_json()
}

fn parse_custom_hosts_json(input: Option<&Value>) -> Value {
    let parsed = parse_custom_hosts(input);
    let mut hosts = Map::new();
    for (k, v) in &parsed.hosts {
        hosts.insert(
            k.clone(),
            match v {
                Some(hv) => host_value_json(hv),
                None => Value::Null,
            },
        );
    }
    json!({ "hosts": Value::Object(hosts), "errors": parsed.errors })
}

fn hosts_map_json(map: &mv2r_core::hosts::HostsMap) -> Value {
    let mut out = Map::new();
    for (k, v) in map {
        out.insert(k.clone(), v.to_json());
    }
    Value::Object(out)
}

fn ctx_for_convert(opts: &Value) -> ConvertContext {
    let mut ctx = ConvertContext::new();
    ctx.hosts_file = opts
        .get("hostsFileText")
        .and_then(Value::as_str)
        .map(|s| s.to_string());
    if let Some(pkgs) = opts.get("packages").and_then(Value::as_array) {
        for p in pkgs {
            if let (Some(name), Some(uid)) = (
                p.get("packageName").and_then(Value::as_str),
                p.get("uid").and_then(Value::as_i64),
            ) {
                ctx.packages.push((name.to_string(), uid));
            }
        }
    }
    if let Some(cache) = opts.get("userUidCache").and_then(Value::as_object) {
        for (k, v) in cache {
            if let Some(uid) = v.as_i64() {
                ctx.user_uid_cache.insert(k.clone(), uid);
            }
        }
    }
    ctx.is_pc = opts.get("isPc").and_then(Value::as_bool).unwrap_or(false);
    if let Some(socks) = opts.get("socks").and_then(Value::as_array) {
        ctx.socks_addr = socks.first().and_then(Value::as_str).map(|s| s.to_string());
        ctx.socks_port = socks.get(1).and_then(Value::as_u64).map(|p| p as u16);
    }
    ctx
}

fn run_helper(name: &str, args: &Value) -> Value {
    let a = args.as_array().cloned().unwrap_or_default();
    let arg = |i: usize| a.get(i).cloned().unwrap_or(Value::Null);
    let arg_opt = |i: usize| -> Option<&Value> {
        let v = a.get(i)?;
        if v.get("__undefined").is_some() {
            None
        } else {
            Some(v)
        }
    };
    match name {
        "normalizeUriIPv6Host" => json!(normalize_uri_ipv6_host(arg(0).as_str().unwrap_or(""))),
        "parseCustomHosts" => parse_custom_hosts_json(arg_opt(0)),
        "normalizeHostKey" => json!(normalize_host_key(arg(0).as_str().unwrap_or(""))),
        "normalizeHostValue" => match normalize_host_value(arg_opt(0)) {
            Some(v) => host_value_json(&v),
            None => Value::Null,
        },
        "isUsableHostsKey" => json!(is_usable_hosts_key(arg(0).as_str().unwrap_or(""))),
        "isUsableHostsIp" => json!(is_usable_hosts_ip(arg(0).as_str().unwrap_or(""))),
        "parseStandardHostsFile" => {
            hosts_map_json(&parse_standard_hosts_file(arg(0).as_str().unwrap_or("")))
        }
        "parseStandardHostsDataLine" => {
            match parse_standard_hosts_data_line(arg(0).as_str().unwrap_or("")) {
                Some(d) => json!({ "ip": d.ip, "hostnames": d.hostnames }),
                None => Value::Null,
            }
        }
        "parseHostsEntries" => {
            let entries = parse_hosts_entries(arg(0).as_str().unwrap_or(""));
            Value::Array(
                entries
                    .into_iter()
                    .map(|(domain, ips)| json!({ "domain": domain, "ips": ips }))
                    .collect(),
            )
        }
        "serializeHostsFile" => {
            let mut entries: Vec<(String, Vec<String>)> = Vec::new();
            if let Some(arr) = arg(0).as_array() {
                for e in arr {
                    let domain = e
                        .get("domain")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let ips = e
                        .get("ips")
                        .and_then(Value::as_array)
                        .map(|v| {
                            v.iter()
                                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                .collect()
                        })
                        .unwrap_or_default();
                    entries.push((domain, ips));
                }
            }
            json!(serialize_hosts_file(&entries))
        }
        "buildDnsHosts" => {
            let obj = &arg(0);
            hosts_map_json(&build_dns_hosts(obj.get("settings"), None))
        }
        "mergeDnsHosts" => {
            let base_v = arg(0);
            let custom_v = arg(1);
            let base: Vec<(String, HostValue)> = base_v
                .as_object()
                .map(|o| {
                    o.iter()
                        .filter_map(|(k, v)| {
                            normalize_host_value(Some(v)).map(|hv| (k.clone(), hv))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mut custom = mv2r_core::hosts::CustomHosts::new();
            if let Some(o) = custom_v.as_object() {
                for (k, v) in o {
                    custom.insert(k.clone(), normalize_host_value(Some(v)));
                }
            }
            hosts_map_json(&merge_dns_hosts(&base, &custom))
        }
        "parseChainHops" => json!(parse_chain_hops(arg(0).as_str().unwrap_or(""))),
        "buildChainUri" => {
            let hops: Vec<String> = arg(0)
                .as_array()
                .map(|v| {
                    v.iter()
                        .map(|x| x.as_str().unwrap_or("").to_string())
                        .collect()
                })
                .unwrap_or_default();
            json!(build_chain_uri(&hops))
        }
        "isPlainVlessUri" => json!(is_plain_vless_uri(arg(0).as_str().unwrap_or(""))),
        "isPlainTrojanUri" => json!(is_plain_trojan_uri(arg(0).as_str().unwrap_or(""))),
        "_extractFinalMaskFromUri" => {
            extract_final_mask_from_uri(arg(0).as_str().unwrap_or("")).unwrap_or(Value::Null)
        }
        "_mergeFinalMask" => {
            let obj = arg(0);
            let mut ss = obj.get("ss").cloned().unwrap_or_else(|| json!({}));
            merge_final_mask(&mut ss, obj.get("userMask"));
            ss
        }
        "resolveDnsQueryStrategy" => json!(resolve_dns_query_strategy(arg_opt(0))),
        "applyDnsPreset" => apply_dns_preset(&arg(0)),
        "_spoofTtlValue" => {
            let v = spoof_ttl_value(Some(&arg(0)), Some(&arg(1)));
            mv2r_core::util::number_value(v)
        }
        "_spoofFields" => {
            let entries = spoof_fields(Some(&arg(0)), Some(&arg(1)), Some(&arg(2)), Some(&arg(3)));
            let mut map = Map::new();
            for (k, v) in entries {
                map.insert(k.to_string(), v);
            }
            Value::Object(map)
        }
        "buildDnsEngineOptions" => build_dns_engine_options(arg_opt(0)),
        "_dnsServerRouteTarget" => match dns_server_route_target(arg(0).as_str().unwrap_or("")) {
            Some(DnsRouteTarget::Ip(ip)) => json!({ "ip": ip }),
            Some(DnsRouteTarget::Domain(d)) => json!({ "domain": d }),
            None => Value::Null,
        },
        "_buildOutboundDnsServers" => Value::Array(build_outbound_dns_servers(arg_opt(0))),
        "_buildOutboundDnsRoutingRules" => {
            Value::Array(build_outbound_dns_routing_rules(arg_opt(0)))
        }
        "_buildDnsUpstreamRoutingRules" => {
            Value::Array(build_dns_upstream_routing_rules(arg_opt(0)))
        }
        "buildExposedSocksInbounds" => {
            let obj = arg(0);
            Value::Array(build_exposed_socks_inbounds(
                obj.get("settings"),
                json!({ "enabled": true, "destOverride": ["http"], "routeOnly": false }),
            ))
        }
        "_resolveProcessUids" => {
            let tokens: Vec<String> = arg(0)
                .as_array()
                .map(|v| {
                    v.iter()
                        .map(|x| x.as_str().unwrap_or("").to_string())
                        .collect()
                })
                .unwrap_or_default();
            let mut ctx = ConvertContext::new();
            if name_pc(&a) {
                ctx.is_pc = true;
            } else {
                ctx.packages = vec![("com.a".to_string(), 10123), ("com.b".to_string(), 10234)];
                ctx.user_uid_cache.insert("com.c@10".to_string(), 1010345);
            }
            json!(resolve_process_uids(&tokens, &ctx))
        }
        "_buildCustomRoutingRules" => {
            let obj = arg(0);
            let mut ctx = ConvertContext::new();
            ctx.packages = vec![("com.a".to_string(), 10123)];
            let map_to_vec = |v: Option<&Value>| -> Vec<(String, String)> {
                v.and_then(Value::as_object)
                    .map(|o| {
                        o.iter()
                            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let rules = build_custom_routing_rules(
                obj.get("routingRules"),
                &map_to_vec(obj.get("nodeTagByRemark")),
                &map_to_vec(obj.get("balancerTagById")),
                &map_to_vec(obj.get("extTagByName")),
                &ctx,
            );
            Value::Array(rules)
        }
        "decodeBase64" => match decode_base64(arg(0).as_str().unwrap_or("")) {
            Ok(s) => json!(s),
            Err(_) => json!({ "__error": true }),
        },
        "tryDecodeBase64" => match try_decode_base64(arg(0).as_str().unwrap_or("")) {
            Some(s) => json!(s),
            None => Value::Null,
        },
        "splitDnsList" => json!(split_dns_list(Some(&arg(0)))),
        "isIpv4Addr" => json!(is_ipv4_addr(arg(0).as_str().unwrap_or(""))),
        "isIpv6Addr" => json!(is_ipv6_addr(arg(0).as_str().unwrap_or(""))),
        "isIpAddr" => json!(is_ip_addr(arg(0).as_str().unwrap_or(""))),
        "unwrapIPv6" => json!(unwrap_ipv6(arg(0).as_str().unwrap_or(""))),
        "bracketIPv6" => json!(bracket_ipv6(arg(0).as_str().unwrap_or(""))),
        other => panic!("oracle helper `{}` is not wired in the Rust test", other),
    }
}

fn name_pc(_a: &[Value]) -> bool {
    // Set by the caller through the fixture id; see run_helper_with_id.
    false
}

fn run_helper_with_id(id: &str, name: &str, args: &Value) -> Value {
    if name == "_resolveProcessUids" {
        let tokens: Vec<String> = args
            .as_array()
            .and_then(|a| a.first())
            .and_then(Value::as_array)
            .map(|v| {
                v.iter()
                    .map(|x| x.as_str().unwrap_or("").to_string())
                    .collect()
            })
            .unwrap_or_default();
        let mut ctx = ConvertContext::new();
        if id == "_resolveProcessUids/pc" {
            ctx.is_pc = true;
        } else if id.starts_with("_resolveProcessUids/special/") {
            ctx.packages = vec![
                ("com.a".to_string(), 10123),
                ("com.dup".to_string(), 1),
                ("com.dup".to_string(), 2),
                ("__proto__".to_string(), 123),
            ];
            ctx.user_uid_cache.insert("com.c@10".to_string(), 1010345);
        } else {
            ctx.packages = vec![("com.a".to_string(), 10123), ("com.b".to_string(), 10234)];
            ctx.user_uid_cache.insert("com.c@10".to_string(), 1010345);
        }
        return json!(resolve_process_uids(&tokens, &ctx));
    }
    run_helper(name, args)
}

#[test]
fn helper_functions_match_oracle() {
    let oracle = load_oracle();
    let helpers = oracle["fixtures"]["helpers"]
        .as_array()
        .expect("helpers array");
    let mut failures: Vec<String> = Vec::new();
    for case in helpers {
        let id = case["id"].as_str().unwrap_or("");
        let name = case["fn"].as_str().unwrap_or("");
        let args = &case["args"];
        let expected = &case["expected"];
        let actual = run_helper_with_id(id, name, args);
        // Cross-engine JSON.parse error wording is not a stable contract (Node/V8/Chrome
        // each phrase it differently); compare the "JSON: " prefix and the hosts object only.
        let ok = if name == "parseCustomHosts" {
            match (actual.get("hosts"), expected.get("hosts")) {
                (Some(ah), Some(eh)) if ah == eh => {
                    let ae = actual
                        .get("errors")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    let ee = expected
                        .get("errors")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    ae.len() == ee.len()
                        && ae.iter().zip(ee.iter()).all(|(x, y)| {
                            x == y
                                || (x.as_str().unwrap_or("").starts_with("JSON: ")
                                    && y.as_str().unwrap_or("").starts_with("JSON: "))
                        })
                }
                _ => false,
            }
        } else {
            actual == *expected
        };
        if !ok {
            failures.push(format!(
                "{id}: expected {}, got {}",
                truncate(&expected.to_string()),
                truncate(&actual.to_string())
            ));
        }
    }
    if !failures.is_empty() {
        panic!(
            "{} of {} helper fixtures differ:\n{}",
            failures.len(),
            helpers.len(),
            failures
                .iter()
                .take(25)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    assert!(
        helpers.len() > 200,
        "oracle corpus unexpectedly small: {}",
        helpers.len()
    );
}

fn truncate(s: &str) -> String {
    if s.chars().count() > 400 {
        format!("{}…", s.chars().take(400).collect::<String>())
    } else {
        s.to_string()
    }
}

/// Shows the first differing line of two (possibly multi-line) strings with
/// a little context, so failures in large JSON documents are readable.
fn first_diff(expected: &str, actual: &str) -> String {
    let e: Vec<&str> = expected.lines().collect();
    let a: Vec<&str> = actual.lines().collect();
    let mut idx = None;
    for i in 0..e.len().max(a.len()) {
        if e.get(i) != a.get(i) {
            idx = Some(i);
            break;
        }
    }
    let Some(i) = idx else {
        return "strings differ only in line endings".to_string();
    };
    let from = i.saturating_sub(2);
    let mut out = String::new();
    for j in from..=(i + 2).min(e.len().max(a.len()).saturating_sub(1)) {
        let ev = e.get(j).copied().unwrap_or("<missing>");
        let av = a.get(j).copied().unwrap_or("<missing>");
        if j == i {
            out.push_str(&format!(
                "  line {} expected: {}\n  line {} actual:   {}\n",
                j + 1,
                trim_long(ev),
                j + 1,
                trim_long(av)
            ));
        }
    }
    out
}

fn trim_long(s: &str) -> String {
    if s.chars().count() > 220 {
        format!("{}…", s.chars().take(220).collect::<String>())
    } else {
        s.to_string()
    }
}

#[test]
fn profile_functions_match_oracle() {
    use mv2r_core::profiles::{
        build_node_key, cyrb53, extract_uris_from_text, hash_node_id, is_group_node,
        parse_proxy_uri, parse_sub_userinfo,
    };
    let oracle = load_oracle();
    let cases = oracle["fixtures"]["profiles"]
        .as_array()
        .expect("profiles array");
    let mut failures: Vec<String> = Vec::new();
    for case in cases {
        let id = case["id"].as_str().unwrap_or("");
        let fn_name = case["fn"].as_str().unwrap_or("");
        let arg = &case["args"][0];
        let expected = &case["expected"];
        let actual: Value = match fn_name {
            "parseProxyUri" => parse_proxy_uri(arg.as_str().unwrap_or("")).unwrap_or(Value::Null),
            "extractUrisFromText" => json!(extract_uris_from_text(arg.as_str().unwrap_or(""))),
            "parseSubUserinfo" => match parse_sub_userinfo(Some(arg)) {
                Some(u) => u.to_json(),
                None => Value::Null,
            },
            "buildNodeKey" => json!(build_node_key(arg)),
            "_cyrb53" => mv2r_core::util::number_value(cyrb53(arg.as_str().unwrap_or(""))),
            "_hashNodeId" => {
                let taken: Vec<String> = arg["taken"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                json!(hash_node_id(&arg["node"], &taken))
            }
            "_isGroupNode" => json!(is_group_node(arg)),
            other => panic!("oracle profile fn `{}` is not wired", other),
        };
        if actual != *expected {
            failures.push(format!(
                "{id}: expected {}, got {}",
                truncate(&expected.to_string()),
                truncate(&actual.to_string())
            ));
        }
    }
    if !failures.is_empty() {
        panic!(
            "{} of {} profile fixtures differ:\n{}",
            failures.len(),
            cases.len(),
            failures
                .iter()
                .take(30)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    assert!(cases.len() > 50);
}

#[test]
fn convert_uri_matches_oracle() {
    let oracle = load_oracle();
    let cases = oracle["fixtures"]["convert"]
        .as_array()
        .expect("convert array");
    let mut failures: Vec<String> = Vec::new();
    for case in cases {
        let id = case["id"].as_str().unwrap_or("");
        let uri = case["uri"].as_str().unwrap_or("");
        let settings = if case["settings"].is_null() {
            None
        } else {
            case.get("settings")
        };
        let is_nonroot = case["isNonRoot"].as_bool().unwrap_or(false);
        let ctx = ctx_for_convert(&case["opts"]);
        let actual = convert_uri_to_xray_json(uri, settings, is_nonroot, &ctx);
        let expected = case["expected"].as_str().unwrap_or("");
        if actual != expected {
            failures.push(format!("### {id}\n{}", first_diff(expected, &actual)));
        }
    }
    if !failures.is_empty() {
        panic!(
            "{} of {} convert fixtures differ:\n{}",
            failures.len(),
            cases.len(),
            failures
                .iter()
                .take(6)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n\n")
        );
    }
}

#[test]
fn convert_chain_matches_oracle() {
    let oracle = load_oracle();
    let cases = oracle["fixtures"]["convertChain"]
        .as_array()
        .expect("convertChain array");
    let mut failures: Vec<String> = Vec::new();
    for case in cases {
        let id = case["id"].as_str().unwrap_or("");
        let hops: Vec<String> = case["hops"]
            .as_array()
            .map(|v| {
                v.iter()
                    .map(|x| x.as_str().unwrap_or("").to_string())
                    .collect()
            })
            .unwrap_or_default();
        let settings = if case["settings"].is_null() {
            None
        } else {
            case.get("settings")
        };
        let is_nonroot = case["isNonRoot"].as_bool().unwrap_or(false);
        let ctx = ctx_for_convert(&case["opts"]);
        let actual = if case["fn"].as_str() == Some("convert_chain_uris_to_xray_json") {
            mv2r_core::convert_chain_uris_to_xray_json(
                hops.first().map(|s| s.as_str()).unwrap_or(""),
                hops.get(1).map(|s| s.as_str()).unwrap_or(""),
                settings,
                is_nonroot,
                &ctx,
            )
        } else {
            convert_chain_hops_to_xray_json(&hops, settings, is_nonroot, &ctx)
        };
        let expected = case["expected"].as_str().unwrap_or("");
        if actual != expected {
            failures.push(format!(
                "### {id}\n--- expected:\n{}\n--- actual:\n{}",
                truncate(expected),
                truncate(&actual)
            ));
        }
    }
    if !failures.is_empty() {
        panic!(
            "{} of {} chain fixtures differ:\n{}",
            failures.len(),
            cases.len(),
            failures
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n\n")
        );
    }
}

#[test]
fn convert_outbound_to_uri_matches_oracle() {
    let oracle = load_oracle();
    let cases = oracle["fixtures"]["reverse"]
        .as_array()
        .expect("reverse array");
    let mut failures: Vec<String> = Vec::new();
    for case in cases {
        let id = case["id"].as_str().unwrap_or("");
        let outbound = &case["outbound"];
        let expected = case["expected"].as_str().unwrap_or("");
        let actual = convert_outbound_to_uri(outbound);
        if actual != expected {
            failures.push(format!(
                "{id}:\n  expected: {}\n  actual:   {}",
                truncate(expected),
                truncate(&actual)
            ));
        }
    }
    if !failures.is_empty() {
        panic!(
            "{} of {} reverse fixtures differ:\n{}",
            failures.len(),
            cases.len(),
            failures
                .iter()
                .take(20)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}

#[test]
fn chain_conversion_shapes() {
    let ctx = Ctx::default();
    let settings = json!({ "loglevel": "none", "localDns": false });
    let hops = vec![
        "vless://11111111-2222-3333-4444-555555555555@entry.example.com:443?security=tls&type=ws&path=%2Fe#H1".to_string(),
        "trojan://pw@exit.example.com:443?security=tls#H2".to_string(),
    ];
    let out = convert_chain_hops_to_xray_json(&hops, Some(&settings), false, &ctx);
    let cfg: Value = serde_json::from_str(&out).expect("valid json");
    let outs = cfg["outbounds"].as_array().expect("outbounds");
    assert_eq!(outs[0]["tag"], "proxy");
    assert_eq!(outs[1]["tag"], "proxy-hop1");
    assert_eq!(
        outs[0]["streamSettings"]["sockopt"]["dialerProxy"],
        "proxy-hop1"
    );
    assert_eq!(
        outs[1]["streamSettings"]["sockopt"]["domainStrategy"],
        "UseIP"
    );
    assert_eq!(outs[2]["tag"], "direct");

    let too_few = convert_chain_hops_to_xray_json(&hops[..1], Some(&settings), false, &ctx);
    let err: Value = serde_json::from_str(&too_few).unwrap();
    assert_eq!(err["error"], "A proxy chain needs at least 2 hops");
}

#[test]
fn process_uid_resolution_uses_context() {
    let ctx = Ctx {
        packages: vec![("com.a".into(), 10123)],
        user_uid_cache: HashMap::from([("com.c@10".to_string(), 1010345)]),
        ..Ctx::default()
    };
    let tokens: Vec<String> = ["com.a", "10001", "com.a@10", "com.c@10", "__unknown_apps__"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(
        resolve_process_uids(&tokens, &ctx),
        vec!["10001", "10123", "1010123", "1010345", "-1"]
    );
}
