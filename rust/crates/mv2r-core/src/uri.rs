//! Reverse conversion: Xray outbound -> share URI (`convert_outbound_to_uri`
//! and `_serializeFinalMaskForUri` from helper.js).

use crate::util::{
    as_str, bracket_ipv6, btoa_js, encode_uri_component, get, js_to_string, sv, truthy,
};
use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;

/// JS template-literal conversion: missing value (`undefined`) -> "undefined".
fn s_undef(v: Option<&Value>) -> String {
    match v {
        None => "undefined".to_string(),
        Some(v) => js_to_string(v),
    }
}

/// JS `a || b` for strings with `b` as fallback when `a` is missing/falsy.
fn or_default_str(v: Option<&Value>, default: &str) -> String {
    if truthy(v) {
        js_to_string(v.unwrap_or(&Value::Null))
    } else {
        default.to_string()
    }
}

fn pct(v: Option<&Value>) -> String {
    encode_uri_component(&s_undef(v))
}

fn pct_str(s: &str) -> String {
    encode_uri_component(s)
}

/// `bracketIPv6(value)` preserving JS undefined/other types.
fn bracket_value(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) if s.contains(':') && !s.starts_with('[') => format!("[{}]", s),
        Some(other) => js_to_string(other),
        None => "undefined".to_string(),
    }
}

fn bracket_str(s: &str) -> String {
    bracket_ipv6(s)
}

/// JS `Array.prototype.join` semantics (null/undefined elements become "").
fn js_join(v: &Value, sep: &str) -> String {
    match v {
        Value::Array(items) => items
            .iter()
            .map(|x| {
                if x.is_null() {
                    String::new()
                } else {
                    js_to_string(x)
                }
            })
            .collect::<Vec<_>>()
            .join(sep),
        other => js_to_string(other),
    }
}

/// Optional-chained `.length` truthiness, e.g. `tls.alpn?.length`.
fn has_truthy_length(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        _ => false,
    }
}

fn query_builder(q: &[(String, String)]) -> String {
    q.iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{}={}", k, pct_str(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn push_q(q: &mut Vec<(String, String)>, k: &str, v: impl Into<String>) {
    q.push((k.to_string(), v.into()));
}

#[derive(Debug, Clone, Copy, Default)]
pub struct FmOpts {
    pub drop_udp_salamander: bool,
    pub drop_udp_hop: bool,
    pub drop_brutal: bool,
}

/// `_serializeFinalMaskForUri(ss, opts)`: compact JSON blob of the remaining
/// finalmask layers, or None.
pub fn serialize_final_mask_for_uri(ss: Option<&Value>, opts: Option<FmOpts>) -> Option<String> {
    let fm = ss.and_then(|s| get(s, "finalmask"))?;
    let fm_obj = fm.as_object()?;
    let mut out: Map<String, Value> = Map::new();
    for k in ["tcp", "udp"] {
        let Some(Value::Array(orig)) = fm_obj.get(k) else {
            continue;
        };
        let mut arr: Vec<Value> = orig.clone();
        if k == "udp" {
            if opts.map(|o| o.drop_udp_salamander).unwrap_or(false) {
                let mut dropped = false;
                arr.retain(|m| {
                    if !dropped
                        && truthy(Some(m))
                        && get(m, "type").and_then(as_str) == Some("salamander")
                    {
                        dropped = true;
                        return false;
                    }
                    true
                });
            }
            if opts.map(|o| o.drop_udp_hop).unwrap_or(false) {
                let mut dropped = false;
                arr.retain(|m| {
                    if !dropped
                        && truthy(Some(m))
                        && get(m, "type").and_then(as_str) == Some("udphop")
                    {
                        dropped = true;
                        return false;
                    }
                    true
                });
            }
        }
        if !arr.is_empty() {
            out.insert(k.to_string(), Value::Array(arr));
        }
    }
    if let Some(qp) = fm_obj.get("quicParams") {
        if qp.is_object() {
            let mut q = qp.as_object().cloned().unwrap_or_default();
            if opts.map(|o| o.drop_brutal).unwrap_or(false) {
                q.shift_remove("brutalUp");
                q.shift_remove("brutalDown");
                if q.get("congestion").and_then(as_str) == Some("brutal") {
                    q.shift_remove("congestion");
                }
            }
            if !q.is_empty() {
                out.insert("quicParams".to_string(), Value::Object(q));
            }
        }
    }
    for (k, v) in fm_obj {
        if k != "tcp" && k != "udp" && k != "quicParams" {
            out.insert(k.clone(), v.clone());
        }
    }
    if out.is_empty() {
        None
    } else {
        serde_json::to_string(&Value::Object(out)).ok()
    }
}

/// `_flatOutboundSettings(outbound)`: flattens Xray 26.x flat settings vs
/// legacy `vnext[0]` / `servers[0]` shapes.
pub fn flat_outbound_settings(outbound: &Value) -> Value {
    let s = match get(outbound, "settings") {
        Some(v) if truthy(Some(v)) => v.clone(),
        _ => obj_empty(),
    };
    if let Some(vnext) = get(&s, "vnext").and_then(Value::as_array) {
        if let Some(v) = vnext.first().filter(|v| truthy(Some(v))) {
            let mut out = Map::new();
            if let Some(addr) = get(v, "address") {
                out.insert("address".into(), addr.clone());
            }
            if let Some(port) = get(v, "port") {
                out.insert("port".into(), port.clone());
            }
            if let Some(u) = get(v, "users")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .filter(|u| truthy(Some(u)))
                .and_then(Value::as_object)
            {
                for (k, val) in u {
                    out.insert(k.clone(), val.clone());
                }
            }
            return Value::Object(out);
        }
    }
    if let Some(servers) = get(&s, "servers").and_then(Value::as_array) {
        if let Some(srv) = servers.first().filter(|v| truthy(Some(v))) {
            return srv.clone();
        }
    }
    s
}

fn obj_empty() -> Value {
    Value::Object(Map::new())
}

fn setting_obj(ss: &Value, key: &str) -> Value {
    match get(ss, key) {
        Some(v) if truthy(Some(v)) => v.clone(),
        _ => obj_empty(),
    }
}

/// `convert_outbound_to_uri(outbound)`.
pub fn convert_outbound_to_uri(outbound: &Value) -> String {
    let proto = or_default_str(get(outbound, "protocol"), "").to_lowercase();
    let ss_owned = setting_obj(outbound, "streamSettings");
    let ss = &ss_owned;
    let net = or_default_str(get(ss, "network"), "tcp");
    let sec = or_default_str(get(ss, "security"), "none");

    let result: Result<String, String> = (|| {
        if proto == "vmess" {
            let vnext = flat_outbound_settings(outbound);
            let user = &vnext;
            let tls = setting_obj(ss, "tlsSettings");
            let mut obj = Map::new();
            obj.insert("v".into(), sv("2"));
            obj.insert("ps".into(), sv(""));
            if let Some(add) = get(&vnext, "address") {
                obj.insert("add".into(), add.clone());
            }
            obj.insert("port".into(), sv(s_undef(get(&vnext, "port"))));
            if let Some(id) = get(user, "id") {
                obj.insert("id".into(), id.clone());
            }
            let aid = match get(user, "alterId") {
                Some(v) if truthy(Some(v)) => js_to_string(v),
                _ => "0".to_string(),
            };
            obj.insert("aid".into(), sv(aid));
            obj.insert("net".into(), sv(net.clone()));
            obj.insert("type".into(), sv("none"));
            obj.insert("host".into(), sv(""));
            obj.insert("path".into(), sv(""));
            obj.insert("tls".into(), sv(if sec == "tls" { "tls" } else { "" }));
            obj.insert(
                "sni".into(),
                sv(or_default_str(get(&tls, "serverName"), "")),
            );
            obj.insert(
                "vcn".into(),
                sv(or_default_str(get(&tls, "verifyPeerCertByName"), "")),
            );
            obj.insert(
                "ech".into(),
                sv(or_default_str(get(&tls, "echConfigList"), "")),
            );
            let alpn = match get(&tls, "alpn") {
                Some(Value::Array(_)) => {
                    let v = get(&tls, "alpn").unwrap_or(&Value::Null);
                    js_join(v, ",")
                }
                Some(v) if truthy(Some(v)) => {
                    return Err("tls.alpn.join is not a function".to_string())
                }
                _ => String::new(),
            };
            obj.insert("alpn".into(), sv(alpn));

            match net.as_str() {
                "ws" => {
                    let ws = setting_obj(ss, "wsSettings");
                    obj.insert("path".into(), sv(or_default_str(get(&ws, "path"), "/")));
                    let host = {
                        let header_host = get(&ws, "headers").and_then(|h| get(h, "Host"));
                        if truthy(header_host) {
                            js_to_string(header_host.unwrap_or(&Value::Null))
                        } else {
                            or_default_str(get(&ws, "host"), "")
                        }
                    };
                    obj.insert("host".into(), sv(host));
                }
                "httpupgrade" => {
                    let hu = setting_obj(ss, "httpupgradeSettings");
                    obj.insert("path".into(), sv(or_default_str(get(&hu, "path"), "/")));
                    obj.insert("host".into(), sv(or_default_str(get(&hu, "host"), "")));
                }
                "xhttp" | "splithttp" => {
                    let xs = setting_obj(ss, "xhttpSettings");
                    obj.insert("path".into(), sv(or_default_str(get(&xs, "path"), "/")));
                    obj.insert("host".into(), sv(or_default_str(get(&xs, "host"), "")));
                    if let Some(mode) = get(&xs, "mode").filter(|m| truthy(Some(m))) {
                        obj.insert("mode".into(), sv(js_to_string(mode)));
                    }
                }
                "h2" | "http" => {
                    let hs = setting_obj(ss, "httpSettings");
                    obj.insert("path".into(), sv(or_default_str(get(&hs, "path"), "/")));
                    let host = match get(&hs, "host") {
                        Some(Value::Array(_)) => {
                            js_join(get(&hs, "host").unwrap_or(&Value::Null), ",")
                        }
                        other => or_default_str(other, ""),
                    };
                    obj.insert("host".into(), sv(host));
                }
                "grpc" => {
                    let gs = setting_obj(ss, "grpcSettings");
                    obj.insert(
                        "path".into(),
                        sv(or_default_str(get(&gs, "serviceName"), "")),
                    );
                    obj.insert(
                        "mode".into(),
                        sv(if truthy(get(&gs, "multiMode")) {
                            "multi"
                        } else {
                            "gun"
                        }),
                    );
                }
                "kcp" | "mkcp" => {
                    let ks = setting_obj(ss, "kcpSettings");
                    let htype = get(&ks, "header")
                        .and_then(|h| get(h, "type"))
                        .filter(|v| truthy(Some(v)))
                        .map(js_to_string)
                        .unwrap_or_else(|| "none".to_string());
                    obj.insert("type".into(), sv(htype));
                    if let Some(seed) = get(&ks, "seed").filter(|v| truthy(Some(v))) {
                        obj.insert("seed".into(), seed.clone());
                    }
                }
                "tcp" => {
                    let tcp_h = get(ss, "tcpSettings")
                        .map(|tcp| {
                            get(tcp, "header")
                                .filter(|v| truthy(Some(v)))
                                .cloned()
                                .unwrap_or_else(obj_empty)
                        })
                        .unwrap_or_else(obj_empty);
                    let htype_val = get(&tcp_h, "type");
                    let htype = if truthy(htype_val) {
                        js_to_string(htype_val.unwrap_or(&Value::Null))
                    } else {
                        "none".to_string()
                    };
                    obj.insert("type".into(), sv(htype.clone()));
                    if htype == "http" {
                        let path = get(&tcp_h, "request")
                            .and_then(|r| get(r, "path"))
                            .and_then(Value::as_array)
                            .map(|a| {
                                let joined = a
                                    .iter()
                                    .map(|x| {
                                        if x.is_null() {
                                            String::new()
                                        } else {
                                            js_to_string(x)
                                        }
                                    })
                                    .collect::<Vec<_>>()
                                    .join(",");
                                if joined.is_empty() {
                                    "/".to_string()
                                } else {
                                    joined
                                }
                            })
                            .unwrap_or_else(|| "/".to_string());
                        obj.insert("path".into(), sv(path));
                        let h_host = get(&tcp_h, "request")
                            .and_then(|r| get(r, "headers"))
                            .and_then(|h| get(h, "Host"));
                        let host = match h_host {
                            Some(Value::Array(_)) => js_join(h_host.unwrap_or(&Value::Null), ","),
                            other => or_default_str(other, ""),
                        };
                        obj.insert("host".into(), sv(host));
                    }
                }
                _ => {}
            }

            if let Some(fm_str) = serialize_final_mask_for_uri(Some(ss), None) {
                if let Ok(v) = serde_json::from_str::<Value>(&fm_str) {
                    obj.insert("fm".into(), v);
                }
            }
            let json = serde_json::to_string(&Value::Object(obj)).map_err(|e| e.to_string())?;
            return Ok(format!("vmess://{}", btoa_js(&json)?));
        }

        if proto == "vless" || proto == "trojan" {
            let flat = flat_outbound_settings(outbound);
            let user = if proto == "vless" {
                get(&flat, "id")
            } else {
                get(&flat, "password")
            };
            let host = get(&flat, "address");
            let port = get(&flat, "port");
            let mut q: Vec<(String, String)> = Vec::new();
            push_q(&mut q, "type", net.clone());
            push_q(&mut q, "security", sec.clone());

            if sec == "tls" {
                let tls = setting_obj(ss, "tlsSettings");
                if let Some(v) = get(&tls, "serverName").filter(|v| truthy(Some(v))) {
                    push_q(&mut q, "sni", js_to_string(v));
                }
                if let Some(v) = get(&tls, "fingerprint").filter(|v| truthy(Some(v))) {
                    push_q(&mut q, "fp", js_to_string(v));
                }
                if let Some(v) = get(&tls, "verifyPeerCertByName").filter(|v| truthy(Some(v))) {
                    push_q(&mut q, "vcn", js_to_string(v));
                }
                if let Some(v) = get(&tls, "echConfigList").filter(|v| truthy(Some(v))) {
                    push_q(&mut q, "ech", js_to_string(v));
                }
                if has_truthy_length(get(&tls, "alpn")) {
                    push_q(
                        &mut q,
                        "alpn",
                        js_join(get(&tls, "alpn").unwrap_or(&Value::Null), ","),
                    );
                }
            } else if sec == "reality" {
                let r = setting_obj(ss, "realitySettings");
                for (key, out_key) in [
                    ("serverName", "sni"),
                    ("fingerprint", "fp"),
                    ("publicKey", "pbk"),
                    ("shortId", "sid"),
                    ("spiderX", "spx"),
                    ("mldsa65Verify", "pqv"),
                ] {
                    if let Some(v) = get(&r, key).filter(|v| truthy(Some(v))) {
                        push_q(&mut q, out_key, js_to_string(v));
                    }
                }
            }

            match net.as_str() {
                "ws" => {
                    let ws = setting_obj(ss, "wsSettings");
                    push_q(&mut q, "path", or_default_str(get(&ws, "path"), "/"));
                    let header_host = get(&ws, "headers").and_then(|h| get(h, "Host"));
                    let host_v = if truthy(header_host) {
                        js_to_string(header_host.unwrap_or(&Value::Null))
                    } else {
                        or_default_str(get(&ws, "host"), "")
                    };
                    push_q(&mut q, "host", host_v);
                }
                "httpupgrade" => {
                    let hu = setting_obj(ss, "httpupgradeSettings");
                    push_q(&mut q, "path", or_default_str(get(&hu, "path"), "/"));
                    push_q(&mut q, "host", or_default_str(get(&hu, "host"), ""));
                }
                "xhttp" | "splithttp" => {
                    let xs = setting_obj(ss, "xhttpSettings");
                    push_q(&mut q, "path", or_default_str(get(&xs, "path"), "/"));
                    push_q(&mut q, "host", or_default_str(get(&xs, "host"), ""));
                    if let Some(mode) = get(&xs, "mode").filter(|v| truthy(Some(v))) {
                        let ms = js_to_string(mode);
                        if ms != "auto" {
                            push_q(&mut q, "mode", ms);
                        }
                    }
                }
                "xdrive" => {
                    let xd = setting_obj(ss, "xdriveSettings");
                    push_q(
                        &mut q,
                        "service",
                        or_default_str(get(&xd, "service"), "google-drive"),
                    );
                    if let Some(folder) = get(&xd, "remoteFolder").filter(|v| truthy(Some(v))) {
                        push_q(&mut q, "folder", js_to_string(folder));
                    }
                    if has_truthy_length(get(&xd, "secrets")) {
                        push_q(
                            &mut q,
                            "secrets",
                            js_join(get(&xd, "secrets").unwrap_or(&Value::Null), ","),
                        );
                    }
                    let mut xrest = xd.as_object().cloned().unwrap_or_default();
                    xrest.shift_remove("service");
                    xrest.shift_remove("remoteFolder");
                    xrest.shift_remove("secrets");
                    if !xrest.is_empty() {
                        let json = serde_json::to_string(&Value::Object(xrest))
                            .map_err(|e| e.to_string())?;
                        push_q(&mut q, "extra", json);
                    }
                }
                "h2" | "http" => {
                    let hs = setting_obj(ss, "httpSettings");
                    push_q(&mut q, "path", or_default_str(get(&hs, "path"), "/"));
                    let host_v = match get(&hs, "host") {
                        Some(Value::Array(_)) => {
                            js_join(get(&hs, "host").unwrap_or(&Value::Null), ",")
                        }
                        other => or_default_str(other, ""),
                    };
                    push_q(&mut q, "host", host_v);
                }
                "grpc" => {
                    let gs = setting_obj(ss, "grpcSettings");
                    push_q(
                        &mut q,
                        "serviceName",
                        or_default_str(get(&gs, "serviceName"), ""),
                    );
                    if truthy(get(&gs, "multiMode")) {
                        push_q(&mut q, "mode", "multi");
                    }
                    if let Some(auth) = get(&gs, "authority").filter(|v| truthy(Some(v))) {
                        push_q(&mut q, "authority", js_to_string(auth));
                    }
                }
                "kcp" | "mkcp" => {
                    let ks = setting_obj(ss, "kcpSettings");
                    let htype = get(&ks, "header")
                        .and_then(|h| get(h, "type"))
                        .filter(|v| truthy(Some(v)))
                        .map(js_to_string)
                        .unwrap_or_else(|| "none".to_string());
                    push_q(&mut q, "headerType", htype);
                    if let Some(seed) = get(&ks, "seed").filter(|v| truthy(Some(v))) {
                        push_q(&mut q, "seed", js_to_string(seed));
                    }
                }
                "tcp" => {
                    let tcp_h = get(ss, "tcpSettings")
                        .map(|tcp| {
                            get(tcp, "header")
                                .filter(|v| truthy(Some(v)))
                                .cloned()
                                .unwrap_or_else(obj_empty)
                        })
                        .unwrap_or_else(obj_empty);
                    let htype_val = get(&tcp_h, "type");
                    if truthy(htype_val) && htype_val.and_then(as_str) != Some("none") {
                        let htype = js_to_string(htype_val.unwrap_or(&Value::Null));
                        push_q(&mut q, "headerType", htype.clone());
                        if htype == "http" {
                            let path = get(&tcp_h, "request")
                                .and_then(|r| get(r, "path"))
                                .and_then(Value::as_array)
                                .map(|a| {
                                    let joined = a
                                        .iter()
                                        .map(|x| {
                                            if x.is_null() {
                                                String::new()
                                            } else {
                                                js_to_string(x)
                                            }
                                        })
                                        .collect::<Vec<_>>()
                                        .join(",");
                                    if joined.is_empty() {
                                        "/".to_string()
                                    } else {
                                        joined
                                    }
                                })
                                .unwrap_or_else(|| "/".to_string());
                            push_q(&mut q, "path", path);
                            let h_host = get(&tcp_h, "request")
                                .and_then(|r| get(r, "headers"))
                                .and_then(|h| get(h, "Host"));
                            let host_v = match h_host {
                                Some(Value::Array(_)) => {
                                    js_join(h_host.unwrap_or(&Value::Null), ",")
                                }
                                other => or_default_str(other, ""),
                            };
                            push_q(&mut q, "host", host_v);
                        }
                    }
                }
                _ => {}
            }

            if proto == "vless" {
                if let Some(flow) = get(&flat, "flow").filter(|v| truthy(Some(v))) {
                    push_q(&mut q, "flow", js_to_string(flow));
                }
                if let Some(enc) = get(&flat, "encryption").filter(|v| truthy(Some(v))) {
                    let e = js_to_string(enc);
                    if e != "none" {
                        push_q(&mut q, "encryption", e);
                    }
                }
            }

            if let Some(fm_str) = serialize_final_mask_for_uri(Some(ss), None) {
                push_q(&mut q, "fm", fm_str);
            }

            let query_str = query_builder(&q);
            let node_tag = if proto == "vless" {
                "VLESS Node"
            } else {
                "Trojan Node"
            };
            return Ok(format!(
                "{}://{}@{}:{}?{}#{}",
                proto,
                pct(user),
                bracket_value(host),
                s_undef(port),
                query_str,
                pct_str(node_tag)
            ));
        }

        if proto == "shadowsocks" {
            let srv = get(outbound, "settings")
                .and_then(|s| get(s, "servers"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .ok_or_else(|| {
                    "Cannot read properties of undefined (reading 'servers')".to_string()
                })?;
            let method = s_undef(get(srv, "method"));
            let password = s_undef(get(srv, "password"));
            let user_info = btoa_js(&format!("{}:{}", method, password))?;
            let node_tag = "SS Node";
            let ss_host = bracket_value(get(srv, "address"));
            let port = s_undef(get(srv, "port"));
            if net == "quic" {
                let mut plugin_parts = vec!["v2ray-plugin".to_string(), "mode=quic".to_string()];
                if sec == "tls" {
                    plugin_parts.push("tls".to_string());
                    let tls_s = setting_obj(ss, "tlsSettings");
                    if let Some(sn) = get(&tls_s, "serverName").filter(|v| truthy(Some(v))) {
                        plugin_parts.push(format!("host={}", js_to_string(sn)));
                    }
                }
                let plugin_query = format!("?plugin={}", pct_str(&plugin_parts.join(";")));
                return Ok(format!(
                    "ss://{}@{}:{}{}#{}",
                    user_info,
                    ss_host,
                    port,
                    plugin_query,
                    pct_str(node_tag)
                ));
            }
            let mut q: Vec<(String, String)> = Vec::new();
            push_q(&mut q, "type", net.clone());
            push_q(&mut q, "security", sec.clone());
            if sec == "tls" {
                let tls = setting_obj(ss, "tlsSettings");
                if let Some(v) = get(&tls, "serverName").filter(|v| truthy(Some(v))) {
                    push_q(&mut q, "sni", js_to_string(v));
                }
                if let Some(v) = get(&tls, "fingerprint").filter(|v| truthy(Some(v))) {
                    push_q(&mut q, "fp", js_to_string(v));
                }
                if let Some(v) = get(&tls, "verifyPeerCertByName").filter(|v| truthy(Some(v))) {
                    push_q(&mut q, "vcn", js_to_string(v));
                }
                if let Some(v) = get(&tls, "echConfigList").filter(|v| truthy(Some(v))) {
                    push_q(&mut q, "ech", js_to_string(v));
                }
                if has_truthy_length(get(&tls, "alpn")) {
                    push_q(
                        &mut q,
                        "alpn",
                        js_join(get(&tls, "alpn").unwrap_or(&Value::Null), ","),
                    );
                }
            } else if sec == "reality" {
                let r = setting_obj(ss, "realitySettings");
                for (key, out_key) in [
                    ("serverName", "sni"),
                    ("fingerprint", "fp"),
                    ("publicKey", "pbk"),
                    ("shortId", "sid"),
                    ("spiderX", "spx"),
                    ("mldsa65Verify", "pqv"),
                ] {
                    if let Some(v) = get(&r, key).filter(|v| truthy(Some(v))) {
                        push_q(&mut q, out_key, js_to_string(v));
                    }
                }
            }
            match net.as_str() {
                "ws" => {
                    let ws = setting_obj(ss, "wsSettings");
                    push_q(&mut q, "path", or_default_str(get(&ws, "path"), "/"));
                    let header_host = get(&ws, "headers").and_then(|h| get(h, "Host"));
                    let host_v = if truthy(header_host) {
                        js_to_string(header_host.unwrap_or(&Value::Null))
                    } else {
                        or_default_str(get(&ws, "host"), "")
                    };
                    push_q(&mut q, "host", host_v);
                }
                "httpupgrade" => {
                    let hu = setting_obj(ss, "httpupgradeSettings");
                    push_q(&mut q, "path", or_default_str(get(&hu, "path"), "/"));
                    push_q(&mut q, "host", or_default_str(get(&hu, "host"), ""));
                }
                "xhttp" | "splithttp" => {
                    let xs = setting_obj(ss, "xhttpSettings");
                    push_q(&mut q, "path", or_default_str(get(&xs, "path"), "/"));
                    push_q(&mut q, "host", or_default_str(get(&xs, "host"), ""));
                    if let Some(mode) = get(&xs, "mode").filter(|v| truthy(Some(v))) {
                        let ms = js_to_string(mode);
                        if ms != "auto" {
                            push_q(&mut q, "mode", ms);
                        }
                    }
                }
                "h2" | "http" => {
                    let hs = setting_obj(ss, "httpSettings");
                    push_q(&mut q, "path", or_default_str(get(&hs, "path"), "/"));
                    let host_v = match get(&hs, "host") {
                        Some(Value::Array(_)) => {
                            js_join(get(&hs, "host").unwrap_or(&Value::Null), ",")
                        }
                        other => or_default_str(other, ""),
                    };
                    push_q(&mut q, "host", host_v);
                }
                "grpc" => {
                    let gs = setting_obj(ss, "grpcSettings");
                    push_q(
                        &mut q,
                        "serviceName",
                        or_default_str(get(&gs, "serviceName"), ""),
                    );
                    if truthy(get(&gs, "multiMode")) {
                        push_q(&mut q, "mode", "multi");
                    }
                    if let Some(auth) = get(&gs, "authority").filter(|v| truthy(Some(v))) {
                        push_q(&mut q, "authority", js_to_string(auth));
                    }
                }
                "kcp" | "mkcp" => {
                    let ks = setting_obj(ss, "kcpSettings");
                    let htype = get(&ks, "header")
                        .and_then(|h| get(h, "type"))
                        .filter(|v| truthy(Some(v)))
                        .map(js_to_string)
                        .unwrap_or_else(|| "none".to_string());
                    push_q(&mut q, "headerType", htype);
                    if let Some(seed) = get(&ks, "seed").filter(|v| truthy(Some(v))) {
                        push_q(&mut q, "seed", js_to_string(seed));
                    }
                }
                "tcp" => {
                    let tcp_h = get(ss, "tcpSettings")
                        .map(|tcp| {
                            get(tcp, "header")
                                .filter(|v| truthy(Some(v)))
                                .cloned()
                                .unwrap_or_else(obj_empty)
                        })
                        .unwrap_or_else(obj_empty);
                    let htype_val = get(&tcp_h, "type");
                    if truthy(htype_val) && htype_val.and_then(as_str) != Some("none") {
                        let htype = js_to_string(htype_val.unwrap_or(&Value::Null));
                        push_q(&mut q, "headerType", htype.clone());
                        if htype == "http" {
                            let path = get(&tcp_h, "request")
                                .and_then(|r| get(r, "path"))
                                .and_then(Value::as_array)
                                .map(|a| {
                                    let joined = a
                                        .iter()
                                        .map(|x| {
                                            if x.is_null() {
                                                String::new()
                                            } else {
                                                js_to_string(x)
                                            }
                                        })
                                        .collect::<Vec<_>>()
                                        .join(",");
                                    if joined.is_empty() {
                                        "/".to_string()
                                    } else {
                                        joined
                                    }
                                })
                                .unwrap_or_else(|| "/".to_string());
                            push_q(&mut q, "path", path);
                            let h_host = get(&tcp_h, "request")
                                .and_then(|r| get(r, "headers"))
                                .and_then(|h| get(h, "Host"));
                            let host_v = match h_host {
                                Some(Value::Array(_)) => {
                                    js_join(h_host.unwrap_or(&Value::Null), ",")
                                }
                                other => or_default_str(other, ""),
                            };
                            push_q(&mut q, "host", host_v);
                        }
                    }
                }
                _ => {}
            }
            if let Some(fm_str) = serialize_final_mask_for_uri(Some(ss), None) {
                push_q(&mut q, "fm", fm_str);
            }
            let query_str = query_builder(&q);
            let suffix = if query_str.is_empty() {
                String::new()
            } else {
                format!("?{}", query_str)
            };
            return Ok(format!(
                "ss://{}@{}:{}{}#{}",
                user_info,
                ss_host,
                port,
                suffix,
                pct_str(node_tag)
            ));
        }

        if proto == "wireguard" {
            let cfg = get(outbound, "settings")
                .filter(|v| truthy(Some(v)))
                .cloned()
                .ok_or_else(|| {
                    "Cannot read properties of undefined (reading 'peers')".to_string()
                })?;
            let peer = get(&cfg, "peers")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .cloned()
                .unwrap_or_else(obj_empty);
            let endpoint = or_default_str(get(&peer, "endpoint"), "unknown:51820");
            let (wg_host_raw, wg_port) = match endpoint.rfind(':') {
                Some(i) => (&endpoint[..i], endpoint[i + 1..].to_string()),
                None => ("", endpoint.clone()),
            };
            let wg_host = bracket_str(wg_host_raw);
            let wg_escape = |s: &str| {
                s.replace('+', "%2B")
                    .replace('/', "%2F")
                    .replace('=', "%3D")
            };
            let secret_key = wg_escape(&or_default_str(get(&cfg, "secretKey"), ""));
            let mut q: Vec<(String, String)> = Vec::new();
            if let Some(pk) = get(&peer, "publicKey").filter(|v| truthy(Some(v))) {
                push_q(&mut q, "publickey", wg_escape(&js_to_string(pk)));
            }
            if let Some(psk) = get(&peer, "preSharedKey").filter(|v| truthy(Some(v))) {
                push_q(&mut q, "presharedkey", js_to_string(psk));
            }
            if has_truthy_length(get(&cfg, "address")) {
                let addr = get(&cfg, "address").unwrap_or(&Value::Null);
                push_q(&mut q, "address", pct_str(&js_join(addr, ",")));
            }
            if let Some(mtu) = get(&cfg, "mtu").filter(|v| truthy(Some(v))) {
                push_q(&mut q, "mtu", js_to_string(mtu));
            }
            if has_truthy_length(get(&cfg, "reserved")) {
                let res = get(&cfg, "reserved").unwrap_or(&Value::Null);
                push_q(&mut q, "reserved", pct_str(&js_join(res, ",")));
            }
            if let Some(dns) = get(&cfg, "dns").filter(|v| truthy(Some(v))) {
                let d = match dns {
                    Value::Array(_) => js_join(dns, ","),
                    other => js_to_string(other),
                };
                push_q(&mut q, "dns", d);
            }
            let query_str = q
                .iter()
                .filter(|(_, v)| !v.is_empty())
                .map(|(k, v)| format!("{}={}", k, v))
                .collect::<Vec<_>>()
                .join("&");
            return Ok(format!(
                "wireguard://{}@{}:{}/?{}#{}",
                secret_key,
                wg_host,
                wg_port,
                query_str,
                pct_str("WireGuard Profile")
            ));
        }

        if proto == "hysteria" || proto == "hysteria2" {
            let cfg = setting_obj(outbound, "settings");
            let tls = setting_obj(ss, "tlsSettings");
            let hy = setting_obj(ss, "hysteriaSettings");
            let fm_udp: Vec<Value> = match get(ss, "finalmask").and_then(|f| get(f, "udp")) {
                Some(v) if truthy(Some(v)) => v.as_array().cloned().unwrap_or_default(),
                _ => match get(ss, "udpmasks") {
                    Some(v) if truthy(Some(v)) => v.as_array().cloned().unwrap_or_default(),
                    _ => Vec::new(),
                },
            };
            let find_type = |ty: &str| -> Option<Value> {
                fm_udp
                    .iter()
                    .find(|m| truthy(Some(m)) && get(m, "type").and_then(as_str) == Some(ty))
                    .cloned()
            };
            let salamander = find_type("salamander");
            let udphop = find_type("udphop");
            let qp = get(ss, "finalmask")
                .and_then(|f| get(f, "quicParams"))
                .filter(|v| truthy(Some(v)))
                .cloned()
                .unwrap_or_else(obj_empty);

            let mut q: Vec<(String, String)> = Vec::new();
            push_q(&mut q, "security", "tls");
            if let Some(v) = get(&tls, "serverName").filter(|v| truthy(Some(v))) {
                push_q(&mut q, "sni", js_to_string(v));
            }
            if has_truthy_length(get(&tls, "alpn")) {
                push_q(
                    &mut q,
                    "alpn",
                    js_join(get(&tls, "alpn").unwrap_or(&Value::Null), ","),
                );
            }
            push_q(
                &mut q,
                "insecure",
                if truthy(get(&tls, "allowInsecure")) {
                    "1"
                } else {
                    "0"
                },
            );
            if let Some(v) = get(&tls, "echConfigList").filter(|v| truthy(Some(v))) {
                push_q(&mut q, "ech", js_to_string(v));
            }
            if let Some(v) = get(&tls, "pinnedPeerCertSha256").filter(|v| truthy(Some(v))) {
                push_q(&mut q, "pinSHA256", js_to_string(v));
            }
            let bw_down_val = get(&qp, "brutalDown").filter(|v| truthy(Some(v))).cloned();
            let bw_up_val = get(&qp, "brutalUp").filter(|v| truthy(Some(v))).cloned();
            let bw_down = match bw_down_val {
                Some(v) => Some(js_to_string(&v)),
                None => get(&hy, "down")
                    .filter(|v| truthy(Some(v)))
                    .map(js_to_string),
            };
            let bw_up = match bw_up_val {
                Some(v) => Some(js_to_string(&v)),
                None => get(&hy, "up").filter(|v| truthy(Some(v))).map(js_to_string),
            };
            if let Some(v) = &bw_down {
                push_q(&mut q, "down", v.clone());
            }
            if let Some(v) = &bw_up {
                push_q(&mut q, "up", v.clone());
            }
            if let Some(v) = get(&hy, "udpIdleTimeout").filter(|v| truthy(Some(v))) {
                push_q(&mut q, "udpIdleTimeout", js_to_string(v));
            }
            let hop_settings = udphop
                .as_ref()
                .and_then(|u| get(u, "settings"))
                .filter(|v| truthy(Some(v)));
            let hop_remote = hop_settings
                .and_then(|s| get(s, "remotePorts"))
                .filter(|v| truthy(Some(v)));
            if let Some(remote) = hop_remote {
                push_q(&mut q, "mport", js_to_string(remote));
                if let Some(interval) = hop_settings
                    .and_then(|s| get(s, "interval"))
                    .filter(|v| truthy(Some(v)))
                {
                    push_q(&mut q, "hopInterval", js_to_string(interval));
                }
            } else if let Some(hy_hop) = get(&hy, "udphop").filter(|v| truthy(Some(v))) {
                if let Some(port) = get(hy_hop, "port").filter(|v| truthy(Some(v))) {
                    push_q(&mut q, "mport", js_to_string(port));
                }
                if let Some(interval) = get(hy_hop, "interval").filter(|v| truthy(Some(v))) {
                    push_q(&mut q, "hopInterval", js_to_string(interval));
                }
            }
            let salam_pw = salamander
                .as_ref()
                .and_then(|s| get(s, "settings"))
                .and_then(|s| get(s, "password"))
                .filter(|v| truthy(Some(v)))
                .cloned();
            if let (Some(sal), Some(pw)) = (&salamander, &salam_pw) {
                let ps_raw = get(sal, "settings")
                    .and_then(|s| get(s, "packetSize"))
                    .filter(|v| truthy(Some(v)))
                    .map(js_to_string)
                    .unwrap_or_default();
                static PS_RE: OnceLock<Regex> = OnceLock::new();
                let ps_re = PS_RE.get_or_init(|| Regex::new(r"^([0-9]+)-([0-9]+)$").unwrap());
                let ps = ps_re.captures(&ps_raw);
                push_q(
                    &mut q,
                    "obfs",
                    if ps.is_some() { "gecko" } else { "salamander" },
                );
                push_q(&mut q, "obfs-password", js_to_string(pw));
                if let Some(c) = ps {
                    push_q(
                        &mut q,
                        "minPacketSize",
                        c.get(1).map(|m| m.as_str()).unwrap_or(""),
                    );
                    push_q(
                        &mut q,
                        "maxPacketSize",
                        c.get(2).map(|m| m.as_str()).unwrap_or(""),
                    );
                }
            }
            let drop_salam = salam_pw.is_some();
            let drop_hop = hop_remote.is_some();
            let drop_brutal = bw_down.is_some() || bw_up.is_some();
            if let Some(fm_str) = serialize_final_mask_for_uri(
                Some(ss),
                Some(FmOpts {
                    drop_udp_salamander: drop_salam,
                    drop_udp_hop: drop_hop,
                    drop_brutal,
                }),
            ) {
                push_q(&mut q, "fm", fm_str);
            }
            let query_str = query_builder(&q);
            let auth = match get(&hy, "auth") {
                Some(v) if truthy(Some(v)) => pct(Some(v)),
                _ => String::new(),
            };
            let hy_host = bracket_value(get(&cfg, "address"));
            return Ok(format!(
                "hy2://{}@{}:{}?{}#{}",
                auth,
                hy_host,
                s_undef(get(&cfg, "port")),
                query_str,
                pct_str("Hysteria2 Node")
            ));
        }

        if proto == "masque" {
            let cfg = setting_obj(outbound, "settings");
            let tls = setting_obj(ss, "tlsSettings");
            let mq = setting_obj(ss, "masqueSettings");
            let mut q: Vec<(String, String)> = Vec::new();
            push_q(&mut q, "type", "masque");
            push_q(&mut q, "security", "tls");
            if let Some(v) = get(&mq, "host").filter(|v| truthy(Some(v))) {
                push_q(&mut q, "host", js_to_string(v));
            }
            if let Some(v) = get(&mq, "path").filter(|v| truthy(Some(v))) {
                push_q(&mut q, "path", js_to_string(v));
            }
            if let Some(headers) = get(&mq, "headers").filter(|v| truthy(Some(v))) {
                if get(headers, "x").is_some()
                    || headers.as_object().map(|o| !o.is_empty()).unwrap_or(false)
                {
                    let json = serde_json::to_string(headers).map_err(|e| e.to_string())?;
                    push_q(&mut q, "headers", json);
                }
            }
            if let Some(warp) = get(&mq, "warp").filter(|v| truthy(Some(v))) {
                if let Some(pk) = get(warp, "publicKey").filter(|v| truthy(Some(v))) {
                    push_q(&mut q, "publickey", js_to_string(pk));
                }
                if has_truthy_length(get(warp, "address")) {
                    push_q(
                        &mut q,
                        "address",
                        js_join(get(warp, "address").unwrap_or(&Value::Null), ","),
                    );
                }
            }
            if let Some(v) = get(&tls, "serverName").filter(|v| truthy(Some(v))) {
                push_q(&mut q, "sni", js_to_string(v));
            }
            let alpn = if has_truthy_length(get(&tls, "alpn")) {
                js_join(get(&tls, "alpn").unwrap_or(&Value::Null), ",")
            } else {
                "h3".to_string()
            };
            push_q(&mut q, "alpn", alpn);
            let insecure = if truthy(get(&tls, "allowInsecure")) {
                "1"
            } else {
                "0"
            };
            push_q(&mut q, "insecure", insecure);
            push_q(&mut q, "allowInsecure", insecure);
            if let Some(v) = get(&tls, "fingerprint").filter(|v| truthy(Some(v))) {
                push_q(&mut q, "fp", js_to_string(v));
            }
            if let Some(v) = get(&tls, "pinnedPeerCertSha256").filter(|v| truthy(Some(v))) {
                push_q(&mut q, "pcs", js_to_string(v));
            }
            if let Some(v) = get(&tls, "verifyPeerCertByName").filter(|v| truthy(Some(v))) {
                push_q(&mut q, "vcn", js_to_string(v));
            }
            if has_truthy_length(get(&cfg, "remoteDNS")) {
                push_q(
                    &mut q,
                    "dns",
                    js_join(get(&cfg, "remoteDNS").unwrap_or(&Value::Null), ","),
                );
            }
            if let Some(fm_str) = serialize_final_mask_for_uri(Some(ss), None) {
                push_q(&mut q, "fm", fm_str);
            }
            let warp_private = get(&mq, "warp")
                .and_then(|w| get(w, "privateKey"))
                .filter(|v| truthy(Some(v)))
                .cloned();
            let mut auth = String::new();
            if let Some(pk) = &warp_private {
                auth = format!("{}@", pct(Some(pk)));
            } else if truthy(get(&mq, "user")) || truthy(get(&mq, "pass")) {
                auth = match get(&mq, "user") {
                    Some(v) if truthy(Some(v)) => pct(Some(v)),
                    _ => String::new(),
                };
                if let Some(pass) = get(&mq, "pass").filter(|v| truthy(Some(v))) {
                    auth.push(':');
                    auth.push_str(&pct(Some(pass)));
                }
                auth.push('@');
            }
            let query_str = query_builder(&q);
            let suffix = if query_str.is_empty() {
                String::new()
            } else {
                format!("?{}", query_str)
            };
            return Ok(format!(
                "masque://{}{}:{}{}#{}",
                auth,
                bracket_value(get(&cfg, "address")),
                s_undef(get(&cfg, "port")),
                suffix,
                pct_str("MASQUE Node")
            ));
        }

        if proto == "socks" {
            let srv = get(outbound, "settings")
                .and_then(|s| get(s, "servers"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .ok_or_else(|| {
                    "Cannot read properties of undefined (reading 'servers')".to_string()
                })?;
            let node_tag = "SOCKS Node";
            let socks_host = bracket_value(get(srv, "address"));
            if has_truthy_length(get(srv, "users")) {
                let u = get(srv, "users")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .cloned()
                    .unwrap_or_else(obj_empty);
                return Ok(format!(
                    "socks://{}:{}@{}:{}#{}",
                    pct(get(&u, "user")),
                    pct(get(&u, "pass")),
                    socks_host,
                    s_undef(get(srv, "port")),
                    pct_str(node_tag)
                ));
            }
            return Ok(format!(
                "socks://{}:{}#{}",
                socks_host,
                s_undef(get(srv, "port")),
                pct_str(node_tag)
            ));
        }

        if proto == "http" {
            let srv = get(outbound, "settings")
                .and_then(|s| get(s, "servers"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .ok_or_else(|| {
                    "Cannot read properties of undefined (reading 'servers')".to_string()
                })?;
            let scheme = if sec == "tls" { "https" } else { "http" };
            let node_tag = "HTTP Node";
            let http_host = bracket_value(get(srv, "address"));
            if has_truthy_length(get(srv, "users")) {
                let u = get(srv, "users")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .cloned()
                    .unwrap_or_else(obj_empty);
                return Ok(format!(
                    "{}://{}:{}@{}:{}#{}",
                    scheme,
                    pct(get(&u, "user")),
                    pct(get(&u, "pass")),
                    http_host,
                    s_undef(get(srv, "port")),
                    pct_str(node_tag)
                ));
            }
            return Ok(format!(
                "{}://{}:{}#{}",
                scheme,
                http_host,
                s_undef(get(srv, "port")),
                pct_str(node_tag)
            ));
        }

        Err(format!("unsupported protocol \"{}\"", proto))
    })();

    // A throw inside the outer try is returned as "Error: " + message; the
    // explicit unsupported-protocol return already reads "Error: ...".
    match result {
        Ok(s) => s,
        Err(msg) => format!("Error: {}", msg),
    }
}
