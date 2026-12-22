//! Reverse conversion: Xray outbound -> share URI (`convert_outbound_to_uri`
//! and `_serializeFinalMaskForUri` from helper.js).

use crate::util::{
    as_str, bracket_ipv6, btoa_js, encode_uri_component, get, js_to_string, sv, to_js_json, truthy,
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

/// JS `a || b` keeping the raw JSON value of `a` when truthy.
fn raw_or(v: Option<&Value>, default: Value) -> Value {
    if truthy(v) {
        v.cloned().unwrap_or(default)
    } else {
        default
    }
}

/// JS `x?.length ? x.join(',') : <none>`: an empty/missing value or an object
/// without a truthy `.length` yields `None`; a value with a truthy `.length`
/// that has no `.join` (a string, or an object with a numeric `length`)
/// throws the original's `TypeError` message.
fn join_if_nonempty(v: Option<&Value>, expr: &str) -> Result<Option<String>, String> {
    let len_truthy = match v {
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Object(o)) => o.get("length").map(|l| truthy(Some(l))).unwrap_or(false),
        _ => false,
    };
    if !len_truthy {
        return Ok(None);
    }
    match v {
        Some(val @ Value::Array(_)) => Ok(Some(js_join(val, ","))),
        _ => Err(format!("{}.join is not a function", expr)),
    }
}

/// JS `x ? x.join(',') : ''` (empty arrays are truthy and join to "").
fn join_if_truthy(v: Option<&Value>, expr: &str) -> Result<String, String> {
    if !truthy(v) {
        return Ok(String::new());
    }
    match v {
        Some(val @ Value::Array(_)) => Ok(js_join(val, ",")),
        _ => Err(format!("{}.join is not a function", expr)),
    }
}

/// `Object.keys(value).length` for strings/arrays/objects.
fn object_keys_len(v: &Value) -> usize {
    match v {
        Value::Object(o) => o.len(),
        Value::Array(a) => a.len(),
        Value::String(s) => s.encode_utf16().count(),
        _ => 0,
    }
}

/// JS `outbound.settings.servers[0]` with the exact TypeError text for each
/// missing step; `empty_prop` is the property the caller reads next from the
/// server object ("method" for Shadowsocks, "address" for SOCKS/HTTP).
fn first_server<'a>(outbound: &'a Value, empty_prop: &str) -> Result<&'a Value, String> {
    let servers = match get(outbound, "settings") {
        None => return Err("Cannot read properties of undefined (reading 'servers')".into()),
        Some(Value::Null) => {
            return Err("Cannot read properties of null (reading 'servers')".into())
        }
        Some(s) => match get(s, "servers") {
            None => return Err("Cannot read properties of undefined (reading '0')".into()),
            Some(Value::Null) => return Err("Cannot read properties of null (reading '0')".into()),
            Some(v) => v,
        },
    };
    if let Some(first) = servers.as_array().and_then(|a| a.first()) {
        return Ok(first);
    }
    if truthy(Some(servers)) {
        // Truthy non-array (string): servers[0] is its first character.
        if let Value::String(s) = servers {
            if let Some(ch) = s.chars().next() {
                // Cannot return a reference to a temporary; callers only use
                // this for array-shaped server lists, so fall through.
                let _ = ch;
            }
        }
    }
    Err(format!(
        "Cannot read properties of undefined (reading '{}')",
        empty_prop
    ))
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

/// `_copySpoofToQuery(q, settings)` for the URL query builder.
fn copy_spoof_to_query(q: &mut Vec<(String, String)>, settings: &Value) {
    let Some(spoof) = get(settings, "spoof").filter(|v| truthy(Some(v))) else {
        return;
    };
    push_q(q, "spoof", js_to_string(spoof));
    if let Some(m) = get(settings, "spoofMethod").filter(|v| truthy(Some(v))) {
        push_q(q, "spoofMethod", js_to_string(m));
    }
    if let Some(c) = get(settings, "spoofCount").filter(|v| truthy(Some(v))) {
        push_q(q, "spoofCount", js_to_string(c));
    }
    let t =
        crate::convert::spoof_ttl_value(get(settings, "spoofMethod"), get(settings, "spoofTTL"));
    if t != 0.0 {
        push_q(q, "spoofTTL", crate::util::js_number_to_string(t));
    }
}

/// `_copySpoofToQuery(obj, tls)` for the VMess JSON object (raw spoof values,
/// stringified count/TTL).
fn insert_spoof_into_obj(obj: &mut Map<String, Value>, settings: &Value) {
    let Some(spoof) = get(settings, "spoof").filter(|v| truthy(Some(v))) else {
        return;
    };
    obj.insert("spoof".into(), spoof.clone());
    if let Some(m) = get(settings, "spoofMethod").filter(|v| truthy(Some(v))) {
        obj.insert("spoofMethod".into(), m.clone());
    }
    if let Some(c) = get(settings, "spoofCount").filter(|v| truthy(Some(v))) {
        obj.insert("spoofCount".into(), sv(js_to_string(c)));
    }
    let t =
        crate::convert::spoof_ttl_value(get(settings, "spoofMethod"), get(settings, "spoofTTL"));
    if t != 0.0 {
        obj.insert("spoofTTL".into(), sv(crate::util::js_number_to_string(t)));
    }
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
        if k != "tcp" && k != "udp" && k != "quicParams" && k != "__proto__" {
            out.insert(k.clone(), v.clone());
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(to_js_json(&Value::Object(out)))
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
            // `net` / `sec` keep raw JSON values (they are inserted into the
            // VMess JSON object as-is); string comparisons only match strings.
            let net_val = raw_or(get(ss, "network"), sv("tcp"));
            let sec_val = raw_or(get(ss, "security"), sv("none"));
            let net_s = net_val.as_str().map(|s| s.to_string());
            let net_is = |name: &str| net_s.as_deref() == Some(name);
            obj.insert("net".into(), net_val);
            obj.insert("type".into(), sv("none"));
            obj.insert("host".into(), sv(""));
            obj.insert("path".into(), sv(""));
            obj.insert(
                "tls".into(),
                sv(if sec_val.as_str() == Some("tls") {
                    "tls"
                } else {
                    ""
                }),
            );
            obj.insert("sni".into(), raw_or(get(&tls, "serverName"), sv("")));
            obj.insert(
                "vcn".into(),
                raw_or(get(&tls, "verifyPeerCertByName"), sv("")),
            );
            obj.insert("ech".into(), raw_or(get(&tls, "echConfigList"), sv("")));
            let alpn = join_if_truthy(get(&tls, "alpn"), "tls.alpn")?;
            obj.insert("alpn".into(), sv(alpn));
            insert_spoof_into_obj(&mut obj, &tls);

            if net_is("ws") {
                let ws = setting_obj(ss, "wsSettings");
                obj.insert("path".into(), raw_or(get(&ws, "path"), sv("/")));
                let header_host = get(&ws, "headers").and_then(|h| get(h, "Host"));
                let host = raw_or(
                    header_host.filter(|v| truthy(Some(v))),
                    raw_or(get(&ws, "host"), sv("")),
                );
                obj.insert("host".into(), host);
            } else if net_is("httpupgrade") {
                let hu = setting_obj(ss, "httpupgradeSettings");
                obj.insert("path".into(), raw_or(get(&hu, "path"), sv("/")));
                obj.insert("host".into(), raw_or(get(&hu, "host"), sv("")));
            } else if net_is("xhttp") || net_is("splithttp") {
                let xs = setting_obj(ss, "xhttpSettings");
                obj.insert("path".into(), raw_or(get(&xs, "path"), sv("/")));
                obj.insert("host".into(), raw_or(get(&xs, "host"), sv("")));
                if let Some(mode) = get(&xs, "mode").filter(|m| truthy(Some(m))) {
                    obj.insert("mode".into(), mode.clone());
                }
            } else if net_is("h2") || net_is("http") {
                let hs = setting_obj(ss, "httpSettings");
                obj.insert("path".into(), raw_or(get(&hs, "path"), sv("/")));
                let host = match get(&hs, "host") {
                    Some(host_val @ Value::Array(_)) => sv(js_join(host_val, ",")),
                    other => raw_or(other, sv("")),
                };
                obj.insert("host".into(), host);
            } else if net_is("grpc") {
                let gs = setting_obj(ss, "grpcSettings");
                obj.insert("path".into(), raw_or(get(&gs, "serviceName"), sv("")));
                obj.insert(
                    "mode".into(),
                    sv(if truthy(get(&gs, "multiMode")) {
                        "multi"
                    } else {
                        "gun"
                    }),
                );
            } else if net_is("kcp") || net_is("mkcp") {
                let ks = setting_obj(ss, "kcpSettings");
                let htype = raw_or(get(&ks, "header").and_then(|h| get(h, "type")), sv("none"));
                obj.insert("type".into(), htype);
                if let Some(seed) = get(&ks, "seed").filter(|v| truthy(Some(v))) {
                    obj.insert("seed".into(), seed.clone());
                }
            } else if net_is("tcp") {
                let tcp_h = get(ss, "tcpSettings")
                    .map(|tcp| {
                        get(tcp, "header")
                            .filter(|v| truthy(Some(v)))
                            .cloned()
                            .unwrap_or_else(obj_empty)
                    })
                    .unwrap_or_else(obj_empty);
                let htype_val = get(&tcp_h, "type");
                let htype = raw_or(htype_val, sv("none"));
                obj.insert("type".into(), htype);
                if htype_val.and_then(as_str) == Some("http") {
                    let path = get(&tcp_h, "request")
                        .and_then(|r| get(r, "path"))
                        .and_then(Value::as_array)
                        .map(|a| {
                            let joined = js_join(&Value::Array(a.clone()), ",");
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
                        Some(host_val @ Value::Array(_)) => sv(js_join(host_val, ",")),
                        other => raw_or(other, sv("")),
                    };
                    obj.insert("host".into(), host);
                }
            }

            if let Some(fm_str) = serialize_final_mask_for_uri(Some(ss), None) {
                if let Ok(v) = serde_json::from_str::<Value>(&fm_str) {
                    obj.insert("fm".into(), v);
                }
            }
            let json = to_js_json(&Value::Object(obj));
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
                if let Some(alpn) = join_if_nonempty(get(&tls, "alpn"), "tls.alpn")? {
                    push_q(&mut q, "alpn", alpn);
                }
                copy_spoof_to_query(&mut q, &tls);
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
                copy_spoof_to_query(&mut q, &r);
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
                    // Array.isArray(xd.secrets) && xd.secrets.length
                    if let Some(Value::Array(sec)) = get(&xd, "secrets") {
                        if !sec.is_empty() {
                            push_q(&mut q, "secrets", js_join(&Value::Array(sec.clone()), ","));
                        }
                    }
                    let mut xrest = xd.as_object().cloned().unwrap_or_default();
                    xrest.shift_remove("service");
                    xrest.shift_remove("remoteFolder");
                    xrest.shift_remove("secrets");
                    if !xrest.is_empty() {
                        push_q(&mut q, "extra", to_js_json(&Value::Object(xrest)));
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
            let srv = first_server(outbound, "method")?;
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
                if let Some(alpn) = join_if_nonempty(get(&tls, "alpn"), "tls.alpn")? {
                    push_q(&mut q, "alpn", alpn);
                }
                copy_spoof_to_query(&mut q, &tls);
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
                copy_spoof_to_query(&mut q, &r);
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
            let cfg = match get(outbound, "settings") {
                None => return Err("Cannot read properties of undefined (reading 'peers')".into()),
                Some(Value::Null) => {
                    return Err("Cannot read properties of null (reading 'peers')".into())
                }
                Some(v) => v.clone(),
            };
            let peer = get(&cfg, "peers")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .filter(|v| truthy(Some(v)))
                .cloned()
                .unwrap_or_else(obj_empty);
            let endpoint = match get(&peer, "endpoint") {
                Some(v) if truthy(Some(v)) => match v {
                    Value::String(s) => s.clone(),
                    _ => return Err("endpoint.lastIndexOf is not a function".into()),
                },
                _ => "unknown:51820".to_string(),
            };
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
            let mut secret_key = String::new();
            match get(&cfg, "secretKey") {
                Some(v) if truthy(Some(v)) => match v {
                    Value::String(s) => secret_key = wg_escape(s),
                    _ => return Err("(cfg.secretKey || \"\").replace is not a function".into()),
                },
                _ => {}
            }
            let mut q: Vec<(String, String)> = Vec::new();
            if let Some(pk) = get(&peer, "publicKey").filter(|v| truthy(Some(v))) {
                match pk {
                    Value::String(s) => push_q(&mut q, "publickey", wg_escape(s)),
                    _ => return Err("peer.publicKey.replace is not a function".into()),
                }
            }
            if let Some(psk) = get(&peer, "preSharedKey").filter(|v| truthy(Some(v))) {
                push_q(&mut q, "presharedkey", js_to_string(psk));
            }
            if let Some(addr) = join_if_nonempty(get(&cfg, "address"), "cfg.address")? {
                push_q(&mut q, "address", pct_str(&addr));
            }
            if let Some(mtu) = get(&cfg, "mtu").filter(|v| truthy(Some(v))) {
                push_q(&mut q, "mtu", js_to_string(mtu));
            }
            if let Some(res) = join_if_nonempty(get(&cfg, "reserved"), "cfg.reserved")? {
                push_q(&mut q, "reserved", pct_str(&res));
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
            // const fmUdp = (ss.finalmask && ss.finalmask.udp) || ss.udpmasks || [];
            // then fmUdp.find(...) — a truthy non-array throws in the original.
            let fm_udp_value: Option<&Value> = get(ss, "finalmask")
                .filter(|f| truthy(Some(f)))
                .and_then(|f| get(f, "udp"))
                .filter(|v| truthy(Some(v)))
                .or_else(|| get(ss, "udpmasks").filter(|v| truthy(Some(v))));
            let fm_udp: Vec<Value> = match fm_udp_value {
                None => Vec::new(),
                Some(Value::Array(a)) => a.clone(),
                Some(_) => return Err("fmUdp.find is not a function".into()),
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
            if let Some(alpn) = join_if_nonempty(get(&tls, "alpn"), "tls.alpn")? {
                push_q(&mut q, "alpn", alpn);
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
                // Object.keys(mq.headers).length: strings count code units,
                // arrays count items, plain objects count keys.
                if object_keys_len(headers) > 0 {
                    push_q(&mut q, "headers", to_js_json(headers));
                }
            }
            if let Some(warp) = get(&mq, "warp").filter(|v| truthy(Some(v))) {
                if let Some(pk) = get(warp, "publicKey").filter(|v| truthy(Some(v))) {
                    push_q(&mut q, "publickey", js_to_string(pk));
                }
                if let Some(addr) = join_if_nonempty(get(warp, "address"), "mq.warp.address")? {
                    push_q(&mut q, "address", addr);
                }
            }
            if let Some(v) = get(&tls, "serverName").filter(|v| truthy(Some(v))) {
                push_q(&mut q, "sni", js_to_string(v));
            }
            let alpn = match join_if_nonempty(get(&tls, "alpn"), "tls.alpn")? {
                Some(a) => a,
                None => "h3".to_string(),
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
            if let Some(dns) = join_if_nonempty(get(&cfg, "remoteDNS"), "cfg.remoteDNS")? {
                push_q(&mut q, "dns", dns);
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
            let srv = first_server(outbound, "address")?;
            let node_tag = "SOCKS Node";
            let socks_host = bracket_value(get(srv, "address"));
            if matches!(get(srv, "users"), Some(Value::Array(a)) if !a.is_empty()) {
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
            let srv = first_server(outbound, "address")?;
            let scheme = if sec == "tls" { "https" } else { "http" };
            let node_tag = "HTTP Node";
            let http_host = bracket_value(get(srv, "address"));
            if matches!(get(srv, "users"), Some(Value::Array(a)) if !a.is_empty()) {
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
