//! Single-URI -> outbound conversion (the protocol branches of
//! `convert_uri_to_xray_json` in helper.js). The surrounding config assembly
//! lives in `config.rs`.

use crate::urlq::QueryParams;
use crate::util::{
    arr, as_str, decode_base64, decode_uri_component, get, js_number_to_string, js_object_assign,
    js_to_string, js_trim, number_value, obj, or_str, parse_int_radix, parse_int_str, set, sv,
    to_number, to_number_value, truthy, try_decode_base64, unwrap_ipv6,
};
use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;
use url::Url;

pub fn num(n: i64) -> Value {
    number_value(n as f64)
}

/// `directSockopt()`: UseIP + Happy Eyeballs settings on dialing outbounds.
pub fn direct_sockopt() -> Value {
    obj(vec![
        ("domainStrategy", sv("UseIP")),
        (
            "happyEyeballs",
            obj(vec![
                ("interleave", num(2)),
                ("maxConcurrentTry", num(4)),
                ("tryDelayMs", num(250)),
            ]),
        ),
    ])
}

fn regex_ci(pattern: &str) -> Regex {
    Regex::new(&format!("(?i){}", pattern)).expect("static regex")
}

fn scheme_i_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| regex_ci(r"^[a-z][a-z0-9+.-]*://"))
}

fn is_direct_only_uri(uri: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| regex_ci(r"^freedom://")).is_match(uri)
}

/// Replaces the leading `scheme://` with `https://`, like the original's
/// `uri.replace(/^(vless|trojan):\/\//i, 'https://')`.
fn to_https_uri(uri: &str) -> String {
    if let Some(m) = scheme_i_re().find(uri) {
        format!("https://{}", &uri[m.end()..])
    } else {
        uri.to_string()
    }
}

fn qstr<'a>(p: &'a QueryParams, key: &str) -> Option<&'a str> {
    p.get(key).filter(|s| !s.is_empty())
}

/// JS `+u.port || <default>`: an explicit port 0 is falsy and falls back too.
fn url_port_or(u: &Url, default: i64) -> Value {
    match u.port() {
        Some(p) if p != 0 => num(p as i64),
        _ => num(default),
    }
}

/// JS `parseInt(s) || <default>` as a number.
fn parse_port_default(s: &str, default: f64) -> f64 {
    match parse_int_str(s) {
        Some(n) if n != 0.0 && !n.is_nan() => n,
        _ => default,
    }
}

/// `.split(',').map(h => h.trim())` keeping empty entries (h2 host lists).
fn trimmed_list(s: &str) -> Vec<String> {
    s.split(',').map(|x| js_trim(x).to_string()).collect()
}

fn split_values(s: &str, sep: char) -> Vec<String> {
    s.split(sep).map(|x| x.to_string()).collect()
}

fn trimmed_nonempty(s: &str) -> Vec<String> {
    s.split(',')
        .map(|x| js_trim(x).to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

/// `_buildXdriveSettings(p)`.
pub fn build_xdrive_settings(p: &QueryParams) -> Value {
    let service = qstr(p, "service").unwrap_or("google-drive");
    let folder = p.get("folder").unwrap_or("");
    let secrets: Vec<Value> = p
        .get("secrets")
        .unwrap_or("")
        .split(',')
        .map(js_trim)
        .filter(|s| !s.is_empty())
        .map(sv)
        .collect();
    let mut xs = obj(vec![
        ("service", sv(service)),
        ("remoteFolder", sv(folder)),
        ("secrets", arr(secrets)),
    ]);
    if let Some(extra) = qstr(p, "extra") {
        if let Ok(parsed) = serde_json::from_str::<Value>(extra) {
            js_object_assign(&mut xs, &parsed);
        }
    }
    xs
}

/// `_extractFinalMaskFromUri(uri)`: `fm` / `finalmask` query param (or the
/// `fm` / `finalmask` key of a VMess JSON payload), parsed as JSON. `None` on
/// any failure or when absent.
pub fn extract_final_mask_from_uri(uri: &str) -> Option<Value> {
    static VMESS_RE: OnceLock<Regex> = OnceLock::new();
    let vmess = VMESS_RE.get_or_init(|| regex_ci(r"^vmess://"));
    if vmess.is_match(uri) {
        let payload = uri.get(8..)?.split('#').next().unwrap_or("");
        let json = try_decode_base64(payload)?;
        let c: Value = serde_json::from_str(&json).ok()?;
        let fmv = {
            let fm = get(&c, "fm");
            if truthy(fm) {
                fm.cloned()
            } else {
                get(&c, "finalmask").cloned()
            }
        }?;
        if !truthy(Some(&fmv)) {
            return None;
        }
        return match fmv {
            Value::String(s) => serde_json::from_str::<Value>(&s).ok(),
            other => Some(other),
        };
    }
    let q_idx = uri.find('?')?;
    let hash_idx = uri.find('#');
    let q_end = match hash_idx {
        Some(h) if h > q_idx => h,
        _ => uri.len(),
    };
    let sp = QueryParams::parse(&uri[q_idx + 1..q_end]);
    let raw = match sp.get("fm") {
        Some(v) if !v.is_empty() => Some(v),
        _ => sp.get("finalmask").filter(|v| !v.is_empty()),
    }?;
    serde_json::from_str::<Value>(raw).ok()
}

/// `^([a-z0-9_-]+\.)+[a-z][a-z0-9-]*$`: a bare domain (not an IP).
pub fn domain_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([a-z0-9_-]+\.)+[a-z][a-z0-9-]*$").unwrap())
}

/// `_mergeFinalMask(streamSettings, userMask)`.
pub fn merge_final_mask(stream_settings: &mut Value, user_mask: Option<&Value>) {
    let Some(Value::Object(user)) = user_mask else {
        return;
    };
    let current = match get(stream_settings, "finalmask") {
        Some(v) if truthy(Some(v)) => v.clone(),
        _ => obj(vec![]),
    };
    let mut merged: Map<String, Value> = current.as_object().cloned().unwrap_or_default();

    for k in ["tcp", "udp"] {
        let Some(Value::Array(add)) = user.get(k) else {
            continue;
        };
        if add.is_empty() {
            continue;
        }
        let combined = match current.as_object().and_then(|o| o.get(k)) {
            Some(Value::Array(cur)) => {
                let mut v = cur.clone();
                v.extend(add.iter().cloned());
                v
            }
            _ => add.clone(),
        };
        merged.insert(k.to_string(), Value::Array(combined));
    }

    if let Some(qp) = user.get("quicParams") {
        if qp.is_object() {
            let mut q = match current.as_object().and_then(|o| o.get("quicParams")) {
                Some(Value::Object(m)) => m.clone(),
                _ => Map::new(),
            };
            if let Some(add) = qp.as_object() {
                for (k, v) in add {
                    // `merged[k] = ...` never creates an own "__proto__" key.
                    if k != "__proto__" {
                        q.insert(k.clone(), v.clone());
                    }
                }
            }
            merged.insert("quicParams".to_string(), Value::Object(q));
        }
    }

    for (k, v) in user {
        if k != "tcp" && k != "udp" && k != "quicParams" && k != "__proto__" {
            merged.insert(k.clone(), v.clone());
        }
    }

    if !merged.is_empty() {
        set(stream_settings, "finalmask", Value::Object(merged));
    }
}

/// `_spoofTtlValue(method, ttl)`.
pub fn spoof_ttl_value(method: Option<&Value>, ttl: Option<&Value>) -> f64 {
    let method_ok = matches!(
        method,
        Some(Value::String(s)) if s == "low-ttl" || s == "decoy222"
    );
    if !method_ok {
        return 0.0;
    }
    match parse_int_radix(ttl, 10) {
        Some(n) if (1.0..=255.0).contains(&n) => n,
        _ => 0.0,
    }
}

/// `_spoofFields(domain, method, count, ttl)`: ordered keys for the TLS/reality
/// settings object, or empty when no spoof domain is set.
pub fn spoof_fields(
    domain: Option<&Value>,
    method: Option<&Value>,
    count: Option<&Value>,
    ttl: Option<&Value>,
) -> Vec<(&'static str, Value)> {
    if !truthy(domain) {
        return Vec::new();
    }
    let t = spoof_ttl_value(method, ttl);
    let method_val = if truthy(method) {
        method.cloned().unwrap_or(Value::Null)
    } else {
        sv("wrong-sequence")
    };
    let count_val = match parse_int_radix(count, 10) {
        Some(n) if n > 0.0 => number_value(n),
        _ => num(1),
    };
    let mut out = vec![
        ("spoof", domain.cloned().unwrap_or(Value::Null)),
        ("spoofMethod", method_val),
        ("spoofCount", count_val),
    ];
    if t != 0.0 {
        out.push(("spoofTTL", number_value(t)));
    }
    out
}

/// `_spoofFields(p.get('spoof'), ...)` for URL query params.
fn spoof_fields_query(p: &QueryParams) -> Vec<(&'static str, Value)> {
    let sp = p.get("spoof").map(sv);
    let sm = p.get("spoofMethod").map(sv);
    let sc = p.get("spoofCount").map(sv);
    let st = p.get("spoofTTL").map(sv);
    spoof_fields(sp.as_ref(), sm.as_ref(), sc.as_ref(), st.as_ref())
}

fn parse_json_js_like(s: &str) -> Result<Value, String> {
    serde_json::from_str::<Value>(s).map_err(|_| "Invalid JSON".to_string())
}

fn unescape_userinfo(s: &str) -> Result<String, String> {
    decode_uri_component(s)
}

fn apply_tcp_header(ss: &mut Value, params: &QueryParams) {
    let header_type = params.get("headerType").unwrap_or("none");
    if header_type.is_empty() || header_type == "none" {
        return;
    }
    let mut header = obj(vec![("type", sv(header_type))]);
    if header_type == "http" {
        let http_path = qstr(params, "path").unwrap_or("/");
        let http_host = params.get("host").unwrap_or("");
        let path: Vec<Value> = split_values(http_path, ',').into_iter().map(sv).collect();
        let headers = if http_host.is_empty() {
            obj(vec![])
        } else {
            obj(vec![(
                "Host",
                arr(split_values(http_host, ',').into_iter().map(sv).collect()),
            )])
        };
        set(
            &mut header,
            "request",
            obj(vec![("path", arr(path)), ("headers", headers)]),
        );
    }
    set(ss, "tcpSettings", obj(vec![("header", header)]));
}

fn apply_tls_or_reality(ss: &mut Value, params: &QueryParams, sec: &str) {
    if sec == "reality" {
        let mut r = obj(vec![
            ("serverName", sv(params.get("sni").unwrap_or(""))),
            ("fingerprint", sv(qstr(params, "fp").unwrap_or("chrome"))),
            ("publicKey", sv(params.get("pbk").unwrap_or(""))),
            ("shortId", sv(params.get("sid").unwrap_or(""))),
            ("spiderX", sv(params.get("spx").unwrap_or(""))),
        ]);
        for (k, v) in spoof_fields_query(params) {
            set(&mut r, k, v);
        }
        if let Some(pqv) = qstr(params, "pqv") {
            set(&mut r, "mldsa65Verify", sv(pqv));
        }
        set(ss, "realitySettings", r);
    } else if sec == "tls" {
        let mut t = obj(vec![("serverName", sv(params.get("sni").unwrap_or("")))]);
        if let Some(alpn) = qstr(params, "alpn") {
            set(
                &mut t,
                "alpn",
                arr(split_values(alpn, ',').into_iter().map(sv).collect()),
            );
        }
        if let Some(fp) = qstr(params, "fp") {
            set(&mut t, "fingerprint", sv(fp));
        }
        for (k, v) in spoof_fields_query(params) {
            set(&mut t, k, v);
        }
        if let Some(ech) = qstr(params, "ech") {
            set(&mut t, "echConfigList", sv(ech));
        }
        if let Some(vcn) = qstr(params, "vcn") {
            set(&mut t, "verifyPeerCertByName", sv(vcn));
        }
        if let Some(pcs) = qstr(params, "pcs") {
            set(&mut t, "pinnedPeerCertSha256", sv(pcs));
        }
        set(ss, "tlsSettings", t);
    }
}

fn apply_transport(
    ss: &mut Value,
    net: &str,
    params: &QueryParams,
    proto: &str,
    allow_xdrive: bool,
) -> Result<(), String> {
    match net {
        "tcp" => apply_tcp_header(ss, params),
        "kcp" | "mkcp" => {
            let mut k = obj(vec![(
                "header",
                obj(vec![(
                    "type",
                    sv(params.get("headerType").unwrap_or("none")),
                )]),
            )]);
            if let Some(seed) = qstr(params, "seed") {
                set(&mut k, "seed", sv(seed));
            }
            set(ss, "kcpSettings", k);
        }
        "ws" => {
            set(
                ss,
                "wsSettings",
                obj(vec![
                    ("path", sv(qstr(params, "path").unwrap_or("/"))),
                    ("host", sv(params.get("host").unwrap_or(""))),
                    ("heartbeatPeriod", num(30)),
                ]),
            );
        }
        "httpupgrade" => {
            set(
                ss,
                "httpupgradeSettings",
                obj(vec![
                    ("path", sv(qstr(params, "path").unwrap_or("/"))),
                    ("host", sv(params.get("host").unwrap_or(""))),
                ]),
            );
        }
        "xhttp" | "splithttp" => {
            let mut x = obj(vec![
                ("path", sv(qstr(params, "path").unwrap_or("/"))),
                ("host", sv(params.get("host").unwrap_or(""))),
            ]);
            if let Some(mode) = qstr(params, "mode") {
                if mode != "auto" {
                    set(&mut x, "mode", sv(mode));
                }
            }
            if let Some(extra) = qstr(params, "extra") {
                if let Ok(parsed) = serde_json::from_str::<Value>(extra) {
                    js_object_assign(&mut x, &parsed);
                }
            }
            set(ss, "xhttpSettings", x);
        }
        "h2" | "http" => {
            let host = match qstr(params, "host") {
                Some(h) => arr(trimmed_list(h).into_iter().map(sv).collect()),
                None => arr(vec![]),
            };
            set(
                ss,
                "httpSettings",
                obj(vec![
                    ("path", sv(qstr(params, "path").unwrap_or("/"))),
                    ("host", host),
                ]),
            );
        }
        "grpc" => {
            let service_name = match qstr(params, "serviceName") {
                Some(v) => v.to_string(),
                None => params.get("path").unwrap_or("").to_string(),
            };
            let mut g = obj(vec![
                ("serviceName", sv(service_name)),
                (
                    "multiMode",
                    Value::Bool(params.get("mode") == Some("multi")),
                ),
            ]);
            if let Some(auth) = qstr(params, "authority") {
                set(&mut g, "authority", sv(auth));
            }
            set(ss, "grpcSettings", g);
        }
        "xdrive" if allow_xdrive => {
            if proto != "vless" {
                return Err("xdrive transport requires VLESS".to_string());
            }
            set(ss, "xdriveSettings", build_xdrive_settings(params));
        }
        _ => {}
    }
    Ok(())
}

fn parse_vmess(uri: &str, settings: &Value) -> Result<Value, String> {
    let payload = uri.get(8..).unwrap_or("").split('#').next().unwrap_or("");
    let Some(json) = try_decode_base64(payload) else {
        return Err("Cannot parse VMESS Base64".to_string());
    };
    let c: Value = parse_json_js_like(&json)?;
    if !truthy(Some(&c)) {
        return Err("Cannot parse VMESS Base64".to_string());
    }
    let mut s = obj(vec![]);
    if let Some(add) = get(&c, "add") {
        set(&mut s, "address", add.clone());
    }
    set(&mut s, "port", to_number_value(get(&c, "port")));
    if let Some(id) = get(&c, "id") {
        set(&mut s, "id", id.clone());
    }
    let aid = match to_number(get(&c, "aid")) {
        Some(n) if n != 0.0 && !n.is_nan() => number_value(n),
        _ => num(0),
    };
    set(&mut s, "alterId", aid);

    let net = or_str(get(&c, "net"), "tcp");
    let sec = or_str(get(&c, "tls"), "none");
    let mut ss = obj(vec![
        ("network", sv(net.clone())),
        ("security", sv(sec.clone())),
        ("sockopt", direct_sockopt()),
    ]);

    if get(&c, "tls").and_then(as_str) == Some("tls") {
        let mut t = obj(vec![("serverName", sv(or_str(get(&c, "sni"), "")))]);
        if truthy(get(&c, "alpn")) {
            let alpn = get(&c, "alpn")
                .and_then(as_str)
                .ok_or_else(|| "c.alpn.split is not a function".to_string())?;
            set(&mut t, "alpn", arr(alpn.split(',').map(sv).collect()));
        }
        for (k, v) in spoof_fields(
            get(&c, "spoof"),
            get(&c, "spoofMethod"),
            get(&c, "spoofCount"),
            get(&c, "spoofTTL"),
        ) {
            set(&mut t, k, v);
        }
        if truthy(get(&c, "ech")) {
            set(
                &mut t,
                "echConfigList",
                get(&c, "ech").cloned().unwrap_or(Value::Null),
            );
        }
        if truthy(get(&c, "vcn")) {
            set(
                &mut t,
                "verifyPeerCertByName",
                get(&c, "vcn").cloned().unwrap_or(Value::Null),
            );
        }
        if truthy(get(&c, "pcs")) {
            set(
                &mut t,
                "pinnedPeerCertSha256",
                get(&c, "pcs").cloned().unwrap_or(Value::Null),
            );
        }
        set(&mut ss, "tlsSettings", t);
    }

    let ctype = get(&c, "type");
    match net.as_str() {
        "tcp" => {
            if truthy(ctype) && ctype.and_then(as_str) != Some("none") {
                let tval = ctype.cloned().unwrap_or(Value::Null);
                let mut header = obj(vec![("type", tval.clone())]);
                if ctype.and_then(as_str) == Some("http") {
                    let path = if truthy(get(&c, "path")) {
                        let p = get(&c, "path")
                            .and_then(as_str)
                            .ok_or_else(|| "c.path.split is not a function".to_string())?;
                        arr(split_values(p, ',').into_iter().map(sv).collect())
                    } else {
                        arr(vec![sv("/")])
                    };
                    let headers = if truthy(get(&c, "host")) {
                        let h = get(&c, "host")
                            .and_then(as_str)
                            .ok_or_else(|| "c.host.split is not a function".to_string())?;
                        obj(vec![(
                            "Host",
                            arr(split_values(h, ',').into_iter().map(sv).collect()),
                        )])
                    } else {
                        obj(vec![])
                    };
                    set(
                        &mut header,
                        "request",
                        obj(vec![("path", path), ("headers", headers)]),
                    );
                }
                set(&mut ss, "tcpSettings", obj(vec![("header", header)]));
            }
        }
        "kcp" | "mkcp" => {
            let mut k = obj(vec![(
                "header",
                obj(vec![("type", sv(or_str(ctype, "none")))]),
            )]);
            if truthy(get(&c, "seed")) {
                set(
                    &mut k,
                    "seed",
                    get(&c, "seed").cloned().unwrap_or(Value::Null),
                );
            }
            set(&mut ss, "kcpSettings", k);
        }
        "ws" => {
            set(
                &mut ss,
                "wsSettings",
                obj(vec![
                    ("path", sv(or_str(get(&c, "path"), "/"))),
                    (
                        "headers",
                        obj(vec![("Host", sv(or_str(get(&c, "host"), "")))]),
                    ),
                    ("heartbeatPeriod", num(30)),
                ]),
            );
        }
        "httpupgrade" => {
            set(
                &mut ss,
                "httpupgradeSettings",
                obj(vec![
                    ("path", sv(or_str(get(&c, "path"), "/"))),
                    ("host", sv(or_str(get(&c, "host"), ""))),
                ]),
            );
        }
        "xhttp" | "splithttp" => {
            let mut x = obj(vec![
                ("path", sv(or_str(get(&c, "path"), "/"))),
                ("host", sv(or_str(get(&c, "host"), ""))),
            ]);
            if truthy(get(&c, "mode")) && get(&c, "mode").and_then(as_str) != Some("auto") {
                set(
                    &mut x,
                    "mode",
                    get(&c, "mode").cloned().unwrap_or(Value::Null),
                );
            }
            if truthy(get(&c, "extra")) {
                let extra = get(&c, "extra").cloned().unwrap_or(Value::Null);
                let parsed = match extra {
                    Value::String(s) => serde_json::from_str::<Value>(&s).ok(),
                    other => Some(other),
                };
                if let Some(p) = parsed {
                    js_object_assign(&mut x, &p);
                }
            }
            set(&mut ss, "xhttpSettings", x);
        }
        "h2" | "http" => {
            let host = if truthy(get(&c, "host")) {
                let h = get(&c, "host")
                    .and_then(as_str)
                    .ok_or_else(|| "c.host.split is not a function".to_string())?;
                arr(trimmed_list(h).into_iter().map(sv).collect())
            } else {
                arr(vec![])
            };
            set(
                &mut ss,
                "httpSettings",
                obj(vec![
                    ("path", sv(or_str(get(&c, "path"), "/"))),
                    ("host", host),
                ]),
            );
        }
        "grpc" => {
            let mut g = obj(vec![
                ("serviceName", sv(or_str(get(&c, "path"), ""))),
                (
                    "multiMode",
                    Value::Bool(get(&c, "mode").and_then(as_str) == Some("multi")),
                ),
            ]);
            if truthy(get(&c, "authority")) {
                set(
                    &mut g,
                    "authority",
                    get(&c, "authority").cloned().unwrap_or(Value::Null),
                );
            }
            set(&mut ss, "grpcSettings", g);
        }
        "quic" => {
            set(
                &mut ss,
                "quicSettings",
                obj(vec![(
                    "header",
                    obj(vec![("type", sv(or_str(ctype, "none")))]),
                )]),
            );
        }
        _ => {}
    }

    let _ = settings;
    Ok(obj(vec![
        ("tag", sv("proxy")),
        ("protocol", sv("vmess")),
        ("settings", s),
        ("streamSettings", ss),
    ]))
}

fn parse_vless_trojan(uri: &str) -> Result<Value, String> {
    let proto = if uri.starts_with("vless://") {
        "vless"
    } else {
        "trojan"
    };
    let u = Url::parse(&to_https_uri(uri)).map_err(|_| "Invalid URL".to_string())?;
    let p = QueryParams::from_url(&u);
    let user = unescape_userinfo(u.username())?;
    let host = unwrap_ipv6(u.host_str().unwrap_or("")).to_string();
    let port = url_port_or(&u, 443);
    let net = qstr(&p, "type").unwrap_or("tcp").to_string();
    let sec = qstr(&p, "security").unwrap_or("none").to_string();

    let s = if proto == "trojan" {
        obj(vec![
            ("address", sv(host)),
            ("port", port),
            ("password", sv(user)),
        ])
    } else {
        let mut m = obj(vec![
            ("address", sv(host)),
            ("port", port),
            ("id", sv(user)),
            ("encryption", sv(qstr(&p, "encryption").unwrap_or("none"))),
        ]);
        if let Some(flow) = qstr(&p, "flow") {
            set(&mut m, "flow", sv(flow));
        }
        m
    };

    let mut ss = obj(vec![
        ("network", sv(net.clone())),
        ("security", sv(sec.clone())),
        ("sockopt", direct_sockopt()),
    ]);
    if sec == "tls" || sec == "reality" {
        apply_tls_or_reality(&mut ss, &p, &sec);
    }
    apply_transport(&mut ss, &net, &p, proto, true)?;

    Ok(obj(vec![
        ("tag", sv("proxy")),
        ("protocol", sv(proto)),
        ("settings", s),
        ("streamSettings", ss),
    ]))
}

fn parse_shadowsocks(uri: &str) -> Result<Value, String> {
    let scheme_end = uri.find("://").map(|i| i + 3).unwrap_or(0);
    let at_idx = uri.rfind('@');
    let mut decoded_whole: Option<String> = None;
    if at_idx.is_none() {
        let after = &uri[scheme_end.min(uri.len())..];
        let no_frag = after.split('#').next().unwrap_or("");
        let whole_payload = no_frag.split('?').next().unwrap_or("");
        // try { decodedWhole = decodeBase64(payload) } catch {} — a throw falls
        // through to the "missing @" error below.
        let decoded = decode_base64(whole_payload)
            .ok()
            .filter(|d| d.contains('@'));
        let Some(decoded) = decoded else {
            return Err("Invalid Shadowsocks URI: missing @".to_string());
        };
        decoded_whole = Some(decoded);
    }

    let (method, password, ss_host, ss_port, ss_query_str): (String, String, String, f64, String);
    if let Some(whole) = decoded_whole {
        let d_at = whole.rfind('@').unwrap_or(0);
        let user_part = &whole[..d_at];
        let host_port = &whole[d_at + 1..];
        let (m, pw) = match user_part.find(':') {
            Some(ci) => (user_part[..ci].to_string(), user_part[ci + 1..].to_string()),
            None => (user_part.to_string(), String::new()),
        };
        let (h, pt) = split_host_port(host_port);
        method = m;
        password = pw;
        ss_host = unwrap_ipv6(h).to_string();
        ss_port = parse_port_default(pt, 443.0);
        ss_query_str = String::new();
    } else {
        let at = at_idx.unwrap_or(0);
        let raw_user_part = &uri[scheme_end..at];
        // try { decoded = decodeBase64(rawUserPart); if (!decoded || !decoded.includes(':')) throw } catch { plain }
        let decoded = decode_base64(raw_user_part)
            .ok()
            .filter(|d| !d.is_empty() && d.contains(':'));
        let (m, pw) = if let Some(decoded) = decoded {
            let ci = decoded.find(':').unwrap_or(0);
            (decoded[..ci].to_string(), decoded[ci + 1..].to_string())
        } else {
            // Plain-text method:password (URL-encoded)
            let plain = decode_uri_component(raw_user_part)?;
            match plain.find(':') {
                Some(ci) => (plain[..ci].to_string(), plain[ci + 1..].to_string()),
                None => (plain, String::new()),
            }
        };
        let after_full = &uri[at + 1..];
        let after_at = after_full.split('#').next().unwrap_or("");
        let (host_port, query) = match after_at.find('?') {
            Some(q) => (&after_at[..q], &after_at[q + 1..]),
            None => (after_at, ""),
        };
        let (h, pt) = split_host_port(host_port);
        method = m;
        password = pw;
        ss_host = unwrap_ipv6(h).to_string();
        ss_port = parse_port_default(pt, 443.0);
        ss_query_str = query.to_string();
    }

    let s = obj(vec![
        ("address", sv(ss_host.clone())),
        ("port", number_value(ss_port)),
        ("method", sv(method)),
        ("password", sv(password)),
    ]);
    let mut ss = obj(vec![("network", sv("tcp")), ("sockopt", direct_sockopt())]);

    if !ss_query_str.is_empty() {
        let params = QueryParams::parse(&ss_query_str);
        let net_type = params.get("type").filter(|s| !s.is_empty());
        if let Some(net_type) = net_type {
            let net = net_type.to_string();
            let sec = qstr(&params, "security").unwrap_or("none").to_string();
            set(&mut ss, "network", sv(net.clone()));
            set(&mut ss, "security", sv(sec.clone()));
            if sec == "tls" || sec == "reality" {
                apply_tls_or_reality(&mut ss, &params, &sec);
            }
            apply_transport(&mut ss, &net, &params, "shadowsocks", false)?;
        } else {
            let plugin_str = params.get("plugin").filter(|s| !s.is_empty());
            if let Some(plugin_str) = plugin_str {
                let plugin_parts: Vec<&str> = plugin_str.split(';').collect();
                let plugin_name = plugin_parts[0];
                if plugin_name == "v2ray-plugin" {
                    let mut opts: Map<String, Value> = Map::new();
                    for seg in &plugin_parts[1..] {
                        if seg.is_empty() {
                            continue;
                        }
                        match seg.find('=') {
                            None => {
                                opts.insert((*seg).to_string(), Value::Bool(true));
                            }
                            Some(eq) => {
                                opts.insert(seg[..eq].to_string(), sv(&seg[eq + 1..]));
                            }
                        }
                    }
                    let mode_quic = opts.get("mode").and_then(Value::as_str) == Some("quic");
                    let plugin_net = if mode_quic { "quic" } else { "ws" };
                    set(&mut ss, "network", sv(plugin_net));
                    if truthy(opts.get("tls")) {
                        set(&mut ss, "security", sv("tls"));
                        let server_name = match opts.get("host") {
                            Some(v) if truthy(Some(v)) => js_to_string(v),
                            _ => ss_host.clone(),
                        };
                        set(
                            &mut ss,
                            "tlsSettings",
                            obj(vec![("serverName", sv(server_name))]),
                        );
                    }
                    if plugin_net == "ws" {
                        let path = match opts.get("path") {
                            Some(v) if truthy(Some(v)) => js_to_string(v),
                            _ => "/".to_string(),
                        };
                        let headers = match opts.get("host") {
                            Some(v) if truthy(Some(v)) => obj(vec![("Host", sv(js_to_string(v)))]),
                            _ => obj(vec![]),
                        };
                        set(
                            &mut ss,
                            "wsSettings",
                            obj(vec![
                                ("path", sv(path)),
                                ("headers", headers),
                                ("heartbeatPeriod", num(30)),
                            ]),
                        );
                    } else if plugin_net == "quic" {
                        set(
                            &mut ss,
                            "quicSettings",
                            obj(vec![("header", obj(vec![("type", sv("none"))]))]),
                        );
                    }
                }
            }
        }
    }

    Ok(obj(vec![
        ("tag", sv("proxy")),
        ("protocol", sv("shadowsocks")),
        ("settings", s),
        ("streamSettings", ss),
    ]))
}

/// Mirrors the original `hostPort.substring(0, lastColon)` /
/// `hostPort.substring(lastColon + 1)` pair: with no colon, `lastColon` is
/// -1, so the host becomes "" and the whole string is parsed as the port.
fn split_host_port(host_port: &str) -> (&str, &str) {
    match host_port.rfind(':') {
        Some(i) => (&host_port[..i], &host_port[i + 1..]),
        None => ("", host_port),
    }
}

fn parse_wireguard(uri: &str, settings: &Value) -> Result<Value, String> {
    let u = Url::parse(&to_https_uri(uri)).map_err(|_| "Invalid URL".to_string())?;
    let p = QueryParams::from_url(&u);
    let combined = format!(
        "{}{}",
        u.username(),
        if u.password().is_some() {
            format!(":{}", u.password().unwrap_or(""))
        } else {
            String::new()
        }
    );
    let secret_key = decode_uri_component(&combined)?;
    let hostname = u.host_str().unwrap_or("").to_string();
    let port = u.port().unwrap_or(443);
    let public_key = p
        .get_or3("publickey", "public_key", "pk")
        .unwrap_or("")
        .to_string();
    let mut peer = obj(vec![
        ("endpoint", sv(format!("{}:{}", hostname, port))),
        ("publicKey", sv(public_key)),
    ]);
    if let Some(psk) = p.get_or("presharedkey", "preshared_key") {
        set(&mut peer, "preSharedKey", sv(psk));
    }
    let mtu = match parse_int_str(p.get("mtu").unwrap_or("")) {
        Some(n) if n != 0.0 => number_value(n),
        _ => {
            if truthy(get(settings, "mtu")) {
                get(settings, "mtu").cloned().unwrap_or(Value::Null)
            } else {
                num(1420)
            }
        }
    };
    let address = match p.get("address") {
        Some(a) if !a.is_empty() => arr(split_values(a, ',').into_iter().map(sv).collect()),
        _ => arr(vec![sv("10.0.0.2/32")]),
    };
    let mut s = obj(vec![
        ("secretKey", sv(secret_key)),
        ("peers", arr(vec![peer])),
        ("mtu", mtu),
        ("address", address),
    ]);
    if let Some(reserved) = p.get("reserved").filter(|s| !s.is_empty()) {
        let parsed = match serde_json::from_str::<Value>(reserved) {
            Ok(v) => v,
            Err(_) => Value::Array(
                reserved
                    .split(',')
                    .map(|x| match crate::util::parse_js_number(x) {
                        Some(n) => number_value(n),
                        None => Value::Null,
                    })
                    .collect(),
            ),
        };
        set(&mut s, "reserved", parsed);
    }
    Ok(obj(vec![
        ("tag", sv("proxy")),
        ("protocol", sv("wireguard")),
        ("settings", s),
        ("streamSettings", obj(vec![("sockopt", direct_sockopt())])),
    ]))
}

fn parse_hysteria2(uri: &str) -> Result<Value, String> {
    let u = Url::parse(&to_https_uri(uri)).map_err(|_| "Invalid URL".to_string())?;
    let p = QueryParams::from_url(&u);
    let hy_host = unwrap_ipv6(u.host_str().unwrap_or("")).to_string();
    let port = url_port_or(&u, 443);
    let hy2_settings = obj(vec![
        ("version", num(2)),
        ("address", sv(hy_host.clone())),
        ("port", port),
    ]);
    let auth = {
        let user = decode_uri_component(u.username())?;
        match u.password() {
            Some(pw) if !pw.is_empty() => format!("{user}:{}", decode_uri_component(pw)?),
            _ => user,
        }
    };
    let mut hy_settings = obj(vec![("version", num(2)), ("auth", sv(auth))]);
    if let Some(raw_timeout) = qstr(&p, "udpIdleTimeout") {
        if let Some(n) = parse_int_str(raw_timeout) {
            if n != 0.0 && !n.is_nan() {
                let clamped = n.clamp(2.0, 600.0);
                set(&mut hy_settings, "udpIdleTimeout", number_value(clamped));
            }
        }
    }
    let insecure = p.get("insecure") == Some("1") || p.get("allowInsecure") == Some("1");
    let server_name = match qstr(&p, "sni") {
        Some(v) => v.to_string(),
        None => match qstr(&p, "peer") {
            Some(v) => v.to_string(),
            None => hy_host.clone(),
        },
    };
    let mut tls = obj(vec![
        ("serverName", sv(server_name)),
        ("alpn", arr(vec![sv("h3")])),
    ]);
    if let Some(alpn) = qstr(&p, "alpn") {
        set(
            &mut tls,
            "alpn",
            arr(trimmed_nonempty(alpn).into_iter().map(sv).collect()),
        );
    }
    if let Some(ech) = qstr(&p, "ech") {
        set(&mut tls, "echConfigList", sv(ech));
    }
    let mut pin = p
        .get_or3("pinSHA256", "pcs", "pcs")
        .unwrap_or("")
        .to_string();
    if pin.is_empty() {
        pin = p
            .get("pcs")
            .filter(|s| !s.is_empty())
            .unwrap_or("")
            .to_string();
    }
    static PIN_RE: OnceLock<Regex> = OnceLock::new();
    let pin_re = PIN_RE.get_or_init(|| Regex::new(r"(?i)^([0-9a-f]{2}:)+[0-9a-f]{2}$").unwrap());
    if pin_re.is_match(&pin) {
        pin = pin.replace(':', "").to_lowercase();
    }
    if !pin.is_empty() {
        set(&mut tls, "pinnedPeerCertSha256", sv(pin));
    } else if insecure {
        // Xray removed allowInsecure; without a pin the user needs to know why
        // a self-signed server cannot work.
        return Err(
            "Xray no longer supports insecure=1. Add pinSHA256 (certificate SHA-256) to the link."
                .to_string(),
        );
    }

    let mut ss = obj(vec![
        ("network", sv("hysteria")),
        ("security", sv("tls")),
        ("tlsSettings", tls),
        ("hysteriaSettings", hy_settings),
        ("sockopt", direct_sockopt()),
    ]);

    // finalmask: brutal congestion, obfs, port hopping
    let mut hy_fm = obj(vec![]);
    let bw_down = p
        .get("down")
        .filter(|s| !s.is_empty())
        .or_else(|| p.get("bandwidth").filter(|s| !s.is_empty()))
        .unwrap_or("");
    let bw_up = p.get("up").filter(|s| !s.is_empty()).unwrap_or("");
    if !bw_down.is_empty() || !bw_up.is_empty() {
        let mut qp = obj(vec![("congestion", sv("brutal"))]);
        if !bw_down.is_empty() {
            set(&mut qp, "brutalDown", sv(bw_down));
        }
        if !bw_up.is_empty() {
            set(&mut qp, "brutalUp", sv(bw_up));
        }
        set(&mut hy_fm, "quicParams", qp);
    }
    let mut hy_udp: Vec<Value> = Vec::new();
    let obfs_type = p.get("obfs").unwrap_or("").to_lowercase();
    let obfs_password = p
        .get("obfs-password")
        .filter(|s| !s.is_empty())
        .or_else(|| p.get("obfsPassword").filter(|s| !s.is_empty()))
        .unwrap_or("");
    if !obfs_password.is_empty()
        && (obfs_type == "salamander" || obfs_type == "gecko" || obfs_type.is_empty())
    {
        let mut settings = obj(vec![]);
        if obfs_type == "gecko" {
            let min_p = match parse_int_str(p.get("minPacketSize").unwrap_or("")) {
                Some(n) if n != 0.0 && !n.is_nan() => n,
                _ => 512.0,
            };
            let max_p = match parse_int_str(p.get("maxPacketSize").unwrap_or("")) {
                Some(n) if n != 0.0 && !n.is_nan() => n,
                _ => 1200.0,
            };
            set(
                &mut settings,
                "packetSize",
                sv(format!(
                    "{}-{}",
                    js_number_to_string(min_p.min(max_p)),
                    js_number_to_string(min_p.max(max_p))
                )),
            );
        }
        set(&mut settings, "password", sv(obfs_password));
        hy_udp.push(obj(vec![
            ("type", sv("salamander")),
            ("settings", settings),
        ]));
    }
    if let Some(mport) = qstr(&p, "mport") {
        // String(parseInt(hopInterval) || 30)
        let interval = match parse_int_str(p.get("hopInterval").unwrap_or("")) {
            Some(n) if n != 0.0 && !n.is_nan() => js_number_to_string(n),
            _ => "30".to_string(),
        };
        hy_udp.push(obj(vec![
            ("type", sv("udphop")),
            (
                "settings",
                obj(vec![
                    ("interval", sv(interval)),
                    ("mode", sv("intervallocal,intervalremote")),
                    ("remotePorts", sv(mport)),
                ]),
            ),
        ]));
    }
    if !hy_udp.is_empty() {
        set(&mut hy_fm, "udp", arr(hy_udp));
    }
    if hy_fm.as_object().map(|m| !m.is_empty()).unwrap_or(false) {
        set(&mut ss, "finalmask", hy_fm);
    }

    Ok(obj(vec![
        ("tag", sv("proxy")),
        ("protocol", sv("hysteria")),
        ("settings", hy2_settings),
        ("streamSettings", ss),
    ]))
}

fn parse_masque(uri: &str) -> Result<Value, String> {
    let u = Url::parse(&to_https_uri(uri)).map_err(|_| "Invalid URL".to_string())?;
    let p = QueryParams::from_url(&u);
    let mq_host = unwrap_ipv6(u.host_str().unwrap_or("")).to_string();
    let port = url_port_or(&u, 443);
    let mut mq_settings = obj(vec![("address", sv(mq_host.clone())), ("port", port)]);
    let mq_dns = trimmed_nonempty(p.get("dns").unwrap_or(""));
    if !mq_dns.is_empty() {
        set(
            &mut mq_settings,
            "remoteDNS",
            arr(mq_dns.into_iter().map(sv).collect()),
        );
    }
    let mut masque = obj(vec![]);
    if let Some(host) = qstr(&p, "host") {
        set(&mut masque, "host", sv(host));
    }
    if let Some(path) = qstr(&p, "path") {
        set(&mut masque, "path", sv(path));
    }
    let wpub = p
        .get("publickey")
        .filter(|s| !s.is_empty())
        .or_else(|| p.get("wpub").filter(|s| !s.is_empty()))
        .unwrap_or("")
        .to_string();
    let mut wpk = p
        .get("wpk")
        .filter(|s| !s.is_empty())
        .unwrap_or("")
        .to_string();
    if wpk.is_empty() && !wpub.is_empty() && !u.username().is_empty() {
        wpk = decode_uri_component(u.username())?;
    }
    if !wpk.is_empty() {
        let mut warp = obj(vec![("privateKey", sv(wpk.clone()))]);
        if !wpub.is_empty() {
            set(&mut warp, "publicKey", sv(wpub));
        }
        let addr_raw = qstr(&p, "address").unwrap_or("172.16.0.2/32");
        set(
            &mut warp,
            "address",
            arr(trimmed_nonempty(addr_raw).into_iter().map(sv).collect()),
        );
        set(&mut masque, "warp", warp);
    } else {
        if !u.username().is_empty() {
            set(&mut masque, "user", sv(decode_uri_component(u.username())?));
        }
        if let Some(pw) = u.password().filter(|s| !s.is_empty()) {
            set(&mut masque, "pass", sv(decode_uri_component(pw)?));
        }
    }
    if let Some(headers_raw) = qstr(&p, "headers") {
        if let Ok(hdr) = serde_json::from_str::<Value>(headers_raw) {
            if hdr.is_object() {
                set(&mut masque, "headers", hdr);
            }
        }
    }
    let sni_fallback = if !wpk.is_empty() {
        "consumer-masque.cloudflareclient.com".to_string()
    } else {
        match get(&masque, "host").and_then(Value::as_str) {
            Some(h) if !h.is_empty() => h.to_string(),
            _ => mq_host.clone(),
        }
    };
    let server_name = qstr(&p, "sni")
        .map(|s| s.to_string())
        .unwrap_or(sni_fallback);
    let mut tls = obj(vec![("serverName", sv(server_name))]);
    if let Some(alpn) = qstr(&p, "alpn") {
        set(
            &mut tls,
            "alpn",
            arr(trimmed_nonempty(alpn).into_iter().map(sv).collect()),
        );
    }
    if let Some(fp) = qstr(&p, "fp") {
        set(&mut tls, "fingerprint", sv(fp));
    }
    if let Some(vcn) = qstr(&p, "vcn") {
        set(&mut tls, "verifyPeerCertByName", sv(vcn));
    }
    if let Some(pcs) = qstr(&p, "pcs") {
        set(&mut tls, "pinnedPeerCertSha256", sv(pcs));
    }
    let ss = obj(vec![
        ("network", sv("masque")),
        ("security", sv("tls")),
        ("tlsSettings", tls),
        ("masqueSettings", masque),
        ("sockopt", direct_sockopt()),
    ]);
    Ok(obj(vec![
        ("tag", sv("proxy")),
        ("protocol", sv("masque")),
        ("settings", mq_settings),
        ("streamSettings", ss),
    ]))
}

fn parse_socks(uri: &str) -> Result<Value, String> {
    let u = Url::parse(&to_https_uri(uri)).map_err(|_| "Invalid URL".to_string())?;
    let mut server = obj(vec![
        ("address", sv(unwrap_ipv6(u.host_str().unwrap_or("")))),
        ("port", url_port_or(&u, 443)),
    ]);
    if !u.username().is_empty() {
        let user = decode_uri_component(u.username())?;
        let pass = decode_uri_component(u.password().unwrap_or(""))?;
        set(&mut server, "user", sv(user));
        set(&mut server, "pass", sv(pass));
    }
    Ok(obj(vec![
        ("tag", sv("proxy")),
        ("protocol", sv("socks")),
        ("settings", server),
        (
            "streamSettings",
            obj(vec![("network", sv("tcp")), ("sockopt", direct_sockopt())]),
        ),
    ]))
}

fn parse_http(uri: &str) -> Result<Value, String> {
    let u = Url::parse(uri).map_err(|_| "Invalid URL".to_string())?;
    let is_https = u.scheme() == "https";
    let host = unwrap_ipv6(u.host_str().unwrap_or("")).to_string();
    let port = url_port_or(&u, if is_https { 443 } else { 80 });
    let mut server = obj(vec![("address", sv(host.clone())), ("port", port)]);
    if !u.username().is_empty() {
        let user = decode_uri_component(u.username())?;
        let pass = decode_uri_component(u.password().unwrap_or(""))?;
        set(&mut server, "user", sv(user));
        set(&mut server, "pass", sv(pass));
    }
    let mut ss = obj(vec![
        ("network", sv("tcp")),
        ("security", sv(if is_https { "tls" } else { "none" })),
        ("sockopt", direct_sockopt()),
    ]);
    if is_https {
        set(&mut ss, "tlsSettings", obj(vec![("serverName", sv(host))]));
    }
    Ok(obj(vec![
        ("tag", sv("proxy")),
        ("protocol", sv("http")),
        ("settings", server),
        ("streamSettings", ss),
    ]))
}

/// Result of parsing a single URI.
pub struct ParsedOutbound {
    pub outbound: Value,
    pub is_direct_only: bool,
}

/// Parses one node URI into its `proxy` outbound (before the final
/// mux/fragment touches, which `config.rs` applies). `Err` carries the JS
/// error message (without the "Unable to parse URI: " prefix).
pub fn parse_outbound(uri: &str, settings: &Value) -> Result<ParsedOutbound, String> {
    let is_direct_only = is_direct_only_uri(uri);
    let outbound = if is_direct_only {
        obj(vec![
            ("tag", sv("proxy")),
            ("protocol", sv("freedom")),
            ("streamSettings", obj(vec![("sockopt", direct_sockopt())])),
        ])
    } else if uri.starts_with("vmess://") {
        parse_vmess(uri, settings)?
    } else if uri.starts_with("vless://") || uri.starts_with("trojan://") {
        parse_vless_trojan(uri)?
    } else if uri.starts_with("ss://") || uri.starts_with("shadowsocks://") {
        parse_shadowsocks(uri)?
    } else if uri.starts_with("wg://") || uri.starts_with("wireguard://") {
        parse_wireguard(uri, settings)?
    } else if uri.starts_with("hy2://") || uri.starts_with("hysteria2://") {
        parse_hysteria2(uri)?
    } else if uri.starts_with("masque://") {
        parse_masque(uri)?
    } else if uri.starts_with("socks://") || uri.starts_with("socks5://") {
        parse_socks(uri)?
    } else if uri.starts_with("http://") || uri.starts_with("https://") {
        parse_http(uri)?
    } else {
        return Err(String::new()); // sentinel: unsupported/malformed (no prefix)
    };
    Ok(ParsedOutbound {
        outbound,
        is_direct_only,
    })
}
