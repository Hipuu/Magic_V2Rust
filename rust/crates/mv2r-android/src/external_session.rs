//! Port of `ExternalSession.java` plus the pure parts of `ExternalAssets.java`:
//! control from other apps and websites through
//! `magicv2ray://connect?uri=..&name=..&exclude=..`, `magicv2ray://disconnect`
//! and the explicit intent / broadcast actions.
//!
//! A connect request is only ever a *request*: it is parked in memory, handed
//! to the WebUI (which owns config generation and shows the confirmation) and
//! never acted on by itself. Trusted apps ("always allow") are tied to their
//! signing certificate; the overrides fingerprint is the SHA-256 of the
//! key-sorted, whitespace-free canonical JSON, quoted like Android's
//! `JSONObject.quote` (which escapes `/` as `\/`), so fingerprints of apps the
//! Java version already trusts stay valid.
//!
//! `Context`, `PackageManager`, `SharedPreferences`, notifications, the
//! `ExternalAssets` file store, `ExternalApi`/`ProxyNotifier`/`VpnController`
//! calls and root scripts are behind the [`SessionHost`] trait; everything
//! deciding (identity rules, validation, overrides sanitising, trust records,
//! session metadata/TTL/boot checks, the exact shell snippets) lives here and
//! is host-testable.

use crate::external_app_log::K_REVOKED;
use crate::external_nodes;
use crate::nonroot_env;
use crate::org_json;
use crate::remote_json;
use crate::shell_quote::sq;
use regex::Regex;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

pub const ACTION_CONNECT: &str = "com.huskydg.magicv2ray.action.CONNECT";
pub const ACTION_DISCONNECT: &str = "com.huskydg.magicv2ray.action.DISCONNECT";
/// Our own notification: "an app wants to connect, tap to review" (the request is already parked).
pub const ACTION_REVIEW: &str = "com.huskydg.magicv2ray.action.REVIEW";
pub const INTENT_ACTION_VIEW: &str = "android.intent.action.VIEW";
pub const EXTRA_REFERRER: &str = "android.intent.extra.REFERRER";
pub const EXTRA_REFERRER_NAME: &str = "android.intent.extra.REFERRER_NAME";

pub const EXTRA_URI: &str = "uri";
pub const EXTRA_NAME: &str = "name";
pub const EXTRA_EXCLUDE: &str = "exclude";
pub const EXTRA_OVERRIDES: &str = "overrides";
pub const EXTRA_OVERRIDES_URI: &str = "overridesUri";
pub const EXTRA_ASSETS: &str = "assets";

pub const BASE_FILE: &str = "config.base.json";
pub const SESSION_EXCLUDE_FILE: &str = "excludelist.session.txt";

/// Inline overrides (extra / deep link): ceiling on the decoded JSON text.
pub const MAX_OVERRIDES: i64 = 256 * 1024;
pub const PREFS: &str = "ext_session";
pub const TRUST_PREFS: &str = "ext_trust";
pub const K_SESSION: &str = "session";
/// A parked request expires after 10 minutes.
pub const PENDING_TTL_MS: i64 = 10 * 60_000;
/// Too young a session is left alone by [`ExternalSession::abandon`], its engine may still be starting.
pub const MIN_AGE_BEFORE_ABANDON_MS: i64 = 15_000;
pub const MAX_URI: usize = 8192;
pub const MAX_NAME: usize = 60;
pub const MAX_EXCLUDE: usize = 8;
pub const MAX_EXCLUDE_OVERRIDE: usize = 500;
pub const MAX_CUSTOM_OUTBOUNDS: usize = 64;
pub const CUSTOM_OUTBOUND_NAME_PATTERN: &str = r"^[A-Za-z0-9_.-]{1,32}$";
pub const PKG_RE: &str = r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$";
pub const REVIEW_CHANNEL: &str = "mv_ext";
pub const REVIEW_NOTIF_ID: i32 = 2;

pub const STUB_DIR: &str = "/mnt/runtime/magicv2ray";
pub const DATADIR: &str = "/data/adb/magic_v2ray";
pub const HELPER: &str = "/data/adb/modules/magic_v2ray/bin/xhuskydg_helper";

// ---- ExternalAssets.java limits
pub const MAX_OVERRIDES_FILE_BYTES: i64 = 64 * 1024 * 1024;
pub const MAX_ASSET_BYTES: i64 = 64 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: i64 = 512 * 1024 * 1024;
pub const MAX_FILES: usize = 32;
pub const STAGE_TTL_MS: i64 = 10 * 60_000;

/// `(key, type)` whitelist of `ExternalSession.TRAFFIC_KEYS`, in pick order.
pub const TRAFFIC_KEYS: [(&str, &str); 29] = [
    ("loglevel", "e:debug|info|warning|error|none"),
    ("sniffing", "b"),
    ("routeOnly", "b"),
    ("queryStrategy", "e:UseIP|UseIPv4|UseIPv6|UseSystem"),
    ("dnsViaProxy", "b"),
    ("hijackDns", "b"),
    ("mux", "b"),
    ("mux_connections", "i:1:1024"),
    ("fragment", "b"),
    ("fragment_packets", "s:32"),
    ("fragment_length", "s:32"),
    ("fragment_interval", "s:32"),
    ("fragment_maxsplit", "s:32"),
    ("auto_spoof_sni", "b"),
    ("tcpFastOpen", "b"),
    ("mtu", "i:1280:9000"),
    ("localDns", "b"),
    ("fakeDnsLocal", "b"),
    ("foreignDns", "s:4000"),
    ("directDns", "s:500"),
    ("directDnsDomains", "s:8000"),
    ("dnsOutboundDomain", "s:2000"),
    ("dnsDisableCache", "b"),
    ("dnsServeStale", "b"),
    ("dnsServeExpiredTTL", "i:0:86400"),
    ("dnsDisableFallback", "b"),
    ("dnsDisableFallbackIfMatch", "b"),
    ("dnsParallelQuery", "b"),
    ("dnsUseSystemHosts", "b"),
];

/// `(key, type)` whitelist of `ExternalSession.NETWORK_KEYS`, in pick order.
pub const NETWORK_KEYS: [(&str, &str); 7] = [
    ("networkMode", "i:0:2"),
    ("allowTether", "b"),
    ("enableIPv6", "b"),
    ("enableIPv6ULA", "b"),
    ("bypassVpnService", "b"),
    ("upstreamIface", "s:32"),
    ("lanProxyCidrs", "s:2000"),
];

pub const BUILTIN_TAGS: [&str; 4] = ["proxy", "direct", "block", "drop"];
pub const IFACE_RE: &str = r"^[A-Za-z0-9_.:+-]{1,15}$";
pub const DOMAIN_RE: &str = r"^[A-Za-z0-9*_.-]{1,253}$";
pub const HOST_MATCHER_RE: &str = r"^(?:domain|full|keyword|geosite):[A-Za-z0-9*_.@!-]{1,240}$|^ext:[A-Za-z0-9_.-]{1,64}\.dat:[A-Za-z0-9_.@!-]{1,100}$";
pub const IP_RE: &str = r"^[0-9A-Fa-f:.]{2,45}$";
pub const CIDR_LIST_RE: &str = r"^[0-9A-Fa-f:./ \t\n\x0B\x0C\r]*$";

fn re(cell: &'static OnceLock<Regex>, pattern: &'static str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("valid regex"))
}

fn pkg_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, PKG_RE)
}
fn iface_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, IFACE_RE)
}
fn domain_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, DOMAIN_RE)
}
fn host_matcher_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, HOST_MATCHER_RE)
}
fn ip_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, IP_RE)
}
fn cidr_list_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, CIDR_LIST_RE)
}
fn custom_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, CUSTOM_OUTBOUND_NAME_PATTERN)
}
/// Java `[,\s;]+` (ASCII whitespace).
fn split_exclude_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, r"[,\t\n\x0B\x0C\r ;]+")
}
/// Java `[,\s]+` (ASCII whitespace).
fn split_process_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, r"[,\t\n\x0B\x0C\r ]+")
}
/// `ExternalAssets.ID_RE`.
fn stage_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, r"^[0-9a-f]{16}$")
}

// ------------------------------------------------------------------ helpers

/// Java `String.length()` in UTF-16 code units.
fn java_len(s: &str) -> usize {
    external_nodes::java_len(s)
}

fn java_trim(s: &str) -> &str {
    external_nodes::java_trim(s)
}

fn truncate_java(s: &str, max: usize) -> String {
    if java_len(s) <= max {
        return s.to_string();
    }
    let units: Vec<u16> = s.encode_utf16().take(max).collect();
    String::from_utf16_lossy(&units)
}

/// `ExternalSession.clean`: runs of control characters (`\p{Cntrl}`) become
/// one space, Java `trim()`, then truncate to `max` UTF-16 code units.
pub fn clean(s: Option<&str>, max: usize) -> String {
    let Some(s) = s else {
        return String::new();
    };
    let mut cleaned = String::with_capacity(s.len());
    let mut in_run = false;
    for c in s.chars() {
        let code = c as u32;
        let control = code <= 0x1f || (0x7f..=0x9f).contains(&code);
        if control {
            if !in_run {
                cleaned.push(' ');
                in_run = true;
            }
        } else {
            in_run = false;
            cleaned.push(c);
        }
    }
    let trimmed = java_trim(&cleaned);
    truncate_java(trimmed, max)
}

/// SHA-256 hex (lower-case) of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Android `JSONObject.quote`: like `JSONStringer.string`, escapes `"`, `\` and
/// `/` (`\/`), `\b \f \n \r \t`, other chars `<= U+001F` as `\uXXXX`.
pub fn android_json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' | '\\' | '/' => {
                out.push('\\');
                out.push(c);
            }
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) <= 0x1f => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn java_string_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn canon_into(v: &Value, out: &mut String) {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| java_string_cmp(a, b));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&android_json_quote(k));
                out.push(':');
                canon_into(&m[k.as_str()], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canon_into(item, out);
            }
            out.push(']');
        }
        Value::String(s) => out.push_str(&android_json_quote(s)),
        other => out.push_str(&org_json::java_to_string(other)),
    }
}

/// `ExternalSession.canon`: key-sorted, whitespace-free text of a JSON value.
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    canon_into(v, &mut out);
    out
}

/// `ExternalSession.overridesHash`: SHA-256 of the canonical overrides, `""`
/// when there is nothing to hash.
pub fn overrides_hash(ov: &Value) -> String {
    let empty = match ov {
        Value::Null => true,
        Value::Object(m) => m.is_empty(),
        _ => false,
    };
    if empty {
        return String::new();
    }
    sha256_hex(canonical_json(ov).as_bytes())
}

/// `ExternalSession.parseExclude`: package names split by `,`, whitespace or
/// `;`, valid package names only, at most [`MAX_EXCLUDE`], no duplicates.
pub fn parse_exclude(raw: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let Some(raw) = raw else {
        return out;
    };
    for s in split_exclude_re().split(raw) {
        if pkg_re().is_match(s) && java_len(s) <= 200 && !out.iter().any(|x| x == s) {
            out.push(s.to_string());
        }
        if out.len() >= MAX_EXCLUDE {
            break;
        }
    }
    out
}

fn opt_string_index(arr: &[Value], i: usize) -> String {
    match arr.get(i) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => org_json::java_to_string(other),
    }
}

// ---- typed whitelist

fn typed(spec: &str, v: &Value) -> Option<Value> {
    if spec == "b" {
        return match v {
            Value::Bool(b) => Some(Value::Bool(*b)),
            _ => None,
        };
    }
    if let Some(rest) = spec.strip_prefix("i:") {
        let mut parts = rest.split(':');
        let min: i64 = parts.next()?.parse().ok()?;
        let max: i64 = parts.next()?.parse().ok()?;
        let Value::Number(n) = v else {
            return None;
        };
        let n = remote_json::number_to_long(n);
        if n >= min && n <= max {
            return Some(Value::from(n));
        }
        return None;
    }
    if let Some(rest) = spec.strip_prefix("s:") {
        let max: usize = rest.parse().ok()?;
        return match v {
            Value::String(s) => Some(Value::String(clean(Some(s), max))),
            _ => None,
        };
    }
    if let Some(rest) = spec.strip_prefix("e:") {
        return match v {
            Value::String(s) if rest.split('|').any(|x| x == s) => Some(Value::String(s.clone())),
            _ => None,
        };
    }
    None
}

fn pick_keys(input: Option<&Map<String, Value>>, allowed: &[(&str, &str)]) -> Map<String, Value> {
    let mut out = Map::new();
    let Some(input) = input else {
        return out;
    };
    for (k, spec) in allowed {
        if k.is_empty() {
            continue;
        }
        let Some(v) = input.get(*k) else {
            continue;
        };
        if let Some(tv) = typed(spec, v) {
            out.insert((*k).to_string(), tv);
        }
    }
    out
}

fn rule_str(r: &Value, k: &str, max: usize) -> String {
    match r.get(k) {
        Some(Value::String(s)) => clean(Some(s), max),
        _ => String::new(),
    }
}

fn rule_port(r: &Value, k: &str) -> String {
    match r.get(k) {
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else {
                String::new()
            }
        }
        Some(Value::String(s)) => clean(Some(s), 200),
        _ => String::new(),
    }
}

fn rule_process(r: &Value) -> String {
    let mut raw: Vec<String> = Vec::new();
    match r.get("process") {
        Some(Value::String(s)) => {
            for t in split_process_re().split(s) {
                raw.push(t.to_string());
            }
        }
        Some(Value::Array(a)) => {
            for i in 0..a.len() {
                raw.push(opt_string_index(a, i));
            }
        }
        _ => return String::new(),
    }
    let mut keep: Vec<String> = Vec::new();
    for t in raw {
        let t = java_trim(&t);
        if t.is_empty() || java_len(t) > 200 {
            continue;
        }
        if (t == "__unknown_apps__" || pkg_re().is_match(t)) && !keep.iter().any(|x| x == t) {
            keep.push(t.to_string());
        }
    }
    keep.join(",")
}

fn rule_list(r: &Value, k: &str) -> String {
    match r.get(k) {
        Some(Value::String(s)) => clean(Some(s), usize::MAX),
        Some(Value::Array(a)) => {
            let mut parts: Vec<String> = Vec::new();
            for i in 0..a.len() {
                let raw = opt_string_index(a, i);
                let e = clean(Some(&raw), usize::MAX)
                    .replace(',', " ")
                    .trim_matches(|c: char| c <= ' ')
                    .to_string();
                if e.is_empty() {
                    continue;
                }
                parts.push(e);
            }
            parts.join(",")
        }
        _ => String::new(),
    }
}

fn sanitize_inner(json: &str) -> Option<Map<String, Value>> {
    let parsed = remote_json::parse(json).ok()?;
    let Value::Object(in_obj) = parsed else {
        return None;
    };
    let mut out = Map::new();
    let in_val = Value::Object(in_obj.clone());

    // ---- traffic
    let traffic = pick_keys(org_json::opt_object(&in_val, "traffic"), &TRAFFIC_KEYS);
    if !traffic.is_empty() {
        out.insert("traffic".into(), Value::Object(traffic));
    }

    // ---- network
    let in_net = org_json::opt_object(&in_val, "network");
    let mut net = pick_keys(in_net, &NETWORK_KEYS);
    if let Some(Value::String(s)) = net.get("lanProxyCidrs") {
        if !cidr_list_re().is_match(s) {
            net.remove("lanProxyCidrs");
        }
    }
    if let Some(Value::String(u)) = net.get("upstreamIface").cloned() {
        if u == "auto_workaround" {
            net.insert("upstreamIface".into(), Value::String("auto".into()));
        } else if u != "auto" && !iface_re().is_match(&u) {
            net.remove("upstreamIface");
        }
    }
    let bi = in_net
        .and_then(|m| m.get("bypassIfaces"))
        .and_then(Value::as_array);
    if let Some(bi) = bi {
        let mut list: Vec<Value> = Vec::new();
        for i in 0..bi.len() {
            if list.len() >= 8 {
                break;
            }
            let n = opt_string_index(bi, i);
            if iface_re().is_match(&n) {
                list.push(Value::String(n));
            }
        }
        net.insert("bypassIfaces".into(), Value::Array(list));
    }
    if !net.is_empty() {
        out.insert("network".into(), Value::Object(net));
    }

    // ---- exclude
    if let Some(in_ex) = org_json::opt_object(&in_val, "exclude") {
        let mut ex = Map::new();
        let mut apps: Vec<Value> = Vec::new();
        if let Some(ia) = in_ex.get("apps").and_then(Value::as_array) {
            for i in 0..ia.len() {
                if apps.len() >= MAX_EXCLUDE_OVERRIDE {
                    break;
                }
                let p = opt_string_index(ia, i);
                if pkg_re().is_match(&p) && java_len(&p) <= 200 {
                    apps.push(Value::String(p));
                }
            }
        }
        ex.insert("apps".into(), Value::Array(apps));
        let ex_val = Value::Object(in_ex.clone());
        let mode = if org_json::opt_str(&ex_val, "mode") == "add" {
            "add"
        } else {
            "replace"
        };
        ex.insert("mode".into(), Value::String(mode.into()));
        let enabled =
            !in_ex.contains_key("enabled") || org_json::opt_bool(&ex_val, "enabled", true);
        ex.insert("enabled".into(), Value::Bool(enabled));
        out.insert("exclude".into(), Value::Object(ex));
    }

    // ---- routing
    if let Some(in_rt) = org_json::opt_object(&in_val, "routing") {
        let in_rt_val = Value::Object(in_rt.clone());
        let mut rt = Map::new();
        let ds = org_json::opt_string(&in_rt_val, "domainStrategy", "");
        if ds == "AsIs" || ds == "IPIfNonMatch" || ds == "IPOnDemand" {
            rt.insert("domainStrategy".into(), Value::String(ds));
        }
        let mut custom_names: Vec<String> = Vec::new();
        if let Some(io) = in_rt.get("outbounds").and_then(Value::as_array) {
            let mut outs: Vec<Value> = Vec::new();
            for item in io {
                if outs.len() >= MAX_CUSTOM_OUTBOUNDS {
                    break;
                }
                let Some(ob) = item.as_object() else {
                    continue;
                };
                let (Some(Value::String(nm)), Some(Value::String(uv))) =
                    (ob.get("name"), ob.get("uri"))
                else {
                    continue;
                };
                let u = java_trim(uv).to_string();
                if !custom_name_re().is_match(nm)
                    || BUILTIN_TAGS.contains(&nm.to_ascii_lowercase().as_str())
                {
                    continue;
                }
                if custom_names.iter().any(|x| x == nm)
                    || !external_nodes::valid_custom_outbound_uri(Some(&u))
                {
                    continue;
                }
                custom_names.push(nm.clone());
                let mut o = Map::new();
                o.insert("name".into(), Value::String(nm.clone()));
                o.insert("uri".into(), Value::String(u));
                outs.push(Value::Object(o));
            }
            if !outs.is_empty() {
                rt.insert("outbounds".into(), Value::Array(outs));
            }
        }
        if let Some(ir) = in_rt.get("rules").and_then(Value::as_array) {
            let mut rules: Vec<Value> = Vec::new();
            for r in ir {
                let Some(robj) = r.as_object() else {
                    continue;
                };
                let _ = robj;
                let tag = rule_str(r, "outboundTag", 64);
                let builtin = BUILTIN_TAGS.contains(&tag.as_str());
                let custom = !builtin && custom_names.iter().any(|x| x == &tag);
                if !custom && !builtin {
                    continue;
                }
                let mut o = Map::new();
                o.insert("remarks".into(), Value::String(rule_str(r, "remarks", 80)));
                o.insert("locked".into(), Value::Bool(false));
                o.insert("domain".into(), Value::String(rule_list(r, "domain")));
                o.insert("ip".into(), Value::String(rule_list(r, "ip")));
                o.insert("port".into(), Value::String(rule_port(r, "port")));
                o.insert(
                    "protocol".into(),
                    Value::String(rule_str(r, "protocol", 100)),
                );
                o.insert("sourceIP".into(), Value::String(rule_list(r, "sourceIP")));
                o.insert(
                    "sourcePort".into(),
                    Value::String(rule_port(r, "sourcePort")),
                );
                o.insert("network".into(), Value::String(rule_str(r, "network", 20)));
                o.insert("process".into(), Value::String(rule_process(r)));
                o.insert(
                    "outboundTag".into(),
                    Value::String(if custom { format!("ext:{tag}") } else { tag }),
                );
                let enabled =
                    !robj.contains_key("enabled") || org_json::opt_bool(r, "enabled", true);
                o.insert("enabled".into(), Value::Bool(enabled));
                if custom {
                    o.insert("ext".into(), Value::Bool(true));
                }
                rules.push(Value::Object(o));
            }
            rt.insert("rules".into(), Value::Array(rules));
            let mode = if org_json::opt_str(&in_rt_val, "mode") == "prepend" {
                "prepend"
            } else {
                "replace"
            };
            rt.insert("mode".into(), Value::String(mode.into()));
        }
        if !rt.is_empty() {
            out.insert("routing".into(), Value::Object(rt));
        }
    }

    // ---- hosts
    if let Some(in_ho) = org_json::opt_object(&in_val, "hosts") {
        let in_ho_val = Value::Object(in_ho.clone());
        if let Some(he) = org_json::opt_object(&in_ho_val, "entries") {
            let mut entries = Map::new();
            for (dom, v) in he {
                if !domain_re().is_match(dom) && !host_matcher_re().is_match(dom) {
                    continue;
                }
                let mut ips: Vec<Value> = Vec::new();
                match v {
                    Value::String(s) => {
                        if ip_re().is_match(s) {
                            ips.push(Value::String(s.clone()));
                        }
                    }
                    Value::Array(a) => {
                        for i in 0..a.len() {
                            let ip = opt_string_index(a, i);
                            if ip_re().is_match(&ip) {
                                ips.push(Value::String(ip));
                            }
                        }
                    }
                    _ => {}
                }
                if !ips.is_empty() {
                    entries.insert(dom.clone(), Value::Array(ips));
                }
            }
            let mut hosts = Map::new();
            hosts.insert("entries".into(), Value::Object(entries));
            let mode = if org_json::opt_str(&in_ho_val, "mode") == "merge" {
                "merge"
            } else {
                "replace"
            };
            hosts.insert("mode".into(), Value::String(mode.into()));
            out.insert("hosts".into(), Value::Object(hosts));
        }
    }

    Some(out)
}

/// Android `Base64.decode(raw, URL_SAFE | NO_WRAP | NO_PADDING)` (accepts
/// both alphabets; rejects whitespace and other characters, trailing `=`
/// padding is tolerated).
fn decode_base64_url(raw: &str) -> Option<Vec<u8>> {
    let bytes = raw.as_bytes();
    let mut end = bytes.len();
    let mut pad = 0;
    while end > 0 && bytes[end - 1] == b'=' && pad < 2 {
        end -= 1;
        pad += 1;
    }
    if bytes[..end].contains(&b'=') {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let rem = end % 4;
    if rem == 1 {
        return None;
    }
    if pad > 0 && (rem + pad) % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(end / 4 * 3 + 2);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in &bytes[..end] {
        let v = val(b)?;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // Leftover bits must be zero padding like every standard decoder; Android's
    // decoder ignores them as well.
    Some(out)
}

/// `ExternalSession.sanitizeOverrides(raw)`: ceiling [`MAX_OVERRIDES`].
pub fn sanitize_overrides(raw: Option<&str>) -> Value {
    sanitize_overrides_max(raw, MAX_OVERRIDES)
}

/// `ExternalSession.sanitizeOverrides(raw, maxChars)`: decodes (raw JSON or
/// base64url JSON) and normalises the overrides of a request into what the
/// WebUI may apply: only whitelisted keys of the right type and range survive.
pub fn sanitize_overrides_max(raw: Option<&str>, max_chars: i64) -> Value {
    let Some(raw) = raw else {
        return Value::Object(Map::new());
    };
    let trimmed = java_trim(raw);
    if trimmed.is_empty() || (java_len(trimmed) as i64) > max_chars.saturating_mul(2) {
        return Value::Object(Map::new());
    }
    let json = if trimmed.starts_with('{') {
        trimmed.to_string()
    } else {
        let Some(decoded) = decode_base64_url(trimmed) else {
            return Value::Object(Map::new());
        };
        String::from_utf8_lossy(&decoded).into_owned()
    };
    if (java_len(&json) as i64) > max_chars {
        return Value::Object(Map::new());
    }
    match sanitize_inner(&json) {
        Some(m) => Value::Object(m),
        None => Value::Object(Map::new()),
    }
}

// ------------------------------------------------------------------ intents

/// The subset of `android.content.Intent` the external session rules inspect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ExtraValue {
    Str(String),
    StrArray(Vec<String>),
    #[default]
    Other,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Intent {
    pub action: Option<String>,
    pub data: Option<String>,
    pub extras: Vec<(String, ExtraValue)>,
}

impl Intent {
    pub fn new(action: &str) -> Self {
        Self {
            action: Some(action.to_string()),
            data: None,
            extras: Vec::new(),
        }
    }
    pub fn with_data(mut self, data: &str) -> Self {
        self.data = Some(data.to_string());
        self
    }
    pub fn put_str(mut self, key: &str, value: &str) -> Self {
        self.extras
            .push((key.to_string(), ExtraValue::Str(value.to_string())));
        self
    }
    pub fn put_str_array(mut self, key: &str, values: &[&str]) -> Self {
        self.extras.push((
            key.to_string(),
            ExtraValue::StrArray(values.iter().map(|s| s.to_string()).collect()),
        ));
        self
    }
    pub fn put_other(mut self, key: &str) -> Self {
        self.extras.push((key.to_string(), ExtraValue::Other));
        self
    }
    pub fn has_extra(&self, key: &str) -> bool {
        self.extras.iter().any(|(k, _)| k == key)
    }
    pub fn get_string_extra(&self, key: &str) -> Option<&str> {
        self.extras.iter().find_map(|(k, v)| match (k == key, v) {
            (true, ExtraValue::Str(s)) => Some(s.as_str()),
            _ => None,
        })
    }
    pub fn get_string_array_extra(&self, key: &str) -> Option<&[String]> {
        self.extras.iter().find_map(|(k, v)| match (k == key, v) {
            (true, ExtraValue::StrArray(a)) => Some(a.as_slice()),
            _ => None,
        })
    }
}

/// Android `Uri.getScheme` of a raw URI string (the part before `:` when it
/// is a valid scheme, `None` otherwise).
pub fn uri_scheme(raw: &str) -> Option<&str> {
    let colon = raw.find(':')?;
    let scheme = &raw[..colon];
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        Some(scheme)
    } else {
        None
    }
}

/// `ExternalSession.callerOf`: package of the app that started `intent`, or
/// `None` when unknown. The system referrer is only used when the intent
/// carries neither `EXTRA_REFERRER` nor `EXTRA_REFERRER_NAME` (those override
/// `Activity.getReferrer()` and any caller can set them).
pub fn caller_of(
    intent: Option<&Intent>,
    referrer: Option<&str>,
    own_package: &str,
) -> Option<String> {
    let intent = intent?;
    if intent.has_extra(EXTRA_REFERRER) || intent.has_extra(EXTRA_REFERRER_NAME) {
        return None;
    }
    let r = referrer?;
    if uri_scheme(r) != Some("android-app") {
        return None;
    }
    // Uri.getAuthority(): after "scheme://" up to '/', '?' or '#'.
    let rest = r.split_once("://")?.1;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let pkg = &rest[..end];
    if pkg.is_empty() || pkg == own_package {
        return None;
    }
    Some(pkg.to_string())
}

/// `ExternalSession.excludeExtra`: a string array extra joined with commas,
/// else the string extra.
fn exclude_extra(intent: &Intent) -> Option<String> {
    if let Some(arr) = intent.get_string_array_extra(EXTRA_EXCLUDE) {
        return Some(arr.join(","));
    }
    intent.get_string_extra(EXTRA_EXCLUDE).map(str::to_string)
}

/// `ExternalSession.hasFileParts`: does this intent carry files
/// (`overridesUri`, `assets`) on a connect action?
pub fn has_file_parts(intent: Option<&Intent>) -> bool {
    let Some(i) = intent else {
        return false;
    };
    if i.action.as_deref() != Some(ACTION_CONNECT) {
        return false;
    }
    let a = i.get_string_extra(EXTRA_OVERRIDES_URI);
    let b = i.get_string_extra(EXTRA_ASSETS);
    a.is_some_and(|s| !java_trim(s).is_empty()) || b.is_some_and(|s| !java_trim(s).is_empty())
}

// ------------------------------------------------------------------ host trait

/// String resources `ExternalSession.notifyPending` reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrRes {
    ExtReviewChannel,
    ExtUnknownApp,
    ExtUnnamed,
    ExtReviewTitle,
    ExtReviewText,
}

/// `RootShell.Result`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExecResult {
    pub code: i32,
    pub out: String,
    pub err: String,
}

impl ExecResult {
    pub fn new(code: i32, out: impl Into<String>, err: impl Into<String>) -> Self {
        Self {
            code,
            out: out.into(),
            err: err.into(),
        }
    }
    pub fn ok(&self) -> bool {
        self.code == 0
    }
}

/// Platform side of `ExternalSession`: `Context`, `PackageManager`,
/// `SharedPreferences`, notifications, `ExternalAssets` files, the external
/// node grants / app log, and the engine notifications/restarts.
pub trait SessionHost {
    fn now_ms(&mut self) -> i64;
    /// `Settings.Global.getInt(cr, "boot_count", -1)`; -1 when unreadable.
    fn boot_count(&mut self) -> i32;
    fn is_non_root(&mut self) -> bool;
    fn package_name(&mut self) -> String;
    /// `labelOf(c, pkg)`: application label, or `pkg` when not installed.
    fn label_of(&mut self, pkg: &str) -> String;
    /// Whether `pkg` handles `VIEW https://example.com` (CATEGORY_BROWSABLE).
    fn is_browser(&mut self, pkg: &str) -> bool;
    fn is_installed(&mut self, _pkg: &str) -> bool {
        false
    }
    /// Raw `Signature.toByteArray()` values of the package (`None` = not
    /// installed / signing info unavailable).
    fn signing_certs(&mut self, _pkg: &str) -> Option<Vec<Vec<u8>>> {
        None
    }
    fn string(&mut self, _res: StrRes) -> String {
        String::new()
    }
    fn pref_get(&mut self, _prefs: &str, _key: &str) -> Option<String> {
        None
    }
    fn pref_put(&mut self, _prefs: &str, _key: &str, _value: &str) {}
    fn pref_remove(&mut self, _prefs: &str, _key: &str) {}
    fn pref_all(&mut self, _prefs: &str) -> Vec<(String, String)> {
        Vec::new()
    }
    /// `ExternalAssets.newId()`: 8 random bytes as 16 lower-case hex digits.
    fn new_stage_id(&mut self) -> String {
        new_stage_id()
    }
    /// `ExternalAssets.readOverridesText`: `Err(message)` is the `FileError` text.
    fn read_overrides_file(&mut self, _uri: &str) -> Result<String, String> {
        Err("cannot open file".to_string())
    }
    /// `ExternalAssets.stage`: returns the `[{name,size,sha256}]` metadata;
    /// `Err(message)` is the `FileError` text.
    fn stage_assets(&mut self, _stage_id: &str, _raw: &str) -> Result<Vec<Value>, String> {
        Ok(Vec::new())
    }
    fn discard_asset(&mut self, _stage_id: &str) {}
    /// `ExternalAssets.install`: `None` = ok, `Some(reason)` = error text.
    fn install_assets(&mut self, _stage_id: &str) -> Option<String> {
        Some("no staged files".to_string())
    }
    fn sweep_assets(&mut self) {}
    /// `purgeNonRootDir`: deletes `<cacheDir>/override` (and the staged assets).
    fn delete_nonroot_override_dir(&mut self) {}
    /// `NonRootEnv.overrideDir(c).getPath()`.
    fn nonroot_override_dir(&mut self) -> String {
        "override".to_string()
    }
    /// `NonRootEnv.datadir(c).getPath()`.
    fn nonroot_datadir(&mut self) -> String {
        "data".to_string()
    }
    /// `RootShell.run(script, timeoutMs)`.
    fn root_run(&mut self, _script: &str, _timeout_ms: u64) -> ExecResult {
        ExecResult::default()
    }
    /// `VpnController.handle(app, null, "restart")`.
    fn vpn_restart(&mut self) {}
    /// `ProxyNotifier.showRoot(app, running)`.
    fn show_root_notification(&mut self, _running: bool) {}
    /// `ProxyNotifier.stopEngine(app)`.
    fn stop_engine(&mut self) {}
    /// `ExternalSession.pingUi` (refreshes a live WebUI).
    fn ping_ui(&mut self) {}
    fn notify_review(&mut self, _who: &str, _name: &str) {}
    fn cancel_review(&mut self) {}
    /// `ExternalNodes.revoke(c, pkg)`: drops the permanent grant pref and the
    /// in-memory "allow once" grant.
    fn revoke_node_access(&mut self, _pkg: &str) {}
    /// `ExternalAppLog.add(c, pkg, kind, detail)`.
    fn app_log_add(&mut self, _pkg: &str, _kind: &str, _detail: &str) {}
    /// `ExternalNodes.permanentGrants(c)`: `(pkg, {level, since})` in order.
    fn permanent_node_grants(&mut self) -> Vec<(String, Value)> {
        Vec::new()
    }
    /// `ExternalAppLog.packages(c)`: `(pkg, first_ts)`.
    fn app_log_packages(&mut self) -> Vec<(String, i64)> {
        Vec::new()
    }
    /// `ExternalApi.sessionEnded(app, state)`.
    fn session_ended(&mut self, _state: &Value) {}
}

/// `ExternalAssets.newId`: 8 random bytes as 16 lower-case hex digits.
pub fn new_stage_id() -> String {
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `ExternalAssets.limits()` (`getInfo`).
pub fn asset_limits_json() -> Value {
    let mut m = Map::new();
    m.insert(
        "overridesFileBytes".into(),
        Value::from(MAX_OVERRIDES_FILE_BYTES),
    );
    m.insert("assetBytes".into(), Value::from(MAX_ASSET_BYTES));
    m.insert("assetsTotalBytes".into(), Value::from(MAX_TOTAL_BYTES));
    m.insert("assetFiles".into(), Value::from(MAX_FILES as i64));
    m.insert("rules".into(), Value::String("unlimited".into()));
    m.insert("hosts".into(), Value::String("unlimited".into()));
    Value::Object(m)
}

/// `ExternalAssets.discard` treats anything that is not a 16-hex-digit id as
/// unknown (no-op).
pub fn valid_stage_id(id: &str) -> bool {
    stage_id_re().is_match(id)
}

/// `ExternalAssets.checkedUri`: a `content://` URI with an authority, not
/// belonging to Magic V2Ray itself and present in the ClipData/data grant set.
/// Returns the error text (`FileError.getMessage()`), or `Ok(uri)`.
pub fn checked_asset_uri(
    raw: Option<&str>,
    package_name: &str,
    granted: &[String],
) -> Result<String, String> {
    let raw = match raw {
        Some(r) if !java_trim(r).is_empty() => java_trim(r),
        _ => return Err("empty file uri".to_string()),
    };
    let scheme = uri_scheme(raw);
    let authority = raw
        .split_once("://")
        .map(|(_, rest)| {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            &rest[..end]
        })
        .unwrap_or("");
    if !scheme.is_some_and(|s| s.eq_ignore_ascii_case("content")) || authority.is_empty() {
        return Err("only content:// uris are accepted".to_string());
    }
    if authority.starts_with(package_name) {
        return Err("this uri belongs to Magic V2Ray itself".to_string());
    }
    if !granted.iter().any(|g| g == raw) {
        return Err(
            "uri not granted: add it to the intent's ClipData with FLAG_GRANT_READ_URI_PERMISSION"
                .to_string(),
        );
    }
    Ok(raw.to_string())
}

// ------------------------------------------------------------------ session

/// State of `ExternalSession` (parked request, last taken request, last file
/// error). One instance per app process; preferences live in the host.
#[derive(Debug, Default)]
pub struct ExternalSession {
    pending_json: String,
    pending_ts: i64,
    pending_trustable: bool,
    pending_caller: String,
    pending_ov_hash: String,
    pending_stage_id: String,
    last_taken_trustable: Option<String>,
    last_taken_ov_hash: String,
    last_error: String,
}

impl ExternalSession {
    pub fn new() -> Self {
        Self::default()
    }

    // ---- who is calling

    /// `ExternalSession.signature`: SHA-256 of each signing certificate
    /// (hex), sorted and joined with commas; `""` when none.
    pub fn signature(host: &mut dyn SessionHost, pkg: &str) -> String {
        match host.signing_certs(pkg) {
            Some(certs) => signature_from_certs(&certs),
            None => String::new(),
        }
    }

    // ---- requests

    /// `ExternalSession.request`: the request carried by `intent`, as JSON for
    /// the WebUI, or `None` when it is not a connect request / invalid. A
    /// disconnect is returned as `{"action":"disconnect","source":...}`.
    pub fn request(
        &mut self,
        host: &mut dyn SessionHost,
        intent: Option<&Intent>,
        caller: Option<&str>,
        broadcast: bool,
    ) -> Option<Value> {
        let i = intent?;
        let action = i.action.as_deref();
        let source: &str;
        let mut uri: String;
        let name: Option<String>;
        let exclude: Option<String>;
        let overrides: Option<String>;
        let connect: bool;
        let data = i.data.as_deref();
        let deep = action == Some(INTENT_ACTION_VIEW)
            && data.is_some_and(|d| {
                uri_scheme(d) == Some("magicv2ray") && {
                    let host_part = d
                        .split_once("://")
                        .map(|(_, rest)| {
                            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                            &rest[..end]
                        })
                        .unwrap_or("");
                    host_part == "connect" || host_part == "disconnect"
                }
            });
        if deep {
            let d = data?;
            let host_part = d
                .split_once("://")
                .map(|(_, rest)| {
                    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                    &rest[..end]
                })
                .unwrap_or("");
            source = "deeplink";
            connect = host_part == "connect";
            uri = external_nodes::query_param(d, EXTRA_URI).unwrap_or_default();
            name = external_nodes::query_param(d, EXTRA_NAME);
            exclude = external_nodes::query_param(d, EXTRA_EXCLUDE);
            overrides = external_nodes::query_param(d, EXTRA_OVERRIDES);
        } else if action == Some(ACTION_CONNECT) || action == Some(ACTION_DISCONNECT) {
            source = if broadcast { "broadcast" } else { "intent" };
            connect = action == Some(ACTION_CONNECT);
            uri = i
                .get_string_extra(EXTRA_URI)
                .unwrap_or_default()
                .to_string();
            name = i.get_string_extra(EXTRA_NAME).map(str::to_string);
            exclude = exclude_extra(i);
            overrides = i.get_string_extra(EXTRA_OVERRIDES).map(str::to_string);
        } else {
            return None;
        }

        if !connect {
            let mut o = Map::new();
            o.insert("action".into(), Value::String("disconnect".into()));
            o.insert("source".into(), Value::String(source.into()));
            return Some(Value::Object(o));
        }
        uri = java_trim(&uri).to_string();
        self.last_error = String::new();
        let mut ov: Map<String, Value>;
        let mut stage_id = String::new();
        if source == "deeplink" {
            // a link can carry neither files nor big sets
            ov = match sanitize_overrides(overrides.as_deref()) {
                Value::Object(m) => m,
                _ => Map::new(),
            };
        } else {
            let ov_uri = i.get_string_extra(EXTRA_OVERRIDES_URI);
            let assets_raw = i.get_string_extra(EXTRA_ASSETS);
            let parsed = if let Some(ov_uri) = ov_uri.filter(|u| !java_trim(u).is_empty()) {
                match host.read_overrides_file(ov_uri) {
                    Ok(text) => Ok(sanitize_overrides_max(
                        Some(&text),
                        MAX_OVERRIDES_FILE_BYTES,
                    )),
                    Err(e) => Err(e),
                }
            } else {
                Ok(sanitize_overrides(overrides.as_deref()))
            };
            ov = match parsed {
                Ok(Value::Object(m)) => m,
                Ok(_) => Map::new(),
                Err(e) => {
                    self.last_error = e;
                    return None;
                }
            };
            if let Some(assets_raw) = assets_raw.filter(|a| !java_trim(a).is_empty()) {
                let id = host.new_stage_id();
                match host.stage_assets(&id, assets_raw) {
                    Err(e) => {
                        self.last_error = e;
                        return None;
                    }
                    Ok(staged) => {
                        if !staged.is_empty() {
                            stage_id = id;
                            ov.insert("assets".into(), Value::Array(staged));
                        }
                    }
                }
            }
        }
        // The node is optional when settings are overridden: the selected node
        // keeps being used. freedom://, chain:// and nodeid:// are accepted too.
        if uri.is_empty() {
            if ov.is_empty() {
                host.discard_asset(&stage_id);
                return None;
            }
        } else if !external_nodes::valid_connect_uri(Some(&uri)) {
            host.discard_asset(&stage_id);
            return None;
        }
        let caller = caller.unwrap_or("");
        let has_caller = !caller.is_empty();
        let browser = has_caller && host.is_browser(caller);
        // Trust is only offered for calls that app code made on purpose (an
        // explicit action, verified native caller, not a browser).
        let trustable = source != "deeplink" && has_caller && !browser;
        let ov_value = Value::Object(ov);
        let ov_hash = overrides_hash(&ov_value);
        let caller_trusted = trustable && Self::is_trusted(host, caller);
        let caller_label = if has_caller {
            host.label_of(caller)
        } else {
            String::new()
        };
        let exclude_list: Vec<Value> = parse_exclude(exclude.as_deref())
            .into_iter()
            .map(Value::String)
            .collect();
        let mut o = Map::new();
        o.insert("action".into(), Value::String("connect".into()));
        o.insert("uri".into(), Value::String(uri));
        o.insert(
            "name".into(),
            Value::String(clean(name.as_deref(), MAX_NAME)),
        );
        o.insert("exclude".into(), Value::Array(exclude_list));
        o.insert("overrides".into(), ov_value);
        o.insert("source".into(), Value::String(source.into()));
        o.insert(
            "caller".into(),
            Value::String(if has_caller {
                caller.to_string()
            } else {
                String::new()
            }),
        );
        o.insert("callerLabel".into(), Value::String(caller_label));
        o.insert("browser".into(), Value::Bool(browser));
        o.insert("trustable".into(), Value::Bool(trustable));
        o.insert("trusted".into(), Value::Bool(caller_trusted));
        o.insert("ovHash".into(), Value::String(ov_hash));
        o.insert("stageId".into(), Value::String(stage_id));
        o.insert("ts".into(), Value::from(host.now_ms()));
        Some(Value::Object(o))
    }

    /// `ExternalSession.takeError`: why the last request was refused because
    /// of its files (read once).
    pub fn take_error(&mut self) -> String {
        std::mem::take(&mut self.last_error)
    }

    // ---- parking a request until the WebUI takes it

    /// `ExternalSession.queue`: parks the request, replacing the previous one
    /// (whose staged files are discarded).
    pub fn queue(&mut self, host: &mut dyn SessionHost, req: &Value) {
        let stale = std::mem::take(&mut self.pending_stage_id);
        self.pending_json = org_json::to_string(req);
        self.pending_ts = org_json::opt_long(req, "ts", 0);
        self.pending_trustable = org_json::opt_bool(req, "trustable", false);
        self.pending_caller = org_json::opt_str(req, "caller");
        self.pending_ov_hash = org_json::opt_string(req, "ovHash", "");
        self.pending_stage_id = org_json::opt_string(req, "stageId", "");
        if !stale.is_empty() && stale != org_json::opt_string(req, "stageId", "") {
            host.discard_asset(&stale);
        }
    }

    /// `ExternalSession.hasPending`.
    pub fn has_pending(&self) -> bool {
        !self.pending_json.is_empty()
    }

    /// `ExternalSession.take`: the parked request as JSON (`""` when none or
    /// expired); returns it once.
    pub fn take(&mut self, host: &mut dyn SessionHost) -> String {
        let mut expired = String::new();
        let out;
        let s = std::mem::take(&mut self.pending_json);
        self.last_taken_trustable = None;
        self.last_taken_ov_hash = String::new();
        let stage = std::mem::take(&mut self.pending_stage_id);
        if s.is_empty() {
            return String::new();
        }
        if host.now_ms() - self.pending_ts > PENDING_TTL_MS {
            expired = stage;
            out = String::new();
        } else {
            if self.pending_trustable {
                self.last_taken_trustable = Some(self.pending_caller.clone());
                self.last_taken_ov_hash = self.pending_ov_hash.clone();
            }
            out = s;
        }
        if !expired.is_empty() {
            host.discard_asset(&expired);
        }
        out
    }

    /// `ExternalSession.notifyPending`: posts "app X wants to connect, tap to
    /// review". The channel and notification are built by the host.
    pub fn notify_pending(&mut self, host: &mut dyn SessionHost, req: &Value) {
        let mut who = org_json::opt_string(req, "callerLabel", "");
        if who.is_empty() {
            who = host.string(StrRes::ExtUnknownApp);
        }
        let mut name = org_json::opt_string(req, "name", "");
        if name.is_empty() {
            name = host.string(StrRes::ExtUnnamed);
        }
        host.notify_review(&who, &name);
    }

    /// `ExternalSession.clearPendingNotification`.
    pub fn clear_pending_notification(host: &mut dyn SessionHost) {
        host.cancel_review();
    }

    // ---- trusted apps

    /// `ExternalSession.isTrusted`: trust follows the package name *and* its
    /// signing certificate.
    pub fn is_trusted(host: &mut dyn SessionHost, pkg: &str) -> bool {
        let Some(v) = host.pref_get(TRUST_PREFS, pkg) else {
            return false;
        };
        let Ok(Value::Object(o)) = remote_json::parse(&v) else {
            return false;
        };
        let obj = Value::Object(o);
        let sig = org_json::opt_str(&obj, "sig");
        !sig.is_empty() && sig == Self::signature(host, pkg)
    }

    /// `ExternalSession.trustedOverridesHash`: fingerprint of the overrides
    /// this trusted app was last allowed with, `""` if none.
    pub fn trusted_overrides_hash(host: &mut dyn SessionHost, pkg: &str) -> String {
        let Some(v) = host.pref_get(TRUST_PREFS, pkg) else {
            return String::new();
        };
        let Ok(Value::Object(o)) = remote_json::parse(&v) else {
            return String::new();
        };
        org_json::opt_string(&Value::Object(o), "ov", "")
    }

    /// `ExternalSession.trust`: only the caller of the request the WebUI took
    /// last may be added, and only when it was trustable. "Always allow" also
    /// remembers that request's overrides; a request without overrides leaves
    /// the remembered ones alone.
    pub fn trust(&mut self, host: &mut dyn SessionHost, pkg: Option<&str>) -> bool {
        let Some(pkg) = pkg else {
            return false;
        };
        if self.last_taken_trustable.as_deref() != Some(pkg) {
            return false;
        }
        let sig = Self::signature(host, pkg);
        if sig.is_empty() {
            return false;
        }
        let ov = if self.last_taken_ov_hash.is_empty() {
            Self::trusted_overrides_hash(host, pkg)
        } else {
            self.last_taken_ov_hash.clone()
        };
        let mut since = host.now_ms();
        let old = host.pref_get(TRUST_PREFS, pkg);
        if let Some(old) = old {
            let Ok(Value::Object(o)) = remote_json::parse(&old) else {
                return false;
            };
            since = org_json::opt_long(&Value::Object(o), "since", since);
        }
        let mut rec = Map::new();
        rec.insert("sig".into(), Value::String(sig));
        rec.insert("since".into(), Value::from(since));
        rec.insert("ov".into(), Value::String(ov));
        host.pref_put(TRUST_PREFS, pkg, &org_json::to_string(&Value::Object(rec)));
        true
    }

    /// `ExternalSession.trustApproved`: "Always allow" chosen in the prompt
    /// activity; only for a trustable request.
    pub fn trust_approved(&mut self, host: &mut dyn SessionHost, req: Option<&Value>) -> bool {
        let Some(req) = req else {
            return false;
        };
        if !org_json::opt_bool(req, "trustable", false) {
            return false;
        }
        let pkg = org_json::opt_str(req, "caller");
        if pkg.is_empty() {
            return false;
        }
        self.last_taken_trustable = Some(pkg.clone());
        self.last_taken_ov_hash = org_json::opt_string(req, "ovHash", "");
        self.trust(host, Some(&pkg))
    }

    /// `ExternalSession.untrust`: revokes everything the app was allowed.
    pub fn untrust(&mut self, host: &mut dyn SessionHost, pkg: Option<&str>) {
        let Some(pkg) = pkg else {
            return;
        };
        host.pref_remove(TRUST_PREFS, pkg);
        host.revoke_node_access(pkg);
        if !pkg.is_empty() {
            host.app_log_add(pkg, K_REVOKED, "");
        }
    }

    /// `ExternalSession.trustedJson`: `[{pkg,label,since,installed,connect,nodes}]`
    /// for the "Access" tab. Entries of uninstalled apps are kept until revoked.
    pub fn trusted_json(&mut self, host: &mut dyn SessionHost) -> Value {
        let mut rows: Vec<(String, Value)> = Vec::new();
        for (pkg, value) in host.pref_all(TRUST_PREFS) {
            let Ok(Value::Object(v)) = remote_json::parse(&value) else {
                continue;
            };
            let v = Value::Object(v);
            let mut r = Map::new();
            r.insert(
                "since".into(),
                Value::from(org_json::opt_long(&v, "since", 0)),
            );
            r.insert("connect".into(), Value::Bool(true));
            r.insert("nodes".into(), Value::String(String::new()));
            rows.push((pkg, Value::Object(r)));
        }
        for (pkg, grant) in host.permanent_node_grants() {
            let grant_val = grant;
            let level = org_json::opt_str(&grant_val, "level");
            let since = org_json::opt_long(&grant_val, "since", 0);
            if let Some((_, existing)) = rows.iter_mut().find(|(p, _)| p == &pkg) {
                if let Value::Object(m) = existing {
                    m.insert("nodes".into(), Value::String(level));
                }
            } else {
                let mut r = Map::new();
                r.insert("since".into(), Value::from(since));
                r.insert("connect".into(), Value::Bool(false));
                r.insert("nodes".into(), Value::String(level));
                rows.push((pkg, Value::Object(r)));
            }
        }
        // apps that were never always-allowed but have a log (asked once, denied...)
        for (pkg, since) in host.app_log_packages() {
            if rows.iter().any(|(p, _)| p == &pkg) {
                continue;
            }
            let mut r = Map::new();
            r.insert("since".into(), Value::from(since));
            r.insert("connect".into(), Value::Bool(false));
            r.insert("nodes".into(), Value::String(String::new()));
            rows.push((pkg, Value::Object(r)));
        }
        let mut out = Vec::new();
        for (pkg, row) in rows {
            let installed = host.is_installed(&pkg);
            let label = if installed {
                host.label_of(&pkg)
            } else {
                pkg.clone()
            };
            if let Value::Object(mut m) = row {
                m.insert("pkg".into(), Value::String(pkg));
                m.insert("label".into(), Value::String(label));
                m.insert("installed".into(), Value::Bool(installed));
                out.push(Value::Object(m));
            }
        }
        Value::Array(out)
    }

    // ---- the session

    fn boot(host: &mut dyn SessionHost) -> i64 {
        i64::from(host.boot_count())
    }

    fn purge_non_root_dir(host: &mut dyn SessionHost) {
        host.delete_nonroot_override_dir();
    }

    /// `ExternalSession.read`: the session metadata, or `None`. A session from
    /// before the last reboot is dropped and the non-root override dir purged.
    fn read(&mut self, host: &mut dyn SessionHost) -> Option<Value> {
        let s = host.pref_get(PREFS, K_SESSION)?;
        if s.is_empty() {
            return None;
        }
        let Ok(Value::Object(o)) = remote_json::parse(&s) else {
            return None;
        };
        let o = Value::Object(o);
        let was = org_json::opt_int(&o, "boot", -1);
        let now = Self::boot(host);
        if was != -1 && now != -1 && was != now {
            host.pref_remove(PREFS, K_SESSION);
            Self::purge_non_root_dir(host);
            return None;
        }
        Some(o)
    }

    /// `ExternalSession.isActive`.
    pub fn is_active(&mut self, host: &mut dyn SessionHost) -> bool {
        self.read(host).is_some()
    }

    /// `ExternalSession.name`: display name of the running session, `""` if none.
    pub fn name(&mut self, host: &mut dyn SessionHost) -> String {
        match self.read(host) {
            Some(s) => org_json::opt_string(&s, "name", ""),
            None => String::new(),
        }
    }

    /// `ExternalSession.callerLabel`.
    pub fn caller_label(&mut self, host: &mut dyn SessionHost) -> String {
        match self.read(host) {
            Some(s) => org_json::opt_string(&s, "callerLabel", ""),
            None => String::new(),
        }
    }

    /// `ExternalSession.state`: `{"active":false}` or the session metadata
    /// with `"active":true` added.
    pub fn state(&mut self, host: &mut dyn SessionHost) -> Value {
        let Some(s) = self.read(host) else {
            let mut o = Map::new();
            o.insert("active".into(), Value::Bool(false));
            return Value::Object(o);
        };
        let Value::Object(mut m) = s else {
            return Value::Object(Map::new());
        };
        m.insert("active".into(), Value::Bool(true));
        Value::Object(m)
    }

    /// `ExternalSession.begin`: the WebUI has written the session files into
    /// the override dir; remember the session (metadata only).
    pub fn begin(&mut self, host: &mut dyn SessionHost, json: &str) -> bool {
        let Ok(Value::Object(in_obj)) = remote_json::parse(json) else {
            return false;
        };
        let in_val = Value::Object(in_obj.clone());
        let prev = self.read(host);
        let mut s = Map::new();
        s.insert(
            "name".into(),
            Value::String(clean(Some(&org_json::opt_str(&in_val, "name")), MAX_NAME)),
        );
        s.insert(
            "caller".into(),
            Value::String(org_json::opt_str(&in_val, "caller")),
        );
        s.insert(
            "callerLabel".into(),
            Value::String(clean(
                Some(&org_json::opt_str(&in_val, "callerLabel")),
                MAX_NAME,
            )),
        );
        let exclude = match in_obj.get("exclude") {
            Some(Value::Array(a)) => Value::Array(a.clone()),
            _ => Value::Array(Vec::new()),
        };
        s.insert("exclude".into(), exclude);
        let sections = match in_obj.get("sections") {
            Some(Value::Array(a)) => Value::Array(a.clone()),
            _ => Value::Array(Vec::new()),
        };
        s.insert("sections".into(), sections);
        let was_running = match &prev {
            Some(p) => org_json::opt_bool(p, "wasRunning", false),
            None => org_json::opt_bool(&in_val, "wasRunning", false),
        };
        s.insert("wasRunning".into(), Value::Bool(was_running));
        s.insert("startedAt".into(), Value::from(host.now_ms()));
        s.insert("boot".into(), Value::from(Self::boot(host)));
        host.pref_put(PREFS, K_SESSION, &org_json::to_string(&Value::Object(s)));
        Self::clear_pending_notification(host);
        true
    }

    /// `ExternalSession.overrideDir`: non-root `<cacheDir>/override`, root
    /// `<STUB_DIR>/run/override`.
    pub fn override_dir(&mut self, host: &mut dyn SessionHost) -> String {
        if host.is_non_root() {
            host.nonroot_override_dir()
        } else {
            format!("{STUB_DIR}/run/override")
        }
    }

    /// `ExternalSession.installAssets`: `None` = ok, else the reason.
    pub fn install_assets(&mut self, host: &mut dyn SessionHost, stage_id: &str) -> Option<String> {
        host.install_assets(stage_id)
    }

    /// `ExternalSession.discardStage`.
    pub fn discard_stage(&mut self, host: &mut dyn SessionHost, stage_id: &str) {
        host.discard_asset(stage_id);
    }

    /// `ExternalSession.sweepStale`: app start; staged files of a request the
    /// process did not survive are dropped, and a leftover override dir with
    /// no live session is deleted in non-root mode.
    pub fn sweep_stale(&mut self, host: &mut dyn SessionHost) {
        host.sweep_assets();
        if !self.is_active(host) && host.is_non_root() {
            Self::purge_non_root_dir(host);
        }
    }

    /// `ExternalSession.purgeFiles`: session files gone (the user's own files
    /// were never touched). Same shell in both modes.
    fn purge_files(&mut self, host: &mut dyn SessionHost) {
        if host.is_non_root() {
            Self::purge_non_root_dir(host);
            return;
        }
        let dir = self.override_dir(host);
        let script = format!("rm -rf {}\n", sq(&dir));
        host.root_run(&script, 30_000);
    }

    /// `ExternalSession.restoreLegacy`: files left by older versions, which
    /// kept a session inside the data dir: put the user's config back.
    fn restore_legacy(&mut self, host: &mut dyn SessionHost) {
        let d = if host.is_non_root() {
            host.nonroot_datadir()
        } else {
            DATADIR.to_string()
        };
        let script = format!(
            "D={}\nif [ -f \"$D/{BASE_FILE}\" ]; then cp -f \"$D/{BASE_FILE}\" \"$D/config.v3.json\" && chmod 600 \"$D/config.v3.json\"; fi\nrm -f \"$D/{BASE_FILE}\" \"$D/{}\"\n",
            sq(&d),
            SESSION_EXCLUDE_FILE
        );
        host.root_run(&script, 30_000);
    }

    /// `ExternalSession.end`: ends the session and goes back to the user's own
    /// setup. Session files are deleted FIRST, then the engine is restarted
    /// when it was running before, stopped when not. Returns `true` when a
    /// session existed (Java `void`).
    pub fn end(&mut self, host: &mut dyn SessionHost) -> bool {
        let s = {
            let Some(s) = self.read(host) else {
                return false;
            };
            host.pref_remove(PREFS, K_SESSION);
            s
        };
        let mut ended = match s.clone() {
            Value::Object(m) => Value::Object(m),
            _ => Map::new().into(),
        };
        if let Value::Object(m) = &mut ended {
            m.insert("active".into(), Value::Bool(true));
        }
        host.session_ended(&ended);
        self.purge_files(host);
        self.restore_legacy(host);
        if org_json::opt_bool(&s, "wasRunning", false) {
            if host.is_non_root() {
                host.vpn_restart();
            } else {
                let cmd = format!("{} proxy_control restart 2>&1", sq(HELPER));
                host.root_run(&cmd, 60_000);
                host.show_root_notification(true);
            }
        } else {
            host.stop_engine();
        }
        host.ping_ui();
        true
    }

    /// `ExternalSession.abandon`: the session outlived its engine (crash,
    /// stopped some other way): drop it without touching the engine. Too young
    /// a session is left alone, its engine may still be starting.
    pub fn abandon(&mut self, host: &mut dyn SessionHost) -> bool {
        let s = {
            let Some(s) = self.read(host) else {
                return false;
            };
            if host.now_ms() - org_json::opt_long(&s, "startedAt", 0) < MIN_AGE_BEFORE_ABANDON_MS {
                return false;
            }
            host.pref_remove(PREFS, K_SESSION);
            s
        };
        let _ = s;
        self.purge_files(host);
        self.restore_legacy(host);
        host.ping_ui();
        true
    }
}

/// `ExternalSession.signature` from raw certificate bytes: SHA-256 of each,
/// sorted, joined with commas (`""` when none).
pub fn signature_from_certs(certs: &[Vec<u8>]) -> String {
    if certs.is_empty() {
        return String::new();
    }
    let mut hashes: Vec<String> = certs.iter().map(|c| sha256_hex(c)).collect();
    hashes.sort();
    hashes.join(",")
}

/// `NonRootEnv.overrideDir` path used by external sessions in non-root mode.
pub fn nonroot_override_dir(cache_dir: &std::path::Path) -> std::path::PathBuf {
    nonroot_env::override_dir(cache_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external_app_log::{self, K_REVOKED as REVOKED_KIND};
    use serde_json::json;

    #[derive(Default)]
    struct FakeHost {
        now: i64,
        boot: i32,
        non_root: bool,
        prefs: std::collections::BTreeMap<(String, String), String>,
        labels: std::collections::HashMap<String, String>,
        browsers: std::collections::HashSet<String>,
        installed: std::collections::HashSet<String>,
        certs: std::collections::HashMap<String, Vec<Vec<u8>>>,
        files: std::collections::HashMap<String, String>,
        stage_ids: Vec<String>,
        staged: std::collections::HashMap<String, Vec<Value>>,
        stage_errors: std::collections::HashMap<String, String>,
        discarded: Vec<String>,
        root_runs: Vec<(String, u64)>,
        sweeps: usize,
        deleted_nonroot: usize,
        vpn_restarts: usize,
        root_notifs: Vec<bool>,
        stop_engine_calls: usize,
        ping_ui_calls: usize,
        reviews: Vec<(String, String)>,
        cancel_reviews: usize,
        revoked: Vec<String>,
        app_log: Vec<(String, String, String)>,
        ended: Option<Value>,
        strings: std::collections::HashMap<u8, String>,
    }

    impl FakeHost {
        fn new() -> Self {
            Self {
                now: 1_700_000_000_000,
                boot: 7,
                stage_ids: vec!["0123456789abcdef".to_string()],
                ..Default::default()
            }
        }
        fn set_pref(&mut self, prefs: &str, key: &str, value: &str) {
            self.prefs
                .insert((prefs.to_string(), key.to_string()), value.to_string());
        }
        fn get_pref(&self, prefs: &str, key: &str) -> Option<String> {
            self.prefs
                .get(&(prefs.to_string(), key.to_string()))
                .cloned()
        }
        fn add_trust(&mut self, pkg: &str, sig: &str, since: i64, ov: &str, cert: &[u8]) {
            self.certs.insert(pkg.to_string(), vec![cert.to_vec()]);
            self.set_pref(
                TRUST_PREFS,
                pkg,
                &format!(r#"{{"sig":"{sig}","since":{since},"ov":"{ov}"}}"#),
            );
        }
    }

    impl SessionHost for FakeHost {
        fn now_ms(&mut self) -> i64 {
            self.now
        }
        fn boot_count(&mut self) -> i32 {
            self.boot
        }
        fn is_non_root(&mut self) -> bool {
            self.non_root
        }
        fn package_name(&mut self) -> String {
            "com.huskydg.magicv2ray".into()
        }
        fn label_of(&mut self, pkg: &str) -> String {
            self.labels
                .get(pkg)
                .cloned()
                .unwrap_or_else(|| pkg.to_string())
        }
        fn is_browser(&mut self, pkg: &str) -> bool {
            self.browsers.contains(pkg)
        }
        fn is_installed(&mut self, pkg: &str) -> bool {
            self.installed.contains(pkg)
        }
        fn signing_certs(&mut self, pkg: &str) -> Option<Vec<Vec<u8>>> {
            self.certs.get(pkg).cloned()
        }
        fn string(&mut self, res: StrRes) -> String {
            self.strings.entry(res as u8).or_default().clone()
        }
        fn pref_get(&mut self, prefs: &str, key: &str) -> Option<String> {
            FakeHost::get_pref(self, prefs, key)
        }
        fn pref_put(&mut self, prefs: &str, key: &str, value: &str) {
            self.set_pref(prefs, key, value);
        }
        fn pref_remove(&mut self, prefs: &str, key: &str) {
            self.prefs.remove(&(prefs.to_string(), key.to_string()));
        }
        fn pref_all(&mut self, prefs: &str) -> Vec<(String, String)> {
            self.prefs
                .iter()
                .filter(|((p, _), _)| p == prefs)
                .map(|((_, k), v)| (k.clone(), v.clone()))
                .collect()
        }
        fn new_stage_id(&mut self) -> String {
            if self.stage_ids.is_empty() {
                "ffffffffffffffff".into()
            } else {
                self.stage_ids.remove(0)
            }
        }
        fn read_overrides_file(&mut self, uri: &str) -> Result<String, String> {
            let key = java_trim(uri);
            self.files
                .get(key)
                .cloned()
                .ok_or_else(|| format!("cannot open {key}"))
        }
        fn stage_assets(&mut self, stage_id: &str, raw: &str) -> Result<Vec<Value>, String> {
            if let Some(e) = self.stage_errors.get(raw) {
                return Err(e.clone());
            }
            let staged = self.staged.get(raw).cloned().unwrap_or_default();
            if !staged.is_empty() {
                self.discarded.retain(|x| x != stage_id);
            }
            Ok(staged)
        }
        fn discard_asset(&mut self, stage_id: &str) {
            if valid_stage_id(stage_id) {
                self.discarded.push(stage_id.to_string());
            }
        }
        fn install_assets(&mut self, stage_id: &str) -> Option<String> {
            if self.staged.contains_key(stage_id) {
                None
            } else {
                Some("the staged files are gone (the request took too long)".into())
            }
        }
        fn sweep_assets(&mut self) {
            self.sweeps += 1;
        }
        fn delete_nonroot_override_dir(&mut self) {
            self.deleted_nonroot += 1;
        }
        fn nonroot_override_dir(&mut self) -> String {
            "/cache/override".into()
        }
        fn nonroot_datadir(&mut self) -> String {
            "/files/data".into()
        }
        fn root_run(&mut self, script: &str, timeout_ms: u64) -> ExecResult {
            self.root_runs.push((script.to_string(), timeout_ms));
            ExecResult::default()
        }
        fn vpn_restart(&mut self) {
            self.vpn_restarts += 1;
        }
        fn show_root_notification(&mut self, running: bool) {
            self.root_notifs.push(running);
        }
        fn stop_engine(&mut self) {
            self.stop_engine_calls += 1;
        }
        fn ping_ui(&mut self) {
            self.ping_ui_calls += 1;
        }
        fn notify_review(&mut self, who: &str, name: &str) {
            self.reviews.push((who.to_string(), name.to_string()));
        }
        fn cancel_review(&mut self) {
            self.cancel_reviews += 1;
        }
        fn revoke_node_access(&mut self, pkg: &str) {
            self.revoked.push(pkg.to_string());
        }
        fn app_log_add(&mut self, pkg: &str, kind: &str, detail: &str) {
            self.app_log
                .push((pkg.to_string(), kind.to_string(), detail.to_string()));
        }
        fn permanent_node_grants(&mut self) -> Vec<(String, Value)> {
            let stored = self.pref_all("ext_nodes");
            external_nodes::permanent_grants(&stored)
        }
        fn app_log_packages(&mut self) -> Vec<(String, i64)> {
            let stored = self.pref_all("ext_applog");
            external_app_log::packages(&stored)
        }
        fn session_ended(&mut self, state: &Value) {
            self.ended = Some(state.clone());
        }
    }

    fn sha(s: &str) -> String {
        sha256_hex(s.as_bytes())
    }

    #[test]
    fn clean_collapses_controls_trims_and_truncates_like_java() {
        assert_eq!(clean(None, 60), "");
        assert_eq!(clean(Some("  hi  "), 60), "hi");
        assert_eq!(clean(Some("a\u{0001}\u{0002}b\u{007f}c"), 60), "a b c");
        assert_eq!(clean(Some("\u{0085}x\u{009f}y"), 60), " x y ".trim());
        assert_eq!(clean(Some("abcdef"), 3), "abc");
        // Cut by UTF-16 code units, not chars.
        assert_eq!(clean(Some("😀😀"), 2), "😀");
        assert_eq!(clean(Some("😀😀"), 3).encode_utf16().count(), 3);
        // Java trim removes chars <= ' '.
        assert_eq!(clean(Some(" \t x \n"), 60), "x");
    }

    #[test]
    fn android_quote_matches_jsonstringer() {
        assert_eq!(android_json_quote("a/b"), r#""a\/b""#);
        assert_eq!(android_json_quote("q\"\\"), r#""q\"\\""#);
        assert_eq!(android_json_quote("\u{08}\u{0c}\n\r\t"), r#""\b\f\n\r\t""#);
        assert_eq!(android_json_quote("\u{01}\u{1f}"), r#""\u0001\u001f""#);
        assert_eq!(android_json_quote("é😀"), "\"é😀\"");
    }

    #[test]
    fn canonical_json_sorts_keys_and_hashes() {
        let ov = json!({"b": "x/y", "a": 1, "z": [true, {"k": "v"}], "m": false});
        let canon = canonical_json(&ov);
        assert_eq!(
            canon,
            r#"{"a":1,"b":"x\/y","m":false,"z":[true,{"k":"v"}]}"#
        );
        assert_eq!(overrides_hash(&ov), sha(&canon));
        assert_eq!(overrides_hash(&json!({})), "");
        assert_eq!(overrides_hash(&Value::Null), "");
        // UTF-16 order: U+E000 sorts after U+1F600's high surrogate? Java
        // String.compareTo compares code units; check a surrogate pair key
        // sorts before a private-use char (0xD83D < 0xE000).
        let o2 = json!({"\u{e000}": 1, "😀": 2});
        assert_eq!(canonical_json(&o2), "{\"😀\":2,\"\u{e000}\":1}");
    }

    #[test]
    fn parse_exclude_matches_rules() {
        assert_eq!(parse_exclude(None), Vec::<String>::new());
        assert_eq!(
            parse_exclude(Some("com.a.b, com.c.d;com.a.b  bad pkg com.x.y\ncom.z")),
            vec!["com.a.b", "com.c.d", "com.x.y", "com.z"]
        );
        let many = (0..20)
            .map(|i| format!("com.app{i}.x"))
            .collect::<Vec<_>>()
            .join(",");
        let got = parse_exclude(Some(&many));
        assert_eq!(got.len(), MAX_EXCLUDE);
        assert_eq!(got[0], "com.app0.x");
        // Package regex needs a dot and a letter start; length <= 200.
        assert!(parse_exclude(Some("nodot single 1a.b a..b a.b-c")).is_empty());
        let long = format!("a.{}", "b".repeat(205));
        assert!(parse_exclude(Some(&long)).is_empty());
    }

    #[test]
    fn sanitize_traffic_and_network_keys() {
        let out = sanitize_overrides(Some(
            r#"{
              "traffic": {
                "mtu": 1400, "sniffing": true, "routeOnly": "yes", "loglevel": "debug",
                "queryStrategy": "UseIP", "fragment_packets": "  ab\u0001c  ",
                "mux_connections": 0, "foreignDns": 5, "mux": false, "unknown": 1
              },
              "network": {
                "networkMode": 2, "allowTether": true, "upstreamIface": "auto_workaround",
                "lanProxyCidrs": "10.0.0.0/8 192.168.0.0/16", "bypassVpnService": "x"
              }
            }"#,
        ));
        assert_eq!(
            org_json::to_string(&out),
            r#"{"traffic":{"loglevel":"debug","sniffing":true,"queryStrategy":"UseIP","mux":false,"fragment_packets":"ab c","mtu":1400},"network":{"networkMode":2,"allowTether":true,"upstreamIface":"auto","lanProxyCidrs":"10.0.0.0/8 192.168.0.0/16"}}"#
        );

        // Out-of-range numbers, wrong types and bad CIDRs / ifaces are dropped.
        let out = sanitize_overrides(Some(
            r#"{"traffic":{"mtu":1279,"mux_connections":2.9,"dnsServeExpiredTTL":86401},
                "network":{"networkMode":3,"upstreamIface":"bad iface","lanProxyCidrs":"10.0.0.0/8;x"}}"#,
        ));
        assert_eq!(
            org_json::to_string(&out),
            r#"{"traffic":{"mux_connections":2}}"#
        );
        // Doubles truncate toward zero; iface accepts allowed chars and auto.
        let out = sanitize_overrides(Some(
            r#"{"traffic":{"mtu":1400.9},"network":{"upstreamIface":"eth_0.1:+x","lanProxyCidrs":"bad;cidr"}}"#,
        ));
        assert_eq!(
            org_json::to_string(&out),
            r#"{"traffic":{"mtu":1400},"network":{"upstreamIface":"eth_0.1:+x"}}"#
        );
        // Empty string is a valid string override (cleaned to "").
        let out = sanitize_overrides(Some(r#"{"traffic":{"foreignDns":"  "}}"#));
        assert_eq!(
            org_json::to_string(&out),
            r#"{"traffic":{"foreignDns":""}}"#
        );
    }

    #[test]
    fn sanitize_bypass_ifaces_appends_and_caps() {
        let bi: Vec<&str> = vec![
            "wlan0",
            "bad iface",
            "eth0",
            "a",
            "b",
            "c",
            "d",
            "e",
            "f",
            "g",
        ];
        let input = json!({"network": {"bypassIfaces": bi}});
        let out = sanitize_overrides(Some(&input.to_string()));
        let list = out["network"]["bypassIfaces"].as_array().unwrap();
        assert_eq!(list.len(), 8);
        assert_eq!(list[0], "wlan0");
        assert_eq!(list[1], "eth0");
        // Present even when empty; a non-array is ignored.
        let out = sanitize_overrides(Some(r#"{"network":{"bypassIfaces":[]}}"#));
        assert_eq!(
            org_json::to_string(&out),
            r#"{"network":{"bypassIfaces":[]}}"#
        );
        let out = sanitize_overrides(Some(r#"{"network":{"bypassIfaces":"wlan0"}}"#));
        assert_eq!(org_json::to_string(&out), "{}");
        // Numbers coerce through optString and can match the iface pattern.
        let out = sanitize_overrides(Some(r#"{"network":{"bypassIfaces":[123,"ok"]}}"#));
        assert_eq!(
            org_json::to_string(&out),
            r#"{"network":{"bypassIfaces":["123","ok"]}}"#
        );
    }

    #[test]
    fn sanitize_exclude_block() {
        let out = sanitize_overrides(Some(
            r#"{"exclude":{"apps":["com.a.b","bad","com.a.b",5],"mode":"add","enabled":false}}"#,
        ));
        assert_eq!(
            org_json::to_string(&out),
            r#"{"exclude":{"apps":["com.a.b","com.a.b"],"mode":"add","enabled":false}}"#
        );
        let out = sanitize_overrides(Some(r#"{"exclude":{}}"#));
        assert_eq!(
            org_json::to_string(&out),
            r#"{"exclude":{"apps":[],"mode":"replace","enabled":true}}"#
        );
        let out = sanitize_overrides(Some(r#"{"exclude":{"mode":"other","enabled":"true"}}"#));
        assert_eq!(
            org_json::to_string(&out),
            r#"{"exclude":{"apps":[],"mode":"replace","enabled":true}}"#
        );
        // Cap at 500 apps.
        let apps: Vec<String> = (0..520).map(|i| format!("com.a{i}.b")).collect();
        let out = sanitize_overrides(Some(&json!({"exclude": {"apps": apps}}).to_string()));
        assert_eq!(
            out["exclude"]["apps"].as_array().unwrap().len(),
            MAX_EXCLUDE_OVERRIDE
        );
    }

    #[test]
    fn sanitize_routing_outbounds_and_rules() {
        let input = json!({
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "mode": "prepend",
                "outbounds": [
                    {"name": "work", "uri": " vless://id@host:443/?type=ws "},
                    {"name": "proxy", "uri": "vless://x@y:1"},       // builtin name
                    {"name": "bad name", "uri": "vless://x@y:1"},
                    {"name": "work", "uri": "vless://dup@y:1"},       // duplicate
                    {"name": "ref", "uri": "nodeid://abc"},           // user node ref not allowed
                    {"name": "free", "uri": "freedom://localhost"},
                    {"name": "grp", "uri": "policygroup://localhost/?type=random&members=x"},
                    "not an object",
                    {"name": "nonstr", "uri": 5},
                ],
                "rules": [
                    {
                        "remarks": " r1 ", "domain": ["geosite:google", " a.com,b.com ", ""],
                        "ip": "1.1.1.1", "port": 443, "protocol": "tls",
                        "sourceIP": ["10.0.0.0/8"], "sourcePort": "1000-2000",
                        "network": "tcp", "process": "com.a.b, bad, __unknown_apps__, com.a.b",
                        "outboundTag": "work", "enabled": false
                    },
                    {"outboundTag": "proxy", "domain": "geosite:cn", "port": 443.0},
                    {"outboundTag": "direct"},
                    {"outboundTag": "block", "enabled": "false"},
                    {"outboundTag": "user-node"},
                    {"outboundTag": " REF "},   // cleaned to "REF", not a custom name
                    "not an object",
                ]
            }
        });
        let out = sanitize_overrides(Some(&input.to_string()));
        let rt = &out["routing"];
        assert_eq!(rt["domainStrategy"], "IPIfNonMatch");
        assert_eq!(rt["mode"], "prepend");
        let outs = rt["outbounds"].as_array().unwrap();
        assert_eq!(
            org_json::to_string(&json!(outs)),
            r#"[{"name":"work","uri":"vless://id@host:443/?type=ws"},{"name":"free","uri":"freedom://localhost"}]"#
        );
        let rules = rt["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 4);
        assert_eq!(
            org_json::to_string(&rules[0]),
            r#"{"remarks":"r1","locked":false,"domain":"geosite:google,a.com b.com","ip":"1.1.1.1","port":"443","protocol":"tls","sourceIP":"10.0.0.0/8","sourcePort":"1000-2000","network":"tcp","process":"com.a.b,__unknown_apps__","outboundTag":"ext:work","enabled":false,"ext":true}"#
        );
        assert_eq!(
            org_json::to_string(&rules[1]),
            r#"{"remarks":"","locked":false,"domain":"geosite:cn","ip":"","port":"","protocol":"","sourceIP":"","sourcePort":"","network":"","process":"","outboundTag":"proxy","enabled":true}"#
        );
        assert_eq!(rules[2]["outboundTag"], "direct");
        assert_eq!(rules[3]["outboundTag"], "block");
        assert_eq!(rules[3]["enabled"], false);

        // Rules present without any outbounds -> empty rules array + mode kept.
        let out = sanitize_overrides(Some(r#"{"routing":{"rules":[{"outboundTag":"nope"}]}}"#));
        assert_eq!(
            org_json::to_string(&out),
            r#"{"routing":{"rules":[],"mode":"replace"}}"#
        );
        // domainStrategy alone keeps routing non-empty.
        let out = sanitize_overrides(Some(r#"{"routing":{"domainStrategy":"AsIs"}}"#));
        assert_eq!(
            org_json::to_string(&out),
            r#"{"routing":{"domainStrategy":"AsIs"}}"#
        );
        // Outbounds only.
        let out = sanitize_overrides(Some(
            r#"{"routing":{"outbounds":[{"name":"w","uri":"vless://a@b:1"}]}}"#,
        ));
        assert_eq!(
            org_json::to_string(&out),
            r#"{"routing":{"outbounds":[{"name":"w","uri":"vless://a@b:1"}]}}"#
        );
    }

    #[test]
    fn sanitize_routing_process_and_ports() {
        let out = sanitize_overrides(Some(
            r#"{"routing":{"rules":[
                {"outboundTag":"direct","process":["com.a.b","__unknown_apps__","com.a.b",3],"port":" 53,443 ","sourcePort":1000},
                {"outboundTag":"direct","process":123,"port":true}
            ]}}"#,
        ));
        let rules = out["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["process"], "com.a.b,__unknown_apps__");
        assert_eq!(rules[0]["port"], "53,443");
        assert_eq!(rules[0]["sourcePort"], "1000");
        assert_eq!(rules[1]["process"], "");
        assert_eq!(rules[1]["port"], "");
    }

    #[test]
    fn sanitize_hosts_entries() {
        let out = sanitize_overrides(Some(
            r#"{"hosts":{"mode":"merge","entries":{
                "example.com":"1.2.3.4",
                "bad host":"1.2.3.4",
                "multi.example":["::1","nope",123,"10.0.0.1"],
                "empty.example":[],
                "array.example":["x"],
                "domain:example.org":"8.8.8.8",
                "ext:custom.dat:tag":["1.1.1.1"],
                "geosite:cn":true,
                "still.example":5
            }}}"#,
        ));
        assert_eq!(
            org_json::to_string(&out["hosts"]),
            r#"{"entries":{"example.com":["1.2.3.4"],"multi.example":["::1","123","10.0.0.1"],"domain:example.org":["8.8.8.8"],"ext:custom.dat:tag":["1.1.1.1"]},"mode":"merge"}"#
        );
        let out = sanitize_overrides(Some(r#"{"hosts":{"entries":{}}}"#));
        assert_eq!(
            org_json::to_string(&out),
            r#"{"hosts":{"entries":{},"mode":"replace"}}"#
        );
        // hosts without an entries object is dropped entirely
        let out = sanitize_overrides(Some(r#"{"hosts":{"mode":"merge"}}"#));
        assert_eq!(org_json::to_string(&out), "{}");
    }

    #[test]
    fn sanitize_accepts_base64url_and_enforces_limits() {
        // {"traffic":{"mtu":1400}} base64url without padding
        let b64 = "eyJ0cmFmZmljIjp7Im10dSI6MTQwMH19";
        let out = sanitize_overrides(Some(b64));
        assert_eq!(org_json::to_string(&out), r#"{"traffic":{"mtu":1400}}"#);
        // With padding and whitespace around ({"traffic":{"mux_connections":12}}).
        let padded = "  eyJ0cmFmZmljIjp7Im11eF9jb25uZWN0aW9ucyI6MTJ9fQ==  ";
        let padded_out = sanitize_overrides(Some(padded));
        assert_eq!(padded_out, json!({"traffic": {"mux_connections": 12}}));
        // Extra '=' on a complete group is rejected.
        assert_eq!(sanitize_overrides(Some(&format!("{b64}="))), json!({}));
        // Standard alphabet accepted too (URL_SAFE decoder tolerates both).
        let decoded = decode_base64_url("eyJ0cmFmZmljIjp7Im10dSI6MTQwMH19").unwrap();
        assert_eq!(
            String::from_utf8(decoded).unwrap(),
            r#"{"traffic":{"mtu":1400}}"#
        );
        // Invalid base64 / JSON / non-object -> {}.
        assert_eq!(sanitize_overrides(Some("!!!")), json!({}));
        assert_eq!(sanitize_overrides(Some("{bad json")), json!({}));
        assert_eq!(sanitize_overrides(Some("[1,2]")), json!({}));
        assert_eq!(sanitize_overrides(Some("   ")), json!({}));
        assert_eq!(sanitize_overrides(Some(&" ".repeat(10))), json!({}));
        // Too long raw (2 * maxChars) and decoded (maxChars).
        let long = format!(r#"{{"traffic":{{"foreignDns":"{}"}}}}"#, "a".repeat(100));
        assert_eq!(
            sanitize_overrides_max(Some(&long), 50),
            json!({}),
            "decoded length over maxChars"
        );
        assert!(sanitize_overrides_max(Some(&long), 200)["traffic"].is_object());
        let raw_long = format!("{{{}}}", " ".repeat(101));
        assert_eq!(sanitize_overrides_max(Some(&raw_long), 50), json!({}));
    }

    #[test]
    fn request_deep_link_connect_and_disconnect() {
        let mut host = FakeHost::new();
        host.browsers.insert("com.browser".into());
        host.labels.insert("com.caller".into(), "Caller App".into());
        let mut sess = ExternalSession::new();

        let disc = Intent::new(INTENT_ACTION_VIEW).with_data("magicv2ray://disconnect");
        let out = sess.request(&mut host, Some(&disc), None, false).unwrap();
        assert_eq!(
            org_json::to_string(&out),
            r#"{"action":"disconnect","source":"deeplink"}"#
        );

        // Connect deep link: query params decoded, name cleaned, exclude parsed.
        let link = Intent::new(INTENT_ACTION_VIEW).with_data(
            "magicv2ray://connect?uri=vless%3A%2F%2Fu%40h%3A443%3Ftype%3Dws&name=%20My%20%01Node%20&exclude=com.a.b,com.c.d",
        );
        let out = sess
            .request(&mut host, Some(&link), Some("com.browser"), false)
            .unwrap();
        assert_eq!(out["action"], "connect");
        assert_eq!(out["uri"], "vless://u@h:443?type=ws");
        assert_eq!(out["name"], "My  Node");
        assert_eq!(out["exclude"], json!(["com.a.b", "com.c.d"]));
        assert_eq!(out["source"], "deeplink");
        assert_eq!(out["caller"], "com.browser");
        assert_eq!(out["callerLabel"], "com.browser");
        assert_eq!(out["browser"], true);
        assert_eq!(out["trustable"], false);
        assert_eq!(out["trusted"], false);
        assert_eq!(out["ovHash"], "");
        assert_eq!(out["stageId"], "");
        assert_eq!(out["ts"], 1_700_000_000_000i64);
        // Key order matches Java.
        let keys: Vec<&str> = out
            .as_object()
            .unwrap()
            .keys()
            .map(|s| s.as_str())
            .collect();
        assert_eq!(
            keys,
            vec![
                "action",
                "uri",
                "name",
                "exclude",
                "overrides",
                "source",
                "caller",
                "callerLabel",
                "browser",
                "trustable",
                "trusted",
                "ovHash",
                "stageId",
                "ts"
            ]
        );

        // Deep link never trusted even from a verified-looking caller, and its
        // overrides cannot be base64-invalid or carry files.
        let link = Intent::new(INTENT_ACTION_VIEW)
            .with_data("magicv2ray://connect?uri=freedom://localhost&overrides=eyJ0cmFmZmljIjp7Im10dSI6MTQwMH19");
        let out = sess
            .request(&mut host, Some(&link), Some("com.caller"), false)
            .unwrap();
        assert_eq!(out["overrides"], json!({"traffic": {"mtu": 1400}}));
        assert_eq!(out["trustable"], false);
        assert_eq!(out["browser"], false);

        // Unknown action / no intent / wrong host -> None.
        let other = Intent::new("android.intent.action.SEND");
        assert!(sess.request(&mut host, Some(&other), None, false).is_none());
        assert!(sess.request(&mut host, None, None, false).is_none());
        let wrong_host = Intent::new(INTENT_ACTION_VIEW).with_data("magicv2ray://other");
        assert!(sess
            .request(&mut host, Some(&wrong_host), None, false)
            .is_none());
        let wrong_scheme =
            Intent::new(INTENT_ACTION_VIEW).with_data("other://connect?uri=freedom://localhost");
        assert!(sess
            .request(&mut host, Some(&wrong_scheme), None, false)
            .is_none());
    }

    #[test]
    fn request_intent_and_broadcast_sources_and_validation() {
        let mut host = FakeHost::new();
        host.labels.insert("com.caller".into(), "Caller".into());
        host.browsers.insert("com.browser".into());
        let mut sess = ExternalSession::new();

        // Disconnect intent (broadcast flag changes source only).
        let disc = Intent::new(ACTION_DISCONNECT);
        assert_eq!(
            org_json::to_string(&sess.request(&mut host, Some(&disc), None, false).unwrap()),
            r#"{"action":"disconnect","source":"intent"}"#
        );
        assert_eq!(
            org_json::to_string(&sess.request(&mut host, Some(&disc), None, true).unwrap()),
            r#"{"action":"disconnect","source":"broadcast"}"#
        );

        // Exclude string array extra joins with commas; string extra works too.
        let intent = Intent::new(ACTION_CONNECT)
            .put_str(EXTRA_URI, "  vless://u@h:443  ")
            .put_str(EXTRA_NAME, "n".repeat(80).as_str())
            .put_str_array(EXTRA_EXCLUDE, &["com.a.b", "bad", "com.c.d"])
            .put_str(EXTRA_OVERRIDES, r#"{"traffic":{"mux":true}}"#);
        let out = sess
            .request(&mut host, Some(&intent), Some("com.caller"), false)
            .unwrap();
        assert_eq!(out["uri"], "vless://u@h:443");
        assert_eq!(out["name"], "n".repeat(60));
        assert_eq!(out["exclude"], json!(["com.a.b", "com.c.d"]));
        assert_eq!(out["source"], "intent");
        assert_eq!(out["caller"], "com.caller");
        assert_eq!(out["callerLabel"], "Caller");
        assert_eq!(out["browser"], false);
        assert_eq!(out["trustable"], true);
        assert_eq!(out["trusted"], false);
        assert_eq!(
            out["ovHash"],
            overrides_hash(&json!({"traffic": {"mux": true}}))
        );

        // Broadcast with no caller: not trustable, empty caller/callerLabel.
        let out = sess.request(&mut host, Some(&intent), None, true).unwrap();
        assert_eq!(out["source"], "broadcast");
        assert_eq!(out["caller"], "");
        assert_eq!(out["callerLabel"], "");
        assert_eq!(out["trustable"], false);

        // Browser caller: caller recorded but never trustable.
        let out = sess
            .request(&mut host, Some(&intent), Some("com.browser"), false)
            .unwrap();
        assert_eq!(out["browser"], true);
        assert_eq!(out["trustable"], false);
        assert_eq!(out["trusted"], false);

        // Missing / invalid uri without overrides -> None.
        let bad = Intent::new(ACTION_CONNECT).put_str(EXTRA_URI, "not-a-uri");
        assert!(sess.request(&mut host, Some(&bad), None, false).is_none());
        let empty = Intent::new(ACTION_CONNECT);
        assert!(sess.request(&mut host, Some(&empty), None, false).is_none());
        // Node is optional with non-empty overrides.
        let only_ov = Intent::new(ACTION_CONNECT)
            .put_str(EXTRA_OVERRIDES, r#"{"network":{"allowTether":false}}"#);
        let out = sess
            .request(&mut host, Some(&only_ov), None, false)
            .unwrap();
        assert_eq!(out["uri"], "");
        assert_eq!(out["overrides"], json!({"network": {"allowTether": false}}));
        // Overrides that sanitise to nothing do not make the node optional.
        let useless =
            Intent::new(ACTION_CONNECT).put_str(EXTRA_OVERRIDES, r#"{"traffic":{"mtu":1}}"#);
        assert!(sess
            .request(&mut host, Some(&useless), None, false)
            .is_none());
    }

    #[test]
    fn request_files_overrides_uri_assets_and_errors() {
        let mut host = FakeHost::new();
        host.files.insert(
            "content://x/ov".into(),
            r#"{"traffic":{"mtu":1500},"hosts":{"entries":{"a.com":"1.2.3.4"}}}"#.into(),
        );
        let staged = vec![json!({"name":"geoip.dat","size":10,"sha256":"aa"})];
        host.staged.insert(
            r#"[{"name":"geoip.dat","uri":"content://x/geo"}]"#.into(),
            staged.clone(),
        );
        host.stage_errors.insert(
            r#"[{"name":"bad"}]"#.into(),
            "invalid asset name \"bad\"".into(),
        );
        let mut sess = ExternalSession::new();

        let intent = Intent::new(ACTION_CONNECT)
            .put_str(EXTRA_URI, "freedom://localhost")
            .put_str(EXTRA_OVERRIDES_URI, " content://x/ov ")
            .put_str(
                EXTRA_ASSETS,
                r#"[{"name":"geoip.dat","uri":"content://x/geo"}]"#,
            );
        assert!(has_file_parts(Some(&intent)));
        let out = sess.request(&mut host, Some(&intent), None, false).unwrap();
        assert_eq!(out["overrides"]["traffic"]["mtu"], 1500);
        assert_eq!(out["overrides"]["assets"], json!(staged));
        assert_eq!(out["stageId"], "0123456789abcdef");
        // ovHash includes the staged assets metadata.
        let mut ov_val = out["overrides"].clone();
        assert!(ov_val.get("assets").is_some());
        assert_eq!(out["ovHash"], overrides_hash(&ov_val));
        ov_val.as_object_mut().unwrap().remove("assets");
        assert_ne!(out["ovHash"], overrides_hash(&ov_val));

        // Invalid node uri discards the stage created for this request.
        let intent_bad = Intent::new(ACTION_CONNECT)
            .put_str(EXTRA_URI, "bad")
            .put_str(
                EXTRA_ASSETS,
                r#"[{"name":"geoip.dat","uri":"content://x/geo"}]"#,
            );
        host.stage_ids.push("0123456789abcdee".into());
        assert!(sess
            .request(&mut host, Some(&intent_bad), None, false)
            .is_none());
        assert_eq!(host.discarded, vec!["0123456789abcdee".to_string()]);

        // Overrides file read error -> lastError set, None returned, cleared by take_error.
        let missing = Intent::new(ACTION_CONNECT)
            .put_str(EXTRA_URI, "freedom://localhost")
            .put_str(EXTRA_OVERRIDES_URI, "content://x/missing");
        assert!(sess
            .request(&mut host, Some(&missing), None, false)
            .is_none());
        assert_eq!(sess.take_error(), "cannot open content://x/missing");
        assert_eq!(sess.take_error(), "");

        // Asset staging error -> lastError set.
        let bad_assets = Intent::new(ACTION_CONNECT)
            .put_str(EXTRA_URI, "freedom://localhost")
            .put_str(EXTRA_ASSETS, r#"[{"name":"bad"}]"#);
        assert!(sess
            .request(&mut host, Some(&bad_assets), None, false)
            .is_none());
        assert_eq!(sess.take_error(), "invalid asset name \"bad\"");

        // Whitespace-only file extras are ignored; has_file_parts false.
        let blank = Intent::new(ACTION_CONNECT)
            .put_str(EXTRA_URI, "freedom://localhost")
            .put_str(EXTRA_OVERRIDES_URI, "   ")
            .put_str(EXTRA_ASSETS, "  ");
        assert!(!has_file_parts(Some(&blank)));
        let out = sess.request(&mut host, Some(&blank), None, false).unwrap();
        assert_eq!(out["stageId"], "");
        let disc = Intent::new(ACTION_DISCONNECT).put_str(EXTRA_ASSETS, "x");
        assert!(!has_file_parts(Some(&disc)));
        assert!(!has_file_parts(None));
    }

    #[test]
    fn caller_of_referrer_rules() {
        let plain = Intent::new(ACTION_CONNECT);
        assert_eq!(
            caller_of(Some(&plain), Some("android-app://com.caller"), "com.me"),
            Some("com.caller".into())
        );
        assert_eq!(
            caller_of(Some(&plain), Some("android-app://com.me"), "com.me"),
            None
        );
        assert_eq!(
            caller_of(Some(&plain), Some("https://example.com"), "com.me"),
            None
        );
        assert_eq!(caller_of(Some(&plain), None, "com.me"), None);
        assert_eq!(
            caller_of(None, Some("android-app://com.caller"), "com.me"),
            None
        );
        // Spoofable extras on the intent disable the system referrer entirely.
        let spoof = Intent::new(ACTION_CONNECT).put_str(EXTRA_REFERRER, "android-app://com.evil");
        assert_eq!(
            caller_of(Some(&spoof), Some("android-app://com.caller"), "com.me"),
            None
        );
        let spoof2 = Intent::new(ACTION_CONNECT).put_other(EXTRA_REFERRER_NAME);
        assert_eq!(
            caller_of(Some(&spoof2), Some("android-app://com.caller"), "com.me"),
            None
        );
        // Authority stops at path / query / fragment; empty authority is rejected.
        assert_eq!(
            caller_of(
                Some(&plain),
                Some("android-app://com.caller/path?x=1"),
                "com.me"
            ),
            Some("com.caller".into())
        );
        assert_eq!(
            caller_of(Some(&plain), Some("android-app://"), "com.me"),
            None
        );
        assert_eq!(
            caller_of(Some(&plain), Some("android-app:///x"), "com.me"),
            None
        );
    }

    #[test]
    fn queue_take_ttl_and_stage_discard() {
        let mut host = FakeHost::new();
        let mut sess = ExternalSession::new();
        assert!(!sess.has_pending());
        assert_eq!(sess.take(&mut host), "");

        let req = json!({"action":"connect","caller":"com.a","trustable":true,"ovHash":"h1","ts":host.now,"stageId":"0123456789abcdef"});
        sess.queue(&mut host, &req);
        assert!(sess.has_pending());
        // Replacing a parked request discards the previous stage when it differs.
        let req2 = json!({"action":"connect","caller":"com.b","trustable":false,"ovHash":"","ts":host.now,"stageId":"0123456789abcdee"});
        sess.queue(&mut host, &req2);
        assert_eq!(host.discarded, vec!["0123456789abcdef".to_string()]);
        // Same stage id on replacement is kept (no discard).
        host.discarded.clear();
        sess.queue(&mut host, &req2);
        assert!(host.discarded.is_empty());

        // take returns once and records the last trustable caller + ovHash.
        let taken = sess.take(&mut host);
        assert_eq!(taken, org_json::to_string(&req2));
        assert!(!sess.has_pending());
        assert_eq!(sess.take(&mut host), "");
        // req2 was not trustable, so trust() refuses.
        assert!(!sess.trust(&mut host, Some("com.b")));

        // Trustable request: last taken remembered.
        host.certs.insert("com.a".into(), vec![b"cert".to_vec()]);
        sess.queue(&mut host, &req);
        assert_eq!(sess.take(&mut host), org_json::to_string(&req));
        assert_eq!(sess.last_taken_trustable.as_deref(), Some("com.a"));
        assert_eq!(sess.last_taken_ov_hash, "h1");

        // Expired request (> 10 min) returns "" and discards its stage.
        host.now += PENDING_TTL_MS;
        let boundary = json!({"ts": host.now, "stageId":"aaaaaaaaaaaaaaaa"});
        sess.queue(&mut host, &boundary);
        host.now += PENDING_TTL_MS; // exactly 10 min: not expired
        assert_eq!(sess.take(&mut host), org_json::to_string(&boundary));
        sess.queue(&mut host, &boundary);
        host.now += 1;
        assert_eq!(sess.take(&mut host), "");
        assert!(host.discarded.contains(&"aaaaaaaaaaaaaaaa".to_string()));
        // After an expired/empty take, last taken trustable is cleared.
        assert_eq!(sess.last_taken_trustable, None);
        assert_eq!(sess.last_taken_ov_hash, "");
    }

    #[test]
    fn notify_pending_uses_fallbacks() {
        let mut host = FakeHost::new();
        host.strings
            .insert(StrRes::ExtUnknownApp as u8, "Unknown app".into());
        host.strings
            .insert(StrRes::ExtUnnamed as u8, "Unnamed node".into());
        let mut sess = ExternalSession::new();
        sess.notify_pending(&mut host, &json!({"callerLabel":"Caller","name":"Node"}));
        sess.notify_pending(&mut host, &json!({"callerLabel":"","name":""}));
        sess.notify_pending(&mut host, &json!({}));
        assert_eq!(
            host.reviews,
            vec![
                ("Caller".into(), "Node".into()),
                ("Unknown app".into(), "Unnamed node".into()),
                ("Unknown app".into(), "Unnamed node".into())
            ]
        );
        ExternalSession::clear_pending_notification(&mut host);
        assert_eq!(host.cancel_reviews, 1);
    }

    #[test]
    fn trust_lifecycle_and_signature() {
        let mut host = FakeHost::new();
        let mut sess = ExternalSession::new();
        let cert_a = b"certA".to_vec();
        let cert_b = b"certB".to_vec();
        host.certs
            .insert("com.a".into(), vec![cert_b.clone(), cert_a.clone()]);
        let expected_sig = signature_from_certs(&[cert_b.clone(), cert_a.clone()]);
        let mut hashes = [sha256_hex(&cert_a), sha256_hex(&cert_b)];
        hashes.sort();
        assert_eq!(expected_sig, hashes.join(","));
        assert_eq!(signature_from_certs(&[]), "");
        assert_eq!(ExternalSession::signature(&mut host, "com.a"), expected_sig);
        assert_eq!(ExternalSession::signature(&mut host, "com.none"), "");

        // Not trusted initially.
        assert!(!ExternalSession::is_trusted(&mut host, "com.a"));
        assert_eq!(
            ExternalSession::trusted_overrides_hash(&mut host, "com.a"),
            ""
        );

        // Trust requires the last taken trustable caller.
        assert!(!sess.trust(&mut host, None));
        assert!(!sess.trust(&mut host, Some("com.a")));
        let req = json!({"caller":"com.a","trustable":true,"ovHash":"ov1","ts":host.now});
        sess.queue(&mut host, &req);
        sess.take(&mut host);
        assert!(!sess.trust(&mut host, Some("com.b")));
        assert!(sess.trust(&mut host, Some("com.a")));
        let stored = host.get_pref(TRUST_PREFS, "com.a").unwrap();
        assert_eq!(
            stored,
            format!(
                r#"{{"sig":"{expected_sig}","since":{},"ov":"ov1"}}"#,
                host.now
            )
        );
        assert!(ExternalSession::is_trusted(&mut host, "com.a"));
        assert_eq!(
            ExternalSession::trusted_overrides_hash(&mut host, "com.a"),
            "ov1"
        );

        // A request without overrides keeps the remembered ones; since is preserved.
        host.now += 5000;
        let req2 = json!({"caller":"com.a","trustable":true,"ovHash":"","ts":host.now});
        sess.queue(&mut host, &req2);
        sess.take(&mut host);
        assert!(sess.trust(&mut host, Some("com.a")));
        let stored = host.get_pref(TRUST_PREFS, "com.a").unwrap();
        assert_eq!(
            stored,
            format!(
                r#"{{"sig":"{expected_sig}","since":{},"ov":"ov1"}}"#,
                host.now - 5000
            )
        );

        // Corrupt old record: trust returns false (JSONException path).
        host.set_pref(TRUST_PREFS, "com.a", "{broken");
        assert!(!ExternalSession::is_trusted(&mut host, "com.a"));
        assert_eq!(
            ExternalSession::trusted_overrides_hash(&mut host, "com.a"),
            ""
        );
        assert!(!sess.trust(&mut host, Some("com.a")));

        // Wrong signature (reinstalled by someone else): not trusted.
        host.add_trust("com.c", "deadbeef", 10, "", b"certC");
        assert!(!ExternalSession::is_trusted(&mut host, "com.c"));

        // trust_approved: needs trustable + caller.
        assert!(!sess.trust_approved(&mut host, None));
        assert!(!sess.trust_approved(
            &mut host,
            Some(&json!({"trustable":false,"caller":"com.a"}))
        ));
        assert!(!sess.trust_approved(&mut host, Some(&json!({"trustable":true,"caller":""}))));
        let approved = json!({"caller":"com.a","trustable":true,"ovHash":"ov2"});
        // Still the corrupt old record: trust refuses and leaves it untouched.
        assert!(!sess.trust_approved(&mut host, Some(&approved)));
        assert_eq!(
            host.get_pref(TRUST_PREFS, "com.a").as_deref(),
            Some("{broken")
        );
        host.pref_remove(TRUST_PREFS, "com.a");
        assert!(sess.trust_approved(&mut host, Some(&approved)));
        assert_eq!(
            ExternalSession::trusted_overrides_hash(&mut host, "com.a"),
            "ov2"
        );
        assert_eq!(
            host.get_pref(TRUST_PREFS, "com.a").unwrap(),
            format!(
                r#"{{"sig":"{expected_sig}","since":{},"ov":"ov2"}}"#,
                host.now
            )
        );
        // Missing cert -> trust fails.
        sess.last_taken_trustable = Some("com.ghost".into());
        assert!(!sess.trust(&mut host, Some("com.ghost")));
    }

    #[test]
    fn untrust_revokes_trust_nodes_and_logs() {
        let mut host = FakeHost::new();
        let mut sess = ExternalSession::new();
        host.add_trust("com.a", "sig", 1, "", b"cert");
        sess.untrust(&mut host, Some("com.a"));
        assert_eq!(host.get_pref(TRUST_PREFS, "com.a"), None);
        assert_eq!(host.revoked, vec!["com.a".to_string()]);
        assert_eq!(
            host.app_log,
            vec![("com.a".into(), REVOKED_KIND.into(), "".into())]
        );
        // Empty package revokes nodes but does not add a log entry.
        sess.untrust(&mut host, Some(""));
        assert_eq!(host.revoked, vec!["com.a".to_string(), "".to_string()]);
        assert_eq!(host.app_log.len(), 1);
        // Null package is a complete no-op.
        sess.untrust(&mut host, None);
        assert_eq!(host.revoked.len(), 2);
    }

    #[test]
    fn trusted_json_merges_trust_nodes_grants_and_logs() {
        let mut host = FakeHost::new();
        host.labels.insert("com.a".into(), "App A".into());
        host.installed.insert("com.b".into());
        host.labels.insert("com.b".into(), "App B".into());
        host.add_trust("com.a", "sig", 111, "", b"c");
        host.set_pref(
            "ext_nodes",
            "com.b",
            r#"{"sig":"s","level":"full","since":222}"#,
        );
        host.set_pref(
            "ext_nodes",
            "com.gone",
            r#"{"sig":"s","level":"bogus","since":333}"#,
        );
        host.set_pref("ext_nodes", "broken", "{oops");
        host.set_pref(
            "ext_applog",
            "com.log",
            r#"[{"ts":444,"k":"connect_denied","d":""}]"#,
        );
        host.set_pref(
            "ext_applog",
            "com.a",
            r#"[{"ts":1,"k":"x"},{"ts":2,"k":"y"}]"#,
        );
        host.set_pref("ext_applog", "com.empty", "[]");
        let mut sess = ExternalSession::new();
        let out = sess.trusted_json(&mut host);
        assert_eq!(
            org_json::to_string(&out),
            r#"[{"since":111,"connect":true,"nodes":"","pkg":"com.a","label":"com.a","installed":false},{"since":222,"connect":false,"nodes":"full","pkg":"com.b","label":"App B","installed":true},{"since":333,"connect":false,"nodes":"anonymous","pkg":"com.gone","label":"com.gone","installed":false},{"since":444,"connect":false,"nodes":"","pkg":"com.log","label":"com.log","installed":false}]"#
        );
    }

    #[test]
    fn session_begin_state_name_and_boot_reset() {
        let mut host = FakeHost::new();
        let mut sess = ExternalSession::new();
        assert!(!sess.is_active(&mut host));
        assert_eq!(
            org_json::to_string(&sess.state(&mut host)),
            r#"{"active":false}"#
        );
        assert_eq!(sess.name(&mut host), "");
        assert_eq!(sess.caller_label(&mut host), "");
        assert_eq!(
            sess.override_dir(&mut host),
            "/mnt/runtime/magicv2ray/run/override"
        );
        host.non_root = true;
        assert_eq!(sess.override_dir(&mut host), "/cache/override");
        host.non_root = false;

        assert!(!sess.begin(&mut host, "not json"));
        assert!(!sess.begin(&mut host, "[1]"));

        assert!(sess.begin(
            &mut host,
            r#"{"name":"  My\u0001Node  ","caller":"com.a","callerLabel":"  Caller  ","exclude":["com.x.y"],"sections":["traffic","network"],"wasRunning":true,"uri":"vless://secret"}"#
        ));
        assert_eq!(host.cancel_reviews, 1);
        let stored = host.get_pref(PREFS, K_SESSION).unwrap();
        assert_eq!(
            stored,
            r#"{"name":"My Node","caller":"com.a","callerLabel":"Caller","exclude":["com.x.y"],"sections":["traffic","network"],"wasRunning":true,"startedAt":1700000000000,"boot":7}"#
        );
        assert_eq!(sess.name(&mut host), "My Node");
        assert_eq!(sess.caller_label(&mut host), "Caller");
        assert_eq!(
            org_json::to_string(&sess.state(&mut host)),
            r#"{"name":"My Node","caller":"com.a","callerLabel":"Caller","exclude":["com.x.y"],"sections":["traffic","network"],"wasRunning":true,"startedAt":1700000000000,"boot":7,"active":true}"#
        );
        assert!(sess.is_active(&mut host));

        // Second begin while active keeps the first wasRunning; defaults for missing arrays.
        host.now += 1000;
        assert!(sess.begin(&mut host, r#"{"name":"Second","wasRunning":false}"#));
        let stored = host.get_pref(PREFS, K_SESSION).unwrap();
        assert_eq!(
            stored,
            format!(
                r#"{{"name":"Second","caller":"","callerLabel":"","exclude":[],"sections":[],"wasRunning":true,"startedAt":{},"boot":7}}"#,
                host.now
            )
        );

        // boot_count mismatch drops the session and purges the non-root dir.
        host.boot = 8;
        assert!(!sess.is_active(&mut host));
        assert_eq!(host.get_pref(PREFS, K_SESSION), None);
        assert_eq!(host.deleted_nonroot, 1);
        assert_eq!(
            org_json::to_string(&sess.state(&mut host)),
            r#"{"active":false}"#
        );
        // boot -1 (unknown) never invalidates; was -1 also never invalidates.
        host.boot = -1;
        assert!(sess.begin(&mut host, r#"{"name":"X"}"#));
        host.boot = 99;
        assert!(sess.is_active(&mut host));
        host.boot = 8;
        host.set_pref(PREFS, K_SESSION, r#"{"name":"Old","boot":-1}"#);
        assert!(sess.is_active(&mut host));
        // Broken stored JSON -> inactive but not deleted.
        host.set_pref(PREFS, K_SESSION, "{oops");
        assert!(!sess.is_active(&mut host));
        assert_eq!(host.get_pref(PREFS, K_SESSION).as_deref(), Some("{oops"));
        host.set_pref(PREFS, K_SESSION, "[1]");
        assert!(!sess.is_active(&mut host));
    }

    #[test]
    fn session_end_restarts_or_stops_engine_with_exact_scripts() {
        // Root mode, wasRunning = true -> restart via HELPER, show root notif.
        let mut host = FakeHost::new();
        let mut sess = ExternalSession::new();
        assert!(!sess.end(&mut host));
        assert!(sess.begin(&mut host, r#"{"name":"S","wasRunning":true}"#));
        host.root_runs.clear();
        assert!(sess.end(&mut host));
        assert!(!sess.is_active(&mut host));
        assert_eq!(host.ended.as_ref().unwrap()["active"], true);
        assert_eq!(host.ended.as_ref().unwrap()["name"], "S");
        assert_eq!(host.root_runs.len(), 3);
        assert_eq!(
            host.root_runs[0],
            (
                "rm -rf '/mnt/runtime/magicv2ray/run/override'\n".to_string(),
                30_000
            )
        );
        assert_eq!(
            host.root_runs[1].0,
            "D='/data/adb/magic_v2ray'\nif [ -f \"$D/config.base.json\" ]; then cp -f \"$D/config.base.json\" \"$D/config.v3.json\" && chmod 600 \"$D/config.v3.json\"; fi\nrm -f \"$D/config.base.json\" \"$D/excludelist.session.txt\"\n"
        );
        assert_eq!(
            host.root_runs[2],
            (
                "'/data/adb/modules/magic_v2ray/bin/xhuskydg_helper' proxy_control restart 2>&1"
                    .to_string(),
                60_000
            )
        );
        assert_eq!(host.root_notifs, vec![true]);
        assert_eq!(host.stop_engine_calls, 0);
        assert_eq!(host.vpn_restarts, 0);
        assert_eq!(host.ping_ui_calls, 1);
        // Second end: no session -> no side effects.
        assert!(!sess.end(&mut host));
        assert_eq!(host.root_runs.len(), 3);

        // Root mode, wasRunning = false -> stop engine.
        assert!(sess.begin(&mut host, r#"{"name":"S","wasRunning":false}"#));
        assert!(sess.end(&mut host));
        assert_eq!(host.stop_engine_calls, 1);
        assert!(host.root_notifs.len() == 1);

        // Non-root, wasRunning = true -> delete non-root dir, data dir in legacy script, vpn restart.
        host.non_root = true;
        host.deleted_nonroot = 0;
        host.root_runs.clear();
        assert!(sess.begin(&mut host, r#"{"name":"S","wasRunning":true}"#));
        assert!(sess.end(&mut host));
        assert_eq!(host.deleted_nonroot, 1);
        assert_eq!(host.root_runs.len(), 1);
        assert_eq!(
            host.root_runs[0].0,
            "D='/files/data'\nif [ -f \"$D/config.base.json\" ]; then cp -f \"$D/config.base.json\" \"$D/config.v3.json\" && chmod 600 \"$D/config.v3.json\"; fi\nrm -f \"$D/config.base.json\" \"$D/excludelist.session.txt\"\n"
        );
        assert_eq!(host.vpn_restarts, 1);
        assert_eq!(host.root_notifs.len(), 1);

        // Non-root, not running -> stopEngine.
        host.stop_engine_calls = 0;
        assert!(sess.begin(&mut host, r#"{"name":"S","wasRunning":false}"#));
        assert!(sess.end(&mut host));
        assert_eq!(host.stop_engine_calls, 1);
    }

    #[test]
    fn session_abandon_age_gate_and_sweep_stale() {
        let mut host = FakeHost::new();
        let mut sess = ExternalSession::new();
        assert!(!sess.abandon(&mut host));
        assert!(sess.begin(&mut host, r#"{"name":"S","wasRunning":true}"#));
        host.now += MIN_AGE_BEFORE_ABANDON_MS - 1;
        assert!(!sess.abandon(&mut host));
        assert!(sess.is_active(&mut host));
        host.now += 1;
        assert!(sess.abandon(&mut host));
        assert!(!sess.is_active(&mut host));
        assert_eq!(host.stop_engine_calls, 0);
        assert_eq!(host.vpn_restarts, 0);
        assert_eq!(host.ping_ui_calls, 1);
        assert!(host.root_runs[0].0.starts_with("rm -rf "));

        // sweepStale: sweeps assets always; purges override dir only when
        // inactive AND non-root.
        let mut host = FakeHost::new();
        host.non_root = false;
        sess.sweep_stale(&mut host);
        assert_eq!((host.sweeps, host.deleted_nonroot), (1, 0));
        host.non_root = true;
        sess.sweep_stale(&mut host);
        assert_eq!((host.sweeps, host.deleted_nonroot), (2, 1));
        assert!(sess.begin(&mut host, r#"{"name":"S"}"#));
        sess.sweep_stale(&mut host);
        assert_eq!((host.sweeps, host.deleted_nonroot), (3, 1));
        // install_assets / discard_stage delegate.
        assert_eq!(
            sess.install_assets(&mut host, "0123456789abcdef")
                .as_deref(),
            Some("the staged files are gone (the request took too long)")
        );
        sess.discard_stage(&mut host, "0123456789abcdef");
        assert_eq!(host.discarded, vec!["0123456789abcdef".to_string()]);
    }

    #[test]
    fn checked_asset_uri_and_limits() {
        assert_eq!(
            org_json::to_string(&asset_limits_json()),
            r#"{"overridesFileBytes":67108864,"assetBytes":67108864,"assetsTotalBytes":536870912,"assetFiles":32,"rules":"unlimited","hosts":"unlimited"}"#
        );
        assert!(valid_stage_id("0123456789abcdef"));
        assert!(!valid_stage_id("0123456789abcde"));
        assert!(!valid_stage_id("0123456789ABCDEF"));
        assert!(!valid_stage_id(""));
        let granted = vec!["content://prov/file".to_string()];
        assert_eq!(
            checked_asset_uri(None, "com.me", &granted),
            Err("empty file uri".into())
        );
        assert_eq!(
            checked_asset_uri(Some("  "), "com.me", &granted),
            Err("empty file uri".into())
        );
        assert_eq!(
            checked_asset_uri(Some("file:///x"), "com.me", &granted),
            Err("only content:// uris are accepted".into())
        );
        assert_eq!(
            checked_asset_uri(Some("content://"), "com.me", &granted),
            Err("only content:// uris are accepted".into())
        );
        assert_eq!(
            checked_asset_uri(Some("content://com.me.provider/x"), "com.me", &granted),
            Err("this uri belongs to Magic V2Ray itself".into())
        );
        assert_eq!(
            checked_asset_uri(Some("content://prov/other"), "com.me", &granted),
            Err("uri not granted: add it to the intent's ClipData with FLAG_GRANT_READ_URI_PERMISSION".into())
        );
        assert_eq!(
            checked_asset_uri(Some(" content://prov/file "), "com.me", &granted),
            Ok("content://prov/file".into())
        );
    }
}
