//! `exportlogs.js`: "Export app logs" — builds `settings.txt` (every settings
//! control with its English label and current value), `config.txt` (the active
//! node payload with credentials masked) and `session.txt` (external session
//! summary) and hands them to the APK host (`ksu.exportLogs`).
//!
//! The original file declared no globals; it only wired the
//! `btn-export-logs` button. `init()` is called by the WASM bootstrap and the
//! click handler is exported as [`export_logs`] (`exportLogs`).
//!
//! Pure text logic ported here and checked against the reference JS via
//! `rust/tools/webui-oracle.mjs`:
//! * UUID masking + URI credential masking ([`mask_text`], [`mask_uri`])
//! * package list parsing ([`parse_package_lines`])
//! * node scheme counting ([`count_by_scheme`])
//! * external-session diff + summary text ([`session_diff`], [`build_session_text`])
//! * active-node resolution + config.txt ([`resolve_active_node`], [`build_config_text`])
//! * settings snapshot text ([`build_settings_text`])

use mv2r_core::util::{
    decode_uri_component, js_ordered_keys, js_to_string, js_trim, to_js_json, to_js_json_pretty,
    truthy, try_decode_base64,
};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::OnceLock;
use wasm_bindgen::prelude::*;

pub const MASK: &str = "xxxxx";

// ---------------------------------------------------------------------------
// Generic JS string helpers
// ---------------------------------------------------------------------------

/// JS `String.prototype.length` (UTF-16 code units).
pub fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// JS `String.prototype.slice(start, end)` for the non-negative indices used
/// by the original (`slice(0, 120)`, `slice(0, 300)`, ...). A cut through a
/// surrogate pair yields U+FFFD (Rust strings cannot hold a lone surrogate).
pub fn js_slice(s: &str, start: usize, end: usize) -> String {
    if start >= end {
        return String::new();
    }
    let units: Vec<u16> = s.encode_utf16().collect();
    if start >= units.len() {
        return String::new();
    }
    let end = end.min(units.len());
    String::from_utf16_lossy(&units[start..end])
}

/// `.replace(/\s+/g, ' ').trim()`.
pub fn normalize_ws_trim(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_ws = false;
    for c in s.chars() {
        if mv2r_core::util::is_js_whitespace(c) {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(c);
            in_ws = false;
        }
    }
    js_trim(&out).to_string()
}

/// `.replace(/\r?\n/g, ' / ')`.
pub fn replace_newlines(s: &str) -> String {
    s.replace("\r\n", " / ").replace('\n', " / ")
}

/// `v || ''` for a JSON value (`None` = undefined property).
pub fn maybe_string(v: Option<&Value>) -> String {
    match v {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    }
}

/// String coercion of a property where missing means `undefined`.
pub fn prop_string(obj: &Value, key: &str) -> String {
    match obj.get(key) {
        Some(v) => js_to_string(v),
        None => "undefined".to_string(),
    }
}

fn first_truthy<'a>(a: Option<&'a Value>, b: Option<&'a Value>) -> Option<&'a Value> {
    if truthy(a) {
        a
    } else if truthy(b) {
        b
    } else {
        None
    }
}

/// `a || b || default` with JS string coercion of the winner.
fn or_two_str(a: Option<&Value>, b: Option<&Value>, default: &str) -> String {
    match first_truthy(a, b) {
        Some(v) => js_to_string(v),
        None => default.to_string(),
    }
}

/// `onOff(v)`.
pub fn on_off(v: Option<&Value>) -> &'static str {
    if truthy(v) {
        "ON"
    } else {
        "OFF"
    }
}

// ---------------------------------------------------------------------------
// Masking
// ---------------------------------------------------------------------------

fn uuid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
            .expect("valid regex")
    })
}

/// `maskText(s)`: every UUID-shaped string becomes `xxxxx`.
pub fn mask_text(s: &str) -> String {
    uuid_re().replace_all(s, MASK).into_owned()
}

/// `safeDecode(s)`: `decodeURIComponent` with the original string on failure.
pub fn safe_decode(s: &str) -> String {
    decode_uri_component(s).unwrap_or_else(|_| s.to_string())
}

/// `SECRET_PARAM_RE.test(k)` (case-insensitive, anchored; unlike some regex
/// flavours JS `$` without the `m` flag does not match before a final newline,
/// so a decoded key like `"token\n"` is not treated as secret).
pub fn is_secret_param(k: &str) -> bool {
    matches!(
        k.to_ascii_lowercase().as_str(),
        "password"
            | "pass"
            | "passwd"
            | "pwd"
            | "auth"
            | "auth-str"
            | "obfs-password"
            | "psk"
            | "secret"
            | "secretkey"
            | "privatekey"
            | "private_key"
            | "private-key"
            | "key"
            | "token"
            | "id"
            | "uuid"
            | "sid"
    )
}

fn userinfo_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^([a-z][a-z0-9+.-]*://)[^@/?#]*@").expect("valid regex"))
}

fn query_param_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([?&])([^=&#]+)=([^&#]*)").expect("valid regex"))
}

fn has_prefix_ci(s: &str, prefix: &str) -> bool {
    s.get(..prefix.len())
        .map(|p| p.eq_ignore_ascii_case(prefix))
        .unwrap_or(false)
}

/// Special cases of `maskUri`: chains, vmess (base64 JSON), legacy ss. Returns
/// `None` to fall through to the generic userinfo/query/UUID masking.
fn mask_uri_special(uri: &str) -> Option<String> {
    if has_prefix_ci(uri, "chain://") {
        let hops = mv2r_core::chain::parse_chain_hops(uri);
        let body: String = hops
            .iter()
            .enumerate()
            .map(|(i, h)| format!("\n    hop{} = {}", i + 1, mask_uri(h)))
            .collect();
        return Some(format!("chain://{body}"));
    }
    if has_prefix_ci(uri, "vmess://") {
        let body = try_decode_base64(&uri[8..]);
        if let Some(text) = body {
            if let Ok(mut j) = serde_json::from_str::<Value>(&text) {
                if truthy(Some(&j)) && (j.is_object() || j.is_array()) {
                    if let Value::Object(map) = &mut j {
                        for k in ["id", "uuid"] {
                            if map.get(k).is_some_and(|v| truthy(Some(v))) {
                                map.insert(k.to_string(), Value::String(MASK.to_string()));
                            }
                        }
                    }
                    return Some(format!(
                        "vmess:// (decoded JSON) {}",
                        mask_text(&to_js_json(&j))
                    ));
                }
            }
        }
    }
    if has_prefix_ci(uri, "ss://") && !uri.split('#').next().unwrap_or("").contains('@') {
        let payload = uri[5..].split('#').next().unwrap_or("");
        if let Some(dec) = try_decode_base64(payload) {
            if !dec.is_empty() {
                if let Some(at) = dec.rfind('@') {
                    if at > 0 {
                        let tail = &dec[at + 1..];
                        let method = dec.split(':').next().unwrap_or("");
                        let frag = if uri.contains('#') {
                            let rest = uri.split('#').skip(1).collect::<Vec<_>>().join("#");
                            format!(" #{rest}")
                        } else {
                            String::new()
                        };
                        return Some(format!("ss:// (decoded) {method}:{MASK}@{tail}{frag}"));
                    }
                }
            }
        }
    }
    None
}

/// `maskUri(uri)`: URI payload with credentials hidden — userinfo replaced by
/// `xxxxx`, secret query parameters masked, UUID-shaped strings masked, and
/// decoded special forms (chain hops, vmess JSON, legacy ss) handled like the
/// original.
pub fn mask_uri(uri: &str) -> String {
    let uri = js_trim(uri);
    if uri.is_empty() {
        return "(empty)".to_string();
    }
    if let Some(out) = mask_uri_special(uri) {
        return out;
    }
    let with_userinfo = userinfo_re()
        .replace(uri, |caps: &regex::Captures| {
            format!("{}{}@", &caps[1], MASK)
        })
        .into_owned();
    let with_params = query_param_re()
        .replace_all(&with_userinfo, |caps: &regex::Captures| {
            let key = &caps[2];
            if is_secret_param(&safe_decode(key)) {
                format!("{}{}={}", &caps[1], key, MASK)
            } else {
                caps[0].to_string()
            }
        })
        .into_owned();
    mask_text(&with_params)
}

// ---------------------------------------------------------------------------
// Package list parsing (exclude list / session exclude files)
// ---------------------------------------------------------------------------

/// `pk(text)` and the exclude-list reader in exportLogs:
/// `String(t || '').split(/\r?\n/).map(l => l.replace(/#.*/, '').trim()).filter(l => /^[A-Za-z0-9_.]+$/.test(l))`.
pub fn parse_package_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let line = line
            .split_once('#')
            .map(|(before, _)| before)
            .unwrap_or(line);
        let line = js_trim(line);
        if !line.is_empty()
            && line
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            out.push(line.to_string());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Profile scheme counting
// ---------------------------------------------------------------------------

fn scheme_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^([a-z0-9]+)://").expect("valid regex"))
}

/// `countByScheme(prof)`: `{ cats, nodes, by: { scheme: count } }`.
#[derive(Debug, Clone, PartialEq)]
pub struct SchemeCounts {
    pub cats: usize,
    pub nodes: usize,
    /// Insertion-ordered scheme counts (a `serde_json::Map` keeps insertion
    /// order); use [`SchemeCounts::by_pairs_js_order`] for `Object.keys` order.
    pub by: Map<String, Value>,
}

impl SchemeCounts {
    pub fn by_pairs_js_order(&self) -> Vec<(String, String)> {
        js_ordered_keys(&self.by)
            .into_iter()
            .map(|k| (k.clone(), js_to_string(&self.by[k])))
            .collect()
    }
}

fn scheme_of(raw_uri: &str) -> String {
    match scheme_re().captures(raw_uri) {
        Some(caps) => caps[1].to_ascii_lowercase(),
        None => "other".to_string(),
    }
}

fn count_nodes(prof: &Value, by: &mut Map<String, Value>, nodes: &mut usize) {
    if let Some(arr) = prof.get("nodes").and_then(Value::as_array) {
        for n in arr {
            *nodes += 1;
            let raw = maybe_string(n.get("rawUri"));
            let scheme = scheme_of(&raw);
            let prev = by.get(&scheme).and_then(Value::as_u64).unwrap_or(0);
            by.insert(scheme, json!(prev + 1));
        }
    }
}

/// `countByScheme(prof)`.
pub fn count_by_scheme(prof: Option<&Value>) -> SchemeCounts {
    let mut out = SchemeCounts {
        cats: 0,
        nodes: 0,
        by: Map::new(),
    };
    let Some(prof) = prof.filter(|p| truthy(Some(p))) else {
        return out;
    };
    match prof {
        Value::Object(map) => {
            for cat in js_ordered_keys(map) {
                out.cats += 1;
                count_nodes(&map[cat], &mut out.by, &mut out.nodes);
            }
        }
        Value::Array(items) => {
            // Object.keys(array) = "0", "1", ...; each item is treated as a category.
            for item in items {
                out.cats += 1;
                count_nodes(item, &mut out.by, &mut out.nodes);
            }
        }
        Value::String(s) => {
            // Object.keys(string) = every UTF-16 index; characters have no .nodes.
            out.cats = utf16_len(s);
        }
        _ => {}
    }
    out
}

// ---------------------------------------------------------------------------
// External session
// ---------------------------------------------------------------------------

/// `sess` object built by `loadSession()`.
#[derive(Debug, Clone, Default)]
pub struct Session {
    /// `extState()` result (truthy, `active` truthy).
    pub state: Value,
    /// `session.json` parsed value (or `{}`).
    pub meta: Value,
    /// `settings.base64` decoded JSON, or `None` when unreadable.
    pub settings: Option<Value>,
    pub override_exclude: Vec<String>,
    pub session_exclude: Vec<String>,
}

impl Session {
    pub fn meta(&self) -> Option<&Value> {
        if truthy(Some(&self.meta)) {
            Some(&self.meta)
        } else {
            None
        }
    }

    pub fn state(&self) -> Option<&Value> {
        if truthy(Some(&self.state)) {
            Some(&self.state)
        } else {
            None
        }
    }
}

fn prop_opt<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    match v {
        Value::Object(map) => map.get(key),
        Value::Array(items) => key.parse::<usize>().ok().and_then(|i| items.get(i)),
        _ => None,
    }
}

fn join_sections(v: Option<&Value>) -> String {
    match v {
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
            .join(", "),
        _ => String::new(),
    }
}

/// `buildSessionText(sess)`; `started` is `new Date(st.startedAt).toString()`
/// or `"(unknown)"` when `st.startedAt` is falsy.
pub fn build_session_text(sess: &Session, started: &str) -> Vec<String> {
    let empty = json!({});
    let m = sess.meta().unwrap_or(&empty);
    let st = sess.state().unwrap_or(&empty);
    let mut l: Vec<String> = Vec::new();
    l.push("== External session (another app is driving the connection) ==".to_string());
    let caller_label = or_two_str(
        m.get("callerLabel"),
        st.get("callerLabel"),
        "(unknown / not verified)",
    );
    let caller_suffix = match first_truthy(m.get("caller"), st.get("caller")) {
        Some(c) => format!(" [{}]", js_to_string(c)),
        None => String::new(),
    };
    l.push(format!("  Requested by: {caller_label}{caller_suffix}"));
    if let Some(src) = m.get("source").filter(|v| truthy(Some(v))) {
        l.push(format!("  Request source: {}", js_to_string(src)));
    }
    l.push(format!(
        "  Session name: {}",
        or_two_str(m.get("name"), st.get("name"), "(none)")
    ));
    let node_src = if truthy(m.get("nodeFromApp")) {
        "sent by the app"
    } else {
        "the user's selected node (the app only overrode settings)"
    };
    l.push(format!("  Node: {node_src}"));
    let sections = join_sections(first_truthy(m.get("sections"), st.get("sections")));
    l.push(format!(
        "  Overridden sections: {}",
        if sections.is_empty() {
            "(none)"
        } else {
            &sections
        }
    ));
    l.push(format!("  Started: {started}"));
    l.push(format!(
        "  Engine was running before the session: {}",
        on_off(st.get("wasRunning"))
    ));
    l
}

fn json_stringify_prop(v: Option<&Value>) -> Option<String> {
    v.map(to_js_json)
}

/// `sessionDiff(user, eff)`: one line per key whose JSON differs between the
/// user's settings and the effective session settings (`customHosts` skipped).
pub fn session_diff(user: &Value, eff: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if !truthy(Some(eff)) {
        return out;
    }
    let keys: Vec<String> = match eff {
        Value::Object(map) => js_ordered_keys(map).into_iter().cloned().collect(),
        Value::Array(items) => (0..items.len()).map(|i| i.to_string()).collect(),
        Value::String(s) => (0..utf16_len(s)).map(|i| i.to_string()).collect(),
        _ => Vec::new(),
    };
    for k in keys {
        if k == "customHosts" {
            continue;
        }
        let a = json_stringify_prop(prop_opt(user, &k));
        let b = json_stringify_prop(prop_opt(eff, &k));
        if a != b {
            let b_text = b
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("undefined");
            let a_text = a
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("undefined");
            out.push(format!(
                "    {k}: {}   (user: {})",
                js_slice(b_text, 0, 300),
                js_slice(a_text, 0, 300)
            ));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// settings.txt
// ---------------------------------------------------------------------------

/// Inputs of `buildSettingsText` resolved from the page / DOM.
pub struct SettingsInputs<'a> {
    pub non_root: bool,
    /// `advSettings` (the user's own saved settings).
    pub user_adv: &'a Value,
    /// Settings in effect (`sess.settings` during an external session, else `advSettings`).
    pub effective_adv: &'a Value,
    /// `MVTheme.get()` result (or `{}`).
    pub theme: &'a Value,
    /// `$('about-version').textContent` (None when missing).
    pub module_version: Option<String>,
    /// `currentLang` (or `"(unknown)"`).
    pub ui_language: String,
    /// `profiles` (or `{}`).
    pub profiles: &'a Value,
    /// `describeTab('tab-settings')`.
    pub traffic_tab: Vec<String>,
    /// `describeTab('tab-network')`.
    pub network_tab: Vec<String>,
    /// Parsed exclude list (`pk` of `excludelist.txt`).
    pub exclude_list: Vec<String>,
    /// Raw engine status (`proxy_control status` output + running/exit-code suffix).
    pub engine_status: String,
    /// `new Date().toString()`.
    pub generated_at: String,
    pub sess: Option<&'a Session>,
    /// `new Date(st.startedAt).toString()` or `"(unknown)"` (used when `sess` is set).
    pub session_started: String,
}

fn sections_has_exclude(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Array(items)) => items.iter().any(|x| x.as_str() == Some("exclude")),
        Some(Value::String(s)) => s.contains("exclude"),
        _ => false,
    }
}

fn raw_settings(a: &Value) -> Value {
    let mut raw = Map::new();
    if let Value::Object(map) = a {
        for k in js_ordered_keys(map) {
            if k == "customHosts" || k == "routingRules" {
                continue;
            }
            raw.insert(k.clone(), map[k].clone());
        }
    }
    Value::Object(raw)
}

const ROUTING_RULE_KEYS: [&str; 7] = [
    "domain",
    "ip",
    "port",
    "sourceIP",
    "sourcePort",
    "network",
    "protocol",
];

/// `buildSettingsText(engineStatus, excludeList, sess)`.
pub fn build_settings_text(inputs: &SettingsInputs<'_>) -> String {
    let user_a = inputs.user_adv;
    let a = inputs.effective_adv;
    let theme = inputs.theme;
    let mut l: Vec<String> = Vec::new();

    l.push("Magic V2Ray - settings snapshot".to_string());
    l.push(format!("Generated: {}", inputs.generated_at));
    l.push(
        "Labels are in English; values are what the UI shows now (unsaved edits included)."
            .to_string(),
    );
    l.push(String::new());

    if let Some(sess) = inputs.sess {
        l.extend(build_session_text(sess, &inputs.session_started));
        l.push(
            "  NOTE: the settings below are the ones in effect for the app's session. Values the app changed are listed here"
                .to_string(),
        );
        l.push(
            "  with the user's own value in brackets; the form-based Traffic / Network listings show the user's own saved values."
                .to_string(),
        );
        let diff = match &sess.settings {
            Some(eff) => session_diff(user_a, eff),
            None => Vec::new(),
        };
        l.push(format!("  Settings changed by the app ({}):", diff.len()));
        l.extend(diff);
        l.push(String::new());
    }

    l.push("== App ==".to_string());
    l.push(format!(
        "  Root mode: {}",
        if inputs.non_root {
            "NO - Non-root (Android VpnService)"
        } else {
            "YES - Root (iptables / policy routing)"
        }
    ));
    l.push(format!(
        "  Engine status: {}",
        if inputs.engine_status.is_empty() {
            "(unknown)"
        } else {
            &inputs.engine_status
        }
    ));
    let module_version = inputs
        .module_version
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("(unknown)");
    l.push(format!("  Module version: {module_version}"));
    l.push(format!("  UI language: {}", inputs.ui_language));
    let theme_name = mv2r_core::util::or_str(theme.get("theme"), "system");
    let theme_color = mv2r_core::util::or_str(theme.get("color"), "default");
    let seed_suffix = if theme_color == "custom" {
        format!(" ({})", prop_string(theme, "seed"))
    } else {
        String::new()
    };
    l.push(format!(
        "  Theme: {theme_name}, primary color: {theme_color}{seed_suffix}"
    ));
    l.push(format!(
        "  Professional mode (custom config.json): {}",
        on_off(a.get("proMode"))
    ));
    let pc =
        if inputs.profiles.is_object() || inputs.profiles.is_array() || inputs.profiles.is_null() {
            count_by_scheme(Some(inputs.profiles))
        } else {
            count_by_scheme(None)
        };
    let mut nodes_line = format!("  Saved nodes: {} in {} categories", pc.nodes, pc.cats);
    if pc.nodes > 0 {
        let parts: Vec<String> = pc
            .by_pairs_js_order()
            .into_iter()
            .map(|(k, v)| format!("{k} x{v}"))
            .collect();
        nodes_line.push_str(&format!(" ({})", parts.join(", ")));
    }
    l.push(nodes_line);

    l.push(String::new());
    l.push(format!(
        "== Traffic settings =={}",
        if inputs.sess.is_some() {
            " (user's own saved values - see \"External session\" above for what the app changed)"
        } else {
            ""
        }
    ));
    l.extend(inputs.traffic_tab.iter().cloned());

    l.push(String::new());
    l.push(format!(
        "== Network settings =={}",
        if inputs.sess.is_some() {
            " (user's own saved values)"
        } else {
            ""
        }
    ));
    l.extend(inputs.network_tab.iter().cloned());

    l.push(String::new());
    l.push("[Bypass LAN]".to_string());
    let cidrs = js_trim(&maybe_string(a.get("lanProxyCidrs"))).to_string();
    l.push(format!(
        "  Ranges sent through Xray instead of bypassed: {}",
        if cidrs.is_empty() {
            "(none - every listed LAN range bypasses Xray)"
        } else {
            &cidrs
        }
    ));

    l.push(String::new());
    l.push("== Exclude apps ==".to_string());
    l.push(format!("  Enable: {}", on_off(a.get("excludeApps"))));
    let mut exclude_list: Vec<String> = inputs.exclude_list.clone();
    if let Some(sess) = inputs.sess {
        let sections_has = sess
            .meta()
            .map(|m| sections_has_exclude(m.get("sections")))
            .unwrap_or(false);
        let eff: Vec<String> = if !sess.override_exclude.is_empty() || sections_has {
            sess.override_exclude.clone()
        } else {
            exclude_list.clone()
        };
        let mut merged = eff.clone();
        for p in &sess.session_exclude {
            if !eff.contains(p) {
                merged.push(p.clone());
            }
        }
        exclude_list = merged;
        l.push(
            "  (effective list for the session: app override + packages the app asked to exclude)"
                .to_string(),
        );
    }
    l.push(format!(
        "  Apply changes automatically: {}",
        on_off(a.get("excludeAutoApply"))
    ));
    l.push(format!("  Excluded packages ({}):", exclude_list.len()));
    for p in &exclude_list {
        l.push(format!("    {p}"));
    }

    l.push(String::new());
    l.push("== Routing settings ==".to_string());
    let empty_rules: Vec<Value> = Vec::new();
    let rules: &Vec<Value> = match a.get("routingRules") {
        Some(Value::Array(v)) => v,
        _ => &empty_rules,
    };
    let enabled = rules
        .iter()
        .filter(|r| truthy(Some(r)) && r.get("enabled") != Some(&Value::Bool(false)))
        .count();
    l.push(format!("  Rules: {} ({} enabled)", rules.len(), enabled));
    for (i, r) in rules.iter().enumerate() {
        if !truthy(Some(r)) {
            continue;
        }
        let mut m: Vec<String> = Vec::new();
        for k in ROUTING_RULE_KEYS {
            if let Some(v) = r.get(k).filter(|v| truthy(Some(v))) {
                let s = js_to_string(v);
                let sliced = js_slice(&s, 0, 120);
                let dots = if utf16_len(&s) > 120 { "..." } else { "" };
                m.push(format!("{k}={sliced}{dots}"));
            }
        }
        let remarks = mv2r_core::util::or_str(r.get("remarks"), "");
        let state = if r.get("enabled") == Some(&Value::Bool(false)) {
            "off"
        } else {
            "on"
        };
        let match_text = if m.is_empty() {
            "(match all)".to_string()
        } else {
            m.join(" ")
        };
        let outbound = mv2r_core::util::or_str(r.get("outboundTag"), "?");
        l.push(format!(
            "    {}. [{state}] {remarks} | {match_text} -> {outbound}",
            i + 1
        ));
    }
    let pg_count = match a.get("policyGroups") {
        Some(Value::Array(v)) => v.len(),
        _ => 0,
    };
    l.push(format!("  Policy groups: {pg_count}"));

    l.push(String::new());
    l.push("== Custom hosts ==".to_string());
    let ch = maybe_string(a.get("customHosts"));
    if ch.is_empty() {
        l.push("  (empty)".to_string());
    } else {
        l.push(format!(
            "  {} chars, {} lines (content not exported)",
            utf16_len(&ch),
            ch.matches('\n').count() + 1
        ));
    }

    l.push(String::new());
    l.push("== Raw settings (customHosts / routingRules omitted) ==".to_string());
    l.push(to_js_json_pretty(&raw_settings(a)));

    let mut text = l.join("\n");
    text.push('\n');
    text
}

// ---------------------------------------------------------------------------
// config.txt
// ---------------------------------------------------------------------------

/// Active node resolved from `activeConfig` + `profiles`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ResolvedActive {
    /// Empty when no node is selected (the config builder applies the default).
    pub title: String,
    pub uris: Vec<String>,
}

fn js_strict_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        _ => a == b,
    }
}

fn node_raw_uri(n: &Value) -> String {
    match n.get("rawUri") {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    }
}

/// `buildConfigText`'s active-node resolution. `find_group(id)` and
/// `group_nodes(group)` stand for main.js's `_findPolicyGroup` /
/// `_policyGroupNodes` (passed in so this stays pure).
pub fn resolve_active_node(
    active_config: Option<&str>,
    profiles: &Value,
    find_group: &dyn Fn(&str) -> Option<Value>,
    group_nodes: &dyn Fn(&Value) -> Vec<Value>,
) -> ResolvedActive {
    let mut out = ResolvedActive::default();
    let Some(ac) = active_config.filter(|s| !s.is_empty()) else {
        return out;
    };
    // JS: var i = activeConfig.indexOf(':'); cat = slice(0, i); id = slice(i + 1).
    // Without a ':' i is -1: cat = slice(0, -1) (all but the last UTF-16 unit),
    // id = slice(0) (the whole string).
    let (cat, id) = match ac.find(':') {
        Some(i) => (ac[..i].to_string(), ac[i + 1..].to_string()),
        None => {
            let units: Vec<u16> = ac.encode_utf16().collect();
            let cat = if units.is_empty() {
                String::new()
            } else {
                String::from_utf16_lossy(&units[..units.len() - 1])
            };
            (cat, ac.to_string())
        }
    };
    let node = profiles
        .get(&cat)
        .and_then(|c| c.get("nodes"))
        .and_then(Value::as_array)
        .and_then(|nodes| {
            nodes.iter().find(|n| {
                n.get("id")
                    .map(|nid| js_strict_eq(nid, &Value::String(id.clone())))
                    .unwrap_or(false)
            })
        })
        .cloned();
    let Some(node) = node else {
        return out;
    };
    let name = or_two_str(node.get("name"), node.get("address"), &id);
    out.title = format!("Active node: {name}  (category: {cat})");
    let raw = node_raw_uri(&node);
    if let Some(group_id) = raw.strip_prefix("pgroup://") {
        let g = find_group(group_id);
        let group_label = match &g {
            Some(g) if truthy(Some(g)) => {
                let name = g.get("name").filter(|v| truthy(Some(v)));
                let gid = g.get("id").filter(|v| truthy(Some(v)));
                match name.or(gid) {
                    Some(v) => js_to_string(v),
                    None => raw.clone(),
                }
            }
            _ => raw.clone(),
        };
        out.title
            .push_str(&format!("\nPolicy group: {group_label}"));
        if let Some(g) = &g {
            for n in group_nodes(g).into_iter().take(30) {
                out.uris.push(node_raw_uri(&n));
            }
        }
    } else {
        out.uris.push(raw);
    }
    out
}

/// external.js's `_extParsePolicyGroup` (only passed when it is a function):
/// returns the policy group's member URIs.
pub type ExtPolicyGroupParser<'a> = &'a dyn Fn(&str) -> Option<Vec<String>>;

/// `buildConfigText(sess)`: `resolved` comes from [`resolve_active_node`];
/// `ext_parse_policy_group` stands for external.js's `_extParsePolicyGroup`
/// (`Some` only when that global is a function) and returns its `members`.
pub fn build_config_text(
    sess: Option<&Session>,
    resolved: ResolvedActive,
    ext_parse_policy_group: Option<ExtPolicyGroupParser<'_>>,
) -> String {
    let mut l: Vec<String> = Vec::new();
    l.push("Magic V2Ray - active config".to_string());
    l.push(format!(
        "UUIDs, passwords and keys are replaced with {MASK}."
    ));
    l.push(String::new());

    let mut uris = resolved.uris;
    let mut title = resolved.title;

    if let Some(sess) = sess {
        let empty = json!({});
        let sm = sess.meta().unwrap_or(&empty);
        if let Some(raw_uri) = sm.get("rawUri").filter(|v| truthy(Some(v))) {
            uris = vec![js_to_string(raw_uri)];
        }
        let raw_uri_text = maybe_string(sm.get("rawUri"));
        if has_prefix_ci(&raw_uri_text, "policygroup://") {
            if let Some(parser) = ext_parse_policy_group {
                if let Some(members) = parser(&raw_uri_text) {
                    uris = members.into_iter().take(30).collect();
                }
            }
        }
        let from = match sm.get("callerLabel").filter(|v| truthy(Some(v))) {
            Some(v) => format!(" from {}", js_to_string(v)),
            None => String::new(),
        };
        let state_name = sess.state().and_then(|s| s.get("name"));
        let name = or_two_str(sm.get("name"), state_name, "(unnamed)");
        let own = if truthy(sm.get("nodeFromApp")) {
            ""
        } else {
            "  [the user's own node, only settings were overridden]"
        };
        title = format!("Active node (external session{from}): {name}{own}");
    }
    if title.is_empty() {
        title = "Active node: (none - built-in direct node, or nothing selected)".to_string();
    }
    l.push(title);
    l.push(String::new());

    let count = uris.len();
    for (idx, u) in uris.iter().enumerate() {
        let label = if count > 1 {
            format!("URI payload #{}:", idx + 1)
        } else {
            "URI payload:".to_string()
        };
        l.push(label);
        l.push(format!("  {}", mask_uri(u)));
        let mut flags: Vec<&str> = Vec::new();
        if mv2r_core::chain::is_plain_vless_uri(u) {
            flags.push("VLESS without TLS / encryption (plaintext)");
        }
        if mv2r_core::chain::is_plain_trojan_uri(u) {
            flags.push("Trojan without TLS (plaintext)");
        }
        if !flags.is_empty() {
            l.push(format!("  WARNING: {}", flags.join("; ")));
        }
        l.push(String::new());
    }
    l.push("The generated Xray config is in config.json.".to_string());
    let mut text = l.join("\n");
    text.push('\n');
    text
}

// ---------------------------------------------------------------------------
// DOM glue (wasm32 only)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
mod web {
    use super::*;
    use crate::dom;
    use crate::i18n::{effective_lang, tr, translate_with};
    use crate::paths::{run_paths, sh_quote, EXT_SESSION_EXCLUDE_NAME};
    use std::sync::atomic::{AtomicBool, Ordering};
    use wasm_bindgen::JsCast;
    use web_sys::{Element, Node, NodeList};

    static BUSY: AtomicBool = AtomicBool::new(false);

    fn tr_owned(key: &str, params: &[(&str, String)]) -> String {
        let lang = effective_lang();
        let owned: Vec<(String, String)> = params
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        translate_with(&lang, key, &owned).unwrap_or_else(|_| crate::i18n::lookup(&lang, key))
    }

    fn set_disabled(el: &Element, disabled: bool) {
        let _ = js_sys::Reflect::set(
            el,
            &JsValue::from_str("disabled"),
            &JsValue::from_bool(disabled),
        );
    }

    /// `execShell(cmd, cb)` (main.js), calling `cb(stdout, stderr, errno)` once.
    fn exec_shell(cmd: &str, cb: impl FnOnce(JsValue, JsValue, JsValue) + 'static) {
        let mut slot = Some(cb);
        let f = dom::global_prop("execShell");
        let Ok(f) = f.dyn_into::<js_sys::Function>() else {
            // main.js's own fallback when window.ksu is not available.
            if let Some(cb) = slot.take() {
                cb(
                    JsValue::from_str("ERROR"),
                    JsValue::from_str(""),
                    JsValue::from_f64(1.0),
                );
            }
            return;
        };
        let closure = Closure::<dyn FnMut(JsValue, JsValue, JsValue)>::new(
            move |out: JsValue, err: JsValue, errno: JsValue| {
                if let Some(cb) = slot.take() {
                    cb(out, err, errno);
                }
            },
        );
        let _ = f.call2(
            &JsValue::UNDEFINED,
            &JsValue::from_str(cmd),
            closure.as_ref(),
        );
        closure.forget();
    }

    fn node_list(list: NodeList) -> Vec<Node> {
        (0..list.length()).filter_map(|i| list.item(i)).collect()
    }

    fn qsa(el: &Element, selector: &str) -> Vec<Element> {
        el.query_selector_all(selector)
            .map(|list| {
                node_list(list)
                    .into_iter()
                    .filter_map(|n| n.dyn_into::<Element>().ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn qs(el: &Element, selector: &str) -> Option<Element> {
        el.query_selector(selector).ok().flatten()
    }

    /// `enText(el)`.
    fn en_text(el: &Element) -> String {
        if let Some(key) = el.get_attribute("data-i18n") {
            if !key.is_empty() {
                if let Some(en) = crate::i18n::en_entry(&key) {
                    return en.to_string();
                }
            }
        }
        let raw = el.text_content().unwrap_or_default();
        normalize_ws_trim(&raw)
    }

    /// `isHiddenWithin(el, root)`.
    fn is_hidden_within(el: &Element, root: &Element) -> bool {
        let mut cur = Some(el.clone());
        while let Some(n) = cur {
            if n == *root {
                break;
            }
            if dom::get_prop(&n, "hidden").is_truthy() {
                return true;
            }
            let style = dom::get_prop(&n, "style");
            if style.is_object()
                && dom::get_prop(&style, "display").as_string().as_deref() == Some("none")
            {
                return true;
            }
            let parent = dom::get_prop(&n, "parentElement");
            cur = if parent.is_null() || parent.is_undefined() {
                None
            } else {
                parent.dyn_into::<Element>().ok()
            };
        }
        false
    }

    /// `controlValue(ctl)`; `None` = the `null` return for an unchecked radio.
    fn control_value(ctl: &Element) -> Option<String> {
        let ty = dom::get_prop(ctl, "type").as_string().unwrap_or_default();
        if ty == "checkbox" {
            let checked = dom::get_prop(ctl, "checked").is_truthy();
            return Some(if checked { "ON" } else { "OFF" }.to_string());
        }
        if ty == "radio" {
            let checked = dom::get_prop(ctl, "checked").is_truthy();
            return if checked {
                Some("selected".to_string())
            } else {
                None
            };
        }
        let tag = dom::get_prop(ctl, "tagName")
            .as_string()
            .unwrap_or_default();
        if tag == "SELECT" {
            let selected_index = dom::get_prop(ctl, "selectedIndex").as_f64().unwrap_or(-1.0);
            let index_key = format!("{}", selected_index.trunc() as i64);
            let options = dom::get_prop(ctl, "options");
            let opt = dom::get_prop(&options, &index_key);
            if !opt.is_object() || opt.is_null() {
                return Some(String::new());
            }
            let key = dom::call_method(&opt, "getAttribute", &[JsValue::from_str("data-i18n")])
                .and_then(|v| v.as_string())
                .unwrap_or_default();
            let en_text = if key.is_empty() {
                None
            } else {
                crate::i18n::en_entry(&key)
            };
            let value = dom::js_to_string(&dom::get_prop(&opt, "value"));
            let text = match en_text {
                Some(en) => en.to_string(),
                None => {
                    let tc = dom::get_prop(&opt, "textContent");
                    let tc = if tc.is_truthy() {
                        dom::js_to_string(&tc)
                    } else {
                        String::new()
                    };
                    let trimmed = js_trim(&tc).to_string();
                    if !trimmed.is_empty() {
                        trimmed
                    } else {
                        value.clone()
                    }
                }
            };
            return Some(if text == value {
                text
            } else {
                format!("{text} [{value}]")
            });
        }
        let v_raw = dom::get_prop(ctl, "value");
        let v = if v_raw.is_null() || v_raw.is_undefined() {
            String::new()
        } else {
            dom::js_to_string(&v_raw)
        };
        if v.is_empty() {
            return Some("(empty)".to_string());
        }
        let lines = v.matches('\n').count() + 1;
        if utf16_len(&v) > 300 {
            let head = replace_newlines(&js_slice(&v, 0, 120));
            return Some(format!(
                "{} chars, {} lines: {} ...",
                utf16_len(&v),
                lines,
                head
            ));
        }
        Some(replace_newlines(&v))
    }

    /// `describeTab(tabId)`.
    fn describe_tab(tab_id: &str) -> Vec<String> {
        let Some(tab) = dom::el(tab_id) else {
            return vec![format!("(tab not found: {tab_id})")];
        };
        let mut out: Vec<String> = Vec::new();
        let mut last_group: Option<String> = None;
        for row in qsa(&tab, ".setting-item-row") {
            let ctls = qsa(
                &row,
                "input:not([type=button]):not([type=submit]), select, textarea",
            );
            if ctls.is_empty() {
                continue;
            }
            let box_el = row.closest(".settings-group-box").ok().flatten();
            let h4 = box_el.as_ref().and_then(|b| qs(b, "h4"));
            let group = h4.as_ref().map(en_text).unwrap_or_default();
            if last_group.as_deref() != Some(group.as_str()) {
                if !out.is_empty() {
                    out.push(String::new());
                }
                out.push(format!(
                    "[{}]",
                    if group.is_empty() { "General" } else { &group }
                ));
                last_group = Some(group);
            }
            let label_el = qs(&row, "h4")
                .or_else(|| qs(&row, "label span[data-i18n]"))
                .or_else(|| qs(&row, "label[data-i18n]"))
                .or_else(|| qs(&row, "label"));
            let label = label_el.as_ref().map(en_text).unwrap_or_default();
            let count = ctls.len();
            for ctl in &ctls {
                let Some(val) = control_value(ctl) else {
                    continue;
                };
                let ctl_id = dom::get_prop(ctl, "id").as_string().unwrap_or_default();
                let mut name = if !label.is_empty() {
                    label.clone()
                } else if !ctl_id.is_empty() {
                    ctl_id.clone()
                } else {
                    let n = dom::get_prop(ctl, "name").as_string().unwrap_or_default();
                    if !n.is_empty() {
                        n
                    } else {
                        "(unnamed)".to_string()
                    }
                };
                if count > 1 && !ctl_id.is_empty() {
                    name.push_str(&format!(" <{ctl_id}>"));
                }
                let mut flags = String::new();
                if dom::get_prop(ctl, "disabled").is_truthy() {
                    flags.push_str(" [disabled]");
                }
                if is_hidden_within(ctl, &tab) {
                    flags.push_str(" [hidden]");
                }
                out.push(format!("  {name}: {val}{flags}"));
            }
        }
        out
    }

    fn ext_state() -> Option<Value> {
        let f = dom::global_prop("extState");
        let f = f.dyn_into::<js_sys::Function>().ok()?;
        let ret = dom::call_function(&f, &JsValue::UNDEFINED, &[])?;
        let v = dom::js_to_json(&ret)?;
        if truthy(v.get("active")) {
            Some(v)
        } else {
            None
        }
    }

    fn session_started(sess: &Session) -> String {
        let started = sess
            .state()
            .and_then(|s| s.get("startedAt"))
            .filter(|v| truthy(Some(v)));
        match started {
            Some(v) => {
                let js = serde_wasm_bindgen::to_value(v).unwrap_or(JsValue::UNDEFINED);
                dom::date_to_string(&js)
            }
            None => "(unknown)".to_string(),
        }
    }

    fn load_session(cb: impl FnOnce(Option<Session>) + 'static) {
        let Some(st) = ext_state() else {
            cb(None);
            return;
        };
        let paths = run_paths();
        let dir = sh_quote(&paths.override_dir);
        exec_shell(
            &format!("cat {dir}/session.json 2>/dev/null"),
            move |meta_raw, _meta_err, _meta_errno| {
                let dir2 = dir.clone();
                exec_shell(
                    &format!("cat {dir2}/settings.base64 2>/dev/null"),
                    move |set_raw, _set_err, _set_errno| {
                        let dir3 = dir2.clone();
                        let st2 = st.clone();
                        exec_shell(
                            &format!(
                                "cat {dir3}/excludelist.txt 2>/dev/null; echo \"@@SEP@@\"; cat {dir3}/{EXT_SESSION_EXCLUDE_NAME} 2>/dev/null"
                            ),
                            move |ex_raw, _ex_err, _ex_errno| {
                                let meta_text = if meta_raw.is_truthy() {
                                    dom::js_to_string(&meta_raw)
                                } else {
                                    "{}".to_string()
                                };
                                let mut meta = json!({});
                                if let Ok(v) = serde_json::from_str::<Value>(&meta_text) {
                                    if truthy(Some(&v)) {
                                        meta = v;
                                    }
                                }
                                let set_text = {
                                    let raw = if set_raw.is_truthy() {
                                        dom::js_to_string(&set_raw)
                                    } else {
                                        String::new()
                                    };
                                    js_trim(&raw).to_string()
                                };
                                let merged: Option<Value> =
                                    mv2r_core::util::decode_base64(&set_text)
                                        .ok()
                                        .and_then(|text| serde_json::from_str::<Value>(&text).ok());
                                let ex_text = if ex_raw.is_truthy() {
                                    dom::js_to_string(&ex_raw)
                                } else {
                                    String::new()
                                };
                                let parts: Vec<&str> = ex_text.split("@@SEP@@").collect();
                                let override_exclude = parse_package_lines(parts.first().copied().unwrap_or(""));
                                let session_exclude = parse_package_lines(parts.get(1).copied().unwrap_or(""));
                                cb(Some(Session {
                                    state: st2,
                                    meta,
                                    settings: merged,
                                    override_exclude,
                                    session_exclude,
                                }));
                            },
                        );
                    },
                );
            },
        );
    }

    fn lexical_json(name: &str) -> Option<Value> {
        let expr = match name {
            "advSettings" => {
                "typeof advSettings !== 'undefined' ? JSON.stringify(advSettings) : ''"
            }
            "profiles" => "typeof profiles !== 'undefined' ? JSON.stringify(profiles) : ''",
            _ => return None,
        };
        let s = js_sys::eval(expr).ok()?.as_string()?;
        if s.is_empty() {
            return None;
        }
        serde_json::from_str(&s).ok()
    }

    fn active_config_lexical() -> Option<String> {
        let v = js_sys::eval("typeof activeConfig === 'string' ? activeConfig : ''")
            .ok()?
            .as_string()?;
        if v.is_empty() {
            None
        } else {
            Some(v)
        }
    }

    fn find_group(id: &str) -> Option<Value> {
        let f = dom::global_prop("_findPolicyGroup");
        let f = f.dyn_into::<js_sys::Function>().ok()?;
        let ret = dom::call_function(&f, &JsValue::UNDEFINED, &[JsValue::from_str(id)])?;
        if !ret.is_truthy() {
            return None;
        }
        serde_wasm_bindgen::from_value(ret).ok()
    }

    fn group_nodes(group: &Value) -> Vec<Value> {
        let f = dom::global_prop("_policyGroupNodes");
        let Ok(f) = f.dyn_into::<js_sys::Function>() else {
            return Vec::new();
        };
        let arg = serde_wasm_bindgen::to_value(group).unwrap_or(JsValue::NULL);
        match dom::call_function(&f, &JsValue::UNDEFINED, &[arg]) {
            Some(ret) => dom::js_to_json(&ret)
                .and_then(|v| v.as_array().cloned())
                .unwrap_or_default(),
            None => Vec::new(),
        }
    }

    fn ext_parse_policy_group(uri: &str) -> Option<Vec<String>> {
        let f = dom::global_prop("_extParsePolicyGroup");
        let f = f.dyn_into::<js_sys::Function>().ok()?;
        let ret = dom::call_function(&f, &JsValue::UNDEFINED, &[JsValue::from_str(uri)])?;
        if !ret.is_truthy() {
            return None;
        }
        let members = dom::get_prop(&ret, "members");
        let arr = members.dyn_into::<js_sys::Array>().ok()?;
        Some(arr.iter().map(|x| dom::js_to_string(&x)).collect())
    }

    fn theme_prefs() -> Value {
        let t = dom::global_prop("MVTheme");
        if t.is_object() && dom::has_method(&t, "get") {
            if let Some(v) = dom::call_method(&t, "get", &[]) {
                if let Some(val) = dom::js_to_json(&v) {
                    if truthy(Some(&val)) {
                        return val;
                    }
                }
            }
        }
        // No global MVTheme (standalone WASM demo): ask the Rust theme state.
        let val = crate::theme::current_prefs_json();
        if truthy(Some(&val)) {
            val
        } else {
            json!({})
        }
    }

    fn finish_busy() {
        BUSY.store(false, Ordering::SeqCst);
        if let Some(btn) = dom::el("btn-export-logs") {
            set_disabled(&btn, false);
        }
    }

    fn finish_export(engine_status: &str, exclude_list: &[String], sess: Option<Session>) {
        let paths = run_paths();
        let user_adv = lexical_json("advSettings").unwrap_or_else(|| json!({}));
        let effective = match sess.as_ref().and_then(|s| s.settings.as_ref()) {
            Some(eff) if truthy(Some(eff)) => eff.clone(),
            _ => user_adv.clone(),
        };
        let profiles = lexical_json("profiles").unwrap_or_else(|| json!({}));
        let theme = theme_prefs();
        let module_version = dom::el("about-version")
            .map(|e| dom::text_of(&e))
            .filter(|s| !s.is_empty());
        let traffic_tab = describe_tab("tab-settings");
        let network_tab = describe_tab("tab-network");
        let session_started_text = sess
            .as_ref()
            .map(session_started)
            .unwrap_or_else(|| "(unknown)".to_string());
        let inputs = SettingsInputs {
            non_root: paths.non_root,
            user_adv: &user_adv,
            effective_adv: &effective,
            theme: &theme,
            module_version,
            ui_language: effective_lang(),
            profiles: &profiles,
            traffic_tab,
            network_tab,
            exclude_list: exclude_list.to_vec(),
            engine_status: engine_status.to_string(),
            generated_at: dom::now_date_to_string(),
            sess: sess.as_ref(),
            session_started: session_started_text,
        };
        let settings_text = build_settings_text(&inputs);

        let active_config = active_config_lexical();
        let resolved = resolve_active_node(
            active_config.as_deref(),
            &profiles,
            &find_group,
            &group_nodes,
        );
        let ext_fn: &dyn Fn(&str) -> Option<Vec<String>> = &ext_parse_policy_group;
        let config_text = build_config_text(sess.as_ref(), resolved, Some(ext_fn));

        let mut files = Map::new();
        files.insert("settings.txt".to_string(), Value::String(settings_text));
        files.insert("config.txt".to_string(), Value::String(config_text));
        if let Some(s) = &sess {
            let started = session_started(s);
            let mut text = build_session_text(s, &started).join("\n");
            text.push('\n');
            files.insert("session.txt".to_string(), Value::String(text));
        }
        let json_text = to_js_json(&Value::Object(files));

        let cb_name = format!("cb_exportlogs_{}", js_sys::Date::now() as i64);
        let global = dom::global();
        let cb_name_for_cb = cb_name.clone();
        let global_for_cb = global.clone();
        let mut slot = Some(());
        let closure = Closure::<dyn FnMut(JsValue, JsValue, JsValue)>::new(
            move |code: JsValue, out: JsValue, err: JsValue| {
                if slot.take().is_none() {
                    return;
                }
                dom::delete_prop(&global_for_cb, &cb_name_for_cb);
                finish_busy();
                if code.as_f64() == Some(0.0) {
                    let msg = if out.is_truthy() {
                        tr_owned("toast_export_logs_ok", &[("path", dom::js_to_string(&out))])
                    } else {
                        tr("toast_export_logs_saved", &[])
                    };
                    dom::show_toast(&msg, Some("success"));
                } else if err.as_string().as_deref() == Some("cancelled") {
                    dom::show_toast(&tr("toast_export_logs_cancelled", &[]), Some("info"));
                } else {
                    let reason = if err.is_truthy() {
                        dom::js_to_string(&err)
                    } else {
                        "?".to_string()
                    };
                    dom::show_toast(
                        &tr_owned("toast_export_logs_fail", &[("reason", reason)]),
                        Some("error"),
                    );
                }
            },
        );
        let _ = js_sys::Reflect::set(&global, &JsValue::from_str(&cb_name), closure.as_ref());
        closure.forget();

        let Some(ksu) = dom::ksu() else {
            dom::delete_prop(&global, &cb_name);
            finish_busy();
            return;
        };
        let result = dom::call_method_result(
            &ksu,
            "exportLogs",
            &[JsValue::from_str(&json_text), JsValue::from_str(&cb_name)],
        );
        if let Err(e) = result {
            dom::delete_prop(&global, &cb_name);
            finish_busy();
            dom::show_toast(
                &tr_owned(
                    "toast_export_logs_fail",
                    &[("reason", dom::error_message(&e))],
                ),
                Some("error"),
            );
        }
    }

    /// `exportLogs()` (the click handler).
    pub fn export_logs() {
        if BUSY.load(Ordering::SeqCst) {
            return;
        }
        if !dom::ksu_has("exportLogs") {
            dom::show_toast(
                &tr_owned(
                    "toast_export_logs_fail",
                    &[("reason", "window.ksu.exportLogs not available".to_string())],
                ),
                Some("error"),
            );
            return;
        }
        BUSY.store(true, Ordering::SeqCst);
        if let Some(btn) = dom::el("btn-export-logs") {
            set_disabled(&btn, true);
        }
        dom::show_toast(&tr("toast_export_logs_busy", &[]), Some("info"));

        let paths = run_paths();
        let cmd = format!("{}/bin/xhuskydg_helper proxy_control status", paths.moddir);
        exec_shell(&cmd, move |status_v, _stderr, errno_v| {
            let status = if status_v.is_truthy() {
                dom::js_to_string(&status_v)
            } else {
                "stopped".to_string()
            };
            let err_suffix = if errno_v.as_f64() == Some(0.0) {
                " (running)".to_string()
            } else {
                format!(" (exit code {})", dom::js_to_string(&errno_v))
            };
            let engine_status = format!("{status}{err_suffix}");
            let exclude_cmd = format!("cat {} 2>/dev/null", sh_quote(&paths.exclude_list_file));
            exec_shell(&exclude_cmd, move |raw_v, _err, _errno| {
                let raw = if raw_v.is_truthy() {
                    dom::js_to_string(&raw_v)
                } else {
                    String::new()
                };
                let exclude_list = parse_package_lines(&raw);
                let engine_status2 = engine_status.clone();
                load_session(move |sess| {
                    finish_export(&engine_status2, &exclude_list, sess);
                });
            });
        });
    }

    /// Wire the Export button like `exportlogs.js`'s `init()`.
    pub fn init() {
        let Some(btn) = dom::el("btn-export-logs") else {
            return;
        };
        if !dom::ksu_has("exportLogs") {
            set_disabled(&btn, true);
            return;
        }
        let target: web_sys::EventTarget = btn.unchecked_into();
        dom::add_listener(&target, "click", |_| export_logs());
    }
}

/// The export button handler (the original attached it with
/// `addEventListener('click', exportLogs)`; no global was declared).
#[wasm_bindgen(js_name = exportLogs)]
pub fn export_logs_js() {
    #[cfg(target_arch = "wasm32")]
    web::export_logs();
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn init() {
    web::init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_text_masks_uuid_shapes_case_insensitively() {
        assert_eq!(
            mask_text("id=11111111-2222-3333-4444-555555555555 ok"),
            "id=xxxxx ok"
        );
        assert_eq!(mask_text("AABBCCDD-EEFF-0011-2233-445566778899"), "xxxxx");
        // Not a UUID: wrong group lengths / non-hex.
        assert_eq!(
            mask_text("1111111-2222-3333-4444-555555555555"),
            "1111111-2222-3333-4444-555555555555"
        );
        assert_eq!(
            mask_text("zzzzzzzz-2222-3333-4444-555555555555"),
            "zzzzzzzz-2222-3333-4444-555555555555"
        );
        // Back-to-back UUIDs are both replaced; non-hex separators stay.
        assert_eq!(
            mask_text("11111111-2222-3333-4444-55555555555522222222-3333-4444-5555-666666666666"),
            "xxxxxxxxxx"
        );
        assert_eq!(
            mask_text(
                "11111111-2222-3333-4444-555555555555QQQQ22222222-3333-4444-5555-666666666666"
            ),
            "xxxxxQQQQxxxxx"
        );
    }

    #[test]
    fn parse_package_lines_strips_comments_and_filters_names() {
        assert_eq!(
            parse_package_lines("# header\r\ncom.example.app # note\n  com.foo_bar.baz  \n\nbad name\ncom.a-b\ncom.a:b\n"),
            vec!["com.example.app", "com.foo_bar.baz"]
        );
        assert!(parse_package_lines("").is_empty());
        assert!(parse_package_lines("###\n   \n").is_empty());
        // A lone \r stays inside the line and fails the name filter; a trailing
        // \r without \n is not a line separator in /\r?\n/.
        assert!(parse_package_lines("com.a\rcom.b").is_empty());
        assert_eq!(
            parse_package_lines("com.a\r\ncom.b\r\n"),
            vec!["com.a", "com.b"]
        );
        // Text after a '#' is cut even without whitespace before it.
        assert_eq!(parse_package_lines("com.a#x"), vec!["com.a"]);
    }

    #[test]
    fn count_by_scheme_matches_js_object_rules() {
        let prof = json!({
            "main": { "nodes": [
                {"rawUri": "vless://a@b:1"}, {"rawUri": "VLESS://x"}, {"rawUri": "vmess://abc"},
                {"rawUri": "ss://xyz#n"}, {"rawUri": "trojan://p@h:443"}, {"rawUri": ""},
                {"rawUri": 123}, {"name": "no uri"}
            ]},
            "empty": {},
            "odd": { "nodes": "not-an-array" },
            "nums": { "nodes": [ {"rawUri": "hy2://x"}, {"rawUri": "123://x"}, {"rawUri": "other"} ] }
        });
        let c = count_by_scheme(Some(&prof));
        assert_eq!(c.cats, 4);
        assert_eq!(c.nodes, 11);
        assert_eq!(c.by["vless"], 2);
        assert_eq!(c.by["vmess"], 1);
        assert_eq!(c.by["ss"], 1);
        assert_eq!(c.by["trojan"], 1);
        assert_eq!(c.by["other"], 4); // "", 123 (no ://), missing rawUri, "other"
        assert_eq!(c.by["hy2"], 1);
        assert_eq!(c.by["123"], 1);
        assert_eq!(count_by_scheme(None).cats, 0);
        assert_eq!(count_by_scheme(Some(&json!(null))).cats, 0);
        assert_eq!(count_by_scheme(Some(&json!("ab"))).cats, 2);
        assert_eq!(count_by_scheme(Some(&json!(5))).cats, 0);
    }

    #[test]
    fn session_diff_formats_only_changed_keys_in_js_order() {
        let user = json!({
            "a": 1, "customHosts": "x", "10": "ten", "2": "two", "nested": {"x": 1, "b": 2},
            "long": "x", "gone": true
        });
        let eff = json!({
            "a": 2, "customHosts": "y", "10": "ten", "2": "changed", "nested": {"b": 2, "x": 1},
            "long": "y".repeat(400), "added": [1, 2]
        });
        let diff = session_diff(&user, &eff);
        // JS Object.keys(eff): integer keys first ("2", "10"), then insertion order.
        // "10" is unchanged, so it produces no line.
        assert_eq!(diff.len(), 5);
        assert_eq!(diff[0], "    2: \"changed\"   (user: \"two\")");
        assert_eq!(diff[1], "    a: 2   (user: 1)");
        assert_eq!(
            diff[2],
            "    nested: {\"b\":2,\"x\":1}   (user: {\"x\":1,\"b\":2})"
        );
        // 300 UTF-16 units: 2 quotes + 298 y's.
        let long_line = &diff[3];
        assert!(long_line.starts_with("    long: \""));
        assert!(long_line.contains("   (user: \"x\")"));
        let b_part = long_line.split("   (user: ").next().unwrap();
        assert_eq!(
            b_part
                .strip_prefix("    long: ")
                .unwrap()
                .encode_utf16()
                .count(),
            300
        );
        assert_eq!(diff[4], "    added: [1,2]   (user: undefined)");
        // customHosts is always skipped; falsy eff -> no lines.
        assert!(session_diff(&user, &json!(null)).is_empty());
        assert!(session_diff(&user, &json!(0)).is_empty());
        let only_hosts = json!({"customHosts": "z"});
        assert!(session_diff(&json!({}), &only_hosts).is_empty());
    }
}
