//! Settings migrations, `loadState`'s pure load/merge logic and subscription
//! auto-update hand-off helpers, ported from `main.js`.
//!
//! The shell/file side effects of `loadState` (running `cat`, writing
//! `config.v3.json`) are represented as values: [`load_state_pure`] takes the
//! command outputs and returns the parsed state plus the config text that the
//! caller should write when `written_config` is `Some`.

use crate::profiles::extract_uris_from_text;
use crate::settings::{lan_bypass_cidrs, LOCAL_DNS_HOST};
use crate::util::{
    decode_base64, get, is_false, is_js_whitespace, is_true, js_array_index, js_ordered_keys,
    js_to_string, js_trim, obj, parse_js_json, sv, to_js_json_pretty, truthy,
};
use indexmap::IndexMap;
use serde_json::{Map, Value};

pub const DEFAULT_DIRECT_DNS: &str = "quic+local://223.5.5.5";
pub const DEFAULT_FOREIGN_DNS: &str =
    "https://one.one.one.one/dns-query, https://dns.google/dns-query";
pub const DEFAULT_DIRECT_DNS_DOMAINS: &str = "geosite:cn, geosite:private";
/// Default `dnsOutboundDomain` written by `migrateDnsSettings`.
pub const DEFAULT_OUTBOUND_DNS: &str =
    "localdns, https://one.one.one.one/dns-query, https://dns.google/dns-query";

/// `migrateDnsSettings()`: fills the DNS string fields saved by older
/// versions, carries `domesticDns` over to `directDns`, drops `domesticDns`
/// (key order of the stored object is preserved, as in JS).
pub fn migrate_dns_settings(settings: &mut Value) {
    if !settings.is_object() {
        return;
    }
    if !matches!(get(settings, "directDns"), Some(Value::String(_))) {
        let replacement = match get(settings, "domesticDns") {
            Some(Value::String(s)) => s.clone(),
            _ => DEFAULT_DIRECT_DNS.to_string(),
        };
        settings
            .as_object_mut()
            .unwrap()
            .insert("directDns".into(), sv(replacement));
    }
    if let Some(map) = settings.as_object_mut() {
        map.shift_remove("domesticDns");
    }
    if !matches!(get(settings, "directDnsDomains"), Some(Value::String(_))) {
        settings
            .as_object_mut()
            .unwrap()
            .insert("directDnsDomains".into(), sv(DEFAULT_DIRECT_DNS_DOMAINS));
    }
    if !matches!(get(settings, "foreignDns"), Some(Value::String(_))) {
        settings
            .as_object_mut()
            .unwrap()
            .insert("foreignDns".into(), sv(DEFAULT_FOREIGN_DNS));
    }
    let outbound_ok = matches!(
        get(settings, "dnsOutboundDomain"),
        Some(Value::String(s)) if !js_trim(s).is_empty()
    );
    if !outbound_ok {
        settings.as_object_mut().unwrap().insert(
            "dnsOutboundDomain".into(),
            sv(format!("{}, {}", LOCAL_DNS_HOST, DEFAULT_FOREIGN_DNS)),
        );
    }
    // Saved before the built-in sets existed: untouched lists are the Chinese
    // set, anything else is Custom.
    if !matches!(get(settings, "dnsPreset"), Some(Value::String(_))) {
        let same_lists = get(settings, "directDns")
            .map(|v| v == &sv("quic+local://223.5.5.5"))
            .unwrap_or(false)
            && get(settings, "directDnsDomains")
                .map(|v| v == &sv(DEFAULT_DIRECT_DNS_DOMAINS))
                .unwrap_or(false)
            && get(settings, "foreignDns")
                .map(|v| v == &sv(DEFAULT_FOREIGN_DNS))
                .unwrap_or(false);
        let outbound = get(settings, "dnsOutboundDomain");
        let default_outbound = format!("{}, {}", LOCAL_DNS_HOST, DEFAULT_FOREIGN_DNS);
        let same_outbound = outbound.map(|v| v == &sv("localdns")).unwrap_or(false)
            || (!is_false(get(settings, "dnsSystemResolveOutbound"))
                && outbound
                    .map(|v| v == &sv(default_outbound.clone()))
                    .unwrap_or(false));
        let preset = if same_lists && same_outbound {
            "chinese"
        } else {
            "custom"
        };
        settings
            .as_object_mut()
            .unwrap()
            .insert("dnsPreset".into(), sv(preset));
    }
}

/// `migrateLanBypassSetting()`: older builds saved a single `includeLan`
/// boolean; `lanProxyCidrs` lists the UNticked CIDRs (space separated).
pub fn migrate_lan_bypass_setting(settings: &mut Value) {
    if !settings.is_object() {
        return;
    }
    if !matches!(get(settings, "lanProxyCidrs"), Some(Value::String(_))) {
        let list = if is_true(get(settings, "includeLan")) {
            let cidrs = lan_bypass_cidrs();
            cidrs
                .as_array()
                .map(|entries| {
                    entries
                        .iter()
                        .filter_map(|e| e.get("cidr").and_then(Value::as_str))
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default()
        } else {
            String::new()
        };
        settings
            .as_object_mut()
            .unwrap()
            .insert("lanProxyCidrs".into(), sv(list));
    }
    if let Some(map) = settings.as_object_mut() {
        map.shift_remove("includeLan");
    }
}

/// Splits `s` on runs matching JS `/[\s,]+/` (JS whitespace + comma).
pub(crate) fn split_js_ws_comma(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in s.chars() {
        if c == ',' || is_js_whitespace(c) {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// `parseDnsEntries(str)`: splits on whitespace/commas, trims, drops empties,
/// de-duplicates preserving order.
pub fn parse_dns_entries(input: Option<&Value>) -> Vec<String> {
    let s = match input {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    };
    let mut out: Vec<String> = Vec::new();
    for part in split_js_ws_comma(&s) {
        let t = js_trim(&part);
        if t.is_empty() || out.iter().any(|x| x == t) {
            continue;
        }
        out.push(t.to_string());
    }
    out
}

/// Profiles load part of `loadState`: decodes `profiles.base64`, parses JSON
/// and wraps legacy bare-array categories as `{url, nodes}` (`url` is the
/// category name, `null` for `Manual`). Any decode/parse error yields `{}`.
pub fn parse_stored_profiles(raw: &str) -> Value {
    let decoded = match decode_base64(js_trim(raw)) {
        Ok(d) => d,
        Err(_) => return obj(vec![]),
    };
    let parsed = match parse_js_json(&decoded) {
        Ok(v) => v,
        Err(_) => return obj(vec![]),
    };
    let mut out = Map::new();
    let mut put = |cat: String, value: &Value| {
        if cat == "__proto__" {
            // `profiles["__proto__"] = ...` sets the prototype on a plain
            // object, never an own key.
            return;
        }
        let v = if let Value::Array(items) = value {
            obj(vec![
                (
                    "url",
                    if cat == "Manual" {
                        Value::Null
                    } else {
                        sv(cat.clone())
                    },
                ),
                ("nodes", Value::Array(items.clone())),
            ])
        } else {
            value.clone()
        };
        out.insert(cat, v);
    };
    match &parsed {
        Value::Object(map) => {
            for k in js_ordered_keys(map) {
                put(k.clone(), &map[k]);
            }
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                put(i.to_string(), v);
            }
        }
        Value::String(s) => {
            let units: Vec<u16> = s.encode_utf16().collect();
            for (i, unit) in units.iter().enumerate() {
                let ch = String::from_utf16_lossy(&[*unit]);
                put(i.to_string(), &sv(ch));
            }
        }
        // null/numbers/booleans: Object.keys throws (caught -> {}) or is empty.
        _ => {}
    }
    Value::Object(out)
}

/// Settings load part of `loadState`: a non-empty, valid `settings.base64`
/// replaces the current settings object; empty or corrupt input keeps the
/// current object untouched.
pub fn parse_stored_settings(raw: &str, current: &Value) -> Value {
    let trimmed = js_trim(raw);
    if trimmed.is_empty() {
        return current.clone();
    }
    let Ok(decoded) = decode_base64(trimmed) else {
        return current.clone();
    };
    match parse_js_json(&decoded) {
        Ok(v) => v,
        Err(_) => current.clone(),
    }
}

/// Splits the `cat` output of `loadState`'s config command
/// (`if [ -s config.v3.json ]; then echo V4; cat ...; else echo V2; cat ...; fi^`)
/// into `(legacy, text)`. `text` is the part after the first newline, trimmed;
/// without a newline the whole output is the header.
pub fn parse_config_load_output(config_out: &str) -> (bool, String) {
    let (header, tail) = match config_out.find('\n') {
        Some(i) => (&config_out[..i], &config_out[i + 1..]),
        None => (config_out, ""),
    };
    let legacy = js_trim(header) == "V2";
    (legacy, js_trim(tail).to_string())
}

/// `_stripMark255(o)`: removes `sockopt.mark === 255` from every nested
/// object (strict number 255), returning how many marks were removed.
pub fn strip_mark255(o: &mut Value) -> usize {
    match o {
        Value::Array(items) => items.iter_mut().map(strip_mark255).sum(),
        Value::Object(map) => {
            let mut n = 0;
            if let Some(Value::Object(sockopt)) = map.get_mut("sockopt") {
                let is_255 = matches!(
                    sockopt.get("mark"),
                    Some(Value::Number(num)) if num.as_f64() == Some(255.0)
                );
                if is_255 {
                    sockopt.shift_remove("mark");
                    n += 1;
                }
            }
            for (_, v) in map.iter_mut() {
                n += strip_mark255(v);
            }
            n
        }
        _ => 0,
    }
}

/// `_dropMark255Text(text)`: pretty-prints the JSON only when a mark was
/// actually removed; otherwise (or for non-JSON text) returns the input
/// unchanged, including its formatting.
pub fn drop_mark255_text(text: &str) -> String {
    let Ok(mut o) = parse_js_json(text) else {
        return text.to_string();
    };
    if strip_mark255(&mut o) > 0 {
        to_js_json_pretty(&o)
    } else {
        text.to_string()
    }
}

/// `_stripSockoptMarks(o)`: removes `sockopt.mark` (whatever its value) in
/// place, recursively.
pub fn strip_sockopt_marks(o: &mut Value) {
    match o {
        Value::Array(items) => {
            for x in items {
                strip_sockopt_marks(x);
            }
        }
        Value::Object(map) => {
            if let Some(Value::Object(sockopt)) = map.get_mut("sockopt") {
                sockopt.shift_remove("mark");
            }
            for (_, v) in map.iter_mut() {
                strip_sockopt_marks(v);
            }
        }
        _ => {}
    }
}

/// Raw command outputs `loadState` receives from its `execShell` callbacks.
#[derive(Debug, Clone, Default)]
pub struct LoadStateFiles {
    pub profiles_raw: String,
    pub active_raw: String,
    pub settings_raw: String,
    pub config_out: String,
    pub hosts_raw: String,
}

/// Pure result of `loadState` (see [`load_state_pure`]).
#[derive(Debug, Clone, PartialEq)]
pub struct LoadStateResult {
    pub profiles: Value,
    pub active_config: Option<String>,
    pub settings: Value,
    pub config_text: String,
    /// `Some(text)` when `loadState` writes `config.v3.json` (a legacy
    /// `config.v2.json` with marks stripped (or just carried over)).
    pub written_config: Option<String>,
    pub hosts_text: String,
}

/// Pure core of `loadState`: applies the same trimming as `execShell` to the
/// raw command outputs, parses profiles/active/settings, migrates a legacy
/// `config.v2.json` output (`_dropMark255Text`) and returns the state plus the
/// config text that should be written. `initHostsFileIfNeeded` is not part of
/// this core; the trimmed hosts text is passed through as `hosts_text`.
pub fn load_state_pure(files: &LoadStateFiles, initial_settings: &Value) -> LoadStateResult {
    let profiles = parse_stored_profiles(&files.profiles_raw);
    let active_trimmed = js_trim(&files.active_raw);
    let active_config = if active_trimmed.is_empty() {
        None
    } else {
        Some(active_trimmed.to_string())
    };
    let settings = parse_stored_settings(&files.settings_raw, initial_settings);
    let config_out = js_trim(&files.config_out);
    let (legacy, config_text) = parse_config_load_output(config_out);
    let mut config_text = config_text;
    let mut written_config = None;
    if legacy && !config_text.is_empty() {
        config_text = drop_mark255_text(&config_text);
        written_config = Some(config_text.clone());
    }
    LoadStateResult {
        profiles,
        active_config,
        settings,
        config_text,
        written_config,
        hosts_text: js_trim(&files.hosts_raw).to_string(),
    }
}

/// Pure core of `syncAutocheckList`: returns the contents of
/// `autocheck_sublist.txt` (`"<url>#<category>\n"` lines) or `None` when the
/// file should be removed.
pub fn autocheck_file_content(profiles: &Value) -> Option<String> {
    let map = profiles.as_object()?;
    let mut lines = Vec::new();
    for cat in js_ordered_keys(map) {
        let p = &map[cat];
        if !truthy(Some(p)) {
            continue;
        }
        let Some(url_val) = get(p, "url") else {
            continue;
        };
        if !truthy(Some(url_val)) {
            continue;
        }
        if !is_true(get(p, "autoupdate")) {
            continue;
        }
        if cat.contains('#') || cat.contains('\n') {
            continue;
        }
        let url = js_to_string(url_val);
        let lower = url.to_ascii_lowercase();
        if !(lower.starts_with("http://") || lower.starts_with("https://")) {
            continue;
        }
        if url.contains('\r') || url.contains('\n') {
            continue;
        }
        lines.push(format!("{}#{}", url, cat));
    }
    if lines.is_empty() {
        None
    } else {
        Some(format!("{}\n", lines.join("\n")))
    }
}

/// One category's accumulated URIs from `pending_sublist.txt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSublist {
    pub category: String,
    pub uris: Vec<String>,
}

/// Parses the `pending_sublist.txt` contents in the same order `Object.keys`
/// visits the categories (integer-index names first), decoding each
/// `<category>:<base64>` line and extracting node URIs. Any undecodable line
/// fails the whole parse like the original `try { ... } catch` block.
pub fn parse_pending_sublist(out: &str) -> Result<Vec<PendingSublist>, String> {
    let mut per_cat: IndexMap<String, Vec<String>> = IndexMap::new();
    for raw_line in out.split('\n') {
        let line = js_trim(raw_line);
        let Some(sep) = line.find(':') else {
            continue;
        };
        if sep == 0 {
            continue;
        }
        let cat = &line[..sep];
        if crate::util::is_object_prototype_member(cat) {
            return Err(format!("perCat[{}].push is not a function", cat));
        }
        let text = decode_base64(&line[sep + 1..])?;
        let uris = extract_uris_from_text(&text);
        per_cat.entry(cat.to_string()).or_default().extend(uris);
    }
    let mut keys: Vec<String> = per_cat.keys().cloned().collect();
    let mut indices: Vec<(u32, String)> = Vec::new();
    let mut rest: Vec<String> = Vec::new();
    for k in keys.drain(..) {
        match js_array_index(&k) {
            Some(n) => indices.push((n, k)),
            None => rest.push(k),
        }
    }
    indices.sort_by_key(|(n, _)| *n);
    let ordered: Vec<String> = indices.into_iter().map(|(_, k)| k).chain(rest).collect();
    Ok(ordered
        .into_iter()
        .map(|cat| {
            let uris = per_cat.shift_remove(&cat).unwrap_or_default();
            PendingSublist {
                category: cat,
                uris,
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dns_migration_fills_and_drops_legacy_keys() {
        let mut s = json!({ "domesticDns": "1.1.1.1", "mtu": 1400 });
        migrate_dns_settings(&mut s);
        assert_eq!(s["directDns"], "1.1.1.1");
        assert!(s.get("domesticDns").is_none());
        assert_eq!(s["directDnsDomains"], DEFAULT_DIRECT_DNS_DOMAINS);
        assert_eq!(s["foreignDns"], DEFAULT_FOREIGN_DNS);
        assert_eq!(s["dnsOutboundDomain"], DEFAULT_OUTBOUND_DNS);
        let mut s2 = json!({});
        migrate_dns_settings(&mut s2);
        assert_eq!(s2["directDns"], DEFAULT_DIRECT_DNS);
    }

    #[test]
    fn lan_bypass_migration_handles_include_lan() {
        let mut s = json!({ "includeLan": true });
        migrate_lan_bypass_setting(&mut s);
        assert!(s.get("includeLan").is_none());
        let joined = s["lanProxyCidrs"].as_str().unwrap().to_string();
        assert!(joined.starts_with("10.0.0.0/8 100.64.0.0/10"));
        let mut s2 = json!({ "lanProxyCidrs": "10.0.0.0/8", "includeLan": true });
        migrate_lan_bypass_setting(&mut s2);
        assert_eq!(s2["lanProxyCidrs"], "10.0.0.0/8");
        assert!(s2.get("includeLan").is_none());
    }

    #[test]
    fn dns_entries_split_and_dedupe() {
        let v = json!(" a, b  a\nc ");
        assert_eq!(parse_dns_entries(Some(&v)), vec!["a", "b", "c"]);
        assert!(parse_dns_entries(None).is_empty());
        let obj = json!({});
        assert_eq!(parse_dns_entries(Some(&obj)), vec!["[object", "Object]"]);
    }

    #[test]
    fn stored_profiles_migrate_bare_arrays() {
        let raw = crate::settings::encode_stored_json(&json!({
            "Manual": [{ "id": "a" }],
            "Sub": { "url": "https://x", "nodes": [] },
            "Legacy": [{ "id": "b" }]
        }));
        let p = parse_stored_profiles(&raw);
        assert_eq!(p["Manual"]["url"], Value::Null);
        assert_eq!(p["Manual"]["nodes"][0]["id"], "a");
        assert_eq!(p["Sub"]["url"], "https://x");
        assert_eq!(p["Legacy"]["url"], "Legacy");
        assert_eq!(parse_stored_profiles("!!!"), json!({}));
    }

    #[test]
    fn mark255_helpers() {
        let mut cfg =
            json!({"a": {"sockopt": {"mark": 255, "x": 1}}, "b": [{"sockopt": {"mark": 1}}]});
        assert_eq!(strip_mark255(&mut cfg), 1);
        assert_eq!(
            cfg,
            json!({"a": {"sockopt": {"x": 1}}, "b": [{"sockopt": {"mark": 1}}]})
        );
        let text = "{\"a\":{\"sockopt\":{\"mark\":255}}}";
        assert_eq!(
            drop_mark255_text(text),
            "{\n  \"a\": {\n    \"sockopt\": {}\n  }\n}"
        );
        assert_eq!(drop_mark255_text("{ \"a\": 1 }"), "{ \"a\": 1 }");
        assert_eq!(drop_mark255_text("not json"), "not json");
        let mut probe = json!({"sockopt": {"mark": 7, "a": 1}});
        strip_sockopt_marks(&mut probe);
        assert_eq!(probe, json!({"sockopt": {"a": 1}}));
    }

    #[test]
    fn autocheck_lines_and_pending_sublist() {
        let profiles = json!({
            "Sub": {"url": "https://a.example/sub", "nodes": [], "autoupdate": true},
            "Off": {"url": "https://b.example/sub", "nodes": [], "autoupdate": false}
        });
        assert_eq!(
            autocheck_file_content(&profiles),
            Some("https://a.example/sub#Sub\n".to_string())
        );
        assert_eq!(autocheck_file_content(&json!({})), None);

        let line =
            |cat: &str, text: &str| format!("{}:{}", cat, crate::util::btoa_bytes(text.as_bytes()));
        let vless = "vless://11111111-2222-3333-4444-555555555555@a.com:443#A";
        let out = format!("{}\n{}\n", line("Cat", vless), line("Cat", vless));
        let parsed = parse_pending_sublist(&out).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].category, "Cat");
        assert_eq!(parsed[0].uris, vec![vless, vless]);
        assert!(parse_pending_sublist("Cat:!!!").is_err());
    }
}
