//! `settingsio.js`: "Backup & restore" — export / import app settings as one
//! JSON file split into scopes (profiles, traffic, network, dns, routing,
//! hosts, exclude, appearance).
//!
//! Globals exported to the page (same names as the original `window.*`):
//! `closeSettingsIoModal`, `sioToggleAll`, `openSettingsExport`,
//! `openSettingsImport`, `sioImportFromFile`, `sioImportFromClipboard`,
//! `sioSave`, `sioCopy`, `sioApply`.
//!
//! Pure logic ported here and checked against the reference JS via
//! `rust/tools/webui-oracle.mjs`:
//! * scope classification ([`classify`]), `advSubset`, `THEME_KEYS` subset
//! * `mergeAdv` (scope + type guard, keys that must never be merged)
//! * `validProfiles`, `parseFile` (`format`/`scopes` validation + `have` list)
//! * export document assembly ([`build_export_document`])
//! * import validation helpers ([`valid_active_config`], [`should_delete_lang`])
//!
//! File I/O goes through the existing `main.js` helpers on the page
//! (`execShell`, `writeFileB64`, `loadState`, `MVTheme`, ...), which the
//! bootstrap wires; once `main.js` is ported these become direct Rust calls.

use mv2r_core::util::{js_ordered_keys, to_js_json_pretty, truthy};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::OnceLock;
use wasm_bindgen::prelude::*;

pub const FORMAT: &str = "magic-v2ray-settings";
pub const VERSION: u32 = 1;
pub const MAX_TEXT: usize = 2 * 1024 * 1024;
pub const THEME_KEYS: [&str; 5] = ["theme", "color", "seed", "bgTheme", "bgDim"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub id: &'static str,
    pub label: &'static str,
    pub desc: &'static str,
}

pub const SCOPES: [Scope; 8] = [
    Scope {
        id: "profiles",
        label: "sio_sc_profiles",
        desc: "sio_sc_profiles_d",
    },
    Scope {
        id: "traffic",
        label: "sio_sc_traffic",
        desc: "sio_sc_traffic_d",
    },
    Scope {
        id: "network",
        label: "sio_sc_network",
        desc: "sio_sc_network_d",
    },
    Scope {
        id: "dns",
        label: "sio_sc_dns",
        desc: "sio_sc_dns_d",
    },
    Scope {
        id: "routing",
        label: "sio_sc_routing",
        desc: "sio_sc_routing_d",
    },
    Scope {
        id: "hosts",
        label: "sio_sc_hosts",
        desc: "sio_sc_hosts_d",
    },
    Scope {
        id: "exclude",
        label: "sio_sc_exclude",
        desc: "sio_sc_exclude_d",
    },
    Scope {
        id: "appearance",
        label: "sio_sc_appearance",
        desc: "sio_sc_appearance_d",
    },
];

pub fn scope(id: &str) -> Option<&'static Scope> {
    SCOPES.iter().find(|s| s.id == id)
}

fn network_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(networkMode|allowTether|rootEngine|shizuku.*|bypass.*|upstreamIface|lanProxyCidrs|enableIPv6.*)$",
        )
        .expect("valid regex")
    })
}

fn dns_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(dns.*|queryStrategy|hijackDns|localDns|fakeDnsLocal|foreignDns|directDns.*)$",
        )
        .expect("valid regex")
    })
}

/// Which scope does an `advSettings` key belong to? Keys are classified on
/// both export and import, so a crafted file cannot smuggle a setting into a
/// scope the user did not select.
pub fn classify(k: &str) -> &'static str {
    if k == "lang" {
        return "appearance";
    }
    if k == "routingRules" || k == "policyGroups" {
        return "routing";
    }
    if k == "customHosts" {
        return "hosts";
    }
    if k == "excludeApps" || k == "excludeAutoApply" {
        return "exclude";
    }
    if network_re().is_match(k) {
        return "network";
    }
    if dns_re().is_match(k) {
        return "dns";
    }
    "traffic"
}

/// `advSubset(scope)`: keys of `adv` (JS `Object.keys` order) classified into
/// `scope`.
pub fn adv_subset(adv: Option<&Value>, scope_id: &str) -> Value {
    let mut out = Map::new();
    if let Some(Value::Object(map)) = adv {
        for k in js_ordered_keys(map) {
            if classify(k) == scope_id {
                out.insert(k.clone(), map[k].clone());
            }
        }
    }
    Value::Object(out)
}

/// `THEME_KEYS.forEach(k => { if (p[k] !== undefined) theme[k] = p[k]; })`:
/// the wallpaper itself (`bgSeed` is a colour, `bg` is not in the list) and
/// any extra keys are not exported; keys keep `THEME_KEYS` order. A property
/// present with `null` is kept (`!== undefined`).
pub fn theme_subset(theme: &Value) -> Value {
    let mut out = Map::new();
    if let Some(map) = theme.as_object() {
        for k in THEME_KEYS {
            if let Some(v) = map.get(k) {
                out.insert(k.to_string(), v.clone());
            }
        }
    }
    Value::Object(out)
}

fn js_typeof(v: &Value) -> &'static str {
    match v {
        Value::Null => "object",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) | Value::Object(_) => "object",
    }
}

/// `mergeAdv(scope, adv)`: accepts only keys that [`classify`] puts in
/// `scope` and whose JSON type matches the current value (and array-ness for
/// objects); `__proto__`, `constructor` and `prototype` are never merged.
/// Applies the accepted keys to `adv_settings` and returns how many were
/// applied.
pub fn merge_adv(scope_id: &str, adv: Option<&Value>, adv_settings: &mut Value) -> usize {
    let Some(Value::Object(adv_map)) = adv else {
        return 0;
    };
    if !adv_settings.is_object() {
        return 0;
    }
    let mut n = 0;
    for k in js_ordered_keys(adv_map) {
        if k == "__proto__" || k == "constructor" || k == "prototype" {
            continue;
        }
        if classify(k) != scope_id {
            continue;
        }
        let v = &adv_map[k];
        if v.is_null() {
            continue;
        }
        let cur = adv_settings.get(k);
        if let Some(cur) = cur {
            if !cur.is_null() {
                if js_typeof(cur) != js_typeof(v) {
                    continue;
                }
                if js_typeof(v) == "object" && cur.is_array() != v.is_array() {
                    continue;
                }
            }
        }
        if let Value::Object(target) = adv_settings {
            target.insert(k.clone(), v.clone());
        }
        n += 1;
    }
    n
}

/// `validProfiles(p)`: keeps categories that are objects with an array
/// `nodes`; rejects `__proto__` and category names containing `:`. Returns
/// `None` unless `p` itself is a truthy non-array object.
pub fn valid_profiles(p: Option<&Value>) -> Option<Value> {
    let Some(Value::Object(map)) = p else {
        return None;
    };
    let mut out = Map::new();
    for cat in js_ordered_keys(map) {
        if cat == "__proto__" || cat.contains(':') {
            continue;
        }
        let c = &map[cat];
        let ok = c.is_object() && c.get("nodes").map(|n| n.is_array()).unwrap_or(false);
        if ok {
            out.insert(cat.clone(), c.clone());
        }
    }
    Some(Value::Object(out))
}

/// Result of reading an import file/clipboard text.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedFile {
    pub scopes: Value,
    /// Scopes present in the file (in `SCOPES` order) whose value is an object.
    pub have: Vec<String>,
    /// The file's `exported` field when present.
    pub exported: Option<Value>,
}

/// `parseFile(text)`: JSON parse + `format`/`scopes` check; `None` for an
/// invalid file or one with no known scopes.
pub fn parse_file(text: &str) -> Option<ParsedFile> {
    let d: Value = serde_json::from_str(text).ok()?;
    if !truthy(Some(&d)) {
        return None;
    }
    if d.get("format") != Some(&Value::String(FORMAT.to_string())) {
        return None;
    }
    // `!d.scopes || typeof d.scopes !== 'object'`: null/falsy or non-object;
    // arrays pass `typeof === 'object'` in JS and simply expose no scope ids.
    let scopes_val = d.get("scopes")?;
    if !truthy(Some(scopes_val)) || !(scopes_val.is_object() || scopes_val.is_array()) {
        return None;
    }
    let mut have = Vec::new();
    for s in SCOPES {
        let present = scopes_val
            .get(s.id)
            .map(|v| v.is_object() || v.is_array())
            .unwrap_or(false);
        if present {
            have.push(s.id.to_string());
        }
    }
    if have.is_empty() {
        return None;
    }
    Some(ParsedFile {
        scopes: scopes_val.clone(),
        have,
        exported: d.get("exported").cloned(),
    })
}

/// `buildExport(ids)` document: `JSON.stringify({format, version, exported, scopes}, null, 2)`.
pub fn build_export_document(exported_iso: &str, scopes: &Map<String, Value>) -> String {
    let mut root = Map::new();
    root.insert("format".to_string(), json!(FORMAT));
    root.insert("version".to_string(), json!(VERSION));
    root.insert("exported".to_string(), json!(exported_iso));
    root.insert("scopes".to_string(), Value::Object(scopes.clone()));
    to_js_json_pretty(&Value::Object(root))
}

/// `activeConfig` accepted from an import: a string containing ':' at an
/// index greater than 0 (otherwise `null`).
pub fn valid_active_config(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::String(s)) if s.find(':').map(|i| i > 0).unwrap_or(false) => Some(s.clone()),
        _ => None,
    }
}

/// `d.hostsText` / `d.list` when it is a string within `MAX_TEXT` JS chars.
pub fn text_field_within_limit(d: &Value, key: &str) -> Option<String> {
    match d.get(key) {
        Some(Value::String(s)) if s.encode_utf16().count() <= MAX_TEXT => Some(s.clone()),
        _ => None,
    }
}

/// `!(d.adv && 'lang' in d.adv)`: true when the file says "follow system"
/// (no `lang` key in the imported appearance settings), so `advSettings.lang`
/// must be deleted.
pub fn should_delete_lang(adv: Option<&Value>) -> bool {
    if !truthy(adv) {
        return true;
    }
    match adv {
        Some(Value::Object(map)) => !map.contains_key("lang"),
        Some(Value::Array(items)) => {
            // 'lang' in [] checks indices/properties: never a scope key.
            let _ = items;
            true
        }
        // `'lang' in <primitive>` throws in JS; real files carry an object.
        _ => true,
    }
}

// ---------------------------------------------------------------------------
// DOM glue (wasm32 only)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
mod web {
    use super::*;
    use crate::dom;
    use crate::exportlogs::js_slice;
    use crate::i18n::{effective_lang, lookup, translate_with};
    use crate::paths::run_paths;
    use mv2r_core::util::js_to_string;
    use std::sync::Mutex;
    use wasm_bindgen::JsCast;
    use web_sys::Element;

    struct State {
        mode: &'static str,
        parsed: Option<ParsedFile>,
    }

    static STATE: Mutex<State> = Mutex::new(State {
        mode: "",
        parsed: None,
    });

    /// sessionStorage key: result of an import, read after the reload.
    const AFTER_KEY: &str = "mv_sio_imported";

    fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
        let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }

    fn tr_owned(key: &str, params: &[(&str, String)]) -> String {
        let lang = effective_lang();
        let owned: Vec<(String, String)> = params
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        translate_with(&lang, key, &owned).unwrap_or_else(|_| lookup(&lang, key))
    }

    fn tr(key: &str) -> String {
        lookup(&effective_lang(), key)
    }

    fn create(tag: &str) -> Option<Element> {
        dom::document()?.create_element(tag).ok()
    }

    fn set_disabled(el: &Element, disabled: bool) {
        let _ = js_sys::Reflect::set(
            el,
            &JsValue::from_str("disabled"),
            &JsValue::from_bool(disabled),
        );
    }

    fn set_hidden(el: &Element, hidden: bool) {
        let _ = js_sys::Reflect::set(
            el,
            &JsValue::from_str("hidden"),
            &JsValue::from_bool(hidden),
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

    fn theme_get() -> Value {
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
        json!({})
    }

    fn theme_set(upd: &Value) {
        let t = dom::global_prop("MVTheme");
        if !t.is_truthy() {
            return;
        }
        let arg = serde_wasm_bindgen::to_value(upd).unwrap_or(JsValue::NULL);
        let _ = dom::call_method(&t, "set", &[arg]);
    }

    // ---- modal scopes / buttons ----------------------------------------------------------

    fn picked() -> Vec<String> {
        let Some(box_el) = dom::el("sio-scopes") else {
            return Vec::new();
        };
        let Ok(list) = box_el.query_selector_all("input:checked") else {
            return Vec::new();
        };
        (0..list.length())
            .filter_map(|i| list.item(i))
            .filter_map(|n| n.dyn_into::<Element>().ok())
            .map(|el| {
                let v = dom::get_prop(&el, "value");
                if v.is_undefined() || v.is_null() {
                    "undefined".to_string()
                } else {
                    dom::js_to_string(&v)
                }
            })
            .collect()
    }

    fn sync_buttons() {
        let none = picked().is_empty();
        for id in ["sio-save", "sio-copy", "sio-apply"] {
            if let Some(el) = dom::el(id) {
                set_disabled(&el, none);
            }
        }
    }

    fn render_scopes(enabled_ids: &[String], checked: bool) {
        let Some(box_el) = dom::el("sio-scopes") else {
            return;
        };
        box_el.set_text_content(Some(""));
        for s in SCOPES {
            let on = enabled_ids.iter().any(|id| id == s.id);
            let Some(row) = create("label") else {
                continue;
            };
            let _ = row.set_attribute(
                "class",
                &format!("sio-scope{}", if on { "" } else { " disabled" }),
            );
            if let Some(cb) = create("input") {
                let _ = js_sys::Reflect::set(
                    &cb,
                    &JsValue::from_str("type"),
                    &JsValue::from_str("checkbox"),
                );
                let _ = js_sys::Reflect::set(
                    &cb,
                    &JsValue::from_str("value"),
                    &JsValue::from_str(s.id),
                );
                let _ = js_sys::Reflect::set(
                    &cb,
                    &JsValue::from_str("checked"),
                    &JsValue::from_bool(on && checked),
                );
                let _ = js_sys::Reflect::set(
                    &cb,
                    &JsValue::from_str("disabled"),
                    &JsValue::from_bool(!on),
                );
                let target: web_sys::EventTarget = cb.clone().unchecked_into();
                dom::add_listener(&target, "change", |_| sync_buttons());
                let _ = row.append_child(&cb);
            }
            if let Some(txt) = create("span") {
                if let Some(b) = create("b") {
                    dom::set_text(&b, &tr(s.label));
                    let _ = txt.append_child(&b);
                }
                if let Some(sm) = create("small") {
                    dom::set_text(&sm, &tr(s.desc));
                    let _ = txt.append_child(&sm);
                }
                let _ = row.append_child(&txt);
            }
            let _ = box_el.append_child(&row);
        }
        sync_buttons();
    }

    fn show(mode: &'static str) {
        with_state(|s| s.mode = mode);
        let exp = mode == "export";
        let step2 = mode == "import-pick";
        if let Some(el) = dom::el("sio-title") {
            dom::set_text(
                &el,
                &tr(if exp {
                    "sio_export_title"
                } else {
                    "sio_import_title"
                }),
            );
        }
        if let Some(el) = dom::el("sio-hint") {
            let key = if exp {
                "sio_hint_export"
            } else if step2 {
                "sio_hint_pick"
            } else {
                "sio_hint_import"
            };
            dom::set_text(&el, &tr(key));
        }
        if let Some(el) = dom::el("sio-source-actions") {
            set_hidden(&el, mode != "import");
        }
        if let Some(el) = dom::el("sio-scope-wrap") {
            set_hidden(&el, mode == "import");
        }
        if let Some(el) = dom::el("sio-actions-export") {
            set_hidden(&el, !exp);
        }
        if let Some(el) = dom::el("sio-actions-apply") {
            set_hidden(&el, !step2);
        }
        if let Some(el) = dom::el("sio-modal") {
            dom::set_display(&el, "block");
        }
    }

    fn close_modal_internal() {
        if let Some(el) = dom::el("sio-modal") {
            dom::set_display(&el, "none");
        }
        with_state(|s| s.parsed = None);
    }

    fn load_parsed(text: &str) {
        let Some(p) = parse_file(text) else {
            dom::show_toast(&tr("sio_toast_bad_file"), Some("error"));
            return;
        };
        with_state(|s| s.parsed = Some(p.clone()));
        render_scopes(&p.have, true);
        show("import-pick");
        if let Some(exported) = p.exported.as_ref().filter(|v| truthy(Some(v))) {
            let shown = js_slice(&js_to_string(exported), 0, 10);
            if let Some(el) = dom::el("sio-hint") {
                dom::set_text(&el, &format!("{} ({})", tr("sio_hint_pick"), shown));
            }
        }
    }

    pub fn close_settings_io_modal() {
        close_modal_internal();
    }

    pub fn sio_toggle_all(on: JsValue) {
        let on = on.is_truthy();
        if let Some(box_el) = dom::el("sio-scopes") {
            if let Ok(list) = box_el.query_selector_all("input:not(:disabled)") {
                for i in 0..list.length() {
                    if let Some(n) = list.item(i) {
                        let _ = js_sys::Reflect::set(
                            &n,
                            &JsValue::from_str("checked"),
                            &JsValue::from_bool(on),
                        );
                    }
                }
            }
        }
        sync_buttons();
    }

    pub fn open_settings_export() {
        let all: Vec<String> = SCOPES.iter().map(|s| s.id.to_string()).collect();
        render_scopes(&all, true);
        show("export");
    }

    pub fn open_settings_import() {
        with_state(|s| s.parsed = None);
        show("import");
    }

    pub fn sio_import_from_file() {
        let Some(i) = dom::el("sio-file") else {
            return;
        };
        let _ = js_sys::Reflect::set(&i, &JsValue::from_str("value"), &JsValue::from_str(""));
        let _ = dom::call_method(&i, "click", &[]);
    }

    fn clipboard_read_text() -> Result<JsValue, JsValue> {
        let nav = dom::global_prop("navigator");
        let clip = dom::get_prop(&nav, "clipboard");
        if !clip.is_object() {
            return Err(JsValue::from_str("clipboard unavailable"));
        }
        dom::call_method_result(&clip, "readText", &[])
    }

    fn clipboard_write_text(text: &str) -> Result<JsValue, JsValue> {
        let nav = dom::global_prop("navigator");
        let clip = dom::get_prop(&nav, "clipboard");
        if !clip.is_object() {
            return Err(JsValue::from_str("clipboard unavailable"));
        }
        dom::call_method_result(&clip, "writeText", &[JsValue::from_str(text)])
    }

    /// `await` semantics for a value-or-thrown result: non-thenable values
    /// resolve immediately, thenables go through `then(ok, err)`.
    fn when_resolved(
        result: Result<JsValue, JsValue>,
        ok: impl FnOnce(JsValue) + 'static,
        err: impl FnOnce(JsValue) + 'static,
    ) {
        match result {
            Err(e) => err(e),
            Ok(v) => {
                if dom::has_method(&v, "then") {
                    let _ = dom::promise_then(&v, ok, err);
                } else {
                    ok(v);
                }
            }
        }
    }

    pub fn sio_import_from_clipboard() {
        when_resolved(
            clipboard_read_text(),
            |text| {
                let s = if text.is_undefined() || text.is_null() {
                    String::new()
                } else {
                    dom::js_to_string(&text)
                };
                load_parsed(&s);
            },
            |_| dom::show_toast(&tr("toast_clipboard_empty"), Some("error")),
        );
    }

    // ---- export ----------------------------------------------------------------------------

    struct ExportCtx {
        paths: crate::paths::RunPaths,
        profiles: Value,
        active_config: Value,
        adv: Value,
        theme: Value,
    }

    fn export_json(scopes: &Map<String, Value>) -> String {
        let exported = dom::now_iso_string();
        let mut root = Map::new();
        root.insert("format".to_string(), json!(FORMAT));
        root.insert("version".to_string(), json!(VERSION));
        root.insert("exported".to_string(), Value::String(exported));
        root.insert("scopes".to_string(), Value::Object(scopes.clone()));
        to_js_json_pretty(&Value::Object(root))
    }

    fn build_step(
        ids: Vec<String>,
        idx: usize,
        mut scopes: Map<String, Value>,
        ctx: ExportCtx,
        cb: Box<dyn FnOnce(String)>,
    ) {
        if idx >= ids.len() {
            cb(export_json(&scopes));
            return;
        }
        let id = ids[idx].clone();
        match id.as_str() {
            "hosts" | "exclude" => {
                let (path, key) = if id == "hosts" {
                    (ctx.paths.hosts_file.clone(), "hostsText")
                } else {
                    (ctx.paths.exclude_list_file.clone(), "list")
                };
                let mut fields = Map::new();
                fields.insert("adv".to_string(), adv_subset(Some(&ctx.adv), &id));
                dom::read_text_file(&path, move |text| {
                    fields.insert(key.to_string(), Value::String(text));
                    scopes.insert(id.clone(), Value::Object(fields));
                    build_step(ids, idx + 1, scopes, ctx, cb);
                });
            }
            _ => {
                let mut fields = Map::new();
                match id.as_str() {
                    "profiles" => {
                        fields.insert("profiles".to_string(), ctx.profiles.clone());
                        fields.insert("activeConfig".to_string(), ctx.active_config.clone());
                    }
                    "appearance" => {
                        fields.insert("adv".to_string(), adv_subset(Some(&ctx.adv), "appearance"));
                        fields.insert("theme".to_string(), theme_subset(&ctx.theme));
                    }
                    other => {
                        fields.insert("adv".to_string(), adv_subset(Some(&ctx.adv), other));
                    }
                }
                scopes.insert(id, Value::Object(fields));
                build_step(ids, idx + 1, scopes, ctx, cb);
            }
        }
    }

    fn build_export(ids: Vec<String>, cb: impl FnOnce(String) + 'static) {
        let profiles = lexical_json("profiles").unwrap_or_else(|| json!({}));
        let adv = lexical_json("advSettings").unwrap_or_else(|| json!({}));
        let active_config = match active_config_lexical() {
            Some(s) => Value::String(s),
            None => Value::Null,
        };
        let theme = theme_get();
        let ctx = ExportCtx {
            paths: run_paths(),
            profiles,
            active_config,
            adv,
            theme,
        };
        build_step(ids, 0, Map::new(), ctx, Box::new(cb));
    }

    fn browser_download(filename: &str, text: &str) -> Result<(), JsValue> {
        let blob_ctor = dom::global_prop("Blob");
        let blob_ctor = blob_ctor
            .dyn_into::<js_sys::Function>()
            .map_err(|_| JsValue::from_str("no Blob"))?;
        let parts = js_sys::Array::of1(&JsValue::from_str(text));
        let opts = js_sys::Object::new();
        let _ = js_sys::Reflect::set(
            &opts,
            &JsValue::from_str("type"),
            &JsValue::from_str("application/json"),
        );
        let blob = js_sys::Reflect::construct(&blob_ctor, &js_sys::Array::of2(&parts, &opts))?;
        let url_ctor = dom::global_prop("URL");
        let url = dom::call_method(&url_ctor, "createObjectURL", &[blob])
            .ok_or_else(|| JsValue::from_str("createObjectURL failed"))?;
        let a = create("a").ok_or_else(|| JsValue::from_str("no document"))?;
        let _ = js_sys::Reflect::set(&a, &JsValue::from_str("href"), &url);
        let _ = js_sys::Reflect::set(
            &a,
            &JsValue::from_str("download"),
            &JsValue::from_str(filename),
        );
        let body = dom::document()
            .and_then(|d| d.body())
            .ok_or_else(|| JsValue::from_str("no body"))?;
        let _ = body.append_child(&a);
        let _ = dom::call_method(&a, "click", &[]);
        let _ = dom::call_method(&a, "remove", &[]);
        Ok(())
    }

    pub fn sio_save() {
        let ids = picked();
        if ids.is_empty() {
            return;
        }
        build_export(ids, |text| {
            let stamp: String = dom::now_iso_string().chars().take(10).collect();
            let filename = format!("magic-v2ray-settings-{stamp}.json");
            if dom::ksu_has("saveTextFile") {
                let js_cb = Closure::once_into_js(move |code: JsValue| {
                    if code.as_f64() == Some(0.0) {
                        dom::show_toast(&tr("sio_toast_saved"), Some("success"));
                        close_modal_internal();
                    }
                });
                let _ =
                    js_sys::Reflect::set(&dom::global(), &JsValue::from_str("__sioSaveCb"), &js_cb);
                let _ = dom::ksu_call(
                    "saveTextFile",
                    &[
                        JsValue::from_str(&filename),
                        JsValue::from_str(&text),
                        JsValue::from_str("__sioSaveCb"),
                    ],
                );
            } else {
                match browser_download(&filename, &text) {
                    Ok(()) => {
                        dom::show_toast(&tr("sio_toast_saved"), Some("success"));
                        close_modal_internal();
                    }
                    Err(_) => dom::show_toast(&tr("toast_rules_export_fail"), Some("error")),
                }
            }
        });
    }

    pub fn sio_copy() {
        let ids = picked();
        if ids.is_empty() {
            return;
        }
        build_export(ids, |text| {
            when_resolved(
                clipboard_write_text(&text),
                |_| {
                    dom::show_toast(&tr("sio_toast_copied"), Some("success"));
                    close_modal_internal();
                },
                |_| dom::show_toast(&tr("toast_rules_export_fail"), Some("error")),
            );
        });
    }

    // ---- import apply ----------------------------------------------------------------------

    /// `saveProfiles(cb)` / `saveActiveConfig(cb)` through the page global and
    /// the promise resolves once the file is on disk (the write is async).
    async fn saved_globals(name: &str) -> bool {
        let promise = js_sys::Promise::new(&mut |resolve, _reject| {
            let resolve2 = resolve.clone();
            let cb = Closure::once_into_js(move |_out: JsValue, _err: JsValue, errno: JsValue| {
                let _ =
                    resolve2.call1(&JsValue::UNDEFINED, &JsValue::from_bool(!errno.is_truthy()));
            });
            let f = dom::global_prop(name);
            let Ok(f) = f.dyn_into::<js_sys::Function>() else {
                let _ = resolve.call1(&JsValue::UNDEFINED, &JsValue::TRUE);
                return;
            };
            let _ = f.call1(&JsValue::UNDEFINED, &cb);
        });
        match crate::js_async::JsFuture::new(promise).await {
            Ok(v) => v.is_truthy(),
            Err(_) => false,
        }
    }

    async fn write_chain_async(ops: Vec<(String, String)>, ok: bool) -> bool {
        let mut ok = ok;
        for (path, content) in ops {
            ok = crate::js_async::write_file_b64(&path, &content).await && ok;
        }
        ok
    }

    /// `applyImport(ids)` resolves only after every file is written.
    async fn apply_import(ids: Vec<String>) -> (bool, bool) {
        let Some(parsed) = with_state(|s| s.parsed.clone()) else {
            return (false, false);
        };
        let data = parsed.scopes;
        let mut ok = true;
        let mut touched_adv = false;
        let mut touched_engine = false;
        let mut adv_settings = lexical_json("advSettings").unwrap_or_else(|| json!({}));
        let paths = run_paths();
        let mut awaited: Vec<(String, String)> = Vec::new();

        for id in &ids {
            let Some(d) = data.get(id).filter(|d| d.is_object() || d.is_array()) else {
                continue;
            };
            if id == "profiles" {
                let Some(vp) = valid_profiles(d.get("profiles")) else {
                    ok = false;
                    continue;
                };
                // profiles = vp; activeConfig = ...; then saveProfiles() and
                // saveActiveConfig() through the page globals, awaited.
                crate::app_state::set_profiles(&vp);
                let ac = valid_active_config(d.get("activeConfig"));
                crate::app_state::set_active_config(ac.as_deref());
                ok = saved_globals("saveProfiles").await && ok;
                ok = saved_globals("saveActiveConfig").await && ok;
                touched_engine = true;
                continue;
            }
            if id == "hosts" {
                if let Some(text) = text_field_within_limit(d, "hostsText") {
                    awaited.push((paths.hosts_file.clone(), text));
                }
            }
            if id == "exclude" {
                if let Some(text) = text_field_within_limit(d, "list") {
                    awaited.push((paths.exclude_list_file.clone(), text));
                }
            }
            if id == "appearance" {
                if let Some(theme) = d
                    .get("theme")
                    .filter(|t| truthy(Some(t)) && (t.is_object() || t.is_array()))
                {
                    let upd = theme_subset(theme);
                    theme_set(&upd);
                }
                if should_delete_lang(d.get("adv")) {
                    if let Value::Object(map) = &mut adv_settings {
                        map.shift_remove("lang");
                    }
                }
            }
            if id == "dns" {
                // Backups made before the built-in DNS sets: let migrateDnsSettings()
                // infer the set from the lists.
                let has_preset = d
                    .get("adv")
                    .and_then(|a| a.as_object())
                    .map(|m| m.contains_key("dnsPreset"))
                    .unwrap_or(false);
                if d.get("adv").map(|a| a.is_object()).unwrap_or(false) && !has_preset {
                    if let Value::Object(map) = &mut adv_settings {
                        map.shift_remove("dnsPreset");
                    }
                }
            }
            merge_adv(id, d.get("adv"), &mut adv_settings);
            touched_adv = true;
            if id != "appearance" {
                touched_engine = true;
            }
        }

        if touched_adv {
            // utoa(JSON.stringify(advSettings)): base64 of the compact JS JSON.
            let content = mv2r_core::settings::encode_stored_json(&adv_settings);
            awaited.push((paths.settings_file.clone(), content));
        }

        let ok = write_chain_async(awaited, ok).await;
        (ok, touched_engine)
    }

    fn do_apply(ids: Vec<String>) {
        crate::js_async::spawn(async move {
            crate::main_shell::web::show_loading(JsValue::from_str("sio_import_title"));
            let (ok, engine) = apply_import(ids).await; // resolves only after every file is written
            close_modal_internal();
            // Start the page over so that every tab shows the imported data;
            // sioAfterReload() finishes the job.
            let payload = json!({ "ok": ok, "engine": engine }).to_string();
            dom::set_prop(
                &dom::global(),
                "__mvSioPayload",
                JsValue::from_str(&payload),
            );
            let _ = js_sys::eval(&format!(
                "try {{ sessionStorage.setItem('{AFTER_KEY}', __mvSioPayload); }} catch (e) {{}}"
            ));
            reload_page();
        });
    }

    /// `reloadPage()`: rewinds the tab / modal history of backnav.js first,
    /// or Back would need extra presses after the reload.
    fn reload_page() {
        let cb = Closure::once_into_js(|| {
            let state = dom::get_prop(&dom::global_prop("history"), "state");
            let depth = dom::get_prop(&state, "mv").as_f64().unwrap_or(0.0);
            if depth == 0.0 {
                let _ = dom::call_method(&dom::global_prop("location"), "reload", &[]);
                return;
            }
            let done = std::rc::Rc::new(std::cell::Cell::new(false));
            let done2 = done.clone();
            let go = Closure::once_into_js(move || {
                if !done2.get() {
                    done2.set(true);
                    let _ = dom::call_method(&dom::global_prop("location"), "reload", &[]);
                }
            });
            let _ = dom::call_method(
                &dom::global_prop("window"),
                "addEventListener",
                &[JsValue::from_str("popstate"), go.clone()],
            );
            let _ = dom::call_global("setTimeout", &[go, JsValue::from_f64(500.0)]);
            let _ = dom::call_method(
                &dom::global_prop("history"),
                "go",
                &[JsValue::from_f64(-depth)],
            );
        });
        let _ = dom::call_global("setTimeout", &[cb, JsValue::from_f64(100.0)]);
    }

    /// Called by main.js once the state has been loaded (`sioAfterReload`).
    pub fn sio_after_reload() {
        let r = js_sys::eval(&format!(
            "(function(){{try{{var s=sessionStorage.getItem('{AFTER_KEY}');sessionStorage.removeItem('{AFTER_KEY}');return s===null?'':s;}}catch(e){{return '';}}}})()"
        ))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
        if r.is_empty() {
            return;
        }
        let parsed = match serde_json::from_str::<Value>(&r) {
            Ok(v) if v.is_object() => v,
            _ => return,
        };
        let ok = parsed.get("ok").map(|v| truthy(Some(v))).unwrap_or(false);
        let engine = parsed
            .get("engine")
            .map(|v| truthy(Some(v)))
            .unwrap_or(false);
        let key = if ok {
            "sio_toast_imported"
        } else {
            "sio_toast_import_partial"
        };
        dom::show_toast(&tr(key), Some(if ok { "success" } else { "error" }));
        if engine {
            // updateStatusDisplay(function (status, errno) { if (errno === 0) applyActiveConfig(); });
            let cb = Closure::once_into_js(|_status: JsValue, errno: JsValue| {
                if errno.as_f64() == Some(0.0) {
                    dom::call_global("applyActiveConfig", &[]);
                }
            });
            dom::set_prop(&dom::global(), "__mvSioAfterReloadCb", cb);
            let _ = dom::call_global(
                "updateStatusDisplay",
                &[dom::global_prop("__mvSioAfterReloadCb")],
            );
        }
    }

    pub fn sio_apply() {
        let ids = picked();
        if ids.is_empty() || with_state(|s| s.parsed.is_none()) {
            return;
        }
        let names = ids
            .iter()
            .filter_map(|id| scope(id))
            .map(|s| tr(s.label))
            .collect::<Vec<_>>()
            .join(", ");
        let msg = tr_owned("sio_confirm_import", &[("scopes", names)]);
        let confirm = dom::global_prop("showConfirm");
        if let Ok(f) = confirm.dyn_into::<js_sys::Function>() {
            if let Some(promise) =
                dom::call_function(&f, &JsValue::UNDEFINED, &[JsValue::from_str(&msg)])
            {
                if dom::has_method(&promise, "then") {
                    let ids2 = ids.clone();
                    let _ = dom::promise_then(
                        &promise,
                        move |result| {
                            if result.is_truthy() {
                                do_apply(ids2);
                            }
                        },
                        |_| {},
                    );
                } else if promise.is_truthy() {
                    do_apply(ids);
                }
            }
        } else {
            // No confirm modal helper on the page (standalone demo): proceed.
            do_apply(ids);
        }
    }

    // ---- init ------------------------------------------------------------------------------

    fn wire_file_input() {
        let Some(f) = dom::el("sio-file") else {
            return;
        };
        let target: web_sys::EventTarget = f.clone().unchecked_into();
        dom::add_listener(&target, "change", move |_| {
            let files = dom::get_prop(&f, "files");
            let file = if files.is_object() {
                dom::get_prop(&files, "0")
            } else {
                JsValue::UNDEFINED
            };
            if !file.is_truthy() {
                return;
            }
            let size = dom::get_prop(&file, "size").as_f64().unwrap_or(0.0);
            if size > 8.0 * 1024.0 * 1024.0 {
                dom::show_toast(&tr("sio_toast_bad_file"), Some("error"));
                return;
            }
            let ctor = dom::global_prop("FileReader");
            let Ok(ctor) = ctor.dyn_into::<js_sys::Function>() else {
                return;
            };
            let Ok(reader) = js_sys::Reflect::construct(&ctor, &js_sys::Array::new()) else {
                return;
            };
            let onload = Closure::once_into_js(move |e: JsValue| {
                let target = dom::get_prop(&e, "target");
                let result = dom::get_prop(&target, "result");
                let text = if result.is_undefined() || result.is_null() {
                    String::new()
                } else {
                    dom::js_to_string(&result)
                };
                load_parsed(&text);
            });
            let _ = js_sys::Reflect::set(&reader, &JsValue::from_str("onload"), &onload);
            let _ = dom::call_method(&reader, "readAsText", &[file]);
        });
    }

    pub fn init() {
        let state = dom::document().map(|d| d.ready_state()).unwrap_or_default();
        if state == "loading" {
            if let Some(doc) = dom::document() {
                dom::add_listener(&doc, "DOMContentLoaded", |_| wire_file_input());
            }
        } else {
            wire_file_input();
        }
    }
}

// ---------------------------------------------------------------------------
// Exported globals (same names as settingsio.js)
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = closeSettingsIoModal)]
pub fn close_settings_io_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_settings_io_modal();
}

#[wasm_bindgen(js_name = sioToggleAll)]
pub fn sio_toggle_all_js(on: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::sio_toggle_all(on);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = on;
}

#[wasm_bindgen(js_name = openSettingsExport)]
pub fn open_settings_export_js() {
    #[cfg(target_arch = "wasm32")]
    web::open_settings_export();
}

#[wasm_bindgen(js_name = openSettingsImport)]
pub fn open_settings_import_js() {
    #[cfg(target_arch = "wasm32")]
    web::open_settings_import();
}

#[wasm_bindgen(js_name = sioImportFromFile)]
pub fn sio_import_from_file_js() {
    #[cfg(target_arch = "wasm32")]
    web::sio_import_from_file();
}

#[wasm_bindgen(js_name = sioImportFromClipboard)]
pub fn sio_import_from_clipboard_js() {
    #[cfg(target_arch = "wasm32")]
    web::sio_import_from_clipboard();
}

#[wasm_bindgen(js_name = sioSave)]
pub fn sio_save_js() {
    #[cfg(target_arch = "wasm32")]
    web::sio_save();
}

#[wasm_bindgen(js_name = sioCopy)]
pub fn sio_copy_js() {
    #[cfg(target_arch = "wasm32")]
    web::sio_copy();
}

#[wasm_bindgen(js_name = sioAfterReload)]
pub fn sio_after_reload_js() {
    #[cfg(target_arch = "wasm32")]
    web::sio_after_reload();
}

#[wasm_bindgen(js_name = sioApply)]
pub fn sio_apply_js() {
    #[cfg(target_arch = "wasm32")]
    web::sio_apply();
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn init() {
    web::init();
}

#[cfg(test)]
mod tests {
    use super::*;
    use mv2r_core::util::to_js_json;

    #[test]
    fn scopes_table_matches_js() {
        let ids: Vec<&str> = SCOPES.iter().map(|s| s.id).collect();
        assert_eq!(
            ids,
            vec![
                "profiles",
                "traffic",
                "network",
                "dns",
                "routing",
                "hosts",
                "exclude",
                "appearance"
            ]
        );
        assert_eq!(SCOPES[0].label, "sio_sc_profiles");
        assert_eq!(SCOPES[7].desc, "sio_sc_appearance_d");
        // Every label/desc key exists in i18n.
        for s in SCOPES {
            assert!(crate::i18n::has_key("en", s.label), "{}", s.label);
            assert!(crate::i18n::has_key("en", s.desc), "{}", s.desc);
        }
    }

    #[test]
    fn classify_matches_js_rules() {
        let cases = [
            ("lang", "appearance"),
            ("routingRules", "routing"),
            ("policyGroups", "routing"),
            ("customHosts", "hosts"),
            ("excludeApps", "exclude"),
            ("excludeAutoApply", "exclude"),
            ("networkMode", "network"),
            ("allowTether", "network"),
            ("shizukuShareWifi", "network"),
            ("shizuku", "network"),
            ("bypassVpnService", "network"),
            ("bypass", "network"),
            ("upstreamIface", "network"),
            ("lanProxyCidrs", "network"),
            ("enableIPv6", "network"),
            ("enableIPv6ULA", "network"),
            ("dns", "dns"),
            ("dnsServers", "dns"),
            ("queryStrategy", "dns"),
            ("hijackDns", "dns"),
            ("localDns", "dns"),
            ("fakeDnsLocal", "dns"),
            ("foreignDns", "dns"),
            ("directDns", "dns"),
            ("directDnsServers", "dns"),
            ("loglevel", "traffic"),
            ("mtu", "traffic"),
            ("rootEngine", "network"),
            ("sniffing", "traffic"),
            ("", "traffic"),
            ("DNS", "traffic"),
            ("networkModeX", "traffic"),
            ("bypassX_Y", "network"),
            ("shizukuX_Y", "network"),
        ];
        for (k, want) in cases {
            assert_eq!(classify(k), want, "key {k}");
        }
        // Every advSettings default key lands in exactly one scope and all 8
        // scopes are populated by defaults except (possibly) profiles.
        let defaults = mv2r_core::settings::default_adv_settings();
        let mut counts = std::collections::BTreeMap::new();
        for k in defaults.as_object().unwrap().keys() {
            assert!(SCOPES.iter().any(|s| s.id == classify(k)));
            *counts.entry(classify(k)).or_insert(0) += 1;
        }
        assert!(counts["traffic"] > 0 && counts["dns"] > 0 && counts["network"] > 0);
        assert_eq!(counts["hosts"], 1);
        assert_eq!(counts["routing"], 2);
        // `lang` is only added when the user picks a language, so defaults have
        // no appearance keys.
        assert_eq!(counts.get("appearance").copied().unwrap_or(0), 0);
        assert_eq!(counts["exclude"], 2);
    }

    #[test]
    fn adv_subset_and_theme_subset_keep_js_key_order() {
        let adv = json!({
            "mtu": 1350, "routingRules": [], "customHosts": "", "lang": "vi",
            "dnsDisableCache": true, "networkMode": 0, "loglevel": "info",
            "policyGroups": [], "excludeApps": false, "lang2": "x"
        });
        let hosts = adv_subset(Some(&adv), "hosts");
        assert_eq!(hosts, json!({"customHosts": ""}));
        let app = adv_subset(Some(&adv), "appearance");
        assert_eq!(app, json!({"lang": "vi"}));
        let routing = adv_subset(Some(&adv), "routing");
        assert_eq!(
            to_js_json_pretty(&routing),
            "{\n  \"routingRules\": [],\n  \"policyGroups\": []\n}"
        );
        let traffic = adv_subset(Some(&adv), "traffic");
        assert_eq!(
            to_js_json_pretty(&traffic),
            "{\n  \"mtu\": 1350,\n  \"loglevel\": \"info\",\n  \"lang2\": \"x\"\n}"
        );
        assert_eq!(adv_subset(None, "traffic"), json!({}));

        let theme = json!({
            "bg": true, "seed": "#112233", "theme": "dark", "bgDim": 35,
            "bgTheme": false, "color": "custom", "dpi": 100, "extra": 1, "bgSeed": "#445566"
        });
        assert_eq!(
            to_js_json_pretty(&theme_subset(&theme)),
            "{\n  \"theme\": \"dark\",\n  \"color\": \"custom\",\n  \"seed\": \"#112233\",\n  \"bgTheme\": false,\n  \"bgDim\": 35\n}"
        );
        // Present-but-null is kept (!== undefined); absent keys are skipped.
        assert_eq!(
            theme_subset(&json!({"color": null})),
            json!({"color": null})
        );
        assert_eq!(theme_subset(&json!({})), json!({}));
    }

    #[test]
    fn merge_adv_enforces_scope_types_and_prototype_guards() {
        let mut settings = json!({
            "loglevel": "info", "sniffing": true, "mtu": 1350, "enableIPv6": false,
            "customHosts": "", "routingRules": [], "lang": "en", "onlyNull": null
        });
        let adv = json!({
            "loglevel": "debug",          // ok (string -> string)
            "sniffing": "yes",            // wrong type (boolean vs string) -> rejected
            "mtu": 1400,                  // ok
            "enableIPv6": "true",         // wrong type
            "customHosts": 5,             // wrong scope for traffic AND wrong type
            "routingRules": [],           // wrong scope for traffic
            "lang": "vi",                 // wrong scope for traffic
            "onlyNull": 1,                // current null -> type check skipped -> ok
            "newKey": {"a": 1},           // absent current -> ok, appended
            "__proto__": {"x": 1},        // never merged
            "constructor": 1,             // never merged
            "prototype": 1                // never merged
        });
        let n = merge_adv("traffic", Some(&adv), &mut settings);
        assert_eq!(n, 4); // loglevel, mtu, onlyNull, newKey
        assert_eq!(settings["loglevel"], "debug");
        assert_eq!(settings["sniffing"], true);
        assert_eq!(settings["mtu"], 1400);
        assert_eq!(settings["enableIPv6"], false);
        assert_eq!(settings["customHosts"], "");
        assert_eq!(settings["lang"], "en");
        assert_eq!(settings["onlyNull"], 1);
        assert_eq!(settings["newKey"], json!({"a": 1}));
        assert!(settings.get("__proto__").is_none());
        assert!(settings.get("constructor").is_none());
        assert!(settings.get("prototype").is_none());

        // Arrays only merge into arrays; objects only into objects.
        let mut s2 = json!({"routingRules": [], "policyGroups": "weird"});
        let adv2 = json!({"routingRules": {"x": 1}, "policyGroups": {"x": 1}});
        assert_eq!(merge_adv("routing", Some(&adv2), &mut s2), 0);
        let adv3 = json!({"routingRules": [{"domain": "a"}], "policyGroups": null});
        assert_eq!(merge_adv("routing", Some(&adv3), &mut s2), 1);
        assert_eq!(s2["routingRules"], json!([{"domain": "a"}]));
        assert_eq!(s2["policyGroups"], "weird");
        // Null values and non-object adv are ignored.
        assert_eq!(merge_adv("routing", Some(&json!([])), &mut s2), 0);
        assert_eq!(merge_adv("routing", None, &mut s2), 0);
        assert_eq!(
            merge_adv("dns", Some(&json!({"dnsDisableCache": null})), &mut s2),
            0
        );

        // New keys are appended after existing keys; overwritten keys keep their position.
        let mut s3 = json!({"loglevel": "info", "mtu": 1350});
        let adv4 = json!({"mtu": 1400, "fragPackets": 5, "loglevel": "warn"});
        assert_eq!(merge_adv("traffic", Some(&adv4), &mut s3), 3);
        assert_eq!(
            to_js_json(&s3),
            "{\"loglevel\":\"warn\",\"mtu\":1400,\"fragPackets\":5}"
        );
    }

    #[test]
    fn valid_profiles_filters_bad_categories() {
        let p = json!({
            "Manual": {"url": null, "nodes": [{"id": "a"}]},
            "sub": {"nodes": []},
            "bad:name": {"nodes": []},
            "__proto__": {"nodes": []},
            "missing_nodes": {"url": "x"},
            "nodes_not_array": {"nodes": "nope"},
            "null_cat": null,
            "array_cat": [1, 2]
        });
        let vp = valid_profiles(Some(&p)).unwrap();
        let keys: Vec<&String> = vp.as_object().unwrap().keys().collect();
        assert_eq!(keys, vec!["Manual", "sub"]);
        assert_eq!(vp["Manual"]["nodes"][0]["id"], "a");
        assert!(valid_profiles(Some(&json!([]))).is_none());
        assert!(valid_profiles(Some(&json!(null))).is_none());
        assert!(valid_profiles(None).is_none());
        assert_eq!(valid_profiles(Some(&json!({}))).unwrap(), json!({}));
    }

    #[test]
    fn parse_file_validation_and_have_order() {
        let good = json!({
            "format": FORMAT, "version": 1, "exported": "2026-12-21T00:00:00.000Z",
            "scopes": {
                "dns": {"adv": {}}, "profiles": {"profiles": {}}, "appearance": {},
                "exports": [], "junk": "x", "traffic": null, "network": 5, "routing": {}
            }
        });
        let p = parse_file(&good.to_string()).unwrap();
        // SCOPES order, not file order; arrays count as objects; null/scalars do not
        // (network: 5 is a number, traffic: null is falsy).
        assert_eq!(p.have, vec!["profiles", "dns", "routing", "appearance"]);
        assert_eq!(p.exported, Some(json!("2026-12-21T00:00:00.000Z")));
        assert_eq!(p.scopes["junk"], "x");

        // Missing / wrong format / bad scopes / no known scopes / invalid JSON.
        assert!(parse_file("").is_none());
        assert!(parse_file("null").is_none());
        assert!(parse_file("[]").is_none());
        assert!(
            parse_file(&json!({"format": "other", "scopes": {"dns": {}}}).to_string()).is_none()
        );
        assert!(parse_file(&json!({"scopes": {"dns": {}}}).to_string()).is_none());
        assert!(parse_file(&json!({"format": FORMAT, "scopes": null}).to_string()).is_none());
        assert!(parse_file(&json!({"format": FORMAT, "scopes": "x"}).to_string()).is_none());
        assert!(
            parse_file(&json!({"format": FORMAT, "scopes": {"unknown": {}}}).to_string()).is_none()
        );
        // Scopes as an array parses (typeof [] === 'object') but has no known ids.
        assert!(parse_file(&json!({"format": FORMAT, "scopes": []}).to_string()).is_none());
        // No exported field -> None.
        let p2 =
            parse_file(&json!({"format": FORMAT, "scopes": {"hosts": {}}}).to_string()).unwrap();
        assert_eq!(p2.exported, None);
        assert_eq!(p2.have, vec!["hosts"]);
    }

    #[test]
    fn export_document_layout_and_import_helpers() {
        let mut scopes = Map::new();
        scopes.insert("traffic".to_string(), json!({"adv": {"mtu": 1350}}));
        scopes.insert(
            "hosts".to_string(),
            json!({"adv": {}, "hostsText": "1.2.3.4 a.com\n"}),
        );
        let text = build_export_document("2026-12-21T01:02:03.004Z", &scopes);
        assert_eq!(
            text,
            "{\n  \"format\": \"magic-v2ray-settings\",\n  \"version\": 1,\n  \"exported\": \"2026-12-21T01:02:03.004Z\",\n  \"scopes\": {\n    \"traffic\": {\n      \"adv\": {\n        \"mtu\": 1350\n      }\n    },\n    \"hosts\": {\n      \"adv\": {},\n      \"hostsText\": \"1.2.3.4 a.com\\n\"\n    }\n  }\n}"
        );
        // Round-trips through parse_file.
        let parsed = parse_file(&text).unwrap();
        assert_eq!(parsed.have, vec!["traffic", "hosts"]);

        assert_eq!(
            valid_active_config(Some(&json!("cat:node1"))),
            Some("cat:node1".into())
        );
        assert_eq!(valid_active_config(Some(&json!(":node1"))), None);
        assert_eq!(valid_active_config(Some(&json!("nocolon"))), None);
        assert_eq!(valid_active_config(Some(&json!(5))), None);
        assert_eq!(valid_active_config(None), None);

        assert!(should_delete_lang(None));
        assert!(should_delete_lang(Some(&json!(null))));
        assert!(should_delete_lang(Some(&json!({"color": "dark"}))));
        assert!(should_delete_lang(Some(&json!({}))));
        assert!(!should_delete_lang(Some(&json!({"lang": "vi"}))));
        assert!(!should_delete_lang(Some(&json!({"lang": null}))));

        assert_eq!(
            text_field_within_limit(&json!({"s": "ok"}), "s"),
            Some("ok".into())
        );
        assert_eq!(text_field_within_limit(&json!({"s": 5}), "s"), None);
        assert_eq!(text_field_within_limit(&json!({}), "s"), None);
        let big = "x".repeat(MAX_TEXT + 1);
        assert_eq!(text_field_within_limit(&json!({"s": big}), "s"), None);
        let exact = "x".repeat(MAX_TEXT);
        assert!(text_field_within_limit(&json!({"s": exact}), "s").is_some());
    }
}
