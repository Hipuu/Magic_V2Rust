//! `i18n.js` translation tables + the language engine that `main.js` builds on
//! them (`t`, `detectSystemLanguage`, `resolveLanguage`).
//!
//! The tables are extracted from the reference `i18n.js` by
//! `rust/tools/dump-i18n.mjs` into `data/i18n.json` and embedded at compile
//! time. All six languages (en, zh, zh-tw, vi, ru, fa; 997 keys each) are present.
//!
//! Globals exported to the page (same names as the original JS):
//! * `t(key, variables)` — translation lookup + `{var}` interpolation with JS
//!   `String.prototype.replace` replacement-pattern semantics (`$$`, `$&`,
//!   `` $` ``, `$'`; capture references stay literal because the pattern has no
//!   capture groups).
//! * `detectSystemLanguage()`, `resolveLanguage([explicitLang])`.
//!
//! Rust-owned language state (`setCurrentLang` / `getCurrentLang`) replaces
//! `main.js`'s top-level `let currentLang`. While the reference `vars.js` /
//! `main.js` are still loaded (transition period), `t()` and
//! `resolveLanguage()` read the global lexical `currentLang` / `advSettings.lang`
//! when no Rust language was set yet, so overriding the globals from WASM does
//! not break the language switcher.

use serde_json::Value;
use std::sync::{Mutex, OnceLock};
use wasm_bindgen::prelude::*;

const I18N_JSON: &str = include_str!("../data/i18n.json");

/// Languages in the order they appear in `i18n.js`.
pub const LANGUAGES: [&str; 6] = ["en", "zh", "zh-tw", "vi", "ru", "fa"];
pub const DEFAULT_LANG: &str = "en";

fn tables() -> &'static Value {
    static TABLES: OnceLock<Value> = OnceLock::new();
    TABLES.get_or_init(|| serde_json::from_str(I18N_JSON).expect("embedded i18n.json is valid"))
}

/// `lang in i18n` (own keys of the table object).
pub fn has_language(lang: &str) -> bool {
    tables()
        .as_object()
        .map(|o| o.get(lang).is_some_and(Value::is_object))
        .unwrap_or(false)
}

/// True when `key` exists in `lang` (used where JS writes `key in i18n[lang]`,
/// e.g. external.js). Unlike lookup this includes empty-string translations.
pub fn has_key(lang: &str, key: &str) -> bool {
    tables()
        .get(lang)
        .and_then(Value::as_object)
        .map(|o| o.contains_key(key))
        .unwrap_or(false)
}

fn entry(lang: &str, key: &str) -> Option<&'static str> {
    tables()
        .get(lang)?
        .get(key)?
        .as_str()
        .filter(|s| !s.is_empty())
}

/// Truthy English entry (`i18n.en[key]`), used where the JS reads the English
/// label table directly (exportlogs `enText` / `controlValue`).
pub fn en_entry(key: &str) -> Option<&'static str> {
    entry(DEFAULT_LANG, key)
}

/// Truthy entry in one specific table (`i18n[lang][key]` without the English
/// fallback, e.g. `applyI18n` and `showLoading` guard their assignments with
/// `if (i18n[currentLang][key])`).
pub fn entry_in(lang: &str, key: &str) -> Option<&'static str> {
    entry(lang, key)
}

/// `i18n[lang][key] || i18n.en[key] || key` (JS `||`: an empty translation
/// falls through to English and then to the key itself).
pub fn lookup(lang: &str, key: &str) -> String {
    entry(lang, key)
        .or_else(|| entry(DEFAULT_LANG, key))
        .unwrap_or(key)
        .to_string()
}

/// Keys of a language table in table order.
pub fn keys(lang: &str) -> Vec<String> {
    tables()
        .get(lang)
        .and_then(Value::as_object)
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Language detection (main.js detectSystemLanguage / resolveLanguage)
// ---------------------------------------------------------------------------

/// `detectSystemLanguage()` over an explicit locale list (navigator.languages).
/// First supported language wins; unsupported lists fall back to English.
/// Chinese without a Traditional region/script tag maps to Simplified (`zh`);
/// `zh-TW` / `zh-HK` / `zh-MO` / `zh-Hant-*` map to `zh-tw`.
pub fn detect_language(list: &[String]) -> String {
    for raw in list {
        let tag = raw.to_lowercase().replace('_', "-");
        if tag.is_empty() {
            continue;
        }
        let base = tag.split('-').next().unwrap_or("");
        if base == "zh" {
            let traditional = tag
                .split('-')
                .skip(1)
                .any(|part| matches!(part, "tw" | "hk" | "mo" | "hant"));
            return if traditional { "zh-tw" } else { "zh" }.to_string();
        }
        if has_language(base) {
            return base.to_string();
        }
    }
    DEFAULT_LANG.to_string()
}

/// `resolveLanguage()`: an explicit choice in `advSettings.lang` wins when it is
/// truthy and present in the table; otherwise follow the system list.
pub fn resolve_language(explicit: Option<&str>, system_list: &[String]) -> String {
    if let Some(lang) = explicit {
        if !lang.is_empty() && has_language(lang) {
            return lang.to_string();
        }
    }
    detect_language(system_list)
}

// ---------------------------------------------------------------------------
// t(key, variables) interpolation
// ---------------------------------------------------------------------------

fn is_plain_variable(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// JS `String.prototype.replace` string-replacement expansion for a regexp
/// without capture groups: `$$` -> `$`, `$&` -> match, `` $` `` -> prefix,
/// `$'` -> suffix; every other `$` sequence is literal.
fn expand_replacement(
    replacement: &str,
    matched: &str,
    whole: &str,
    start: usize,
    end: usize,
) -> String {
    let mut out = String::with_capacity(replacement.len());
    let mut chars = replacement.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        match chars.peek().copied() {
            Some('$') => {
                chars.next();
                out.push('$');
            }
            Some('&') => {
                chars.next();
                out.push_str(matched);
            }
            Some('`') => {
                chars.next();
                out.push_str(&whole[..start]);
            }
            Some('\'') => {
                chars.next();
                out.push_str(&whole[end..]);
            }
            _ => out.push('$'),
        }
    }
    out
}

/// `text.replace(new RegExp('{' + name + '}', 'g'), value)` for a plain
/// identifier `name` (literal match).
fn replace_literal(text: &str, name: &str, value: &str) -> String {
    let pattern = format!("{{{name}}}");
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel) = text[cursor..].find(&pattern) {
        let start = cursor + rel;
        let end = start + pattern.len();
        out.push_str(&text[cursor..start]);
        out.push_str(&expand_replacement(value, &pattern, text, start, end));
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

/// General variable name: the JS code builds a regexp from the variable name
/// (`new RegExp('{' + v + '}', 'g')`). Plain identifiers take the literal fast
/// path; anything else is compiled as a regexp (invalid patterns are an error,
/// as they throw in JS).
fn replace_variable(text: &str, name: &str, value: &str) -> Result<String, String> {
    if is_plain_variable(name) {
        return Ok(replace_literal(text, name, value));
    }
    // JS treats a lone `{` as a literal (Annex B), Rust's regex crate does not,
    // so escape the outer braces and compile only the variable name as a regexp.
    let pattern = format!("\\{{{name}\\}}");
    let re = regex::Regex::new(&pattern)
        .map_err(|e| format!("Invalid regular expression {{{name}}}: {e}"))?;
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for m in re.find_iter(text) {
        out.push_str(&text[cursor..m.start()]);
        out.push_str(&expand_replacement(
            value,
            m.as_str(),
            text,
            m.start(),
            m.end(),
        ));
        cursor = m.end();
    }
    out.push_str(&text[cursor..]);
    Ok(out)
}

/// `t(key, variables)` for an explicit language and ordered variable list.
/// Variables are applied in order, each replacement running over the whole
/// text produced so far (exactly like the JS `Object.keys(variables).forEach`).
pub fn translate_with(
    lang: &str,
    key: &str,
    variables: &[(String, String)],
) -> Result<String, String> {
    let mut text = lookup(lang, key);
    for (name, value) in variables {
        text = replace_variable(&text, name, value)?;
    }
    Ok(text)
}

/// Convenience wrapper without variables.
pub fn translate(lang: &str, key: &str) -> String {
    lookup(lang, key)
}

// ---------------------------------------------------------------------------
// Rust-owned current language + transitional JS lexical bridge
// ---------------------------------------------------------------------------

static CURRENT_LANG: Mutex<String> = Mutex::new(String::new());

fn state_lang() -> Option<String> {
    let guard = CURRENT_LANG.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_empty() {
        None
    } else {
        Some(guard.clone())
    }
}

/// While the reference `vars.js` / `main.js` are still on the page, their
/// `let currentLang = 'en'` / `let advSettings = {...}` live in the global
/// lexical environment. A fixed indirect `eval` reads them without putting
/// untrusted text into code.
#[cfg(target_arch = "wasm32")]
fn js_lexical_string(which: &str) -> Option<String> {
    let expr = match which {
        "currentLang" => "typeof currentLang === 'string' ? currentLang : ''",
        "advSettings.lang" => {
            "typeof advSettings === 'object' && advSettings && typeof advSettings.lang === 'string' ? advSettings.lang : ''"
        }
        _ => return None,
    };
    match js_sys::eval(expr) {
        Ok(v) => v.as_string().filter(|s| !s.is_empty()),
        Err(_) => None,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn js_lexical_string(_which: &str) -> Option<String> {
    None
}

pub(crate) fn effective_lang() -> String {
    state_lang()
        .or_else(|| js_lexical_string("currentLang"))
        .unwrap_or_else(|| DEFAULT_LANG.to_string())
}

/// `t(key, params)` in the effective language (Rust-side callers of `t`).
pub fn tr(key: &str, params: &[(&str, &str)]) -> String {
    let lang = effective_lang();
    let owned: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    translate_with(&lang, key, &owned).unwrap_or_else(|_| lookup(&lang, key))
}

/// `t(key, params)` in an explicit language (pure helpers with a `lang`
/// parameter).
pub fn tr_for(lang: &str, key: &str, params: &[(&str, &str)]) -> String {
    let owned: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    translate_with(lang, key, &owned).unwrap_or_else(|_| lookup(lang, key))
}

/// Sets the language used by `t()` (Rust-owned replacement for `main.js`'s
/// top-level `currentLang`). Unknown languages fall back to English at lookup.
#[wasm_bindgen(js_name = setCurrentLang)]
pub fn set_current_lang(lang: &str) {
    *CURRENT_LANG.lock().unwrap_or_else(|e| e.into_inner()) = lang.to_string();
}

/// The Rust-owned current language (`'en'` until `setCurrentLang` was called,
/// ignoring the transitional JS lexical fallback).
#[wasm_bindgen(js_name = getCurrentLang)]
pub fn get_current_lang() -> String {
    state_lang().unwrap_or_else(|| DEFAULT_LANG.to_string())
}

/// Clears the Rust language override so `t()` follows the JS lexical again.
#[wasm_bindgen(js_name = resetCurrentLang)]
pub fn reset_current_lang() {
    CURRENT_LANG
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

#[cfg(target_arch = "wasm32")]
fn js_value_to_string(v: &JsValue) -> String {
    if let Some(s) = v.as_string() {
        return s;
    }
    if v.is_undefined() {
        return "undefined".to_string();
    }
    let string_fn = js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("String"))
        .ok()
        .and_then(|f| wasm_bindgen::JsCast::dyn_into::<js_sys::Function>(f).ok());
    if let Some(f) = string_fn {
        if let Ok(r) = f.call1(&JsValue::UNDEFINED, v) {
            if let Some(s) = r.as_string() {
                return s;
            }
        }
    }
    String::new()
}

#[cfg(target_arch = "wasm32")]
fn js_variables(variables: &JsValue) -> Vec<(String, String)> {
    use wasm_bindgen::JsCast;
    let mut out = Vec::new();
    if variables.is_undefined() || variables.is_null() || !variables.is_object() {
        return out;
    }
    let Ok(obj) = variables.clone().dyn_into::<js_sys::Object>() else {
        return out;
    };
    let keys = js_sys::Object::keys(&obj);
    for key in keys.iter() {
        let name = key.as_string().unwrap_or_default();
        let value = js_sys::Reflect::get(&obj, &key).unwrap_or(JsValue::UNDEFINED);
        out.push((name, js_value_to_string(&value)));
    }
    out
}

#[cfg(not(target_arch = "wasm32"))]
fn js_variables(_variables: &JsValue) -> Vec<(String, String)> {
    Vec::new()
}

/// `t(key, variables = {})` from `main.js` — exported with the same global
/// name.
#[wasm_bindgen(js_name = t)]
pub fn t_js(key: &str, variables: JsValue) -> Result<String, JsValue> {
    let params = js_variables(&variables);
    translate_with(&effective_lang(), key, &params).map_err(|e| JsValue::from_str(&e))
}

#[cfg(target_arch = "wasm32")]
fn navigator_languages() -> Vec<String> {
    use wasm_bindgen::JsCast;
    let mut out = Vec::new();
    let global = js_sys::global();
    let Ok(nav) = js_sys::Reflect::get(&global, &JsValue::from_str("navigator")) else {
        return out;
    };
    if !nav.is_object() {
        return out;
    }
    let Ok(nav_obj) = nav.dyn_into::<js_sys::Object>() else {
        return out;
    };
    let langs = js_sys::Reflect::get(&nav_obj, &JsValue::from_str("languages"))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Array>().ok());
    if let Some(arr) = langs {
        if arr.length() > 0 {
            for item in arr.iter() {
                out.push(item.as_string().unwrap_or_default());
            }
            return out;
        }
    }
    let language = js_sys::Reflect::get(&nav_obj, &JsValue::from_str("language"))
        .ok()
        .and_then(|v| v.as_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            js_sys::Reflect::get(&nav_obj, &JsValue::from_str("userLanguage"))
                .ok()
                .and_then(|v| v.as_string())
        })
        .unwrap_or_default();
    out.push(language);
    out
}

#[cfg(not(target_arch = "wasm32"))]
fn navigator_languages() -> Vec<String> {
    Vec::new()
}

/// `detectSystemLanguage()` from `main.js` — reads `navigator.languages` (or
/// `navigator.language`) like the original.
#[wasm_bindgen(js_name = detectSystemLanguage)]
pub fn detect_system_language_js() -> String {
    detect_language(&navigator_languages())
}

/// `resolveLanguage()` from `main.js`. The optional argument carries the
/// explicit `advSettings.lang` (the future Rust `advSettings`); when omitted
/// the transitional JS lexical `advSettings.lang` is consulted.
#[wasm_bindgen(js_name = resolveLanguage)]
pub fn resolve_language_js(explicit_lang: JsValue) -> String {
    let explicit = if explicit_lang.is_undefined() || explicit_lang.is_null() {
        js_lexical_string("advSettings.lang")
    } else {
        explicit_lang.as_string()
    };
    resolve_language(explicit.as_deref(), &navigator_languages())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_tables_are_embedded_with_the_same_keys() {
        let en = keys("en");
        assert_eq!(en.len(), 1001);
        let mut en_sorted = en.clone();
        en_sorted.sort();
        for lang in LANGUAGES {
            assert!(has_language(lang), "{lang} table present");
            let mut k = keys(lang);
            assert_eq!(k.len(), en.len(), "{lang} has the same number of keys");
            k.sort();
            assert_eq!(k, en_sorted, "{lang} has the same keys");
        }
        assert!(!has_language("de"));
        assert_eq!(lookup("en", "tab_dashboard"), "Dashboard");
    }

    #[test]
    fn lookup_falls_back_to_english_then_key() {
        assert_eq!(lookup("vi", "no_such_key"), "no_such_key");
        assert_eq!(lookup("nope", "tab_dashboard"), "Dashboard");
        // Every language has every key from i18n.js, so a real localized value wins.
        let vi = lookup("vi", "tab_dashboard");
        assert_ne!(vi, "Dashboard");
        assert_eq!(
            lookup("vi", "tab_dashboard"),
            entry("vi", "tab_dashboard").unwrap()
        );
    }

    #[test]
    fn interpolation_matches_js_replace_semantics() {
        let params = vec![("version".to_string(), "7.1.6".to_string())];
        assert_eq!(
            translate_with("en", "update_available", &params).unwrap(),
            "New version 7.1.6 is available (installed: {current})."
        );
        let both = vec![
            ("version".to_string(), "7.1.7".to_string()),
            ("current".to_string(), "7.1.6".to_string()),
        ];
        assert_eq!(
            translate_with("en", "update_available", &both).unwrap(),
            "New version 7.1.7 is available (installed: 7.1.6)."
        );
        // `$` sequences in values follow String.prototype.replace rules.
        assert_eq!(
            translate_with(
                "en",
                "update_failed",
                &[("error".to_string(), "cost $$5 $& $1 $<x> $".to_string())]
            )
            .unwrap(),
            "Could not check for updates: cost $5 {error} $1 $<x> $"
        );
        // Prefix/suffix patterns see the text around each match.
        assert_eq!(
            translate_with(
                "en",
                "update_failed",
                &[("error".to_string(), "A$`|$'".to_string())]
            )
            .unwrap(),
            "Could not check for updates: ACould not check for updates: |"
        );
        // Unmatched variables leave the text untouched; `{` `}` in values are not re-expanded.
        assert_eq!(
            translate_with(
                "en",
                "update_failed",
                &[
                    ("error".to_string(), "{error}".to_string()),
                    ("unused".to_string(), "x".to_string())
                ]
            )
            .unwrap(),
            "Could not check for updates: {error}"
        );
        // Missing key keeps the key itself and still interpolates.
        assert_eq!(
            translate_with("en", "no_such_{v}", &[("v".to_string(), "key".to_string())]).unwrap(),
            "no_such_key"
        );
    }

    #[test]
    fn interpolation_handles_regex_metacharacter_variable_names() {
        // new RegExp('{a.b}') matches `{axb}` - only reachable for non-identifier names.
        assert_eq!(
            replace_variable("x{axb}y{a.b}z", "a.b", "V").unwrap(),
            "xVyVz"
        );
        // Plain identifiers are literal even where a regexp would differ.
        assert_eq!(
            replace_variable("x{axb}y{a_b}z", "a_b", "V").unwrap(),
            "x{axb}yVz"
        );
        // Invalid regexp in a variable name is an error, as in JS.
        assert!(replace_variable("x", "(", "V").is_err());
    }

    #[test]
    fn detection_prefers_first_supported_locale() {
        let l =
            |xs: &[&str]| detect_language(&xs.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(l(&["vi-VN", "en-US"]), "vi");
        assert_eq!(l(&["de-DE", "ru-RU", "en"]), "ru");
        assert_eq!(l(&["zh-TW", "en"]), "zh-tw");
        assert_eq!(l(&["zh_HK"]), "zh-tw");
        assert_eq!(l(&["zh-MO"]), "zh-tw");
        assert_eq!(l(&["zh-Hant-CN"]), "zh-tw");
        assert_eq!(l(&["zh-CN", "zh-TW"]), "zh");
        assert_eq!(l(&["zh-SG"]), "zh");
        assert_eq!(l(&["zh"]), "zh");
        // The JS regexp /(^|-)(tw|hk|mo|hant)(-|$)/ matches the trailing `-TW`.
        assert_eq!(l(&["zh-Hans-TW"]), "zh-tw");
        assert_eq!(l(&["zh-Hans-CN"]), "zh");
        assert_eq!(l(&["ja-JP", ""]), "en");
        assert_eq!(l(&[]), "en");
    }

    #[test]
    fn explicit_language_wins_only_when_supported_and_truthy() {
        let sys = vec!["ru-RU".to_string()];
        assert_eq!(resolve_language(Some("vi"), &sys), "vi");
        assert_eq!(resolve_language(Some("de"), &sys), "ru");
        assert_eq!(resolve_language(Some(""), &sys), "ru");
        assert_eq!(resolve_language(None, &sys), "ru");
    }
}
