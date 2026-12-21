//! Transitional bridge to the page state owned by `vars.js` / `main.js`
//! (`profiles`, `advSettings`, `activeConfig`, `customConfigText`,
//! `categoryExpandedState`, `currentLang`).
//!
//! While the reference classic scripts are still on the page these are
//! top-level `let` bindings in the global lexical environment, so they are
//! read and written through fixed indirect-`eval` expressions (never
//! interpolating untrusted text). Each write also mirrors the value onto a
//! `globalThis.__mv*` property so the same code keeps working once
//! `vars.js`/`main.js` are gone (the read path then falls back to the mirror).
//!
//! Compiled for wasm32 only; pure helpers live in the sibling modules.

use crate::dom;
use mv2r_core::util::truthy;
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

fn read_state(lexical_expr: &'static str, global_key: &str, default: Value) -> Value {
    if let Some(s) = dom::lexical_string(lexical_expr) {
        if let Ok(v) = serde_json::from_str::<Value>(&s) {
            return v;
        }
    }
    let g = dom::global_prop(global_key);
    if g.is_undefined() {
        default
    } else {
        dom::js_to_json(&g).unwrap_or(default)
    }
}

fn write_state(assign_expr: &'static str, global_key: &str, v: &Value) {
    let js = dom::json_to_js(v);
    dom::set_prop(&dom::global(), "__mvMainTmp", js);
    let _ = js_sys::eval(assign_expr);
    dom::set_prop(&dom::global(), global_key, dom::json_to_js(v));
}

// ---- advSettings ----------------------------------------------------------

pub fn adv() -> Value {
    read_state(
        "JSON.stringify(typeof advSettings !== 'undefined' ? advSettings : undefined)",
        "__mvAdvSettings",
        json!({}),
    )
}

pub fn set_adv(v: &Value) {
    write_state(
        "try { if (typeof advSettings !== 'undefined') advSettings = __mvMainTmp; } catch (e) {}",
        "__mvAdvSettings",
        v,
    );
}

// ---- profiles -------------------------------------------------------------

pub fn profiles() -> Value {
    read_state(
        "JSON.stringify(typeof profiles !== 'undefined' ? profiles : undefined)",
        "__mvProfiles",
        json!({}),
    )
}

pub fn set_profiles(v: &Value) {
    write_state(
        "try { if (typeof profiles !== 'undefined') profiles = __mvMainTmp; } catch (e) {}",
        "__mvProfiles",
        v,
    );
}

// ---- activeConfig ---------------------------------------------------------

pub fn active_config() -> Option<String> {
    match read_state(
        "JSON.stringify(typeof activeConfig !== 'undefined' ? activeConfig : undefined)",
        "__mvActiveConfig",
        Value::Null,
    ) {
        Value::String(s) if !s.is_empty() => Some(s),
        _ => None,
    }
}

pub fn set_active_config(v: Option<&str>) {
    let val = match v {
        Some(s) if !s.is_empty() => Value::String(s.to_string()),
        _ => Value::Null,
    };
    write_state(
        "try { if (typeof activeConfig !== 'undefined') activeConfig = __mvMainTmp; } catch (e) {}",
        "__mvActiveConfig",
        &val,
    );
}

// ---- customConfigText -----------------------------------------------------

pub fn custom_config_text() -> String {
    match read_state(
        "JSON.stringify(typeof customConfigText !== 'undefined' ? customConfigText : undefined)",
        "__mvCustomConfigText",
        Value::Null,
    ) {
        Value::String(s) => s,
        _ => String::new(),
    }
}

pub fn set_custom_config_text(s: &str) {
    write_state(
        "try { if (typeof customConfigText !== 'undefined') customConfigText = __mvMainTmp; } catch (e) {}",
        "__mvCustomConfigText",
        &Value::String(s.to_string()),
    );
}

// ---- categoryExpandedState ------------------------------------------------

pub fn expanded() -> Value {
    read_state(
        "JSON.stringify(typeof categoryExpandedState !== 'undefined' ? categoryExpandedState : undefined)",
        "__mvCategoryExpanded",
        json!({}),
    )
}

pub fn set_expanded(v: &Value) {
    write_state(
        "try { if (typeof categoryExpandedState !== 'undefined') categoryExpandedState = __mvMainTmp; } catch (e) {}",
        "__mvCategoryExpanded",
        v,
    );
}

pub fn expanded_is_on(map: &Value, cat: &str) -> bool {
    map.get(cat).map(|v| truthy(Some(v))).unwrap_or(false)
}

pub fn expanded_set(map: &mut Value, cat: &str, on: bool) {
    if !map.is_object() {
        *map = json!({});
    }
    if let Some(o) = map.as_object_mut() {
        o.insert(cat.to_string(), Value::Bool(on));
    }
}

// ---- language -------------------------------------------------------------

/// `currentLang = lang` (Rust language state + the reference lexical global).
pub fn set_current_lang(lang: &str) {
    crate::i18n::set_current_lang(lang);
    dom::set_prop(&dom::global(), "__mvMainTmp", JsValue::from_str(lang));
    let _ = js_sys::eval(
        "try { if (typeof currentLang !== 'undefined') currentLang = __mvMainTmp; } catch (e) {}",
    );
}

/// `window[cbId] = fn` / `delete window[cbId]` helpers for the ksu callback
/// bridge (`httpRequest`, `httpDownload`).
pub fn set_global_callback(cb_id: &str, func: &JsValue) {
    dom::set_prop(&dom::global(), cb_id, func.clone());
}

pub fn delete_global_callback(cb_id: &str) {
    let _ = js_sys::Reflect::delete_property(&dom::global(), &JsValue::from_str(cb_id));
}

/// `SOCKS_TEST_ADDR` / `SOCKS_TEST_PORT` as strings (with the vars.js
/// defaults when the lexical bindings are absent).
pub fn socks_endpoint() -> (String, String) {
    let addr = dom::lexical_string("typeof SOCKS_TEST_ADDR === 'string' ? SOCKS_TEST_ADDR : ''")
        .filter(|s| !s.is_empty())
        .or_else(|| dom::global_prop("SOCKS_TEST_ADDR").as_string())
        .or_else(|| dom::global_prop("__mvSocksAddr").as_string())
        .unwrap_or_else(|| "127.17.1.3".to_string());
    let port = dom::lexical_string(
        "typeof SOCKS_TEST_PORT !== 'undefined' ? String(SOCKS_TEST_PORT) : ''",
    )
    .filter(|s| !s.is_empty())
    .or_else(|| {
        dom::global_prop("SOCKS_TEST_PORT")
            .as_f64()
            .map(mv2r_core::util::js_number_to_string)
    })
    .unwrap_or_else(|| "808".to_string());
    (addr, port)
}

/// `typeof globalThis[name] === 'function'` for a fixed literal name.
pub fn has_global_fn(name: &str) -> bool {
    dom::global_prop(name).is_function()
}

/// Calls a global function if present, else runs `fallback`.
pub fn call_or(name: &str, args: &[JsValue], fallback: impl FnOnce()) {
    if let Ok(f) = dom::global_prop(name).dyn_into::<js_sys::Function>() {
        let _ = dom::call_function(&f, &JsValue::UNDEFINED, args);
    } else {
        fallback();
    }
}
