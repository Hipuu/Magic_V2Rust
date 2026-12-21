//! Small browser helpers shared by the wasm32-only DOM glue.
//!
//! Everything here is compiled only for `wasm32-unknown-unknown`; the pure
//! logic modules keep their host-testable parts separate.

use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use web_sys::{Document, Element, Event, EventTarget, HtmlElement, HtmlInputElement, Window};

pub fn global() -> js_sys::Object {
    js_sys::global()
}

pub fn get_prop(obj: &JsValue, key: &str) -> JsValue {
    js_sys::Reflect::get(obj, &JsValue::from_str(key)).unwrap_or(JsValue::UNDEFINED)
}

pub fn global_prop(key: &str) -> JsValue {
    get_prop(&global(), key)
}

/// Calls a function-valued global (`showToast`, callbacks, ...).
pub fn call_global(name: &str, args: &[JsValue]) -> Option<JsValue> {
    let f = global_prop(name);
    let f = f.dyn_into::<js_sys::Function>().ok()?;
    call_function(&f, &JsValue::UNDEFINED, args)
}

pub fn call_function(func: &js_sys::Function, this: &JsValue, args: &[JsValue]) -> Option<JsValue> {
    let arr = js_sys::Array::new();
    for a in args {
        arr.push(a);
    }
    func.apply(this, &arr).ok()
}

/// Calls a method on an arbitrary JS object (`obj[name](args...)`).
pub fn call_method(obj: &JsValue, name: &str, args: &[JsValue]) -> Option<JsValue> {
    let f = get_prop(obj, name).dyn_into::<js_sys::Function>().ok()?;
    call_function(&f, obj, args)
}

/// Like `call_method`, but preserves the thrown value so callers can mirror
/// `catch (e) { ... e.message ... }`.
pub fn call_method_result(obj: &JsValue, name: &str, args: &[JsValue]) -> Result<JsValue, JsValue> {
    let f = get_prop(obj, name)
        .dyn_into::<js_sys::Function>()
        .map_err(|_| JsValue::from_str("not a function"))?;
    let arr = js_sys::Array::new();
    for a in args {
        arr.push(a);
    }
    f.apply(obj, &arr)
}

/// `String(e && e.message || e)` for a thrown JS value.
pub fn error_message(e: &JsValue) -> String {
    if e.is_object() {
        let message = get_prop(e, "message");
        if message.is_truthy() {
            return js_to_string(&message);
        }
    }
    if e.is_truthy() {
        js_to_string(e)
    } else {
        String::new()
    }
}

/// `Object.defineProperty(obj, key, { value, writable, enumerable, configurable: true })`.
pub fn define_data_property(
    obj: &js_sys::Object,
    key: &str,
    value: &JsValue,
    enumerable: bool,
    writable: bool,
) {
    let desc = js_sys::Object::new();
    let _ = js_sys::Reflect::set(&desc, &JsValue::from_str("value"), value);
    let _ = js_sys::Reflect::set(
        &desc,
        &JsValue::from_str("writable"),
        &JsValue::from_bool(writable),
    );
    let _ = js_sys::Reflect::set(
        &desc,
        &JsValue::from_str("enumerable"),
        &JsValue::from_bool(enumerable),
    );
    let _ = js_sys::Reflect::set(&desc, &JsValue::from_str("configurable"), &JsValue::TRUE);
    let _ = js_sys::Object::define_property(obj, &JsValue::from_str(key), &desc);
}

pub fn delete_prop(obj: &JsValue, key: &str) -> bool {
    if !obj.is_object() {
        return false;
    }
    let obj: &js_sys::Object = obj.unchecked_ref();
    js_sys::Reflect::delete_property(obj, &JsValue::from_str(key)).unwrap_or(false)
}

pub fn has_method(obj: &JsValue, name: &str) -> bool {
    !obj.is_null()
        && !obj.is_undefined()
        && get_prop(obj, name).dyn_into::<js_sys::Function>().is_ok()
}

pub fn window() -> Option<Window> {
    web_sys::window()
}

pub fn document() -> Option<Document> {
    window().and_then(|w| w.document())
}

pub fn el(id: &str) -> Option<Element> {
    document()?.get_element_by_id(id)
}

pub fn input_el(id: &str) -> Option<HtmlInputElement> {
    el(id)?.dyn_into::<HtmlInputElement>().ok()
}

pub fn set_text(el: &Element, text: &str) {
    el.set_text_content(Some(text));
}

pub fn text_of(el: &Element) -> String {
    el.text_content().unwrap_or_default()
}

/// `el.style.display = value`.
pub fn set_display(el: &Element, value: &str) {
    if let Some(h) = el.dyn_ref::<HtmlElement>() {
        let _ = h.style().set_property("display", value);
    }
}

/// `getComputedStyle(el).display` (used by backnav's isShown).
pub fn computed_display(el: &Element) -> String {
    window()
        .and_then(|w| w.get_computed_style(el).ok().flatten())
        .and_then(|s| s.get_property_value("display").ok())
        .unwrap_or_else(|| "block".to_string())
}

pub fn add_listener(target: &EventTarget, event: &str, handler: impl FnMut(Event) + 'static) {
    let closure = Closure::<dyn FnMut(Event)>::new(handler);
    let _ = target.add_event_listener_with_callback(event, closure.as_ref().unchecked_ref());
    closure.forget();
}

pub fn set_timeout0(handler: impl FnOnce() + 'static) {
    let mut handler = Some(handler);
    let closure = Closure::<dyn FnMut()>::new(move || {
        if let Some(h) = handler.take() {
            h();
        }
    });
    if let Some(win) = window() {
        let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(
            closure.as_ref().unchecked_ref(),
            0,
        );
    }
    closure.forget();
}

/// JSON value -> plain JS value (objects keep JS key order; no serde-wasm-bindgen
/// `Map` surprise).
pub fn json_to_js(v: &serde_json::Value) -> JsValue {
    match v {
        serde_json::Value::Null => JsValue::NULL,
        serde_json::Value::Bool(b) => JsValue::from_bool(*b),
        serde_json::Value::Number(n) => JsValue::from_f64(n.as_f64().unwrap_or(f64::NAN)),
        serde_json::Value::String(s) => JsValue::from_str(s),
        _ => js_sys::JSON::parse(&mv2r_core::util::to_js_json(v)).unwrap_or(JsValue::NULL),
    }
}

/// JS value -> `serde_json::Value` through `JSON.stringify` (undefined -> None).
pub fn js_to_json(v: &JsValue) -> Option<serde_json::Value> {
    if v.is_undefined() {
        return None;
    }
    let s = js_sys::JSON::stringify(v).ok()?.as_string()?;
    serde_json::from_str(&s).ok()
}

/// JS `Number(value)` (NaN when not numeric).
pub fn to_number_js(v: &JsValue) -> f64 {
    if let Some(n) = v.as_f64() {
        return n;
    }
    if let Some(s) = v.as_string() {
        return mv2r_core::util::parse_js_number(&s).unwrap_or(f64::NAN);
    }
    if v.is_null() {
        return 0.0;
    }
    if let Some(b) = v.as_bool() {
        return if b { 1.0 } else { 0.0 };
    }
    if v.is_undefined() {
        return f64::NAN;
    }
    let s = js_to_string(v);
    mv2r_core::util::parse_js_number(&s).unwrap_or(f64::NAN)
}

/// `String(value)` for arbitrary JS values.
pub fn js_to_string(v: &JsValue) -> String {
    if let Some(s) = v.as_string() {
        return s;
    }
    if v.is_undefined() {
        return "undefined".to_string();
    }
    let string_fn = global_prop("String").dyn_into::<js_sys::Function>().ok();
    if let Some(f) = string_fn {
        if let Some(r) = call_function(&f, &JsValue::UNDEFINED, &[v.clone()]) {
            if let Some(s) = r.as_string() {
                return s;
            }
        }
    }
    String::new()
}

/// `(typeof window.ksu === 'object' && window.ksu) || null`.
pub fn ksu() -> Option<JsValue> {
    let k = global_prop("ksu");
    if k.is_object() {
        Some(k)
    } else {
        None
    }
}

pub fn ksu_has(name: &str) -> bool {
    ksu().map(|k| has_method(&k, name)).unwrap_or(false)
}

pub fn ksu_call(name: &str, args: &[JsValue]) -> Option<JsValue> {
    let k = ksu()?;
    call_method(&k, name, args)
}

/// `showToast(msg, kind?)` when the page provides it.
pub fn show_toast(msg: &str, kind: Option<&str>) {
    let f = global_prop("showToast");
    let Ok(f) = f.dyn_into::<js_sys::Function>() else {
        return;
    };
    match kind {
        Some(kind) => {
            call_function(&f, &JsValue::UNDEFINED, &[msg.into(), kind.into()]);
        }
        None => {
            call_function(&f, &JsValue::UNDEFINED, &[msg.into()]);
        }
    }
}

/// `execShell(cmd, cb)` from main.js, invoking `cb(stdout, stderr, errno)` once.
/// Falls back to main.js's own "window.ksu not available" reply when the
/// helper is not on the page (standalone demo).
pub fn exec_shell(cmd: &str, cb: impl FnOnce(JsValue, JsValue, JsValue) + 'static) {
    let f = global_prop("execShell");
    let Ok(f) = f.dyn_into::<js_sys::Function>() else {
        cb(
            JsValue::from_str("ERROR"),
            JsValue::from_str(""),
            JsValue::from_f64(1.0),
        );
        return;
    };
    let js_cb = Closure::once_into_js(move |out: JsValue, err: JsValue, errno: JsValue| {
        cb(out, err, errno)
    });
    let _ = f.call2(&JsValue::UNDEFINED, &JsValue::from_str(cmd), &js_cb);
}

/// `execShellAsync("cat " + shQuote(path) + " 2>/dev/null")` resolved to a string.
pub fn read_text_file(path: &str, cb: impl FnOnce(String) + 'static) {
    let cmd = format!("cat {} 2>/dev/null", crate::paths::sh_quote(path));
    exec_shell(&cmd, move |out, _err, _errno| {
        let text = if out.is_truthy() {
            js_to_string(&out)
        } else {
            String::new()
        };
        cb(mv2r_core::util::js_trim(&text).to_string());
    });
}

/// `writeFileB64(path, content, (out, err, errno) => ...)`: calls
/// `cb(errno == 0)` once the write finished (`!n` in settingsio's `write`).
pub fn write_file_b64(path: &str, content: &str, cb: impl FnOnce(bool) + 'static) {
    let f = global_prop("writeFileB64");
    let Ok(f) = f.dyn_into::<js_sys::Function>() else {
        cb(false);
        return;
    };
    let js_cb = Closure::once_into_js(move |_out: JsValue, _err: JsValue, errno: JsValue| {
        cb(!errno.is_truthy())
    });
    let _ = f.call3(
        &JsValue::UNDEFINED,
        &JsValue::from_str(path),
        &JsValue::from_str(content),
        &js_cb,
    );
}

/// Attach `then(onFulfilled, onRejected)` to a promise-like JS value.
/// Returns false when the value has no callable `then`.
pub fn promise_then(
    promise: &JsValue,
    on_ok: impl FnOnce(JsValue) + 'static,
    on_err: impl FnOnce(JsValue) + 'static,
) -> bool {
    let Some(then) = get_prop(promise, "then")
        .dyn_into::<js_sys::Function>()
        .ok()
    else {
        return false;
    };
    let ok = Closure::once_into_js(move |v: JsValue| on_ok(v));
    let err = Closure::once_into_js(move |v: JsValue| on_err(v));
    let args = js_sys::Array::of2(&ok, &err);
    then.apply(promise, &args).is_ok()
}

/// `new Date().toISOString()`.
pub fn now_iso_string() -> String {
    let ctor = global_prop("Date");
    let Ok(ctor) = ctor.dyn_into::<js_sys::Function>() else {
        return String::new();
    };
    let args = js_sys::Array::new();
    let Ok(date) = js_sys::Reflect::construct(&ctor, &args) else {
        return String::new();
    };
    call_method(&date, "toISOString", &[])
        .and_then(|v| v.as_string())
        .unwrap_or_default()
}

pub fn store_get(key: &str) -> Option<String> {
    let storage = window()?.local_storage().ok().flatten()?;
    storage.get_item(key).ok().flatten()
}

pub fn store_set(key: &str, value: &str) {
    if let Some(storage) = window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = storage.set_item(key, value);
    }
}

pub fn store_remove(key: &str) {
    if let Some(storage) = window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = storage.remove_item(key);
    }
}

/// `new Date().toString()` (no argument: `new Date(undefined)` would be Invalid Date).
pub fn now_date_to_string() -> String {
    let ctor = global_prop("Date");
    let Ok(ctor) = ctor.dyn_into::<js_sys::Function>() else {
        return String::new();
    };
    let args = js_sys::Array::new();
    let Ok(date) = js_sys::Reflect::construct(&ctor, &args) else {
        return String::new();
    };
    call_method(&date, "toString", &[])
        .and_then(|v| v.as_string())
        .unwrap_or_default()
}

/// `new Date(value).toString()`.
pub fn date_to_string(value: &JsValue) -> String {
    let ctor = global_prop("Date");
    let Ok(ctor) = ctor.dyn_into::<js_sys::Function>() else {
        return String::new();
    };
    let args = js_sys::Array::of1(value);
    let Ok(date) = js_sys::Reflect::construct(&ctor, &args) else {
        return String::new();
    };
    call_method(&date, "toString", &[])
        .and_then(|v| v.as_string())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Generic DOM helpers for the U9 module glue
// ---------------------------------------------------------------------------

pub fn create(tag: &str) -> Option<Element> {
    document()?.create_element(tag).ok()
}

pub fn append(parent: &Element, child: &Element) {
    let _ = parent.append_child(child);
}

pub fn remove(el: &Element) {
    if let Some(parent) = el.parent_node() {
        let _ = parent.remove_child(el);
    }
}

pub fn set_attr(el: &Element, name: &str, value: &str) {
    let _ = el.set_attribute(name, value);
}

pub fn remove_attr(el: &Element, name: &str) {
    let _ = el.remove_attribute(name);
}

/// Sets an arbitrary JS property (`el.disabled = true`, `el.checked = ...`).
pub fn set_prop(target: &JsValue, key: &str, value: JsValue) {
    let _ = js_sys::Reflect::set(target, &JsValue::from_str(key), &value);
}

pub fn set_bool_prop(target: &JsValue, key: &str, value: bool) {
    set_prop(target, key, JsValue::from_bool(value));
}

pub fn bool_prop(target: &JsValue, key: &str) -> bool {
    get_prop(target, key).is_truthy()
}

pub fn string_prop(target: &JsValue, key: &str) -> String {
    let v = get_prop(target, key);
    if v.is_undefined() || v.is_null() {
        String::new()
    } else {
        js_to_string(&v)
    }
}

pub fn get_value(el: &Element) -> String {
    string_prop(el, "value")
}

pub fn set_value(el: &Element, value: &str) {
    set_prop(el, "value", JsValue::from_str(value));
}

pub fn get_checked(el: &Element) -> bool {
    bool_prop(el, "checked")
}

pub fn set_checked(el: &Element, checked: bool) {
    set_bool_prop(el, "checked", checked);
}

pub fn set_inner_html(el: &Element, html: &str) {
    el.set_inner_html(html);
}

pub fn set_class(el: &Element, class: &str) {
    set_attr(el, "class", class);
}

pub fn toggle_class(el: &Element, class: &str, on: bool) {
    let cl = el.class_list();
    if on {
        let _ = cl.add_1(class);
    } else {
        let _ = cl.remove_1(class);
    }
}

pub fn has_class(el: &Element, class: &str) -> bool {
    el.class_list().contains(class)
}

pub fn set_style(el: &Element, prop: &str, value: &str) {
    if let Some(h) = el.dyn_ref::<HtmlElement>() {
        let _ = h.style().set_property(prop, value);
    }
}

pub fn focus(el: &Element) {
    if let Some(h) = el.dyn_ref::<HtmlElement>() {
        let _ = h.focus();
    }
}

pub fn select(el: &Element) {
    let _ = call_method(el, "select", &[]);
}

pub fn on_event(el: &Element, event: &str, handler: impl FnMut(Event) + 'static) {
    let target: &EventTarget = el.unchecked_ref();
    add_listener(target, event, handler);
}

pub fn doc_query_all(selector: &str) -> Vec<Element> {
    let Some(doc) = document() else {
        return Vec::new();
    };
    let Ok(list) = doc.query_selector_all(selector) else {
        return Vec::new();
    };
    (0..list.length())
        .filter_map(|i| list.item(i))
        .filter_map(|n| n.dyn_into::<Element>().ok())
        .collect()
}

/// `el.querySelectorAll(selector)` as a Vec of Elements.
pub fn query_all(el: &Element, selector: &str) -> Vec<Element> {
    let Ok(list) = el.query_selector_all(selector) else {
        return Vec::new();
    };
    (0..list.length())
        .filter_map(|i| list.item(i))
        .filter_map(|n| n.dyn_into::<Element>().ok())
        .collect()
}

/// `el.querySelector(selector)`.
pub fn query_one(el: &Element, selector: &str) -> Option<Element> {
    el.query_selector(selector).ok().flatten()
}

/// `el.classList.contains('active')` style check for optional elements.
pub fn el_has_class(id: &str, class: &str) -> bool {
    el(id).map(|e| has_class(&e, class)).unwrap_or(false)
}

/// Reads a lexical `let`/`const` from a still-JS classic script through the
/// fixed indirect-eval bridge (never interpolates untrusted text).
pub fn lexical_string(expr: &'static str) -> Option<String> {
    // Allow an arbitrary expression only from call sites with a static string;
    // the helper itself never receives user input.
    let v = js_sys::eval(expr).ok()?;
    if v.is_undefined() || v.is_null() {
        None
    } else {
        Some(js_to_string(&v))
    }
}

/// Fixed-expression JSON lexical read (`JSON.stringify(<name>)`).
pub fn lexical_json(expr: &'static str) -> Option<serde_json::Value> {
    let s = lexical_string(expr)?;
    if s.is_empty() {
        return None;
    }
    serde_json::from_str(&s).ok()
}
