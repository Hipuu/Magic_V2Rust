//! `remotewebui.js`: "Expose WebUI" box of the App settings tab (APK only:
//! `window.ksu.remoteWebGet` / `remoteWebApply`). Displays the listener state,
//! toggles it, and edits user / password / bind address / port through a
//! dialog. Pure state / body / text helpers are host-tested; the wasm glue
//! drives the DOM and the callback-name bridge.

use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq)]
pub struct RwState {
    pub has_password: bool,
    pub user: String,
    pub bind: String,
    pub port: Value,
    pub enabled: bool,
}

impl Default for RwState {
    fn default() -> Self {
        RwState {
            has_password: false,
            user: String::new(),
            bind: "0.0.0.0,::".to_string(),
            port: json!(8080),
            enabled: false,
        }
    }
}

fn truthy(v: Option<&Value>) -> bool {
    mv2r_core::util::truthy(v)
}

fn truthy_string(v: Option<&Value>, fallback: &str) -> String {
    match v {
        Some(v) if truthy(Some(v)) => mv2r_core::util::js_to_string(v),
        _ => fallback.to_string(),
    }
}

/// `paint(r)` state computation.
pub fn paint_state(r: &Value) -> RwState {
    let port = if truthy(r.get("port")) {
        r.get("port").cloned().unwrap_or_else(|| json!(8080))
    } else if truthy(r.get("defaultPort")) {
        r.get("defaultPort").cloned().unwrap_or_else(|| json!(8080))
    } else {
        json!(8080)
    };
    RwState {
        has_password: truthy(r.get("hasPassword")),
        user: truthy_string(r.get("user"), ""),
        bind: truthy_string(r.get("bind"), "0.0.0.0,::"),
        port,
        enabled: truthy(r.get("enabled")),
    }
}

/// `rw-summary`: `bind:port` plus ` - user` when a user is set.
pub fn summary_text(state: &RwState) -> String {
    let mut s = format!(
        "{}:{}",
        state.bind,
        mv2r_core::util::js_to_string(&state.port)
    );
    if !state.user.is_empty() {
        s.push_str(" - ");
        s.push_str(&state.user);
    }
    s
}

/// `tr(key, fallback)` semantics: localized when the table has a non-empty
/// translation different from the key, else the fallback.
pub fn tr_fallback(lang: &str, key: &str, fallback: &str) -> String {
    let v = crate::i18n::lookup(lang, key);
    if !v.is_empty() && v != key {
        v
    } else {
        fallback.to_string()
    }
}

/// `rw-status` text.
pub fn status_text(r: &Value, state: &RwState, lang: &str) -> String {
    if !state.enabled {
        return String::new();
    }
    let bind_port = format!(
        "{}:{}",
        state.bind,
        mv2r_core::util::js_to_string(&state.port)
    );
    if truthy(r.get("listening")) {
        format!(
            "{} {bind_port}",
            tr_fallback(lang, "remote_status_up", "Listening")
        )
    } else {
        let mut s = tr_fallback(lang, "remote_status_down", "Not listening");
        if truthy(r.get("log")) {
            s.push_str(" - ");
            s.push_str(&mv2r_core::util::js_to_string(
                r.get("log").unwrap_or(&Value::Null),
            ));
        }
        s
    }
}

/// `parseInt(portInput, 10) || 0`.
pub fn parse_port_10(input: &str) -> i64 {
    match mv2r_core::util::parse_int_str_radix(input, 10) {
        Some(v) if v.is_finite() && v != 0.0 => v as i64,
        _ => 0,
    }
}

/// Body sent by the toggle handler.
pub fn toggle_body(state: &RwState, on: bool) -> Value {
    json!({
        "enabled": on,
        "user": state.user,
        "bind": state.bind,
        "port": state.port,
    })
}

/// Body sent by the dialog's OK button.
pub fn dialog_body(
    enable: bool,
    bind: &str,
    port_input: &str,
    user: &str,
    password: &str,
) -> Value {
    json!({
        "enabled": enable,
        "bind": bind,
        "port": parse_port_10(port_input),
        "user": user,
        "password": password,
    })
}

/// Dialog validation: a first-time login needs a password.
pub fn dialog_error(has_password: bool, password: &str) -> Option<&'static str> {
    if !has_password && password.is_empty() {
        Some("remote_need_login")
    } else {
        None
    }
}

/// `r.error || 'error'` for a failed apply response.
pub fn apply_error_text(r: &Value) -> String {
    truthy_string(r.get("error"), "error")
}

// ---------------------------------------------------------------------------
// wasm32 DOM / bridge glue
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
pub mod web {
    use super::*;
    use crate::dom;
    use crate::i18n;
    use crate::js_async;
    use std::sync::Mutex;
    use wasm_bindgen::prelude::*;
    use wasm_bindgen::JsCast;

    static STATE: Mutex<Option<RwState>> = Mutex::new(None);
    static PENDING_ENABLE: Mutex<bool> = Mutex::new(false);

    fn state() -> RwState {
        STATE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_default()
    }

    fn set_state(st: RwState) {
        *STATE.lock().unwrap_or_else(|e| e.into_inner()) = Some(st);
    }

    fn pending() -> bool {
        *PENDING_ENABLE.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_pending(v: bool) {
        *PENDING_ENABLE.lock().unwrap_or_else(|e| e.into_inner()) = v;
    }

    fn set_text_by_id(id: &str, text: &str) {
        if let Some(el) = dom::el(id) {
            dom::set_text(&el, text);
        }
    }

    fn set_checked_by_id(id: &str, v: bool) {
        if let Some(el) = dom::el(id) {
            dom::set_checked(&el, v);
        }
    }

    fn checked_by_id(id: &str) -> bool {
        dom::el(id).map(|e| dom::get_checked(&e)).unwrap_or(false)
    }

    fn set_disabled_by_id(id: &str, v: bool) {
        if let Some(el) = dom::el(id) {
            dom::set_bool_prop(&el, "disabled", v);
        }
    }

    fn value_by_id(id: &str) -> String {
        dom::el(id).map(|e| dom::get_value(&e)).unwrap_or_default()
    }

    fn rw_call(fn_name: &str, arg: Option<JsValue>) -> js_sys::Promise {
        js_sys::Promise::new(&mut |resolve, _reject| {
            let Some(k) = dom::ksu() else {
                let _ = resolve.call1(&JsValue::UNDEFINED, &dom::json_to_js(&json!({})));
                return;
            };
            let now = js_sys::Date::now() as i64;
            let id = format!(
                "cb_rw_{now}_{}",
                (js_sys::Math::random() * 90000.0 + 10000.0) as u64
            );
            let resolve2 = resolve.clone();
            let id2 = id.clone();
            let cb = wasm_bindgen::closure::Closure::once_into_js(move |json: JsValue| {
                let g = dom::global();
                let win: JsValue = js_sys::Reflect::get(&g, &JsValue::from_str("window"))
                    .ok()
                    .filter(|w| w.is_object())
                    .unwrap_or(g.into());
                let _ = js_sys::Reflect::delete_property(
                    win.unchecked_ref::<js_sys::Object>(),
                    &JsValue::from_str(&id2),
                );
                let mut r = json!({});
                if let Some(s) = json.as_string() {
                    if let Ok(v) = serde_json::from_str::<Value>(&s) {
                        r = v;
                    }
                }
                let _ = resolve2.call1(&JsValue::UNDEFINED, &dom::json_to_js(&r));
            });
            dom::set_prop(&dom::global(), &id, cb);
            match &arg {
                None => {
                    let _ = dom::call_method(&k, fn_name, &[JsValue::from_str(&id)]);
                }
                Some(a) => {
                    let _ = dom::call_method(&k, fn_name, &[a.clone(), JsValue::from_str(&id)]);
                }
            }
        })
    }

    async fn rw_call_value(fn_name: &str, arg: Option<JsValue>) -> Value {
        match js_async::JsFuture::new(rw_call(fn_name, arg)).await {
            Ok(v) => dom::js_to_json(&v).unwrap_or_else(|| json!({})),
            Err(_) => json!({}),
        }
    }

    fn paint(r: &Value) {
        let st = paint_state(r);
        set_state(st.clone());
        set_checked_by_id("rw-enabled", st.enabled);
        set_text_by_id("rw-summary", &summary_text(&st));
        let status = status_text(r, &st, &i18n::effective_lang());
        set_text_by_id("rw-status", &status);
    }

    async fn load_async() {
        let r = rw_call_value("remoteWebGet", None).await;
        paint(&r);
    }

    fn reload() {
        js_async::spawn(load_async());
        js_async::spawn(async {
            js_async::sleep(2500).await;
            load_async().await;
        });
        js_async::spawn(async {
            js_async::sleep(6000).await;
            load_async().await;
        });
    }

    async fn apply(body: Value) -> Value {
        let json_text = mv2r_core::util::to_js_json(&body);
        rw_call_value("remoteWebApply", Some(JsValue::from_str(&json_text))).await
    }

    fn open_dialog(enable_after: bool) {
        set_pending(enable_after);
        let st = state();
        if let Some(el) = dom::el("rw-user") {
            dom::set_value(&el, &st.user);
        }
        if let Some(el) = dom::el("rw-pass") {
            dom::set_value(&el, "");
        }
        if let Some(el) = dom::el("rw-bind") {
            dom::set_value(&el, &st.bind);
        }
        if let Some(el) = dom::el("rw-port") {
            dom::set_value(&el, &mv2r_core::util::js_to_string(&st.port));
        }
        set_text_by_id("rw-msg", "");
        if let Some(m) = dom::el("remote-web-modal") {
            dom::set_display(&m, "block");
        }
        let focus_id = if st.has_password {
            "rw-pass"
        } else {
            "rw-user"
        };
        if let Some(el) = dom::el(focus_id) {
            dom::focus(&el);
        }
    }

    fn close_dialog() {
        if let Some(m) = dom::el("remote-web-modal") {
            dom::set_display(&m, "none");
        }
    }

    fn init_impl() {
        if dom::el("remote-web-box").is_none() {
            return;
        }
        if let Some(b) = dom::el("remote-web-box") {
            dom::set_display(&b, "");
        }
        js_async::spawn(load_async());

        if let Some(enabled_el) = dom::el("rw-enabled") {
            dom::on_event(&enabled_el, "change", move |_| {
                let on = checked_by_id("rw-enabled");
                let st = state();
                if on && !st.has_password {
                    set_checked_by_id("rw-enabled", false);
                    open_dialog(true);
                    return;
                }
                set_disabled_by_id("rw-enabled", true);
                let body = toggle_body(&st, on);
                js_async::spawn(async move {
                    let r = apply(body).await;
                    set_disabled_by_id("rw-enabled", false);
                    if !truthy(r.get("ok")) {
                        set_checked_by_id("rw-enabled", !on);
                        set_text_by_id("rw-status", &apply_error_text(&r));
                        return;
                    }
                    let mut now = state();
                    now.enabled = on;
                    set_state(now);
                    reload();
                });
            });
        }
        if let Some(cfg) = dom::el("rw-config") {
            dom::on_event(&cfg, "click", move |_| {
                open_dialog(false);
            });
        }
        if let Some(cancel) = dom::el("rw-cancel") {
            dom::on_event(&cancel, "click", move |_| {
                set_pending(false);
                close_dialog();
            });
        }
        if let Some(ok) = dom::el("rw-ok") {
            dom::on_event(&ok, "click", move |_| {
                let st = state();
                let enable = pending() || st.enabled;
                let body = dialog_body(
                    enable,
                    &value_by_id("rw-bind"),
                    &value_by_id("rw-port"),
                    &value_by_id("rw-user"),
                    &value_by_id("rw-pass"),
                );
                let password = value_by_id("rw-pass");
                if let Some(key) = dialog_error(st.has_password, &password) {
                    let msg = tr_fallback(
                        &i18n::effective_lang(),
                        key,
                        "A user name and a password are required.",
                    );
                    set_text_by_id("rw-msg", &msg);
                    return;
                }
                set_disabled_by_id("rw-ok", true);
                js_async::spawn(async move {
                    let r = apply(body).await;
                    set_disabled_by_id("rw-ok", false);
                    if !truthy(r.get("ok")) {
                        set_text_by_id("rw-msg", &apply_error_text(&r));
                        return;
                    }
                    set_pending(false);
                    close_dialog();
                    reload();
                });
            });
        }
    }

    pub fn init() {
        let Some(k) = dom::ksu() else { return };
        if !dom::has_method(&k, "remoteWebGet") {
            return;
        }
        let loading = dom::document()
            .map(|d| d.ready_state() == "loading")
            .unwrap_or(false);
        if loading {
            if let Some(doc) = dom::document() {
                let target: &web_sys::EventTarget = doc.unchecked_ref();
                dom::add_listener(target, "DOMContentLoaded", |_| init_impl());
            }
        } else {
            init_impl();
        }
    }
}

/// Bootstrap hook (the original IIFE ran at script load).
pub fn init() {
    #[cfg(target_arch = "wasm32")]
    web::init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paint_state_defaults_and_values() {
        let st = paint_state(&json!({}));
        assert_eq!(st, RwState::default());
        let st = paint_state(&json!({
            "hasPassword": 1, "user": "admin", "bind": "", "port": 0, "defaultPort": 9090, "enabled": true
        }));
        assert!(st.has_password);
        assert_eq!(st.user, "admin");
        assert_eq!(st.bind, "0.0.0.0,::"); // empty string is falsy
        assert_eq!(st.port, json!(9090));
        assert!(st.enabled);
        let st2 = paint_state(&json!({"port": 8181, "user": ""}));
        assert_eq!(st2.port, json!(8181));
        assert_eq!(st2.user, "");
    }

    #[test]
    fn summary_and_status_texts() {
        let mut st = paint_state(&json!({"bind": "127.0.0.1", "port": 8080, "user": "u"}));
        assert_eq!(summary_text(&st), "127.0.0.1:8080 - u");
        assert_eq!(status_text(&json!({}), &st, "en"), "");
        st.enabled = true;
        assert_eq!(
            status_text(&json!({"listening": true}), &st, "en"),
            "Listening 127.0.0.1:8080"
        );
        assert_eq!(
            status_text(
                &json!({"listening": false, "log": "bind failed"}),
                &st,
                "en"
            ),
            "Not listening - bind failed"
        );
        assert_eq!(
            status_text(&json!({"listening": false}), &st, "en"),
            "Not listening"
        );
        let vi_up = crate::i18n::lookup("vi", "remote_status_up");
        assert_eq!(
            status_text(&json!({"listening": true}), &st, "vi"),
            format!("{vi_up} 127.0.0.1:8080")
        );
        assert_eq!(tr_fallback("en", "no_such_key", "fb"), "fb");
        assert_eq!(
            tr_fallback("en", "remote_need_login", "fb"),
            crate::i18n::lookup("en", "remote_need_login")
        );
    }

    #[test]
    fn bodies_and_errors() {
        assert_eq!(parse_port_10("8080"), 8080);
        assert_eq!(parse_port_10(" 0081x"), 81);
        assert_eq!(parse_port_10("abc"), 0);
        assert_eq!(parse_port_10("0"), 0);
        assert_eq!(parse_port_10(""), 0);
        let st = RwState::default();
        assert_eq!(
            toggle_body(&st, true),
            json!({"enabled": true, "user": "", "bind": "0.0.0.0,::", "port": 8080})
        );
        assert_eq!(
            dialog_body(true, "0.0.0.0", "9090", "admin", "secret"),
            json!({"enabled": true, "bind": "0.0.0.0", "port": 9090, "user": "admin", "password": "secret"})
        );
        assert_eq!(
            dialog_body(false, "b", "bad", "u", ""),
            json!({"enabled": false, "bind": "b", "port": 0, "user": "u", "password": ""})
        );
        assert_eq!(dialog_error(false, ""), Some("remote_need_login"));
        assert_eq!(dialog_error(false, "x"), None);
        assert_eq!(dialog_error(true, ""), None);
        assert_eq!(
            apply_error_text(&json!({"ok": false, "error": "bad port"})),
            "bad port"
        );
        assert_eq!(apply_error_text(&json!({"ok": false})), "error");
    }
}
