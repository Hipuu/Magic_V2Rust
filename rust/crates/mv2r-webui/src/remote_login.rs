//! `remote-login.js` + `login.html`: login page of the remote WebUI.
//!
//! The page posts the credentials to `POST /api/login` (JSON); the session is
//! an HttpOnly cookie and the script only stores the CSRF token for the main
//! page. Labels are English / Vietnamese. Pure label, validation and response
//! helpers are host-tested; the wasm glue (`mod web`) wires the DOM, the XHR
//! and the redirect. `webuiInit` calls [`init`], which is a no-op on pages
//! without the login elements (`#go`, `#user`, `#pass`).

use serde_json::{json, Value};

pub const EN: LoginLabels = LoginLabels {
    sub: "Sign in to the control board",
    user: "User name",
    pass: "Password",
    go: "Sign in",
    remember: "Remember user name and password",
    empty: "Enter the user name and the password.",
    net: "Cannot reach the server.",
};

pub const VI: LoginLabels = LoginLabels {
    sub: "Đăng nhập vào bảng điều khiển",
    user: "Tên đăng nhập",
    pass: "Mật khẩu",
    go: "Đăng nhập",
    remember: "Nhớ tài khoản và mật khẩu",
    empty: "Nhập tên đăng nhập và mật khẩu.",
    net: "Không kết nối được tới máy chủ.",
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginLabels {
    pub sub: &'static str,
    pub user: &'static str,
    pub pass: &'static str,
    pub go: &'static str,
    pub remember: &'static str,
    pub empty: &'static str,
    pub net: &'static str,
}

/// `localStorage.setItem('mv_login', JSON.stringify({ u: u, p: p }))`.
pub const LOGIN_STORAGE_KEY: &str = "mv_login";

/// Parses `localStorage.getItem('mv_login')` JSON: `{ u, p }` when the saved
/// object is truthy, else None.
pub fn saved_login_from_json(raw: &str) -> Option<(String, String)> {
    let v: Value = serde_json::from_str(raw).ok()?;
    if !mv2r_core::util::truthy(Some(&v)) {
        return None;
    }
    let u = v
        .get("u")
        .map(mv2r_core::util::js_to_string)
        .unwrap_or_default();
    let p = v
        .get("p")
        .map(mv2r_core::util::js_to_string)
        .unwrap_or_default();
    Some((u, p))
}

/// `JSON.stringify({ u: u, p: p })` for the stored credentials.
pub fn saved_login_json(user: &str, pass: &str) -> String {
    mv2r_core::util::to_js_json(&json!({ "u": user, "p": pass }))
}

/// `/^vi/i.test(navigator.language || '') ? 'vi' : 'en'`.
pub fn detect_login_lang(nav_language: &str) -> &'static str {
    if nav_language.to_lowercase().starts_with("vi") {
        "vi"
    } else {
        "en"
    }
}

pub fn labels(lang: &str) -> LoginLabels {
    if lang == "vi" {
        VI
    } else {
        EN
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginOutcome {
    Success { csrf: Option<Value> },
    Failure { message: String },
}

/// Validates the form: both fields non-empty after `user` is trimmed.
pub fn validate_credentials(user_input: &str, pass: &str) -> Option<(String, String)> {
    let u = mv2r_core::util::js_trim(user_input).to_string();
    if u.is_empty() || pass.is_empty() {
        None
    } else {
        Some((u, pass.to_string()))
    }
}

pub fn login_body(user: &str, pass: &str) -> Value {
    json!({ "user": user, "password": pass })
}

/// `submit()`'s onload handler: success redirects and stores `r.csrf`;
/// failure clears the password and shows `r.error || 'HTTP ' + status`.
pub fn login_outcome(status: u16, response_text: &str) -> LoginOutcome {
    let r: Value = serde_json::from_str(response_text).unwrap_or_else(|_| json!({}));
    if status == 200 && mv2r_core::util::truthy(r.get("ok")) {
        return LoginOutcome::Success {
            csrf: r.get("csrf").cloned(),
        };
    }
    let error = r.get("error").filter(|v| mv2r_core::util::truthy(Some(v)));
    let message = match error {
        Some(v) => mv2r_core::util::js_to_string(v),
        None => format!("HTTP {status}"),
    };
    LoginOutcome::Failure { message }
}

// ---------------------------------------------------------------------------
// wasm32 DOM / XHR glue
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
pub mod web {
    use super::*;
    use crate::dom;
    use crate::i18n;
    use crate::js_async;
    use wasm_bindgen::prelude::*;
    use wasm_bindgen::JsCast;

    fn set_text_by_id(id: &str, text: &str) {
        if let Some(el) = dom::el(id) {
            dom::set_text(&el, text);
        }
    }

    fn navigator_language() -> String {
        let g = dom::global();
        let nav = dom::get_prop(&g, "navigator");
        if !nav.is_object() {
            return String::new();
        }
        let lang = dom::get_prop(&nav, "language");
        if lang.is_string() {
            lang.as_string().unwrap_or_default()
        } else {
            String::new()
        }
    }

    fn storage_set(key: &str, value: &str) {
        let g = dom::global();
        let storage = dom::get_prop(&g, "sessionStorage");
        if storage.is_object() && dom::has_method(&storage, "setItem") {
            let _ = dom::call_method(
                &storage,
                "setItem",
                &[JsValue::from_str(key), JsValue::from_str(value)],
            );
        }
    }

    fn location_replace(url: &str) {
        let g = dom::global();
        let loc = dom::get_prop(&g, "location");
        if loc.is_object() {
            let _ = dom::call_method(&loc, "replace", &[JsValue::from_str(url)]);
        }
    }

    fn local_storage_get(key: &str) -> Option<String> {
        let ls = dom::global_prop("localStorage");
        if !ls.is_object() {
            return None;
        }
        dom::call_method(&ls, "getItem", &[JsValue::from_str(key)]).and_then(|v| v.as_string())
    }

    fn local_storage_set(key: &str, value: &str) {
        let ls = dom::global_prop("localStorage");
        if ls.is_object() {
            let _ = dom::call_method(
                &ls,
                "setItem",
                &[JsValue::from_str(key), JsValue::from_str(value)],
            );
        }
    }

    fn local_storage_remove(key: &str) {
        let ls = dom::global_prop("localStorage");
        if ls.is_object() {
            let _ = dom::call_method(&ls, "removeItem", &[JsValue::from_str(key)]);
        }
    }

    fn remember_checked() -> bool {
        dom::el("remember")
            .map(|e| dom::get_checked(&e))
            .unwrap_or(false)
    }

    async fn post_login(body: &str) -> Result<(u16, String), ()> {
        let promise = js_sys::Promise::new(&mut |resolve, reject| {
            let Ok(xhr) = web_sys::XmlHttpRequest::new() else {
                let _ = reject.call1(&JsValue::UNDEFINED, &JsValue::from_str("no xhr"));
                return;
            };
            let _ = xhr.open("POST", "/api/login");
            let _ = xhr.set_request_header("Content-Type", "application/json");
            let resolve2 = resolve.clone();
            let xhr_ok = xhr.clone();
            let onload = wasm_bindgen::closure::Closure::once_into_js(move || {
                let status = xhr_ok.status().unwrap_or(0);
                let text = xhr_ok.response_text().ok().flatten().unwrap_or_default();
                let arr = js_sys::Array::of2(
                    &JsValue::from_f64(status as f64),
                    &JsValue::from_str(&text),
                );
                let _ = resolve2.call1(&JsValue::UNDEFINED, &arr);
            });
            xhr.set_onload(Some(onload.unchecked_ref()));
            let reject2 = reject.clone();
            let onerror = wasm_bindgen::closure::Closure::once_into_js(move || {
                let _ = reject2.call1(&JsValue::UNDEFINED, &JsValue::from_str("network"));
            });
            xhr.set_onerror(Some(onerror.unchecked_ref()));
            let _ = xhr.send_with_opt_str(Some(body));
        });
        match js_async::JsFuture::new(promise).await {
            Ok(v) => {
                if let Some(arr) = v.dyn_ref::<js_sys::Array>() {
                    let status = arr.get(0).as_f64().unwrap_or(0.0) as u16;
                    let text = arr.get(1).as_string().unwrap_or_default();
                    Ok((status, text))
                } else {
                    Err(())
                }
            }
            Err(_) => Err(()),
        }
    }

    async fn submit_impl(lang: &'static str) {
        let l = labels(lang);
        let user_raw = dom::el("user")
            .map(|e| dom::get_value(&e))
            .unwrap_or_default();
        let pass = dom::el("pass")
            .map(|e| dom::get_value(&e))
            .unwrap_or_default();
        let Some((u, p)) = validate_credentials(&user_raw, &pass) else {
            set_text_by_id("msg", l.empty);
            return;
        };
        if let Some(go) = dom::el("go") {
            dom::set_bool_prop(&go, "disabled", true);
        }
        set_text_by_id("msg", "");
        let body = mv2r_core::util::to_js_json(&login_body(&u, &p));
        match post_login(&body).await {
            Ok((status, text)) => match login_outcome(status, &text) {
                LoginOutcome::Success { csrf } => {
                    let csrf_s = match csrf {
                        Some(Value::String(s)) => s,
                        Some(v) => mv2r_core::util::js_to_string(&v),
                        None => "undefined".to_string(),
                    };
                    storage_set("mv_csrf", &csrf_s);
                    if remember_checked() {
                        local_storage_set(LOGIN_STORAGE_KEY, &saved_login_json(&u, &p));
                    } else {
                        local_storage_remove(LOGIN_STORAGE_KEY);
                    }
                    location_replace("/");
                }
                LoginOutcome::Failure { message } => {
                    if let Some(go) = dom::el("go") {
                        dom::set_bool_prop(&go, "disabled", false);
                    }
                    if let Some(el) = dom::el("pass") {
                        dom::set_value(&el, "");
                    }
                    set_text_by_id("msg", &message);
                }
            },
            Err(_) => {
                if let Some(go) = dom::el("go") {
                    dom::set_bool_prop(&go, "disabled", false);
                }
                set_text_by_id("msg", l.net);
            }
        }
    }

    /// True on `login.html` (the remote login form is the page's only content).
    /// `webuiInit` runs only the login wiring there so the main app bootstrap
    /// (shims, `loadState`, pollers) never starts on the login screen.
    pub(crate) fn is_login_page() -> bool {
        dom::el("go").is_some() && dom::el("user").is_some() && dom::el("pass").is_some()
    }

    pub fn init() {
        if !is_login_page() {
            return;
        }
        let lang = detect_login_lang(&navigator_language());
        let l = labels(lang);
        if let Some(doc) = dom::document() {
            if let Some(root) = doc.document_element() {
                dom::set_attr(&root, "lang", lang);
            }
        }
        set_text_by_id("sub", l.sub);
        set_text_by_id("l-user", l.user);
        set_text_by_id("l-pass", l.pass);
        set_text_by_id("go", l.go);
        set_text_by_id("l-remember", l.remember);

        if let Some(raw) = local_storage_get(LOGIN_STORAGE_KEY) {
            if let Some((u, p)) = saved_login_from_json(&raw) {
                if let Some(el) = dom::el("user") {
                    dom::set_value(&el, &u);
                }
                if let Some(el) = dom::el("pass") {
                    dom::set_value(&el, &p);
                }
                if let Some(el) = dom::el("remember") {
                    dom::set_checked(&el, true);
                }
            }
        }
        if let Some(rem) = dom::el("remember") {
            dom::on_event(&rem, "change", move |_| {
                if !remember_checked() {
                    local_storage_remove(LOGIN_STORAGE_KEY);
                }
            });
        }

        if let Some(go) = dom::el("go") {
            dom::on_event(&go, "click", move |_| {
                js_async::spawn(submit_impl(lang));
            });
        }
        for id in ["user", "pass"] {
            if let Some(el) = dom::el(id) {
                dom::on_event(&el, "keydown", move |e: web_sys::Event| {
                    if dom::string_prop(&e, "key") == "Enter" {
                        js_async::spawn(submit_impl(lang));
                    }
                });
            }
        }
        let _ = i18n::effective_lang;
    }
}

/// Bootstrap hook: initializes the login page when its form is present.
pub fn init() {
    #[cfg(target_arch = "wasm32")]
    web::init();
}

#[allow(dead_code)]
fn _unused(_: &Value) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn languages_and_labels() {
        assert_eq!(detect_login_lang("vi-VN"), "vi");
        assert_eq!(detect_login_lang("VI"), "vi");
        assert_eq!(detect_login_lang("en-US"), "en");
        assert_eq!(detect_login_lang(""), "en");
        assert_eq!(labels("vi"), VI);
        assert_eq!(labels("en"), EN);
        assert_eq!(labels("de"), EN);
        assert_eq!(EN.go, "Sign in");
        assert_eq!(VI.go, "Đăng nhập");
    }

    #[test]
    fn validation_and_body() {
        assert_eq!(
            validate_credentials("  admin ", " secret "),
            Some(("admin".to_string(), " secret ".to_string()))
        );
        assert_eq!(validate_credentials("   ", "x"), None);
        assert_eq!(validate_credentials("admin", ""), None);
        assert_eq!(
            login_body("admin", "pw"),
            json!({"user": "admin", "password": "pw"})
        );
    }

    #[test]
    fn saved_login_round_trip() {
        let s = saved_login_json("admin", "p@ss \"x\"");
        assert_eq!(s, "{\"u\":\"admin\",\"p\":\"p@ss \\\"x\\\"\"}");
        assert_eq!(
            saved_login_from_json(&s),
            Some(("admin".to_string(), "p@ss \"x\"".to_string()))
        );
        assert_eq!(saved_login_from_json("null"), None);
        assert_eq!(saved_login_from_json("not json"), None);
    }

    #[test]
    fn outcome_cases() {
        assert_eq!(
            login_outcome(200, r#"{"ok":true,"csrf":"tok"}"#),
            LoginOutcome::Success {
                csrf: Some(json!("tok"))
            }
        );
        assert_eq!(
            login_outcome(200, r#"{"ok":true}"#),
            LoginOutcome::Success { csrf: None }
        );
        assert_eq!(
            login_outcome(403, r#"{"ok":false,"error":"Wrong password"}"#),
            LoginOutcome::Failure {
                message: "Wrong password".to_string()
            }
        );
        assert_eq!(
            login_outcome(500, "not json"),
            LoginOutcome::Failure {
                message: "HTTP 500".to_string()
            }
        );
        assert_eq!(
            login_outcome(200, r#"{"ok":false}"#),
            LoginOutcome::Failure {
                message: "HTTP 200".to_string()
            }
        );
        assert_eq!(
            login_outcome(401, r#"{"ok":false,"error":""}"#),
            LoginOutcome::Failure {
                message: "HTTP 401".to_string()
            }
        );
    }
}
