//! `updatecheck.js`: "Updates" app-settings section, manual check, update
//! banner + popup with safe Markdown release notes, and the in-app APK install
//! progress handler.
//!
//! Globals exported to the page (same names as the original JS):
//! * `mvApkInstall(json)` — progress from `ApkInstaller` (`window.mvApkInstall`)
//! * `onUpdateInfo()` — host callback after a background check
//! * `mvUpdateResult(json)` — `ksu.checkUpdate('mvUpdateResult')` callback
//!
//! The pure parts (safe URL filter, Markdown renderer, dismissal token,
//! update-result and APK-event state machines) are host-testable and checked
//! against the reference JS via `rust/tools/webui-oracle.mjs`.

use mv2r_core::util::{is_js_whitespace, js_to_string, js_trim, truthy};
use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;
use wasm_bindgen::prelude::*;

pub const DISMISS_KEY: &str = "mv_update_dismissed";
pub const DL_IDS: [&str; 3] = ["app-update-dl", "update-banner-dl", "update-modal-dl"];

// ---------------------------------------------------------------------------
// Pure logic
// ---------------------------------------------------------------------------

/// `parse(text)`: `JSON.parse` that yields `None` instead of throwing.
pub fn parse_json(text: &str) -> Option<Value> {
    serde_json::from_str::<Value>(text).ok()
}

/// `u || ''` for a JSON property (`None` = missing property, i.e. undefined).
pub fn maybe_string(v: Option<&Value>) -> String {
    match v {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    }
}

/// JS string coercion of a property, where a missing property is `undefined`
/// (unlike `null`, which stringifies to `"null"`).
pub fn prop_string(obj: &Value, key: &str) -> String {
    match obj.get(key) {
        Some(v) => js_to_string(v),
        None => "undefined".to_string(),
    }
}

/// `safeUrl(u)`: only absolute `https://` URLs without whitespace or quotes
/// pass (empty string otherwise).
pub fn safe_url(u: &str) -> String {
    let Some(scheme) = u.get(..8) else {
        return String::new();
    };
    if !scheme.eq_ignore_ascii_case("https://") {
        return String::new();
    }
    let rest = &u[8..];
    if rest.is_empty()
        || !rest
            .chars()
            .all(|c| !is_js_whitespace(c) && c != '\'' && c != '"')
    {
        return String::new();
    }
    u.to_string()
}

/// Dismissal token: alpha builds can share a versionCode, so the version
/// string is part of it (`u.versionCode + ':' + u.version`).
pub fn tok(u: &Value) -> String {
    format!(
        "{}:{}",
        prop_string(u, "versionCode"),
        prop_string(u, "version")
    )
}

/// `esc(x)`: HTML-escape `&`, `<`, `>`, `"` (in that order, including existing
/// entities, exactly like the chained `replace` calls in the original).
pub fn esc(x: &str) -> String {
    x.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn re_code() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"`([^`]+)`").expect("valid regex"))
}

fn re_strong() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\*\*([^*]+)\*\*|__([^_]+)__").expect("valid regex"))
}

fn re_link() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"!?\[([^\]]*)\]\([^)]*\)").expect("valid regex"))
}

/// `inline(x)`: escape everything first, then inline Markdown (code, bold,
/// links whose target and leading `!` are dropped; no raw HTML survives).
pub fn inline(x: &str) -> String {
    let escaped = esc(x);
    let code = re_code().replace_all(&escaped, |caps: &regex::Captures| {
        format!("<code>{}</code>", &caps[1])
    });
    let strong = re_strong().replace_all(&code, |caps: &regex::Captures| {
        let content = caps
            .get(1)
            .or_else(|| caps.get(2))
            .map(|m| m.as_str())
            .unwrap_or("");
        format!("<strong>{content}</strong>")
    });
    re_link()
        .replace_all(&strong, |caps: &regex::Captures| caps[1].to_string())
        .into_owned()
}

fn flush_para(html: &mut String, para: &mut Vec<String>) {
    if !para.is_empty() {
        html.push_str("<p>");
        html.push_str(&inline(&para.join(" ")));
        html.push_str("</p>");
        para.clear();
    }
}

fn flush_list(html: &mut String, list: &mut Option<&'static str>) {
    if let Some(tag) = list.take() {
        html.push_str("</");
        html.push_str(tag);
        html.push('>');
    }
}

/// `/^(#{1,6})\s+(.*)$/` -> (hash count, heading text with leading whitespace
/// consumed by the greedy `\s+`, trailing whitespace preserved).
fn parse_heading(ln: &str) -> Option<(usize, &str)> {
    let hashes = ln.bytes().take_while(|&b| b == b'#').count();
    if hashes == 0 || hashes > 6 {
        return None;
    }
    let rest = &ln[hashes..];
    let first = rest.chars().next()?;
    if !is_js_whitespace(first) {
        return None;
    }
    let text = rest.trim_start_matches(is_js_whitespace);
    Some((hashes, text))
}

/// `/^\s*(?:[-*+]|\d+\.)\s+(.*)$/` -> (ordered?, item text).
fn parse_list_item(ln: &str) -> Option<(bool, &str)> {
    let rest = ln.trim_start_matches(is_js_whitespace);
    let first = rest.chars().next()?;
    let ordered = first.is_ascii_digit();
    let after_bullet = if ordered {
        let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        rest[digits..].strip_prefix('.')?
    } else {
        if !matches!(first, '-' | '*' | '+') {
            return None;
        }
        &rest[1..]
    };
    let ws = after_bullet.chars().next()?;
    if !is_js_whitespace(ws) {
        return None;
    }
    let item = after_bullet.trim_start_matches(is_js_whitespace);
    Some((ordered, item))
}

/// Minimal Markdown -> HTML for release notes: paragraphs, `#` headings
/// (rendered one level deeper, capped at `<h4>`), unordered/ordered lists, and
/// `inline()` formatting. Everything is escaped first; no links or images.
pub fn markdown(src: &str) -> String {
    let cleaned = src.replace('\r', "");
    let mut html = String::new();
    let mut para: Vec<String> = Vec::new();
    let mut list: Option<&'static str> = None;

    for ln in cleaned.split('\n') {
        if ln.chars().all(is_js_whitespace) {
            flush_para(&mut html, &mut para);
            flush_list(&mut html, &mut list);
        } else if let Some((hashes, text)) = parse_heading(ln) {
            flush_para(&mut html, &mut para);
            flush_list(&mut html, &mut list);
            let level = (hashes + 1).min(4);
            html.push_str(&format!("<h{level}>"));
            html.push_str(&inline(text));
            html.push_str(&format!("</h{level}>"));
        } else if let Some((ordered, item)) = parse_list_item(ln) {
            flush_para(&mut html, &mut para);
            let tag = if ordered { "ol" } else { "ul" };
            if list != Some(tag) {
                flush_list(&mut html, &mut list);
                html.push('<');
                html.push_str(tag);
                html.push('>');
                list = Some(tag);
            }
            html.push_str("<li>");
            html.push_str(&inline(item));
            html.push_str("</li>");
        } else {
            flush_list(&mut html, &mut list);
            para.push(js_trim(ln).to_string());
        }
    }
    flush_para(&mut html, &mut para);
    flush_list(&mut html, &mut list);
    html
}

/// `info = { current, last }` as kept by updatecheck.js.
#[derive(Debug, Clone)]
pub struct UpdateInfo {
    pub current: Value,
    pub last: Value,
}

impl Default for UpdateInfo {
    fn default() -> Self {
        UpdateInfo {
            current: json!({}),
            last: Value::Null,
        }
    }
}

/// `loadInfo()` from a `getUpdateInfo()` JSON string:
/// `{ current: (o && o.current) || {}, last: (o && o.last) || null }`.
pub fn load_info_from(text: &str) -> UpdateInfo {
    let o = parse_json(text);
    let current = o
        .as_ref()
        .and_then(|o| o.get("current"))
        .filter(|v| truthy(Some(v)))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let last = o
        .as_ref()
        .and_then(|o| o.get("last"))
        .filter(|v| truthy(Some(v)))
        .cloned()
        .unwrap_or(Value::Null);
    UpdateInfo { current, last }
}

/// `newer()`: the last check result when it is a successful check with an
/// available update.
pub fn newer(info: &UpdateInfo) -> Option<Value> {
    let l = &info.last;
    if truthy(Some(l)) && truthy(l.get("ok")) && truthy(l.get("available")) {
        Some(l.clone())
    } else {
        None
    }
}

/// Decision from `maybeShowModal()`: the update to show (and the new
/// `shownFor` token), or `None` when hidden / already dismissed / already
/// shown for this version in this page session.
pub fn modal_decision(
    info: &UpdateInfo,
    dismissed_token: Option<&str>,
    shown_for: &mut Option<String>,
) -> Option<Value> {
    let upd = newer(info)?;
    let token = tok(&upd);
    if dismissed_token == Some(token.as_str()) {
        return None;
    }
    if shown_for.as_deref() == Some(token.as_str()) {
        return None;
    }
    *shown_for = Some(token);
    Some(upd)
}

/// Outcome of a manual check (`window.mvUpdateResult(json)`).
#[derive(Debug, Clone, PartialEq)]
pub struct UpdateOutcome {
    /// `Some(error)` when the result was missing or `ok` was falsy.
    pub failed: Option<String>,
    /// `r.ok && r.available`.
    pub available: bool,
    /// `r.ok && !r.available`: toast "already on the latest version".
    pub uptodate_toast: bool,
}

/// Applies a `checkUpdate` result to `info`; the caller owns the DOM/toasts.
pub fn apply_update_result(info: &mut UpdateInfo, text: &str) -> UpdateOutcome {
    let r = parse_json(text);
    let ok = r
        .as_ref()
        .and_then(|r| r.get("ok"))
        .map(|v| truthy(Some(v)))
        .unwrap_or(false);
    if !ok {
        let error = r
            .as_ref()
            .and_then(|r| r.get("error"))
            .filter(|v| truthy(Some(v)))
            .map(js_to_string)
            .unwrap_or_default();
        return UpdateOutcome {
            failed: Some(error),
            available: false,
            uptodate_toast: false,
        };
    }
    let r = r.expect("ok result is a parsed value");
    info.last = r.clone();
    if let Some(current) = r.get("current") {
        if truthy(Some(current)) {
            info.current = current.clone();
        }
    }
    let available = truthy(r.get("available"));
    UpdateOutcome {
        failed: None,
        available,
        uptodate_toast: !available,
    }
}

/// Structured `mvApkInstall` progress event.
#[derive(Debug, Clone, PartialEq)]
pub enum ApkEvent {
    Downloading { percent: String },
    Verifying,
    Installing,
    Confirm,
    NeedPermission,
    Error { aborted: bool, error: String },
    Done,
}

/// `window.mvApkInstall(json)` state machine (without the i18n/DOM side
/// effects).
pub fn apk_event(text: &str) -> Option<ApkEvent> {
    let r = parse_json(text)?;
    if !truthy(Some(&r)) {
        return None;
    }
    match r.get("state").and_then(Value::as_str) {
        Some("downloading") => {
            let percent = r
                .get("percent")
                .filter(|v| truthy(Some(v)))
                .cloned()
                .unwrap_or_else(|| json!(0));
            Some(ApkEvent::Downloading {
                percent: js_to_string(&percent),
            })
        }
        Some("verifying") => Some(ApkEvent::Verifying),
        Some("installing") => Some(ApkEvent::Installing),
        Some("confirm") => Some(ApkEvent::Confirm),
        Some("need_permission") => Some(ApkEvent::NeedPermission),
        Some("error") => {
            let aborted = r.get("code").and_then(Value::as_str) == Some("aborted");
            let error = r
                .get("error")
                .filter(|v| truthy(Some(v)))
                .map(js_to_string)
                .unwrap_or_default();
            Some(ApkEvent::Error { aborted, error })
        }
        _ => Some(ApkEvent::Done),
    }
}

// ---------------------------------------------------------------------------
// DOM glue (wasm32 only)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
mod web {
    use super::*;
    use crate::dom;
    use crate::i18n::tr;
    use std::sync::Mutex;
    use wasm_bindgen::JsCast;

    struct State {
        info: UpdateInfo,
        checking: bool,
        shown_for: Option<String>,
        installing: bool,
    }

    static STATE: Mutex<State> = Mutex::new(State {
        info: UpdateInfo {
            current: Value::Null, // replaced by load_info() before any render
            last: Value::Null,
        },
        checking: false,
        shown_for: None,
        installing: false,
    });

    fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
        let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }

    fn tr_owned(key: &str, params: &[(&str, String)]) -> String {
        let lang = crate::i18n::effective_lang();
        let owned: Vec<(String, String)> = params
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        crate::i18n::translate_with(&lang, key, &owned)
            .unwrap_or_else(|_| crate::i18n::lookup(&lang, key))
    }

    fn stored_dismiss() -> Option<String> {
        dom::store_get(DISMISS_KEY)
    }

    fn store(key: &str, value: Option<&str>) {
        match value {
            Some(v) => dom::store_set(key, v),
            None => dom::store_remove(key),
        }
    }

    fn load_info() {
        let raw = dom::ksu_call("getUpdateInfo", &[])
            .map(|v| dom::js_to_string(&v))
            .unwrap_or_default();
        let info = load_info_from(&raw);
        with_state(|s| s.info = info);
    }

    fn load_session_info() -> UpdateInfo {
        // Used when the page has no ksu.getUpdateInfo (plain browser/demo).
        with_state(|s| s.info.clone())
    }

    fn open_url(u: Option<&Value>) {
        let raw = maybe_string(u);
        let safe = safe_url(&raw);
        if safe.is_empty() {
            return;
        }
        let _ = dom::ksu_call("openUrl", &[JsValue::from_str(&safe)]);
    }

    fn show_modal(upd: &Value) {
        let Some(ov) = dom::el("update-modal-overlay") else {
            return;
        };
        let version = prop_string(upd, "version");
        let code = prop_string(upd, "versionCode");
        let sub = tr_owned("update_modal_sub", &[("version", version), ("code", code)]);
        if let Some(el) = dom::el("update-modal-sub") {
            dom::set_text(&el, &sub);
        }
        if let Some(box_el) = dom::el("update-modal-notes") {
            let notes = maybe_string(upd.get("notes"));
            if truthy(upd.get("notes")) {
                box_el.set_inner_html(&markdown(&notes));
            } else {
                let empty = esc(&tr("update_notes_none", &[]));
                box_el.set_inner_html(&format!("<p class=\"update-notes-empty\">{empty}</p>"));
            }
            let _ =
                js_sys::Reflect::set(&box_el, &JsValue::from_str("scrollTop"), &JsValue::from(0));
        }
        if let Some(dl) = dom::el("update-modal-dl") {
            let ok = !safe_url(&maybe_string(upd.get("url"))).is_empty();
            dom::set_display(&dl, if ok { "" } else { "none" });
        }
        dom::set_display(&ov, "flex");
    }

    fn hide_modal() {
        if let Some(ov) = dom::el("update-modal-overlay") {
            dom::set_display(&ov, "none");
        }
    }

    fn maybe_show_modal() {
        let info = load_session_info();
        let dismissed = stored_dismiss();
        let decision = with_state(|s| {
            let State {
                info: _, shown_for, ..
            } = s;
            modal_decision(&info, dismissed.as_deref(), shown_for)
        });
        if let Some(upd) = decision {
            show_modal(&upd);
        }
    }

    fn render() {
        let (info, checking) = with_state(|s| (s.info.clone(), s.checking));
        let upd = newer(&info);
        let cur = {
            let name = info.current.get("name");
            if truthy(name) {
                js_to_string(name.unwrap_or(&Value::Null))
            } else {
                String::new()
            }
        };

        if let Some(status) = dom::el("app-update-status") {
            if !checking {
                let text = if let Some(u) = &upd {
                    tr_owned(
                        "update_available",
                        &[
                            ("version", prop_string(u, "version")),
                            ("current", cur.clone()),
                        ],
                    )
                } else if truthy(Some(&info.last)) && truthy(info.last.get("ok")) {
                    tr_owned("update_uptodate", &[("version", cur.clone())])
                } else {
                    tr_owned("update_current", &[("version", cur.clone())])
                };
                dom::set_text(&status, &text);
            }
        }

        if let Some(row) = dom::el("app-update-actions") {
            dom::set_display(&row, if upd.is_some() { "" } else { "none" });
            if let Some(u) = &upd {
                if let Some(el) = dom::el("app-update-new") {
                    dom::set_text(&el, &prop_string(u, "version"));
                }
                if let Some(el) = dom::el("app-update-dl") {
                    let ok = !safe_url(&maybe_string(u.get("url"))).is_empty();
                    dom::set_display(&el, if ok { "" } else { "none" });
                }
                if let Some(el) = dom::el("app-update-changelog") {
                    let ok = !safe_url(&maybe_string(u.get("changelog"))).is_empty();
                    dom::set_display(&el, if ok { "" } else { "none" });
                }
            }
        }

        if let Some(banner) = dom::el("update-banner") {
            let show = match &upd {
                Some(u) => Some(tok(u)) != stored_dismiss(),
                None => false,
            };
            dom::set_display(&banner, if show { "" } else { "none" });
            if show {
                let u = upd.as_ref().expect("show implies update");
                if let Some(el) = dom::el("update-banner-title") {
                    dom::set_text(
                        &el,
                        &tr_owned(
                            "update_banner_title",
                            &[("version", prop_string(u, "version"))],
                        ),
                    );
                }
                if let Some(el) = dom::el("update-banner-sub") {
                    dom::set_text(
                        &el,
                        &tr_owned("update_banner_sub", &[("current", cur.clone())]),
                    );
                }
                if let Some(el) = dom::el("update-banner-dl") {
                    let ok = !safe_url(&maybe_string(u.get("url"))).is_empty();
                    dom::set_display(&el, if ok { "" } else { "none" });
                }
            }
        }
    }

    fn set_busy(label: &str) {
        with_state(|s| s.installing = true);
        for id in DL_IDS {
            let Some(el) = dom::el(id) else {
                continue;
            };
            let _ = js_sys::Reflect::set(&el, &JsValue::from_str("disabled"), &JsValue::TRUE);
            dom::set_text(&el, label);
        }
        if let Some(status) = dom::el("app-update-status") {
            dom::set_text(&status, label);
        }
    }

    fn set_idle() {
        with_state(|s| s.installing = false);
        for id in DL_IDS {
            let Some(el) = dom::el(id) else {
                continue;
            };
            let _ = js_sys::Reflect::set(&el, &JsValue::from_str("disabled"), &JsValue::FALSE);
            if let Some(key) = el.get_attribute("data-i18n") {
                if !key.is_empty() {
                    dom::set_text(&el, &tr(&key, &[]));
                }
            }
        }
        render();
    }

    pub fn apk_install(text: &str) {
        let Some(event) = apk_event(text) else {
            return;
        };
        match event {
            ApkEvent::Downloading { percent } => {
                set_busy(&tr_owned("apk_dl_progress", &[("percent", percent)]));
            }
            ApkEvent::Verifying => set_busy(&tr("apk_verifying", &[])),
            ApkEvent::Installing => set_busy(&tr("apk_installing", &[])),
            ApkEvent::Confirm => {
                set_idle();
                dom::show_toast(&tr("apk_confirm", &[]), None);
            }
            ApkEvent::NeedPermission => {
                set_idle();
                dom::show_toast(&tr("apk_need_perm", &[]), None);
            }
            ApkEvent::Error { aborted, error } => {
                set_idle();
                if aborted {
                    dom::show_toast(&tr("apk_cancelled", &[]), None);
                } else {
                    dom::show_toast(&tr_owned("apk_failed", &[("error", error)]), Some("error"));
                }
            }
            ApkEvent::Done => set_idle(),
        }
    }

    pub fn on_update_info() {
        load_info();
        render();
        maybe_show_modal();
    }

    pub fn update_result(text: &str) {
        if let Some(btn) = dom::el("btn-update-check") {
            let _ = js_sys::Reflect::set(&btn, &JsValue::from_str("disabled"), &JsValue::FALSE);
        }
        with_state(|s| s.checking = false);
        let outcome = with_state(|s| apply_update_result(&mut s.info, text));
        if let Some(err) = outcome.failed {
            let msg = tr_owned("update_failed", &[("error", err)]);
            if let Some(status) = dom::el("app-update-status") {
                dom::set_text(&status, &msg);
            }
            dom::show_toast(&msg, Some("error"));
            return;
        }
        if outcome.available {
            store(DISMISS_KEY, None);
        } else if outcome.uptodate_toast {
            dom::show_toast(&tr("toast_update_uptodate", &[]), None);
        }
        render();
        if outcome.available {
            with_state(|s| s.shown_for = None);
            maybe_show_modal();
        }
    }

    fn download() {
        let (upd, installing) = with_state(|s| (newer(&s.info), s.installing));
        let Some(u) = upd else {
            return;
        };
        if installing {
            return;
        }
        if dom::ksu_has("installUpdate") {
            set_busy(&tr_owned(
                "apk_dl_progress",
                &[("percent", "0".to_string())],
            ));
            let call = dom::ksu_call("installUpdate", &[]);
            if call.is_none() {
                set_idle();
                open_url(u.get("url"));
            }
        } else {
            open_url(u.get("url"));
        }
    }

    fn dismiss() {
        let upd = with_state(|s| newer(&s.info));
        if let Some(u) = upd {
            let t = tok(&u);
            store(DISMISS_KEY, Some(&t));
        }
        hide_modal();
        render();
    }

    fn click(id: &str, handler: impl FnMut() + 'static) {
        if let Some(el) = dom::el(id) {
            let mut handler = Some(handler);
            let target: &web_sys::EventTarget = el.unchecked_ref();
            dom::add_listener(target, "click", move |_| {
                if let Some(h) = handler.as_mut() {
                    h();
                }
            });
        }
    }

    pub fn init() {
        let Some(update_box) = dom::el("update-box") else {
            return;
        };
        dom::set_display(&update_box, "");
        load_info();
        render();
        maybe_show_modal();

        // Rebuild the dynamic texts whenever applyI18n runs (once per page).
        let global = dom::global();
        let apply = dom::get_prop(&global, "applyI18n");
        if apply.is_function() && dom::get_prop(&apply, "__mvUpdate").as_bool() != Some(true) {
            if let Ok(orig) = apply.dyn_into::<js_sys::Function>() {
                let wrapper = Closure::<dyn FnMut(JsValue, js_sys::Array) -> JsValue>::new(
                    move |this: JsValue, args: js_sys::Array| {
                        let result = orig.apply(&this, &args).unwrap_or(JsValue::UNDEFINED);
                        render();
                        result
                    },
                );
                let func: &js_sys::Function = wrapper.as_ref().unchecked_ref();
                let _ =
                    js_sys::Reflect::set(func, &JsValue::from_str("__mvUpdate"), &JsValue::TRUE);
                let _ = js_sys::Reflect::set(&global, &JsValue::from_str("applyI18n"), func);
                wrapper.forget();
            }
        }
        dom::set_timeout0(render);

        // Auto update check switch: host preference, default on if unavailable.
        if let Some(auto) = dom::input_el("app-auto-update") {
            let checked = dom::ksu_call("getAutoUpdateCheck", &[])
                .map(|v| v.is_truthy())
                .unwrap_or(true);
            auto.set_checked(checked);
            let input: web_sys::EventTarget = auto.clone().unchecked_into();
            dom::add_listener(&input, "change", move |_| {
                let _ = dom::ksu_call("setAutoUpdateCheck", &[JsValue::from_bool(auto.checked())]);
            });
        }

        // Manual check button.
        click("btn-update-check", || {
            if let Some(btn) = dom::el("btn-update-check") {
                let _ = js_sys::Reflect::set(&btn, &JsValue::from_str("disabled"), &JsValue::TRUE);
            }
            with_state(|s| s.checking = true);
            if let Some(status) = dom::el("app-update-status") {
                dom::set_text(&status, &tr("update_checking", &[]));
            }
            if dom::ksu_call("checkUpdate", &[JsValue::from_str("mvUpdateResult")]).is_none() {
                update_result("");
            }
        });

        // Actions (settings row + dashboard banner).
        click("app-update-dl", download);
        click("update-modal-dl", || {
            download();
            hide_modal();
        });
        click("update-modal-close", dismiss);
        click("update-modal-x", dismiss);
        click("update-banner-title", || {
            let upd = with_state(|s| newer(&s.info));
            if let Some(u) = upd {
                show_modal(&u);
            }
        });
        click("update-banner-sub", || {
            let upd = with_state(|s| newer(&s.info));
            if let Some(u) = upd {
                show_modal(&u);
            }
        });
        click("update-banner-dl", download);
        click("app-update-changelog", || {
            let upd = with_state(|s| newer(&s.info));
            if let Some(u) = upd {
                open_url(u.get("changelog"));
            }
        });
        click("update-banner-later", || {
            let upd = with_state(|s| newer(&s.info));
            if let Some(u) = upd {
                let t = tok(&u);
                store(DISMISS_KEY, Some(&t));
            }
            render();
        });

        // Back from the background: a daily job may have refreshed the result.
        if let Some(doc) = dom::document() {
            let doc2 = doc.clone();
            dom::add_listener(&doc, "visibilitychange", move |_| {
                if !doc2.hidden() {
                    load_info();
                    render();
                }
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Exported globals (same names as updatecheck.js)
// ---------------------------------------------------------------------------

/// `window.mvApkInstall = function (json) { ... }`
#[wasm_bindgen(js_name = mvApkInstall)]
pub fn mv_apk_install(json: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::apk_install(&crate::dom::js_to_string(&json));
    #[cfg(not(target_arch = "wasm32"))]
    let _ = json;
}

/// `window.onUpdateInfo = function () { ... }`
#[wasm_bindgen(js_name = onUpdateInfo)]
pub fn on_update_info() {
    #[cfg(target_arch = "wasm32")]
    web::on_update_info();
}

/// `window.mvUpdateResult = function (json) { ... }` (installed by init in
/// the JS original; exported from WASM from the start).
#[wasm_bindgen(js_name = mvUpdateResult)]
pub fn mv_update_result(json: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::update_result(&crate::dom::js_to_string(&json));
    #[cfg(not(target_arch = "wasm32"))]
    let _ = json;
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn init() {
    web::init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_url_only_allows_https_without_spaces_or_quotes() {
        assert_eq!(
            safe_url("https://example.com/a.apk"),
            "https://example.com/a.apk"
        );
        assert_eq!(safe_url("HTTPS://EXAMPLE.COM/x"), "HTTPS://EXAMPLE.COM/x");
        assert_eq!(safe_url("http://example.com"), "");
        assert_eq!(safe_url("https://"), "");
        assert_eq!(safe_url("https://a b"), "");
        assert_eq!(safe_url("https://a'b"), "");
        assert_eq!(safe_url("https://a\"b"), "");
        assert_eq!(safe_url(" https://a"), "");
        assert_eq!(safe_url("https://a\nb"), "");
        assert_eq!(safe_url("javascript:alert(1)"), "");
        assert_eq!(safe_url(""), "");
    }

    #[test]
    fn esc_escapes_in_order_so_existing_entities_are_escaped_too() {
        assert_eq!(esc("a&b<c>d\"e"), "a&amp;b&lt;c&gt;d&quot;e");
        assert_eq!(esc("&lt;"), "&amp;lt;");
        assert_eq!(esc("'"), "'");
    }

    #[test]
    fn inline_markdown_formats_and_strips_links() {
        assert_eq!(
            inline("`a < b` and **bold** or __bold2__"),
            "<code>a &lt; b</code> and <strong>bold</strong> or <strong>bold2</strong>"
        );
        assert_eq!(
            inline("see [docs](https://x.y) and ![img](https://x/i.png)"),
            "see docs and img"
        );
        assert_eq!(
            inline("<script>alert(1)</script>"),
            "&lt;script&gt;alert(1)&lt;/script&gt;"
        );
        assert_eq!(inline("**[link](https://x)**"), "<strong>link</strong>");
        // Replacements run in sequence over the whole string, so bold inside a
        // code span is still expanded (exactly like the original's chained replaces).
        assert_eq!(inline("`**x**`"), "<code><strong>x</strong></code>");
        assert_eq!(inline("**a*"), "**a*");
        assert_eq!(inline("``"), "``");
        assert_eq!(inline("[a](b"), "[a](b");
        // Escape runs first, then `$` in captured text is inserted literally (JS
        // capture-group replacement), so `&` is already `&amp;` by then.
        assert_eq!(inline("**$& $1**"), "<strong>$&amp; $1</strong>");
    }

    #[test]
    fn markdown_handles_headings_paragraphs_and_lists() {
        assert_eq!(
            markdown("# Title\n\nHello **world**.\nline two"),
            "<h2>Title</h2><p>Hello <strong>world</strong>. line two</p>"
        );
        assert_eq!(
            markdown("### H3\n#### H4\n##### H5\n###### H6\n####### H7"),
            "<h4>H3</h4><h4>H4</h4><h4>H5</h4><h4>H6</h4><p>####### H7</p>"
        );
        assert_eq!(
            markdown("- one\n- two\n  * nested\n1. first\n2. second\n- back"),
            "<ul><li>one</li><li>two</li><li>nested</li></ul><ol><li>first</li><li>second</li></ol><ul><li>back</li></ul>"
        );
        assert_eq!(
            markdown("para\n- item\npara2\n\n1. a\n\n  2. b\nend"),
            "<p>para</p><ul><li>item</li></ul><p>para2</p><ol><li>a</li></ol><ol><li>b</li></ol><p>end</p>"
        );
        assert_eq!(markdown(""), "");
        assert_eq!(markdown("\r\n\r\n"), "");
        assert_eq!(markdown("line\r\nwith crlf"), "<p>line with crlf</p>");
        assert_eq!(
            markdown("#NoSpace\n#\tTab\n#   \n# trail  "),
            "<p>#NoSpace</p><h2>Tab</h2><h2></h2><h2>trail  </h2>"
        );
        // List marker needs whitespace after it; "1.x" is a paragraph.
        assert_eq!(
            markdown("1.x\n- \n+ y"),
            "<p>1.x</p><ul><li></li><li>y</li></ul>"
        );
    }

    #[test]
    fn tok_and_info_loading_follow_js_coercion() {
        assert_eq!(
            tok(&json!({"versionCode": 176, "version": "7.1.7"})),
            "176:7.1.7"
        );
        assert_eq!(tok(&json!({"versionCode": null})), "null:undefined");
        assert_eq!(
            tok(&json!({"versionCode": 1.5, "version": true})),
            "1.5:true"
        );
        let info = load_info_from("");
        assert_eq!(info.current, json!({}));
        assert_eq!(info.last, Value::Null);
        let info = load_info_from(
            r#"{"current":{"name":"7.1.6","versionCode":176},"last":{"ok":true,"available":true,"version":"7.1.7"}}"#,
        );
        assert_eq!(info.current["name"], "7.1.6");
        assert_eq!(newer(&info).unwrap()["version"], "7.1.7");
        let info = load_info_from(r#"{"current":0,"last":0}"#);
        assert_eq!(info.current, json!({}));
        assert_eq!(info.last, Value::Null);
        let info = load_info_from(r#"{"current":"abc","last":"x"}"#);
        assert_eq!(info.current, json!("abc"));
        assert_eq!(info.last, json!("x"));
        assert!(newer(&info).is_none());
    }

    #[test]
    fn modal_decision_respects_dismissal_and_page_session() {
        let info = load_info_from(
            r#"{"current":{"name":"7.1.6"},"last":{"ok":true,"available":true,"version":"7.1.7","versionCode":200}}"#,
        );
        let mut shown = None;
        assert!(modal_decision(&info, None, &mut shown).is_some());
        assert_eq!(shown.as_deref(), Some("200:7.1.7"));
        // Already shown for this version in this page session.
        assert!(modal_decision(&info, None, &mut shown).is_none());
        // Dismissed token ("Later").
        let mut shown2 = None;
        assert!(modal_decision(&info, Some("200:7.1.7"), &mut shown2).is_none());
        assert!(shown2.is_none());
        // Not available / not ok -> nothing.
        let none = load_info_from(r#"{"last":{"ok":true,"available":false}}"#);
        assert!(modal_decision(&none, None, &mut shown2).is_none());
        let failed = load_info_from(r#"{"last":{"ok":false,"available":true}}"#);
        assert!(modal_decision(&failed, None, &mut shown2).is_none());
    }

    #[test]
    fn update_result_transitions() {
        let mut info = UpdateInfo::default();
        let fail = apply_update_result(&mut info, "");
        assert_eq!(fail.failed.as_deref(), Some(""));
        let fail = apply_update_result(&mut info, r#"{"ok":false,"error":"offline"}"#);
        assert_eq!(fail.failed.as_deref(), Some("offline"));
        assert_eq!(info.last, Value::Null);

        let ok = apply_update_result(
            &mut info,
            r#"{"ok":true,"available":false,"current":{"name":"7.1.6"}}"#,
        );
        assert_eq!(ok.failed, None);
        assert!(!ok.available);
        assert!(ok.uptodate_toast);
        assert_eq!(info.last["available"], false);
        assert_eq!(info.current["name"], "7.1.6");

        let ok = apply_update_result(
            &mut info,
            r#"{"ok":true,"available":true,"version":"7.1.7","current":{"name":"7.1.7"}}"#,
        );
        assert!(ok.available);
        assert!(!ok.uptodate_toast);
        assert_eq!(info.current["name"], "7.1.7");
        assert_eq!(newer(&info).unwrap()["version"], "7.1.7");
    }

    #[test]
    fn apk_install_events() {
        assert_eq!(apk_event(""), None);
        assert_eq!(apk_event("0"), None);
        assert_eq!(apk_event("null"), None);
        assert_eq!(
            apk_event(r#"{"state":"downloading","percent":42}"#),
            Some(ApkEvent::Downloading {
                percent: "42".into()
            })
        );
        assert_eq!(
            apk_event(r#"{"state":"downloading"}"#),
            Some(ApkEvent::Downloading {
                percent: "0".into()
            })
        );
        assert_eq!(
            apk_event(r#"{"state":"downloading","percent":0}"#),
            Some(ApkEvent::Downloading {
                percent: "0".into()
            })
        );
        assert_eq!(
            apk_event(r#"{"state":"verifying"}"#),
            Some(ApkEvent::Verifying)
        );
        assert_eq!(
            apk_event(r#"{"state":"installing"}"#),
            Some(ApkEvent::Installing)
        );
        assert_eq!(apk_event(r#"{"state":"confirm"}"#), Some(ApkEvent::Confirm));
        assert_eq!(
            apk_event(r#"{"state":"need_permission"}"#),
            Some(ApkEvent::NeedPermission)
        );
        assert_eq!(
            apk_event(r#"{"state":"error","code":"aborted"}"#),
            Some(ApkEvent::Error {
                aborted: true,
                error: "".into()
            })
        );
        assert_eq!(
            apk_event(r#"{"state":"error","error":"boom"}"#),
            Some(ApkEvent::Error {
                aborted: false,
                error: "boom".into()
            })
        );
        assert_eq!(apk_event(r#"{"state":"done"}"#), Some(ApkEvent::Done));
        assert_eq!(apk_event(r#"{"state":"weird"}"#), Some(ApkEvent::Done));
        assert_eq!(apk_event(r#"[]"#), Some(ApkEvent::Done));
    }
}
