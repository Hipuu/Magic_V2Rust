//! Shared wasm32-only helpers for the U9 batch-5 DOM glue.

use crate::dom;
use crate::paths::run_paths;
use wasm_bindgen::prelude::*;

pub fn tr(key: &str) -> String {
    crate::i18n::tr(key, &[])
}

pub fn toast(msg: &str, kind: &str) {
    dom::show_toast(msg, Some(kind));
}

pub fn toast_key(key: &str, kind: &str) {
    toast(&tr(key), kind);
}

pub fn helper_cmd(verb: &str) -> String {
    format!(
        "{}/bin/xhuskydg_helper proxy_control {verb}",
        run_paths().moddir
    )
}

pub fn helper_bin() -> String {
    format!("{}/bin/xhuskydg_helper", run_paths().moddir)
}

pub fn stub_dir() -> String {
    if run_paths().non_root {
        dom::ksu_call("stubdir", &[])
            .map(|v| dom::js_to_string(&v))
            .unwrap_or_default()
    } else {
        "/mnt/runtime/magicv2ray".to_string()
    }
}

pub async fn exec_shell_async(cmd: &str) -> String {
    let (out, _, _) = crate::js_async::exec_shell_raw(cmd).await;
    out
}

/// While the engine runs, fetches go out through its local SOCKS5 inbound so
/// they use the tunnel; otherwise `''` = a direct request.
pub async fn socks_if_running() -> String {
    let status = crate::js_async::exec_shell_async(&helper_cmd("status")).await;
    if status == "running" {
        let (addr, port) = crate::app_state::socks_endpoint();
        format!("{addr}:{port}")
    } else {
        String::new()
    }
}

pub fn stop_propagation(evt: &JsValue) {
    if let Ok(f) = dom::get_prop(evt, "stopPropagation").dyn_into::<js_sys::Function>() {
        let _ = f.call0(evt);
    }
}

pub fn prevent_default(evt: &JsValue) {
    if let Ok(f) = dom::get_prop(evt, "preventDefault").dyn_into::<js_sys::Function>() {
        let _ = f.call0(evt);
    }
}

/// JS `String.prototype.slice(0, max)` on UTF-16 code units, never emitting a
/// lone surrogate.
pub fn slice_utf16(s: &str, start: usize, end: Option<usize>) -> String {
    let units: Vec<u16> = s.encode_utf16().collect();
    let start = start.min(units.len());
    let end = end.unwrap_or(units.len()).min(units.len());
    if end <= start {
        return String::new();
    }
    String::from_utf16_lossy(&units[start..end])
}

pub fn truncate_utf16(s: &str, max: usize) -> String {
    let len = s.encode_utf16().count();
    if len <= max {
        s.to_string()
    } else {
        slice_utf16(s, 0, Some(max))
    }
}

pub fn set_display(id: &str, display: &str) {
    if let Some(el) = dom::el(id) {
        dom::set_style(&el, "display", display);
    }
}

pub fn set_text_id(id: &str, text: &str) {
    if let Some(el) = dom::el(id) {
        dom::set_text(&el, text);
    }
}

pub fn input_value(id: &str) -> String {
    dom::el(id).map(|e| dom::get_value(&e)).unwrap_or_default()
}

pub fn checked(id: &str) -> bool {
    dom::el(id)
        .map(|e| dom::get_prop(&e, "checked").is_truthy())
        .unwrap_or(false)
}

pub fn set_checked_id(id: &str, on: bool) {
    if let Some(el) = dom::el(id) {
        dom::set_checked(&el, on);
    }
}

pub fn set_value_id(id: &str, value: &str) {
    if let Some(el) = dom::el(id) {
        dom::set_value(&el, value);
    }
}

/// True while a classic `<script src="...main.js">` tag is still on the page
/// (the transition period): that script owns the DOMContentLoaded startup
/// listener and the visibility/pagehide background-work hooks. Once the page
/// loads only the WASM bundle this returns false and the Rust bootstrap takes
/// over.
pub fn reference_main_present() -> bool {
    dom::doc_query_all("script").into_iter().any(|s| {
        s.get_attribute("src")
            .map(|src| {
                let lower = src.to_lowercase();
                lower.ends_with("main.js")
                    || lower.contains("main.js?")
                    || lower.ends_with("main.js/")
            })
            .unwrap_or(false)
    })
}
