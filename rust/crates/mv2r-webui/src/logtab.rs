//! `main.js` Xray Log tab: line parsing/classification, sliding-window diff,
//! view state (filter, tail, wrap, font size), auto-refresh timer and the DOM
//! rendering glue.
//!
//! Pure helpers are host-testable and checked against `main.js` by
//! `rust/tools/webui-oracle.mjs`. DOM globals exported with the same names as
//! the original functions: `refreshLog`, `startLogAutoRefresh`,
//! `stopLogAutoRefresh`, `toggleLogAutoRefresh`, `updateLogRefreshInterval`,
//! `toggleLogTail`, `changeLogFontSize`, `toggleLogWrap`, `setLogFilter`,
//! `clearLogView`, `copyLogToClipboard`, plus `_logClassifyLine`,
//! `_logSlideOffset` and `_logRenderLines`.

use mv2r_core::util::{js_trim, parse_int_str};
use wasm_bindgen::prelude::*;

pub const LOG_FONT_MIN: i64 = 8;
pub const LOG_FONT_MAX: i64 = 24;
pub const LOG_TAIL_DEFAULT: i64 = 200;

fn has_ascii_word(text: &str, word: &str) -> bool {
    let mut start = 0;
    while let Some(rel) = text[start..].find(word) {
        let pos = start + rel;
        let before_ok = text[..pos]
            .chars()
            .next_back()
            .map(|c| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(true);
        let after = pos + word.len();
        let after_ok = text[after..]
            .chars()
            .next()
            .map(|c| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(true);
        if before_ok && after_ok {
            return true;
        }
        start = pos + word.len();
        if start >= text.len() {
            break;
        }
    }
    false
}

/// `_logClassifyLine(text)`: error / warning / debug / access / info.
pub fn log_classify_line(text: &str) -> &'static str {
    let t = text.to_lowercase();
    if has_ascii_word(&t, "error") {
        return "error";
    }
    if has_ascii_word(&t, "warning") {
        return "warning";
    }
    if has_ascii_word(&t, "debug") {
        return "debug";
    }
    if t.contains("accepted") || t.contains("rejected") {
        return "access";
    }
    "info"
}

/// `_logSlideOffset(oldL, newL)`: lines to drop from the front of the old
/// window so it lines up with the new one, or -1 when there is no overlap.
pub fn log_slide_offset(old: &[String], new: &[String]) -> i64 {
    let n = old.len();
    for k in 0..n {
        let m = n - k;
        if m > new.len() || old[k] != new[0] {
            continue;
        }
        let mut ok = true;
        for j in 1..m {
            if old[k + j] != new[j] {
                ok = false;
                break;
            }
        }
        if ok {
            return k as i64;
        }
    }
    -1
}

/// `refreshLog` output handling: empty output yields no lines, otherwise
/// `split('\n').filter(l => l.length > 0)`.
pub fn log_lines_from_output(output: &str) -> Vec<String> {
    if js_trim(output).is_empty() {
        return Vec::new();
    }
    output
        .split('\n')
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// `${total} lines${filter !== 'all' ? ` (${visible} shown)` : ''}`.
pub fn log_count_text(total: usize, filter: &str, visible: usize) -> String {
    if filter != "all" {
        format!("{total} lines ({visible} shown)")
    } else {
        format!("{total} lines")
    }
}

/// `Math.max(1, Math.min(5000, parseInt(tailLines, 10) || 200))`, where an
/// empty/missing `<select>` value defaults to 200.
pub fn log_tail_count(raw: &str) -> i64 {
    let parsed = if raw.is_empty() {
        Some(LOG_TAIL_DEFAULT as f64)
    } else {
        parse_int_str(raw)
    };
    let base = match parsed {
        Some(v) if v != 0.0 && !v.is_nan() => v,
        _ => LOG_TAIL_DEFAULT as f64,
    };
    base.clamp(1.0, 5000.0) as i64
}

/// Shell command `refreshLog` runs to read the last `n_lines` lines.
pub fn log_read_cmd(non_root: bool, moddir: &str, log_file: &str, n_lines: i64) -> String {
    if non_root {
        format!(
            "tail -n {n_lines} {} 2>/dev/null",
            crate::paths::sh_quote(log_file)
        )
    } else {
        format!("{moddir}/bin/xhuskydg_helper proxy_control log_read {n_lines}")
    }
}

/// Shell command `clearLogView` runs to flush the log.
pub fn log_flush_cmd(non_root: bool, moddir: &str, log_file: &str) -> String {
    if non_root {
        format!(": > {}", crate::paths::sh_quote(log_file))
    } else {
        format!("{moddir}/bin/xhuskydg_helper proxy_control log_flush")
    }
}

/// `Math.min(24, Math.max(8, current + delta))`.
pub fn log_font_size_clamp(current: i64, delta: i64) -> i64 {
    (current + delta).clamp(LOG_FONT_MIN, LOG_FONT_MAX)
}

// ---------------------------------------------------------------------------
// wasm-bindgen exports
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = _logClassifyLine)]
pub fn log_classify_line_js(text: &str) -> String {
    log_classify_line(text).to_string()
}

#[wasm_bindgen(js_name = _logSlideOffset)]
pub fn log_slide_offset_js(old: JsValue, new: JsValue) -> f64 {
    let arr = |v: JsValue| -> Vec<String> {
        #[cfg(target_arch = "wasm32")]
        {
            use wasm_bindgen::JsCast;
            if let Some(a) = v.dyn_ref::<js_sys::Array>() {
                return a
                    .iter()
                    .map(|x| {
                        if x.is_undefined() || x.is_null() {
                            String::new()
                        } else {
                            crate::dom::js_to_string(&x)
                        }
                    })
                    .collect();
            }
        }
        let _ = v;
        Vec::new()
    };
    log_slide_offset(&arr(old), &arr(new)) as f64
}

#[cfg(target_arch = "wasm32")]
mod web {
    use super::*;
    use crate::dom;
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
    use std::sync::{Mutex, OnceLock};
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::JsCast;
    use web_sys::Element;

    static ALL_LINES: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
    static LINE_BASE: AtomicI64 = AtomicI64::new(0);
    static TAIL_ENABLED: AtomicBool = AtomicBool::new(true);
    static WRAP_ENABLED: AtomicBool = AtomicBool::new(false);
    static FONT_SIZE: AtomicI64 = AtomicI64::new(12);
    static FILTER: OnceLock<Mutex<String>> = OnceLock::new();

    type TimerState = Option<(i32, Closure<dyn FnMut()>)>;
    thread_local! {
        static TIMER: std::cell::RefCell<TimerState> = const { std::cell::RefCell::new(None) };
    }

    fn all_lines() -> &'static Mutex<Vec<String>> {
        ALL_LINES.get_or_init(|| Mutex::new(Vec::new()))
    }
    fn filter_state() -> &'static Mutex<String> {
        FILTER.get_or_init(|| Mutex::new("all".to_string()))
    }

    fn tr(key: &str) -> String {
        crate::i18n::tr(key, &[])
    }

    fn toast(msg: &str, kind: &str) {
        dom::show_toast(msg, Some(kind));
    }

    fn log_file_path() -> String {
        let paths = crate::paths::run_paths();
        let stub = if paths.non_root {
            dom::ksu_call("stubdir", &[])
                .map(|v| dom::js_to_string(&v))
                .unwrap_or_default()
        } else {
            "/mnt/runtime/magicv2ray".to_string()
        };
        format!("{stub}/logs/xray.log")
    }

    fn current_filter() -> String {
        filter_state()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn log_line_nodes(root: &Element) -> Vec<Element> {
        dom::query_all(root, ".log-line")
    }

    pub fn render_lines() {
        let Some(output) = dom::el("log-output") else {
            return;
        };
        let empty_state = dom::el("log-empty-state");
        let lines = all_lines()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if lines.is_empty() {
            if let Some(e) = &empty_state {
                dom::set_style(e, "display", "");
            }
            for n in log_line_nodes(&output) {
                dom::remove(&n);
            }
            if let Some(c) = dom::el("log-line-count") {
                dom::set_text(&c, "— lines");
            }
            LINE_BASE.store(0, Ordering::Relaxed);
            return;
        }
        if let Some(e) = &empty_state {
            dom::set_style(e, "display", "none");
        }
        let existing = log_line_nodes(&output).len();
        let base = LINE_BASE.load(Ordering::Relaxed);
        let filter = current_filter();
        for (i, text) in lines.iter().enumerate().skip(existing) {
            let line_num = base + existing as i64 + (i - existing) as i64 + 1;
            let level = log_classify_line(text);
            let Some(div) = dom::create("div") else {
                continue;
            };
            let mut class = format!("log-line log-line--{level}");
            if level == "access" {
                class.push_str(" log-line--access");
            }
            dom::set_class(&div, &class);
            let ds = dom::get_prop(&div, "dataset");
            dom::set_prop(&ds, "level", JsValue::from_str(level));
            if filter != "all" && filter != level {
                let _ = div.class_list().add_1("log-hidden");
            }
            if let Some(num) = dom::create("span") {
                dom::set_class(&num, "log-line-num");
                dom::set_text(&num, &line_num.to_string());
                dom::append(&div, &num);
            }
            if let Some(txt) = dom::create("span") {
                dom::set_class(&txt, "log-line-text");
                dom::set_text(&txt, text);
                dom::append(&div, &txt);
            }
            dom::append(&output, &div);
        }
        let visible = dom::query_all(&output, ".log-line:not(.log-hidden)").len();
        if let Some(c) = dom::el("log-line-count") {
            dom::set_text(&c, &log_count_text(lines.len(), &filter, visible));
        }
        if TAIL_ENABLED.load(Ordering::Relaxed) {
            let h = dom::get_prop(&output, "scrollHeight");
            dom::set_prop(&output, "scrollTop", h);
        }
    }

    pub fn refresh_log() {
        let tail_lines = dom::el("log-tail-lines")
            .map(|e| dom::get_value(&e))
            .unwrap_or_default();
        let btn = dom::el("btn-log-refresh");
        if let Some(b) = &btn {
            if let Some(icon) = dom::query_one(b, "svg") {
                let _ = icon;
                let _ = b.class_list().add_1("spinning");
            }
        }
        let dot = dom::el("log-status-dot");
        let n_lines = log_tail_count(&tail_lines);
        let paths = crate::paths::run_paths();
        let log_file = log_file_path();
        let cmd = log_read_cmd(paths.non_root, &paths.moddir, &log_file, n_lines);
        crate::main_shell::exec_shell_cb!(
            &cmd,
            move |output: JsValue, _err: JsValue, _errno: JsValue| {
                if let Some(b) = &btn {
                    let _ = b.class_list().remove_1("spinning");
                }
                let out = if output.is_truthy() {
                    dom::js_to_string(&output)
                } else {
                    String::new()
                };
                if js_trim(&out).is_empty() {
                    all_lines()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear();
                    render_lines();
                    if let Some(d) = &dot {
                        let _ = d.class_list().remove_1("live");
                    }
                    return;
                }
                let new_lines = log_lines_from_output(&out);
                let log_out = dom::el("log-output");
                let drop = {
                    let old = all_lines().lock().unwrap_or_else(|e| e.into_inner());
                    log_slide_offset(&old, &new_lines)
                };
                if drop < 0 {
                    if let Some(o) = &log_out {
                        for n in log_line_nodes(o) {
                            dom::remove(&n);
                        }
                    }
                    all_lines()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear();
                    LINE_BASE.store(0, Ordering::Relaxed);
                } else if drop > 0 {
                    if let Some(o) = &log_out {
                        let nodes = log_line_nodes(o);
                        let n = (drop as usize).min(nodes.len());
                        for node in nodes.iter().take(n) {
                            dom::remove(node);
                        }
                    }
                    {
                        let mut old = all_lines().lock().unwrap_or_else(|e| e.into_inner());
                        let d = (drop as usize).min(old.len());
                        old.drain(..d);
                    }
                    LINE_BASE.fetch_add(drop, Ordering::Relaxed);
                }
                *all_lines().lock().unwrap_or_else(|e| e.into_inner()) = new_lines;
                render_lines();
                if let Some(d) = &dot {
                    let _ = d.class_list().add_1("live");
                }
            }
        );
    }

    pub fn stop_log_auto_refresh() {
        let old = TIMER.with(|t| t.borrow_mut().take());
        if let Some((id, _closure)) = old {
            let _ = dom::call_global("clearInterval", &[JsValue::from_f64(id as f64)]);
        }
        if let Some(dot) = dom::el("log-status-dot") {
            let _ = dot.class_list().remove_1("live");
        }
    }

    pub fn start_log_auto_refresh() {
        stop_log_auto_refresh();
        refresh_log();
        let enabled = dom::el("log-autorefresh-toggle")
            .map(|e| dom::get_prop(&e, "checked").is_truthy())
            .unwrap_or(false);
        if !enabled {
            return;
        }
        let raw_val = dom::el("log-autorefresh-interval")
            .map(|e| dom::get_value(&e))
            .filter(|v| !v.is_empty());
        let ms = match raw_val {
            Some(v) => parse_int_str(&v).unwrap_or(0.0),
            None => 5000.0,
        };
        let ms = if ms.is_finite() && ms > 0.0 {
            ms as i32
        } else {
            0
        };
        let closure = Closure::<dyn FnMut()>::new(refresh_log);
        let func: &js_sys::Function = closure.as_ref().unchecked_ref();
        let id = dom::call_global(
            "setInterval",
            &[JsValue::from(func.clone()), JsValue::from_f64(ms as f64)],
        )
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0) as i32;
        if id != 0 {
            TIMER.with(|t| *t.borrow_mut() = Some((id, closure)));
        } else {
            closure.forget();
        }
    }

    pub fn toggle_log_auto_refresh() {
        let enabled = dom::el("log-autorefresh-toggle")
            .map(|e| dom::get_prop(&e, "checked").is_truthy())
            .unwrap_or(false);
        if enabled {
            start_log_auto_refresh();
        } else {
            stop_log_auto_refresh();
        }
    }

    pub fn toggle_log_tail() {
        let now = !TAIL_ENABLED.load(Ordering::Relaxed);
        TAIL_ENABLED.store(now, Ordering::Relaxed);
        if let Some(btn) = dom::el("btn-log-tail") {
            let ds = dom::get_prop(&btn, "dataset");
            dom::set_prop(
                &ds,
                "active",
                JsValue::from_str(if now { "true" } else { "false" }),
            );
            dom::set_prop(
                &btn,
                "title",
                JsValue::from_str(if now {
                    "Auto-scroll ON"
                } else {
                    "Auto-scroll OFF"
                }),
            );
        }
        if now {
            if let Some(output) = dom::el("log-output") {
                let h = dom::get_prop(&output, "scrollHeight");
                dom::set_prop(&output, "scrollTop", h);
            }
        }
    }

    pub fn change_log_font_size(delta: i64) {
        let size = log_font_size_clamp(FONT_SIZE.load(Ordering::Relaxed), delta);
        FONT_SIZE.store(size, Ordering::Relaxed);
        if let Some(output) = dom::el("log-output") {
            dom::set_style(&output, "--log-font-size", &format!("{size}px"));
        }
        if let Some(label) = dom::el("log-fontsize-value") {
            dom::set_text(&label, &size.to_string());
        }
    }

    pub fn toggle_log_wrap() {
        let now = !WRAP_ENABLED.load(Ordering::Relaxed);
        WRAP_ENABLED.store(now, Ordering::Relaxed);
        if let Some(output) = dom::el("log-output") {
            dom::toggle_class(&output, "log-wrap", now);
        }
        if let Some(btn) = dom::el("btn-log-wrap") {
            let ds = dom::get_prop(&btn, "dataset");
            dom::set_prop(
                &ds,
                "active",
                JsValue::from_str(if now { "true" } else { "false" }),
            );
            dom::set_prop(
                &btn,
                "title",
                JsValue::from_str(if now { "Word wrap ON" } else { "Word wrap OFF" }),
            );
        }
    }

    pub fn set_log_filter(level: &str) {
        *filter_state().lock().unwrap_or_else(|e| e.into_inner()) = level.to_string();
        for chip in dom::doc_query_all(".log-filter-chip") {
            let ds = dom::get_prop(&chip, "dataset");
            let chip_level = dom::string_prop(&ds, "level");
            dom::toggle_class(&chip, "active", chip_level == level);
        }
        for line in dom::doc_query_all("#log-output .log-line") {
            let ds = dom::get_prop(&line, "dataset");
            let line_level = dom::string_prop(&ds, "level");
            let visible = level == "all" || line_level == level;
            dom::toggle_class(&line, "log-hidden", !visible);
        }
        let total = all_lines().lock().unwrap_or_else(|e| e.into_inner()).len();
        let visible = dom::doc_query_all("#log-output .log-line:not(.log-hidden)").len();
        if let Some(count) = dom::el("log-line-count") {
            dom::set_text(&count, &log_count_text(total, level, visible));
        }
    }

    pub fn clear_log_view() {
        let paths = crate::paths::run_paths();
        let log_file = log_file_path();
        let cmd = log_flush_cmd(paths.non_root, &paths.moddir, &log_file);
        crate::main_shell::exec_shell_cb!(
            &cmd,
            move |_out: JsValue, _err: JsValue, _errno: JsValue| {
                all_lines()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear();
                LINE_BASE.store(0, Ordering::Relaxed);
                if let Some(output) = dom::el("log-output") {
                    for n in log_line_nodes(&output) {
                        dom::remove(&n);
                    }
                }
                if let Some(e) = dom::el("log-empty-state") {
                    dom::set_style(&e, "display", "");
                }
                if let Some(c) = dom::el("log-line-count") {
                    dom::set_text(&c, "— lines");
                }
                toast(&tr("toast_log_cleared"), "info");
            }
        );
    }

    pub fn copy_log_to_clipboard() {
        let text = all_lines()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .join("\n");
        if text.is_empty() {
            return;
        }
        let nav = dom::global_prop("navigator");
        let clip = dom::get_prop(&nav, "clipboard");
        let ok = tr("toast_log_copied");
        let fail = tr("toast_log_copy_fail");
        let Some(p) = dom::call_method(&clip, "writeText", &[JsValue::from_str(&text)]) else {
            toast(&fail, "error");
            return;
        };
        let fail2 = fail.clone();
        dom::promise_then(
            &p,
            move |_: JsValue| toast(&ok, "success"),
            move |_: JsValue| toast(&fail2, "error"),
        );
    }

    /// Suspend/resume helper for the shell visibility listener.
    pub fn on_visibility(hidden: bool) {
        if hidden {
            stop_log_auto_refresh();
        } else {
            let active = dom::doc_query_all(".tab-content.active")
                .into_iter()
                .next()
                .and_then(|e| e.get_attribute("id"));
            if active.as_deref() == Some("tab-log") {
                start_log_auto_refresh();
            }
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub use web::{start_log_auto_refresh, stop_log_auto_refresh};

// ---------------------------------------------------------------------------
// wasm-bindgen DOM exports (same names as main.js)
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = refreshLog)]
pub fn refresh_log_js() {
    #[cfg(target_arch = "wasm32")]
    web::refresh_log();
}

#[wasm_bindgen(js_name = _logRenderLines)]
pub fn log_render_lines_js() {
    #[cfg(target_arch = "wasm32")]
    {
        web::render_lines();
    }
}

#[wasm_bindgen(js_name = startLogAutoRefresh)]
pub fn start_log_auto_refresh_js() {
    #[cfg(target_arch = "wasm32")]
    web::start_log_auto_refresh();
}

#[wasm_bindgen(js_name = stopLogAutoRefresh)]
pub fn stop_log_auto_refresh_js() {
    #[cfg(target_arch = "wasm32")]
    web::stop_log_auto_refresh();
}

#[wasm_bindgen(js_name = toggleLogAutoRefresh)]
pub fn toggle_log_auto_refresh_js() {
    #[cfg(target_arch = "wasm32")]
    web::toggle_log_auto_refresh();
}

#[wasm_bindgen(js_name = updateLogRefreshInterval)]
pub fn update_log_refresh_interval_js() {
    #[cfg(target_arch = "wasm32")]
    {
        let enabled = crate::dom::el("log-autorefresh-toggle")
            .map(|e| crate::dom::get_prop(&e, "checked").is_truthy())
            .unwrap_or(false);
        if enabled {
            web::start_log_auto_refresh();
        }
    }
}

#[wasm_bindgen(js_name = toggleLogTail)]
pub fn toggle_log_tail_js() {
    #[cfg(target_arch = "wasm32")]
    web::toggle_log_tail();
}

#[wasm_bindgen(js_name = changeLogFontSize)]
pub fn change_log_font_size_js(delta: f64) {
    #[cfg(target_arch = "wasm32")]
    web::change_log_font_size(delta as i64);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = delta;
}

#[wasm_bindgen(js_name = toggleLogWrap)]
pub fn toggle_log_wrap_js() {
    #[cfg(target_arch = "wasm32")]
    web::toggle_log_wrap();
}

#[wasm_bindgen(js_name = setLogFilter)]
pub fn set_log_filter_js(level: &str) {
    #[cfg(target_arch = "wasm32")]
    web::set_log_filter(level);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = level;
}

#[wasm_bindgen(js_name = clearLogView)]
pub fn clear_log_view_js() {
    #[cfg(target_arch = "wasm32")]
    web::clear_log_view();
}

#[wasm_bindgen(js_name = copyLogToClipboard)]
pub fn copy_log_to_clipboard_js() {
    #[cfg(target_arch = "wasm32")]
    web::copy_log_to_clipboard();
}

/// Test/glue helper used by the shell bootstrap.
#[cfg(target_arch = "wasm32")]
pub(crate) fn visibility_changed(hidden: bool) {
    web::on_visibility(hidden);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_lines_matches_js_boundaries() {
        assert_eq!(log_classify_line("2024 ERROR boom"), "error");
        assert_eq!(log_classify_line("errors here"), "info");
        assert_eq!(log_classify_line("x_warning y"), "info");
        assert_eq!(log_classify_line("warning: slow"), "warning");
        assert_eq!(log_classify_line("[debug] x"), "debug");
        assert_eq!(log_classify_line("accepted tcp:1.2.3.4:443"), "access");
        assert_eq!(log_classify_line("rejected"), "access");
        // JS `\b` treats non-ASCII letters as non-word characters.
        assert_eq!(log_classify_line("错误error"), "error");
        assert_eq!(log_classify_line("错误 error"), "error");
        assert_eq!(log_classify_line("started"), "info");
    }

    #[test]
    fn slide_offset_cases() {
        let v = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            log_slide_offset(&v(&["a", "b", "c"]), &v(&["b", "c", "d"])),
            1
        );
        assert_eq!(log_slide_offset(&v(&["a", "b"]), &v(&["a", "b"])), 0);
        assert_eq!(log_slide_offset(&v(&["a", "b"]), &v(&["c", "d"])), -1);
        assert_eq!(log_slide_offset(&v(&["a"]), &v(&["a", "b"])), 0);
        assert_eq!(log_slide_offset(&[], &v(&["a"])), -1);
    }

    #[test]
    fn count_tail_and_commands() {
        assert_eq!(log_count_text(3, "all", 3), "3 lines");
        assert_eq!(log_count_text(10, "error", 2), "10 lines (2 shown)");
        assert_eq!(log_tail_count(""), 200);
        assert_eq!(log_tail_count("abc"), 200);
        assert_eq!(log_tail_count("0"), 200);
        assert_eq!(log_tail_count("12.9"), 12);
        assert_eq!(log_tail_count("9999"), 5000);
        assert_eq!(log_tail_count("-5"), 1);
        assert_eq!(
            log_read_cmd(false, "/m", "/s/logs/xray.log", 50),
            "/m/bin/xhuskydg_helper proxy_control log_read 50"
        );
        assert_eq!(
            log_read_cmd(true, "/m", "/a b/xray.log", 50),
            "tail -n 50 '/a b/xray.log' 2>/dev/null"
        );
        assert_eq!(
            log_flush_cmd(false, "/m", "/s/logs/xray.log"),
            "/m/bin/xhuskydg_helper proxy_control log_flush"
        );
        assert_eq!(log_flush_cmd(true, "/m", "/x.log"), ": > '/x.log'");
        assert_eq!(log_font_size_clamp(12, 1), 13);
        assert_eq!(log_font_size_clamp(24, 1), 24);
        assert_eq!(log_font_size_clamp(8, -1), 8);
    }
}
