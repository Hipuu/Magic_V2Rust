//! `main.js` Custom Hosts tab: hosts list rendering/pagination, add/edit/
//! delete, import/export/clear, merge/serialize through `mv2r-core::hosts`.
//!
//! The pure data operations live in [`crate::main_logic`] (`init_hosts_entries`,
//! `hosts_init_result`, `merge_hosts_entries`, `validate_host_entry`,
//! `filter_hosts_entries`, `upsert_host_entry`, `remove_host_entry`). This
//! module owns the in-memory list and the browser DOM glue.
//!
//! Globals exported with the same names as `main.js`: `initHostsFileIfNeeded`,
//! `persistHostsEntries`, `reloadHostsFile`, `resetHostsList`,
//! `onHostsTabOpened`, `onHostsSearchInput`, `loadHostsDomainList`,
//! `onHostsListScroll`, `updateHostsEmptyState`, `loadHostsPage`,
//! `renderHostsPage`, `buildHostRowEl`, `openAddHostModal`,
//! `openEditHostModal`, `closeHostModal`, `saveHostEntry`, `deleteHostEntry`,
//! `_mergeHostsText`, `importHostsFromFile`, `handleHostsFileImport`,
//! `importHostsFromClipboard`, `exportHostsFile`, `clearAllHosts`.

use wasm_bindgen::prelude::*;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::JsCast;

pub const HOSTS_PAGE_SIZE: usize = 40;

/// Syntax-highlighted-free SVG icons copied verbatim from `main.js`.
pub const EDIT_ICON_SVG: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg>"#;
pub const DELETE_ICON_SVG: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>"#;

#[wasm_bindgen(js_name = _mergeHostsText)]
pub fn merge_hosts_text_js(text: JsValue) -> f64 {
    let s = if text.is_undefined() || text.is_null() {
        String::new()
    } else {
        text.as_string().unwrap_or_default()
    };
    #[cfg(target_arch = "wasm32")]
    {
        web::merge_hosts_text_impl(&s) as f64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = s;
        0.0
    }
}

#[wasm_bindgen(js_name = initHostsFileIfNeeded)]
pub fn init_hosts_file_if_needed_js(raw_from_disk: JsValue, callback: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let raw = if raw_from_disk.is_undefined() || raw_from_disk.is_null() {
            String::new()
        } else {
            crate::dom::js_to_string(&raw_from_disk)
        };
        let cb = callback.dyn_into::<js_sys::Function>().ok();
        web::init_hosts_file_if_needed_impl(&raw, cb);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (raw_from_disk, callback);
    }
}

#[wasm_bindgen(js_name = persistHostsEntries)]
pub fn persist_hosts_entries_js(callback: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cb = callback.dyn_into::<js_sys::Function>().ok();
        web::persist_hosts_entries(cb);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = callback;
}

#[wasm_bindgen(js_name = reloadHostsFile)]
pub fn reload_hosts_file_js() {
    #[cfg(target_arch = "wasm32")]
    web::reload_hosts_file();
}

#[wasm_bindgen(js_name = resetHostsList)]
pub fn reset_hosts_list_js() {
    #[cfg(target_arch = "wasm32")]
    web::reset_hosts_list();
}

#[wasm_bindgen(js_name = onHostsTabOpened)]
pub fn on_hosts_tab_opened_js() {
    #[cfg(target_arch = "wasm32")]
    web::on_hosts_tab_opened();
}

#[wasm_bindgen(js_name = onHostsSearchInput)]
pub fn on_hosts_search_input_js() {
    #[cfg(target_arch = "wasm32")]
    web::on_hosts_search_input();
}

#[wasm_bindgen(js_name = loadHostsDomainList)]
pub fn load_hosts_domain_list_js() {
    #[cfg(target_arch = "wasm32")]
    web::load_hosts_domain_list();
}

#[wasm_bindgen(js_name = onHostsListScroll)]
pub fn on_hosts_list_scroll_js() {
    #[cfg(target_arch = "wasm32")]
    web::on_hosts_list_scroll();
}

#[wasm_bindgen(js_name = updateHostsEmptyState)]
pub fn update_hosts_empty_state_js() {
    #[cfg(target_arch = "wasm32")]
    web::update_hosts_empty_state();
}

#[wasm_bindgen(js_name = loadHostsPage)]
pub fn load_hosts_page_js() {
    #[cfg(target_arch = "wasm32")]
    web::load_hosts_page();
}

#[wasm_bindgen(js_name = renderHostsPage)]
pub fn render_hosts_page_js(entries: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let parsed = crate::dom::js_to_json(&entries)
            .map(|v| crate::main_logic::entries_from_value(&v))
            .unwrap_or_default();
        web::render_hosts_page(&parsed);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = entries;
}

#[wasm_bindgen(js_name = buildHostRowEl)]
pub fn build_host_row_el_js(domain: JsValue, ips: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let domain = crate::dom::js_to_string(&domain);
        let ips: Vec<String> = crate::dom::js_to_json(&ips)
            .map(|v| {
                v.as_array()
                    .map(|a| {
                        a.iter()
                            .map(mv2r_core::util::js_to_string)
                            .collect::<Vec<String>>()
                    })
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        web::build_host_row(&domain, &ips)
            .map(JsValue::from)
            .unwrap_or(JsValue::NULL)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (domain, ips);
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = openAddHostModal)]
pub fn open_add_host_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::open_add_host_modal();
}

#[wasm_bindgen(js_name = openEditHostModal)]
pub fn open_edit_host_modal_js(domain: JsValue, ips: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let domain = crate::dom::js_to_string(&domain);
        let ips: Vec<String> = crate::dom::js_to_json(&ips)
            .map(|v| {
                v.as_array()
                    .map(|a| {
                        a.iter()
                            .map(mv2r_core::util::js_to_string)
                            .collect::<Vec<String>>()
                    })
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        web::open_edit_host_modal(&domain, &ips);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (domain, ips);
}

#[wasm_bindgen(js_name = closeHostModal)]
pub fn close_host_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_host_modal();
}

#[wasm_bindgen(js_name = saveHostEntry)]
pub fn save_host_entry_js() {
    #[cfg(target_arch = "wasm32")]
    web::save_host_entry();
}

#[wasm_bindgen(js_name = deleteHostEntry)]
pub fn delete_host_entry_js(domain: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let domain = crate::dom::js_to_string(&domain);
        crate::js_async::spawn(web::delete_host_entry(domain));
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = domain;
}

#[wasm_bindgen(js_name = importHostsFromFile)]
pub fn import_hosts_from_file_js() {
    #[cfg(target_arch = "wasm32")]
    web::import_hosts_from_file();
}

#[wasm_bindgen(js_name = handleHostsFileImport)]
pub fn handle_hosts_file_import_js(event: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::handle_hosts_file_import(event);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = event;
}

#[wasm_bindgen(js_name = importHostsFromClipboard)]
pub fn import_hosts_from_clipboard_js() {
    #[cfg(target_arch = "wasm32")]
    crate::js_async::spawn(web::import_hosts_from_clipboard());
}

#[wasm_bindgen(js_name = exportHostsFile)]
pub fn export_hosts_file_js() {
    #[cfg(target_arch = "wasm32")]
    web::export_hosts_file();
}

#[wasm_bindgen(js_name = clearAllHosts)]
pub fn clear_all_hosts_js() {
    #[cfg(target_arch = "wasm32")]
    crate::js_async::spawn(web::clear_all_hosts());
}

#[cfg(target_arch = "wasm32")]
pub(crate) mod web {
    use super::*;
    use crate::dom;
    use crate::main_logic::{
        filter_hosts_entries, hosts_init_result, merge_hosts_entries, remove_host_entry,
        upsert_host_entry, validate_host_entry, HostEntry,
    };
    use crate::paths::sh_quote;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Mutex, OnceLock};
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::JsCast;
    use web_sys::Element;

    static ENTRIES: OnceLock<Mutex<Vec<HostEntry>>> = OnceLock::new();
    static FILTERED: OnceLock<Mutex<Vec<HostEntry>>> = OnceLock::new();
    static SEARCH: OnceLock<Mutex<String>> = OnceLock::new();
    static FILE_TEXT: OnceLock<Mutex<String>> = OnceLock::new();
    static EDITING: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    static SEARCH_TIMER: OnceLock<Mutex<Option<i32>>> = OnceLock::new();
    static LOADED_COUNT: AtomicUsize = AtomicUsize::new(0);
    static END_REACHED: AtomicBool = AtomicBool::new(false);

    fn entries_lock() -> &'static Mutex<Vec<HostEntry>> {
        ENTRIES.get_or_init(|| Mutex::new(Vec::new()))
    }
    fn filtered_lock() -> &'static Mutex<Vec<HostEntry>> {
        FILTERED.get_or_init(|| Mutex::new(Vec::new()))
    }
    fn search_lock() -> &'static Mutex<String> {
        SEARCH.get_or_init(|| Mutex::new(String::new()))
    }
    fn file_text_lock() -> &'static Mutex<String> {
        FILE_TEXT.get_or_init(|| Mutex::new(String::new()))
    }
    fn editing_lock() -> &'static Mutex<Option<String>> {
        EDITING.get_or_init(|| Mutex::new(None))
    }
    fn search_timer_lock() -> &'static Mutex<Option<i32>> {
        SEARCH_TIMER.get_or_init(|| Mutex::new(None))
    }

    fn tr(key: &str) -> String {
        crate::i18n::tr(key, &[])
    }
    fn tr1(key: &str, name: &str, value: &str) -> String {
        crate::i18n::tr(key, &[(name, value)])
    }
    fn toast(msg: &str, kind: &str) {
        dom::show_toast(msg, Some(kind));
    }

    fn snapshot() -> Vec<HostEntry> {
        entries_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn set_hosts_text(text: &str) {
        *file_text_lock().lock().unwrap_or_else(|e| e.into_inner()) = text.to_string();
        dom::set_prop(&dom::global(), "__mvMainTmp", JsValue::from_str(text));
        let _ = js_sys::eval(
            "try { if (typeof hostsFileText !== 'undefined') hostsFileText = __mvMainTmp; } catch (e) {}",
        );
        // Also mirror as a global property: the Rust `buildDnsHosts` wrapper
        // reads `globalThis.hostsFileText` (the vars.js binding is a lexical
        // `let` invisible to property lookups).
        dom::set_prop(&dom::global(), "hostsFileText", JsValue::from_str(text));
    }

    fn sync_entries_lexical() {
        let entries = snapshot();
        let arr = js_sys::Array::new();
        for (domain, ips) in entries {
            let o = js_sys::Object::new();
            dom::set_prop(&o, "domain", JsValue::from_str(&domain));
            let iparr = js_sys::Array::new();
            for ip in ips {
                iparr.push(&JsValue::from_str(&ip));
            }
            dom::set_prop(&o, "ips", iparr.into());
            arr.push(&o);
        }
        dom::set_prop(&dom::global(), "__mvMainTmp", arr.into());
        let _ = js_sys::eval(
            "try { if (typeof hostsEntries !== 'undefined') hostsEntries = __mvMainTmp; } catch (e) {}",
        );
    }

    fn adv_json() -> serde_json::Value {
        dom::lexical_json("JSON.stringify(advSettings)").unwrap_or(serde_json::Value::Null)
    }

    fn set_adv(v: &serde_json::Value) {
        dom::set_prop(&dom::global(), "__mvMainTmp", dom::json_to_js(v));
        let _ = js_sys::eval(
            "try { if (typeof advSettings !== 'undefined') advSettings = __mvMainTmp; } catch (e) {}",
        );
    }

    fn apply_active_config_no_args() {
        if let Ok(f) = dom::global_prop("applyActiveConfig").dyn_into::<js_sys::Function>() {
            let _ = f.call0(&JsValue::UNDEFINED);
        }
    }

    pub fn init_hosts_file_if_needed_impl(raw: &str, callback: Option<js_sys::Function>) {
        let paths = crate::paths::run_paths();
        let adv = adv_json();
        let legacy = adv
            .get("customHosts")
            .filter(|v| mv2r_core::util::truthy(Some(v)))
            .cloned();
        let result = hosts_init_result(raw, legacy.as_ref());
        *entries_lock().lock().unwrap_or_else(|e| e.into_inner()) = result.entries.clone();
        sync_entries_lexical();
        set_hosts_text(&result.text);

        if legacy.is_some() {
            let mut adv2 = adv_json();
            if let Some(map) = adv2.as_object_mut() {
                map.shift_remove("customHosts");
            }
            set_adv(&adv2);
            let b64 = crate::utoa_js(&mv2r_core::util::to_js_json(&adv2));
            crate::main_shell::write_file_b64_cb!(
                &paths.settings_file,
                &b64,
                |_: JsValue, _: JsValue, _: JsValue| {}
            );
        }

        if !result.changed {
            if let Some(cb) = callback {
                let _ = cb.call1(&JsValue::UNDEFINED, &JsValue::from_str(&result.text));
            }
            return;
        }
        let final_text = result.text.clone();
        let hosts_file = paths.hosts_file;
        crate::main_shell::write_file_b64_cb!(
            &hosts_file,
            &result.text,
            move |_: JsValue, _: JsValue, _: JsValue| {
                if let Some(cb) = callback {
                    let _ = cb.call1(&JsValue::UNDEFINED, &JsValue::from_str(&final_text));
                }
            }
        );
    }

    pub fn persist_hosts_entries(callback: Option<js_sys::Function>) {
        let paths = crate::paths::run_paths();
        let text = mv2r_core::hosts::serialize_hosts_file(&snapshot());
        set_hosts_text(&text);
        crate::main_shell::write_file_b64_cb!(
            &paths.hosts_file,
            &text,
            move |out: JsValue, err: JsValue, errno: JsValue| {
                if errno.is_truthy() {
                    toast(&tr("toast_hosts_write_failed"), "error");
                }
                if let Some(cb) = callback {
                    let _ = cb.call3(&JsValue::UNDEFINED, &out, &err, &errno);
                }
            }
        );
    }

    pub fn reload_hosts_file() {
        let btn = dom::el("btn-hosts-reload");
        if let Some(b) = &btn {
            dom::set_bool_prop(b, "disabled", true);
        }
        let paths = crate::paths::run_paths();
        let cmd = format!("cat {} 2>/dev/null || echo ''", sh_quote(&paths.hosts_file));
        crate::main_shell::exec_shell_cb!(&cmd, move |raw: JsValue, _: JsValue, _: JsValue| {
            let raw_s = if raw.is_truthy() {
                dom::js_to_string(&raw)
            } else {
                String::new()
            };
            let btn_cb = btn.clone();
            let on_ready = Closure::once_into_js(move |final_text: JsValue| {
                let text = dom::js_to_string(&final_text);
                set_hosts_text(&text);
                load_hosts_domain_list();
                let count = entries_lock()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .len()
                    .to_string();
                let done = {
                    let btn_done = btn_cb.clone();
                    move || {
                        if let Some(b) = &btn_done {
                            dom::set_bool_prop(b, "disabled", false);
                        }
                    }
                };
                let adv = adv_json();
                if adv
                    .get("proMode")
                    .map(|v| mv2r_core::util::truthy(Some(v)))
                    .unwrap_or(false)
                {
                    done();
                    toast(
                        &crate::i18n::tr("toast_hosts_reloaded_pro", &[("count", &count)]),
                        "success",
                    );
                    return;
                }
                let count_cb = count.clone();
                let done2 = done.clone();
                let on_done = Closure::once_into_js(move |ok: JsValue| {
                    done2();
                    if ok.is_truthy() {
                        toast(
                            &crate::i18n::tr("toast_hosts_reloaded", &[("count", &count_cb)]),
                            "success",
                        );
                    }
                });
                let options = js_sys::Object::new();
                dom::set_prop(&options, "onDone", on_done);
                if let Ok(f) = dom::global_prop("applyActiveConfig").dyn_into::<js_sys::Function>()
                {
                    let _ = f.call1(&JsValue::UNDEFINED, &options.into());
                } else {
                    done();
                }
            });
            init_hosts_file_if_needed_impl(&raw_s, Some(on_ready.unchecked_into()));
        });
    }

    pub fn reset_hosts_list() {
        LOADED_COUNT.store(0, Ordering::Relaxed);
        END_REACHED.store(false, Ordering::Relaxed);
        if let Some(c) = dom::el("hosts-list-container") {
            dom::set_inner_html(&c, "");
        }
        update_hosts_empty_state();
    }

    pub fn on_hosts_tab_opened() {
        if let Some(input) = dom::el("hosts-search-input") {
            dom::set_value(&input, "");
        }
        *search_lock().lock().unwrap_or_else(|e| e.into_inner()) = String::new();
        load_hosts_domain_list();
    }

    pub fn on_hosts_search_input() {
        if let Some(id) = search_timer_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = dom::call_global("clearTimeout", &[JsValue::from_f64(id as f64)]);
        }
        let input = dom::el("hosts-search-input");
        let cb = Closure::once_into_js(move || {
            let v = input.as_ref().map(dom::get_value).unwrap_or_default();
            *search_lock().lock().unwrap_or_else(|e| e.into_inner()) =
                mv2r_core::util::js_trim(&v).to_string();
            load_hosts_domain_list();
        });
        let func: &js_sys::Function = cb.unchecked_ref();
        let id = dom::call_global(
            "setTimeout",
            &[JsValue::from(func.clone()), JsValue::from_f64(300.0)],
        )
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0) as i32;
        if id != 0 {
            *search_timer_lock()
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(id);
        }
    }

    pub fn load_hosts_domain_list() {
        reset_hosts_list();
        let entries = snapshot();
        let q = search_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let filtered = filter_hosts_entries(&entries, &q);
        *filtered_lock().lock().unwrap_or_else(|e| e.into_inner()) = filtered;
        load_hosts_page();
    }

    pub fn on_hosts_list_scroll() {
        let Some(c) = dom::el("hosts-list-container") else {
            return;
        };
        let num = |k: &str| dom::get_prop(&c, k).as_f64().unwrap_or(0.0);
        if num("scrollTop") + num("clientHeight") >= num("scrollHeight") - 120.0 {
            load_hosts_page();
        }
    }

    pub fn update_hosts_empty_state() {
        let Some(empty) = dom::el("hosts-empty-state") else {
            return;
        };
        let len = filtered_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        dom::set_style(&empty, "display", if len == 0 { "block" } else { "none" });
    }

    pub fn load_hosts_page() {
        if END_REACHED.load(Ordering::Relaxed) {
            return;
        }
        let loaded = LOADED_COUNT.load(Ordering::Relaxed);
        let page: Vec<HostEntry> = {
            let f = filtered_lock().lock().unwrap_or_else(|e| e.into_inner());
            let end = (loaded + HOSTS_PAGE_SIZE).min(f.len());
            if loaded >= f.len() {
                Vec::new()
            } else {
                f[loaded..end].to_vec()
            }
        };
        update_hosts_empty_state();
        if page.is_empty() {
            END_REACHED.store(true, Ordering::Relaxed);
            return;
        }
        render_hosts_page(&page);
        let new_loaded = loaded + page.len();
        LOADED_COUNT.store(new_loaded, Ordering::Relaxed);
        let total = filtered_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        if new_loaded >= total {
            END_REACHED.store(true, Ordering::Relaxed);
        }
    }

    pub fn render_hosts_page(entries: &[HostEntry]) {
        let Some(container) = dom::el("hosts-list-container") else {
            return;
        };
        for (domain, ips) in entries {
            if let Some(row) = build_host_row(domain, ips) {
                dom::append(&container, &row);
            }
        }
    }

    fn stop_propagation(e: &JsValue) {
        if let Ok(f) = dom::get_prop(e, "stopPropagation").dyn_into::<js_sys::Function>() {
            let _ = f.call0(e);
        }
    }

    pub fn build_host_row(domain: &str, ips: &[String]) -> Option<Element> {
        let row = dom::create("div")?;
        dom::set_class(&row, "hosts-row");
        let ds = dom::get_prop(&row, "dataset");
        dom::set_prop(&ds, "domain", JsValue::from_str(domain));

        let info = dom::create("div")?;
        dom::set_class(&info, "hosts-row-info");
        {
            let d = domain.to_string();
            let ipv = ips.to_vec();
            let onclick = Closure::<dyn FnMut(JsValue)>::new(move |_e: JsValue| {
                open_edit_host_modal(&d, &ipv);
            });
            let f: &js_sys::Function = onclick.as_ref().unchecked_ref();
            dom::set_prop(&info, "onclick", JsValue::from(f.clone()));
            onclick.forget();
        }
        let domain_el = dom::create("div")?;
        dom::set_class(&domain_el, "hosts-row-domain");
        dom::set_text(&domain_el, domain);
        dom::append(&info, &domain_el);
        let values_el = dom::create("div")?;
        dom::set_class(&values_el, "hosts-row-values");
        for ip in ips {
            let chip = dom::create("span")?;
            dom::set_class(&chip, "hosts-ip-chip");
            dom::set_text(&chip, ip);
            dom::append(&values_el, &chip);
        }
        dom::append(&info, &values_el);
        dom::append(&row, &info);

        let actions = dom::create("div")?;
        dom::set_class(&actions, "hosts-row-actions");
        let edit_btn = dom::create("button")?;
        dom::set_class(&edit_btn, "hosts-row-icon-btn");
        dom::set_prop(&edit_btn, "title", JsValue::from_str(&tr("menu_edit")));
        dom::set_inner_html(&edit_btn, EDIT_ICON_SVG);
        {
            let d = domain.to_string();
            let ipv = ips.to_vec();
            let onclick = Closure::<dyn FnMut(JsValue)>::new(move |e: JsValue| {
                stop_propagation(&e);
                open_edit_host_modal(&d, &ipv);
            });
            let f: &js_sys::Function = onclick.as_ref().unchecked_ref();
            dom::set_prop(&edit_btn, "onclick", JsValue::from(f.clone()));
            onclick.forget();
        }
        dom::append(&actions, &edit_btn);
        let del_btn = dom::create("button")?;
        dom::set_class(&del_btn, "hosts-row-icon-btn btn-delete-item");
        dom::set_prop(&del_btn, "title", JsValue::from_str(&tr("btn_delete")));
        dom::set_inner_html(&del_btn, DELETE_ICON_SVG);
        {
            let d = domain.to_string();
            let onclick = Closure::<dyn FnMut(JsValue)>::new(move |e: JsValue| {
                stop_propagation(&e);
                crate::js_async::spawn(delete_host_entry(d.clone()));
            });
            let f: &js_sys::Function = onclick.as_ref().unchecked_ref();
            dom::set_prop(&del_btn, "onclick", JsValue::from(f.clone()));
            onclick.forget();
        }
        dom::append(&actions, &del_btn);
        dom::append(&row, &actions);
        Some(row)
    }

    pub fn open_add_host_modal() {
        *editing_lock().lock().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(t) = dom::el("hosts-modal-title") {
            dom::set_inner_html(&t, &tr("modal_add_host_title"));
        }
        if let Some(input) = dom::el("host-domain-input") {
            dom::set_value(&input, "");
            dom::set_bool_prop(&input, "disabled", false);
        }
        if let Some(input) = dom::el("host-ips-input") {
            dom::set_value(&input, "");
        }
        if let Some(m) = dom::el("hosts-modal") {
            dom::set_style(&m, "display", "block");
        }
    }

    pub fn open_edit_host_modal(domain: &str, ips: &[String]) {
        *editing_lock().lock().unwrap_or_else(|e| e.into_inner()) = Some(domain.to_string());
        if let Some(t) = dom::el("hosts-modal-title") {
            dom::set_inner_html(&t, &tr("modal_edit_host_title"));
        }
        if let Some(input) = dom::el("host-domain-input") {
            dom::set_value(&input, domain);
            dom::set_bool_prop(&input, "disabled", true);
        }
        if let Some(input) = dom::el("host-ips-input") {
            dom::set_value(&input, &ips.join(", "));
        }
        if let Some(m) = dom::el("hosts-modal") {
            dom::set_style(&m, "display", "block");
        }
    }

    pub fn close_host_modal() {
        if let Some(m) = dom::el("hosts-modal") {
            dom::set_style(&m, "display", "none");
        }
        *editing_lock().lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub fn save_host_entry() {
        let domain_raw = dom::el("host-domain-input")
            .map(|e| dom::get_value(&e))
            .unwrap_or_default();
        let ips_raw = dom::el("host-ips-input")
            .map(|e| dom::get_value(&e))
            .unwrap_or_default();
        match validate_host_entry(&domain_raw, &ips_raw) {
            Err(key) => {
                toast(&tr(key), "error");
            }
            Ok((domain, ips)) => {
                {
                    let mut entries = entries_lock().lock().unwrap_or_else(|e| e.into_inner());
                    upsert_host_entry(&mut entries, &domain, ips);
                }
                sync_entries_lexical();
                let cb: js_sys::Function =
                    Closure::once_into_js(move |_out: JsValue, _err: JsValue, _errno: JsValue| {
                        close_host_modal();
                        load_hosts_domain_list();
                        apply_active_config_no_args();
                        toast(&tr("toast_host_saved"), "success");
                    })
                    .unchecked_into();
                persist_hosts_entries(Some(cb));
            }
        }
    }

    pub async fn delete_host_entry(domain: String) {
        let msg = tr1("confirm_delete_host", "domain", &domain);
        if !crate::js_async::show_confirm(&msg).await {
            return;
        }
        {
            let mut entries = entries_lock().lock().unwrap_or_else(|e| e.into_inner());
            remove_host_entry(&mut entries, &domain);
        }
        sync_entries_lexical();
        let cb: js_sys::Function =
            Closure::once_into_js(move |_out: JsValue, _err: JsValue, _errno: JsValue| {
                load_hosts_domain_list();
                apply_active_config_no_args();
                toast(&tr("toast_host_deleted"), "success");
            })
            .unchecked_into();
        persist_hosts_entries(Some(cb));
    }

    pub fn merge_hosts_text_impl(text: &str) -> usize {
        let count = {
            let mut entries = entries_lock().lock().unwrap_or_else(|e| e.into_inner());
            merge_hosts_entries(&mut entries, text)
        };
        if count == 0 {
            return 0;
        }
        sync_entries_lexical();
        let count_cb = count;
        let cb: js_sys::Function =
            Closure::once_into_js(move |_out: JsValue, _err: JsValue, _errno: JsValue| {
                load_hosts_domain_list();
                apply_active_config_no_args();
                toast(
                    &crate::i18n::tr("toast_hosts_imported", &[("count", &count_cb.to_string())]),
                    "success",
                );
            })
            .unchecked_into();
        persist_hosts_entries(Some(cb));
        count
    }

    pub fn import_hosts_from_file() {
        if let Some(input) = dom::el("hosts-import-input") {
            let _ = dom::call_method(&input, "click", &[]);
        }
    }

    pub fn handle_hosts_file_import(event: JsValue) {
        let target = dom::get_prop(&event, "target");
        let files = dom::get_prop(&target, "files");
        let file = dom::get_prop(&files, "0");
        if !file.is_truthy() {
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
            let t = dom::get_prop(&e, "target");
            let result = dom::get_prop(&t, "result");
            let text = if result.is_undefined() || result.is_null() {
                String::new()
            } else {
                dom::js_to_string(&result)
            };
            if merge_hosts_text_impl(&text) == 0 {
                toast(&tr("toast_hosts_import_empty"), "error");
            }
        });
        dom::set_prop(&reader, "onload", onload);
        let _ = dom::call_method(&reader, "readAsText", &[file]);
        dom::set_prop(&target, "value", JsValue::from_str(""));
    }

    pub async fn import_hosts_from_clipboard() {
        let nav = dom::global_prop("navigator");
        let clip = dom::get_prop(&nav, "clipboard");
        let res = match dom::call_method(&clip, "readText", &[]) {
            Some(v) => crate::js_async::await_value(v).await,
            None => Err(JsValue::from_str("no clipboard")),
        };
        match res {
            Ok(v) => {
                let text = if v.is_undefined() || v.is_null() {
                    String::new()
                } else {
                    dom::js_to_string(&v)
                };
                if merge_hosts_text_impl(&text) == 0 {
                    toast(&tr("toast_hosts_import_empty"), "error");
                }
            }
            Err(_) => toast(&tr("toast_clipboard_empty"), "error"),
        }
    }

    pub fn export_hosts_file() {
        let entries = snapshot();
        if entries.is_empty() {
            toast(&tr("toast_hosts_export_empty"), "error");
            return;
        }
        let text = mv2r_core::hosts::serialize_hosts_file(&entries);
        if let Some(k) = dom::ksu() {
            if dom::has_method(&k, "saveTextFile") {
                let cb = Closure::once_into_js(move |code: JsValue| {
                    if code.as_f64() == Some(0.0) {
                        toast(&tr("toast_hosts_exported"), "success");
                    }
                });
                dom::set_prop(&dom::global(), "__hostsSaveCb", cb);
                let _ = dom::call_method(
                    &k,
                    "saveTextFile",
                    &[
                        JsValue::from_str("hosts.txt"),
                        JsValue::from_str(&text),
                        JsValue::from_str("__hostsSaveCb"),
                    ],
                );
                return;
            }
        }
        let nav = dom::global_prop("navigator");
        let clip = dom::get_prop(&nav, "clipboard");
        let ok = tr("toast_hosts_exported_clip");
        let fail = tr("toast_rules_export_fail");
        if let Some(p) = dom::call_method(&clip, "writeText", &[JsValue::from_str(&text)]) {
            let fail2 = fail.clone();
            dom::promise_then(
                &p,
                move |_: JsValue| toast(&ok, "success"),
                move |_: JsValue| toast(&fail2, "error"),
            );
        } else {
            toast(&fail, "error");
        }
    }

    pub async fn clear_all_hosts() {
        let count = entries_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        if count == 0 {
            return;
        }
        let msg = crate::i18n::tr("confirm_clear_hosts", &[("count", &count.to_string())]);
        if !crate::js_async::show_confirm(&msg).await {
            return;
        }
        entries_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        sync_entries_lexical();
        let cb: js_sys::Function =
            Closure::once_into_js(move |_out: JsValue, _err: JsValue, _errno: JsValue| {
                load_hosts_domain_list();
                apply_active_config_no_args();
                toast(&tr("toast_hosts_cleared"), "success");
            })
            .unchecked_into();
        persist_hosts_entries(Some(cb));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_row_icon_markup_is_unchanged() {
        assert!(EDIT_ICON_SVG.contains("M17 3a2.85 2.83"));
        assert!(DELETE_ICON_SVG.contains("polyline points=\"3 6 5 6 21 6\""));
        assert_eq!(HOSTS_PAGE_SIZE, 40);
    }
}
