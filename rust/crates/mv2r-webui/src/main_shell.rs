//! `main.js` bootstrap and page plumbing: `applyI18n`, `changeLanguage`,
//! loading/toast/confirm/choice overlays, the `execShell` / `writeFileB64`
//! host bridge primitives, tab switching with the unsaved-form guard, menu
//! open/close + keyboard navigation, About tab links, and
//! `_currentDomainStrategy` / `onDomainStrategyChange` /
//! `dropRoutingRule` / `dropCategory`.
//!
//! Every exported name matches the original `main.js` global so HTML inline
//! handlers keep working. The DOM glue is `wasm32`-only; the pure pieces live
//! in [`crate::main_logic`], [`crate::logtab`] and [`crate::hoststab`].

use wasm_bindgen::prelude::*;

#[cfg(target_arch = "wasm32")]
macro_rules! exec_shell_cb {
    ($cmd:expr, $cb:expr) => {{
        let __cb = wasm_bindgen::closure::Closure::once_into_js($cb);
        crate::main_shell::web::exec_shell_impl($cmd, __cb);
    }};
}
#[cfg(target_arch = "wasm32")]
pub(crate) use exec_shell_cb;

#[cfg(target_arch = "wasm32")]
macro_rules! write_file_b64_cb {
    ($path:expr, $content:expr, $cb:expr) => {{
        let __cb = wasm_bindgen::closure::Closure::once_into_js($cb);
        crate::main_shell::web::write_file_b64_global($path, $content, __cb);
    }};
}
#[cfg(target_arch = "wasm32")]
pub(crate) use write_file_b64_cb;

// ---------------------------------------------------------------------------
// wasm-bindgen exports: page globals with the original main.js names
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = applyI18n)]
pub fn apply_i18n_js() {
    #[cfg(target_arch = "wasm32")]
    web::apply_i18n();
}

#[wasm_bindgen(js_name = changeLanguage)]
pub fn change_language_js(lang: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::change_language(lang);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = lang;
}

#[wasm_bindgen(js_name = showLoading)]
pub fn show_loading_js(text_key: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::show_loading(text_key);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = text_key;
}

#[wasm_bindgen(js_name = asyncShowLoading)]
pub fn async_show_loading_js(text_key: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn_promise(async move {
            web::show_loading(text_key);
            crate::js_async::sleep(100).await;
            Ok(JsValue::UNDEFINED)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = text_key;
        js_sys::Promise::resolve(&JsValue::UNDEFINED)
    }
}

#[wasm_bindgen(js_name = hideLoading)]
pub fn hide_loading_js() {
    #[cfg(target_arch = "wasm32")]
    web::hide_loading();
}

#[wasm_bindgen(js_name = showToast)]
pub fn show_toast_js(message: JsValue, type_: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let msg = if message.is_undefined() || message.is_null() {
            String::new()
        } else {
            crate::dom::js_to_string(&message)
        };
        let kind = if type_.is_undefined() {
            "success".to_string()
        } else {
            crate::dom::js_to_string(&type_)
        };
        web::toast_impl(&msg, &kind);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (message, type_);
}

#[wasm_bindgen(js_name = showConfirm)]
pub fn show_confirm_js(message: JsValue, options: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        web::show_confirm(message, options)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (message, options);
        js_sys::Promise::resolve(&JsValue::TRUE)
    }
}

#[wasm_bindgen(js_name = showChoice)]
pub fn show_choice_js(message: JsValue, options: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        web::show_choice(message, options)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (message, options);
        js_sys::Promise::resolve(&JsValue::from_str("ok"))
    }
}

#[wasm_bindgen(js_name = execShell)]
pub fn exec_shell_js(command: JsValue, callback: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cmd = if command.is_undefined() || command.is_null() {
            String::new()
        } else {
            crate::dom::js_to_string(&command)
        };
        web::exec_shell_impl(&cmd, callback);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (command, callback);
}

#[wasm_bindgen(js_name = execShellAsync)]
pub fn exec_shell_async_js(cmd: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let command = if cmd.is_undefined() || cmd.is_null() {
            String::new()
        } else {
            crate::dom::js_to_string(&cmd)
        };
        web::exec_shell_async_impl(&command)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = cmd;
        js_sys::Promise::resolve(&JsValue::from_str(""))
    }
}

#[wasm_bindgen(js_name = writeFileB64)]
pub fn write_file_b64_js(path: JsValue, content: JsValue, callback: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let p = if path.is_undefined() || path.is_null() {
            String::new()
        } else {
            crate::dom::js_to_string(&path)
        };
        let c = if content.is_undefined() {
            "undefined".to_string()
        } else if content.is_null() {
            "null".to_string()
        } else {
            crate::dom::js_to_string(&content)
        };
        web::write_file_b64_impl(&p, &c, callback);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (path, content, callback);
}

#[wasm_bindgen(js_name = switchTab)]
pub fn switch_tab_js(tab_id: JsValue, evt: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::switch_tab(tab_id, evt);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (tab_id, evt);
}

#[wasm_bindgen(js_name = _switchTabNow)]
pub fn switch_tab_now_js(tab_id: JsValue, evt: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let id = crate::dom::js_to_string(&tab_id);
        web::switch_tab_now(&id, evt);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (tab_id, evt);
}

#[wasm_bindgen(js_name = markTabClean)]
pub fn mark_tab_clean_js(tab_id: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let id = crate::dom::js_to_string(&tab_id);
        web::mark_tab_clean_impl(&id);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = tab_id;
}

#[wasm_bindgen(js_name = isTabDirty)]
pub fn is_tab_dirty_js(tab_id: JsValue) -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        let id = crate::dom::js_to_string(&tab_id);
        web::is_tab_dirty_impl(&id)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = tab_id;
        false
    }
}

/// `_tabFormState(tabId)`: `{fields, extra}` snapshot used by the unsaved-tab
/// guard (`saveAdvancedSettingsForm` / `saveNetworkSettingsForm`).
#[wasm_bindgen(js_name = _tabFormState)]
pub fn tab_form_state_js(tab_id: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let id = crate::dom::js_to_string(&tab_id);
        let (json, _extra) = web::tab_form_state(&id);
        match serde_json::from_str::<serde_json::Value>(&json) {
            Ok(v) => crate::to_js(v),
            Err(_) => JsValue::NULL,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = tab_id;
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = closeAllMenus)]
pub fn close_all_menus_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_all_menus();
}

#[wasm_bindgen(js_name = openActionMenu)]
pub fn open_action_menu_js(menu: JsValue, title: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Ok(el) = menu.dyn_into::<web_sys::Element>() {
            web::open_action_menu(
                &el,
                &if title.is_undefined() || title.is_null() {
                    String::new()
                } else {
                    crate::dom::js_to_string(&title)
                },
            );
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (menu, title);
}

#[wasm_bindgen(js_name = closeActionMenu)]
pub fn close_action_menu_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_action_menu();
}

#[wasm_bindgen(js_name = toggleDashMenu)]
pub fn toggle_dash_menu_js(event: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::toggle_dash_menu(&event);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = event;
}

#[wasm_bindgen(js_name = closeDashMenu)]
pub fn close_dash_menu_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_dash_menu();
}

#[wasm_bindgen(js_name = toggleTabMenu)]
pub fn toggle_tab_menu_js(event: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::toggle_tab_menu(&event);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = event;
}

#[wasm_bindgen(js_name = closeTabMenu)]
pub fn close_tab_menu_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_tab_menu();
}

#[wasm_bindgen(js_name = toggleImportAddMenu)]
pub fn toggle_import_add_menu_js(event: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::toggle_import_add_menu(&event);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = event;
}

#[wasm_bindgen(js_name = closeImportAddMenu)]
pub fn close_import_add_menu_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_import_add_menu();
}

#[wasm_bindgen(js_name = openExternalLink)]
pub fn open_external_link_js(event: JsValue, el: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::open_external_link(&event, &el);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (event, el);
}

#[wasm_bindgen(js_name = copyDonateAccount)]
pub fn copy_donate_account_js() {
    #[cfg(target_arch = "wasm32")]
    web::copy_donate_account();
}

#[wasm_bindgen(js_name = loadDonors)]
pub fn load_donors_js() {
    #[cfg(target_arch = "wasm32")]
    web::load_donors();
}

#[wasm_bindgen(js_name = onAboutTabOpened)]
pub fn on_about_tab_opened_js() {
    #[cfg(target_arch = "wasm32")]
    web::about_tab_opened();
}

#[wasm_bindgen(js_name = onDomainStrategyChange)]
pub fn on_domain_strategy_change_js(select: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::on_domain_strategy_change(&select);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = select;
}

#[wasm_bindgen(js_name = syncDomainStrategyForm)]
pub fn sync_domain_strategy_form_js() {
    #[cfg(target_arch = "wasm32")]
    web::sync_domain_strategy_form();
}

#[wasm_bindgen(js_name = _currentDomainStrategy)]
pub fn current_domain_strategy_js() -> String {
    #[cfg(target_arch = "wasm32")]
    {
        let adv = web::adv_json();
        crate::main_logic::current_domain_strategy(&adv).to_string()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        "AsIs".to_string()
    }
}

#[wasm_bindgen(js_name = dropRoutingRule)]
pub fn drop_routing_rule_js(from: f64, to: f64) {
    #[cfg(target_arch = "wasm32")]
    web::drop_routing_rule(from as i64, to as i64);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (from, to);
}

#[wasm_bindgen(js_name = dropCategory)]
pub fn drop_category_js(order: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let names: Vec<String> = crate::dom::js_to_json(&order)
            .map(|v| {
                v.as_array()
                    .map(|a| a.iter().map(mv2r_core::util::js_to_string).collect())
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        web::drop_category(&names);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = order;
}

/// Bootstrap hook called from `webuiInit` after the exported globals are on
/// `window`: wires menu keyboard/click handling, the log timer visibility
/// hooks and the DOM-ready startup sequence when the reference `main.js` is
/// not on the page.
pub fn init() {
    #[cfg(target_arch = "wasm32")]
    web::init();
}

#[cfg(target_arch = "wasm32")]
pub(crate) mod web {
    use super::*;
    use crate::dom;
    use crate::main_logic::{
        about_link, current_domain_strategy, domain_strategy_hint_key, is_valid_about_link,
        is_valid_external_url, normalize_domain_strategy, reorder_profiles, reorder_routing_rules,
    };
    use crate::paths::{run_paths, sh_quote};
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, OnceLock};
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::JsCast;
    use web_sys::Element;

    const IGNORE_TAB_FIELDS: [&str; 4] = [
        "set-runmode",
        "set-shizuku-wifi",
        "set-shizuku-usb",
        "set-shizuku-auto",
    ];
    const DNS_LIST_FIELDS: [&str; 4] = [
        "directDns",
        "directDnsDomains",
        "foreignDns",
        "dnsOutboundDomain",
    ];
    const WRITE_CHUNK: usize = 48000;

    static BASELINES: OnceLock<Mutex<HashMap<String, Baseline>>> = OnceLock::new();
    static GUARD_BUSY: AtomicBool = AtomicBool::new(false);
    static ROUTING_TIMER: OnceLock<Mutex<Option<i32>>> = OnceLock::new();
    static ABOUT_INITED: AtomicBool = AtomicBool::new(false);
    static DONORS_LOADED: AtomicBool = AtomicBool::new(false);
    static DONORS_LOADING: AtomicBool = AtomicBool::new(false);

    fn donors_say(key: &str) {
        let Some(status) = dom::el("donor-status") else {
            return;
        };
        dom::set_bool_prop(status.as_ref(), "hidden", key.is_empty());
        if key.is_empty() {
            return;
        }
        dom::set_attr(&status, "data-i18n", key);
        dom::set_text(&status, &tr(key));
    }

    fn render_donors(donors: &[serde_json::Value]) {
        let Some(list) = dom::el("donor-list") else {
            return;
        };
        dom::set_text(&list, "");
        for d in donors {
            let link = d
                .get("link")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let row = match dom::create(if link.is_empty() { "div" } else { "a" }) {
                Some(r) => r,
                None => continue,
            };
            dom::set_class(&row, "about-donor");
            if !link.is_empty() {
                dom::set_attr(&row, "href", link);
                let row_for_click = row.clone();
                dom::on_event(&row, "click", move |e: web_sys::Event| {
                    if let Ok(f) =
                        dom::get_prop(&e, "preventDefault").dyn_into::<js_sys::Function>()
                    {
                        let _ = f.call0(&e);
                    }
                    let href = dom::call_method(
                        row_for_click.as_ref(),
                        "getAttribute",
                        &[JsValue::from_str("href")],
                    );
                    let url = match href {
                        Some(v) if v.is_truthy() => dom::js_to_string(&v),
                        _ => String::new(),
                    };
                    open_external_url(&url);
                });
            }
            if let Some(name) = dom::create("span") {
                dom::set_class(&name, "about-donor-name");
                dom::set_text(
                    &name,
                    d.get("name")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(""),
                );
                dom::append(&row, &name);
            }
            if let Some(amount) = dom::create("span") {
                dom::set_class(&amount, "about-donor-amount");
                dom::set_text(
                    &amount,
                    d.get("amount")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(""),
                );
                dom::append(&row, &amount);
            }
            dom::append(&list, &row);
        }
    }

    // ---- domain strategy / reorder helpers ------------------------------------------

    static WRITE_SEQ: Mutex<u64> = Mutex::new(0);

    #[derive(Clone)]
    struct Baseline {
        json: String,
        extra: Option<serde_json::Value>,
    }

    fn baselines() -> &'static Mutex<HashMap<String, Baseline>> {
        BASELINES.get_or_init(|| Mutex::new(HashMap::new()))
    }
    fn routing_timer() -> &'static Mutex<Option<i32>> {
        ROUTING_TIMER.get_or_init(|| Mutex::new(None))
    }

    fn tr(key: &str) -> String {
        crate::i18n::tr(key, &[])
    }

    // The WASM page shell keeps `advSettings` in the app_state mirror
    // (`__mvAdvSettings`); go through the same bridge as state_flow so
    // language, domain strategy and rule reorder changes are read back and
    // persisted instead of being written to a no-longer-existing lexical.
    pub(in crate::main_shell) fn adv_json() -> serde_json::Value {
        crate::app_state::adv()
    }

    fn set_adv(v: &serde_json::Value) {
        crate::app_state::set_adv(v);
    }

    fn set_profiles(v: &serde_json::Value) {
        dom::set_prop(&dom::global(), "__mvMainTmp", dom::json_to_js(v));
        let _ = js_sys::eval(
            "try { if (typeof profiles !== 'undefined') profiles = __mvMainTmp; } catch (e) {}",
        );
    }

    macro_rules! set_timeout_ms {
        ($ms:expr, $handler:expr) => {{
            let __cb = Closure::once_into_js($handler);
            let _ = dom::call_global("setTimeout", &[__cb, JsValue::from_f64($ms as f64)]);
        }};
    }

    fn to_base36(mut n: u64) -> String {
        const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
        if n == 0 {
            return "0".to_string();
        }
        let mut out = Vec::new();
        while n > 0 {
            out.push(DIGITS[(n % 36) as usize] as char);
            n /= 36;
        }
        out.reverse();
        out.into_iter().collect()
    }

    fn gen_cb_id(prefix: &str) -> String {
        let now = js_sys::Date::now() as u64;
        let mut x = js_sys::Math::random();
        let mut suffix = String::new();
        for _ in 0..5 {
            x *= 36.0;
            let d = x.floor() as u32;
            suffix.push(b"0123456789abcdefghijklmnopqrstuvwxyz"[(d % 36) as usize] as char);
            x -= d as f64;
        }
        format!("{prefix}_{now}_{suffix}")
    }

    fn trim_js(v: &JsValue) -> String {
        let s = dom::js_to_string(v);
        mv2r_core::util::js_trim(&s).to_string()
    }

    fn call_cb3(cb: &JsValue, out: JsValue, err: JsValue, errno: JsValue) {
        if let Ok(f) = cb.clone().dyn_into::<js_sys::Function>() {
            let _ = f.call3(&JsValue::UNDEFINED, &out, &err, &errno);
        }
    }

    // ---- shell bridge ---------------------------------------------------------------

    pub(crate) fn exec_shell_impl(command: &str, callback: JsValue) {
        if let Some(k) = dom::ksu() {
            if dom::has_method(&k, "exec") {
                let cb_id = gen_cb_id("cb");
                let name = cb_id.clone();
                let cb2 = callback.clone();
                let closure = Closure::<dyn FnMut(JsValue, JsValue, JsValue)>::new(
                    move |errno: JsValue, stdout: JsValue, stderr: JsValue| {
                        let _ = js_sys::Reflect::delete_property(
                            &dom::global(),
                            &JsValue::from_str(&name),
                        );
                        if let Ok(f) = cb2.clone().dyn_into::<js_sys::Function>() {
                            let out = trim_js(&stdout);
                            let err = trim_js(&stderr);
                            let _ = f.call3(
                                &JsValue::UNDEFINED,
                                &JsValue::from_str(&out),
                                &JsValue::from_str(&err),
                                &errno,
                            );
                        }
                    },
                );
                {
                    let f: &js_sys::Function = closure.as_ref().unchecked_ref();
                    dom::set_prop(&dom::global(), &cb_id, JsValue::from(f.clone()));
                }
                closure.forget();
                let _ = dom::call_method(
                    &k,
                    "exec",
                    &[
                        JsValue::from_str(command),
                        JsValue::from_str("{}"),
                        JsValue::from_str(&cb_id),
                    ],
                );
                return;
            }
        }
        toast_impl("window.ksu not available", "error");
        if let Ok(f) = callback.dyn_into::<js_sys::Function>() {
            let _ = f.call3(
                &JsValue::UNDEFINED,
                &JsValue::from_str("ERROR"),
                &JsValue::from_str(""),
                &JsValue::from_f64(1.0),
            );
        }
    }

    pub(crate) fn exec_shell_async_impl(command: &str) -> js_sys::Promise {
        let cmd = command.to_string();
        js_sys::Promise::new(&mut |resolve, _reject| {
            let cb =
                Closure::once_into_js(move |output: JsValue, _err: JsValue, _errno: JsValue| {
                    let out = if output.is_truthy() {
                        trim_js(&output)
                    } else {
                        String::new()
                    };
                    let _ = resolve.call1(&JsValue::UNDEFINED, &JsValue::from_str(&out));
                });
            exec_shell_impl(&cmd, cb);
        })
    }

    struct WriteState {
        encoded: String,
        p: String,
        stage: String,
        pos: Cell<usize>,
        cb: JsValue,
    }

    fn write_step(st: Rc<WriteState>) {
        if st.pos.get() >= st.encoded.len() {
            let cmd = format!(
                "umask 077; base64 -d {} > {}; rc=$?; rm -f {}; [ $rc -eq 0 ] && chmod 600 {}; exit $rc",
                st.stage, st.p, st.stage, st.p
            );
            exec_shell_impl(&cmd, st.cb.clone());
            return;
        }
        let pos = st.pos.get();
        let end = (pos + WRITE_CHUNK).min(st.encoded.len());
        let part = st.encoded[pos..end].to_string();
        let redirect = if pos == 0 { ">" } else { ">>" };
        st.pos.set(end);
        let cmd = format!(
            "umask 077; printf '%s' {} {} {}",
            sh_quote(&part),
            redirect,
            st.stage
        );
        let st2 = st.clone();
        let cb = Closure::once_into_js(move |out: JsValue, err: JsValue, errno: JsValue| {
            if errno.is_truthy() {
                let st3 = st2.clone();
                let rm_cmd = format!("rm -f {}", st2.stage);
                let cb2 = Closure::once_into_js(move |_o: JsValue, _e: JsValue, _n: JsValue| {
                    call_cb3(&st3.cb, out.clone(), err.clone(), errno.clone());
                });
                exec_shell_impl(&rm_cmd, cb2);
            } else {
                write_step(st2);
            }
        });
        exec_shell_impl(&cmd, cb);
    }

    pub(crate) fn write_file_b64_impl(path: &str, content: &str, callback: JsValue) {
        let encoded = crate::utoa_js(content);
        let p = sh_quote(path);
        if encoded.len() <= WRITE_CHUNK {
            let cmd = format!(
                "umask 077; printf '%s' {} | base64 -d > {} && chmod 600 {}",
                sh_quote(&encoded),
                p,
                p
            );
            exec_shell_impl(&cmd, callback);
            return;
        }
        let seq = {
            let mut guard = WRITE_SEQ.lock().unwrap_or_else(|e| e.into_inner());
            *guard += 1;
            *guard
        };
        let stage_raw = format!(
            "{path}.{}{}.b64",
            to_base36(js_sys::Date::now() as u64),
            to_base36(seq)
        );
        let stage = sh_quote(&stage_raw);
        let st = Rc::new(WriteState {
            encoded,
            p,
            stage,
            pos: Cell::new(0),
            cb: callback,
        });
        write_step(st);
    }

    /// Calls the page's global `writeFileB64` (so remote-override / external
    /// overlay wrappers stay in the path); falls back to the Rust writer.
    pub(crate) fn write_file_b64_global(path: &str, content: &str, cb: JsValue) {
        let f = dom::global_prop("writeFileB64");
        let Ok(f) = f.dyn_into::<js_sys::Function>() else {
            write_file_b64_impl(path, content, cb);
            return;
        };
        let _ = f.call3(
            &JsValue::UNDEFINED,
            &JsValue::from_str(path),
            &JsValue::from_str(content),
            &cb,
        );
    }

    // ---- overlays -------------------------------------------------------------------

    pub(crate) fn toast_impl(message: &str, kind: &str) {
        let Some(container) = dom::el("toast-container") else {
            return;
        };
        let Some(toast) = dom::create("div") else {
            return;
        };
        dom::set_class(&toast, &format!("toast-item toast-{kind}"));
        dom::set_prop(&toast, "innerText", JsValue::from_str(message));
        dom::append(&container, &toast);
        let t1 = toast.clone();
        set_timeout_ms!(10, move || {
            let _ = t1.class_list().add_1("show");
        });
        let t2 = toast.clone();
        set_timeout_ms!(3000, move || {
            let _ = t2.class_list().remove_1("show");
            let t3 = t2.clone();
            set_timeout_ms!(300, move || dom::remove(&t3));
        });
    }

    pub fn show_loading(text_key: JsValue) {
        let key = if text_key.is_undefined() || text_key.is_null() {
            String::new()
        } else {
            dom::js_to_string(&text_key)
        };
        let (Some(overlay), Some(text_el)) = (dom::el("loading-overlay"), dom::el("loading-text"))
        else {
            return;
        };
        let lang = crate::i18n::effective_lang();
        let text = match crate::i18n::entry_in(&lang, &key) {
            Some(t) => t.to_string(),
            None => key,
        };
        dom::set_inner_html(&text_el, &text);
        dom::set_style(&overlay, "display", "flex");
    }

    pub fn hide_loading() {
        if let Some(overlay) = dom::el("loading-overlay") {
            dom::set_style(&overlay, "display", "none");
        }
    }

    pub fn show_confirm(message: JsValue, options: JsValue) -> js_sys::Promise {
        js_sys::Promise::new(&mut |resolve, _reject| {
            let (Some(overlay), Some(ok_btn), Some(cancel_btn)) = (
                dom::el("confirm-modal-overlay"),
                dom::el("confirm-modal-ok"),
                dom::el("confirm-modal-cancel"),
            ) else {
                let _ = resolve.call1(&JsValue::UNDEFINED, &JsValue::TRUE);
                return;
            };
            let msg = if message.is_undefined() || message.is_null() {
                String::new()
            } else {
                dom::js_to_string(&message)
            };
            if let Some(m) = dom::el("confirm-modal-message") {
                dom::set_text(&m, &msg);
            }
            let ok_val = dom::get_prop(&options, "okText");
            let ok_text = if ok_val.is_truthy() {
                dom::js_to_string(&ok_val)
            } else {
                tr("confirm_ok")
            };
            let cancel_val = dom::get_prop(&options, "cancelText");
            let cancel_text = if cancel_val.is_truthy() {
                dom::js_to_string(&cancel_val)
            } else {
                tr("confirm_cancel")
            };
            dom::set_text(&ok_btn, &ok_text);
            dom::set_text(&cancel_btn, &cancel_text);
            dom::set_style(&overlay, "display", "flex");
            let overlay_c = overlay.clone();
            let ok_c = ok_btn.clone();
            let cancel_c = cancel_btn.clone();
            let resolve_cell = Rc::new(RefCell::new(Some(resolve)));
            let cleanup: Rc<dyn Fn(JsValue)> = Rc::new(move |result: JsValue| {
                dom::set_style(&overlay_c, "display", "none");
                dom::set_prop(&ok_c, "onclick", JsValue::NULL);
                dom::set_prop(&cancel_c, "onclick", JsValue::NULL);
                if let Some(r) = resolve_cell.borrow_mut().take() {
                    let _ = r.call1(&JsValue::UNDEFINED, &result);
                }
            });
            let c_ok = cleanup.clone();
            let onclick = Closure::once_into_js(move || c_ok(JsValue::TRUE));
            dom::set_prop(&ok_btn, "onclick", onclick);
            let c_no = cleanup;
            let onclick = Closure::once_into_js(move || c_no(JsValue::FALSE));
            dom::set_prop(&cancel_btn, "onclick", onclick);
        })
    }

    pub fn show_choice(message: JsValue, options: JsValue) -> js_sys::Promise {
        js_sys::Promise::new(&mut |resolve, _reject| {
            let (Some(overlay), Some(ok_btn), Some(neutral_btn), Some(cancel_btn)) = (
                dom::el("confirm-modal-overlay"),
                dom::el("confirm-modal-ok"),
                dom::el("confirm-modal-neutral"),
                dom::el("confirm-modal-cancel"),
            ) else {
                let _ = resolve.call1(&JsValue::UNDEFINED, &JsValue::from_str("ok"));
                return;
            };
            let msg = if message.is_undefined() || message.is_null() {
                String::new()
            } else {
                dom::js_to_string(&message)
            };
            if let Some(m) = dom::el("confirm-modal-message") {
                dom::set_text(&m, &msg);
            }
            let text_of = |key: &str| -> String {
                let v = dom::get_prop(&options, key);
                if v.is_undefined() || v.is_null() {
                    String::new()
                } else {
                    dom::js_to_string(&v)
                }
            };
            dom::set_text(&ok_btn, &text_of("okText"));
            dom::set_text(&neutral_btn, &text_of("neutralText"));
            dom::set_text(&cancel_btn, &text_of("cancelText"));
            dom::set_style(&neutral_btn, "display", "");
            let actions = ok_btn.parent_element();
            if let Some(a) = &actions {
                let _ = a.class_list().add_1("choice");
            }
            dom::set_style(&overlay, "display", "flex");
            let overlay_c = overlay.clone();
            let ok_c = ok_btn.clone();
            let neutral_c = neutral_btn.clone();
            let cancel_c = cancel_btn.clone();
            let actions_c = actions.clone();
            let resolve_cell = Rc::new(RefCell::new(Some(resolve)));
            let cleanup: Rc<dyn Fn(JsValue)> = Rc::new(move |result: JsValue| {
                dom::set_style(&overlay_c, "display", "none");
                dom::set_style(&neutral_c, "display", "none");
                if let Some(a) = &actions_c {
                    let _ = a.class_list().remove_1("choice");
                }
                dom::set_prop(&ok_c, "onclick", JsValue::NULL);
                dom::set_prop(&neutral_c, "onclick", JsValue::NULL);
                dom::set_prop(&cancel_c, "onclick", JsValue::NULL);
                if let Some(r) = resolve_cell.borrow_mut().take() {
                    let _ = r.call1(&JsValue::UNDEFINED, &result);
                }
            });
            let c = cleanup.clone();
            let onclick = Closure::once_into_js(move || c(JsValue::from_str("ok")));
            dom::set_prop(&ok_btn, "onclick", onclick);
            let c = cleanup.clone();
            let onclick = Closure::once_into_js(move || c(JsValue::from_str("neutral")));
            dom::set_prop(&neutral_btn, "onclick", onclick);
            let c = cleanup;
            let onclick = Closure::once_into_js(move || c(JsValue::from_str("cancel")));
            dom::set_prop(&cancel_btn, "onclick", onclick);
        })
    }

    // ---- i18n -----------------------------------------------------------------------

    pub fn apply_i18n() {
        let lang = crate::i18n::effective_lang();
        for el in dom::doc_query_all("[data-i18n]") {
            if let Some(key) = el.get_attribute("data-i18n") {
                if let Some(text) = crate::i18n::entry_in(&lang, &key) {
                    dom::set_inner_html(&el, text);
                }
            }
        }
        for el in dom::doc_query_all("[data-i18n-placeholder]") {
            if let Some(key) = el.get_attribute("data-i18n-placeholder") {
                if let Some(text) = crate::i18n::entry_in(&lang, &key) {
                    dom::set_attr(&el, "placeholder", text);
                }
            }
        }
        for el in dom::doc_query_all("[data-i18n-aria]") {
            if let Some(key) = el.get_attribute("data-i18n-aria") {
                if let Some(text) = crate::i18n::entry_in(&lang, &key) {
                    dom::set_attr(&el, "aria-label", text);
                }
            }
        }
        for el in dom::doc_query_all("[data-i18n-title]") {
            if let Some(key) = el.get_attribute("data-i18n-title") {
                if let Some(text) = crate::i18n::entry_in(&lang, &key) {
                    dom::set_attr(&el, "title", text);
                    dom::set_attr(&el, "aria-label", text);
                }
            }
        }
        if let Some(select) = dom::el("lang-select") {
            let adv = adv_json();
            let has_lang = adv
                .get("lang")
                .map(|v| mv2r_core::util::truthy(Some(v)))
                .unwrap_or(false);
            let value = if has_lang {
                lang.clone()
            } else {
                "auto".to_string()
            };
            dom::set_value(&select, &value);
        }
        if let Some(doc) = dom::document() {
            if let Some(root) = doc.document_element() {
                let html_lang = match lang.as_str() {
                    "zh" => "zh-CN",
                    "zh-tw" => "zh-TW",
                    other => other,
                };
                dom::set_attr(&root, "lang", html_lang);
                dom::set_attr(&root, "dir", if lang == "fa" { "rtl" } else { "ltr" });
            }
        }
    }

    fn call_or(name: &str, args: &[JsValue]) -> Option<JsValue> {
        dom::call_global(name, args)
    }

    pub fn change_language(lang_js: JsValue) {
        let lang = dom::js_to_string(&lang_js);
        let mut adv = adv_json();
        if !adv.is_object() {
            adv = serde_json::json!({});
        }
        let new_lang: String;
        if lang == "auto" {
            if let Some(map) = adv.as_object_mut() {
                map.shift_remove("lang");
            }
            new_lang = crate::i18n::detect_system_language_js();
        } else {
            if !crate::i18n::has_language(&lang) {
                return;
            }
            new_lang = lang.clone();
            if let Some(map) = adv.as_object_mut() {
                map.insert("lang".to_string(), serde_json::Value::String(lang));
            }
        }
        set_adv(&adv);
        crate::i18n::set_current_lang(&new_lang);
        dom::set_prop(&dom::global(), "__mvMainTmp", JsValue::from_str(&new_lang));
        let _ = js_sys::eval(
            "try { if (typeof currentLang !== 'undefined') currentLang = __mvMainTmp; } catch (e) {}",
        );
        let wrapped = dom::global_prop("applyI18n");
        if let Ok(f) = wrapped.dyn_into::<js_sys::Function>() {
            let _ = f.call0(&JsValue::UNDEFINED);
        } else {
            apply_i18n();
        }
        for name in [
            "updateLanBypassSummary",
            "updateDnsSummary",
            "updateStatusDisplay",
            "renderProfiles",
        ] {
            let _ = call_or(name, &[]);
        }
        let _ = call_or("saveAdvancedSettingsForm", &[JsValue::TRUE]);
    }

    fn call_or_rust(name: &str, args: &[JsValue], fallback: impl FnOnce()) {
        if let Ok(f) = dom::global_prop(name).dyn_into::<js_sys::Function>() {
            let _ = dom::call_function(&f, &JsValue::UNDEFINED, args);
        } else {
            fallback();
        }
    }

    // ---- unsaved-tab guard + switchTab ----------------------------------------------

    pub(crate) fn tab_form_state(tab_id: &str) -> (String, Option<serde_json::Value>) {
        let mut fields = serde_json::Map::new();
        if let Some(root) = dom::el(tab_id) {
            let els = dom::query_all(&root, "input, select, textarea");
            for (i, el) in els.iter().enumerate() {
                let id = el.get_attribute("id").unwrap_or_default();
                if !id.is_empty() && IGNORE_TAB_FIELDS.contains(&id.as_str()) {
                    continue;
                }
                let typ = dom::string_prop(el, "type");
                if typ == "button" || typ == "submit" || typ == "file" {
                    continue;
                }
                let key = if !id.is_empty() {
                    id
                } else {
                    let name = dom::string_prop(el, "name");
                    if !name.is_empty() {
                        name
                    } else {
                        format!("#{i}")
                    }
                };
                let value = if typ == "checkbox" || typ == "radio" {
                    serde_json::Value::Bool(dom::get_prop(el, "checked").is_truthy())
                } else {
                    serde_json::Value::String(dom::get_value(el))
                };
                fields.insert(key, value);
            }
        }
        let extra = if tab_id == "tab-settings" {
            let adv = adv_json();
            Some(serde_json::Value::Array(
                DNS_LIST_FIELDS
                    .iter()
                    .map(|k| adv.get(*k).cloned().unwrap_or(serde_json::Value::Null))
                    .collect(),
            ))
        } else {
            None
        };
        let mut state = serde_json::Map::new();
        state.insert("fields".to_string(), serde_json::Value::Object(fields));
        state.insert(
            "extra".to_string(),
            extra.clone().unwrap_or(serde_json::Value::Null),
        );
        (
            mv2r_core::util::to_js_json(&serde_json::Value::Object(state)),
            extra,
        )
    }

    pub fn mark_tab_clean_impl(tab_id: &str) {
        if tab_id != "tab-settings" && tab_id != "tab-network" {
            return;
        }
        let (json, extra) = tab_form_state(tab_id);
        baselines()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tab_id.to_string(), Baseline { json, extra });
    }

    pub fn is_tab_dirty_impl(tab_id: &str) -> bool {
        let baseline = baselines()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(tab_id)
            .cloned();
        let Some(b) = baseline else {
            return false;
        };
        let (json, _) = tab_form_state(tab_id);
        json != b.json
    }

    fn active_tab_id() -> Option<String> {
        dom::doc_query_all(".tab-content.active")
            .into_iter()
            .next()
            .and_then(|e| e.get_attribute("id"))
    }

    pub fn switch_tab(tab_id_js: JsValue, evt: JsValue) {
        let tab_id = dom::js_to_string(&tab_id_js);
        let prev = active_tab_id();
        if let Some(prev_id) = prev {
            let guarded = prev_id == "tab-settings" || prev_id == "tab-network";
            if guarded && prev_id != tab_id && is_tab_dirty_impl(&prev_id) {
                if GUARD_BUSY.load(Ordering::Relaxed) {
                    return;
                }
                GUARD_BUSY.store(true, Ordering::Relaxed);
                let msg = tr(if prev_id == "tab-settings" {
                    "confirm_unsaved_traffic"
                } else {
                    "confirm_unsaved_network"
                });
                let options = js_sys::Object::new();
                dom::set_prop(
                    &options,
                    "okText",
                    JsValue::from_str(&tr("btn_unsaved_apply")),
                );
                dom::set_prop(
                    &options,
                    "neutralText",
                    JsValue::from_str(&tr("btn_unsaved_discard")),
                );
                dom::set_prop(
                    &options,
                    "cancelText",
                    JsValue::from_str(&tr("btn_unsaved_stay")),
                );
                let promise = show_choice(JsValue::from_str(&msg), options.into());
                let prev_c = prev_id.clone();
                let tab_c = tab_id.clone();
                let on_ok = move |choice: JsValue| {
                    GUARD_BUSY.store(false, Ordering::Relaxed);
                    let c = dom::js_to_string(&choice);
                    if c == "cancel" {
                        return;
                    }
                    if c == "ok" {
                        let name = if prev_c == "tab-settings" {
                            "saveAdvancedSettingsForm"
                        } else {
                            "saveNetworkSettingsForm"
                        };
                        if let Ok(f) = dom::global_prop(name).dyn_into::<js_sys::Function>() {
                            if let Some(r) = dom::call_function(&f, &JsValue::UNDEFINED, &[]) {
                                if r.as_bool() == Some(false) {
                                    return;
                                }
                            }
                        }
                    } else {
                        if prev_c == "tab-settings" {
                            let extra = baselines()
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(&prev_c)
                                .and_then(|b| b.extra.clone());
                            if let Some(serde_json::Value::Array(arr)) = extra {
                                let mut adv = adv_json();
                                if let Some(map) = adv.as_object_mut() {
                                    for (i, k) in DNS_LIST_FIELDS.iter().enumerate() {
                                        if let Some(v) = arr.get(i) {
                                            map.insert((*k).to_string(), v.clone());
                                        }
                                    }
                                }
                                set_adv(&adv);
                            }
                        }
                        if let Ok(f) = dom::global_prop("bindSettingsToFormView")
                            .dyn_into::<js_sys::Function>()
                        {
                            let _ = f.call0(&JsValue::UNDEFINED);
                        }
                    }
                    mark_tab_clean_impl(&prev_c);
                    switch_tab_now(&tab_c, JsValue::UNDEFINED);
                };
                let on_err = move |_e: JsValue| {
                    GUARD_BUSY.store(false, Ordering::Relaxed);
                };
                dom::promise_then(&promise, on_ok, on_err);
                return;
            }
        }
        switch_tab_now(&tab_id, evt);
    }

    pub fn switch_tab_now(tab_id: &str, evt: JsValue) {
        let prev = active_tab_id();
        for el in dom::doc_query_all(".tab-content") {
            let _ = el.class_list().remove_1("active");
        }
        for el in dom::doc_query_all(".tab-menu-item") {
            let _ = el.class_list().remove_1("active");
            dom::remove_attr(&el, "aria-current");
        }
        let Some(target) = dom::el(tab_id) else {
            return;
        };
        let _ = target.class_list().add_1("active");
        let current_target = dom::get_prop(&evt, "currentTarget");
        let trigger: Option<Element> = if current_target.is_truthy() {
            current_target.dyn_into::<Element>().ok()
        } else {
            dom::document().and_then(|doc| {
                doc.query_selector(&format!(".tab-menu-item[data-tab=\"{tab_id}\"]"))
                    .ok()
                    .flatten()
            })
        };
        if let Some(t) = trigger {
            let _ = t.class_list().add_1("active");
            dom::set_attr(&t, "aria-current", "page");
        }

        if tab_id == "tab-log" {
            crate::logtab::start_log_auto_refresh();
        } else {
            crate::logtab::stop_log_auto_refresh();
        }

        if tab_id == "tab-latency" {
            if prev.as_deref() != Some("tab-latency") {
                let _ = call_or("startLatencyMonitor", &[]);
            }
            let _ = call_or("syncIpHunterState", &[]);
        } else if prev.as_deref() == Some("tab-latency") {
            let _ = call_or("stopLatencyMonitor", &[]);
        }

        if tab_id == "tab-traffic" {
            if prev.as_deref() != Some("tab-traffic") {
                let _ = call_or("startTrafficMonitor", &[]);
            }
        } else if prev.as_deref() == Some("tab-traffic") {
            let _ = call_or("stopTrafficPolling", &[]);
        }

        if tab_id == "tab-routing" {
            let _ = call_or("renderRoutingRules", &[]);
        }

        if tab_id == "tab-settings" {
            let checked = dom::el("set-exposesocks")
                .map(|e| dom::get_prop(&e, "checked").is_truthy())
                .unwrap_or(false);
            if checked {
                let _ = call_or("refreshExposeSocksInfo", &[]);
            }
        }

        if tab_id == "tab-network" && prev.as_deref() != Some("tab-network") {
            let value = dom::el("set-upstreamiface")
                .map(|e| dom::get_value(&e))
                .map(|s| JsValue::from_str(&s))
                .unwrap_or(JsValue::UNDEFINED);
            if let Ok(f) =
                dom::global_prop("refreshUpstreamIfaceOptions").dyn_into::<js_sys::Function>()
            {
                let on_built = Closure::once_into_js(move || mark_tab_clean_impl("tab-network"));
                let _ = f.call2(&JsValue::UNDEFINED, &value, &on_built);
            }
        }
        if prev.as_deref() != Some(tab_id) && (tab_id == "tab-settings" || tab_id == "tab-network")
        {
            mark_tab_clean_impl(tab_id);
        }

        if tab_id == "tab-hosts" {
            call_or_rust("onHostsTabOpened", &[], || {
                crate::hoststab::on_hosts_tab_opened_js();
            });
        }
        if tab_id == "tab-exclude" {
            let _ = call_or("onExcludeTabOpened", &[]);
        }
        if tab_id == "tab-access" {
            let _ = call_or("renderAccessTab", &[]);
        }
        if tab_id == "tab-about" {
            call_or_rust("onAboutTabOpened", &[], about_tab_opened);
        }
    }

    // ---- menus ----------------------------------------------------------------------

    pub fn close_import_add_menu() {
        if let Some(d) = dom::el("import-add-dropdown") {
            let _ = d.class_list().remove_1("show");
        }
    }

    pub fn close_dash_menu() {
        if let Some(m) = dom::el("dash-more-menu") {
            let _ = m.class_list().remove_1("show");
        }
        if let Some(b) = dom::el("dash-more-btn") {
            dom::set_attr(&b, "aria-expanded", "false");
        }
    }

    pub fn close_tab_menu() {
        if let Some(m) = dom::el("tab-menu") {
            let _ = m.class_list().remove_1("show");
        }
        if let Some(b) = dom::el("tab-menu-btn") {
            dom::set_attr(&b, "aria-expanded", "false");
        }
    }

    pub fn close_all_menus() {
        close_action_menu();
        for el in dom::doc_query_all(".category-dropdown-menu") {
            let _ = el.class_list().remove_1("show");
        }
        for el in dom::doc_query_all(".node-dropdown-menu") {
            let _ = el.class_list().remove_1("show");
        }
        close_import_add_menu();
        close_dash_menu();
        close_tab_menu();
    }

    // Category and node menus are moved into a full-screen overlay while open,
    // and put back next to their [⋮] button when closed.
    struct ActionMenuState {
        menu: Element,
        home: JsValue,
        heading: Option<Element>,
        _onclick: Closure<dyn FnMut(web_sys::Event)>,
    }

    thread_local! {
        static ACTION_MENU: RefCell<Option<ActionMenuState>> = const { RefCell::new(None) };
    }

    pub fn open_action_menu(menu: &Element, title: &str) {
        let Some(overlay) = dom::el("action-menu-overlay") else {
            return;
        };
        let Some(heading) = dom::create("div") else {
            return;
        };
        dom::set_class(&heading, "action-menu-title");
        dom::set_text(&heading, title);
        let heading_el = if !title.is_empty() {
            let _ = dom::call_method(menu.as_ref(), "prepend", &[heading.clone().into()]);
            Some(heading)
        } else {
            None
        };
        let home = dom::get_prop(menu.as_ref(), "parentNode");
        // A tap on the title or padding must not reach the document handler that closes menus.
        let onclick = Closure::<dyn FnMut(web_sys::Event)>::new(move |e: web_sys::Event| {
            let target = dom::get_prop(&e, "target");
            let closest = dom::call_method(&target, "closest", &[JsValue::from_str("button")]);
            let is_button = closest.map(|v| v.is_truthy()).unwrap_or(false);
            if !is_button {
                stop_propagation(&e);
            }
        });
        dom::set_prop(menu.as_ref(), "onclick", onclick.as_ref().clone().into());
        dom::append(&overlay, menu);
        let _ = menu.class_list().add_1("show");
        dom::set_prop(menu.as_ref(), "scrollTop", JsValue::from_f64(0.0));
        dom::set_style(&overlay, "display", "flex");
        if let Some(prev) = ACTION_MENU.with(|slot| slot.borrow_mut().take()) {
            dom::set_prop(prev.menu.as_ref(), "onclick", JsValue::NULL);
        }
        ACTION_MENU.with(|slot| {
            *slot.borrow_mut() = Some(ActionMenuState {
                menu: menu.clone(),
                home,
                heading: heading_el,
                _onclick: onclick,
            });
        });
    }

    pub fn close_action_menu() {
        let state = ACTION_MENU.with(|slot| slot.borrow_mut().take());
        let Some(state) = state else {
            return;
        };
        dom::set_prop(state.menu.as_ref(), "onclick", JsValue::NULL);
        let _ = state.menu.class_list().remove_1("show");
        if let Some(h) = &state.heading {
            dom::remove(h);
        }
        // `home` may be detached after a re-render; then both are simply dropped.
        if let Ok(home) = state.home.clone().dyn_into::<Element>() {
            dom::append(&home, &state.menu);
        }
        if let Some(overlay) = dom::el("action-menu-overlay") {
            dom::set_style(&overlay, "display", "none");
        }
    }

    fn stop_propagation(evt: &JsValue) {
        if let Ok(f) = dom::get_prop(evt, "stopPropagation").dyn_into::<js_sys::Function>() {
            let _ = f.call0(evt);
        }
    }

    pub fn toggle_dash_menu(evt: &JsValue) {
        stop_propagation(evt);
        let Some(menu) = dom::el("dash-more-menu") else {
            return;
        };
        let is_open = menu.class_list().contains("show");
        close_all_menus();
        if !is_open {
            let _ = menu.class_list().add_1("show");
            if let Some(b) = dom::el("dash-more-btn") {
                dom::set_attr(&b, "aria-expanded", "true");
            }
        }
    }

    pub fn toggle_tab_menu(evt: &JsValue) {
        stop_propagation(evt);
        let Some(menu) = dom::el("tab-menu") else {
            return;
        };
        let is_open = menu.class_list().contains("show");
        close_all_menus();
        if !is_open {
            let _ = menu.class_list().add_1("show");
            if let Some(b) = dom::el("tab-menu-btn") {
                dom::set_attr(&b, "aria-expanded", "true");
            }
            let current = dom::query_one(&menu, ".tab-menu-item.active")
                .or_else(|| dom::query_one(&menu, ".tab-menu-item"));
            if let Some(c) = current {
                dom::focus(&c);
            }
        }
    }

    pub fn toggle_import_add_menu(evt: &JsValue) {
        stop_propagation(evt);
        let Some(dropdown) = dom::el("import-add-dropdown") else {
            return;
        };
        let is_open = dropdown.class_list().contains("show");
        close_all_menus();
        if !is_open {
            let _ = dropdown.class_list().add_1("show");
        }
    }

    // ---- About tab ------------------------------------------------------------------

    pub fn about_tab_opened() {
        // Tried again on the next visit until it succeeds.
        if !DONORS_LOADED.load(Ordering::Relaxed) {
            load_donors();
        }
        if ABOUT_INITED.swap(true, Ordering::Relaxed) {
            return;
        }
        let bank = mv2r_core::settings::donate_bank();
        let bank_str = |key: &str| -> String {
            bank.get(key)
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        if let Some(el) = dom::el("donate-bank-name") {
            dom::set_text(&el, &bank_str("bank"));
        }
        if let Some(el) = dom::el("donate-bank-account") {
            dom::set_text(&el, &bank_str("account"));
        }
        if let Some(el) = dom::el("donate-bank-holder") {
            dom::set_text(&el, &bank_str("holder"));
        }
        for el in dom::doc_query_all("[data-about-link]") {
            let key = el.get_attribute("data-about-link").unwrap_or_default();
            let url = about_link(&key).unwrap_or("");
            if !is_valid_about_link(url) {
                dom::set_bool_prop(&el, "hidden", true);
                continue;
            }
            dom::set_bool_prop(&el, "hidden", false);
            dom::set_prop(&el, "href", JsValue::from_str(url));
        }
        let moddir = run_paths().moddir;
        let prop = format!("{moddir}/module.prop");
        let cmd = format!("grep -m1 '^version=' {} | cut -d= -f2-", sh_quote(&prop));
        exec_shell_cb!(&cmd, move |out: JsValue, _err: JsValue, _errno: JsValue| {
            let raw = if out.is_truthy() {
                dom::js_to_string(&out)
            } else {
                String::new()
            };
            let version = mv2r_core::util::js_trim(&raw).to_string();
            if version.is_empty() || version == "ERROR" {
                return;
            }
            if let Some(el) = dom::el("about-version") {
                dom::set_text(&el, &version);
            }
            if let Some(row) = dom::el("about-version-row") {
                dom::set_bool_prop(&row, "hidden", false);
            }
        });
    }

    pub fn open_external_link(evt: &JsValue, el: &JsValue) {
        if let Ok(f) = dom::get_prop(evt, "preventDefault").dyn_into::<js_sys::Function>() {
            let _ = f.call0(evt);
        }
        let href = dom::call_method(el, "getAttribute", &[JsValue::from_str("href")]);
        let url = match href {
            Some(v) if v.is_truthy() => dom::js_to_string(&v),
            _ => String::new(),
        };
        open_external_url(&url);
    }

    fn open_external_url(url: &str) {
        if !is_valid_external_url(url) {
            return;
        }
        let url = url.to_string();
        let cmd = format!(
            "am start --user 0 -a android.intent.action.VIEW -d {} >/dev/null 2>&1 && echo ok",
            sh_quote(&url)
        );
        let opened = url.clone();
        exec_shell_cb!(&cmd, move |out: JsValue, _err: JsValue, _errno: JsValue| {
            let got = if out.is_truthy() {
                dom::js_to_string(&out)
            } else {
                String::new()
            };
            if got != "ok" {
                if let Some(w) = dom::window() {
                    let wv: &JsValue = w.as_ref();
                    let _ = dom::call_method(
                        wv,
                        "open",
                        &[
                            JsValue::from_str(&opened),
                            JsValue::from_str("_blank"),
                            JsValue::from_str("noopener"),
                        ],
                    );
                }
            }
        });
    }

    // ---- donations --------------------------------------------------------------------

    pub fn copy_donate_account() {
        let account = mv2r_core::settings::donate_bank()
            .get("account")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        let nav = dom::global_prop("navigator");
        let clip = dom::get_prop(&nav, "clipboard");
        let result = if clip.is_object() {
            dom::call_method_result(&clip, "writeText", &[JsValue::from_str(&account)])
        } else {
            Err(JsValue::from_str("clipboard unavailable"))
        };
        match result {
            Ok(promise) if dom::has_method(&promise, "then") => {
                let _ = dom::promise_then(
                    &promise,
                    |_| {
                        dom::show_toast(&tr("about_donate_copied"), Some("success"));
                    },
                    |_| {
                        dom::show_toast(&tr("about_donate_copy_failed"), Some("error"));
                    },
                );
            }
            Ok(_) => dom::show_toast(&tr("about_donate_copied"), Some("success")),
            Err(_) => dom::show_toast(&tr("about_donate_copy_failed"), Some("error")),
        }
    }

    pub fn load_donors() {
        if DONORS_LOADING.swap(true, Ordering::Relaxed) {
            return;
        }
        crate::js_async::spawn(async {
            let url = mv2r_core::settings::donation_list_url();
            let retry = dom::el("donor-retry");
            if let Some(r) = &retry {
                dom::set_bool_prop(r.as_ref(), "hidden", true);
            }
            donors_say("about_donors_loading");
            let socks = crate::web_common::socks_if_running().await;
            let opts = serde_json::json!({
                "url": url,
                "socks": socks,
                "maxBytes": 1024 * 1024
            });
            let res = crate::state_flow::web::http_request_value(opts).await;
            let ok = res
                .get("ok")
                .map(|v| mv2r_core::util::truthy(Some(v)))
                .unwrap_or(false);
            let body = res
                .get("body")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let donors = if ok {
                crate::main_logic::parse_donors(body)
            } else {
                None
            };
            match donors {
                None => {
                    donors_say("about_donors_failed");
                    if let Some(r) = dom::el("donor-retry") {
                        dom::set_bool_prop(r.as_ref(), "hidden", false);
                    }
                }
                Some(list) => {
                    render_donors(&list);
                    donors_say(if list.is_empty() {
                        "about_donors_empty"
                    } else {
                        ""
                    });
                    DONORS_LOADED.store(true, Ordering::Relaxed);
                }
            }
            DONORS_LOADING.store(false, Ordering::Relaxed);
        });
    }

    // ---- domain strategy / reorder helpers ------------------------------------------

    pub fn sync_domain_strategy_form() {
        let adv = adv_json();
        let value = current_domain_strategy(&adv);
        if let Some(select) = dom::el("set-domain-strategy") {
            dom::set_value(&select, value);
        }
        if let Some(hint) = dom::el("domain-strategy-hint") {
            let key = domain_strategy_hint_key(value);
            dom::set_attr(&hint, "data-i18n", key);
            dom::set_inner_html(&hint, &tr(key));
        }
    }

    pub fn on_domain_strategy_change(select: &JsValue) {
        let raw = dom::get_prop(select, "value");
        let raw_s = if raw.is_undefined() || raw.is_null() {
            String::new()
        } else {
            dom::js_to_string(&raw)
        };
        let value = normalize_domain_strategy(&raw_s);
        let mut adv = adv_json();
        if !adv.is_object() {
            adv = serde_json::json!({});
        }
        if let Some(map) = adv.as_object_mut() {
            map.insert(
                "domainStrategy".to_string(),
                serde_json::Value::String(value.to_string()),
            );
        }
        set_adv(&adv);
        sync_domain_strategy_form();
        let _ = call_or("persistRoutingRules", &[]);
    }

    pub(crate) fn clear_routing_persist_timer() {
        if let Some(id) = routing_timer()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = dom::call_global("clearTimeout", &[JsValue::from_f64(id as f64)]);
        }
    }

    pub(crate) fn schedule_routing_persist(ms: i32) {
        clear_routing_persist_timer();
        let cb = Closure::once_into_js(move || {
            crate::routing_tab::persist_routing_rules_impl();
        });
        let func: &js_sys::Function = cb.unchecked_ref();
        let id = dom::call_global(
            "setTimeout",
            &[JsValue::from(func.clone()), JsValue::from_f64(ms as f64)],
        )
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0) as i32;
        if id != 0 {
            *routing_timer().lock().unwrap_or_else(|e| e.into_inner()) = Some(id);
        }
    }

    pub fn drop_routing_rule(from: i64, to: i64) {
        let mut adv = adv_json();
        if !reorder_routing_rules(&mut adv, from, to) {
            return;
        }
        set_adv(&adv);
        let _ = call_or("renderRoutingRules", &[]);
        if let Some(id) = routing_timer()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = dom::call_global("clearTimeout", &[JsValue::from_f64(id as f64)]);
        }
        let cb = Closure::once_into_js(move || {
            let _ = call_or("persistRoutingRules", &[]);
        });
        let func: &js_sys::Function = cb.unchecked_ref();
        let id = dom::call_global(
            "setTimeout",
            &[JsValue::from(func.clone()), JsValue::from_f64(800.0)],
        )
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0) as i32;
        if id != 0 {
            *routing_timer().lock().unwrap_or_else(|e| e.into_inner()) = Some(id);
        }
    }

    pub fn drop_category(order: &[String]) {
        let mut profiles =
            dom::lexical_json("JSON.stringify(profiles)").unwrap_or_else(|| serde_json::json!({}));
        if !reorder_profiles(&mut profiles, order) {
            return;
        }
        set_profiles(&profiles);
        let _ = call_or("saveProfiles", &[]);
        let _ = call_or("renderProfiles", &[]);
    }

    // ---- init -----------------------------------------------------------------------

    fn run_post_load() {
        if let Ok(f) = dom::global_prop("applyI18n").dyn_into::<js_sys::Function>() {
            let _ = f.call0(&JsValue::UNDEFINED);
        } else {
            apply_i18n();
        }
        for name in [
            "applyRunModeUi",
            "updateStatusDisplay",
            "_migrateNodeIds",
            "renderProfiles",
            "syncAutocheckList",
            "sioAfterReload",
            "importPendingSublist",
            "checkDeepLink",
            "checkProviderSync",
            "checkProviderAdd",
            "checkProviderInfo",
            "checkProviderConnect",
            "checkExternalRequest",
            "extReconcile",
            "renderExtBanner",
        ] {
            let _ = call_or(name, &[]);
        }
    }

    // The app header's height depends on language and font size; section title
    // bars stick right below it.
    fn init_app_header_height() {
        let Some(doc) = dom::document() else {
            return;
        };
        let Ok(Some(header)) = doc.query_selector(".container > header") else {
            return;
        };
        let ro_ctor = dom::global_prop("ResizeObserver");
        let Ok(ro_fn) = ro_ctor.dyn_into::<js_sys::Function>() else {
            return;
        };
        let header_c = header.clone();
        // Round down: a fraction of a pixel under the header is hidden, a
        // fraction of a pixel below it is a gap.
        let cb = Closure::<dyn FnMut(js_sys::Array, JsValue)>::new(
            move |_entries: js_sys::Array, _obs: JsValue| {
                let rect = dom::call_method(header_c.as_ref(), "getBoundingClientRect", &[]);
                let h = rect
                    .and_then(|r| dom::get_prop(&r, "height").as_f64())
                    .unwrap_or(0.0);
                let px = format!("{}px", h.floor() as i64);
                if let Some(root) = dom::document().and_then(|d| d.document_element()) {
                    let root_js: JsValue = root.into();
                    let style = dom::get_prop(&root_js, "style");
                    let _ = dom::call_method(
                        &style,
                        "setProperty",
                        &[JsValue::from_str("--app-header-h"), JsValue::from_str(&px)],
                    );
                }
            },
        );
        let args = js_sys::Array::of1(&cb.into_js_value());
        let Ok(obs) = js_sys::Reflect::construct(&ro_fn, &args) else {
            return;
        };
        let opts = js_sys::Object::new();
        let _ = js_sys::Reflect::set(
            &opts,
            &JsValue::from_str("box"),
            &JsValue::from_str("border-box"),
        );
        let _ = dom::call_method(&obs, "observe", &[header.into(), opts.into()]);
    }

    pub fn init() {
        init_app_header_height();
        if let Some(doc) = dom::document() {
            let doc_k = doc.clone();
            let keydown = Closure::<dyn FnMut(web_sys::Event)>::new(move |e: web_sys::Event| {
                let key = dom::string_prop(&e, "key");
                if key == "Escape" {
                    close_action_menu();
                    let open = dom::el("dash-more-menu")
                        .map(|m| m.class_list().contains("show"))
                        .unwrap_or(false);
                    if open {
                        close_dash_menu();
                        if let Some(b) = dom::el("dash-more-btn") {
                            dom::focus(&b);
                        }
                    }
                }
                let Some(menu) = dom::el("tab-menu") else {
                    return;
                };
                if !menu.class_list().contains("show") {
                    return;
                }
                let items = dom::query_all(&menu, ".tab-menu-item");
                if key == "Escape" {
                    close_tab_menu();
                    if let Some(b) = dom::el("tab-menu-btn") {
                        dom::focus(&b);
                    }
                    return;
                }
                let active = dom::get_prop(&doc_k, "activeElement");
                let mut i: i64 = -1;
                for (idx, item) in items.iter().enumerate() {
                    let iv: &JsValue = item.as_ref();
                    if js_sys::Object::is(iv, &active) {
                        i = idx as i64;
                        break;
                    }
                }
                let len = items.len() as i64;
                let next: i64 = match key.as_str() {
                    "ArrowDown" => {
                        if len > 0 {
                            (i + 1).rem_euclid(len)
                        } else {
                            -1
                        }
                    }
                    "ArrowUp" => {
                        if len > 0 {
                            (i - 1).rem_euclid(len)
                        } else {
                            -1
                        }
                    }
                    "Home" => {
                        if len > 0 {
                            0
                        } else {
                            -1
                        }
                    }
                    "End" => len - 1,
                    _ => -1,
                };
                if next >= 0 {
                    e.prevent_default();
                    if let Some(item) = items.get(next as usize) {
                        dom::focus(item);
                    }
                }
            });
            let target: &web_sys::EventTarget = doc.unchecked_ref();
            let _ = target
                .add_event_listener_with_callback("keydown", keydown.as_ref().unchecked_ref());
            keydown.forget();

            let doc_click = doc.clone();
            dom::add_listener(&doc_click, "click", |_| close_all_menus());
            if !dom::global_prop("loadState").is_function() {
                let doc_vis = doc.clone();
                dom::add_listener(&doc, "visibilitychange", move |_| {
                    crate::logtab::visibility_changed(doc_vis.hidden());
                });
            }
        }
        // DOM-ready startup: when the reference main.js is still on the page it
        // owns the DOMContentLoaded -> loadState() sequence (and its own
        // visibilitychange/pagehide handlers call the exported log timers);
        // once it is gone this bootstrap runs those hooks itself.
        let has_js_load_state = dom::global_prop("loadState").is_function();
        if !has_js_load_state {
            if let Some(win) = dom::window() {
                let target: &web_sys::EventTarget = win.unchecked_ref();
                dom::add_listener(target, "pagehide", |_| {
                    crate::logtab::stop_log_auto_refresh();
                });
            }
            let state = dom::document().map(|d| d.ready_state()).unwrap_or_default();
            if state == "loading" {
                if let Some(doc) = dom::document() {
                    dom::add_listener(&doc, "DOMContentLoaded", |_| {
                        set_timeout_ms!(0, run_post_load);
                    });
                }
            } else {
                set_timeout_ms!(0, run_post_load);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn module_compiles() {
        // DOM glue is wasm32-only; pure helpers are tested in main_logic.rs.
        assert_eq!(crate::main_logic::normalize_domain_strategy("x"), "AsIs");
    }
}
