//! `main.js` Traffic / Network settings tabs, DNS list modal, run-mode UI and
//! the expose-SOCKS5 / LAN-bypass / bypass-interface forms (U9 batch 5).
//!
//! Exported page globals: `applyRunModeUi`, `refreshSocksLoopbackUi`,
//! `rerollSocksLoopbackUi`, `changeRunMode`, `refreshExposeSocksInfo`,
//! `updateExposeSocksInfo`, `migrateDnsSettings`, `openDnsModal`,
//! `closeDnsModal`, `saveDnsModal`, `_buildDnsCard`, `_buildDnsItem`, `_dnsEl`,
//! `_dnsIconBtn`, `resetTrafficSettings`, `saveNetworkSettingsForm`,
//! `updateTetherOffloadWarning`, `refreshUpstreamIfaceOptions`,
//! `migrateLanBypassSetting`, `renderLanBypassList`, `setLanBypassAll`,
//! `updateLanBypassSummary`, `collectLanProxyCidrs`, `syncBypassIfaceState`,
//! `applyBypassIfaceForm`.

use mv2r_core::settings as core_settings;
use mv2r_core::settings_migrate;
use mv2r_core::util::{js_to_string, js_trim, truthy};
use mv2r_core::webui_misc;
use serde_json::Value;
use wasm_bindgen::prelude::*;

pub const GATEWAY_LOCAL_HOST: &str = "gateway.local";
pub const VPN_IFACE_PATTERN: &str = "tun+";
pub const TUN_NAME_UI: &str = "xraytun0";
pub const BYPASS_IFACE_DEFAULT: &str = "tailscale0,wt0";

#[derive(Debug, Clone, Copy)]
pub struct DnsListDef {
    pub key: &'static str,
    pub field: &'static str,
    pub title: &'static str,
    pub desc: &'static str,
    pub ph: &'static str,
}

pub const DNS_LIST_DEFS: [DnsListDef; 4] = [
    DnsListDef {
        key: "direct",
        field: "directDns",
        title: "dns_card_direct",
        desc: "dns_card_direct_desc",
        ph: "quic+local://223.5.5.5",
    },
    DnsListDef {
        key: "domains",
        field: "directDnsDomains",
        title: "dns_card_domains",
        desc: "dns_card_domains_desc",
        ph: "geosite:cn",
    },
    DnsListDef {
        key: "proxy",
        field: "foreignDns",
        title: "dns_card_proxy",
        desc: "dns_card_proxy_desc",
        ph: "https://8.8.8.8/dns-query",
    },
    DnsListDef {
        key: "outbound",
        field: "dnsOutboundDomain",
        title: "dns_card_outbound",
        desc: "dns_card_outbound_desc",
        ph: "localdns",
    },
];

pub fn def_by_key(key: &str) -> Option<&'static DnsListDef> {
    DNS_LIST_DEFS.iter().find(|d| d.key == key)
}

/// `_DNS_SVG(inner)`.
pub fn dns_svg(inner: &str) -> String {
    format!(
        "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\">{inner}</svg>"
    )
}

pub fn dns_icon_edit() -> String {
    dns_svg("<path d=\"M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7\"/><path d=\"M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z\"/>")
}

pub fn dns_icon_check() -> String {
    dns_svg("<polyline points=\"20 6 9 17 4 12\"/>")
}

pub fn dns_icon_plus() -> String {
    dns_svg("<line x1=\"12\" y1=\"5\" x2=\"12\" y2=\"19\"/><line x1=\"5\" y1=\"12\" x2=\"19\" y2=\"12\"/>")
}

pub fn dns_icon_delete() -> String {
    dns_svg("<polyline points=\"3 6 5 6 21 6\"/><path d=\"M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6\"/><path d=\"M10 11v6\"/><path d=\"M14 11v6\"/><path d=\"M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2\"/>")
}

// ---------------------------------------------------------------------------
// pure DNS modal draft operations
// ---------------------------------------------------------------------------

pub fn parse_dns_vec(raw: &str) -> Vec<String> {
    settings_migrate::parse_dns_entries(Some(&Value::String(raw.to_string())))
}

fn push_unique(out: &mut Vec<String>, s: String) {
    if !out.iter().any(|x| x == &s) {
        out.push(s);
    }
}

/// `[...new Set([...dnsDraft[key], ...toAdd])]`.
pub fn dns_add_entries(current: &[String], add: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in current.iter().chain(add.iter()) {
        push_unique(&mut out, s.clone());
    }
    out
}

/// Edit one item: `next.splice(idx, 1, ...parts)` then dedupe.
pub fn dns_splice_entries(current: &[String], idx: usize, parts: &[String]) -> Vec<String> {
    let mut spliced: Vec<String> = Vec::new();
    let mut inserted = false;
    for (i, s) in current.iter().enumerate() {
        if i == idx {
            for p in parts {
                spliced.push(p.clone());
            }
            inserted = true;
            continue;
        }
        spliced.push(s.clone());
    }
    if !inserted {
        for p in parts {
            spliced.push(p.clone());
        }
    }
    let mut out = Vec::new();
    for s in spliced {
        push_unique(&mut out, s);
    }
    out
}

/// Delete entry at `idx`.
pub fn dns_remove_entry(current: &[String], idx: usize) -> Vec<String> {
    current
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != idx)
        .map(|(_, s)| s.clone())
        .collect()
}

// ---------------------------------------------------------------------------
// expose SOCKS / upstream iface / LAN bypass / bypass-iface pure helpers
// ---------------------------------------------------------------------------

/// `updateExposeSocksInfo` port label.
pub fn expose_socks_port_display(raw: &str) -> String {
    let t = js_trim(raw);
    if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(n) = t.parse::<u64>() {
            if n >= core_settings::EXPOSE_SOCKS_PORT_MIN as u64
                && n <= core_settings::EXPOSE_SOCKS_PORT_MAX as u64
            {
                return n.to_string();
            }
        }
    }
    "xxxxx".to_string()
}

/// Rows rendered by `updateExposeSocksInfo`: `{text, title}` (title `None` for
/// the `gateway.local` row).
pub fn expose_socks_rows(addrs: &[Value], port: &str) -> Vec<(String, Option<String>)> {
    let mut rows = Vec::new();
    rows.push((format!("{GATEWAY_LOCAL_HOST}:{port}"), None));
    for a in addrs {
        let addr = a.get("addr").map(js_to_string).unwrap_or_default();
        let v6 = a.get("v6").map(|v| truthy(Some(v))).unwrap_or(false);
        let text = if v6 {
            format!("[{addr}]:{port}")
        } else {
            format!("{addr}:{port}")
        };
        let iface = a
            .get("iface")
            .filter(|v| truthy(Some(v)))
            .map(js_to_string)
            .filter(|s| !s.is_empty());
        rows.push((text, iface));
    }
    rows
}

/// `refreshUpstreamIfaceOptions` command (shell loop over `/sys/class/net`).
pub fn upstream_iface_list_cmd(tun_name: &str) -> String {
    format!(
        "for i in /sys/class/net/*; do n=${{i##*/}}; case \"$n\" in lo|{tun_name}|dummy*|ifb*|sit*|ip6tnl*|ip_vti*|ip6_vti*|ip6gre*|gre*|erspan*|bond*|tunl*) continue ;; esac; echo \"$n\"; done"
    )
}

/// `refreshUpstreamIfaceOptions` output filter.
pub fn parse_upstream_iface_names(out: &str) -> Vec<String> {
    parse_upstream_iface_names_mode(out, false)
}

/// `refreshUpstreamIfaceOptions` output filter with the PC backend flag
/// (`isIfaceName` allows 1..256 chars on the PC backend).
pub fn parse_upstream_iface_names_mode(out: &str, pc: bool) -> Vec<String> {
    let raw = if out.is_empty() || out == "ERROR" {
        ""
    } else {
        out
    };
    raw.split('\n')
        .map(js_trim)
        .filter(|s| webui_misc::is_iface_name(s, pc))
        .map(str::to_string)
        .collect()
}

/// `syncBypassIfaceState` parsed shell output -> `(enabled, input value)`.
pub fn bypass_iface_state(output: &str) -> (bool, String) {
    let lines: Vec<&str> = output.split('\n').collect();
    let first = lines.first().map(|s| js_trim(s)).unwrap_or("");
    let file_enabled = first == "1";
    let rest = if lines.len() > 1 {
        lines[1..].join("\n")
    } else {
        String::new()
    };
    let sanitized = webui_misc::sanitize_bypass_iface_list(&rest);
    let user_list: Vec<&str> = sanitized
        .split(',')
        .filter(|x| !x.is_empty() && *x != VPN_IFACE_PATTERN)
        .collect();
    let joined = user_list.join(",");
    let enabled = file_enabled && !joined.is_empty();
    let value = if joined.is_empty() {
        BYPASS_IFACE_DEFAULT.to_string()
    } else {
        joined
    };
    (enabled, value)
}

/// `applyBypassIfaceForm` list computation -> `(sanitized_input, list)`.
pub fn bypass_iface_plan(
    toggle: bool,
    input: &str,
    vpn_bypass: bool,
) -> (Option<String>, Vec<String>) {
    let mut list: Vec<String> = Vec::new();
    let mut sanitized_input = None;
    if toggle {
        let mut sanitized = webui_misc::sanitize_bypass_iface_list(input);
        if sanitized.is_empty() {
            sanitized = BYPASS_IFACE_DEFAULT.to_string();
        }
        sanitized_input = Some(sanitized.clone());
        for part in sanitized.split(',') {
            if !part.is_empty() && part != VPN_IFACE_PATTERN {
                list.push(part.to_string());
            }
        }
    }
    if vpn_bypass {
        list.push(VPN_IFACE_PATTERN.to_string());
    }
    (sanitized_input, list)
}

fn is_ascii_alnum(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

/// `renderLanBypassList` generated HTML (before `applyI18n`).
pub fn build_lan_bypass_html(settings: &Value) -> String {
    let raw = match settings.get("lanProxyCidrs") {
        Some(Value::String(s)) => s.clone(),
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    };
    let unticked: Vec<&str> = raw
        .split(|c: char| mv2r_core::util::is_js_whitespace(c))
        .filter(|s| !s.is_empty())
        .collect();
    let cidrs = core_settings::lan_bypass_cidrs();
    let entries: Vec<Value> = match cidrs {
        Value::Array(a) => a,
        _ => Vec::new(),
    };
    let mut html = String::new();
    for v in [4i64, 6i64] {
        html.push_str(&format!(
            "<div class=\"lan-family-title\" data-i18n=\"lan_family_v{v}\">IPv{v}</div>"
        ));
        for e in &entries {
            if e.get("v").and_then(Value::as_i64) != Some(v) {
                continue;
            }
            let cidr = e.get("cidr").and_then(Value::as_str).unwrap_or("");
            let name = e.get("name").and_then(Value::as_str).unwrap_or("");
            let id_safe: String = cidr
                .chars()
                .map(|c| if is_ascii_alnum(c) { c } else { '_' })
                .collect();
            let id = format!("lan-cidr-{id_safe}");
            let checked = !unticked.contains(&cidr);
            html.push_str("<div class=\"setting-item-row toggle-row\">");
            html.push_str(&format!(
                "<label for=\"{id}\"><span class=\"lan-cidr-code\">{cidr}</span><small>{name}</small></label>"
            ));
            html.push_str(&format!(
                "<input type=\"checkbox\" id=\"{id}\" data-cidr=\"{cidr}\"{} onchange=\"updateLanBypassSummary()\">",
                if checked { " checked" } else { "" }
            ));
            html.push_str("</div>");
        }
    }
    html
}

/// `migrateDnsSettings` applied to an `advSettings` object.
pub fn migrate_dns(adv: &mut Value) {
    settings_migrate::migrate_dns_settings(adv);
}

/// `migrateLanBypassSetting` applied to an `advSettings` object.
pub fn migrate_lan_bypass(adv: &mut Value) {
    settings_migrate::migrate_lan_bypass_setting(adv);
}

// ---------------------------------------------------------------------------
// exports
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = applyRunModeUi)]
pub fn apply_run_mode_ui_js() {
    #[cfg(target_arch = "wasm32")]
    web::apply_run_mode_ui();
}

#[wasm_bindgen(js_name = refreshSocksLoopbackUi)]
pub fn refresh_socks_loopback_ui_js() {
    #[cfg(target_arch = "wasm32")]
    web::refresh_socks_loopback_ui();
}

#[wasm_bindgen(js_name = rerollSocksLoopbackUi)]
pub fn reroll_socks_loopback_ui_js() {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn(web::reroll_socks_loopback_ui());
    }
}

#[wasm_bindgen(js_name = changeRunMode)]
pub fn change_run_mode_js(mode: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let m = match crate::from_js(mode.clone()) {
            Some(Value::String(s)) => s,
            Some(v) if truthy(Some(&v)) => js_to_string(&v),
            _ => String::new(),
        };
        web::change_run_mode(&m);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = mode;
}

#[wasm_bindgen(js_name = refreshExposeSocksInfo)]
pub fn refresh_expose_socks_info_js() {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn(web::refresh_expose_socks_info());
    }
}

#[wasm_bindgen(js_name = updateExposeSocksInfo)]
pub fn update_expose_socks_info_js() {
    #[cfg(target_arch = "wasm32")]
    web::update_expose_socks_info();
}

#[wasm_bindgen(js_name = migrateDnsSettings)]
pub fn migrate_dns_settings_js() {
    #[cfg(target_arch = "wasm32")]
    {
        let mut adv = crate::app_state::adv();
        migrate_dns(&mut adv);
        crate::app_state::set_adv(&adv);
    }
}

#[wasm_bindgen(js_name = openDnsModal)]
pub fn open_dns_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::open_dns_modal();
}

#[wasm_bindgen(js_name = closeDnsModal)]
pub fn close_dns_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_dns_modal();
}

#[wasm_bindgen(js_name = saveDnsModal)]
pub fn save_dns_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::save_dns_modal();
}

#[wasm_bindgen(js_name = _buildDnsCard)]
pub fn build_dns_card_js(def: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let key = def_key(&def);
        match def_by_key(&key).and_then(web::build_dns_card_el) {
            Some(el) => el.into(),
            None => JsValue::NULL,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = def;
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = _buildDnsItem)]
pub fn build_dns_item_js(def: JsValue, value: JsValue, idx: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let key = def_key(&def);
        let Some(d) = def_by_key(&key) else {
            return JsValue::NULL;
        };
        let val = match crate::from_js(value) {
            Some(Value::String(s)) => s,
            Some(v) if truthy(Some(&v)) => js_to_string(&v),
            _ => String::new(),
        };
        let i = crate::from_js(idx).and_then(|v| v.as_f64()).unwrap_or(0.0) as usize;
        match web::build_dns_item_el_public(d, &val, i) {
            Some(el) => el.into(),
            None => JsValue::NULL,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (def, value, idx);
        JsValue::NULL
    }
}

/// `_DNS_SVG(inner)` (the SVG wrapper used for the DNS modal icons).
#[wasm_bindgen(js_name = _DNS_SVG)]
pub fn dns_svg_js(inner: JsValue) -> String {
    let s = match crate::from_js(inner) {
        Some(Value::String(s)) => s,
        Some(v) if truthy(Some(&v)) => js_to_string(&v),
        _ => String::new(),
    };
    dns_svg(&s)
}

#[wasm_bindgen(js_name = _dnsEl)]
pub fn dns_el_js(tag: JsValue, cls: JsValue, text: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        web::dns_el_export(&tag, &cls, &text)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (tag, cls, text);
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = _dnsIconBtn)]
pub fn dns_icon_btn_js(
    svg: JsValue,
    title: JsValue,
    on_click: JsValue,
    extra_cls: JsValue,
) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        web::dns_icon_btn_export(&svg, &title, &on_click, &extra_cls)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (svg, title, on_click, extra_cls);
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = resetTrafficSettings)]
pub fn reset_traffic_settings_js() {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn(web::reset_traffic_settings());
    }
}

#[wasm_bindgen(js_name = saveNetworkSettingsForm)]
pub fn save_network_settings_form_js() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        web::save_network_settings_form()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        true
    }
}

#[wasm_bindgen(js_name = updateTetherOffloadWarning)]
pub fn update_tether_offload_warning_js() {
    #[cfg(target_arch = "wasm32")]
    web::update_tether_offload_warning();
}

#[wasm_bindgen(js_name = refreshUpstreamIfaceOptions)]
pub fn refresh_upstream_iface_options_js(selected: JsValue, on_built: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::refresh_upstream_iface_options(&selected, &on_built);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (selected, on_built);
}

#[wasm_bindgen(js_name = migrateLanBypassSetting)]
pub fn migrate_lan_bypass_setting_js() {
    #[cfg(target_arch = "wasm32")]
    {
        let mut adv = crate::app_state::adv();
        migrate_lan_bypass(&mut adv);
        crate::app_state::set_adv(&adv);
    }
}

#[wasm_bindgen(js_name = renderLanBypassList)]
pub fn render_lan_bypass_list_js() {
    #[cfg(target_arch = "wasm32")]
    web::render_lan_bypass_list();
}

#[wasm_bindgen(js_name = setLanBypassAll)]
pub fn set_lan_bypass_all_js(on: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        web::set_lan_bypass_all(on.is_truthy());
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = on;
}

#[wasm_bindgen(js_name = updateLanBypassSummary)]
pub fn update_lan_bypass_summary_js() {
    #[cfg(target_arch = "wasm32")]
    web::update_lan_bypass_summary();
}

#[wasm_bindgen(js_name = collectLanProxyCidrs)]
pub fn collect_lan_proxy_cidrs_js() -> String {
    #[cfg(target_arch = "wasm32")]
    {
        web::collect_lan_proxy_cidrs()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        String::new()
    }
}

#[wasm_bindgen(js_name = syncBypassIfaceState)]
pub fn sync_bypass_iface_state_js() {
    #[cfg(target_arch = "wasm32")]
    web::sync_bypass_iface_state();
}

#[wasm_bindgen(js_name = applyBypassIfaceForm)]
pub fn apply_bypass_iface_form_js(callback: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::apply_bypass_iface_form_js(callback);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = callback;
}

#[cfg(target_arch = "wasm32")]
fn def_key(def: &JsValue) -> String {
    if let Some(s) = def.as_string() {
        return s;
    }
    crate::dom::string_prop(def, "key")
}

#[cfg(target_arch = "wasm32")]
fn call_js_noargs(f: &JsValue) {
    use wasm_bindgen::JsCast;
    if let Ok(func) = f.clone().dyn_into::<js_sys::Function>() {
        let _ = crate::dom::call_function(&func, &JsValue::UNDEFINED, &[]);
    }
}

// ---------------------------------------------------------------------------
// wasm DOM glue
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
pub(crate) mod web {
    use super::*;
    use crate::app_state as st;
    use crate::dns_flow;
    use crate::dom;
    use crate::js_async;
    use crate::paths::{run_paths, sh_quote};
    use crate::state_flow;
    use crate::web_common as wc;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::rc::Rc;
    use wasm_bindgen::JsCast;
    use web_sys::Element;

    struct DnsCard {
        textarea: Element,
        list: Element,
        add_row: Element,
        bulk_btn: Element,
        bulk: bool,
    }

    struct ItemEdit {
        editing: bool,
        input: Option<Element>,
    }

    thread_local! {
        static DNS_CARDS: RefCell<HashMap<&'static str, Rc<RefCell<DnsCard>>>> = RefCell::new(HashMap::new());
        static DNS_DRAFT: RefCell<Option<HashMap<&'static str, Vec<String>>>> = RefCell::new(None);
    }

    fn t(key: &str) -> String {
        crate::i18n::tr(key, &[])
    }

    fn t_params(key: &str, params: &[(&str, &str)]) -> String {
        crate::i18n::tr(key, params)
    }

    fn toast(msg: &str, kind: &str) {
        dom::show_toast(msg, Some(kind));
    }

    fn parse_adv_entries(v: Option<&Value>) -> Vec<String> {
        settings_migrate::parse_dns_entries(v)
    }

    // ---- run mode -------------------------------------------------------------

    fn closest(el: &Element, selector: &str) -> Option<Element> {
        let v = dom::call_method(el, "closest", &[JsValue::from_str(selector)])?;
        if v.is_null() || v.is_undefined() {
            None
        } else {
            v.dyn_into::<Element>().ok()
        }
    }

    pub fn apply_run_mode_ui() {
        let non_root = run_paths().non_root;
        let k = dom::ksu();
        let has_set_mode = k
            .as_ref()
            .map(|kv| dom::has_method(kv, "setMode"))
            .unwrap_or(false);
        if let Some(box_el) = dom::el("runmode-box") {
            if k.is_some() && has_set_mode {
                dom::set_style(&box_el, "display", "");
                if let Some(sel) = dom::el("set-runmode") {
                    dom::set_value(&sel, if non_root { "nonroot" } else { "root" });
                }
            }
        }
        let re_row = dom::el("set-rootengine").and_then(|e| closest(&e, ".setting-item-row"));
        if let Some(row) = &re_row {
            dom::set_style(row, "display", if non_root { "none" } else { "" });
        }
        if !non_root {
            return;
        }
        if let Some(notice) = dom::el("nonroot-notice") {
            dom::set_style(&notice, "display", "");
        }
        refresh_socks_loopback_ui();
        if let Some(doc) = dom::document() {
            if let Ok(Some(socks_doc)) = doc.query_selector("[data-i18n=\"pro_doc_socks\"]") {
                dom::set_attr(&socks_doc, "data-i18n", "pro_doc_socks_nonroot");
                dom::set_inner_html(&socks_doc, &t("pro_doc_socks_nonroot"));
            }
        }
        let hint = t("hint_root_only");
        let grey = |el: Option<Element>, no_note: bool| {
            let Some(el) = el else { return };
            let _ = el.class_list().add_1("root-only-disabled");
            dom::set_prop(el.as_ref(), "title", JsValue::from_str(&hint));
            for c in dom::query_all(&el, "input, select, button") {
                dom::set_bool_prop(c.as_ref(), "disabled", true);
            }
            let ds = dom::get_prop(el.as_ref(), "dataset");
            let has_note = dom::get_prop(&ds, "rootNote").is_truthy();
            if !no_note && !has_note {
                dom::set_prop(&ds, "rootNote", JsValue::from_str("1"));
                if let Some(note) = dom::create("div") {
                    dom::set_class(&note, "root-only-note");
                    dom::set_attr(&note, "data-i18n", "nonroot_unavailable");
                    dom::set_text(&note, &t("nonroot_unavailable"));
                    let _ = dom::call_method(
                        &el,
                        "insertAdjacentElement",
                        &[JsValue::from_str("afterend"), note.into()],
                    );
                }
            }
        };
        if let Some(doc) = dom::document() {
            if let Ok(Some(nm_desc)) = doc.query_selector("[data-i18n=\"desc_networkmode\"]") {
                dom::set_attr(&nm_desc, "data-i18n", "desc_networkmode_nonroot");
                dom::set_text(&nm_desc, &t("desc_networkmode_nonroot"));
            }
        }
        // The PC backend implements the upstream interface, and tethering on Linux.
        let pc = crate::pc_backend_info();
        let pc_on = pc.is_some();
        let pc_linux = pc
            .as_ref()
            .and_then(|i| i.get("os"))
            .and_then(Value::as_str)
            == Some("linux");
        for id in [
            "set-upstreamiface",
            "set-enableipv6ula",
            "set-allowtether",
            "set-bypassvpn",
            "set-bypassiface",
            "set-bypassiface-list",
        ] {
            if pc_on && (id == "set-upstreamiface" || (id == "set-allowtether" && pc_linux)) {
                continue;
            }
            let Some(el) = dom::el(id) else { continue };
            dom::set_bool_prop(el.as_ref(), "disabled", true);
            let row = closest(&el, ".setting-item-row");
            grey(row, false);
        }
        grey(dom::el("bypassiface-sub-fields"), true);
        let sdk_ok = k
            .as_ref()
            .map(|kv| {
                dom::has_method(kv, "sdk")
                    && dom::call_method(kv, "sdk", &[])
                        .map(|v| crate::dom::to_number_js(&v) >= 33.0)
                        .unwrap_or(false)
            })
            .unwrap_or(false);
        if !sdk_ok {
            let list = dom::el("lan-bypass-list");
            let group = list.and_then(|l| closest(&l, ".settings-group-box"));
            grey(group, false);
        }
    }

    pub fn refresh_socks_loopback_ui() {
        let Some(bbox) = dom::el("socks-loopback-bbox") else {
            return;
        };
        let k = dom::ksu();
        let can_reroll = k
            .as_ref()
            .map(|kv| dom::has_method(kv, "rerollSocksLoopback"))
            .unwrap_or(false);
        let show = run_paths().non_root && k.is_some() && can_reroll;
        dom::set_style(&bbox, "display", if show { "" } else { "none" });
        if let Some(v) = dom::el("socks-loopback-value") {
            let (addr, port) = st::socks_endpoint();
            dom::set_text(&v, &format!("{addr}:{port}"));
        }
    }

    pub async fn reroll_socks_loopback_ui() {
        if !run_paths().non_root {
            return;
        }
        let Some(k) = dom::ksu() else { return };
        if !dom::has_method(&k, "rerollSocksLoopback") {
            return;
        }
        let msg = t("confirm_socks_loopback_roll");
        let p = crate::main_shell::web::show_confirm(JsValue::from_str(&msg), JsValue::UNDEFINED);
        let ok = js_async::JsFuture::new(p)
            .await
            .map(|v| v.is_truthy())
            .unwrap_or(false);
        if !ok {
            return;
        }
        let spec = dom::call_method(&k, "rerollSocksLoopback", &[])
            .map(|v| {
                if v.is_truthy() {
                    dom::js_to_string(&v)
                } else {
                    String::new()
                }
            })
            .unwrap_or_default();
        if !crate::set_socks_test_endpoint(&spec) {
            toast(&t("toast_socks_loopback_failed"), "error");
            return;
        }
        refresh_socks_loopback_ui();
        toast(&t("toast_socks_loopback_rolled"), "success");
        state_flow::web::apply_active_config_impl(true, true, None);
    }

    pub fn change_run_mode(mode: &str) {
        let Some(k) = dom::ksu() else { return };
        if !dom::has_method(&k, "setMode") {
            return;
        }
        let msg = t("runmode_switch_confirm");
        let confirmed = dom::call_global("confirm", &[JsValue::from_str(&msg)])
            .map(|v| v.is_truthy())
            .unwrap_or(false);
        if !confirmed {
            if let Some(sel) = dom::el("set-runmode") {
                dom::set_value(
                    &sel,
                    if run_paths().non_root {
                        "nonroot"
                    } else {
                        "root"
                    },
                );
            }
            return;
        }
        let _ = dom::call_method(&k, "setMode", &[JsValue::from_str(mode)]);
    }

    // ---- expose SOCKS5 port ---------------------------------------------------

    pub async fn refresh_expose_socks_info() {
        let addrs = dns_flow::web::get_local_addresses_impl().await;
        dns_flow::web::set_local_addr_cache(addrs);
        update_expose_socks_info();
    }

    fn copy_row_text(text: String) {
        let ok = t("toast_exposesocks_copied");
        let fail = t("toast_log_copy_fail");
        let nav = dom::global_prop("navigator");
        let clip = dom::get_prop(&nav, "clipboard");
        let Some(p) = dom::call_method(&clip, "writeText", &[JsValue::from_str(&text)]) else {
            toast(&fail, "error");
            return;
        };
        let fail2 = fail.clone();
        dom::promise_then(
            &p,
            move |_| toast(&ok, "success"),
            move |_| toast(&fail2, "error"),
        );
    }

    pub fn update_expose_socks_info() {
        let Some(bbox) = dom::el("exposesocks-conn-info") else {
            return;
        };
        let port_raw = wc::input_value("set-exposesocks-port");
        let port = expose_socks_port_display(&port_raw);
        dom::set_inner_html(&bbox, "");
        let add_row = |text: &str, title: Option<&str>| {
            let Some(b) = dom::create("button") else {
                return;
            };
            dom::set_prop(&b, "type", JsValue::from_str("button"));
            dom::set_class(&b, "exposesocks-conn-row");
            dom::set_text(&b, text);
            if let Some(title) = title {
                dom::set_prop(&b, "title", JsValue::from_str(title));
            }
            let text_c = text.to_string();
            dom::on_event(&b, "click", move |_e: web_sys::Event| {
                copy_row_text(text_c.clone());
            });
            dom::append(&bbox, &b);
        };
        let addrs = dns_flow::web::cached_local_addrs();
        if addrs.is_empty() {
            if let Some(p) = dom::create("p") {
                dom::set_class(&p, "lan-bypass-desc");
                dom::set_text(&p, &t("desc_exposesocks_noaddr"));
                dom::append(&bbox, &p);
            }
            return;
        }
        for (text, title) in expose_socks_rows(&addrs, &port) {
            add_row(&text, title.as_deref());
        }
    }

    // ---- DNS modal ------------------------------------------------------------

    fn draft_get(key: &str) -> Vec<String> {
        DNS_DRAFT.with(|d| {
            d.borrow()
                .as_ref()
                .and_then(|m| m.get(key).cloned())
                .unwrap_or_default()
        })
    }

    fn draft_set(key: &'static str, items: Vec<String>) {
        DNS_DRAFT.with(|d| {
            if let Some(m) = d.borrow_mut().as_mut() {
                m.insert(key, items);
            }
        });
    }

    fn card_for(key: &'static str) -> Option<Rc<RefCell<DnsCard>>> {
        DNS_CARDS.with(|m| m.borrow().get(key).cloned())
    }

    fn mk_el(tag: &str, class: Option<&str>, text: Option<&str>) -> Option<Element> {
        let e = dom::create(tag)?;
        if let Some(c) = class {
            if !c.is_empty() {
                dom::set_class(&e, c);
            }
        }
        if let Some(tx) = text {
            dom::set_text(&e, tx);
        }
        Some(e)
    }

    fn mk_icon_btn(svg: &str, title: &str, extra_cls: &str) -> Option<Element> {
        let b = dom::create("button")?;
        let class = if extra_cls.is_empty() {
            "dns-icon-btn".to_string()
        } else {
            format!("dns-icon-btn {extra_cls}")
        };
        dom::set_class(&b, &class);
        dom::set_prop(&b, "type", JsValue::from_str("button"));
        dom::set_prop(&b, "title", JsValue::from_str(title));
        dom::set_inner_html(&b, svg);
        Some(b)
    }

    pub fn render_list(key: &'static str) {
        let Some(card) = card_for(key) else { return };
        let list = card.borrow().list.clone();
        dom::set_inner_html(&list, "");
        let Some(def) = def_by_key(key) else { return };
        let items = draft_get(key);
        if items.is_empty() {
            let tx = if def.key == "domains" {
                t("hint_dns_domains_empty")
            } else {
                t("dns_list_empty")
            };
            if let Some(e) = mk_el("div", Some("dns-empty"), Some(&tx)) {
                dom::append(&list, &e);
            }
            return;
        }
        for (idx, value) in items.iter().enumerate() {
            if let Some(item) = build_dns_item_el(def, value, idx) {
                dom::append(&list, &item);
            }
        }
    }

    fn build_dns_item_el(def: &'static DnsListDef, value: &str, idx: usize) -> Option<Element> {
        let row = mk_el("div", Some("dns-item"), None)?;
        let text = mk_el("div", Some("dns-item-text"), Some(value))?;
        dom::append(&row, &text);

        let state = Rc::new(RefCell::new(ItemEdit {
            editing: false,
            input: None,
        }));
        let edit_btn = mk_icon_btn(&dns_icon_edit(), &t("dns_btn_edit_item"), "")?;
        {
            let state_c = state.clone();
            let row_c = row.clone();
            let text_c = text.clone();
            let btn_c = edit_btn.clone();
            let value_c = value.to_string();
            dom::on_event(&edit_btn, "click", move |_e: web_sys::Event| {
                let editing = state_c.borrow().editing;
                if !editing {
                    let Some(input) = dom::create("input") else {
                        return;
                    };
                    dom::set_class(&input, "dns-item-input");
                    dom::set_prop(&input, "type", JsValue::from_str("text"));
                    dom::set_value(&input, &value_c);
                    dom::set_prop(&input, "autocapitalize", JsValue::from_str("off"));
                    dom::set_prop(&input, "spellcheck", JsValue::FALSE);
                    {
                        let btn_k = btn_c.clone();
                        dom::on_event(&input, "keydown", move |ev: web_sys::Event| {
                            let key = dom::string_prop(&ev, "key");
                            if key == "Enter" {
                                ev.prevent_default();
                                let _ = dom::call_method(&btn_k, "click", &[]);
                            } else if key == "Escape" {
                                render_list(def.key);
                            }
                        });
                    }
                    let _ = dom::call_method(
                        &row_c,
                        "replaceChild",
                        &[JsValue::from(input.clone()), JsValue::from(text_c.clone())],
                    );
                    dom::set_inner_html(&btn_c, &dns_icon_check());
                    dom::focus(&input);
                    dom::select(&input);
                    let mut s = state_c.borrow_mut();
                    s.editing = true;
                    s.input = Some(input);
                } else {
                    let input_val = state_c
                        .borrow()
                        .input
                        .as_ref()
                        .map(|el| dom::get_value(el))
                        .unwrap_or_default();
                    let parts = parse_dns_vec(&input_val);
                    if !parts.is_empty() {
                        let cur = draft_get(def.key);
                        let next = dns_splice_entries(&cur, idx, &parts);
                        draft_set(def.key, next);
                    }
                    render_list(def.key);
                }
            });
        }
        let del_btn = mk_icon_btn(&dns_icon_delete(), &t("btn_delete"), "btn-delete-item")?;
        {
            let key = def.key;
            dom::on_event(&del_btn, "click", move |_e: web_sys::Event| {
                let cur = draft_get(key);
                draft_set(key, dns_remove_entry(&cur, idx));
                render_list(key);
            });
        }
        dom::append(&row, &edit_btn);
        dom::append(&row, &del_btn);
        Some(row)
    }

    pub fn build_dns_item_el_public(
        def: &'static DnsListDef,
        value: &str,
        idx: usize,
    ) -> Option<Element> {
        build_dns_item_el(def, value, idx)
    }

    fn card_add(def: &'static DnsListDef, input: &Element) {
        let to_add = parse_dns_vec(&dom::get_value(input));
        if to_add.is_empty() {
            return;
        }
        let cur = draft_get(def.key);
        draft_set(def.key, dns_add_entries(&cur, &to_add));
        dom::set_value(input, "");
        render_list(def.key);
    }

    pub fn build_dns_card_el(def: &'static DnsListDef) -> Option<Element> {
        let card = mk_el("div", Some("dns-card"), None)?;

        let head = mk_el("div", Some("dns-card-head"), None)?;
        let title_wrap = mk_el("div", Some("dns-card-titlewrap"), None)?;
        dom::append(
            &title_wrap,
            &mk_el("div", Some("dns-card-title"), Some(&t(def.title)))?,
        );
        dom::append(
            &title_wrap,
            &mk_el("div", Some("dns-card-desc"), Some(&t(def.desc)))?,
        );
        dom::append(&head, &title_wrap);

        let add_row = mk_el("div", Some("dns-add-row"), None)?;
        let add_input = dom::create("input")?;
        dom::set_class(&add_input, "dns-add-input");
        dom::set_prop(&add_input, "type", JsValue::from_str("text"));
        dom::set_prop(&add_input, "placeholder", JsValue::from_str(def.ph));
        dom::set_prop(&add_input, "autocapitalize", JsValue::from_str("off"));
        dom::set_prop(&add_input, "autocomplete", JsValue::from_str("off"));
        dom::set_prop(&add_input, "spellcheck", JsValue::FALSE);
        {
            let input_c = add_input.clone();
            dom::on_event(&add_input, "keydown", move |ev: web_sys::Event| {
                if dom::string_prop(&ev, "key") == "Enter" {
                    ev.prevent_default();
                    card_add(def, &input_c);
                }
            });
        }
        let plus_btn = mk_icon_btn(&dns_icon_plus(), &t("dns_btn_add"), "")?;
        {
            let input_c = add_input.clone();
            dom::on_event(&plus_btn, "click", move |_e: web_sys::Event| {
                card_add(def, &input_c);
            });
        }
        dom::append(&add_row, &add_input);
        dom::append(&add_row, &plus_btn);

        let list = mk_el("div", Some("dns-list"), None)?;

        let textarea = dom::create("textarea")?;
        dom::set_class(&textarea, "dns-bulk");
        dom::set_prop(
            &textarea,
            "placeholder",
            JsValue::from_str(&t("dns_bulk_ph")),
        );
        dom::set_prop(&textarea, "spellcheck", JsValue::FALSE);
        dom::set_style(&textarea, "display", "none");

        let bulk_btn = mk_icon_btn(&dns_icon_edit(), &t("dns_btn_edit_all"), "")?;
        dom::append(&head, &bulk_btn);

        dom::append(&card, &head);
        dom::append(&card, &add_row);
        dom::append(&card, &list);
        dom::append(&card, &textarea);

        let rc = Rc::new(RefCell::new(DnsCard {
            textarea,
            list,
            add_row,
            bulk_btn: bulk_btn.clone(),
            bulk: false,
        }));
        DNS_CARDS.with(|m| m.borrow_mut().insert(def.key, rc.clone()));

        {
            let rc_c = rc.clone();
            dom::on_event(&bulk_btn, "click", move |_e: web_sys::Event| {
                let (is_bulk, ta, add_row, list, btn) = {
                    let mut c = rc_c.borrow_mut();
                    c.bulk = !c.bulk;
                    (
                        c.bulk,
                        c.textarea.clone(),
                        c.add_row.clone(),
                        c.list.clone(),
                        c.bulk_btn.clone(),
                    )
                };
                if is_bulk {
                    dom::set_value(&ta, &draft_get(def.key).join("\n"));
                    dom::set_style(&add_row, "display", "none");
                    dom::set_style(&list, "display", "none");
                    dom::set_style(&ta, "display", "");
                    dom::set_inner_html(&btn, &dns_icon_check());
                    dom::set_prop(&btn, "title", JsValue::from_str(&t("dns_btn_done")));
                    dom::focus(&ta);
                } else {
                    let parts = parse_dns_vec(&dom::get_value(&ta));
                    dom::set_style(&ta, "display", "none");
                    dom::set_style(&add_row, "display", "");
                    dom::set_style(&list, "display", "");
                    dom::set_inner_html(&btn, &dns_icon_edit());
                    dom::set_prop(&btn, "title", JsValue::from_str(&t("dns_btn_edit_all")));
                    draft_set(def.key, parts);
                    render_list(def.key);
                }
            });
        }
        render_list(def.key);
        Some(card)
    }

    pub fn open_dns_modal() {
        let mut adv = st::adv();
        migrate_dns(&mut adv);
        st::set_adv(&adv);
        let mut draft: HashMap<&'static str, Vec<String>> = HashMap::new();
        for d in &DNS_LIST_DEFS {
            draft.insert(d.key, parse_adv_entries(adv.get(d.field)));
        }
        DNS_DRAFT.with(|x| *x.borrow_mut() = Some(draft));
        DNS_CARDS.with(|m| m.borrow_mut().clear());
        let Some(body) = dom::el("dns-modal-body") else {
            return;
        };
        dom::set_inner_html(&body, "");
        for d in &DNS_LIST_DEFS {
            if let Some(card) = build_dns_card_el(d) {
                dom::append(&body, &card);
            }
        }
        if let Some(modal) = dom::el("dns-modal") {
            dom::set_style(&modal, "display", "block");
        }
    }

    pub fn close_dns_modal() {
        if let Some(modal) = dom::el("dns-modal") {
            dom::set_style(&modal, "display", "none");
        }
        DNS_DRAFT.with(|x| *x.borrow_mut() = None);
        DNS_CARDS.with(|m| m.borrow_mut().clear());
    }

    pub fn save_dns_modal() {
        let has_draft = DNS_DRAFT.with(|x| x.borrow().is_some());
        if !has_draft {
            return;
        }
        let mut adv = st::adv();
        for d in &DNS_LIST_DEFS {
            if let Some(card) = card_for(d.key) {
                let bulk = card.borrow().bulk;
                if bulk {
                    let val = dom::get_value(&card.borrow().textarea);
                    draft_set(d.key, parse_dns_vec(&val));
                }
            }
            let items = draft_get(d.key);
            if let Some(m) = adv.as_object_mut() {
                m.insert(d.field.to_string(), Value::String(items.join(", ")));
            }
        }
        let empty_outbound = adv
            .get("dnsOutboundDomain")
            .and_then(Value::as_str)
            .map(|s| js_trim(s).is_empty())
            .unwrap_or(true);
        let default_foreign = core_settings::default_adv_settings()
            .get("foreignDns")
            .and_then(Value::as_str)
            .unwrap_or("https://one.one.one.one/dns-query, https://dns.google/dns-query")
            .to_string();
        if empty_outbound {
            if let Some(m) = adv.as_object_mut() {
                m.insert(
                    "dnsOutboundDomain".to_string(),
                    Value::String(format!("{}, {}", dns_flow::LOCAL_DNS_HOST, default_foreign)),
                );
            }
        }
        st::set_adv(&adv);
        state_flow::web::update_dns_summary();
        close_dns_modal();
        toast(&t("toast_dns_staged"), "success");
    }

    pub fn dns_el_export(tag: &JsValue, cls: &JsValue, text: &JsValue) -> JsValue {
        let tag_s = dom::js_to_string(tag);
        let cls_s = if cls.is_undefined() || cls.is_null() {
            String::new()
        } else {
            dom::js_to_string(cls)
        };
        let text_opt = if text.is_undefined() {
            None
        } else {
            Some(dom::js_to_string(text))
        };
        match mk_el(
            &tag_s,
            if cls_s.is_empty() { None } else { Some(&cls_s) },
            text_opt.as_deref(),
        ) {
            Some(e) => e.into(),
            None => JsValue::NULL,
        }
    }

    pub fn dns_icon_btn_export(
        svg: &JsValue,
        title: &JsValue,
        on_click: &JsValue,
        extra_cls: &JsValue,
    ) -> JsValue {
        let svg_s = dom::js_to_string(svg);
        let title_s = dom::js_to_string(title);
        let extra = if extra_cls.is_undefined() || extra_cls.is_null() {
            String::new()
        } else {
            dom::js_to_string(extra_cls)
        };
        let Some(b) = mk_icon_btn(&svg_s, &title_s, &extra) else {
            return JsValue::NULL;
        };
        if on_click.is_function() {
            dom::set_prop(&b, "onclick", on_click.clone());
        }
        b.into()
    }

    // ---- traffic reset / network tab ------------------------------------------

    pub async fn reset_traffic_settings() {
        let msg = t("confirm_reset_traffic");
        let p = crate::main_shell::web::show_confirm(JsValue::from_str(&msg), JsValue::UNDEFINED);
        let ok = js_async::JsFuture::new(p)
            .await
            .map(|v| v.is_truthy())
            .unwrap_or(false);
        if !ok {
            return;
        }
        let mut adv = st::adv();
        core_settings::reset_traffic_settings(&mut adv);
        if let Some(m) = adv.as_object_mut() {
            m.shift_remove("preferIpv6");
        }
        st::set_adv(&adv);
        state_flow::web::bind_settings_to_form_view();
        state_flow::web::save_advanced_settings_form(false);
    }

    pub fn collect_lan_proxy_cidrs() -> String {
        dom::doc_query_all("#lan-bypass-list input[data-cidr]")
            .into_iter()
            .filter(|el| !dom::get_prop(el.as_ref(), "checked").is_truthy())
            .map(|el| {
                let ds = dom::get_prop(el.as_ref(), "dataset");
                dom::string_prop(&ds, "cidr")
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    pub fn save_network_settings_form() -> bool {
        let mut adv = st::adv();
        {
            let Some(m) = adv.as_object_mut() else {
                return true;
            };
            let nm_raw = wc::input_value("set-networkmode");
            let nm = mv2r_core::util::parse_int_str(&nm_raw)
                .filter(|v| v.is_finite() && *v != 0.0)
                .unwrap_or(0.0);
            m.insert("networkMode".to_string(), mv2r_core::util::number_value(nm));
            m.insert(
                "upstreamIface".to_string(),
                Value::String(webui_misc::sanitize_upstream_iface_mode(
                    Some(&Value::String(wc::input_value("set-upstreamiface"))),
                    crate::pc_backend(),
                )),
            );
            m.insert(
                "enableIPv6".into(),
                Value::Bool(wc::checked("set-enableipv6")),
            );
            m.insert(
                "enableIPv6ULA".into(),
                Value::Bool(wc::checked("set-enableipv6ula")),
            );
            m.insert(
                "allowTether".into(),
                Value::Bool(wc::checked("set-allowtether")),
            );
            let re = wc::input_value("set-rootengine");
            let re_val = if re == "bpf2socks" || re == "tproxy" {
                re
            } else {
                "tun".to_string()
            };
            m.insert("rootEngine".into(), Value::String(re_val));
            m.insert(
                "bypassVpnService".into(),
                Value::Bool(wc::checked("set-bypassvpn")),
            );
            m.insert(
                "lanProxyCidrs".into(),
                Value::String(collect_lan_proxy_cidrs()),
            );
            m.shift_remove("includeLan");
        }
        st::set_adv(&adv);
        let paths = run_paths();
        let content = crate::utoa_js(&mv2r_core::util::to_js_json(&adv));
        let path = paths.settings_file.clone();
        dom::write_file_b64(&path, &content, move |_ok| {
            apply_bypass_iface_form_impl(None);
            toast(&t("toast_settings_saved"), "success");
            state_flow::web::apply_active_config_impl(true, true, None);
        });
        crate::main_shell::web::mark_tab_clean_impl("tab-network");
        true
    }

    pub fn update_tether_offload_warning() {
        let Some(bbox) = dom::el("tether-offload-warning") else {
            return;
        };
        let non_root = run_paths().non_root;
        let tether_on = wc::checked("set-allowtether");
        if non_root || !tether_on {
            dom::set_style(&bbox, "display", "none");
            return;
        }
        if let Some(k) = dom::ksu() {
            if dom::has_method(&k, "tetherOffloadDisabled") {
                let mut v = "?".to_string();
                if let Ok(ret) = dom::call_method_result(&k, "tetherOffloadDisabled", &[]) {
                    v = js_trim(&dom::js_to_string(&ret)).to_string();
                }
                dom::set_style(
                    &bbox,
                    "display",
                    if v != "1" && v != "?" { "" } else { "none" },
                );
                return;
            }
        }
        let box_c = bbox.clone();
        dom::exec_shell(
            "settings get global tether_offload_disabled",
            move |out, _err, errno| {
                let still_wanted = !run_paths().non_root && wc::checked("set-allowtether");
                let out_s = if out.is_truthy() {
                    dom::js_to_string(&out)
                } else {
                    String::new()
                };
                let show = errno.as_f64() == Some(0.0) && out_s != "1" && still_wanted;
                dom::set_style(&box_c, "display", if show { "" } else { "none" });
            },
        );
    }

    fn build_iface_options(sel: &Element, names: &[String], want: &str) {
        dom::set_inner_html(sel, "");
        if let Some(auto) = dom::create("option") {
            dom::set_value(&auto, "auto");
            dom::set_text(&auto, &t("upstream_iface_auto"));
            dom::append(sel, &auto);
        }
        let mut list: Vec<String> = names.to_vec();
        if want != "auto" && !names.iter().any(|n| n == want) {
            list.push(want.to_string());
        }
        for name in &list {
            let Some(o) = dom::create("option") else {
                continue;
            };
            dom::set_value(&o, name);
            let text = if names.iter().any(|n| n == name) {
                name.clone()
            } else {
                t_params("upstream_iface_missing", &[("name", name)])
            };
            dom::set_text(&o, &text);
            dom::append(sel, &o);
        }
        dom::set_value(sel, want);
    }

    pub fn refresh_upstream_iface_options(selected: &JsValue, on_built: &JsValue) {
        let Some(sel) = dom::el("set-upstreamiface") else {
            return;
        };
        let sel_raw = if selected.is_undefined() || selected.is_null() {
            String::new()
        } else {
            dom::js_to_string(selected)
        };
        let pc = crate::pc_backend();
        let want = webui_misc::sanitize_upstream_iface_mode(Some(&Value::String(sel_raw)), pc);
        let cb = if on_built.is_function() {
            Some(on_built.clone())
        } else {
            None
        };
        let cmd = upstream_iface_list_cmd(TUN_NAME_UI);
        let sel_c = sel.clone();
        dom::exec_shell(&cmd, move |out, _err, _errno| {
            let raw = if out.is_truthy() {
                dom::js_to_string(&out)
            } else {
                String::new()
            };
            let names = parse_upstream_iface_names_mode(&raw, pc);
            build_iface_options(&sel_c, &names, &want);
            if let Some(f) = &cb {
                call_js_noargs(f);
            }
        });
    }

    // ---- LAN bypass -----------------------------------------------------------

    pub fn render_lan_bypass_list() {
        let Some(bbox) = dom::el("lan-bypass-list") else {
            return;
        };
        let adv = st::adv();
        let html = build_lan_bypass_html(&adv);
        dom::set_inner_html(&bbox, &html);
        crate::main_shell::web::apply_i18n();
        update_lan_bypass_summary();
    }

    pub fn set_lan_bypass_all(on: bool) {
        for el in dom::doc_query_all("#lan-bypass-list input[data-cidr]") {
            dom::set_checked(&el, on);
        }
        update_lan_bypass_summary();
    }

    pub fn update_lan_bypass_summary() {
        let Some(el) = dom::el("lan-bypass-summary") else {
            return;
        };
        let boxes = dom::doc_query_all("#lan-bypass-list input[data-cidr]");
        let on = boxes
            .iter()
            .filter(|b| dom::get_prop(b.as_ref(), "checked").is_truthy())
            .count();
        let total = boxes.len();
        let txt = t_params(
            "lan_bypass_summary",
            &[("on", &on.to_string()), ("total", &total.to_string())],
        );
        dom::set_text(&el, &txt);
    }

    // ---- bypass interface -----------------------------------------------------

    pub fn sync_bypass_iface_state() {
        let paths = run_paths();
        let file = paths.datadir.clone() + "/bypassIface.txt";
        let q = sh_quote(&file);
        let cmd = format!("if [ -f {q} ]; then echo 1; cat {q}; else echo 0; fi");
        dom::exec_shell(&cmd, move |out, _err, _errno| {
            let raw = if out.is_truthy() {
                dom::js_to_string(&out)
            } else {
                String::new()
            };
            let (enabled, value) = bypass_iface_state(&raw);
            if let Some(toggle) = dom::el("set-bypassiface") {
                dom::set_checked(&toggle, enabled);
            }
            if let Some(input) = dom::el("set-bypassiface-list") {
                dom::set_value(&input, &value);
            }
            state_flow::web::toggle_sub_setting_field("set-bypassiface", "bypassiface-sub-fields");
        });
    }

    fn bypass_iface_file() -> String {
        format!("{}/bypassIface.txt", run_paths().datadir)
    }

    pub fn apply_bypass_iface_form_impl(done: Option<Box<dyn FnOnce()>>) {
        let toggle = wc::checked("set-bypassiface");
        let input_val = wc::input_value("set-bypassiface-list");
        let vpn_bypass = wc::checked("set-bypassvpn");
        let (sanitized, list) = bypass_iface_plan(toggle, &input_val, vpn_bypass);
        if let Some(s) = sanitized {
            if let Some(input) = dom::el("set-bypassiface-list") {
                dom::set_value(&input, &s);
            }
        }
        let finish = move || {
            if let Some(cb) = done {
                cb();
            }
        };
        if list.is_empty() {
            let cmd = format!("rm -f {}", sh_quote(&bypass_iface_file()));
            dom::exec_shell(&cmd, move |_, _, _| finish());
            return;
        }
        let datadir = run_paths().datadir;
        let cmd = format!(
            "mkdir -p {} && chmod 700 {}",
            sh_quote(&datadir),
            sh_quote(&datadir)
        );
        let file = bypass_iface_file();
        let content = list.join(",");
        dom::exec_shell(&cmd, move |_, _, _| {
            let finish2 = finish;
            dom::write_file_b64(&file, &content, move |_ok| finish2());
        });
    }

    pub fn apply_bypass_iface_form_js(callback: JsValue) {
        let done: Option<Box<dyn FnOnce()>> = if callback.is_function() {
            let cb = callback;
            Some(Box::new(move || call_js_noargs(&cb)))
        } else {
            None
        };
        apply_bypass_iface_form_impl(done);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dns_draft_operations() {
        let cur = vec!["a".to_string(), "b".to_string()];
        assert_eq!(
            dns_add_entries(&cur, &["b".into(), "c".into()]),
            vec!["a", "b", "c"]
        );
        assert_eq!(
            dns_splice_entries(&cur, 0, &["x".into(), "b".into()]),
            vec!["x", "b"]
        );
        assert_eq!(
            dns_splice_entries(&cur, 5, &["c".into()]),
            vec!["a", "b", "c"]
        );
        assert_eq!(dns_remove_entry(&cur, 0), vec!["b"]);
        assert_eq!(parse_dns_vec(" a, b  c ,, a "), vec!["a", "b", "c"]);
    }

    #[test]
    fn expose_socks_helpers() {
        assert_eq!(expose_socks_port_display(" 10808 "), "10808");
        assert_eq!(expose_socks_port_display("010808"), "10808");
        assert_eq!(expose_socks_port_display("80"), "xxxxx");
        assert_eq!(expose_socks_port_display("12x"), "xxxxx");
        let addrs = vec![
            json!({"iface":"wlan0","addr":"192.168.1.5","v6":false}),
            json!({"iface":"rmnet0","addr":"2001:db8::1","v6":true}),
        ];
        let rows = expose_socks_rows(&addrs, "10808");
        assert_eq!(rows[0], ("gateway.local:10808".to_string(), None));
        assert_eq!(
            rows[1],
            ("192.168.1.5:10808".to_string(), Some("wlan0".to_string()))
        );
        assert_eq!(
            rows[2],
            (
                "[2001:db8::1]:10808".to_string(),
                Some("rmnet0".to_string())
            )
        );
    }

    #[test]
    fn iface_and_bypass_helpers() {
        assert_eq!(
            upstream_iface_list_cmd("xraytun0"),
            "for i in /sys/class/net/*; do n=${i##*/}; case \"$n\" in lo|xraytun0|dummy*|ifb*|sit*|ip6tnl*|ip_vti*|ip6_vti*|ip6gre*|gre*|erspan*|bond*|tunl*) continue ;; esac; echo \"$n\"; done"
        );
        assert_eq!(
            parse_upstream_iface_names("wlan0\n rmnet_data0 \nlo_very_long_name_exceeding\n"),
            vec!["wlan0", "rmnet_data0"]
        );
        assert_eq!(parse_upstream_iface_names("ERROR"), Vec::<String>::new());
        assert_eq!(parse_upstream_iface_names(""), Vec::<String>::new());
        assert_eq!(
            bypass_iface_state("1\nwlan0, tun+, rmnet0\n"),
            (true, "wlan0,rmnet0".to_string())
        );
        assert_eq!(
            bypass_iface_state("0\nwlan0\n"),
            (false, "wlan0".to_string())
        );
        assert_eq!(
            bypass_iface_state("1\n"),
            (false, BYPASS_IFACE_DEFAULT.to_string())
        );
        let (inp, list) = bypass_iface_plan(true, " wlan0  wlan0 ", false);
        assert_eq!(inp.as_deref(), Some("wlan0,wlan0"));
        assert_eq!(list, vec!["wlan0", "wlan0"]);
        let (inp, list) = bypass_iface_plan(false, "x", true);
        assert_eq!(inp, None);
        assert_eq!(list, vec!["tun+"]);
        let (inp, list) = bypass_iface_plan(true, "", false);
        assert_eq!(inp.as_deref(), Some("tailscale0,wt0"));
        assert_eq!(list, vec!["tailscale0", "wt0"]);
        let (_, list) = bypass_iface_plan(true, "tun+,wlan0", false);
        assert_eq!(list, vec!["wlan0"]);
    }

    #[test]
    fn lan_bypass_html_marks_unticked_and_families() {
        let html = build_lan_bypass_html(&json!({ "lanProxyCidrs": "10.0.0.0/8 fc00::/7" }));
        assert!(html
            .starts_with("<div class=\"lan-family-title\" data-i18n=\"lan_family_v4\">IPv4</div>"));
        assert!(html.contains(
            "<input type=\"checkbox\" id=\"lan-cidr-10_0_0_0_8\" data-cidr=\"10.0.0.0/8\" onchange=\"updateLanBypassSummary()\">"
        ));
        assert!(html.contains(
            "<input type=\"checkbox\" id=\"lan-cidr-192_168_0_0_16\" data-cidr=\"192.168.0.0/16\" checked onchange=\"updateLanBypassSummary()\">"
        ));
        assert!(html.contains("data-i18n=\"lan_family_v6\">IPv6</div>"));
        assert!(html.contains("<input type=\"checkbox\" id=\"lan-cidr-fc00___7\" data-cidr=\"fc00::/7\" onchange=\"updateLanBypassSummary()\">"));
        let html2 = build_lan_bypass_html(&json!({}));
        assert_eq!(html.matches("data-cidr=").count(), 24);
        assert_eq!(html2.matches("data-cidr=").count(), 24);
        assert_eq!(html.matches(" checked ").count(), 22);
        assert_eq!(html2.matches(" checked ").count(), 24);
    }

    #[test]
    fn dns_icons_match_reference_markup() {
        assert_eq!(dns_svg("X"), "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\">X</svg>");
        assert!(dns_icon_edit().contains("<path d=\"M11 4H4a2 2 0 0 0-2 2v14"));
        assert!(dns_icon_delete().contains("polyline points=\"3 6 5 6 21 6\""));
    }
}
