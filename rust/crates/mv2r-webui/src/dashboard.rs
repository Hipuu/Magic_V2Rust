//! Dashboard & profiles pane (U9 batch 4).
//!
//! Exported page globals: `renderProfiles`, `_mkDirectNodeItem`,
//! `_mkCategoryLoadingRow`, `_mkButton`, `_mkDragHandle`, `toggleCategoryExpand`,
//! `toggleCategoryMenu`, `toggleNodeMenu`, `copyNodePayloadUrl`,
//! `copyNodeFullConfig`, `_flagCode`, `_flagSrc`, `_mkFlagImg`,
//! `_refreshFlagImg`.
//!
//! The pure view model [`profiles_view`] mirrors the DOM tree built by the
//! reference `renderProfiles()` and is compared against a fake-DOM snapshot of
//! the original function (`tests/fixtures/state_flow.json`).

use mv2r_core::chain::parse_chain_hops;
use mv2r_core::profiles as core_profiles;
use mv2r_core::routing_ui;
use mv2r_core::util::{bracket_ipv6, js_number_to_string, js_ordered_keys, js_to_string, truthy};
use mv2r_core::webui_misc::{flag_code, flag_src};
use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;
use wasm_bindgen::prelude::*;

pub const FLAG_DIR: &str = "flag/flags_w40/";
pub const FLAG_UNKNOWN: &str = "unknown";
pub const DRAG_GRIP_SVG: &str = "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"currentColor\" aria-hidden=\"true\"><circle cx=\"9\" cy=\"6\" r=\"1.8\"/><circle cx=\"15\" cy=\"6\" r=\"1.8\"/><circle cx=\"9\" cy=\"12\" r=\"1.8\"/><circle cx=\"15\" cy=\"12\" r=\"1.8\"/><circle cx=\"9\" cy=\"18\" r=\"1.8\"/><circle cx=\"15\" cy=\"18\" r=\"1.8\"/></svg>";

/// `t(key)` rendered in `lang` (menu labels / node meta / titles).
fn t(lang: &str, key: &str) -> String {
    crate::i18n::tr_for(lang, key, &[])
}

fn icon_data_uri_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^data:image/[a-z0-9.+-]+;base64,[A-Za-z0-9+/=]+$").unwrap())
}

fn js_template(v: Option<&Value>) -> String {
    match v {
        None => "undefined".to_string(),
        Some(Value::Null) => "null".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => js_number_to_string(n.as_f64().unwrap_or(f64::NAN)),
        Some(v) => js_to_string(v),
    }
}

fn text_value(v: Option<&Value>) -> String {
    // Node.prototype.textContent = value (null -> "", undefined -> "undefined").
    match v {
        None => "undefined".to_string(),
        Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(v) => js_to_string(v),
    }
}

fn bracket_addr(address: Option<&Value>) -> String {
    match address {
        None => "undefined".to_string(),
        Some(Value::Null) => "null".to_string(),
        Some(Value::String(s)) => bracket_ipv6(s),
        Some(v) => bracket_ipv6(&js_to_string(v)),
    }
}

fn menu_item(lang: &str, key: &str, class_name: &str) -> Value {
    json!({
        "key": key,
        "label": t(lang, key),
        "class": class_name,
    })
}

fn category_menu(lang: &str, website: bool, has_url: bool) -> Vec<Value> {
    let mut items = Vec::new();
    if website {
        items.push(menu_item(lang, "menu_open_provider", ""));
        items.push(menu_item(lang, "menu_pin_provider", ""));
    }
    if has_url {
        items.push(menu_item(lang, "menu_reload", ""));
    }
    items.push(menu_item(lang, "menu_edit_sub", ""));
    items.push(menu_item(lang, "menu_deduplicate", ""));
    items.push(menu_item(lang, "menu_tcping", "btn-ping-category"));
    items.push(menu_item(lang, "menu_check_http", "btn-ping-category"));
    items.push(menu_item(lang, "menu_check_ip", "btn-ping-category"));
    items.push(menu_item(lang, "menu_get_flag", "btn-ping-category"));
    items.push(menu_item(lang, "menu_delete", "btn-delete-item"));
    items
}

fn node_menu(lang: &str, is_group: bool) -> Vec<Value> {
    let mut items = Vec::new();
    items.push(menu_item(lang, "menu_edit", ""));
    items.push(menu_item(lang, "menu_move_node", ""));
    if is_group {
        items.push(menu_item(lang, "menu_delete", "btn-delete-item"));
        return items;
    }
    items.push(menu_item(lang, "menu_copy_payload", ""));
    items.push(menu_item(lang, "menu_copy_full_config", ""));
    items.push(menu_item(lang, "menu_tcping", "btn-ping-category"));
    items.push(menu_item(lang, "menu_check_http", "btn-ping-category"));
    items.push(menu_item(lang, "menu_check_ip", "btn-ping-category"));
    items.push(menu_item(lang, "menu_get_flag", "btn-ping-category"));
    items.push(menu_item(lang, "menu_delete", "btn-delete-item"));
    items
}

/// `_flagSrc(loc)`.
pub fn flag_src_for_loc(loc: Option<&Value>) -> String {
    flag_src(loc)
}

/// `_flagCode(loc)`.
pub fn flag_code_for_loc(loc: Option<&Value>) -> String {
    flag_code(loc)
}

/// Meta line of a node row in `renderProfiles`.
pub fn node_meta_line(profiles: &Value, node: &Value, lang: &str) -> String {
    if core_profiles::is_group_node(node) {
        let id = node.get("id");
        let groups = routing_ui::all_policy_groups(profiles);
        let found = groups.into_iter().find(|g| match (g.get("id"), id) {
            (Some(Value::String(a)), Some(Value::String(b))) => a == b,
            (Some(a), Some(b)) => a == b,
            _ => false,
        });
        return match found {
            Some(g) => crate::main_logic::policy_group_meta(profiles, &g, lang),
            None => String::new(),
        };
    }
    if node.get("protocol").and_then(Value::as_str) == Some("chain") {
        let raw = node.get("rawUri").and_then(Value::as_str).unwrap_or("");
        let hops = parse_chain_hops(raw);
        if hops.is_empty() {
            return "⛓ CHAIN".to_string();
        }
        let labels: Vec<String> = hops
            .iter()
            .map(|hop| hop.split("://").next().unwrap_or(hop).to_uppercase())
            .collect();
        return format!("⛓ CHAIN: {}", labels.join(" → "));
    }
    let proto = match node.get("protocol") {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    };
    format!(
        "{} | {}:{}",
        proto.to_uppercase(),
        bracket_addr(node.get("address")),
        js_template(node.get("port"))
    )
}

/// `_mkDirectNodeItem()` model: `{label, meta, selected}`.
pub fn direct_node_model(active_config: Option<&str>, lang: &str) -> Value {
    json!({
        "label": t(lang, "builtin_direct_name"),
        "meta": t(lang, "builtin_direct_meta"),
        "selected": active_config.filter(|s| !s.is_empty()).is_none(),
    })
}

/// View model of `renderProfiles()` (excluding `_migrateLegacyPolicyGroups`,
/// which the DOM caller runs first).
pub fn profiles_view(
    profiles: &Value,
    active_config: Option<&str>,
    fetching: &[String],
    expanded: &Value,
    lang: &str,
) -> Value {
    let mut categories: Vec<String> = Vec::new();
    let empty_map = serde_json::Map::new();
    let map = profiles.as_object().unwrap_or(&empty_map);
    for c in js_ordered_keys(map) {
        let cv = &map[c];
        let nodes_len = cv
            .get("nodes")
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0);
        let custom = cv.get("custom").map(|v| truthy(Some(v))).unwrap_or(false);
        if nodes_len > 0 || custom || fetching.iter().any(|f| f == c) {
            categories.push(c.clone());
        }
    }
    for c in fetching {
        if !categories.iter().any(|x| x == c) {
            categories.push(c.clone());
        }
    }
    let mut out_categories = Vec::new();
    for category in &categories {
        let cat_present = map.get(category).map(|v| truthy(Some(v))).unwrap_or(false);
        let is_fetching = fetching.iter().any(|f| f == category);
        let is_expanded = expanded
            .get(category)
            .map(|v| truthy(Some(v)))
            .unwrap_or(false);
        let cat_data = if cat_present {
            map.get(category).cloned().unwrap_or_else(|| json!({}))
        } else {
            json!({ "nodes": [] })
        };
        let nodes_arr: Vec<Value> = cat_data
            .get("nodes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let count = nodes_arr.len();
        let has_url = cat_data
            .get("url")
            .map(|v| truthy(Some(v)))
            .unwrap_or(false);
        let is_website = cat_data
            .get("website")
            .map(|v| truthy(Some(v)))
            .unwrap_or(false);
        let website = if is_website {
            let icon = cat_data
                .get("icon")
                .and_then(Value::as_str)
                .filter(|s| icon_data_uri_re().is_match(s))
                .map(str::to_string);
            let site_title = cat_data
                .get("siteTitle")
                .filter(|v| truthy(Some(v)))
                .map(|v| text_value(Some(v)));
            Some(json!({ "icon": icon, "site_title": site_title }))
        } else {
            None
        };
        let usage = cat_data
            .get("usage")
            .filter(|v| truthy(Some(v)))
            .cloned()
            .unwrap_or(Value::Null);
        let loading_only = is_fetching && !cat_present;
        let mut nodes_out = Vec::new();
        if !loading_only {
            for node in &nodes_arr {
                let id_v = node.get("id");
                let id_tpl = js_template(id_v);
                let is_selected = active_config == Some(format!("{category}:{id_tpl}").as_str());
                let is_chain = node.get("protocol").and_then(Value::as_str) == Some("chain");
                let is_group = core_profiles::is_group_node(node);
                let meta = node_meta_line(profiles, node, lang);
                let flag = if is_group {
                    Value::Null
                } else {
                    Value::String(flag_src_for_loc(node.get("loc")))
                };
                nodes_out.push(json!({
                    "id": id_tpl,
                    "name": text_value(node.get("name")),
                    "meta": meta,
                    "selected": is_selected,
                    "group": is_group,
                    "chain": is_chain,
                    "flag": flag,
                    "has_ping": !is_group,
                    "ping_id": format!("ping-{category}-{id_tpl}"),
                    "menu": node_menu(lang, is_group),
                }));
            }
        }
        out_categories.push(json!({
            "category": category,
            "count": count,
            "expanded": is_expanded,
            "fetching": is_fetching,
            "loading_only": loading_only,
            "has_url": has_url,
            "website": website,
            "usage": usage,
            "cat_menu": if loading_only { Vec::new() } else { category_menu(lang, is_website, has_url) },
            "nodes": nodes_out,
        }));
    }
    json!({
        "empty": out_categories.is_empty(),
        "categories": out_categories,
    })
}

// ---------------------------------------------------------------------------
// wasm32 exports
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = renderProfiles)]
pub fn render_profiles_js() {
    #[cfg(target_arch = "wasm32")]
    web::render_profiles_impl();
}

#[wasm_bindgen(js_name = dropNode)]
pub fn drop_node_js(category: JsValue, nodes: JsValue, from: JsValue, to: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        let check = crate::from_js(nodes).unwrap_or(Value::Null);
        let f = crate::dom::to_number_js(&from) as i64;
        let t = crate::dom::to_number_js(&to) as i64;
        web::drop_node_with_indices(&cat, Some(&check), f, t);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (category, nodes, from, to);
}

#[wasm_bindgen(js_name = _mkDirectNodeItem)]
pub fn mk_direct_node_item_js() -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        web::mk_direct_node_item()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = _mkCategoryLoadingRow)]
pub fn mk_category_loading_row_js() -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        web::mk_category_loading_row()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = _mkButton)]
pub fn mk_button_js(label: JsValue, class_name: JsValue, handler: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let label = if label.is_undefined() || label.is_null() {
            String::new()
        } else {
            crate::dom::js_to_string(&label)
        };
        let class_name = if class_name.is_undefined() || class_name.is_null() {
            String::new()
        } else {
            crate::dom::js_to_string(&class_name)
        };
        web::mk_button_with_handler(&label, &class_name, handler)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (label, class_name, handler);
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = _mkDragHandle)]
pub fn mk_drag_handle_js() -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        web::mk_drag_handle()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = toggleCategoryExpand)]
pub fn toggle_category_expand_js(event: JsValue, category: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        web::toggle_category_expand(&event, &cat);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (event, category);
}

#[wasm_bindgen(js_name = toggleCategoryMenu)]
pub fn toggle_category_menu_js(event: JsValue, button: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::toggle_category_menu(&event, &button);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (event, button);
}

#[wasm_bindgen(js_name = toggleNodeMenu)]
pub fn toggle_node_menu_js(event: JsValue, button: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::toggle_node_menu(&event, &button);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (event, button);
}

#[wasm_bindgen(js_name = copyNodePayloadUrl)]
pub fn copy_node_payload_url_js(event: JsValue, category: JsValue, id: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        let id = crate::dom::js_to_string(&id);
        web::copy_node_payload_url(&event, &cat, &id);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (event, category, id);
}

#[wasm_bindgen(js_name = copyNodeFullConfig)]
pub fn copy_node_full_config_js(event: JsValue, category: JsValue, id: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        let id = crate::dom::js_to_string(&id);
        web::copy_node_full_config(&event, &cat, &id);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (event, category, id);
}

#[wasm_bindgen(js_name = _flagCode)]
pub fn flag_code_js(loc: JsValue) -> String {
    let v = crate::from_js(loc);
    flag_code(v.as_ref())
}

#[wasm_bindgen(js_name = _flagSrc)]
pub fn flag_src_js(loc: JsValue) -> String {
    let v = crate::from_js(loc);
    flag_src(v.as_ref())
}

#[wasm_bindgen(js_name = _mkFlagImg)]
pub fn mk_flag_img_js(node: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let node = crate::from_js(node).unwrap_or(Value::Null);
        match web::mk_flag_img(&node) {
            Some(el) => el.into(),
            None => JsValue::NULL,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = node;
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = _refreshFlagImg)]
pub fn refresh_flag_img_js(category: JsValue, node: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        let node = crate::from_js(node).unwrap_or(Value::Null);
        web::refresh_flag_img_impl(&cat, &node);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (category, node);
}

#[cfg(target_arch = "wasm32")]
pub(crate) mod web {
    use super::*;
    use crate::app_state as st;
    use crate::dom;
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::JsCast;
    use web_sys::Element;

    fn tr(key: &str) -> String {
        crate::i18n::tr(key, &[])
    }

    fn toast(msg: &str, kind: &str) {
        crate::main_shell::web::toast_impl(msg, kind);
    }

    fn event_js(e: &web_sys::Event) -> JsValue {
        let r: &JsValue = e.unchecked_ref();
        r.clone()
    }

    fn set_css_text(el: &Element, text: &str) {
        let style = dom::get_prop(el, "style");
        dom::set_prop(&style, "cssText", JsValue::from_str(text));
    }

    fn set_dataset(el: &Element, key: &str, value: &str) {
        let ds = dom::get_prop(el, "dataset");
        dom::set_prop(&ds, key, JsValue::from_str(value));
    }

    fn stop_prop(evt: &JsValue) {
        if let Ok(f) = dom::get_prop(evt, "stopPropagation").dyn_into::<js_sys::Function>() {
            let _ = f.call0(evt);
        }
    }

    fn create_div(class_name: &str) -> Option<Element> {
        let el = dom::create("div")?;
        if !class_name.is_empty() {
            dom::set_class(&el, class_name);
        }
        Some(el)
    }

    fn mk_button_el(label: &str, class_name: &str) -> Option<Element> {
        let btn = dom::create("button")?;
        if !class_name.is_empty() {
            dom::set_class(&btn, class_name);
        }
        dom::set_text(&btn, label);
        Some(btn)
    }

    fn mk_button(
        label: &str,
        class_name: &str,
        handler: impl FnMut(web_sys::Event) + 'static,
    ) -> Option<Element> {
        let btn = mk_button_el(label, class_name)?;
        dom::on_event(&btn, "click", handler);
        Some(btn)
    }

    pub fn mk_button_with_handler(label: &str, class_name: &str, handler: JsValue) -> JsValue {
        let Some(btn) = mk_button_el(label, class_name) else {
            return JsValue::NULL;
        };
        let btn_c = btn.clone();
        let btn_c2 = btn.clone();
        dom::on_event(&btn, "click", move |e: web_sys::Event| {
            if let Ok(f) = handler.clone().dyn_into::<js_sys::Function>() {
                let ev = event_js(&e);
                let _ = f.call1(&btn_c, &ev);
            }
        });
        btn_c2.into()
    }

    pub fn mk_drag_handle() -> JsValue {
        let Some(h) = dom::create("button") else {
            return JsValue::NULL;
        };
        dom::set_prop(&h, "type", JsValue::from_str("button"));
        dom::set_class(&h, "drag-handle");
        let title = tr("btn_drag_reorder");
        dom::set_prop(&h, "title", JsValue::from_str(&title));
        dom::set_attr(&h, "aria-label", &title);
        dom::set_inner_html(&h, DRAG_GRIP_SVG);
        dom::on_event(&h, "click", |e: web_sys::Event| {
            stop_prop(&event_js(&e));
        });
        h.into()
    }

    pub(crate) fn mk_drag_handle_el() -> Option<Element> {
        mk_drag_handle().dyn_into::<Element>().ok()
    }

    fn mk_category_loading_row_el() -> Option<Element> {
        let row = create_div("category-loading")?;
        if let Some(sp) = create_div("spinner-sm") {
            dom::append(&row, &sp);
        }
        if let Some(tx) = dom::create("span") {
            dom::set_text(&tx, &tr("sub_fetching_row"));
            dom::append(&row, &tx);
        }
        Some(row)
    }

    pub fn mk_category_loading_row() -> JsValue {
        match mk_category_loading_row_el() {
            Some(el) => el.into(),
            None => JsValue::NULL,
        }
    }

    fn mk_direct_node_item_el(active_config: Option<&str>) -> Option<Element> {
        let is_selected = active_config.filter(|s| !s.is_empty()).is_none();
        let item = create_div(&format!(
            "config-item builtin-node{}",
            if is_selected { " selected" } else { "" }
        ))?;
        let info = create_div("config-info")?;
        set_css_text(&info, "flex: 1; display: flex; flex-direction: column;");
        let name_el = create_div("config-name")?;
        dom::set_text(&name_el, &tr("builtin_direct_name"));
        let meta_el = create_div("config-meta")?;
        dom::set_text(&meta_el, &tr("builtin_direct_meta"));
        dom::append(&info, &name_el);
        dom::append(&info, &meta_el);
        dom::on_event(&info, "click", |_e: web_sys::Event| {
            crate::js_async::spawn(async {
                crate::state_flow::web::select_direct_node_impl().await;
            });
        });
        dom::append(&item, &info);
        let actions = create_div("node-actions-container")?;
        if is_selected {
            if let Some(pin) = dom::create("span") {
                dom::set_text(&pin, "📌");
                dom::append(&actions, &pin);
            }
        }
        dom::append(&item, &actions);
        Some(item)
    }

    pub fn mk_direct_node_item() -> JsValue {
        match mk_direct_node_item_el(st::active_config().as_deref()) {
            Some(el) => el.into(),
            None => JsValue::NULL,
        }
    }

    pub fn mk_flag_img(node: &Value) -> Option<Element> {
        let img = dom::create("img")?;
        dom::set_class(&img, "node-flag");
        dom::set_prop(&img, "alt", JsValue::from_str(""));
        dom::set_prop(&img, "draggable", JsValue::FALSE);
        dom::set_prop(&img, "loading", JsValue::from_str("lazy"));
        let id = node.get("id").map(js_to_string).unwrap_or_default();
        set_dataset(&img, "nodeId", &id);
        dom::set_prop(
            &img,
            "src",
            JsValue::from_str(&flag_src_for_loc(node.get("loc"))),
        );
        let img_c = img.clone();
        let once = Closure::once_into_js(move || {
            let fb = format!("{FLAG_DIR}{FLAG_UNKNOWN}.png");
            let src = dom::string_prop(&img_c, "src");
            if !src.ends_with(&fb) {
                dom::set_prop(&img_c, "src", JsValue::from_str(&fb));
            }
        });
        let opts = js_sys::Object::new();
        dom::set_prop(&opts, "once", JsValue::TRUE);
        let _ = dom::call_method(
            &img,
            "addEventListener",
            &[JsValue::from_str("error"), once, opts.into()],
        );
        Some(img)
    }

    pub fn refresh_flag_img_impl(category: &str, node: &Value) {
        let id = node.get("id").map(js_to_string).unwrap_or_default();
        let group = dom::doc_query_all(".category-group").into_iter().find(|g| {
            let ds = dom::get_prop(g, "dataset");
            dom::string_prop(&ds, "category") == category
        });
        let Some(group) = group else { return };
        let img = dom::query_all(&group, "img.node-flag")
            .into_iter()
            .find(|i| {
                let ds = dom::get_prop(i, "dataset");
                dom::string_prop(&ds, "nodeId") == id
            });
        if let Some(img) = img {
            dom::set_prop(
                &img,
                "src",
                JsValue::from_str(&flag_src_for_loc(node.get("loc"))),
            );
        }
    }

    fn restore_ping_result(span: &Element, category: &str, node_id: &str) {
        let f = dom::global_prop("_restorePingResult");
        if let Ok(func) = f.dyn_into::<js_sys::Function>() {
            let _ = func.call3(
                &JsValue::UNDEFINED,
                span,
                &JsValue::from_str(category),
                &JsValue::from_str(node_id),
            );
        }
    }

    fn build_category_header(category: &str, view: &Value) -> Option<Element> {
        let header = create_div("category-header")?;
        set_css_text(
            &header,
            "position: relative; display: flex; justify-content: space-between; align-items: center;",
        );
        let title = dom::create("strong")?;
        let title_text = format!("{category} ({})", view["count"].as_u64().unwrap_or(0));
        dom::set_text(&title, &title_text);
        dom::set_prop(&title, "title", JsValue::from_str(&title_text));
        let website = view.get("website").filter(|v| v.is_object());
        if let Some(site) = website {
            let left = create_div("")?;
            set_css_text(
                &left,
                "display:flex; align-items:center; gap:10px; min-width:0;",
            );
            if let Some(icon) = site.get("icon").and_then(Value::as_str) {
                if let Some(img) = dom::create("img") {
                    dom::set_prop(&img, "src", JsValue::from_str(icon));
                    dom::set_prop(&img, "alt", JsValue::from_str(""));
                    set_css_text(
                        &img,
                        "width:28px; height:28px; border-radius:6px; object-fit:contain; flex:none;",
                    );
                    dom::append(&left, &img);
                }
            }
            let col = create_div("")?;
            set_css_text(&col, "display:flex; flex-direction:column; min-width:0;");
            dom::append(&col, &title);
            if let Some(site_title) = site.get("site_title").and_then(Value::as_str) {
                if let Some(sub) = dom::create("small") {
                    dom::set_text(&sub, site_title);
                    set_css_text(
                        &sub,
                        "color:var(--text-muted); white-space:nowrap; overflow:hidden; text-overflow:ellipsis;",
                    );
                    dom::append(&col, &sub);
                }
            }
            dom::append(&left, &col);
            dom::append(&header, &left);
        } else {
            dom::append(&header, &title);
        }
        Some(header)
    }

    fn push_category_menu_button(
        dropdown: &Element,
        key: &str,
        label: &str,
        class: &str,
        category: &str,
    ) {
        let cat = category.to_string();
        let btn = match key {
            "menu_open_provider" => mk_button(label, class, move |_e: web_sys::Event| {
                st::call_or("openProviderSite", &[JsValue::from_str(&cat)], || {});
                crate::main_shell::web::close_all_menus();
            }),
            "menu_pin_provider" => {
                let cat = category.to_string();
                mk_button(label, class, move |_e: web_sys::Event| {
                    st::call_or("pinProviderShortcut", &[JsValue::from_str(&cat)], || {});
                    crate::main_shell::web::close_all_menus();
                })
            }
            "menu_reload" => mk_button(label, class, move |_e: web_sys::Event| {
                crate::state_flow::web::reload_category(&cat);
                crate::main_shell::web::close_all_menus();
            }),
            "menu_edit_sub" => mk_button(label, class, move |_e: web_sys::Event| {
                crate::node_modal::web::open_edit_sub_modal(&cat);
                crate::main_shell::web::close_all_menus();
            }),
            "menu_deduplicate" => mk_button(label, class, move |_e: web_sys::Event| {
                crate::state_flow::web::deduplicate_category(&cat);
                crate::main_shell::web::close_all_menus();
            }),
            "menu_tcping" => mk_button(label, class, move |e: web_sys::Event| {
                st::call_or(
                    "runCategoryTest",
                    &[
                        event_js(&e),
                        JsValue::from_str(&cat),
                        JsValue::from_str("tcp"),
                    ],
                    || {},
                );
            }),
            "menu_check_http" => mk_button(label, class, move |e: web_sys::Event| {
                st::call_or(
                    "runCategoryTest",
                    &[
                        event_js(&e),
                        JsValue::from_str(&cat),
                        JsValue::from_str("http"),
                    ],
                    || {},
                );
            }),
            "menu_check_ip" => mk_button(label, class, move |e: web_sys::Event| {
                st::call_or(
                    "runCategoryTest",
                    &[
                        event_js(&e),
                        JsValue::from_str(&cat),
                        JsValue::from_str("ip"),
                    ],
                    || {},
                );
            }),
            "menu_get_flag" => mk_button(label, class, move |e: web_sys::Event| {
                st::call_or(
                    "runCategoryFlags",
                    &[event_js(&e), JsValue::from_str(&cat)],
                    || {},
                );
            }),
            "menu_delete" => mk_button(label, class, move |_e: web_sys::Event| {
                let c = cat.clone();
                crate::js_async::spawn(async move {
                    crate::state_flow::web::remove_category_impl(c).await;
                });
                crate::main_shell::web::close_all_menus();
            }),
            _ => mk_button(label, class, |_e: web_sys::Event| {}),
        };
        if let Some(b) = btn {
            dom::append(dropdown, &b);
        }
    }

    struct NodeMenuCtx<'a> {
        category: &'a str,
        id: &'a str,
        is_group: bool,
        is_chain: bool,
    }

    fn push_node_menu_button(
        dropdown: &Element,
        key: &str,
        label: &str,
        class: &str,
        ctx: &NodeMenuCtx<'_>,
    ) {
        let cat = ctx.category.to_string();
        let id_s = ctx.id.to_string();
        let is_group = ctx.is_group;
        let is_chain = ctx.is_chain;
        let btn = match key {
            "menu_edit" => mk_button(label, class, move |e: web_sys::Event| {
                if is_group {
                    stop_prop(&event_js(&e));
                    crate::main_shell::web::close_all_menus();
                    st::call_or("openPolicyGroupModal", &[JsValue::from_str(&id_s)], || {});
                    return;
                }
                let ev = event_js(&e);
                if is_chain {
                    crate::node_modal::web::open_proxy_chain_edit_modal(&ev, &cat, &id_s);
                } else {
                    crate::node_modal::web::open_edit_node_modal(&ev, &cat, &id_s);
                }
            }),
            "menu_move_node" => mk_button(label, class, move |e: web_sys::Event| {
                st::call_or(
                    "openMoveNodeModal",
                    &[
                        event_js(&e),
                        JsValue::from_str(&cat),
                        JsValue::from_str(&id_s),
                    ],
                    || {},
                );
            }),
            "menu_copy_payload" => mk_button(label, class, move |e: web_sys::Event| {
                let ev = event_js(&e);
                copy_node_payload_url(&ev, &cat, &id_s);
            }),
            "menu_copy_full_config" => mk_button(label, class, move |e: web_sys::Event| {
                let ev = event_js(&e);
                copy_node_full_config(&ev, &cat, &id_s);
            }),
            "menu_tcping" | "menu_check_http" | "menu_check_ip" => {
                let mode = match key {
                    "menu_tcping" => "tcp",
                    "menu_check_http" => "http",
                    _ => "ip",
                };
                mk_button(label, class, move |e: web_sys::Event| {
                    st::call_or(
                        "runNodeTest",
                        &[
                            event_js(&e),
                            JsValue::from_str(&cat),
                            JsValue::from_str(&id_s),
                            JsValue::from_str(mode),
                        ],
                        || {},
                    );
                })
            }
            "menu_get_flag" => mk_button(label, class, move |e: web_sys::Event| {
                st::call_or(
                    "runNodeFlag",
                    &[
                        event_js(&e),
                        JsValue::from_str(&cat),
                        JsValue::from_str(&id_s),
                    ],
                    || {},
                );
            }),
            "menu_delete" => mk_button(label, class, move |e: web_sys::Event| {
                let ev = event_js(&e);
                let c = cat.clone();
                let i = id_s.clone();
                crate::js_async::spawn(async move {
                    crate::state_flow::web::delete_node_impl(&ev, c, i).await;
                });
            }),
            _ => mk_button(label, class, |_e: web_sys::Event| {}),
        };
        if let Some(b) = btn {
            dom::append(dropdown, &b);
        }
    }

    // ---- long-press drag sorting of node rows --------------------------------

    const LONG_PRESS_MS: f64 = 400.0;
    const LONG_PRESS_SLOP: f64 = 10.0;

    thread_local! {
        static LONG_PRESS_DRAGGING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static LONG_PRESS_CLICK_BLOCK_UNTIL: std::cell::Cell<f64> = const { std::cell::Cell::new(0.0) };
    }

    struct LpState {
        timer: i32,
        move_fn: Option<JsValue>,
        up_fn: Option<JsValue>,
        cancel_fn: Option<JsValue>,
        done: bool,
    }

    fn lp_abort(state: &std::rc::Rc<std::cell::RefCell<LpState>>) {
        let mut s = state.borrow_mut();
        if s.done {
            return;
        }
        s.done = true;
        if s.timer != 0 {
            let _ = dom::call_global("clearTimeout", &[JsValue::from_f64(s.timer as f64)]);
            s.timer = 0;
        }
        if let Some(doc) = dom::document() {
            let target: &web_sys::EventTarget = doc.unchecked_ref();
            if let Some(f) = &s.move_fn {
                if let Ok(func) = f.clone().dyn_into::<js_sys::Function>() {
                    let _ = target.remove_event_listener_with_callback_and_bool(
                        "pointermove",
                        &func,
                        true,
                    );
                }
            }
            if let Some(f) = &s.up_fn {
                if let Ok(func) = f.clone().dyn_into::<js_sys::Function>() {
                    let _ = target.remove_event_listener_with_callback_and_bool(
                        "pointerup",
                        &func,
                        true,
                    );
                }
            }
            if let Some(f) = &s.cancel_fn {
                if let Ok(func) = f.clone().dyn_into::<js_sys::Function>() {
                    let _ = target.remove_event_listener_with_callback_and_bool(
                        "pointercancel",
                        &func,
                        true,
                    );
                }
            }
        }
        s.move_fn = None;
        s.up_fn = None;
        s.cancel_fn = None;
    }

    fn closure_fn_js<T: ?Sized>(closure: &Closure<T>) -> (js_sys::Function, JsValue) {
        let f: &js_sys::Function = closure.as_ref().unchecked_ref();
        (f.clone(), f.clone().into())
    }

    pub fn init_long_press_sort(container: &Element) {
        if dom::get_prop(container, "_longPressSortReady").is_truthy() {
            return;
        }
        dom::set_prop(container, "_longPressSortReady", JsValue::TRUE);
        // Once a drag has started the finger moves the row, not the page.
        let touch = Closure::<dyn FnMut(web_sys::Event)>::new(move |e: web_sys::Event| {
            if LONG_PRESS_DRAGGING.with(|c| c.get()) {
                e.prevent_default();
            }
        });
        let (_, touch_js) = closure_fn_js(&touch);
        let opts = js_sys::Object::new();
        dom::set_prop(&opts, "passive", JsValue::FALSE);
        let _ = dom::call_method(
            container.as_ref(),
            "addEventListener",
            &[JsValue::from_str("touchmove"), touch_js, opts.into()],
        );
        touch.forget();
        let ctx_menu = Closure::<dyn FnMut(web_sys::Event)>::new(move |e: web_sys::Event| {
            let ev = event_js(&e);
            let target = dom::get_prop(&ev, "target");
            if dom::call_method(
                &target,
                "closest",
                &[JsValue::from_str(".nodes-list .config-item")],
            )
            .map(|v| v.is_truthy())
            .unwrap_or(false)
            {
                e.prevent_default();
            }
        });
        let (_, cm_js) = closure_fn_js(&ctx_menu);
        let _ = dom::call_method(
            container.as_ref(),
            "addEventListener",
            &[JsValue::from_str("contextmenu"), cm_js],
        );
        ctx_menu.forget();
        let click = Closure::<dyn FnMut(web_sys::Event)>::new(move |e: web_sys::Event| {
            if js_sys::Date::now() < LONG_PRESS_CLICK_BLOCK_UNTIL.with(|c| c.get()) {
                e.prevent_default();
                e.stop_propagation();
            }
        });
        let (_, click_js) = closure_fn_js(&click);
        let _ = dom::call_method(
            container.as_ref(),
            "addEventListener",
            &[JsValue::from_str("click"), click_js, JsValue::TRUE],
        );
        click.forget();
    }

    pub fn attach_long_press_sort(list: &Element, item: &Element, category: &str) {
        let list_c = list.clone();
        let item_c = item.clone();
        let cat = category.to_string();
        dom::on_event(item, "pointerdown", move |e: web_sys::Event| {
            if LONG_PRESS_DRAGGING.with(|c| c.get()) {
                return;
            }
            let ev = event_js(&e);
            if !dom::get_prop(&ev, "isPrimary").is_truthy() {
                return;
            }
            let pointer_type = dom::string_prop(&ev, "pointerType");
            let button = dom::to_number_js(&dom::get_prop(&ev, "button"));
            if pointer_type == "mouse" && button != 0.0 {
                return;
            }
            let target = dom::get_prop(&ev, "target");
            if dom::call_method(
                &target,
                "closest",
                &[JsValue::from_str(".node-menu-container")],
            )
            .map(|v| v.is_truthy())
            .unwrap_or(false)
            {
                return;
            }
            LONG_PRESS_CLICK_BLOCK_UNTIL.with(|c| c.set(0.0));
            let pointer_id = dom::get_prop(&ev, "pointerId").as_f64().unwrap_or(0.0);
            let client_x = dom::get_prop(&ev, "clientX").as_f64().unwrap_or(0.0);
            let client_y = dom::get_prop(&ev, "clientY").as_f64().unwrap_or(0.0);
            let state = std::rc::Rc::new(std::cell::RefCell::new(LpState {
                timer: 0,
                move_fn: None,
                up_fn: None,
                cancel_fn: None,
                done: false,
            }));

            let st_move = state.clone();
            let on_move = Closure::<dyn FnMut(web_sys::Event)>::new(move |e: web_sys::Event| {
                let ev = event_js(&e);
                if dom::get_prop(&ev, "pointerId").as_f64().unwrap_or(0.0) != pointer_id {
                    return;
                }
                let x = dom::get_prop(&ev, "clientX").as_f64().unwrap_or(0.0);
                let y = dom::get_prop(&ev, "clientY").as_f64().unwrap_or(0.0);
                if ((x - client_x).powi(2) + (y - client_y).powi(2)).sqrt() > LONG_PRESS_SLOP {
                    lp_abort(&st_move);
                }
            });
            let (mv_func, mv_js) = closure_fn_js(&on_move);
            on_move.forget();
            state.borrow_mut().move_fn = Some(mv_js);

            let st_up = state.clone();
            let on_up = Closure::<dyn FnMut(web_sys::Event)>::new(move |_e: web_sys::Event| {
                lp_abort(&st_up);
            });
            let (up_func, up_js) = closure_fn_js(&on_up);
            on_up.forget();
            state.borrow_mut().up_fn = Some(up_js);

            let st_cancel = state.clone();
            let on_cancel = Closure::<dyn FnMut(web_sys::Event)>::new(move |_e: web_sys::Event| {
                lp_abort(&st_cancel);
            });
            let (cancel_func, cancel_js) = closure_fn_js(&on_cancel);
            on_cancel.forget();
            state.borrow_mut().cancel_fn = Some(cancel_js);

            let st_timer = state.clone();
            let item_t = item_c.clone();
            let list_t = list_c.clone();
            let cat_t = cat.clone();
            let ptype_t = pointer_type.clone();
            let timer = Closure::once_into_js(move || {
                lp_abort(&st_timer);
                if !dom::get_prop(item_t.as_ref(), "isConnected").is_truthy()
                    || LONG_PRESS_DRAGGING.with(|c| c.get())
                {
                    return;
                }
                LONG_PRESS_CLICK_BLOCK_UNTIL.with(|c| c.set(f64::INFINITY));
                let synth = js_sys::Object::new();
                dom::set_prop(&synth, "currentTarget", item_t.clone().into());
                dom::set_prop(&synth, "pointerId", JsValue::from_f64(pointer_id));
                dom::set_prop(&synth, "clientY", JsValue::from_f64(client_y));
                dom::set_prop(&synth, "pointerType", JsValue::from_str(&ptype_t));
                dom::set_prop(&synth, "button", JsValue::from_f64(0.0));
                let opts = js_sys::Object::new();
                let cat_drop = cat_t.clone();
                let on_drop = Closure::once_into_js(move |from: JsValue, to: JsValue| {
                    let f = dom::to_number_js(&from) as i64;
                    let t = dom::to_number_js(&to) as i64;
                    drop_node_with_indices(&cat_drop, None, f, t);
                });
                dom::set_prop(&opts, "onDrop", on_drop);
                let on_cancel_drag = Closure::once_into_js(|| {
                    render_profiles_impl();
                });
                dom::set_prop(&opts, "onCancel", on_cancel_drag);
                let on_end = Closure::once_into_js(|| {
                    LONG_PRESS_DRAGGING.with(|c| c.set(false));
                    LONG_PRESS_CLICK_BLOCK_UNTIL.with(|c| c.set(js_sys::Date::now() + 350.0));
                });
                dom::set_prop(&opts, "onEnd", on_end);
                crate::routing_tab::start_drag_sort_js(
                    synth.into(),
                    list_t.clone().into(),
                    item_t.clone().into(),
                    JsValue::from_str(".config-item"),
                    opts.into(),
                );
                let dragging = dom::has_class(&item_t, "drag-sorting");
                LONG_PRESS_DRAGGING.with(|c| c.set(dragging));
            });
            let id = dom::call_global("setTimeout", &[timer, JsValue::from_f64(LONG_PRESS_MS)])
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0) as i32;
            state.borrow_mut().timer = id;
            if let Some(doc) = dom::document() {
                let target: &web_sys::EventTarget = doc.unchecked_ref();
                let _ =
                    target.add_event_listener_with_callback_and_bool("pointermove", &mv_func, true);
                let _ =
                    target.add_event_listener_with_callback_and_bool("pointerup", &up_func, true);
                let _ = target.add_event_listener_with_callback_and_bool(
                    "pointercancel",
                    &cancel_func,
                    true,
                );
            }
        });
    }

    pub fn drop_node_with_indices(category: &str, nodes_check: Option<&Value>, from: i64, to: i64) {
        let mut profiles = st::profiles();
        let current_nodes = profiles
            .get(category)
            .filter(|v| truthy(Some(v)))
            .and_then(|c| c.get("nodes"))
            .and_then(Value::as_array)
            .cloned();
        let Some(mut nodes) = current_nodes else {
            render_profiles_impl();
            return;
        };
        if let Some(check) = nodes_check {
            if *check != Value::Array(nodes.clone()) {
                render_profiles_impl();
                return;
            }
        }
        if from < 0 || from as usize >= nodes.len() || !truthy(nodes.get(from as usize)) {
            render_profiles_impl();
            return;
        }
        let moved = nodes.remove(from as usize);
        let len = nodes.len() as i64;
        let insert_at = if to < 0 {
            (len + to).max(0) as usize
        } else {
            to.min(len) as usize
        };
        nodes.insert(insert_at, moved);
        if let Some(cat_obj) = profiles.get_mut(category).and_then(Value::as_object_mut) {
            cat_obj.insert("nodes".into(), Value::Array(nodes));
            cat_obj.insert("customOrder".into(), Value::Bool(true));
        }
        st::set_profiles(&profiles);
        crate::state_flow::web::save_profiles();
        render_profiles_impl();
    }

    pub fn render_profiles_impl() {
        crate::main_shell::web::close_action_menu(); // its [⋮] button is about to be rebuilt
                                                     // _migrateLegacyPolicyGroups()
        let mut adv = st::adv();
        let mut profiles = st::profiles();
        if routing_ui::migrate_legacy_policy_groups(&mut adv, &mut profiles) {
            st::set_adv(&adv);
            st::set_profiles(&profiles);
            crate::state_flow::web::save_profiles();
            st::call_or("persistRoutingRules", &[], || {});
        }

        let Some(container) = dom::el("profiles-container") else {
            return;
        };
        init_long_press_sort(&container);
        dom::set_inner_html(&container, "");

        let active = st::active_config();
        if let Some(direct) = mk_direct_node_item_el(active.as_deref()) {
            dom::append(&container, &direct);
        }

        let profiles = st::profiles();
        let fetching = crate::state_flow::web::sub_fetching_list();
        let expanded = st::expanded();
        let lang = crate::i18n::effective_lang();
        let view = profiles_view(&profiles, active.as_deref(), &fetching, &expanded, &lang);

        if view["empty"].as_bool().unwrap_or(false) {
            if let Some(p) = dom::create("p") {
                set_css_text(
                    &p,
                    "color: var(--text-muted); font-size:14px; text-align:center; padding: 24px 0;",
                );
                dom::set_inner_html(&p, &tr("no_configs"));
                dom::append(&container, &p);
            }
            return;
        }

        let categories = view["categories"].as_array().cloned().unwrap_or_default();
        for cat_view in &categories {
            let category = cat_view["category"].as_str().unwrap_or("").to_string();
            let fetching_here = cat_view["fetching"].as_bool().unwrap_or(false);
            let loading_only = cat_view["loading_only"].as_bool().unwrap_or(false);
            let is_expanded = cat_view["expanded"].as_bool().unwrap_or(false);

            let Some(group) = create_div("category-group") else {
                continue;
            };
            set_dataset(&group, "category", &category);
            let Some(header) = build_category_header(&category, cat_view) else {
                continue;
            };

            if loading_only {
                dom::append(&group, &header);
                if let Some(row) = mk_category_loading_row_el() {
                    dom::append(&group, &row);
                }
                dom::append(&container, &group);
                continue;
            }

            let Some(menu_wrap) = create_div("category-menu-container") else {
                continue;
            };
            set_css_text(&menu_wrap, "display: flex; align-items: center; gap: 8px;");

            if !fetching_here {
                if let Some(grip_el) = mk_drag_handle_el() {
                    let container_c = container.clone();
                    let group_c = group.clone();
                    dom::on_event(&grip_el, "pointerdown", move |e: web_sys::Event| {
                        let ev = event_js(&e);
                        let f = dom::global_prop("_startDragSort");
                        let Ok(func) = f.dyn_into::<js_sys::Function>() else {
                            return;
                        };
                        let opts = js_sys::Object::new();
                        dom::set_prop(
                            &opts,
                            "containerClass",
                            JsValue::from_str("sorting-categories"),
                        );
                        let cont = container_c.clone();
                        let on_drop = Closure::once_into_js(move || {
                            let names: Vec<String> =
                                dom::query_all(&cont, ":scope > .category-group")
                                    .into_iter()
                                    .map(|g| {
                                        let ds = dom::get_prop(&g, "dataset");
                                        dom::string_prop(&ds, "category")
                                    })
                                    .collect();
                            if let Ok(f) =
                                dom::global_prop("dropCategory").dyn_into::<js_sys::Function>()
                            {
                                let arr = js_sys::Array::new();
                                for n in &names {
                                    arr.push(&JsValue::from_str(n));
                                }
                                let _ = f.call1(&JsValue::UNDEFINED, &arr);
                            } else {
                                crate::main_shell::web::drop_category(&names);
                            }
                        });
                        dom::set_prop(&opts, "onDrop", on_drop);
                        let on_cancel = Closure::once_into_js(|| {
                            render_profiles_impl();
                        });
                        dom::set_prop(&opts, "onCancel", on_cancel);
                        let _ = func.call5(
                            &JsValue::UNDEFINED,
                            &ev,
                            &container_c,
                            &group_c,
                            &JsValue::from_str(".category-group"),
                            &opts,
                        );
                    });
                    dom::append(&menu_wrap, &grip_el);
                }
            }

            let expand_label = if is_expanded { "▽" } else { "▷" };
            {
                let cat = category.clone();
                if let Some(expand_btn) = mk_button(
                    expand_label,
                    "btn-menu-trigger",
                    move |e: web_sys::Event| {
                        let ev = event_js(&e);
                        toggle_category_expand(&ev, &cat);
                    },
                ) {
                    set_css_text(&expand_btn, "font-weight: bold; width: 28px;");
                    dom::append(&menu_wrap, &expand_btn);
                }
            }

            let kebab = mk_button_el("⋮", "btn-menu-trigger");
            if let Some(k) = &kebab {
                let btn_c = k.clone();
                dom::on_event(k, "click", move |e: web_sys::Event| {
                    let ev = event_js(&e);
                    toggle_category_menu(&ev, &btn_c.clone().into());
                });
            }

            if let Some(k) = &kebab {
                dom::append(&menu_wrap, k);
            }
            if let Some(dropdown) = create_div("category-dropdown-menu") {
                for item in cat_view["cat_menu"].as_array().cloned().unwrap_or_default() {
                    let key = item["key"].as_str().unwrap_or("");
                    let label = item["label"].as_str().unwrap_or("");
                    let class = item["class"].as_str().unwrap_or("");
                    push_category_menu_button(&dropdown, key, label, class, &category);
                }
                dom::append(&menu_wrap, &dropdown);
            }
            dom::append(&header, &menu_wrap);
            dom::append(&group, &header);

            if !cat_view["usage"].is_null() {
                if let Some(row) = crate::main_logic::mk_sub_usage_row_value(&cat_view["usage"]) {
                    dom::append(&group, &row);
                }
            }
            if fetching_here {
                if let Some(row) = mk_category_loading_row_el() {
                    dom::append(&group, &row);
                }
            }

            if let Some(list_node) = create_div("nodes-list") {
                dom::set_style(
                    &list_node,
                    "display",
                    if is_expanded { "block" } else { "none" },
                );
                for node_view in cat_view["nodes"].as_array().cloned().unwrap_or_default() {
                    let id = node_view["id"].as_str().unwrap_or("").to_string();
                    let is_selected = node_view["selected"].as_bool().unwrap_or(false);
                    let is_group = node_view["group"].as_bool().unwrap_or(false);
                    let is_chain = node_view["chain"].as_bool().unwrap_or(false);
                    let Some(item) = create_div(&format!(
                        "config-item{}",
                        if is_selected { " selected" } else { "" }
                    )) else {
                        continue;
                    };
                    attach_long_press_sort(&list_node, &item, &category);
                    if !is_group {
                        let loc_node = crate::state_flow::find_node(&profiles, &category, &id)
                            .cloned()
                            .unwrap_or_else(|| json!({ "id": id, "loc": null }));
                        if let Some(flag) = mk_flag_img(&loc_node) {
                            let cat_c = category.clone();
                            let id_c = id.clone();
                            dom::on_event(&flag, "click", move |_e: web_sys::Event| {
                                let cat = cat_c.clone();
                                let id = id_c.clone();
                                crate::js_async::spawn(async move {
                                    crate::state_flow::web::select_node_impl(cat, id).await;
                                });
                            });
                            dom::append(&item, &flag);
                        }
                    }
                    if let Some(info) = create_div("config-info") {
                        set_css_text(&info, "flex: 1; display: flex; flex-direction: column;");
                        if let Some(name_el) = create_div("config-name") {
                            dom::set_text(&name_el, node_view["name"].as_str().unwrap_or(""));
                            dom::append(&info, &name_el);
                        }
                        if let Some(meta_el) = create_div("config-meta") {
                            dom::set_text(&meta_el, node_view["meta"].as_str().unwrap_or(""));
                            dom::append(&info, &meta_el);
                        }
                        let cat_c = category.clone();
                        let id_c = id.clone();
                        dom::on_event(&info, "click", move |_e: web_sys::Event| {
                            let cat = cat_c.clone();
                            let id = id_c.clone();
                            crate::js_async::spawn(async move {
                                crate::state_flow::web::select_node_impl(cat, id).await;
                            });
                        });
                        dom::append(&item, &info);
                    }
                    if let Some(actions) = create_div("node-actions-container") {
                        if is_selected {
                            if let Some(pin) = dom::create("span") {
                                dom::set_text(&pin, "📌");
                                dom::append(&actions, &pin);
                            }
                        }
                        if let Some(node_menu_wrap) = create_div("node-menu-container") {
                            set_css_text(
                                &node_menu_wrap,
                                "display: flex; align-items: center; justify-content: flex-end; gap: 8px; position: relative;",
                            );
                            if node_view["has_ping"].as_bool().unwrap_or(false) {
                                if let Some(ping_span) = dom::create("span") {
                                    dom::set_prop(
                                        &ping_span,
                                        "id",
                                        JsValue::from_str(
                                            node_view["ping_id"].as_str().unwrap_or(""),
                                        ),
                                    );
                                    dom::set_class(&ping_span, "ping-info");
                                    set_css_text(
                                        &ping_span,
                                        "text-align: right; white-space: nowrap;",
                                    );
                                    restore_ping_result(&ping_span, &category, &id);
                                    dom::append(&node_menu_wrap, &ping_span);
                                }
                            }
                            let node_kebab = mk_button_el("⋮", "btn-menu-trigger");
                            if let Some(nk) = &node_kebab {
                                set_css_text(nk, "flex-shrink: 0;");
                                let btn_c = nk.clone();
                                dom::on_event(nk, "click", move |e: web_sys::Event| {
                                    let ev = event_js(&e);
                                    toggle_node_menu(&ev, &btn_c.clone().into());
                                });
                            }
                            if let Some(nk) = &node_kebab {
                                dom::append(&node_menu_wrap, nk);
                            }
                            if let Some(node_dropdown) = create_div("node-dropdown-menu") {
                                for item in
                                    node_view["menu"].as_array().cloned().unwrap_or_default()
                                {
                                    let key = item["key"].as_str().unwrap_or("");
                                    let label = item["label"].as_str().unwrap_or("");
                                    let class = item["class"].as_str().unwrap_or("");
                                    let menu_ctx = NodeMenuCtx {
                                        category: &category,
                                        id: &id,
                                        is_group,
                                        is_chain,
                                    };
                                    push_node_menu_button(
                                        &node_dropdown,
                                        key,
                                        label,
                                        class,
                                        &menu_ctx,
                                    );
                                }
                                dom::append(&node_menu_wrap, &node_dropdown);
                            }
                            dom::append(&actions, &node_menu_wrap);
                        }
                        dom::append(&item, &actions);
                    }
                    dom::append(&list_node, &item);
                }
                dom::append(&group, &list_node);
            }
            dom::append(&container, &group);
        }
    }

    pub fn toggle_category_expand(evt: &JsValue, category: &str) {
        stop_prop(evt);
        let mut expanded = st::expanded();
        let cur = st::expanded_is_on(&expanded, category);
        st::expanded_set(&mut expanded, category, !cur);
        st::set_expanded(&expanded);
        render_profiles_impl();
    }

    pub fn toggle_category_menu(evt: &JsValue, button: &JsValue) {
        stop_prop(evt);
        let current = dom::get_prop(button, "nextElementSibling");
        crate::main_shell::web::close_all_menus();
        if !current.is_truthy() {
            return;
        }
        let title = dom::call_method(button, "closest", &[JsValue::from_str(".category-group")])
            .filter(|g| g.is_truthy())
            .map(|g| dom::string_prop(&dom::get_prop(&g, "dataset"), "category"))
            .unwrap_or_default();
        if let Ok(menu) = current.dyn_into::<web_sys::Element>() {
            crate::main_shell::web::open_action_menu(&menu, &title);
        }
    }

    pub fn toggle_node_menu(evt: &JsValue, button: &JsValue) {
        stop_prop(evt);
        let current = dom::get_prop(button, "nextElementSibling");
        crate::main_shell::web::close_all_menus();
        if !current.is_truthy() {
            return;
        }
        let title = dom::call_method(button, "closest", &[JsValue::from_str(".config-item")])
            .filter(|item| item.is_truthy())
            .and_then(|item| {
                dom::call_method(&item, "querySelector", &[JsValue::from_str(".config-name")])
            })
            .filter(|name| name.is_truthy())
            .and_then(|name| {
                let text = dom::get_prop(&name, "textContent");
                text.as_string()
            })
            .unwrap_or_default();
        if let Ok(menu) = current.dyn_into::<web_sys::Element>() {
            crate::main_shell::web::open_action_menu(&menu, &title);
        }
    }

    fn clipboard_write(text: String, ok_key: &'static str, fail_key: &'static str) {
        crate::js_async::spawn(async move {
            let nav = dom::global_prop("navigator");
            let clip = dom::get_prop(&nav, "clipboard");
            let res = match dom::call_method(&clip, "writeText", &[JsValue::from_str(&text)]) {
                Some(v) => crate::js_async::await_value(v).await,
                None => Err(JsValue::from_str("no clipboard")),
            };
            match res {
                Ok(_) => toast(&tr(ok_key), "success"),
                Err(_) => toast(&tr(fail_key), "error"),
            }
        });
    }

    pub fn copy_node_payload_url(evt: &JsValue, category: &str, id: &str) {
        stop_prop(evt);
        crate::main_shell::web::close_all_menus();
        let profiles = st::profiles();
        let Some(node) = crate::state_flow::find_node(&profiles, category, id) else {
            return;
        };
        let text = match node.get("rawUri") {
            Some(v) if truthy(Some(v)) => js_to_string(v),
            _ => String::new(),
        };
        clipboard_write(
            text,
            "toast_node_payload_copied",
            "toast_node_payload_copy_fail",
        );
    }

    pub fn copy_node_full_config(evt: &JsValue, category: &str, id: &str) {
        stop_prop(evt);
        crate::main_shell::web::close_all_menus();
        let profiles = st::profiles();
        let Some(node) = crate::state_flow::find_node(&profiles, category, id).cloned() else {
            return;
        };
        let raw_uri = crate::state_flow::node_raw_uri(&node);
        let config_str = match crate::state_flow::web::resolve_xray_config_impl(&raw_uri) {
            Ok(c) => c,
            Err(_) => {
                toast(&tr("toast_node_config_gen_fail"), "error");
                return;
            }
        };
        if let Ok(parsed) = mv2r_core::util::parse_js_json(&config_str) {
            if let Some(err) = parsed.get("error").filter(|v| truthy(Some(v))) {
                let _ = err;
                toast(&tr("toast_node_config_gen_fail"), "error");
                return;
            }
        }
        clipboard_write(
            config_str,
            "toast_node_config_copied",
            "toast_node_config_copy_fail",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mv2r_core::chain::build_chain_uri;
    use serde_json::json;

    #[test]
    fn flag_src_and_code() {
        assert_eq!(flag_code_for_loc(Some(&json!(" VN "))), "vn");
        assert_eq!(flag_code_for_loc(Some(&json!("v1"))), "");
        assert_eq!(
            flag_src_for_loc(Some(&json!("jp"))),
            "flag/flags_w40/jp.png"
        );
        assert_eq!(
            flag_src_for_loc(Some(&json!(""))),
            "flag/flags_w40/unknown.png"
        );
    }

    #[test]
    fn meta_lines() {
        let profiles = json!({});
        let node = json!({"protocol": "vless", "address": "2001:db8::1", "port": 443});
        assert_eq!(
            node_meta_line(&profiles, &node, "en"),
            "VLESS | [2001:db8::1]:443"
        );
        let chain_uri = build_chain_uri(&["vless://a".to_string(), "trojan://b".to_string()]);
        let chain = json!({"protocol": "chain", "rawUri": chain_uri});
        assert_eq!(
            node_meta_line(&profiles, &chain, "en"),
            "⛓ CHAIN: VLESS → TROJAN"
        );
    }
}
