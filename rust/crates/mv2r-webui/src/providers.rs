//! `main.js` provider-site flows (U9 batch 5): add-provider modal, category
//! creation, favicon/site-title refresh, the mini-browser hand-off jobs
//! (`takeProviderConnect/Info/Add/Sync`), provider shortcuts and the
//! `openProviderSite` / `pinProviderShortcut` host calls.
//!
//! Pure helpers (`provider_category_name`, `provider_title_clean`,
//! `icon_link_rank`, `resolve_icon_candidate`, `is_valid_png_data_uri`) are
//! host-testable; the DOM/network glue is `wasm32`-only.

#[cfg(target_arch = "wasm32")]
use mv2r_core::util::js_to_string;
use mv2r_core::util::{is_js_whitespace, js_trim, truthy};
use mv2r_core::webui_misc;
use serde_json::Value;
use wasm_bindgen::prelude::*;

pub const PROVIDER_UA: &str = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Mobile Safari/537.36";

/// `_createProvider(url, wantedName)` category-name resolution: trimmed
/// wanted name or the URL host, validated by `_validCategoryName`, made unique
/// with a ` (2)`, ` (3)`, ... suffix when the name is taken.
pub fn provider_category_name(
    profiles: &Value,
    url: &str,
    wanted_name: &str,
) -> Result<String, &'static str> {
    let mut name = js_trim(wanted_name).to_string();
    if name.is_empty() {
        name = url::Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default();
    }
    if !webui_misc::valid_category_name(&name) {
        return Err("toast_category_bad_name");
    }
    let taken = |n: &str| -> bool {
        profiles
            .as_object()
            .and_then(|m| m.get(n))
            .map(|v| truthy(Some(v)))
            .unwrap_or(false)
    };
    if taken(&name) {
        let base = name.clone();
        let mut i = 2u64;
        loop {
            let cand = format!("{base} ({i})");
            if !taken(&cand) {
                name = cand;
                break;
            }
            i += 1;
        }
    }
    Ok(name)
}

/// `(doc.title || '').replace(/\s+/g, ' ').trim().slice(0, 80)`.
pub fn provider_title_clean(raw: &str) -> String {
    let mut out = String::new();
    let mut in_ws = false;
    for c in raw.chars() {
        if is_js_whitespace(c) {
            in_ws = true;
        } else {
            if in_ws && !out.is_empty() {
                out.push(' ');
            }
            in_ws = false;
            out.push(c);
        }
    }
    let trimmed = js_trim(&out);
    let units: Vec<u16> = trimmed.encode_utf16().take(80).collect();
    String::from_utf16_lossy(&units)
}

/// `rank(l)` from `refreshProviderInfo`: apple-touch-icon (0) < other icons
/// (1) < `.svg` (9).
pub fn icon_link_rank(rel: &str, href: &str) -> i32 {
    if rel.to_lowercase().contains("apple-touch-icon") {
        return 0;
    }
    let lower = href.to_lowercase();
    if lower.ends_with(".svg") || lower.contains(".svg?") {
        return 9;
    }
    1
}

/// Does `rel` name an icon link? `/(^|\s)(icon|apple-touch-icon(-precomposed)?)(\s|$)/i`.
pub fn is_icon_rel(rel: &str) -> bool {
    let parts: Vec<String> = rel.split_whitespace().map(|s| s.to_lowercase()).collect();
    if parts.iter().any(|p| p == "icon") {
        return true;
    }
    parts
        .iter()
        .any(|p| p == "apple-touch-icon" || p == "apple-touch-icon-precomposed")
}

/// One candidate href from the page: data URIs pass through when short enough
/// and well-formed, otherwise resolve relative to `site` (https only, no svg).
pub fn resolve_icon_candidate(href: &str, site: &str) -> Option<String> {
    let h = js_trim(href);
    let lower = h.to_lowercase();
    if let Some(rest) = lower.strip_prefix("data:image/") {
        let mime_ok = rest.starts_with("png;base64,")
            || rest.starts_with("jpeg;base64,")
            || rest.starts_with("gif;base64,")
            || rest.starts_with("webp;base64,")
            || rest.starts_with("x-icon;base64,")
            || rest.starts_with("vnd.microsoft.icon;base64,");
        if mime_ok {
            if h.encode_utf16().count() < 420_000 {
                return Some(h.to_string());
            }
            return None;
        }
    }
    let base = url::Url::parse(site).ok()?;
    let u = base.join(h).ok()?;
    if u.scheme() != "https" {
        return None;
    }
    let lower_path = u.path().to_lowercase();
    if lower_path.ends_with(".svg") {
        return None;
    }
    Some(u.to_string())
}

/// `_iconMime` gate used while downloading a favicon: base64 charset and the
/// 420 000 char cap, then the prefix sniff.
pub fn icon_mime_from_body(body: &str) -> Option<&'static str> {
    let b = js_trim(body);
    if b.is_empty() || b.encode_utf16().count() >= 420_000 {
        return None;
    }
    if !b
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
    {
        return None;
    }
    webui_misc::icon_mime(b)
}

/// `checkProviderInfo` icon gate: `^data:image\/png;base64,[A-Za-z0-9+/=]+$`
/// and at most 200 000 chars.
pub fn is_valid_png_data_uri(s: &str) -> bool {
    if s.encode_utf16().count() > 200_000 {
        return false;
    }
    let Some(rest) = s.strip_prefix("data:image/png;base64,") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
}

/// `_normalizeProviderUrl` re-exported for tests.
pub fn normalize_provider_url(raw: &str) -> Option<String> {
    webui_misc::normalize_provider_url(raw)
}

// ---------------------------------------------------------------------------
// wasm-bindgen exports
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = openAddProviderModal)]
pub fn open_add_provider_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::open_add_provider_modal();
}

#[wasm_bindgen(js_name = closeAddProviderModal)]
pub fn close_add_provider_modal_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_add_provider_modal();
}

#[wasm_bindgen(js_name = saveNewProvider)]
pub fn save_new_provider_js() {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn(web::save_new_provider());
    }
}

#[wasm_bindgen(js_name = _createProvider)]
pub fn create_provider_js(url: JsValue, wanted_name: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let u = plain(url);
        let wanted = plain(wanted_name);
        match web::create_provider(&u, &wanted) {
            Some(name) => JsValue::from_str(&name),
            None => JsValue::NULL,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (url, wanted_name);
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = refreshProviderInfo)]
pub fn refresh_provider_info_js(category: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = plain(category);
        crate::js_async::spawn(web::refresh_provider_info(cat));
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = category;
}

#[wasm_bindgen(js_name = checkProviderConnect)]
pub fn check_provider_connect_js() {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn(web::check_provider_connect());
    }
}

#[wasm_bindgen(js_name = checkProviderInfo)]
pub fn check_provider_info_js() {
    #[cfg(target_arch = "wasm32")]
    web::check_provider_info();
}

#[wasm_bindgen(js_name = checkProviderAdd)]
pub fn check_provider_add_js() {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn(web::check_provider_add());
    }
}

#[wasm_bindgen(js_name = openProviderSite)]
pub fn open_provider_site_js(category: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = plain(category);
        web::open_provider_site(&cat);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = category;
}

#[wasm_bindgen(js_name = pinProviderShortcut)]
pub fn pin_provider_shortcut_js(category: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = plain(category);
        web::pin_provider_shortcut(&cat);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = category;
}

#[wasm_bindgen(js_name = checkProviderSync)]
pub fn check_provider_sync_js() {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn(web::check_provider_sync());
    }
}

#[cfg(target_arch = "wasm32")]
fn plain(v: JsValue) -> String {
    match crate::from_js(v) {
        Some(Value::String(s)) => s,
        Some(x) if truthy(Some(&x)) => js_to_string(&x),
        _ => String::new(),
    }
}

#[cfg(target_arch = "wasm32")]
mod web {
    use super::*;
    use crate::app_state as st;
    use crate::dom;
    use crate::web_common as wc;
    use serde_json::json;
    use std::sync::{Mutex, OnceLock};
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::JsCast;

    static PROVIDER_INFO_BUSY: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

    fn busy_set() -> &'static Mutex<Vec<String>> {
        PROVIDER_INFO_BUSY.get_or_init(|| Mutex::new(Vec::new()))
    }

    fn busy_has(cat: &str) -> bool {
        busy_set()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|c| c == cat)
    }

    fn busy_add(cat: &str) {
        let mut b = busy_set().lock().unwrap_or_else(|e| e.into_inner());
        if !b.iter().any(|c| c == cat) {
            b.push(cat.to_string());
        }
    }

    fn busy_remove(cat: &str) {
        busy_set()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|c| c != cat);
    }

    fn profiles() -> Value {
        st::profiles()
    }

    fn cat_website(cat: &Value) -> String {
        match cat.get("website") {
            Some(Value::String(s)) if !s.is_empty() => s.clone(),
            _ => String::new(),
        }
    }

    pub fn open_add_provider_modal() {
        wc::set_value_id("add-provider-url", "");
        wc::set_value_id("add-provider-name", "");
        wc::set_display("add-provider-modal", "block");
        let cb = Closure::once_into_js(move || {
            if let Some(el) = dom::el("add-provider-url") {
                dom::focus(&el);
            }
        });
        let _ = dom::call_global("setTimeout", &[cb, JsValue::from_f64(50.0)]);
    }

    pub fn close_add_provider_modal() {
        wc::set_display("add-provider-modal", "none");
    }

    pub async fn save_new_provider() {
        let raw = wc::input_value("add-provider-url");
        let Some(url) = webui_misc::normalize_provider_url(&raw) else {
            wc::toast_key("toast_provider_bad_url", "error");
            return;
        };
        let wanted = wc::input_value("add-provider-name");
        if let Some(name) = create_provider(&url, &wanted) {
            close_add_provider_modal();
            open_provider_site(&name);
        }
    }

    pub fn create_provider(url: &str, wanted_name: &str) -> Option<String> {
        let mut profiles = profiles();
        let name = match provider_category_name(&profiles, url, wanted_name) {
            Ok(n) => n,
            Err(key) => {
                wc::toast_key(key, "error");
                return None;
            }
        };
        let mut m = serde_json::Map::new();
        m.insert("url".into(), Value::Null);
        m.insert("nodes".into(), json!([]));
        m.insert("custom".into(), Value::Bool(true));
        m.insert("website".into(), Value::String(url.to_string()));
        profiles[name.as_str()] = Value::Object(m);
        st::set_profiles(&profiles);
        let mut exp = st::expanded();
        st::expanded_set(&mut exp, &name, true);
        st::set_expanded(&exp);
        crate::state_flow::web::save_profiles();
        crate::dashboard::web::render_profiles_impl();
        let msg = crate::i18n::tr("toast_provider_created", &[("name", &name)]);
        wc::toast(&msg, "success");
        let n = name.clone();
        crate::js_async::spawn(refresh_provider_info(n));
        Some(name)
    }

    struct PageInfo {
        title: String,
        cands: Vec<String>,
    }

    fn parse_page(html: &str, site: &str) -> PageInfo {
        let mut title = String::new();
        let mut cands: Vec<(i32, String)> = Vec::new();
        if !js_trim(html).is_empty() {
            let ctor = dom::global_prop("DOMParser");
            if let Ok(ctor) = ctor.dyn_into::<js_sys::Function>() {
                let args = js_sys::Array::new();
                if let Ok(parser) = js_sys::Reflect::construct(&ctor, &args) {
                    if let Some(doc) = dom::call_method(
                        &parser,
                        "parseFromString",
                        &[JsValue::from_str(html), JsValue::from_str("text/html")],
                    ) {
                        let raw_title = dom::string_prop(&doc, "title");
                        title = provider_title_clean(&raw_title);
                        if let Some(list) = dom::call_method(
                            &doc,
                            "querySelectorAll",
                            &[JsValue::from_str("link[rel]")],
                        ) {
                            let len = dom::get_prop(&list, "length").as_f64().unwrap_or(0.0) as u32;
                            for i in 0..len {
                                let Some(node) =
                                    dom::call_method(&list, "item", &[JsValue::from_f64(i as f64)])
                                else {
                                    continue;
                                };
                                let rel = dom::call_method(
                                    &node,
                                    "getAttribute",
                                    &[JsValue::from_str("rel")],
                                )
                                .and_then(|v| v.as_string())
                                .unwrap_or_default();
                                let href = dom::call_method(
                                    &node,
                                    "getAttribute",
                                    &[JsValue::from_str("href")],
                                )
                                .and_then(|v| v.as_string())
                                .unwrap_or_default();
                                if href.is_empty() || !is_icon_rel(&rel) {
                                    continue;
                                }
                                let h = js_trim(&href);
                                if let Some(c) = resolve_icon_candidate(h, site) {
                                    cands.push((icon_link_rank(&rel, h), c));
                                }
                            }
                        }
                    }
                }
            }
        }
        cands.sort_by_key(|(rank, _)| *rank);
        let mut out: Vec<String> = cands.into_iter().map(|(_, c)| c).collect();
        if let Ok(base) = url::Url::parse(site) {
            if let Ok(fav) = base.join("/favicon.ico") {
                out.push(fav.to_string());
            }
        }
        PageInfo { title, cands: out }
    }

    async fn refresh_inner(category: String, site: String) {
        let socks = wc::socks_if_running().await;
        let mut opts = serde_json::Map::new();
        opts.insert("url".into(), Value::String(site.clone()));
        opts.insert("socks".into(), Value::String(socks.clone()));
        opts.insert("schemes".into(), Value::String("https".into()));
        opts.insert("maxRedirects".into(), json!(3));
        opts.insert("timeoutMs".into(), json!(15000));
        opts.insert("headers".into(), json!({ "User-Agent": PROVIDER_UA }));
        opts.insert("maxBytes".into(), json!(3_000_000));
        let page = crate::state_flow::web::http_request_value(Value::Object(opts)).await;
        let ok = page.get("ok").map(|v| truthy(Some(v))).unwrap_or(false);
        let body = page
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let html = if ok {
            wc::truncate_utf16(&body, 400_000)
        } else {
            String::new()
        };
        let info = parse_page(&html, &site);

        let mut icon = String::new();
        for c in info.cands.iter().take(4) {
            if c.starts_with("data:") {
                icon = c.clone();
                break;
            }
            let mut ico_opts = serde_json::Map::new();
            ico_opts.insert("url".into(), Value::String(c.clone()));
            ico_opts.insert("socks".into(), Value::String(socks.clone()));
            ico_opts.insert("schemes".into(), Value::String("https".into()));
            ico_opts.insert("maxRedirects".into(), json!(3));
            ico_opts.insert("timeoutMs".into(), json!(15000));
            ico_opts.insert("headers".into(), json!({ "User-Agent": PROVIDER_UA }));
            ico_opts.insert("maxBytes".into(), json!(300_000));
            ico_opts.insert("encoding".into(), Value::String("base64".into()));
            let ico = crate::state_flow::web::http_request_value(Value::Object(ico_opts)).await;
            let ico_ok = ico.get("ok").map(|v| truthy(Some(v))).unwrap_or(false);
            let b64 = if ico_ok {
                ico.get("body")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string()
            } else {
                String::new()
            };
            if let Some(mime) = icon_mime_from_body(&b64) {
                icon = format!("data:{mime};base64,{}", js_trim(&b64));
                break;
            }
        }

        let mut profiles = profiles();
        let Some(cat) = profiles.get_mut(category.as_str()) else {
            return;
        };
        let mut changed = false;
        if !info.title.is_empty() {
            if let Some(m) = cat.as_object_mut() {
                m.insert("siteTitle".into(), Value::String(info.title.clone()));
            }
            changed = true;
        }
        if !icon.is_empty() {
            if let Some(m) = cat.as_object_mut() {
                m.insert("icon".into(), Value::String(icon.clone()));
            }
            changed = true;
        }
        if changed {
            st::set_profiles(&profiles);
            crate::state_flow::web::save_profiles();
            crate::dashboard::web::render_profiles_impl();
        }
    }

    pub async fn refresh_provider_info(category: String) {
        let profiles = profiles();
        let Some(cat) = profiles.get(category.as_str()) else {
            return;
        };
        let site = cat_website(cat);
        if site.is_empty() || busy_has(&category) {
            return;
        }
        busy_add(&category);
        refresh_inner(category.clone(), site).await;
        busy_remove(&category);
    }

    fn take_job(method: &str) -> Option<Value> {
        let k = dom::ksu()?;
        if !dom::has_method(&k, method) {
            return None;
        }
        let raw = dom::call_method(&k, method, &[])?;
        let text = if raw.is_truthy() {
            dom::js_to_string(&raw)
        } else {
            String::new()
        };
        serde_json::from_str::<Value>(js_trim(&text)).ok()
    }

    pub async fn check_provider_connect() {
        let Some(job) = take_job("takeProviderConnect") else {
            return;
        };
        let Some(cat) = job.get("category").map(js_to_string) else {
            return;
        };
        let Some(id) = job.get("id").map(js_to_string) else {
            return;
        };
        if !profiles()
            .get(cat.as_str())
            .map(|v| truthy(Some(v)))
            .unwrap_or(false)
        {
            return;
        }
        if !crate::state_flow::web::select_node_impl(cat, id).await {
            return;
        }
        let status = crate::js_async::exec_shell_async(&wc::helper_cmd("status")).await;
        if status != "running" {
            crate::js_async::spawn(crate::state_flow::web::toggle_service_impl(
                "start".to_string(),
            ));
        }
    }

    pub fn check_provider_info() {
        let Some(job) = take_job("takeProviderInfo") else {
            return;
        };
        let Some(catname) = job.get("category").map(js_to_string) else {
            return;
        };
        let mut profiles = profiles();
        let Some(cat) = profiles.get(catname.as_str()) else {
            return;
        };
        if cat_website(cat).is_empty() || truthy(cat.get("icon")) {
            return;
        }
        let icon = job.get("icon").and_then(Value::as_str).unwrap_or("");
        if icon.is_empty() || !is_valid_png_data_uri(icon) {
            return;
        }
        if let Some(m) = profiles
            .get_mut(catname.as_str())
            .and_then(|c| c.as_object_mut())
        {
            m.insert("icon".into(), Value::String(icon.to_string()));
        }
        st::set_profiles(&profiles);
        crate::state_flow::web::save_profiles();
        crate::dashboard::web::render_profiles_impl();
    }

    pub async fn check_provider_add() {
        let Some(job) = take_job("takeProviderAdd") else {
            return;
        };
        let raw_url = job.get("url").map(js_to_string).unwrap_or_default();
        if !truthy(job.get("url")) {
            return;
        }
        let Some(url) = webui_misc::normalize_provider_url(&raw_url) else {
            wc::toast_key("toast_provider_bad_url", "error");
            return;
        };
        let remark = job.get("remark").map(js_to_string).unwrap_or_default();
        let name = wc::truncate_utf16(js_trim(&remark), 60);
        let host = url::Url::parse(&url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default();
        let display = if name.is_empty() { host } else { name.clone() };
        let msg = crate::i18n::tr("confirm_add_provider", &[("name", &display), ("url", &url)]);
        let p = crate::main_shell::web::show_confirm(JsValue::from_str(&msg), JsValue::UNDEFINED);
        let ok = crate::js_async::JsFuture::new(p)
            .await
            .map(|v| v.is_truthy())
            .unwrap_or(false);
        if !ok {
            return;
        }
        if let Some(created) = create_provider(&url, &name) {
            open_provider_site(&created);
        }
    }

    pub fn open_provider_site(category: &str) {
        let profiles = profiles();
        let Some(cat) = profiles.get(category) else {
            return;
        };
        let site = cat_website(cat);
        let k = dom::ksu();
        let Some(k) = k else { return };
        if site.is_empty() || !dom::has_method(&k, "openProvider") {
            return;
        }
        let nodes = crate::state_flow::provider_node_list(cat);
        if !truthy(cat.get("icon")) || !truthy(cat.get("siteTitle")) {
            let c = category.to_string();
            crate::js_async::spawn(refresh_provider_info(c));
        }
        let _ = dom::call_method(
            &k,
            "openProvider",
            &[
                JsValue::from_str(&site),
                JsValue::from_str(category),
                JsValue::from_str(&mv2r_core::util::to_js_json(&nodes)),
            ],
        );
    }

    pub fn pin_provider_shortcut(category: &str) {
        let profiles = profiles();
        let Some(cat) = profiles.get(category) else {
            return;
        };
        let site = cat_website(cat);
        let k = dom::ksu();
        let Some(k) = k else { return };
        if site.is_empty() || !dom::has_method(&k, "pinProviderShortcut") {
            return;
        }
        let nodes = crate::state_flow::provider_node_list(cat);
        let nodes_json = mv2r_core::util::to_js_json(&nodes);
        if dom::has_method(&k, "storeProviderNodes") {
            let _ = dom::call_method(
                &k,
                "storeProviderNodes",
                &[JsValue::from_str(category), JsValue::from_str(&nodes_json)],
            );
        }
        let icon = cat.get("icon").map(js_to_string).unwrap_or_default();
        let ok = dom::call_method(
            &k,
            "pinProviderShortcut",
            &[
                JsValue::from_str(&site),
                JsValue::from_str(category),
                JsValue::from_str(&icon),
            ],
        )
        .map(|v| v.is_truthy())
        .unwrap_or(false);
        if !ok {
            wc::toast_key("toast_provider_pin_unsupported", "error");
        }
    }

    pub async fn check_provider_sync() {
        let Some(job) = take_job("takeProviderSync") else {
            return;
        };
        let url = job.get("url").map(js_to_string).unwrap_or_default();
        let cat = job.get("category").map(js_to_string).unwrap_or_default();
        if url.is_empty()
            || !profiles()
                .get(cat.as_str())
                .map(|v| truthy(Some(v)))
                .unwrap_or(false)
        {
            return;
        }
        let lower = url.to_lowercase();
        let is_http = lower.starts_with("http://") || lower.starts_with("https://");
        if !is_http || url.split_whitespace().count() != 1 {
            return;
        }
        let msg = crate::i18n::tr("toast_provider_sync", &[("name", &cat)]);
        wc::toast(&msg, "info");
        let mut exp = st::expanded();
        st::expanded_set(&mut exp, &cat, true);
        st::set_expanded(&exp);
        crate::state_flow::web::fetch_subscription_impl(cat, url, true).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn category_name_dedupes_and_validates() {
        let profiles = json!({ "Shop": {}, "Shop (2)": {} });
        assert_eq!(
            provider_category_name(&profiles, "https://shop.example.com/x", " Shop "),
            Ok("Shop (3)".to_string())
        );
        assert_eq!(
            provider_category_name(&profiles, "https://shop.example.com/x", ""),
            Ok("shop.example.com".to_string())
        );
        assert_eq!(
            provider_category_name(&profiles, "https://a.example.com/", "a:b"),
            Err("toast_category_bad_name")
        );
    }

    #[test]
    fn title_clean_collapses_and_truncates() {
        assert_eq!(provider_title_clean("  Hello \n\t  World  "), "Hello World");
        let long = "a".repeat(120);
        assert_eq!(provider_title_clean(&long).encode_utf16().count(), 80);
    }

    #[test]
    fn icon_helpers_match_js_shapes() {
        assert_eq!(icon_link_rank("apple-touch-icon", "https://x/a.png"), 0);
        assert_eq!(icon_link_rank("icon", "https://x/a.svg"), 9);
        assert_eq!(icon_link_rank("icon", "https://x/a.png"), 1);
        assert!(is_icon_rel("shortcut icon"));
        assert!(is_icon_rel("apple-touch-icon-precomposed"));
        assert!(!is_icon_rel("stylesheet"));
        assert_eq!(
            resolve_icon_candidate("/icon.png", "https://x.example.com/page"),
            Some("https://x.example.com/icon.png".to_string())
        );
        assert_eq!(
            resolve_icon_candidate("http://x.example.com/i.png", "https://x.example.com/"),
            None
        );
        assert_eq!(
            resolve_icon_candidate("/i.svg", "https://x.example.com/"),
            None
        );
        assert_eq!(
            resolve_icon_candidate("data:image/png;base64,AAAA", "https://x.example.com/"),
            Some("data:image/png;base64,AAAA".to_string())
        );
        assert_eq!(icon_mime_from_body("iVBORw0KGgoAAA"), Some("image/png"));
        assert_eq!(icon_mime_from_body("not base64 !!"), None);
        assert!(is_valid_png_data_uri("data:image/png;base64,iVBORw0KGgo="));
        assert!(!is_valid_png_data_uri("data:image/jpeg;base64,AAAA"));
        assert!(!is_valid_png_data_uri("data:image/png;base64,"));
        assert_eq!(
            normalize_provider_url("example.com"),
            Some("https://example.com/".to_string())
        );
        assert_eq!(normalize_provider_url("http://example.com"), None);
    }
}
