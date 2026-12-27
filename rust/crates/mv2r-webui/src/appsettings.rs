//! `appsettings.js`: the "App settings" tab — theme (system / light / dark)
//! and primary colour (system / default / custom) controls, the HSV colour
//! picker, the wallpaper picker/dominant-colour extraction, country-flag
//! preference, notification traffic switch and Always-on VPN state.
//!
//! The palette engine lives in [`crate::theme`]; this module only wires the
//! controls to `window.MVTheme` and the APK bridge, exactly like the original.
//! Pure helpers ported and oracle-checked: [`hsv_to_hex`], [`hex_to_hsv`],
//! [`dominant_color_from_rgba`], [`SWATCHES`].

use crate::theme::{hex_to_rgb, js_max, js_min, rgb_to_hex};

/// Colour picker presets, in the original order.
pub const SWATCHES: [&str; 12] = [
    "#006E1C", "#00796B", "#0061A4", "#3F51B5", "#6750A4", "#9C27B0", "#C2185B", "#BA1A1A",
    "#E65100", "#F9A825", "#795548", "#607D8B",
];

/// `hsvToHex(h, s, v)` (h in degrees, s/v in percent).
pub fn hsv_to_hex(h: f64, s: f64, v: f64) -> String {
    let s = s / 100.0;
    let v = v / 100.0;
    let f = |n: f64| -> f64 {
        let k = (n + h / 60.0) % 6.0;
        let m = js_max(0.0, js_min(js_min(k, 4.0 - k), 1.0));
        v - v * s * m
    };
    rgb_to_hex([f(5.0) * 255.0, f(3.0) * 255.0, f(1.0) * 255.0])
}

/// `hexToHsv(hex)` -> `(h, s, v)` with s/v in percent.
pub fn hex_to_hsv(hex: &str) -> (f64, f64, f64) {
    let c = hex_to_rgb(hex);
    let c = [c[0] / 255.0, c[1] / 255.0, c[2] / 255.0];
    let max = js_max(js_max(c[0], c[1]), c[2]);
    let min = js_min(js_min(c[0], c[1]), c[2]);
    let d = max - min;
    let mut h = 0.0;
    if d != 0.0 && !d.is_nan() {
        if max == c[0] {
            h = ((c[1] - c[2]) / d) % 6.0;
        } else if max == c[1] {
            h = (c[2] - c[0]) / d + 2.0;
        } else {
            h = (c[0] - c[1]) / d + 4.0;
        }
        h = (h * 60.0 + 360.0) % 360.0;
    }
    let sat = if max != 0.0 && !max.is_nan() {
        d / max * 100.0
    } else {
        0.0
    };
    (h, sat, max * 100.0)
}

/// Dominant colour of RGBA pixels (the 48x48 thumbnail): hue histogram with
/// 24 bins weighted by saturation*value, ignoring near-grey / near-black /
/// blown-out pixels; falls back to the mean colour when no bin has weight.
pub fn dominant_color_from_rgba(data: &[u8]) -> String {
    let n = 24usize;
    let mut bins = [[0.0f64; 4]; 24]; // w, r, g, b
    let mut tot = [0.0f64; 4];
    for px in data.chunks_exact(4) {
        let r = px[0] as f64;
        let g = px[1] as f64;
        let b = px[2] as f64;
        tot[0] += r;
        tot[1] += g;
        tot[2] += b;
        tot[3] += 1.0;
        let hex = rgb_to_hex([r, g, b]);
        let (h, s, v) = hex_to_hsv(&hex);
        let wt = (s / 100.0) * (v / 100.0);
        if s < 18.0 || v < 15.0 || v > 97.0 {
            continue;
        }
        let idx = (((h / (360.0 / n as f64)).floor() as i64) % n as i64 + n as i64) as usize % n;
        let bin = &mut bins[idx];
        bin[0] += wt;
        bin[1] += r * wt;
        bin[2] += g * wt;
        bin[3] += b * wt;
    }
    let mut best = bins[0];
    for bin in bins.iter().skip(1) {
        if bin[0] > best[0] {
            best = *bin;
        }
    }
    if best[0] > 0.0 {
        return rgb_to_hex([best[1] / best[0], best[2] / best[0], best[3] / best[0]]);
    }
    rgb_to_hex([tot[0] / tot[3], tot[1] / tot[3], tot[2] / tot[3]])
}

/// `^#[0-9a-fA-F]{6}$`.
#[cfg(target_arch = "wasm32")]
fn is_hex6(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 7 && b[0] == b'#' && b[1..].iter().all(|c| c.is_ascii_hexdigit())
}

// ---------------------------------------------------------------------------
// DOM glue (wasm32 only)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
mod web {
    use super::*;
    use crate::dom;
    use crate::i18n::{effective_lang, lookup};
    use crate::paths::run_paths;
    use crate::theme::js_round;
    use std::sync::Mutex;
    use wasm_bindgen::prelude::*;
    use wasm_bindgen::JsCast;
    use web_sys::Element;

    static HSV: Mutex<[f64; 3]> = Mutex::new([140.0, 100.0, 43.0]);

    fn tr(key: &str) -> String {
        lookup(&effective_lang(), key)
    }

    fn set_prop(el: &Element, key: &str, val: JsValue) {
        let _ = js_sys::Reflect::set(el, &JsValue::from_str(key), &val);
    }

    fn set_style(el: &Element, prop: &str, val: &str) {
        let style = dom::get_prop(el, "style");
        let _ = js_sys::Reflect::set(&style, &JsValue::from_str(prop), &JsValue::from_str(val));
    }

    fn set_text_by_id(id: &str, text: &str) {
        if let Some(el) = dom::el(id) {
            dom::set_text(&el, text);
        }
    }

    fn set_value(el: &Element, val: JsValue) {
        set_prop(el, "value", val);
    }

    fn get_str(el: &Element, key: &str) -> String {
        match dom::get_prop(el, key) {
            v if v.is_undefined() || v.is_null() => String::new(),
            v => dom::js_to_string(&v),
        }
    }

    fn target_of(el: &Element) -> web_sys::EventTarget {
        el.clone().unchecked_into()
    }

    fn on_event(id: &str, event: &str, f: impl FnMut() + 'static) {
        if let Some(el) = dom::el(id) {
            let mut f = Some(f);
            dom::add_listener(&target_of(&el), event, move |_| {
                if let Some(f) = f.as_mut() {
                    f();
                }
            });
        }
    }

    fn on_el_event(el: &Element, event: &str, f: impl FnMut() + 'static) {
        let mut f = Some(f);
        dom::add_listener(&target_of(el), event, move |_| {
            if let Some(f) = f.as_mut() {
                f();
            }
        });
    }

    fn t_call(name: &str, args: &[JsValue]) -> Option<JsValue> {
        let t = dom::global_prop("MVTheme");
        if !t.is_truthy() {
            return None;
        }
        dom::call_method(&t, name, args)
    }

    fn t_get() -> JsValue {
        t_call("get", &[]).unwrap_or(JsValue::UNDEFINED)
    }

    fn t_set(patch: js_sys::Object) {
        let _ = t_call("set", &[patch.into()]);
    }

    fn make_obj(entries: &[(&str, JsValue)]) -> js_sys::Object {
        let o = js_sys::Object::new();
        for (k, v) in entries {
            let _ = js_sys::Reflect::set(&o, &JsValue::from_str(k), v);
        }
        o
    }

    fn p_str(p: &JsValue, key: &str) -> String {
        let v = dom::get_prop(p, key);
        match v {
            v if v.is_undefined() || v.is_null() => String::new(),
            v => dom::js_to_string(&v),
        }
    }

    // ---- colour picker ---------------------------------------------------------------------

    fn paint_picker(from_hex: bool) {
        let [h, s, v] = *HSV.lock().unwrap_or_else(|e| e.into_inner());
        let hex = hsv_to_hex(h, s, v);
        if let Some(el) = dom::el("cp-preview") {
            set_style(&el, "background", &hex);
        }
        if !from_hex {
            if let Some(el) = dom::el("cp-hex") {
                set_value(&el, JsValue::from_str(&hex));
            }
        }
        if let Some(el) = dom::el("cp-hue") {
            set_value(&el, JsValue::from_f64(h));
        }
        if let Some(el) = dom::el("cp-sat") {
            set_value(&el, JsValue::from_f64(s));
        }
        if let Some(el) = dom::el("cp-val") {
            set_value(&el, JsValue::from_f64(v));
        }
        if let Some(el) = dom::el("cp-sat") {
            set_style(
                &el,
                "background",
                &format!(
                    "linear-gradient(to right,{},{})",
                    hsv_to_hex(h, 0.0, v),
                    hsv_to_hex(h, 100.0, v)
                ),
            );
        }
        if let Some(el) = dom::el("cp-val") {
            set_style(
                &el,
                "background",
                &format!("linear-gradient(to right,#000,{})", hsv_to_hex(h, s, 100.0)),
            );
        }
        if let Some(doc) = dom::document() {
            if let Ok(list) = doc.query_selector_all(".cp-swatch") {
                for i in 0..list.length() {
                    if let Some(n) = list.item(i) {
                        if let Ok(b) = n.dyn_into::<Element>() {
                            let selected =
                                b.get_attribute("data-color").as_deref() == Some(hex.as_str());
                            let _ = b.class_list().toggle_with_force("selected", selected);
                        }
                    }
                }
            }
        }
    }

    fn open_picker() {
        let p = t_get();
        let seed = p_str(&p, "seed");
        let (h, s, v) = hex_to_hsv(&seed);
        *HSV.lock().unwrap_or_else(|e| e.into_inner()) = [h, s, v];
        paint_picker(false);
        if let Some(m) = dom::el("color-picker-modal") {
            dom::set_display(&m, "block");
        }
    }

    fn close_picker() {
        if let Some(m) = dom::el("color-picker-modal") {
            dom::set_display(&m, "none");
        }
        sync_controls();
    }

    fn sync_color_row() {
        let p = t_get();
        let custom = p_str(&p, "color") == "custom";
        if let Some(el) = dom::el("app-color-current") {
            set_prop(&el, "hidden", JsValue::from_bool(!custom));
        }
        if let Some(el) = dom::el("app-color-dot") {
            set_style(&el, "background", &p_str(&p, "seed"));
        }
        set_text_by_id("app-color-hex", &p_str(&p, "seed"));
    }

    fn sync_controls() {
        let p = t_get();
        if let Some(el) = dom::el("app-theme") {
            set_value(&el, JsValue::from_str(&p_str(&p, "theme")));
        }
        let sys_ok = t_call("systemColorSupported", &[])
            .map(|v| v.is_truthy())
            .unwrap_or(false);
        if let Some(color_sel) = dom::el("app-color") {
            if let Ok(Some(opt)) = color_sel.query_selector("option[value=\"system\"]") {
                set_prop(&opt, "disabled", JsValue::from_bool(!sys_ok));
            }
            let color = p_str(&p, "color");
            let value = if color == "system" && !sys_ok {
                "default".to_string()
            } else {
                color
            };
            set_value(&color_sel, JsValue::from_str(&value));
        }
        sync_color_row();
    }

    // ---- wallpaper -------------------------------------------------------------------------

    fn show_bg_error(on: bool) {
        if let Some(e) = dom::el("app-bg-error") {
            dom::set_display(&e, if on { "" } else { "none" });
        }
    }

    fn sync_bg() {
        let p = t_get();
        let has_image = t_call("hasImage", &[])
            .map(|v| v.is_truthy())
            .unwrap_or(false);
        let has = has_image && dom::get_prop(&p, "bg").is_truthy();
        if let Some(el) = dom::el("app-bg-preview") {
            set_prop(&el, "hidden", JsValue::from_bool(!has));
            if has {
                let img = t_call("getImage", &[])
                    .and_then(|v| v.as_string())
                    .unwrap_or_default();
                set_style(&el, "backgroundImage", &format!("url(\"{img}\")"));
            }
        }
        if let Some(el) = dom::el("app-bg-remove") {
            set_prop(&el, "hidden", JsValue::from_bool(!has));
        }
        if let Some(el) = dom::el("app-bg-theme-row") {
            dom::set_display(&el, if has { "" } else { "none" });
        }
        if let Some(el) = dom::el("app-bg-dim-row") {
            dom::set_display(&el, if has { "" } else { "none" });
        }
        if let Some(el) = dom::el("app-bg-theme") {
            set_prop(
                &el,
                "checked",
                JsValue::from_bool(dom::get_prop(&p, "bgTheme").is_truthy()),
            );
        }
        if let Some(el) = dom::el("app-bg-dim") {
            let dim = dom::get_prop(&p, "bgDim");
            set_value(&el, dim);
        }
    }

    fn process_image(file: JsValue) {
        let url_ctor = dom::global_prop("URL");
        let Some(url) = dom::call_method(&url_ctor, "createObjectURL", &[file]) else {
            return;
        };
        let url_str = url.as_string().unwrap_or_default();
        let img_ctor = dom::global_prop("Image");
        let Ok(img_ctor) = img_ctor.dyn_into::<js_sys::Function>() else {
            return;
        };
        let Ok(im) = js_sys::Reflect::construct(&img_ctor, &js_sys::Array::new()) else {
            return;
        };

        let im_load = im.clone();
        let url_load = url_str.clone();
        let onload = Closure::once_into_js(move || {
            let nw = dom::to_number_js(&dom::get_prop(&im_load, "naturalWidth"));
            let nh = dom::to_number_js(&dom::get_prop(&im_load, "naturalHeight"));
            let k = js_min(1.0, 1280.0 / js_max(nw, nh));
            let result = (|| -> Result<(), JsValue> {
                let doc = dom::document().ok_or_else(|| JsValue::from_str("no document"))?;
                let cv = doc.create_element("canvas")?;
                let cw = js_max(1.0, js_round(nw * k));
                let ch = js_max(1.0, js_round(nh * k));
                let _ =
                    js_sys::Reflect::set(&cv, &JsValue::from_str("width"), &JsValue::from_f64(cw));
                let _ =
                    js_sys::Reflect::set(&cv, &JsValue::from_str("height"), &JsValue::from_f64(ch));
                let ctx = dom::call_method(&cv, "getContext", &[JsValue::from_str("2d")])
                    .ok_or_else(|| JsValue::from_str("no 2d context"))?;
                dom::call_method(
                    &ctx,
                    "drawImage",
                    &[
                        im_load.clone(),
                        JsValue::from_f64(0.0),
                        JsValue::from_f64(0.0),
                        JsValue::from_f64(cw),
                        JsValue::from_f64(ch),
                    ],
                )
                .ok_or_else(|| JsValue::from_str("drawImage failed"))?;
                let sm = doc.create_element("canvas")?;
                let _ = js_sys::Reflect::set(
                    &sm,
                    &JsValue::from_str("width"),
                    &JsValue::from_f64(48.0),
                );
                let _ = js_sys::Reflect::set(
                    &sm,
                    &JsValue::from_str("height"),
                    &JsValue::from_f64(48.0),
                );
                let sctx = dom::call_method(&sm, "getContext", &[JsValue::from_str("2d")])
                    .ok_or_else(|| JsValue::from_str("no 2d context"))?;
                dom::call_method(
                    &sctx,
                    "drawImage",
                    &[
                        im_load.clone(),
                        JsValue::from_f64(0.0),
                        JsValue::from_f64(0.0),
                        JsValue::from_f64(48.0),
                        JsValue::from_f64(48.0),
                    ],
                )
                .ok_or_else(|| JsValue::from_str("drawImage failed"))?;
                let image_data = dom::call_method(
                    &sctx,
                    "getImageData",
                    &[
                        JsValue::from_f64(0.0),
                        JsValue::from_f64(0.0),
                        JsValue::from_f64(48.0),
                        JsValue::from_f64(48.0),
                    ],
                )
                .ok_or_else(|| JsValue::from_str("getImageData failed"))?;
                let data = dom::get_prop(&image_data, "data");
                let bytes = js_sys::Uint8Array::new(&data).to_vec();
                let seed = dominant_color_from_rgba(&bytes);
                let data_url = dom::call_method(
                    &cv,
                    "toDataURL",
                    &[JsValue::from_str("image/jpeg"), JsValue::from_f64(0.82)],
                )
                .and_then(|v| v.as_string())
                .ok_or_else(|| JsValue::from_str("toDataURL failed"))?;
                let ok = t_call(
                    "setImage",
                    &[JsValue::from_str(&data_url), JsValue::from_str(&seed)],
                )
                .map(|v| v.is_truthy())
                .unwrap_or(false);
                if !ok {
                    return Err(JsValue::from_str("store"));
                }
                show_bg_error(false);
                Ok(())
            })();
            if result.is_err() {
                show_bg_error(true);
            }
            dom::call_method(
                &dom::global_prop("URL"),
                "revokeObjectURL",
                &[JsValue::from_str(&url_load)],
            );
            sync_bg();
        });
        let _ = js_sys::Reflect::set(&im, &JsValue::from_str("onload"), &onload);

        let url_err = url_str;
        let onerror = Closure::once_into_js(move || {
            dom::call_method(
                &dom::global_prop("URL"),
                "revokeObjectURL",
                &[JsValue::from_str(&url_err)],
            );
            show_bg_error(true);
        });
        let _ = js_sys::Reflect::set(&im, &JsValue::from_str("onerror"), &onerror);
        let _ = js_sys::Reflect::set(&im, &JsValue::from_str("src"), &url);
    }

    // ---- Always-on VPN ---------------------------------------------------------------------

    fn paint_always_on() {
        let text = match dom::ksu_call("getAlwaysOnState", &[])
            .and_then(|v| v.as_string())
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .filter(|v| mv2r_core::util::truthy(Some(v)))
        {
            Some(st) => {
                let known = st
                    .get("known")
                    .map(|v| mv2r_core::util::truthy(Some(v)))
                    .unwrap_or(false);
                if !known {
                    tr("always_on_unknown")
                } else if st
                    .get("alwaysOn")
                    .map(|v| mv2r_core::util::truthy(Some(v)))
                    .unwrap_or(false)
                {
                    let lockdown = st
                        .get("lockdown")
                        .map(|v| mv2r_core::util::truthy(Some(v)))
                        .unwrap_or(false);
                    tr(if lockdown {
                        "always_on_on_lockdown"
                    } else {
                        "always_on_on"
                    })
                } else {
                    tr("always_on_off")
                }
            }
            None => tr("always_on_unknown"),
        };
        set_text_by_id("app-always-on-status", &text);
    }

    // ---- init ------------------------------------------------------------------------------

    pub fn init() {
        let t = dom::global_prop("MVTheme");
        if !t.is_truthy() {
            return;
        }
        if dom::el("app-theme").is_none() {
            return;
        }
        let Some(theme_sel) = dom::el("app-theme") else {
            return;
        };
        let Some(color_sel) = dom::el("app-color") else {
            return;
        };
        if let Some(test_log) = dom::el("app-test-log") {
            let p = t_get();
            let checked = dom::get_prop(&p, "testLog").is_truthy();
            set_prop(&test_log, "checked", JsValue::from_bool(checked));
            let tl = test_log.clone();
            on_el_event(&test_log, "change", move || {
                let checked = dom::get_prop(&tl, "checked").is_truthy();
                t_set(make_obj(&[("testLog", JsValue::from_bool(checked))]));
            });
        }

        // ---- display size (DPI)
        if let Some(dpi_sel) = dom::el("app-dpi") {
            if dom::ksu_has("applyUiScale") {
                if let Some(row) = dom::el("app-dpi-row") {
                    dom::set_display(&row, "");
                }
                let p = t_get();
                let dpi_val = dom::get_prop(&p, "dpi");
                let cur = if dpi_val.is_truthy() {
                    dom::js_to_string(&dpi_val)
                } else {
                    "100".to_string()
                };
                let selector = format!("option[value=\"{cur}\"]");
                let exists = dpi_sel.query_selector(&selector).ok().flatten().is_some();
                if !exists {
                    if let Some(doc) = dom::document() {
                        if let Ok(o) = doc.create_element("option") {
                            set_value(&o, JsValue::from_str(&cur));
                            dom::set_text(&o, &format!("{cur}%"));
                            let _ = dpi_sel.append_child(&o);
                        }
                    }
                }
                set_value(&dpi_sel, JsValue::from_str(&cur));
                let dpi_for_listener = dpi_sel.clone();
                on_el_event(&dpi_sel, "change", move || {
                    let dpi = dom::to_number_js(&dom::get_prop(&dpi_for_listener, "value"));
                    t_set(make_obj(&[("dpi", JsValue::from_f64(dpi))]));
                    let _ = dom::ksu_call("applyUiScale", &[]);
                });
            }
        }

        // ---- main controls
        let theme_for_listener = theme_sel.clone();
        on_el_event(&theme_sel, "change", move || {
            let value = get_str(&theme_for_listener, "value");
            t_set(make_obj(&[("theme", JsValue::from_str(&value))]));
        });
        let color_for_listener = color_sel.clone();
        on_el_event(&color_sel, "change", move || {
            let value = get_str(&color_for_listener, "value");
            if value == "custom" {
                open_picker();
            } else {
                t_set(make_obj(&[("color", JsValue::from_str(&value))]));
                sync_color_row();
            }
        });
        on_event("app-color-change", "click", open_picker);

        // ---- picker
        for id in ["cp-hue", "cp-sat", "cp-val"] {
            on_event(id, "input", || {
                let read = |id: &str| -> f64 {
                    dom::el(id)
                        .map(|el| dom::to_number_js(&dom::get_prop(&el, "value")))
                        .unwrap_or(f64::NAN)
                };
                *HSV.lock().unwrap_or_else(|e| e.into_inner()) =
                    [read("cp-hue"), read("cp-sat"), read("cp-val")];
                paint_picker(false);
            });
        }
        on_event("cp-hex", "input", || {
            let Some(el) = dom::el("cp-hex") else {
                return;
            };
            let mut v = mv2r_core::util::js_trim(&get_str(&el, "value")).to_string();
            if !v.starts_with('#') {
                v = format!("#{v}");
            }
            if is_hex6(&v) {
                let (h, s, val) = hex_to_hsv(&v);
                *HSV.lock().unwrap_or_else(|e| e.into_inner()) = [h, s, val];
                paint_picker(true);
            }
        });
        if let (Some(box_el), Some(doc)) = (dom::el("cp-swatches"), dom::document()) {
            for hex in SWATCHES {
                let Ok(b) = doc.create_element("button") else {
                    continue;
                };
                let _ = b.set_attribute("type", "button");
                let _ = b.set_attribute("class", "cp-swatch");
                let _ = b.set_attribute("data-color", hex);
                set_style(&b, "background", hex);
                let _ = b.set_attribute("aria-label", hex);
                let hex_owned = hex.to_string();
                on_el_event(&b, "click", move || {
                    let (h, s, v) = hex_to_hsv(&hex_owned);
                    *HSV.lock().unwrap_or_else(|e| e.into_inner()) = [h, s, v];
                    paint_picker(false);
                });
                let _ = box_el.append_child(&b);
            }
        }
        on_event("cp-cancel", "click", close_picker);
        on_event("cp-ok", "click", || {
            let [h, s, v] = *HSV.lock().unwrap_or_else(|e| e.into_inner());
            let hex = hsv_to_hex(h, s, v);
            t_set(make_obj(&[
                ("color", JsValue::from_str("custom")),
                ("seed", JsValue::from_str(&hex)),
            ]));
            if let Some(m) = dom::el("color-picker-modal") {
                dom::set_display(&m, "none");
            }
            sync_controls();
        });

        sync_controls();

        // ---- wallpaper
        if let Some(bg_input) = dom::el("app-bg-input") {
            on_event("app-bg-pick", "click", {
                let bg_input = bg_input.clone();
                move || {
                    set_value(&bg_input, JsValue::from_str(""));
                    let _ = dom::call_method(&bg_input, "click", &[]);
                }
            });
            let bg_for_change = bg_input.clone();
            on_el_event(&bg_input, "change", move || {
                let files = dom::get_prop(&bg_for_change, "files");
                if !files.is_object() {
                    return;
                }
                let file = dom::get_prop(&files, "0");
                if file.is_truthy() {
                    process_image(file);
                }
            });
        }
        on_event("app-bg-remove", "click", || {
            let _ = t_call("clearImage", &[]);
            show_bg_error(false);
            sync_bg();
        });
        on_event("app-bg-theme", "change", || {
            if let Some(el) = dom::el("app-bg-theme") {
                let checked = dom::get_prop(&el, "checked").is_truthy();
                t_set(make_obj(&[("bgTheme", JsValue::from_bool(checked))]));
            }
        });
        on_event("app-bg-dim", "input", || {
            if let Some(el) = dom::el("app-bg-dim") {
                let v = dom::to_number_js(&dom::get_prop(&el, "value"));
                t_set(make_obj(&[("bgDim", JsValue::from_f64(v))]));
            }
        });
        sync_bg();

        // ---- country flags: auto lookup after an import
        if let Some(af) = dom::input_el("app-auto-flag") {
            let checked = dom::store_get("mv_auto_flag").as_deref() != Some("0");
            af.set_checked(checked);
            let af2 = af.clone();
            on_el_event(&af, "change", move || {
                dom::store_set("mv_auto_flag", if af2.checked() { "1" } else { "0" });
            });
        }

        // ---- notification: live tunnel speed
        if dom::el("app-notif-traffic").is_some()
            && dom::ksu_has("setNotifTraffic")
            && dom::ksu_has("getNotifTraffic")
        {
            if let Some(box_el) = dom::el("notif-box") {
                dom::set_display(&box_el, "");
            }
            let nt = dom::el("app-notif-traffic").unwrap();
            let checked = dom::ksu_call("getNotifTraffic", &[])
                .map(|v| v.is_truthy())
                .unwrap_or(false);
            set_prop(&nt, "checked", JsValue::from_bool(checked));
            let nt2 = nt.clone();
            on_el_event(&nt, "change", move || {
                let checked = dom::get_prop(&nt2, "checked").is_truthy();
                let _ = dom::ksu_call("setNotifTraffic", &[JsValue::from_bool(checked)]);
            });
        }

        // ---- Always-on VPN (VpnService / non-root mode only)
        if dom::el("vpn-always-box").is_some()
            && dom::ksu().is_some()
            && dom::ksu_has("getAlwaysOnState")
            && dom::ksu_has("openVpnSettings")
            && run_paths().non_root
        {
            if let Some(ab) = dom::el("vpn-always-box") {
                dom::set_display(&ab, "");
            }
            paint_always_on();
            on_event("btn-vpn-always", "click", || {
                let _ = dom::ksu_call("openVpnSettings", &[]);
            });
            if let Some(doc) = dom::document() {
                let doc2 = doc.clone();
                dom::add_listener(&doc, "visibilitychange", move |_| {
                    if !doc2.hidden() {
                        paint_always_on();
                    }
                });
            }
            if let Some(win) = dom::window() {
                let target: &web_sys::EventTarget = win.unchecked_ref();
                dom::add_listener(target, "focus", |_| paint_always_on());
            }
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn init() {
    web::init();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f64, b: f64) {
        assert!((a - b).abs() < 1e-6, "{a} != {b}");
    }

    #[test]
    fn swatches_match_js() {
        assert_eq!(SWATCHES.len(), 12);
        assert_eq!(SWATCHES[0], "#006E1C");
        assert_eq!(SWATCHES[11], "#607D8B");
    }

    #[test]
    fn hsv_hex_round_trips() {
        // Reference values from the JS hsvToHex / hexToHsv (oracle-checked).
        assert_eq!(hsv_to_hex(140.0, 100.0, 43.0), "#006E25");
        assert_eq!(hsv_to_hex(0.0, 100.0, 100.0), "#FF0000");
        assert_eq!(hsv_to_hex(120.0, 100.0, 100.0), "#00FF00");
        assert_eq!(hsv_to_hex(240.0, 100.0, 100.0), "#0000FF");
        assert_eq!(hsv_to_hex(360.0, 100.0, 100.0), "#FF0000");
        assert_eq!(hsv_to_hex(60.0, 100.0, 100.0), "#FFFF00");
        assert_eq!(hsv_to_hex(359.0, 99.0, 100.0), "#FF0307");
        assert_eq!(hsv_to_hex(180.0, 25.0, 75.0), "#8FBFBF");
        assert_eq!(hsv_to_hex(0.0, 0.0, 100.0), "#FFFFFF");
        assert_eq!(hsv_to_hex(0.0, 0.0, 0.0), "#000000");
        assert_eq!(hsv_to_hex(210.0, 50.0, 50.0), "#406080");
        let (h, s, v) = hex_to_hsv("#406080");
        approx(h, 210.0);
        approx(s, 50.0);
        approx(v, 50.19607843137255);
        let (h0, s0, v0) = hex_to_hsv("#808080");
        approx(h0, 0.0);
        approx(s0, 0.0);
        approx(v0, 50.19607843137255);
        // Hue in the last sector wraps back into [0, 360).
        let (hm, sm, vm) = hex_to_hsv("#FF00FF");
        approx(hm, 300.0);
        approx(sm, 100.0);
        approx(vm, 100.0);
        let (hr, sr, vr) = hex_to_hsv("#FF0040");
        approx(hr, 344.94117647058823);
        approx(sr, 100.0);
        approx(vr, 100.0);
        let (hx, sx, vx) = hex_to_hsv("#123456");
        approx(hx, 210.0);
        approx(sx, 79.06976744186048);
        approx(vx, 33.72549019607843);
        // Invalid hex: d is NaN -> falsy, max is NaN -> falsy, so h=0, s=0 and v=NaN.
        let (hi, si, vi) = hex_to_hsv("bad");
        approx(hi, 0.0);
        approx(si, 0.0);
        assert!(vi.is_nan());
        let (hz, sz, vz) = hex_to_hsv("#000000");
        approx(hz, 0.0);
        approx(sz, 0.0);
        approx(vz, 0.0);
    }

    #[test]
    fn dominant_color_prefers_saturated_midtones() {
        // Solid red thumbnail -> red, ignoring the dark/grey colours.
        let mut px = Vec::new();
        for _ in 0..100 {
            px.extend_from_slice(&[200, 30, 30, 255]);
        }
        assert_eq!(dominant_color_from_rgba(&px), "#C81E1E");

        // Dark (v < 15) and washed-out (v > 97) and near-grey (s < 18) pixels
        // are skipped; the mean colour is used when every pixel is skipped.
        let mut dark = Vec::new();
        for _ in 0..4 {
            dark.extend_from_slice(&[5, 5, 5, 255]); // v ~2 -> skipped
        }
        assert_eq!(dominant_color_from_rgba(&dark), "#050505");
        let mut grey = Vec::new();
        for _ in 0..4 {
            grey.extend_from_slice(&[128, 128, 128, 255]); // s=0 -> skipped
        }
        assert_eq!(dominant_color_from_rgba(&grey), "#808080");

        // A majority of blue pixels wins over fewer green ones; the result is
        // the weighted mean per bin (same hue bin -> averaged RGB).
        let mut mixed = Vec::new();
        for _ in 0..6 {
            mixed.extend_from_slice(&[20, 40, 200, 255]); // blue-ish
        }
        for _ in 0..4 {
            mixed.extend_from_slice(&[20, 200, 40, 255]); // green-ish
        }
        let c = dominant_color_from_rgba(&mixed);
        assert_eq!(c, "#1428C8");
        // Empty image -> 0/0 = NaN mean -> all-NaN hex, like the JS.
        assert_eq!(dominant_color_from_rgba(&[]), "#NANNANNAN");
    }
}
