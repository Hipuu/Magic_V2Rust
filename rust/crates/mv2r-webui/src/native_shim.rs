//! `native-shim.js`: adds a permission-free `navigator.clipboard` backed by
//! the APK host bridge (`ksu.readClipboard` / `ksu.writeClipboard`) when the
//! host provides it; a no-op otherwise.
//!
//! No globals were exported by the original; the WASM bootstrap calls
//! [`install`] once before the other modules are initialized.

/// `String(text == null ? '' : text)` for `writeText`.
pub fn write_text_payload(text: Option<&str>) -> String {
    text.unwrap_or("").to_string()
}

/// `String(k.readClipboard() || '')` for a `true`-ish result.
pub fn read_text_payload(value: Option<&str>) -> String {
    value.filter(|s| !s.is_empty()).unwrap_or("").to_string()
}

#[cfg(target_arch = "wasm32")]
pub fn install() {
    use crate::dom;
    use wasm_bindgen::prelude::*;
    use wasm_bindgen::JsCast;

    let Some(ksu) = dom::ksu() else {
        return;
    };
    if !dom::has_method(&ksu, "readClipboard") {
        return;
    }
    let nav = dom::global_prop("navigator");
    if !nav.is_object() {
        return;
    }

    // readText(): Promise resolving String(k.readClipboard() || ''), rejecting
    // with the thrown value.
    let ksu_read = ksu.clone();
    let read_fn = Closure::<dyn FnMut() -> js_sys::Promise>::new(move || {
        match dom::call_method_result(&ksu_read, "readClipboard", &[]) {
            Ok(v) => {
                let text = if v.is_truthy() {
                    dom::js_to_string(&v)
                } else {
                    String::new()
                };
                js_sys::Promise::resolve(&JsValue::from_str(&text))
            }
            Err(e) => js_sys::Promise::reject(&e),
        }
    });

    // writeText(text): Promise resolving after k.writeClipboard(String(text == null ? '' : text)).
    let ksu_write = ksu;
    let write_fn = Closure::<dyn FnMut(JsValue) -> js_sys::Promise>::new(move |text: JsValue| {
        let payload = if text.is_null() || text.is_undefined() {
            String::new()
        } else {
            dom::js_to_string(&text)
        };
        match dom::call_method_result(&ksu_write, "writeClipboard", &[JsValue::from_str(&payload)])
        {
            Ok(_) => js_sys::Promise::resolve(&JsValue::UNDEFINED),
            Err(e) => js_sys::Promise::reject(&e),
        }
    });

    let clip = js_sys::Object::new();
    let _ = js_sys::Reflect::set(&clip, &JsValue::from_str("readText"), read_fn.as_ref());
    let _ = js_sys::Reflect::set(&clip, &JsValue::from_str("writeText"), write_fn.as_ref());
    read_fn.forget();
    write_fn.forget();

    if let Ok(nav_obj) = nav.dyn_into::<js_sys::Object>() {
        dom::define_data_property(&nav_obj, "clipboard", &clip.into(), false, false);
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn install() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_text_coercion() {
        assert_eq!(write_text_payload(Some("hello")), "hello");
        assert_eq!(write_text_payload(Some("")), "");
        assert_eq!(write_text_payload(None), "");
        assert_eq!(read_text_payload(Some("abc")), "abc");
        assert_eq!(read_text_payload(Some("")), "");
        assert_eq!(read_text_payload(None), "");
    }
}
