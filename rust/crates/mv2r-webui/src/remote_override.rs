//! `remote-override.js`: remote-mode overrides installed after `main.js`.
//!
//! On the remote WebUI there is no shell: `writeFileB64` becomes a typed
//! `PUT /api/files/<key>`, and the node probes (`_startProbeXray`,
//! `_stopProbeXray`, `_runObsProbe`, `_resolveDomainViaServers`,
//! `_getSystemDnsServers`) map onto `POST /api/probe/*` and
//! `POST /api/resolve`. The pure request/response helpers are host-testable
//! and checked against the reference JS; the wasm glue (`mod web`) installs
//! the replacement `window` functions when `window.MV_REMOTE` is present.

use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;

/// `writeFileB64(path, content, callback)` decision in remote mode.
#[derive(Debug, Clone, PartialEq)]
pub enum WritePlan {
    NotAllowed,
    Put { key: &'static str, body: Value },
}

/// `_getSystemDnsServers()` placeholder.
pub fn system_dns_servers() -> Vec<&'static str> {
    vec!["device"]
}

/// Desktop backend (Linux / Windows): selectors of the Android-only rows and
/// boxes hidden by the injected style sheet (`remote-override.js`).
pub fn pc_hidden_selectors(os: &str) -> Vec<String> {
    let mut hidden = vec![
        "set-networkmode",
        "set-enableipv6ula",
        "set-bypassvpn",
        "set-bypassiface",
        "set-bypassiface-list",
    ];
    if os != "linux" {
        hidden.push("set-allowtether");
    }
    let mut out: Vec<String> = hidden
        .iter()
        .map(|id| format!(".setting-item-row:has(#{id})"))
        .collect();
    for s in ["#lan-bypass-list", "#btn-export-logs"] {
        out.push(format!(".settings-group-box:has({s})"));
    }
    for s in [
        "#bypassiface-sub-fields",
        "#enableipv6ula-sub-fields",
        "#shizuku-share-box",
        "#socks-loopback-box",
        "#nonroot-notice",
        ".root-only-note",
        "[data-tab=\"tab-access\"]",
    ] {
        out.push(s.to_string());
    }
    out
}

/// Maps an API file key string returned by `MV_REMOTE.fileKey` to the
/// static key name.
pub fn key_from_str(key: &str) -> Option<&'static str> {
    crate::remote_shim::REMOTE_FILES
        .iter()
        .find(|(_, v)| *v == key)
        .map(|(_, v)| *v)
}

/// `writeFileB64` remote plan using the `MV_REMOTE.fileKey` result.
pub fn write_plan(key: Option<&str>, content: &str) -> WritePlan {
    match key.and_then(key_from_str) {
        Some(k) => WritePlan::Put {
            key: k,
            body: json!({ "content": content }),
        },
        None => WritePlan::NotAllowed,
    }
}

/// Callback arguments of the remote `writeFileB64`.
pub fn write_result(r: &Value) -> (String, String, i64) {
    if mv2r_core::util::truthy(r.get("ok")) {
        (String::new(), String::new(), 0)
    } else {
        let err = match r.get("error") {
            Some(v) if mv2r_core::util::truthy(Some(v)) => mv2r_core::util::js_to_string(v),
            _ => "write failed".to_string(),
        };
        (String::new(), err, 1)
    }
}

/// `_resolveDomainViaServers` request body.
pub fn resolve_body(domain: &str) -> Value {
    json!({ "host": domain })
}

/// `_resolveDomainViaServers` response filter: string, non-empty IPs.
pub fn resolve_ips_from_response(r: &Value) -> Vec<String> {
    if !r.is_object() || !mv2r_core::util::truthy(r.get("ok")) {
        return Vec::new();
    }
    let Some(ips) = r.get("ips").and_then(Value::as_array) else {
        return Vec::new();
    };
    ips.iter()
        .filter(|x| x.as_str().is_some_and(|s| !s.is_empty()))
        .map(|x| x.as_str().unwrap_or("").to_string())
        .collect()
}

/// `/\/(\d+)\.json$/.exec(String(tmpFile))` -> slot number.
pub fn probe_slot(tmp_file: &str) -> Option<i64> {
    static RE: OnceLock<Regex> = OnceLock::new();
    // JS `$` also matches before a single trailing newline.
    let re = RE.get_or_init(|| Regex::new(r"/(\d+)\.json\n?$").expect("valid slot regex"));
    let caps = re.captures(tmp_file)?;
    let digits = caps.get(1)?.as_str();
    let n: f64 = digits.parse().ok()?;
    if n.is_finite() {
        Some(n as i64)
    } else {
        None
    }
}

/// `_startProbeXray` request body.
pub fn probe_start_body(slot: i64, config_b64: &str) -> Value {
    json!({ "slot": slot, "config": config_b64 })
}

/// `_startProbeXray` result: handle or ''.
pub fn probe_handle_from_response(r: &Value) -> String {
    if r.is_object()
        && mv2r_core::util::truthy(r.get("ok"))
        && mv2r_core::util::truthy(r.get("handle"))
    {
        mv2r_core::util::js_to_string(r.get("handle").unwrap_or(&Value::Null))
    } else {
        String::new()
    }
}

/// `_stopProbeXray` request body.
pub fn probe_stop_body(handle: &str) -> Value {
    json!({ "handle": handle })
}

/// `_runObsProbe` request body.
pub fn probe_obs_body(slot: i64, config_b64: &str, wait_ms: i64) -> Value {
    json!({ "slot": slot, "config": config_b64, "waitMs": wait_ms })
}

/// Parses the observatory output of `/api/probe/obs`:
/// `<tag>\t<alive 0|1>\t<delay ms>` lines, first row whose tag is
/// `subject`; returns `max(ms, 1)` when alive and `ms >= 0`, else `-1`.
pub fn parse_obs_out(out: &str, subject: &str) -> i64 {
    let row = out.split('\n').find_map(|line| {
        let fields: Vec<&str> = mv2r_core::util::js_trim(line).split('\t').collect();
        if fields.first().copied() == Some(subject) {
            Some(fields)
        } else {
            None
        }
    });
    let Some(row) = row else { return -1 };
    if row.get(1).copied() != Some("1") {
        return -1;
    }
    let ms = row
        .get(2)
        .and_then(|s| mv2r_core::util::parse_int_str_radix(s, 10));
    match ms {
        Some(ms) if ms >= 0.0 => {
            let v = ms.max(1.0);
            v as i64
        }
        _ => -1,
    }
}

/// `utoa(finalConfig)` for the obs request (base64 of UTF-8).
pub fn obs_config_b64(final_config: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(final_config.as_bytes())
}

// ---------------------------------------------------------------------------
// wasm32 overrides installation
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
pub mod web {
    use super::*;
    use crate::dom;
    use crate::js_async;
    use wasm_bindgen::prelude::*;
    use wasm_bindgen::JsCast;

    macro_rules! set_global_fn {
        ($name:expr, $c:expr) => {{
            let c = $c;
            let fv: JsValue = c.as_ref().clone();
            dom::set_prop(&dom::global(), $name, fv);
            c.forget();
        }};
    }

    fn remote() -> Option<JsValue> {
        let r = dom::global_prop("MV_REMOTE");
        if r.is_object() {
            Some(r)
        } else {
            None
        }
    }

    fn call_cb(cb: &js_sys::Function, out: &str, err: &str, code: i64) {
        let _ = cb.call3(
            &JsValue::UNDEFINED,
            &JsValue::from_str(out),
            &JsValue::from_str(err),
            &JsValue::from_f64(code as f64),
        );
    }

    async fn post(path: &str, body: Value) -> Value {
        let Some(mv) = remote() else {
            return json!({});
        };
        let path_s = path.to_string();
        let body_js = dom::json_to_js(&body);
        let mv_c = mv.clone();
        let promise = js_sys::Promise::new(&mut |resolve, _reject| {
            let resolve2 = resolve.clone();
            let cb = wasm_bindgen::closure::Closure::once_into_js(move |r: JsValue| {
                let _ = resolve2.call1(&JsValue::UNDEFINED, &r);
            });
            let _ = dom::call_method(
                &mv_c,
                "xhr",
                &[
                    JsValue::from_str("POST"),
                    JsValue::from_str(&path_s),
                    body_js.clone(),
                    JsValue::TRUE,
                    cb,
                ],
            );
        });
        match js_async::JsFuture::new(promise).await {
            Ok(v) => dom::js_to_json(&v).unwrap_or_else(|| json!({})),
            Err(_) => json!({}),
        }
    }

    async fn resolve_domain(domain: JsValue) -> JsValue {
        let domain_s = dom::js_to_string(&domain);
        let reserved = dom::global_prop("_isReservedLocalName")
            .dyn_into::<js_sys::Function>()
            .ok()
            .and_then(|f| {
                dom::call_function(&f, &JsValue::UNDEFINED, &[JsValue::from_str(&domain_s)])
            })
            .map(|v| v.is_truthy())
            .unwrap_or(false);
        if reserved {
            return dom::json_to_js(&json!([]));
        }
        let r = post("/api/resolve", resolve_body(&domain_s)).await;
        let ips = resolve_ips_from_response(&r);
        dom::json_to_js(&json!(ips))
    }

    async fn resolve_domain_for_pin(domain: &str) -> Vec<String> {
        let Some(v) = js_async::call_global_async(
            "_resolveDomainViaServers",
            vec![JsValue::from_str(domain)],
        )
        .await
        .ok() else {
            return Vec::new();
        };
        match crate::from_js(v) {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(|x| match x {
                    Value::String(s) if !s.is_empty() => Some(s.clone()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Remote `_pinProbeDns(configStr)`: Check HTTP / Check IP only (a real
    /// start is untouched); the device resolves the node's server names and
    /// they are pinned in the probe's dns.hosts.
    async fn pin_probe_dns(config_str: &str) -> String {
        let Ok(mut cfg) = serde_json::from_str::<Value>(config_str) else {
            return config_str.to_string();
        };
        if !cfg.is_object() {
            return config_str.to_string();
        }
        let dns_ok = cfg
            .get("dns")
            .map(|d| mv2r_core::util::truthy(Some(d)) && d.is_object())
            .unwrap_or(false);
        if !dns_ok {
            if let Some(map) = cfg.as_object_mut() {
                map.insert("dns".to_string(), json!({}));
            }
        }
        let hosts_ok = cfg
            .get("dns")
            .and_then(|d| d.get("hosts"))
            .map(|h| mv2r_core::util::truthy(Some(h)) && h.is_object())
            .unwrap_or(false);
        if !hosts_ok {
            if let Some(map) = cfg.get_mut("dns").and_then(Value::as_object_mut) {
                map.insert("hosts".to_string(), json!({}));
            }
        }
        let mut hosts = cfg
            .get("dns")
            .and_then(|d| d.get("hosts"))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for d in crate::main_logic::collect_outbound_domains(&cfg) {
            if hosts.contains_key(&d) {
                continue; // user / built-in entry wins
            }
            let ips = resolve_domain_for_pin(&d).await;
            if !ips.is_empty() {
                hosts.insert(d, json!(ips));
            }
        }
        if let Some(dns_map) = cfg.get_mut("dns").and_then(Value::as_object_mut) {
            dns_map.insert("hosts".to_string(), Value::Object(hosts));
        }
        mv2r_core::util::to_js_json(&cfg)
    }

    async fn start_probe(tmp_file: JsValue, config_b64: JsValue) -> JsValue {
        let t = dom::js_to_string(&tmp_file);
        let Some(slot) = probe_slot(&t) else {
            return JsValue::from_str("");
        };
        let config = dom::js_to_string(&config_b64);
        let r = post("/api/probe/start", probe_start_body(slot, &config)).await;
        JsValue::from_str(&probe_handle_from_response(&r))
    }

    async fn stop_probe(handle: JsValue) -> JsValue {
        if handle.is_truthy() {
            let h = dom::js_to_string(&handle);
            let _ = post("/api/probe/stop", probe_stop_body(&h)).await;
        }
        JsValue::UNDEFINED
    }

    async fn run_obs_probe_inner(base_cfg: JsValue, probe_url: JsValue, slot: &JsValue) -> i64 {
        let built = dom::global_prop("_buildXrayTestInbound")
            .dyn_into::<js_sys::Function>()
            .ok()
            .and_then(|f| {
                dom::call_function(
                    &f,
                    &JsValue::UNDEFINED,
                    &[base_cfg, slot.clone(), JsValue::from_str("obs"), probe_url],
                )
            });
        let Some(built) = built else {
            return -1;
        };
        let config_str = dom::get_prop(&built, "configStr");
        let final_config = match js_async::call_global_async("_pinProbeDns", vec![config_str]).await
        {
            Ok(v) => dom::js_to_string(&v),
            Err(_) => return -1,
        };
        let wait_ms =
            dom::lexical_string("typeof OBS_WAIT_MS === 'number' ? String(OBS_WAIT_MS) : ''")
                .and_then(|s| s.parse::<f64>().ok())
                .map(|f| f as i64)
                .unwrap_or(12000);
        let subject = dom::lexical_string("typeof OBS_SUBJECT === 'string' ? OBS_SUBJECT : ''")
            .unwrap_or_default();
        let slot_num = slot.as_f64().map(|f| f as i64).unwrap_or(0);
        let r = post(
            "/api/probe/obs",
            probe_obs_body(slot_num, &obs_config_b64(&final_config), wait_ms),
        )
        .await;
        let ok = r.is_object() && mv2r_core::util::truthy(r.get("ok"));
        let out = if ok {
            match r.get("out") {
                Some(v) if mv2r_core::util::truthy(Some(v)) => mv2r_core::util::js_to_string(v),
                _ => String::new(),
            }
        } else {
            String::new()
        };
        parse_obs_out(&out, &subject)
    }

    async fn run_obs_probe(base_cfg: JsValue, probe_url: JsValue) -> JsValue {
        let slot = js_async::call_global_async("_acquireTestSlot", vec![])
            .await
            .unwrap_or(JsValue::UNDEFINED);
        let ms = run_obs_probe_inner(base_cfg, probe_url, &slot).await;
        if let Ok(f) = dom::global_prop("_releaseTestSlot").dyn_into::<js_sys::Function>() {
            let _ = dom::call_function(&f, &JsValue::UNDEFINED, &[slot]);
        }
        JsValue::from_f64(ms as f64)
    }

    pub fn install() {
        if remote().is_none() {
            return;
        }
        // Desktop backend (Linux / Windows): hide what only the Android engines implement.
        if let Some(info) = crate::pc_backend_info() {
            let os = info.get("os").and_then(Value::as_str).unwrap_or("");
            let css = format!(
                "{}{{display:none !important}}",
                pc_hidden_selectors(os).join(",")
            );
            if let Some(doc) = dom::document() {
                if let Ok(Some(head)) = doc.query_selector("head") {
                    if let Some(style) = dom::create("style") {
                        dom::set_text(&style, &css);
                        dom::append(&head, &style);
                    }
                }
            }
        }
        // writeFileB64 -> PUT /api/files/<key>
        let write_file = Closure::<dyn FnMut(JsValue, JsValue, JsValue)>::new(
            |path: JsValue, content: JsValue, callback: JsValue| {
                let cb = callback
                    .clone()
                    .dyn_into::<js_sys::Function>()
                    .ok()
                    .unwrap_or_else(|| js_sys::Function::new_no_args(""));
                let path_s = dom::js_to_string(&path);
                let content_s = dom::js_to_string(&content);
                let key_val = remote()
                    .and_then(|mv| dom::call_method(&mv, "fileKey", &[JsValue::from_str(&path_s)]))
                    .unwrap_or(JsValue::NULL);
                let key = if key_val.is_truthy() {
                    key_val.as_string()
                } else {
                    None
                };
                match write_plan(key.as_deref(), &content_s) {
                    WritePlan::NotAllowed => call_cb(&cb, "", "not allowed", 1),
                    WritePlan::Put { key, body } => {
                        let Some(mv) = remote() else {
                            call_cb(&cb, "", "not allowed", 1);
                            return;
                        };
                        let handler =
                            wasm_bindgen::closure::Closure::once_into_js(move |r: JsValue| {
                                let val = dom::js_to_json(&r).unwrap_or_else(|| json!({}));
                                let (out, err, code) = write_result(&val);
                                call_cb(&cb, &out, &err, code);
                            });
                        let _ = dom::call_method(
                            &mv,
                            "xhr",
                            &[
                                JsValue::from_str("PUT"),
                                JsValue::from_str(&format!("/api/files/{key}")),
                                dom::json_to_js(&body),
                                JsValue::TRUE,
                                handler,
                            ],
                        );
                    }
                }
            },
        );
        set_global_fn!("writeFileB64", write_file);

        set_global_fn!(
            "_getSystemDnsServers",
            Closure::<dyn FnMut() -> JsValue>::new(|| {
                js_sys::Array::of1(&JsValue::from_str("device")).into()
            })
        );
        set_global_fn!(
            "_resolveDomainViaServers",
            Closure::<dyn FnMut(JsValue) -> js_sys::Promise>::new(|domain: JsValue| {
                js_async::spawn_promise(async move { Ok(resolve_domain(domain).await) })
            })
        );
        set_global_fn!(
            "_pinProbeDns",
            Closure::<dyn FnMut(JsValue) -> js_sys::Promise>::new(|config_str: JsValue| {
                let s = dom::js_to_string(&config_str);
                js_async::spawn_promise(
                    async move { Ok(JsValue::from_str(&pin_probe_dns(&s).await)) },
                )
            })
        );
        set_global_fn!(
            "_startProbeXray",
            Closure::<dyn FnMut(JsValue, JsValue) -> js_sys::Promise>::new(
                |tmp_file: JsValue, config: JsValue| {
                    js_async::spawn_promise(async move { Ok(start_probe(tmp_file, config).await) })
                },
            )
        );
        set_global_fn!(
            "_stopProbeXray",
            Closure::<dyn FnMut(JsValue) -> js_sys::Promise>::new(|handle: JsValue| {
                js_async::spawn_promise(async move { Ok(stop_probe(handle).await) })
            })
        );
        set_global_fn!(
            "_runObsProbe",
            Closure::<dyn FnMut(JsValue, JsValue) -> js_sys::Promise>::new(
                |base_cfg: JsValue, probe_url: JsValue| {
                    js_async::spawn_promise(
                        async move { Ok(run_obs_probe(base_cfg, probe_url).await) },
                    )
                },
            )
        );
    }
}

/// Bootstrap hook: installs remote-mode overrides when `window.MV_REMOTE` is
/// present (the original IIFE ran at script load).
pub fn init() {
    #[cfg(target_arch = "wasm32")]
    web::install();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pc_hidden_selectors_follow_platform_and_os() {
        let win = pc_hidden_selectors("windows");
        assert!(win
            .iter()
            .any(|s| s == ".setting-item-row:has(#set-allowtether)"));
        assert!(win
            .iter()
            .any(|s| s == ".setting-item-row:has(#set-networkmode)"));
        assert!(win
            .iter()
            .any(|s| s == ".settings-group-box:has(#lan-bypass-list)"));
        let linux = pc_hidden_selectors("linux");
        assert!(!linux
            .iter()
            .any(|s| s == ".setting-item-row:has(#set-allowtether)"));
        assert!(!linux
            .iter()
            .any(|s| s == ".setting-item-row:has(#set-upstreamiface)"));
        assert!(linux.iter().any(|s| s == "[data-tab=\"tab-access\"]"));
    }

    #[test]
    fn write_override_plan_and_result() {
        assert_eq!(write_plan(None, "x"), WritePlan::NotAllowed);
        assert_eq!(write_plan(Some("bogus"), "x"), WritePlan::NotAllowed);
        let p = write_plan(Some("hosts"), "1.2.3.4 a.com\n");
        assert_eq!(
            p,
            WritePlan::Put {
                key: "hosts",
                body: json!({"content": "1.2.3.4 a.com\n"})
            }
        );
        let p = write_plan(Some("settings"), "abc");
        assert_eq!(
            p,
            WritePlan::Put {
                key: "settings",
                body: json!({"content": "abc"})
            }
        );
        assert_eq!(
            write_result(&json!({"ok": true})),
            (String::new(), String::new(), 0)
        );
        assert_eq!(
            write_result(&json!({"ok": false, "error": "boom"})),
            (String::new(), "boom".to_string(), 1)
        );
        assert_eq!(
            write_result(&json!({"ok": false})),
            (String::new(), "write failed".to_string(), 1)
        );
    }

    #[test]
    fn resolve_helpers() {
        assert_eq!(system_dns_servers(), vec!["device"]);
        assert_eq!(resolve_body("example.com"), json!({"host": "example.com"}));
        assert_eq!(
            resolve_ips_from_response(
                &json!({"ok": true, "ips": ["1.1.1.1", "", 3, "2.2.2.2", null]})
            ),
            vec!["1.1.1.1".to_string(), "2.2.2.2".to_string()]
        );
        assert!(resolve_ips_from_response(&json!({"ok": false, "ips": ["1.1.1.1"]})).is_empty());
        assert!(resolve_ips_from_response(&json!({"ok": true, "ips": "x"})).is_empty());
        assert!(resolve_ips_from_response(&json!(null)).is_empty());
    }

    #[test]
    fn probe_slot_handle_and_obs_parsing() {
        assert_eq!(probe_slot("/data/run/probe/3.json"), Some(3));
        assert_eq!(probe_slot("12.json"), None);
        assert_eq!(probe_slot("/x/abc.json"), None);
        assert_eq!(probe_slot("/x/12.json\n"), Some(12));
        assert_eq!(probe_slot("/x/12.json.bak"), None);
        assert_eq!(
            probe_start_body(3, "e30="),
            json!({"slot": 3, "config": "e30="})
        );
        assert_eq!(
            probe_handle_from_response(&json!({"ok": true, "handle": "p-3"})),
            "p-3"
        );
        assert_eq!(
            probe_handle_from_response(&json!({"ok": true, "handle": ""})),
            ""
        );
        assert_eq!(
            probe_handle_from_response(&json!({"ok": false, "handle": "p-3"})),
            ""
        );
        assert_eq!(probe_handle_from_response(&json!({})), "");
        assert_eq!(probe_stop_body("p-3"), json!({"handle": "p-3"}));
        assert_eq!(
            probe_obs_body(2, "YQ==", 12000),
            json!({"slot": 2, "config": "YQ==", "waitMs": 12000})
        );
        assert_eq!(obs_config_b64("{\"a\":1}"), "eyJhIjoxfQ==");

        let out = "tag\t1\t10\nproxy\t1\t123\nother\t1\t5";
        assert_eq!(parse_obs_out(out, "proxy"), 123);
        assert_eq!(parse_obs_out("proxy\t1\t0", "proxy"), 1);
        assert_eq!(parse_obs_out("proxy\t1\t 42ms", "proxy"), 42);
        assert_eq!(parse_obs_out("proxy\t0\t42", "proxy"), -1);
        assert_eq!(parse_obs_out("proxy\t1\t-5", "proxy"), -1);
        assert_eq!(parse_obs_out("proxy\t1\tabc", "proxy"), -1);
        assert_eq!(parse_obs_out("proxy\t1", "proxy"), -1);
        assert_eq!(parse_obs_out("proxy2\t1\t9\n proxy \t1\t7", "proxy"), -1);
        assert_eq!(parse_obs_out("", "proxy"), -1);
    }
}
