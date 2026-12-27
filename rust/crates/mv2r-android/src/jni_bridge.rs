//! JNI entry points for the Android build (ADR-007), compiled only when
//! `target_os = "android"` (see `lib.rs`).
//!
//! Every `Java_com_huskydg_magicv2ray_NativeBridge_*` function decodes JNI
//! arguments, calls the handler engine in [`crate::android_jni`] through
//! [`with_engine`], and returns a newly allocated Java string (or `null` when
//! the JVM could not allocate one). Every call is guarded with
//! `std::panic::catch_unwind` so a Rust panic becomes an error JSON string
//! instead of aborting the Android process.
//!
//! The handler engine talks back to the Java shim through two methods on
//! `NativeBridge`:
//!
//! * `static String platform(android.content.Context ctx, String op, String argsJson)`:
//!   synchronous primitive Android API calls (prefs, clipboard, packages, VPN
//!   service control, ...; see `android_host` for the op table). Called from
//!   [`JniOps::call`] on the current thread (attached through the cached
//!   `JavaVM`).
//! * `static void runActions(Object target, String actionsJson)`: executes the
//!   `actions` array returned in every plan (WebView `evaluateJavascript`,
//!   toasts, tile updates, ...). Executed by the Java caller of the native
//!   method; not called from Rust.
//!
//! Shell scripts run directly from Rust ([`run_shell_script`]); no Java
//! RootShell wrapper is needed.
//!
//! Host tests cannot execute these functions (no JVM / NDK in this
//! environment); they are compile-checked with
//! `cargo check -p mv2r-android --target aarch64-linux-android` and share
//! all their logic with [`crate::android_jni::Engine`], which is tested on
//! the host with a fake [`PlatformOps`].

use crate::android_host::{run_shell_script, AppEnv, PlatformOps};
use crate::android_jni::{handlers, Engine};
use crate::ksu_bridge::ExecResult;
use crate::org_json;
use crate::remote_runtime::RemotePlatform;
use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jstring};
use jni::{JNIEnv, JavaVM};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, OnceLock};

/// Cached `JavaVM` (set by the first `nativeAttach`).
static VM: OnceLock<JavaVM> = OnceLock::new();
/// Application context (`GlobalRef`), cloned out before calling back into Java.
static CONTEXT: Mutex<Option<GlobalRef>> = Mutex::new(None);
/// Cached environment facts for [`JniOps::env`].
fn env_cache() -> &'static Mutex<AppEnv> {
    static ENV: OnceLock<Mutex<AppEnv>> = OnceLock::new();
    ENV.get_or_init(|| Mutex::new(AppEnv::default()))
}
/// The handler engine (persistent across JNI calls).
static ENGINE: Mutex<Option<Engine>> = Mutex::new(None);

// ------------------------------------------------------------------ helpers

/// Allocates a Java string, returning `null` if allocation fails.
fn to_jstring(env: &mut JNIEnv<'_>, s: &str) -> jstring {
    match env.new_string(s) {
        Ok(j) => j.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Reads a Java string argument; `None` for `null` or invalid input.
fn opt_jstring(env: &mut JNIEnv<'_>, s: &JString<'_>) -> Option<String> {
    if s.as_raw().is_null() {
        return None;
    }
    env.get_string(s).ok().map(Into::into)
}

/// Runs `f` under `catch_unwind`; a panic becomes an error JSON plan.
fn safe_string<F: FnOnce() -> String>(f: F) -> String {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .unwrap_or_else(|_| r#"{"ok":false,"error":"internal panic"}"#.to_string())
}

/// Runs `f` under `catch_unwind` and converts its string result to a Java
/// string. Panics become `{"ok":false,"error":"internal panic"}`.
fn guarded_string<F: FnOnce() -> String>(env: &mut JNIEnv<'_>, f: F) -> jstring {
    let out = safe_string(f);
    to_jstring(env, &out)
}

/// Runs `f` under `catch_unwind` and returns its `i32` result (`fallback` on panic).
fn guarded_i32<F: FnOnce() -> i32>(fallback: i32, f: F) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(fallback)
}

/// Locks the handler engine and runs `f` with a fresh [`JniOps`].
fn with_engine<F: FnOnce(&mut Engine, &mut JniOps) -> String>(f: F) -> String {
    let mut ops = JniOps::new();
    let mut guard = ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    let engine = guard.get_or_insert_with(Engine::new);
    f(engine, &mut ops)
}

// ------------------------------------------------------------------ JniOps

/// [`PlatformOps`] backed by the Java shim.
struct JniOps {
    actions: Vec<Value>,
    grants: Vec<String>,
}

impl JniOps {
    fn new() -> Self {
        Self {
            actions: Vec::new(),
            grants: Vec::new(),
        }
    }
}

impl PlatformOps for JniOps {
    fn env(&self) -> AppEnv {
        env_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn run_script(&mut self, script: &str, timeout_ms: u64) -> ExecResult {
        let env = self.env();
        run_shell_script(script, timeout_ms, !env.non_root)
    }

    fn call(&mut self, op: &str, args: &Value) -> Value {
        match op {
            "http.request" => {
                let options = org_json::opt_str(args, "options");
                let r = crate::http_client::request(Some(&options));
                json!({"code": r.code, "body": r.body, "meta": r.meta})
            }
            "http.download" => {
                let options = org_json::opt_str(args, "options");
                let cache = self.env().cache_dir;
                let r = crate::http_client::download(Some(&options), std::path::Path::new(&cache));
                json!({"code": r.code, "body": r.body, "meta": r.meta})
            }
            "update.check" => {
                crate::update_runtime::check_update_platform(self, crate::update_runtime::now_ms())
            }
            "remote.ensure" => {
                // RemoteWebService.ensure: only start the foreground service
                // for a usable remote config (enabled + credentials), like the
                // reference app; otherwise stop it.
                let text = match platform_call("remote.config", &json!({})) {
                    Value::String(s) => s,
                    _ => String::new(),
                };
                let usable = crate::remote_config::RemoteConfig::from_json(&text).is_usable();
                platform_call("remote.ensure", &json!({"usable": usable}))
            }
            "hotspot.start_bridge" => hotspot_start_bridge_platform(),
            _ => {
                if let Some(v) = crate::external_app_log::platform_op_with(op, args, &mut |o, a| {
                    platform_call(o, a)
                }) {
                    return v;
                }
                platform_call(op, args)
            }
        }
    }

    fn action(&mut self, action: Value) {
        self.actions.push(action);
    }

    fn take_actions(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.actions)
    }

    fn remote_platform(&self) -> Option<Arc<dyn RemotePlatform>> {
        Some(Arc::new(JniRemotePlatform))
    }

    fn set_external_grants(&mut self, grants: Vec<String>) {
        self.grants = grants;
    }

    fn external_grants(&self) -> Vec<String> {
        self.grants.clone()
    }
}

/// Thread-safe platform handle for the background remote WebUI server: every
/// call attaches to the JVM and uses `NativeBridge.platform` (HTTP ops run in
/// Rust through [`crate::http_client`], not Java).
struct JniRemotePlatform;

impl RemotePlatform for JniRemotePlatform {
    fn env(&self) -> AppEnv {
        env_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn call(&self, op: &str, args: &Value) -> Value {
        match op {
            "http.request" => {
                let options = org_json::opt_str(args, "options");
                let r = crate::http_client::request(Some(&options));
                json!({"code": r.code, "body": r.body, "meta": r.meta})
            }
            "http.download" => {
                let options = org_json::opt_str(args, "options");
                let cache = self.env().cache_dir;
                let r = crate::http_client::download(Some(&options), std::path::Path::new(&cache));
                json!({"code": r.code, "body": r.body, "meta": r.meta})
            }
            "remote.ensure" => {
                let text = match platform_call("remote.config", &json!({})) {
                    Value::String(s) => s,
                    _ => String::new(),
                };
                let usable = crate::remote_config::RemoteConfig::from_json(&text).is_usable();
                platform_call("remote.ensure", &json!({"usable": usable}))
            }
            "hotspot.start_bridge" => hotspot_start_bridge_platform(),
            _ => {
                if let Some(v) = crate::external_app_log::platform_op_with(op, args, &mut |o, a| {
                    platform_call(o, a)
                }) {
                    return v;
                }
                platform_call(op, args)
            }
        }
    }
}

/// Writes the hotspot bridge config (`config.hotspot.json`) from the Rust
/// side and forwards the resulting paths to Java, which starts the bridge
/// xray on the TUN fd.
fn hotspot_start_bridge_platform() -> Value {
    let env = env_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    match crate::vpn_runtime::plan_hotspot_bridge(&env) {
        Ok(plan) => {
            let v = platform_call("hotspot.start_bridge", &plan);
            if v.is_null() {
                json!({"ok": false, "error": "hotspot bridge platform is unavailable"})
            } else {
                v
            }
        }
        Err(e) => json!({"ok": false, "error": e}),
    }
}

/// Calls `NativeBridge.apkEventPost(String)` so updater progress events reach
/// `MainActivity.apkEvent` -> `window.mvApkInstall` from any JNI worker thread.
fn emit_apk_event(json_text: &str) {
    let Some(vm) = VM.get() else {
        return;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return;
    };
    let Ok(j) = env.new_string(json_text) else {
        return;
    };
    let res = env.call_static_method(
        "com/huskydg/magicv2ray/NativeBridge",
        "apkEventPost",
        "(Ljava/lang/String;)V",
        &[JValue::Object(&j)],
    );
    if res.is_err() {
        let _ = env.exception_clear();
    }
}

/// Calls `NativeBridge.platform(Context, String, String) -> String` on the
/// JVM and parses its JSON result. Any JNI failure is reported as `null`.
pub(crate) fn platform_call(op: &str, args: &Value) -> Value {
    let Some(vm) = VM.get() else {
        return Value::Null;
    };
    let context = match CONTEXT.lock() {
        Ok(g) => g.clone(),
        Err(e) => e.into_inner().clone(),
    };
    let Some(context) = context else {
        return Value::Null;
    };
    let mut env = match vm.attach_current_thread() {
        Ok(e) => e,
        Err(_) => return Value::Null,
    };
    let op_j = match env.new_string(op) {
        Ok(s) => s,
        Err(_) => return Value::Null,
    };
    let args_j = match env.new_string(org_json::to_string(args)) {
        Ok(s) => s,
        Err(_) => return Value::Null,
    };
    let res = env.call_static_method(
        "com/huskydg/magicv2ray/NativeBridge",
        "platform",
        "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
        &[
            JValue::Object(context.as_obj()),
            JValue::Object(&op_j),
            JValue::Object(&args_j),
        ],
    );
    let res = match res {
        Ok(v) => v,
        Err(_) => {
            let _ = env.exception_clear();
            return Value::Null;
        }
    };
    let obj = match res.l() {
        Ok(o) if !o.is_null() => o,
        _ => {
            let _ = env.exception_clear();
            return Value::Null;
        }
    };
    let js = JString::from(obj);
    let text: String = match env.get_string(&js) {
        Ok(s) => s.into(),
        Err(_) => {
            let _ = env.exception_clear();
            return Value::Null;
        }
    };
    if text.is_empty() {
        return Value::Null;
    }
    crate::remote_json::parse(&text).unwrap_or(Value::String(text))
}

// ------------------------------------------------------------------ core

/// `NativeBridge.nativeBridgeInfo()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_nativeBridgeInfo<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, handlers::bridge_info)
}

/// `NativeBridge.nativeMaskLogText(String text)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_nativeMaskLogText<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    text: JString<'local>,
) -> jstring {
    let text = opt_jstring(&mut env, &text);
    guarded_string(&mut env, move || match text {
        Some(t) => handlers::mask_log_text(&t),
        None => String::new(),
    })
}

/// `NativeBridge.nativeRedactConfig(String raw)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_nativeRedactConfig<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    raw: JString<'local>,
) -> jstring {
    let raw = opt_jstring(&mut env, &raw);
    guarded_string(&mut env, move || match raw {
        Some(r) => handlers::redact_config(&r),
        None => String::new(),
    })
}

/// `NativeBridge.nativeUpdateNoCacheUrl(String address, long nowMs)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_nativeUpdateNoCacheUrl<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    address: JString<'local>,
    now_ms: jlong,
) -> jstring {
    let address = opt_jstring(&mut env, &address);
    guarded_string(&mut env, move || match address {
        Some(a) => handlers::update_no_cache_url(&a, now_ms),
        None => String::new(),
    })
}

/// `NativeBridge.nativeUidLookupReply(String line, int sdk, boolean
/// peerIsOwner, long ownerUid)`: a null `line` is the `None` /
/// `"err empty request"` case.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_nativeUidLookupReply<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    line: JString<'local>,
    sdk: jint,
    peer_is_owner: jboolean,
    owner_uid: jlong,
) -> jstring {
    let line_opt = opt_jstring(&mut env, &line);
    guarded_string(&mut env, move || {
        handlers::uid_lookup_reply(line_opt.as_deref(), sdk, peer_is_owner != 0, owner_uid)
    })
}

/// `NativeBridge.nativeAttach(Context context, String envJson)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_nativeAttach<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    context: JObject<'local>,
    env_json: JString<'local>,
) -> jstring {
    let env_json = opt_jstring(&mut env, &env_json);
    if let Ok(vm) = env.get_java_vm() {
        let _ = VM.set(vm);
    }
    if !context.as_raw().is_null() {
        if let Ok(global) = env.new_global_ref(&context) {
            let mut slot = CONTEXT.lock().unwrap_or_else(|e| e.into_inner());
            *slot = Some(global);
        }
    }
    guarded_string(&mut env, move || {
        let parsed = AppEnv::from_json(env_json.as_deref());
        if !parsed.cache_dir.is_empty() {
            crate::android_host::set_shell_dir(&parsed.cache_dir);
        } else if !parsed.files_dir.is_empty() {
            crate::android_host::set_shell_dir(&parsed.files_dir);
        }
        {
            let mut cache = env_cache().lock().unwrap_or_else(|e| e.into_inner());
            *cache = parsed;
        }
        with_engine(|e, _ops| e.attach(env_json.as_deref()))
    })
}

// ------------------------------------------------------------------ MainActivity

/// `NativeBridge.activityOnCreate(boolean restored, String intentJson)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_activityOnCreate<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    restored: jboolean,
    intent_json: JString<'local>,
) -> jstring {
    let intent_json = opt_jstring(&mut env, &intent_json);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.activity_on_create(ops, restored != 0, intent_json.as_deref()))
    })
}

/// `NativeBridge.activityOnResume()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_activityOnResume<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.activity_on_resume(ops)))
}

/// `NativeBridge.activityOnPause()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_activityOnPause<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.activity_on_pause(ops)))
}

/// `NativeBridge.activityOnNewIntent(String intentJson)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_activityOnNewIntent<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    intent_json: JString<'local>,
) -> jstring {
    let intent_json = opt_jstring(&mut env, &intent_json);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.activity_on_new_intent(ops, intent_json.as_deref()))
    })
}

/// `NativeBridge.activityOnDestroy()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_activityOnDestroy<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || {
        with_engine(|e, ops| e.activity_on_destroy(ops))
    })
}

// ------------------------------------------------------------------ KsuBridge

/// Non-root `proxy_control start|restart|reload` through `ksuCall("exec", ...)`:
/// split around the service start/poll/reload so the engine lock is not held
/// while `MagicVpnService` calls back into JNI. Returns `None` for any other
/// method/command so the normal `ksu_call` path handles it.
fn try_exec_proxy_control(method: &str, args_json: Option<&str>) -> Option<String> {
    if method != "exec" {
        return None;
    }
    let args = match args_json {
        Some(t) if !t.trim().is_empty() => crate::remote_json::parse(t).ok()?,
        _ => return None,
    };
    if !args.is_object() {
        return None;
    }
    if !JniOps::new().env().non_root {
        return None;
    }
    let command = org_json::opt_str(&args, "command");
    let callback = org_json::opt_str(&args, "callback");
    if !crate::ksu_bridge::valid_callback(Some(&callback)) {
        return None;
    }
    let verb = crate::vpn_plan::match_proxy_control(Some(&command))?;
    match verb.as_str() {
        "start" | "restart" => {
            let phase1 =
                with_engine(|e, ops| e.exec_proxy_control_start_phase(ops, &callback, &verb));
            let p1 = crate::remote_json::parse(&phase1).unwrap_or(Value::Null);
            if p1.get("done").and_then(Value::as_bool).unwrap_or(false) {
                return Some(phase1);
            }
            let update = poll_vpn_update();
            let phase2 = with_engine(|e, ops| {
                e.exec_proxy_control_finish(ops, &callback, update.as_deref())
            });
            Some(merge_actions(&phase1, phase2))
        }
        "reload" => {
            let phase1 = with_engine(|e, ops| e.exec_proxy_reload_begin(ops, &callback));
            let p1 = crate::remote_json::parse(&phase1).unwrap_or(Value::Null);
            if p1.get("done").and_then(Value::as_bool).unwrap_or(false) {
                return Some(phase1);
            }
            let v = platform_call("vpn.reload", &json!({}));
            let ok = org_json::opt_bool(&v, "ok", false);
            let err = org_json::opt_string(&v, "error", "reload failed");
            let phase2 = with_engine(|e, ops| e.exec_proxy_reload_finish(ops, &callback, ok, &err));
            Some(merge_actions(&phase1, phase2))
        }
        _ => None,
    }
}

/// `NativeBridge.ksuCall(String method, String argsJson)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_ksuCall<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    method: JString<'local>,
    args_json: JString<'local>,
) -> jstring {
    let method = opt_jstring(&mut env, &method).unwrap_or_default();
    let args_json = opt_jstring(&mut env, &args_json);
    guarded_string(&mut env, move || {
        if let Some(plan) = try_exec_proxy_control(&method, args_json.as_deref()) {
            return plan;
        }
        with_engine(|e, ops| e.ksu_call(ops, &method, args_json.as_deref()))
    })
}

/// `NativeBridge.ksuExec(String command, String options, String callback)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_ksuExec<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    command: JString<'local>,
    options: JString<'local>,
    callback: JString<'local>,
) -> jstring {
    let command = opt_jstring(&mut env, &command);
    let options = opt_jstring(&mut env, &options);
    let callback = opt_jstring(&mut env, &callback);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| {
            e.ksu_exec(
                ops,
                command.as_deref(),
                options.as_deref(),
                callback.as_deref(),
            )
        })
    })
}

/// `NativeBridge.ksuListPackages(String type)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_ksuListPackages<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    ptype: JString<'local>,
) -> jstring {
    let ptype = opt_jstring(&mut env, &ptype);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.ksu_list_packages(ops, ptype.as_deref()))
    })
}

/// `NativeBridge.ksuGetPackagesInfo(String namesJson)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_ksuGetPackagesInfo<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    names_json: JString<'local>,
) -> jstring {
    let names_json = opt_jstring(&mut env, &names_json);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.ksu_get_packages_info(ops, names_json.as_deref()))
    })
}

/// `NativeBridge.ksuReadClipboard()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_ksuReadClipboard<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.ksu_read_clipboard(ops)))
}

/// `NativeBridge.ksuWriteClipboard(String text)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_ksuWriteClipboard<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    text: JString<'local>,
) -> jstring {
    let text = opt_jstring(&mut env, &text);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.ksu_write_clipboard(ops, text.as_deref()))
    })
}

/// `NativeBridge.ksuStorageDir(String which)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_ksuStorageDir<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    which: JString<'local>,
) -> jstring {
    let which = opt_jstring(&mut env, &which);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.ksu_storage_dir(ops, which.as_deref()))
    })
}

/// `NativeBridge.ksuSetMode(String mode)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_ksuSetMode<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    mode: JString<'local>,
) -> jstring {
    let mode = opt_jstring(&mut env, &mode);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.ksu_set_mode(ops, mode.as_deref()))
    })
}

// ------------------------------------------------------------------ MagicVpnService

/// `NativeBridge.vpnOnCreate()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_vpnOnCreate<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.vpn_on_create(ops)))
}

/// `NativeBridge.vpnOnStartCommand(String action, boolean intentPresent,
/// boolean tunPresent, boolean starting, boolean canAutoStart)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_vpnOnStartCommand<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    action: JString<'local>,
    intent_present: jboolean,
    tun_present: jboolean,
    starting: jboolean,
    can_auto_start: jboolean,
) -> jstring {
    let action = opt_jstring(&mut env, &action);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| {
            e.vpn_on_start_command(
                ops,
                action.as_deref(),
                intent_present != 0,
                tun_present != 0,
                starting != 0,
                can_auto_start != 0,
            )
        })
    })
}

/// `NativeBridge.vpnOnRevoke()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_vpnOnRevoke<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.vpn_on_revoke(ops)))
}

/// `NativeBridge.vpnOnDestroy()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_vpnOnDestroy<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.vpn_on_destroy(ops)))
}

/// `NativeBridge.vpnSetServiceState(boolean present, String state, String detail)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_vpnSetServiceState<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    present: jboolean,
    state: JString<'local>,
    detail: JString<'local>,
) -> jstring {
    let state = opt_jstring(&mut env, &state);
    let detail = opt_jstring(&mut env, &detail);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| {
            e.vpn_set_service_state(ops, present != 0, state.as_deref(), detail.as_deref())
        })
    })
}

/// `NativeBridge.vpnBuildTunPlan(String settingsJson, boolean routed,
/// int sdk, String packageName, String excludedAppsJson)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_vpnBuildTunPlan<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    settings_json: JString<'local>,
    routed: jboolean,
    sdk: jint,
    package_name: JString<'local>,
    excluded_apps_json: JString<'local>,
) -> jstring {
    let settings_json = opt_jstring(&mut env, &settings_json);
    let package_name = opt_jstring(&mut env, &package_name).unwrap_or_default();
    let excluded_apps_json = opt_jstring(&mut env, &excluded_apps_json);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| {
            e.vpn_build_tun_plan(
                ops,
                settings_json.as_deref(),
                routed != 0,
                sdk,
                &package_name,
                excluded_apps_json.as_deref(),
            )
        })
    })
}

/// Merges the `actions` of `prefix` in front of `final_plan`'s actions.
fn merge_actions(prefix: &str, final_plan: String) -> String {
    let Ok(mut p2) = crate::remote_json::parse(&final_plan) else {
        return final_plan;
    };
    let Ok(p1) = crate::remote_json::parse(prefix) else {
        return final_plan;
    };
    let a1 = p1
        .get("actions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(obj) = p2.as_object_mut() {
        let mut merged = a1;
        if let Some(a2) = obj.get("actions").and_then(Value::as_array) {
            merged.extend(a2.iter().cloned());
        }
        obj.insert("actions".into(), Value::Array(merged));
        return org_json::to_string(&p2);
    }
    final_plan
}

/// Polls `NativeBridge.platform("vpn.poll_update")` outside the engine lock
/// (up to 300 x 100 ms) until the service reports running/failed/stopped.
fn poll_vpn_update() -> Option<String> {
    for _ in 0..300 {
        let v = platform_call("vpn.poll_update", &serde_json::json!({}));
        match v.get("state").and_then(Value::as_str) {
            Some("running") | Some("failed") | Some("stopped") => {
                return Some(org_json::to_string(&v));
            }
            _ => {}
        }
    }
    None
}

/// `NativeBridge.vpnProxyControl(String verb)`.
///
/// `start` and `restart` are split into three steps so the engine mutex is
/// not held while `MagicVpnService` starts on the main thread: phase 1
/// validates/starts the service under the lock, the poll loop runs without
/// it (Java `vpn.poll_update` sleeps 100 ms per call), and phase 2 applies
/// the outcome under the lock again.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_vpnProxyControl<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    verb: JString<'local>,
) -> jstring {
    let verb = opt_jstring(&mut env, &verb).unwrap_or_default();
    guarded_string(&mut env, move || {
        if verb == "reload" {
            // `MagicVpnService.reloadNow` calls NativeBridge.vpnPrepareXray,
            // so the engine lock must not be held around the platform call.
            let phase1 = with_engine(|e, ops| e.vpn_reload_begin(ops));
            let p1 = crate::remote_json::parse(&phase1).unwrap_or(Value::Null);
            if p1.get("done").and_then(Value::as_bool).unwrap_or(false) {
                return phase1;
            }
            let v = platform_call("vpn.reload", &json!({}));
            let ok = org_json::opt_bool(&v, "ok", false);
            let err = org_json::opt_string(&v, "error", "reload failed");
            return with_engine(|e, ops| e.vpn_reload_finish(ops, ok, &err));
        }
        if verb != "start" && verb != "restart" {
            return with_engine(|e, ops| e.vpn_proxy_control(ops, &verb));
        }
        let stop_plan = if verb == "restart" {
            Some(with_engine(|e, ops| e.vpn_proxy_control(ops, "stop")))
        } else {
            None
        };
        let phase1 = with_engine(|e, ops| e.vpn_start_begin(ops));
        let p1 = crate::remote_json::parse(&phase1).unwrap_or(Value::Null);
        if p1.get("done").and_then(Value::as_bool).unwrap_or(false) {
            let done = match stop_plan {
                Some(sp) => merge_actions(&sp, phase1),
                None => phase1,
            };
            return done;
        }
        let update = poll_vpn_update();
        let phase2 = with_engine(|e, ops| e.vpn_start_finish(ops, update.as_deref()));
        let mut plan = phase2;
        if let Some(sp) = stop_plan {
            plan = merge_actions(&sp, plan);
        }
        plan = merge_actions(&phase1, plan);
        plan
    })
}

/// `NativeBridge.vpnOnNetworkKind(int kind)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_vpnOnNetworkKind<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    kind: jint,
) -> jstring {
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.vpn_on_network_kind(ops, kind))
    })
}

/// `NativeBridge.vpnApplyNetwork()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_vpnApplyNetwork<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.vpn_apply_network(ops)))
}

/// `NativeBridge.vpnPrepareBringUp()`: computes the non-root bring-up plan
/// (tun plan with excluded apps, runtime config written to
/// `config.nonroot.json`, helper vpnrun argv/env/sockets).
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_vpnPrepareBringUp<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || {
        with_engine(|e, ops| e.vpn_prepare_bring_up(ops))
    })
}

/// `NativeBridge.vpnPrepareXray()`: regenerates `config.nonroot.json` and
/// returns the xray start plan (reload, also on an unselected network).
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_vpnPrepareXray<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.vpn_prepare_xray(ops)))
}

/// `NativeBridge.vpnPrepareResume()`: full bring-up plan (routed tun,
/// refreshed DNS config/runtime config, xray start plan) for returning to the
/// selected network (log kept).
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_vpnPrepareResume<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.vpn_prepare_resume(ops)))
}

/// `NativeBridge.vpnSuspendPlan()`: route-less tun plan plus refreshed
/// config and xray start plan for the "Apply proxy on" standby state (xray
/// keeps running on the unselected network).
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_vpnSuspendPlan<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.vpn_suspend_plan(ops)))
}

/// `NativeBridge.vpnEngineExited(int code)`: the xray process exited on its
/// own (VpnController.setFailed + shutdown).
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_vpnEngineExited<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    code: jint,
) -> jstring {
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.vpn_engine_exited(ops, code))
    })
}

/// `NativeBridge.notifContent(boolean standby, String speed, String totals,
/// boolean meterRunning)`: ProxyNotifier content JSON computed in Rust.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_notifContent<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    standby: jboolean,
    speed: JString<'local>,
    totals: JString<'local>,
    meter_running: jboolean,
) -> jstring {
    let speed = opt_jstring(&mut env, &speed);
    let totals = opt_jstring(&mut env, &totals);
    guarded_string(&mut env, move || {
        // No engine lock: platform callbacks (e.g. notif.updateVpnNode) may
        // already run inside an engine handler.
        let mut ops = JniOps::new();
        crate::android_jni::notif_content_with_ops(
            &mut ops,
            standby != 0,
            speed.as_deref(),
            totals.as_deref(),
            meter_running != 0,
        )
    })
}

/// `NativeBridge.uidLookupReplyFull(String line, int sdk, boolean
/// peerIsOwner)`: UidLookupServer.lookup through ConnectivityManager
/// (`net.connection_owner_uid` platform op) and the Rust protocol module.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_uidLookupReplyFull<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    line: JString<'local>,
    sdk: jint,
    peer_is_owner: jboolean,
) -> jstring {
    let line = opt_jstring(&mut env, &line);
    guarded_string(&mut env, move || {
        if peer_is_owner == 0 {
            return "err forbidden".to_string();
        }
        crate::uid_lookup::handle_request_with(line.as_deref(), sdk, 0, 0, |req| {
            let v = platform_call(
                "net.connection_owner_uid",
                &json!({
                    "proto": req.proto,
                    "localIp": req.local_ip,
                    "localPort": req.local_port,
                    "remoteIp": req.remote_ip,
                    "remotePort": req.remote_port,
                }),
            );
            if let Some(uid) = v.get("uid").and_then(Value::as_i64) {
                Ok(uid)
            } else {
                Err(org_json::opt_string(&v, "error", "RuntimeException"))
            }
        })
    })
}

/// `NativeBridge.systemDnsServeLine(String line)`: one request line of
/// `SystemDnsServer.serveStream` handled by the Rust `system_dns` module over
/// the `net.dns_servers` platform op. Returns
/// `{"action":"blank"|"quit"|"reply","text":...}`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_systemDnsServeLine<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    line: JString<'local>,
) -> jstring {
    let line = opt_jstring(&mut env, &line).unwrap_or_default();
    guarded_string(&mut env, move || {
        let outcome = crate::system_dns::serve_line(&line, &mut || {
            let v = platform_call("net.dns_servers", &json!({}));
            let arr = match v {
                Value::Array(a) => a,
                Value::String(s) => match crate::remote_json::parse(&s) {
                    Ok(Value::Array(a)) => a,
                    _ => Vec::new(),
                },
                _ => Vec::new(),
            };
            Ok(arr
                .iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect())
        });
        match outcome {
            crate::system_dns::LineOutcome::Blank => r#"{"action":"blank"}"#.to_string(),
            crate::system_dns::LineOutcome::Quit => r#"{"action":"quit"}"#.to_string(),
            crate::system_dns::LineOutcome::Reply(text) => {
                org_json::to_string(&json!({"action": "reply", "text": text}))
            }
        }
    })
}

/// Parses a platform op result (`net.dns_servers`, `net.gateways`, ...) into a
/// string list; accepts a JSON array or a JSON-quoted array string.
fn platform_string_array(op: &str) -> Vec<String> {
    let v = platform_call(op, &json!({}));
    let arr = match v {
        Value::Array(a) => a,
        Value::String(s) => match crate::remote_json::parse(&s) {
            Ok(Value::Array(a)) => a,
            _ => Vec::new(),
        },
        _ => Vec::new(),
    };
    arr.into_iter()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect()
}

/// Runs the helper binary (`xhuskydg_helper dnsjson <domain> <server>`) and
/// returns its stdout, killing it after `timeout_ms`.
fn run_helper_capture(helper: &std::path::Path, args: &[&str], timeout_ms: u64) -> Option<String> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;
    let mut child = Command::new(helper)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    match rx.recv_timeout(Duration::from_millis(timeout_ms)) {
        Ok(buf) => {
            let _ = child.wait();
            Some(String::from_utf8_lossy(&buf).into_owned())
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            None
        }
    }
}

/// `dns_refresh::DnsEnv` for the `DnsRefreshMain` app_process helper: network
/// data through the `net.dns_servers` / `net.gateways` platform ops (system
/// Context attached by `AppProcess.boot`) and `dnsjson` through the helper.
struct AppProcessDnsEnv {
    helper: std::path::PathBuf,
}

impl crate::dns_refresh::DnsEnv for AppProcessDnsEnv {
    fn system_dns_servers(&self) -> Vec<String> {
        platform_string_array("net.dns_servers")
    }

    fn gateway_addresses(&self) -> Vec<String> {
        platform_string_array("net.gateways")
    }

    fn helper_available(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(&self.helper)
                .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
                .unwrap_or(false)
        }
        #[cfg(not(unix))]
        {
            self.helper.is_file()
        }
    }

    fn lookup(&self, domain: &str, server: &str) -> Vec<String> {
        match run_helper_capture(
            &self.helper,
            &["dnsjson", domain, server],
            crate::dns_refresh::ONE_QUERY_TIMEOUT_MS,
        ) {
            Some(text) => crate::dns_refresh::parse_dnsjson(&text),
            None => Vec::new(),
        }
    }
}

/// `NativeBridge.dnsRefreshMain(String configPath, String helperPath)`: runs
/// `DnsRefresh.refresh(ctx, cfgFile, helper)` through `dns_refresh::refresh_file`.
/// Returns `{"ok":true,"text":"changed|unchanged|skipped: ..."}` or
/// `{"ok":false,"error":"..."}`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_dnsRefreshMain<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    config_path: JString<'local>,
    helper_path: JString<'local>,
) -> jstring {
    let config_path = opt_jstring(&mut env, &config_path).unwrap_or_default();
    let helper_path = opt_jstring(&mut env, &helper_path).unwrap_or_default();
    guarded_string(&mut env, move || {
        let dns_env = AppProcessDnsEnv {
            helper: std::path::PathBuf::from(&helper_path),
        };
        match crate::dns_refresh::refresh_file(std::path::Path::new(&config_path), &dns_env) {
            Ok(text) => org_json::to_string(&json!({"ok": true, "text": text})),
            Err(e) => org_json::to_string(&json!({"ok": false, "error": e.to_string()})),
        }
    })
}

/// `NativeBridge.usersMainReport(String usersJson, String appsJson)`: builds
/// the `UsersMain` JSON line from the user/app records collected by the shim.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_usersMainReport<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    users_json: JString<'local>,
    apps_json: JString<'local>,
) -> jstring {
    let users_json = opt_jstring(&mut env, &users_json).unwrap_or_default();
    let apps_json = opt_jstring(&mut env, &apps_json).unwrap_or_default();
    guarded_string(&mut env, move || {
        crate::users_main::report_from_json(&users_json, &apps_json)
            .unwrap_or_else(|| crate::users_main::error_line(&["bad users data".to_string()]))
    })
}

/// `NativeBridge.logsBuildZip(String filesJson)`: full `LogExporter.build`
/// collection/redaction and ZIP creation. Returns `{ok:true,path}` or
/// `{ok:false,error}`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_logsBuildZip<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    files_json: JString<'local>,
) -> jstring {
    let files_json = opt_jstring(&mut env, &files_json);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.logs_build_zip(ops, files_json.as_deref()))
    })
}

// ------------------------------------------------------------------ CoreTileService

/// `NativeBridge.tileRefresh()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_tileRefresh<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.tile_refresh(ops)))
}

/// `NativeBridge.tileClick(int tileState)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_tileClick<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    tile_state: jint,
) -> jstring {
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.tile_click(ops, tile_state))
    })
}

// ------------------------------------------------------------------ External API

/// `NativeBridge.externalProviderCall(String method, String arg,
/// String extrasJson, String callerPackage)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_externalProviderCall<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    method: JString<'local>,
    arg: JString<'local>,
    extras_json: JString<'local>,
    caller_package: JString<'local>,
) -> jstring {
    let method = opt_jstring(&mut env, &method);
    let arg = opt_jstring(&mut env, &arg);
    let extras_json = opt_jstring(&mut env, &extras_json);
    let caller_package = opt_jstring(&mut env, &caller_package);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| {
            e.external_provider_call(
                ops,
                method.as_deref(),
                arg.as_deref(),
                extras_json.as_deref(),
                caller_package.as_deref(),
            )
        })
    })
}

/// `NativeBridge.externalProviderQuery(String path)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_externalProviderQuery<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    path: JString<'local>,
) -> jstring {
    let path = opt_jstring(&mut env, &path);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.external_provider_query(ops, path.as_deref()))
    })
}

/// `NativeBridge.externalControlOnReceive(String action, String intentJson,
/// String sentFromPackage, boolean ordered)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_externalControlOnReceive<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    action: JString<'local>,
    intent_json: JString<'local>,
    sent_from_package: JString<'local>,
    ordered: jboolean,
) -> jstring {
    let action = opt_jstring(&mut env, &action);
    let intent_json = opt_jstring(&mut env, &intent_json);
    let sent_from_package = opt_jstring(&mut env, &sent_from_package);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| {
            e.external_control_on_receive(
                ops,
                action.as_deref(),
                intent_json.as_deref(),
                sent_from_package.as_deref(),
                ordered != 0,
            )
        })
    })
}

/// `NativeBridge.externalHeadlessOnStart()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_externalHeadlessOnStart<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || {
        with_engine(|e, ops| e.external_headless_on_start(ops))
    })
}

/// `NativeBridge.externalHeadlessOnDestroy()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_externalHeadlessOnDestroy<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || {
        with_engine(|e, ops| e.external_headless_on_destroy(ops))
    })
}

/// `NativeBridge.externalPromptOnCreate(String intentJson, String callerPackage)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_externalPromptOnCreate<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    intent_json: JString<'local>,
    caller_package: JString<'local>,
) -> jstring {
    let intent_json = opt_jstring(&mut env, &intent_json);
    let caller_package = opt_jstring(&mut env, &caller_package);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| {
            e.external_prompt_on_create(ops, intent_json.as_deref(), caller_package.as_deref())
        })
    })
}

/// `NativeBridge.externalNodeAccessOnCreate(String intentJson, String callerPackage)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_externalNodeAccessOnCreate<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    intent_json: JString<'local>,
    caller_package: JString<'local>,
) -> jstring {
    let intent_json = opt_jstring(&mut env, &intent_json);
    let caller_package = opt_jstring(&mut env, &caller_package);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| {
            e.external_node_access_on_create(ops, intent_json.as_deref(), caller_package.as_deref())
        })
    })
}

/// `NativeBridge.externalPromptOnAction(String action, String requestJson)`:
/// prompt buttons (`allow` / `trust` / `deny` / `cancel`).
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_externalPromptOnAction<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    action: JString<'local>,
    request_json: JString<'local>,
) -> jstring {
    let action = opt_jstring(&mut env, &action);
    let request_json = opt_jstring(&mut env, &request_json);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| {
            e.external_prompt_on_action(ops, action.as_deref(), request_json.as_deref())
        })
    })
}

/// `NativeBridge.externalNodeAccessOnAction(String action, boolean always,
/// String level, String callerPackage)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_externalNodeAccessOnAction<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    action: JString<'local>,
    always: jboolean,
    level: JString<'local>,
    caller_package: JString<'local>,
) -> jstring {
    let action = opt_jstring(&mut env, &action);
    let level = opt_jstring(&mut env, &level);
    let caller_package = opt_jstring(&mut env, &caller_package);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| {
            e.external_node_access_on_action(
                ops,
                action.as_deref(),
                always != 0,
                level.as_deref(),
                caller_package.as_deref(),
            )
        })
    })
}

/// `NativeBridge.providerBrowserOnCreate(String intentJson)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_providerBrowserOnCreate<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    intent_json: JString<'local>,
) -> jstring {
    let intent_json = opt_jstring(&mut env, &intent_json);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.provider_browser_on_create(ops, intent_json.as_deref()))
    })
}

// ------------------------------------------------------------------ RemoteWebService

/// `NativeBridge.remoteWebOnStart()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_remoteWebOnStart<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || {
        with_engine(|e, ops| e.remote_web_on_start(ops))
    })
}

/// `NativeBridge.remoteWebOnDestroy()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_remoteWebOnDestroy<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || {
        with_engine(|e, ops| e.remote_web_on_destroy(ops))
    })
}

/// `NativeBridge.remoteWebMainRun(String moddir, String datadir, String
/// rundir)`: root-mode `app_process` entry point (`RemoteWebMain.main`),
/// blocks until the config file changes (0) or fails (3/4).
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_remoteWebMainRun<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    moddir: JString<'local>,
    datadir: JString<'local>,
    rundir: JString<'local>,
) -> jint {
    let moddir = opt_jstring(&mut env, &moddir).unwrap_or_default();
    let datadir = opt_jstring(&mut env, &datadir).unwrap_or_default();
    let rundir = opt_jstring(&mut env, &rundir).unwrap_or_default();
    guarded_i32(4, move || {
        crate::remote_runtime::run_root_main(&moddir, &datadir, &rundir)
    })
}

// ------------------------------------------------------------------ UpdateJobService

/// `NativeBridge.updateJobOnStart()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_updateJobOnStart<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || {
        with_engine(|e, ops| e.update_job_on_start(ops))
    })
}

/// `NativeBridge.updateJobRun()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_updateJobRun<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.update_job_run(ops)))
}

/// `NativeBridge.updateJobOnStop()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_updateJobOnStop<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.update_job_on_stop(ops)))
}

// ------------------------------------------------------------------ SubUpdateJobService

/// `NativeBridge.subUpdateJobOnStart()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_subUpdateJobOnStart<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || {
        with_engine(|e, ops| e.subupdate_job_on_start(ops))
    })
}

/// `NativeBridge.subUpdateJobRun()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_subUpdateJobRun<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.subupdate_job_run(ops)))
}

/// `NativeBridge.subUpdateJobOnStop()` (sets the stop flag without taking
/// the engine lock so a running download loop sees it).
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_subUpdateJobOnStop<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, crate::android_jni::sub_update_job_on_stop)
}

/// `NativeBridge.apkInstallRun()`: worker of the in-app APK update
/// (`ApkInstaller.start`): download, verify, `PackageInstaller` session.
/// Progress events go to `NativeBridge.apkEventPost`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_apkInstallRun<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || {
        let mut ops = JniOps::new();
        crate::update_runtime::install_update_platform(&mut ops, &mut |event| emit_apk_event(event))
    })
}

/// `NativeBridge.apkInstallCancel()`: `ApkInstaller.cancel`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_apkInstallCancel<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    crate::update_runtime::cancel_install();
    to_jstring(&mut env, r#"{"ok":true}"#)
}

// ------------------------------------------------------------------ HotspotService

/// `NativeBridge.hotspotContractVersion()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_hotspotContractVersion<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jint {
    guarded_i32(-1, || {
        let mut guard = ENGINE.lock().unwrap_or_else(|e| e.into_inner());
        let engine = guard.get_or_insert_with(Engine::new);
        engine.hotspot_contract_version()
    })
}

/// `NativeBridge.hotspotCheckCompatibility()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_hotspotCheckCompatibility<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || {
        with_engine(|e, ops| e.hotspot_check_compatibility(ops))
    })
}

/// `NativeBridge.hotspotPrepare(String options)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_hotspotPrepare<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    options: JString<'local>,
) -> jstring {
    let options = opt_jstring(&mut env, &options);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.hotspot_prepare(ops, options.as_deref()))
    })
}

/// `NativeBridge.hotspotActivate()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_hotspotActivate<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.hotspot_activate(ops)))
}

/// `NativeBridge.hotspotStop()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_hotspotStop<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.hotspot_stop(ops)))
}

/// `NativeBridge.hotspotGetStatus()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_hotspotGetStatus<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.hotspot_get_status(ops)))
}

/// `NativeBridge.hotspotDestroy()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_hotspotDestroy<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_string(&mut env, || with_engine(|e, ops| e.hotspot_destroy(ops)))
}

/// `NativeBridge.hotspotStartRun(String options, String callback)`:
/// `ksu.hotspotStart` worker (off the WebView JavaBridge thread).
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_hotspotStartRun<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    options: JString<'local>,
    callback: JString<'local>,
) -> jstring {
    let options = opt_jstring(&mut env, &options);
    let callback = opt_jstring(&mut env, &callback);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.hotspot_bridge_start(ops, options.as_deref(), callback.as_deref()))
    })
}

/// `NativeBridge.hotspotStopRun(String callback)`: `ksu.hotspotStop` worker.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_hotspotStopRun<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    callback: JString<'local>,
) -> jstring {
    let callback = opt_jstring(&mut env, &callback);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.hotspot_bridge_stop(ops, callback.as_deref()))
    })
}

// ------------------------------------------------------------------ ADB pairing

/// `NativeBridge.adbPairingOnStart(String action, String code)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_adbPairingOnStart<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    action: JString<'local>,
    code: JString<'local>,
) -> jstring {
    let action = opt_jstring(&mut env, &action);
    let code = opt_jstring(&mut env, &code);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.adb_pairing_on_start(ops, action.as_deref(), code.as_deref()))
    })
}

/// `NativeBridge.adbPairReplyOnReceive(int port, String code)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_adbPairReplyOnReceive<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    port: jint,
    code: JString<'local>,
) -> jstring {
    let code = opt_jstring(&mut env, &code);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.adb_pair_reply_on_receive(ops, port, code.as_deref()))
    })
}

/// `NativeBridge.adbPairActivityOnCreate(String intentJson)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_adbPairActivityOnCreate<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    intent_json: JString<'local>,
) -> jstring {
    let intent_json = opt_jstring(&mut env, &intent_json);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.adb_pair_activity_on_create(ops, intent_json.as_deref()))
    })
}

// ------------------------------------------------------------------ receivers

/// `NativeBridge.stopProxyOnReceive(String action)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_stopProxyOnReceive<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    action: JString<'local>,
) -> jstring {
    let action = opt_jstring(&mut env, &action);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.stop_proxy_on_receive(ops, action.as_deref()))
    })
}

/// `NativeBridge.apkInstallOnReceive(String action, int status, String
/// message, boolean hasConfirm)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_apkInstallOnReceive<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    action: JString<'local>,
    status: jint,
    message: JString<'local>,
    has_confirm: jboolean,
) -> jstring {
    let action = opt_jstring(&mut env, &action);
    let message = opt_jstring(&mut env, &message);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| {
            e.apk_install_on_receive(
                ops,
                action.as_deref(),
                status,
                message.as_deref(),
                has_confirm != 0,
            )
        })
    })
}

/// `NativeBridge.hotspotBinderOnReceive(String intentJson)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_hotspotBinderOnReceive<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    intent_json: JString<'local>,
) -> jstring {
    let intent_json = opt_jstring(&mut env, &intent_json);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.hotspot_binder_on_receive(ops, intent_json.as_deref()))
    })
}

/// `NativeBridge.hotspotBinderOnCall(String method, String arg)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_hotspotBinderOnCall<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    method: JString<'local>,
    arg: JString<'local>,
) -> jstring {
    let method = opt_jstring(&mut env, &method);
    let arg = opt_jstring(&mut env, &arg);
    guarded_string(&mut env, move || {
        with_engine(|e, ops| e.hotspot_binder_on_call(ops, method.as_deref(), arg.as_deref()))
    })
}
