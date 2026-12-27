//! Android JNI boundary and component handler engine (ADR-007, U10â€“U15).
//!
//! ADR-007 keeps only framework entry points (`Activity`, `Service`,
//! `VpnService`, `TileService`, `ContentProvider`, receivers, `JobService`) as
//! generated, logic-free Java shim code. Everything else crosses the boundary
//! through JNI functions exported by this crate for the Android target:
//!
//! * [`Engine`] holds the Rust-side logic for every component. Each handler
//!   method takes a [`PlatformOps`] implementation, runs the ported pure
//!   modules / host adapters ([`crate::android_host`]) and returns a JSON
//!   *plan*: `{"ok":true, ..., "actions":[{"op":...}, ...]}`. The generated
//!   Java shim executes the actions with framework calls and forwards the
//!   result to the framework.
//! * On Android, `crate::jni_bridge` exports the
//!   `Java_com_huskydg_magicv2ray_NativeBridge_*` symbols, guards every call
//!   with `catch_unwind`, and uses `JniOps` as [`PlatformOps`] (Java
//!   `NativeBridge.platform` callbacks + `NativeBridge.runActions`).
//! * On other targets, [`stub`] exposes the same entry points as plain Rust
//!   functions over a global [`Engine`] with [`StubOps`], so host tests
//!   exercise the same dispatch path without a JVM. Tests also drive
//!   [`Engine`] directly with a fake [`PlatformOps`].
//!
//! The generated Java shim (`rust/android/shim/java`) declares the matching
//! `NativeBridge` methods; the `xtask` test `native_bridge_matches_jni_exports`
//! cross-checks the declarations against the exported symbols.

use crate::android_host::{
    apk_receiver_event, external_api_info, intent_from_json, AndroidBridgeHost, AndroidHotspotHost,
    AndroidSessionHost, AndroidVpnHost, AppEnv, HostState, PlatformOps, ROOT_MODDIR, ROOT_STUB_DIR,
};
use crate::external_app_log;
use crate::external_nodes;
use crate::external_session::{self, SessionHost};
use crate::ksu_bridge;
use crate::nonroot_env;
use crate::org_json;
use crate::proxy_notifier;
use crate::remote_config::RemoteConfig;
use crate::remote_runtime;
use crate::shizuku_hotspot::{self, HotspotStartHost};
use crate::update_check;
use crate::update_runtime;
use crate::vpn_plan::{self, ApplyAction, NetChange, ServiceUpdate, VpnResult, VpnState};
use crate::vpn_runtime;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

/// `SubUpdateJobService.running` / `stopped` (non-root hourly subscription auto-update).
static SUBUPDATE_RUNNING: AtomicBool = AtomicBool::new(false);
static SUBUPDATE_STOPPED: AtomicBool = AtomicBool::new(false);

/// `SubUpdateJobService.onStopJob`: sets the stop flag without taking the
/// engine lock so the worker notices it while [`Engine::subupdate_job_run`]
/// is still downloading.
pub fn sub_update_job_on_stop() -> String {
    SUBUPDATE_STOPPED.store(true, Ordering::SeqCst);
    r#"{"ok":true,"retry":false,"actions":[]}"#.to_string()
}

/// `SubUpdateJobService.fetch`: direct download, then through xray's loopback
/// SOCKS5 inbound when the VPN is running.
fn sub_update_request(ops: &mut dyn PlatformOps, url: &str, socks: &str) -> Option<String> {
    let options = json!({
        "url": url,
        "schemes": "http,https",
        "socks": socks,
        "timeoutMs": 40_000,
        "maxBytes": 16 << 20,
        "headers": {"User-Agent": "v2rayNG/2.2.3"},
    });
    let raw = ops.call(
        "http.request",
        &json!({"options": org_json::to_string(&options)}),
    );
    let reply = match raw {
        Value::String(s) => crate::remote_json::parse(&s).unwrap_or(Value::Null),
        other => other,
    };
    let code = org_json::opt_int(&reply, "code", 1);
    let body = org_json::opt_string(&reply, "body", "");
    if code == 0 && !body.is_empty() {
        Some(body)
    } else {
        None
    }
}

/// Pure handlers behind the representative JNI entry points.
pub mod handlers {
    use crate::log_export;
    use crate::uid_lookup;
    use crate::update_check;
    use serde_json::json;

    /// Protocol version of the JNI handler set (bump on breaking changes).
    pub const BRIDGE_VERSION: i64 = 2;

    /// Modules ported and reachable through this crate (informational for the
    /// shim / diagnostics).
    pub const PORTED_MODULES: [&str; 38] = [
        "remote_auth",
        "remote_config",
        "remote_json",
        "remote_net",
        "remote_engine",
        "remote_api",
        "remote_http",
        "remote_settings",
        "dns_refresh",
        "log_export",
        "update_check",
        "get_real_interface",
        "net_info",
        "latency_probe",
        "external_nodes",
        "external_session",
        "ksu_bridge",
        "http_bridge",
        "vpn_plan",
        "nonroot_env",
        "traffic_meter",
        "module_installer",
        "always_on",
        "oom_guard",
        "adb_cert",
        "adb_ports",
        "shizuku_hotspot",
        "apk_installer",
        "system_dns",
        "remote_packages",
        "users_main",
        "external_app_log",
        "app_prefs",
        "geo_assets",
        "local_proxy",
        "shell_quote",
        "org_json",
        "android_host",
    ];

    /// `NativeBridge.nativeBridgeInfo`: `{"ok":true,"bridge":2,"library":"mv2r_android",...}`.
    pub fn bridge_info() -> String {
        let v = json!({
            "ok": true,
            "bridge": BRIDGE_VERSION,
            "library": "mv2r_android",
            "modules": PORTED_MODULES.as_slice(),
        });
        crate::org_json::to_string(&v)
    }

    /// `nativeMaskLogText`: UUID masking applied to exported log text
    /// (`LogExporter.mask`).
    pub fn mask_log_text(text: &str) -> String {
        log_export::mask(text)
    }

    /// `nativeRedactConfig`: `LogExporter.configJson` redaction/shortening.
    pub fn redact_config(raw: &str) -> String {
        log_export::mask_config_json(raw)
    }

    /// `nativeUpdateNoCacheUrl`: `UpdateChecker.noCacheUrl`.
    pub fn update_no_cache_url(address: &str, now_ms: i64) -> String {
        update_check::no_cache_url(address, now_ms)
    }

    /// `nativeUidLookupReply`: `UidLookupServer.replyLine` (peer check and
    /// protocol validation, no socket involved). `line == None` stands for a
    /// null Java string / EOF.
    pub fn uid_lookup_reply(
        line: Option<&str>,
        sdk_int: i32,
        peer_is_owner: bool,
        owner_uid: i64,
    ) -> String {
        uid_lookup::reply_line(line, sdk_int, peer_is_owner, owner_uid)
    }
}

// ------------------------------------------------------------------ helpers

fn parse_json_opt(text: Option<&str>) -> Value {
    match text {
        Some(t) if !t.trim().is_empty() => crate::remote_json::parse(t).unwrap_or(Value::Null),
        _ => Value::Null,
    }
}

/// Encodes the handler result plus the actions queued on `ops`.
fn plan_with(fields: Map<String, Value>, ops: &mut dyn PlatformOps) -> String {
    let mut o = Map::new();
    o.insert("ok".into(), Value::Bool(true));
    for (k, v) in fields {
        o.insert(k, v);
    }
    o.insert("actions".into(), Value::Array(ops.take_actions()));
    org_json::to_string(&Value::Object(o))
}

fn plan(ops: &mut dyn PlatformOps, fields: Value) -> String {
    let m = match fields {
        Value::Object(m) => m,
        other => {
            let mut m = Map::new();
            m.insert("result".into(), other);
            m
        }
    };
    plan_with(m, ops)
}

fn error_plan(error: &str, ops: &mut dyn PlatformOps) -> String {
    let mut o = Map::new();
    o.insert("ok".into(), Value::Bool(false));
    o.insert("error".into(), Value::String(error.to_string()));
    o.insert("actions".into(), Value::Array(ops.take_actions()));
    org_json::to_string(&Value::Object(o))
}

fn link_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(ksu_bridge::OPEN_URL_RE).expect("valid url regex"))
}

/// `MainActivity.linkUrl`: an http(s) subscription URL from a
/// `v2rayng://` / `magicv2ray://` VIEW intent.
pub fn link_url(intent: &Value) -> Option<String> {
    if intent.get("action").and_then(Value::as_str) != Some(external_session::INTENT_ACTION_VIEW) {
        return None;
    }
    let data = intent.get("data").and_then(Value::as_str)?;
    let scheme = external_session::uri_scheme(data)?;
    if scheme != "v2rayng" && scheme != "magicv2ray" {
        return None;
    }
    let url = external_nodes::query_param(data, "url")?;
    let url = external_nodes::java_trim(&url).to_string();
    if link_re().is_match(&url) {
        Some(url)
    } else {
        None
    }
}

/// `MainActivity.providerAdd`: `magicv2ray://add-provider?url=..&remark=..`
/// (and the common misspelling `add-privider`) as `{"url","remark"}` JSON.
pub fn provider_add(intent: &Value) -> Option<String> {
    if intent.get("action").and_then(Value::as_str) != Some(external_session::INTENT_ACTION_VIEW) {
        return None;
    }
    let data = intent.get("data").and_then(Value::as_str)?;
    if external_session::uri_scheme(data) != Some("magicv2ray") {
        return None;
    }
    let host = external_nodes::uri_host(data)?;
    if host != "add-provider" && host != "add-privider" {
        return None;
    }
    let url = external_nodes::query_param(data, "url")?;
    let url = external_nodes::java_trim(&url).to_string();
    if url.is_empty() || url.encode_utf16().count() > 2048 {
        return None;
    }
    let remark = external_nodes::query_param(data, "remark")
        .or_else(|| external_nodes::query_param(data, "name"))
        .unwrap_or_default();
    let remark = external_nodes::java_trim(&remark).to_string();
    Some(org_json::to_string(&json!({"url": url, "remark": remark})))
}

/// Whether `intent` is an external-control intent (connect/disconnect deep
/// link or the CONNECT/DISCONNECT actions).
pub fn is_external_intent(intent: &Value) -> bool {
    let action = intent.get("action").and_then(Value::as_str).unwrap_or("");
    if action == external_session::ACTION_CONNECT || action == external_session::ACTION_DISCONNECT {
        return true;
    }
    if action == external_session::INTENT_ACTION_VIEW {
        if let Some(data) = intent.get("data").and_then(Value::as_str) {
            if external_session::uri_scheme(data) == Some("magicv2ray") {
                if let Some(host) = external_nodes::uri_host(data) {
                    if host == "connect" || host == "disconnect" {
                        return true;
                    }
                }
            }
        }
    }
    false
}

const FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY: i64 = 0x0010_0000;

fn launched_from_history(intent: &Value) -> bool {
    org_json::opt_long(intent, "flags", 0) & FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0
}

fn string_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        Some(Value::String(s)) => {
            let parsed = crate::remote_json::parse(s).unwrap_or(Value::Null);
            string_list(Some(&parsed))
        }
        _ => Vec::new(),
    }
}

/// `android.content.pm.PackageInstaller` status constants used by
/// `ApkInstallReceiver`.
pub const STATUS_PENDING_USER_ACTION: i32 = -1;
pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_FAILURE_ABORTED: i32 = -3;

fn json_opt(text: Option<&str>) -> Value {
    parse_json_opt(text)
}

fn opt_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn typed_string(s: impl Into<String>) -> Value {
    json!({"t": "s", "v": s.into()})
}
fn typed_int(i: i32) -> Value {
    json!({"t": "i", "v": i})
}
fn typed_long(l: i64) -> Value {
    json!({"t": "l", "v": l})
}
fn typed_bool(b: bool) -> Value {
    json!({"t": "z", "v": b})
}

/// Parses a polled service state (`{"state":"running|failed|stopped","detail"}`).
pub fn parse_service_update(text: &str) -> Option<ServiceUpdate> {
    let v = crate::remote_json::parse(text).ok()?;
    match org_json::opt_str(&v, "state").as_str() {
        "running" => Some(ServiceUpdate::Running),
        "stopped" => Some(ServiceUpdate::Stopped),
        "failed" => Some(ServiceUpdate::Failed(org_json::opt_string(
            &v, "detail", "",
        ))),
        _ => None,
    }
}

fn bundle_map(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    Value::Object(m)
}

fn call_opt_string(ops: &mut dyn PlatformOps, op: &str, args: Value) -> Option<String> {
    match ops.call(op, &args) {
        Value::Null => None,
        Value::String(s) => Some(s),
        other => Some(org_json::java_to_string(&other)),
    }
}

/// `ProxyNotifier.build` content computed from the stored prefs without the
/// `Engine` lock (the shim calls `notifContent` from platform callbacks that
/// may already run inside an engine handler).
pub fn notif_content_with_ops(
    ops: &mut dyn PlatformOps,
    standby: bool,
    speed: Option<&str>,
    totals: Option<&str>,
    meter_running: bool,
) -> String {
    let node = call_opt_string(
        ops,
        "prefs.get",
        json!({"name": proxy_notifier::PREFS, "key": proxy_notifier::K_NODE}),
    )
    .unwrap_or_default();
    let traffic_raw = call_opt_string(
        ops,
        "prefs.get",
        json!({"name": proxy_notifier::PREFS, "key": proxy_notifier::K_TRAFFIC}),
    )
    .unwrap_or_default();
    let traffic_enabled = matches!(traffic_raw.as_str(), "true" | "1" | "TRUE");
    // External session: prefs `ext_session`/`session`, valid while the active
    // boot count matches (ExternalSession.read).
    let mut external_name = String::new();
    let mut caller_label = String::new();
    if let Some(text) = call_opt_string(
        ops,
        "prefs.get",
        json!({"name": crate::external_session::PREFS, "key": crate::external_session::K_SESSION}),
    ) {
        if let Ok(v) = crate::remote_json::parse(&text) {
            if v.is_object() {
                let stored_boot = org_json::opt_long(&v, "boot", -1);
                let current_boot = match ops.call("settings.global", &json!({"key": "boot_count"}))
                {
                    Value::String(s) => s.trim().parse::<i64>().unwrap_or(-1),
                    Value::Number(n) => n.as_i64().unwrap_or(-1),
                    _ => -1,
                };
                let active =
                    !(stored_boot != -1 && current_boot != -1 && stored_boot != current_boot);
                if active {
                    external_name = org_json::opt_string(&v, "name", "");
                    caller_label = org_json::opt_string(&v, "callerLabel", "");
                }
            }
        }
    }
    let v = vpn_runtime::notification_json(
        &external_name,
        &caller_label,
        &node,
        standby,
        traffic_enabled,
        meter_running,
        speed.unwrap_or(""),
        totals.unwrap_or(""),
    );
    org_json::to_string(&v)
}

// ------------------------------------------------------------------ Engine

/// How [`Engine::prepare_nonroot`] updates the cached VPN network-switch state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrepareState {
    /// `bringUp`: fresh settings and a fresh network-switch state.
    BringUp,
    /// `applyNetwork` back on the selected network: keep the tracked network
    /// kind and tun state, clear standby.
    Resume,
    /// `applyNetwork` leaving the selected network: keep the tracked network
    /// kind and tun state, enter standby (xray keeps running).
    Suspend,
    /// `reloadXray`: regenerate config/start plan without touching the
    /// network-switch state (xray restarts in standby too).
    Reload,
}

/// Persistent Rust-side state of the generated Android shim.
pub struct Engine {
    pub env: AppEnv,
    pub state: HostState,
    /// Running remote WebUI server (`RemoteWebService`, non-root mode).
    pub remote_server: Option<remote_runtime::RemoteServerHandle>,
    /// Last error of starting the remote WebUI server (bind failure, ...).
    pub remote_error: String,
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {
    pub fn new() -> Self {
        Self {
            env: AppEnv::default(),
            state: HostState::default(),
            remote_server: None,
            remote_error: String::new(),
        }
    }

    pub fn attach(&mut self, env_json: Option<&str>) -> String {
        let env = AppEnv::from_json(env_json);
        self.state.vpn.service_present = self.state.vpn.service_present && env.non_root;
        self.env = env;
        org_json::to_string(&json!({
            "ok": true,
            "bridge": handlers::BRIDGE_VERSION,
            "package": self.env.package_name,
        }))
    }

    fn bridge_dispatch(&mut self, ops: &mut dyn PlatformOps, method: &str, args: Value) -> String {
        let dispatched = {
            let mut host = AndroidBridgeHost::new(ops, &mut self.state);
            ksu_bridge::dispatch_json(&mut host, method, &args)
        };
        match dispatched {
            Some(r) => {
                let (result, _delivered) = if r.starts_with("window[") {
                    ops.action(json!({"op": "evalJs", "js": r}));
                    (String::new(), true)
                } else {
                    (r, false)
                };
                plan(ops, json!({"method": method, "result": result}))
            }
            None => error_plan("unknown method", ops),
        }
    }

    // ---------------------------------------------------------- MainActivity

    /// Validates the request carried by an external intent without queueing
    /// it. A disconnect ends the active session immediately and comes back as
    /// `{"action":"disconnect","had":bool}`.
    fn request_external(
        &mut self,
        ops: &mut dyn PlatformOps,
        intent_v: &Value,
        caller_override: Option<&str>,
        broadcast: bool,
    ) -> Option<Value> {
        let intent = intent_from_json(intent_v)?;
        let caller = match caller_override {
            Some(c) if !c.is_empty() && c != self.env.package_name => Some(c.to_string()),
            _ => external_session::caller_of(
                Some(&intent),
                intent_v.get("referrer").and_then(Value::as_str),
                &self.env.package_name,
            ),
        };
        // ClipData / data URIs the caller granted to this intent, for asset staging.
        let mut grants: Vec<String> = Vec::new();
        if let Some(Value::Array(a)) = intent_v.get("clipData") {
            for x in a {
                if let Some(s) = x.as_str() {
                    if !grants.iter().any(|g| g == s) {
                        grants.push(s.to_string());
                    }
                }
            }
        }
        if let Some(d) = intent_v.get("data").and_then(Value::as_str) {
            if !grants.iter().any(|g| g == d) {
                grants.push(d.to_string());
            }
        }
        ops.set_external_grants(grants);
        let req = {
            let mut sh = AndroidSessionHost { ops: &mut *ops };
            self.state
                .external
                .request(&mut sh, Some(&intent), caller.as_deref(), broadcast)?
        };
        if req.get("action").and_then(Value::as_str) == Some("disconnect") {
            let had = {
                let mut sh = AndroidSessionHost { ops: &mut *ops };
                self.state.external.is_active(&mut sh)
            };
            {
                let mut sh = AndroidSessionHost { ops: &mut *ops };
                self.state.external.end(&mut sh);
            }
            return Some(json!({"action": "disconnect", "had": had}));
        }
        Some(req)
    }

    fn process_external(
        &mut self,
        ops: &mut dyn PlatformOps,
        intent_v: &Value,
        caller_override: Option<&str>,
        broadcast: bool,
    ) -> Option<Value> {
        let req = self.request_external(ops, intent_v, caller_override, broadcast)?;
        if req.get("action").and_then(Value::as_str) == Some("disconnect") {
            return Some(req);
        }
        {
            let mut sh = AndroidSessionHost { ops: &mut *ops };
            self.state.external.queue(&mut sh, &req);
        }
        if self.state.activity_alive && self.state.activity_resumed {
            ops.action(
                json!({"op": "evalJs", "js": "window.checkExternalRequest&&window.checkExternalRequest()"}),
            );
        } else {
            let mut sh = AndroidSessionHost { ops: &mut *ops };
            self.state.external.notify_pending(&mut sh, &req);
        }
        Some(req)
    }

    fn handle_intent_for_activity(
        &mut self,
        ops: &mut dyn PlatformOps,
        intent: &Value,
        restored: bool,
    ) -> Map<String, Value> {
        let mut out = Map::new();
        if !intent.is_object() {
            return out;
        }
        if !restored && !launched_from_history(intent) {
            if opt_str(intent, "action") == Some(external_session::ACTION_REVIEW) {
                ops.action(
                    json!({"op": "evalJs", "js": "window.checkExternalRequest&&window.checkExternalRequest()"}),
                );
                out.insert("external".into(), Value::String("review".into()));
                return out;
            }
            if is_external_intent(intent) {
                if let Some(res) = self.process_external(ops, intent, None, false) {
                    out.insert("external".into(), res);
                    return out;
                }
            }
        }
        if let Some(url) = link_url(intent) {
            self.state.pending_link = url.clone();
            self.state.pending.insert("link".to_string(), url.clone());
            out.insert("link".into(), Value::String(url));
            if self.state.activity_alive && self.state.activity_resumed {
                ops.action(
                    json!({"op": "evalJs", "js": "window.checkDeepLink&&window.checkDeepLink()"}),
                );
            }
        }
        if let Some(add) = provider_add(intent) {
            self.state.pending_provider_add = add.clone();
            self.state
                .pending
                .insert("provider_add".to_string(), add.clone());
            out.insert("providerAdd".into(), Value::String(add));
            if self.state.activity_alive && self.state.activity_resumed {
                ops.action(json!({"op": "evalJs", "js": "window.checkProviderAdd&&window.checkProviderAdd()"}));
            }
        }
        out
    }

    /// `MainActivity.onCreate`: sweep stale sessions, apply the launching
    /// intent (external control / deep links), ask the platform to sync the
    /// remote WebUI service. Returns `{"link","providerAdd","external",...}`
    /// plus actions.
    pub fn activity_on_create(
        &mut self,
        ops: &mut dyn PlatformOps,
        restored: bool,
        intent_json: Option<&str>,
    ) -> String {
        self.state.activity_alive = true;
        self.state.activity_resumed = true;
        // best-effort stale session sweep + leftover updater/asset caches
        {
            let mut sh = AndroidSessionHost { ops: &mut *ops };
            self.state.external.sweep_stale(&mut sh);
        }
        let _ = update_runtime::cleanup_cache_platform(ops, update_runtime::now_ms());
        crate::external_assets::sweep_all(std::path::Path::new(&ops.env().cache_dir));
        let _ = ops.call("subupdate.sync_job", &json!({}));
        self.state.pending.remove("link");
        self.state.pending.remove("provider_add");
        let intent = json_opt(intent_json);
        let mut result = Map::new();
        result.insert("restored".into(), Value::Bool(restored));
        for (k, v) in self.handle_intent_for_activity(ops, &intent, restored) {
            result.insert(k, v);
        }
        let _ = ops.call("remote.ensure", &json!({}));
        plan_with(result, ops)
    }

    pub fn activity_on_resume(&mut self, ops: &mut dyn PlatformOps) -> String {
        self.state.activity_resumed = true;
        // `ApkInstaller.resumeAfterPermission`: the user came back from the
        // "install unknown apps" screen and allowed it -> start the updater again.
        let mut resumed_install = false;
        if update_runtime::resume_after_permission(ops) {
            ops.action(json!({"op": "installUpdate"}));
            resumed_install = true;
        }
        plan(
            ops,
            json!({"resumed": true, "resumeInstall": resumed_install}),
        )
    }

    pub fn activity_on_pause(&mut self, ops: &mut dyn PlatformOps) -> String {
        self.state.activity_resumed = false;
        plan(ops, json!({"resumed": false}))
    }

    pub fn activity_on_new_intent(
        &mut self,
        ops: &mut dyn PlatformOps,
        intent_json: Option<&str>,
    ) -> String {
        self.state.activity_alive = true;
        self.state.activity_resumed = true;
        let intent = json_opt(intent_json);
        let result = self.handle_intent_for_activity(ops, &intent, false);
        plan(ops, Value::Object(result))
    }

    pub fn activity_on_destroy(&mut self, ops: &mut dyn PlatformOps) -> String {
        self.state.activity_alive = false;
        self.state.activity_resumed = false;
        plan(ops, json!({"alive": false}))
    }

    // ---------------------------------------------------------- KsuBridge

    pub fn ksu_call(
        &mut self,
        ops: &mut dyn PlatformOps,
        method: &str,
        args_json: Option<&str>,
    ) -> String {
        let args = json_opt(args_json);
        let args = if args.is_object() {
            args
        } else {
            Value::Object(Map::new())
        };
        self.bridge_dispatch(ops, method, args)
    }

    pub fn ksu_exec(
        &mut self,
        ops: &mut dyn PlatformOps,
        command: Option<&str>,
        options: Option<&str>,
        callback: Option<&str>,
    ) -> String {
        self.bridge_dispatch(
            ops,
            "exec",
            json!({
                "command": command.unwrap_or(""),
                "options": options.unwrap_or(""),
                "callback": callback.unwrap_or("")
            }),
        )
    }

    pub fn ksu_list_packages(&mut self, ops: &mut dyn PlatformOps, ptype: Option<&str>) -> String {
        self.bridge_dispatch(ops, "listPackages", json!({"type": ptype.unwrap_or("")}))
    }

    pub fn ksu_get_packages_info(
        &mut self,
        ops: &mut dyn PlatformOps,
        names_json: Option<&str>,
    ) -> String {
        self.bridge_dispatch(
            ops,
            "getPackagesInfo",
            json!({"names": names_json.unwrap_or("[]")}),
        )
    }

    pub fn ksu_read_clipboard(&mut self, ops: &mut dyn PlatformOps) -> String {
        self.bridge_dispatch(ops, "readClipboard", json!({}))
    }

    pub fn ksu_write_clipboard(&mut self, ops: &mut dyn PlatformOps, text: Option<&str>) -> String {
        self.bridge_dispatch(ops, "writeClipboard", json!({"text": text.unwrap_or("")}))
    }

    pub fn ksu_storage_dir(&mut self, ops: &mut dyn PlatformOps, which: Option<&str>) -> String {
        let method = match which.unwrap_or("") {
            "assets" | "assetsdir" => "assetsdir",
            "moddir" | "module" => "moddir",
            "datadir" | "data" => "datadir",
            "stubdir" | "stubs" => "stubdir",
            "override" | "overrideDir" => "overrideDir",
            other => return error_plan(&format!("unknown storage dir: {other}"), ops),
        };
        self.bridge_dispatch(ops, method, json!({}))
    }

    pub fn ksu_set_mode(&mut self, ops: &mut dyn PlatformOps, mode: Option<&str>) -> String {
        self.bridge_dispatch(ops, "setMode", json!({"mode": mode.unwrap_or("")}))
    }

    // ---------------------------------------------------------- MagicVpnService

    pub fn vpn_on_create(&mut self, ops: &mut dyn PlatformOps) -> String {
        self.state.vpn.service_present = true;
        self.state.vpn.engine_up = false;
        self.state.vpn.starting = false;
        self.state.vpn.tun_present = false;
        self.state.vpn.standby = false;
        self.state.vpn.switch = None;
        plan(ops, json!({"present": true}))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn vpn_on_start_command(
        &mut self,
        ops: &mut dyn PlatformOps,
        action: Option<&str>,
        intent_present: bool,
        tun_present: bool,
        starting: bool,
        can_auto_start: bool,
    ) -> String {
        self.state.vpn.tun_present = tun_present;
        if action == Some(vpn_plan::ACTION_START) {
            self.state.vpn.starting = starting;
        }
        let decision = vpn_plan::start_command_plan(
            intent_present,
            action,
            tun_present,
            starting,
            can_auto_start,
        );
        // android.app.Service.START_NOT_STICKY
        const START_NOT_STICKY: i32 = 2;
        let mut result = Map::new();
        result.insert("ret".into(), Value::from(START_NOT_STICKY));
        match decision {
            vpn_plan::StartCommandPlan::BringUp => {
                result.insert("plan".into(), Value::String("bringUp".into()));
                ops.action(json!({"op": "startForeground"}));
                ops.action(json!({"op": "vpnBringUp"}));
            }
            vpn_plan::StartCommandPlan::Ignore => {
                result.insert("plan".into(), Value::String("ignore".into()));
            }
            vpn_plan::StartCommandPlan::AutoStart => {
                result.insert("plan".into(), Value::String("autoStart".into()));
                self.state.vpn_ctl.mark_starting();
                self.state.vpn.starting = true;
                ops.action(json!({"op": "startForeground"}));
                ops.action(json!({"op": "vpnBringUp"}));
            }
            vpn_plan::StartCommandPlan::FailAlwaysOn => {
                result.insert("plan".into(), Value::String("failAlwaysOn".into()));
                result.insert(
                    "error".into(),
                    Value::String(vpn_plan::ALWAYS_ON_NO_CONFIG_ERROR.into()),
                );
                {
                    let mut host = AndroidVpnHost::new(ops, &mut self.state.vpn);
                    self.state
                        .vpn_ctl
                        .set_failed(&mut host, Some(vpn_plan::ALWAYS_ON_NO_CONFIG_ERROR));
                }
                ops.action(json!({"op": "stopSelf"}));
            }
            vpn_plan::StartCommandPlan::StopSelf => {
                result.insert("plan".into(), Value::String("stopSelf".into()));
                ops.action(json!({"op": "stopSelf"}));
            }
            vpn_plan::StartCommandPlan::Keep => {
                result.insert("plan".into(), Value::String("keep".into()));
            }
        }
        plan_with(result, ops)
    }

    pub fn vpn_on_revoke(&mut self, ops: &mut dyn PlatformOps) -> String {
        {
            let mut host = AndroidVpnHost::new(ops, &mut self.state.vpn);
            self.state
                .vpn_ctl
                .set_failed(&mut host, Some(vpn_plan::VPN_PERMISSION_REVOKED_ERROR));
        }
        self.state.vpn.tun_present = false;
        self.state.vpn.engine_up = false;
        self.state.vpn.starting = false;
        self.state.vpn.standby = false;
        self.state.vpn.switch = None;
        self.state.vpn.service_present = false;
        ops.action(json!({"op": "closeTun"}));
        plan(
            ops,
            json!({"error": vpn_plan::VPN_PERMISSION_REVOKED_ERROR}),
        )
    }

    pub fn vpn_on_destroy(&mut self, ops: &mut dyn PlatformOps) -> String {
        {
            let mut host = AndroidVpnHost::new(ops, &mut self.state.vpn);
            self.state.vpn_ctl.set_stopped(&mut host);
        }
        self.state.vpn.service_present = false;
        self.state.vpn.engine_up = false;
        self.state.vpn.starting = false;
        self.state.vpn.tun_present = false;
        self.state.vpn.standby = false;
        self.state.vpn.switch = None;
        ops.action(json!({"op": "closeTun"}));
        plan(ops, json!({"present": false}))
    }

    pub fn vpn_set_service_state(
        &mut self,
        ops: &mut dyn PlatformOps,
        present: bool,
        state_name: Option<&str>,
        detail: Option<&str>,
    ) -> String {
        self.state.vpn.service_present = present;
        let state_name = state_name.unwrap_or("");
        let detail = detail.unwrap_or("");
        match state_name {
            "running" => {
                self.state.vpn.engine_up = true;
                self.state.vpn.starting = false;
                self.state.vpn.tun_present = true;
                if let Some(sw) = self.state.vpn.switch.as_mut() {
                    sw.tun_present = true;
                }
                self.state.vpn.pending_update = Some(ServiceUpdate::Running);
                {
                    let mut host = AndroidVpnHost::new(ops, &mut self.state.vpn);
                    self.state.vpn_ctl.set_running(&mut host);
                }
                let _ = ops.call("subupdate.sync_job", &json!({}));
            }
            "failed" => {
                self.state.vpn.engine_up = false;
                self.state.vpn.starting = false;
                self.state.vpn.tun_present = false;
                self.state.vpn.standby = false;
                if let Some(sw) = self.state.vpn.switch.as_mut() {
                    sw.tun_present = false;
                    sw.standby = false;
                }
                self.state.vpn.pending_update = Some(ServiceUpdate::Failed(detail.to_string()));
                {
                    let mut host = AndroidVpnHost::new(ops, &mut self.state.vpn);
                    self.state.vpn_ctl.set_failed(&mut host, Some(detail));
                }
            }
            "stopped" => {
                self.state.vpn.engine_up = false;
                self.state.vpn.starting = false;
                self.state.vpn.tun_present = false;
                self.state.vpn.standby = false;
                if let Some(sw) = self.state.vpn.switch.as_mut() {
                    sw.tun_present = false;
                    sw.standby = false;
                }
                self.state.vpn.pending_update = Some(ServiceUpdate::Stopped);
                {
                    let mut host = AndroidVpnHost::new(ops, &mut self.state.vpn);
                    self.state.vpn_ctl.set_stopped(&mut host);
                }
            }
            _ => {}
        }
        plan(ops, json!({"state": state_name, "detail": detail}))
    }

    /// `MagicVpnService.openTun` plan: everything to feed into
    /// `VpnService.Builder`, computed by [`vpn_plan::build_tun_plan`].
    pub fn vpn_build_tun_plan(
        &mut self,
        ops: &mut dyn PlatformOps,
        settings_json: Option<&str>,
        routed: bool,
        sdk: i32,
        package_name: &str,
        excluded_apps_json: Option<&str>,
    ) -> String {
        let settings = {
            let v = json_opt(settings_json);
            if v.is_object() {
                v
            } else {
                Value::Object(Map::new())
            }
        };
        let excluded_val = json_opt(excluded_apps_json);
        let excluded = string_list(Some(&excluded_val));
        let tun = vpn_plan::build_tun_plan(&settings, routed, sdk, package_name, &excluded);
        let addresses: Vec<Value> = tun.addresses.iter().map(|(a, p)| json!([a, p])).collect();
        let routes: Vec<Value> = tun.routes.iter().map(|(a, p)| json!([a, p])).collect();
        let exclude_routes: Vec<Value> = tun
            .exclude_routes
            .iter()
            .map(|(ip, p)| json!([ip.to_string(), p]))
            .collect();
        plan(
            ops,
            json!({
                "session": tun.session,
                "mtu": tun.mtu,
                "addresses": addresses,
                "routes": routes,
                "dnsServers": tun.dns_servers,
                "metered": tun.metered,
                "excludeRoutes": exclude_routes,
                "disallowed": tun.disallowed,
                "establishError": tun.establish_error(),
            }),
        )
    }

    pub fn vpn_proxy_control(&mut self, ops: &mut dyn PlatformOps, verb: &str) -> String {
        let r = {
            let mut host = AndroidVpnHost::new(ops, &mut self.state.vpn);
            self.state.vpn_ctl.handle(&mut host, verb)
        };
        plan(ops, json!({"code": r.code, "out": r.out, "err": r.err}))
    }

    /// `VpnController.start` phase 1 for the JNI bridge: returns
    /// `{"done":false}` when the caller must poll the Java service, or a
    /// final `{"done":true,"code","out","err"}` plan.
    pub fn vpn_start_begin(&mut self, ops: &mut dyn PlatformOps) -> String {
        let res = {
            let mut host = AndroidVpnHost::new(ops, &mut self.state.vpn);
            self.state.vpn_ctl.begin_start(&mut host)
        };
        match res {
            Err(r) => plan(
                ops,
                json!({"done": true, "code": r.code, "out": r.out, "err": r.err}),
            ),
            Ok(()) => plan(ops, json!({"done": false})),
        }
    }

    /// `VpnController.start` phase 2: `update_json` is the last polled
    /// `{"state":"running|failed|stopped","detail":...}` or `None` on timeout.
    pub fn vpn_start_finish(
        &mut self,
        ops: &mut dyn PlatformOps,
        update_json: Option<&str>,
    ) -> String {
        let update = update_json.and_then(parse_service_update);
        let r = {
            let mut host = AndroidVpnHost::new(ops, &mut self.state.vpn);
            self.state.vpn_ctl.finish_start(&mut host, update)
        };
        plan(
            ops,
            json!({"done": true, "code": r.code, "out": r.out, "err": r.err}),
        )
    }

    pub fn vpn_on_network_kind(&mut self, ops: &mut dyn PlatformOps, kind: i32) -> String {
        if self.state.vpn.switch.is_none() {
            self.state.vpn.switch = Some(vpn_plan::NetworkSwitch::from_settings(
                &self.state.vpn.settings,
                kind,
            ));
        }
        let change = self
            .state
            .vpn
            .switch
            .as_mut()
            .map(|s| s.on_net_kind(kind))
            .unwrap_or(NetChange::Ignore);
        let (name, delay) = match change {
            NetChange::Ignore => ("ignore", 0),
            NetChange::NoChange => ("none", 0),
            NetChange::ApplyNow => ("applyNow", 0),
            NetChange::ApplyAfterDebounce(ms) => ("applyAfterDebounce", ms as i64),
        };
        plan(ops, json!({"change": name, "delayMs": delay}))
    }

    pub fn vpn_apply_network(&mut self, ops: &mut dyn PlatformOps) -> String {
        let action = self
            .state
            .vpn
            .switch
            .as_mut()
            .map(|s| s.apply_network())
            .unwrap_or(ApplyAction::None);
        let name = match action {
            ApplyAction::None => "none",
            ApplyAction::Resume => {
                self.state.vpn.standby = false;
                "resume"
            }
            ApplyAction::Suspend => {
                self.state.vpn.standby = true;
                "suspend"
            }
        };
        plan(ops, json!({"action": name}))
    }

    // ---------------------------------------------------------- non-root engine runtime

    fn session_is_active(&mut self, ops: &mut dyn PlatformOps) -> bool {
        let mut sh = AndroidSessionHost { ops };
        self.state.external.is_active(&mut sh)
    }

    fn call_opt_string(ops: &mut dyn PlatformOps, op: &str, args: Value) -> Option<String> {
        match ops.call(op, &args) {
            Value::Null => None,
            Value::String(s) => Some(s),
            other => Some(org_json::java_to_string(&other)),
        }
    }

    /// `NonRootEnv.prepareAssets` + `runtimeAssets`: makes sure the user geo
    /// databases exist in `datadir/location_assets` (copying the bundled copy
    /// from `module/bin` when missing/empty) and picks the session assets
    /// directory while an external session provides one.
    fn prepare_runtime_assets(
        &mut self,
        ops: &mut dyn PlatformOps,
        env: &AppEnv,
        session_active: bool,
    ) -> String {
        let layout = env.layout();
        let assets = layout.assets_dir();
        let _ = std::fs::create_dir_all(&assets);
        let mut existing: Vec<(&str, bool, u64)> = Vec::new();
        for name in nonroot_env::GEO_FILES {
            match std::fs::metadata(assets.join(name)) {
                Ok(m) => existing.push((name, m.is_file(), m.len())),
                Err(_) => existing.push((name, false, 0)),
            }
        }
        let (_dir, copies) = vpn_runtime::asset_copies(&layout, &existing);
        let mut ok = true;
        for (src, dst) in copies {
            let tmp = dst.with_extension("dat.new");
            let copied = std::fs::copy(&src, &tmp).is_ok();
            let renamed = copied
                && match std::fs::rename(&tmp, &dst) {
                    Ok(()) => true,
                    Err(_) => {
                        let _ = std::fs::remove_file(&dst);
                        std::fs::rename(&tmp, &dst).is_ok()
                    }
                };
            if !renamed {
                let _ = std::fs::remove_file(&tmp);
                ok = false;
            }
        }
        let user_assets = if ok {
            assets.to_string_lossy().replace('\\', "/")
        } else {
            layout
                .moddir()
                .join("bin")
                .to_string_lossy()
                .replace('\\', "/")
        };
        // Session assets dir: copy the user's other *.dat files beside the
        // session's own so xray sees one complete directory.
        if session_active {
            let ov = std::path::PathBuf::from(env.override_dir()).join("assets");
            if ov.is_dir() {
                let mut copy_ok = true;
                if let Ok(entries) = std::fs::read_dir(&user_assets) {
                    for e in entries.flatten() {
                        let p = e.path();
                        let name = e.file_name().to_string_lossy().into_owned();
                        if !name.ends_with(".dat") || !p.is_file() {
                            continue;
                        }
                        let to = ov.join(&name);
                        let already = std::fs::metadata(&to)
                            .map(|m| m.is_file() && m.len() > 0)
                            .unwrap_or(false);
                        if !already && std::fs::copy(&p, &to).is_err() {
                            copy_ok = false;
                            break;
                        }
                    }
                }
                if copy_ok {
                    return vpn_runtime::runtime_assets_dir(
                        &user_assets,
                        Some(&ov.to_string_lossy().replace('\\', "/")),
                    );
                }
            }
        }
        let _ = ops;
        user_assets
    }

    /// Shared preparation of `MagicVpnService.bringUp` / `startXray`: ensures
    /// the non-root layout, reads `settings.base64` + `config.v3.json`
    /// (session override aware), computes the runtime config, tun plan and
    /// xray start plan, writes `config.nonroot.json` and (on a fresh start)
    /// truncates `stubs/logs/xray.log`.
    #[allow(clippy::too_many_arguments)]
    fn prepare_nonroot(
        &mut self,
        ops: &mut dyn PlatformOps,
        reset_log: bool,
        refresh_dns: Option<&str>,
        routed_override: Option<bool>,
        state: PrepareState,
    ) -> Result<(vpn_runtime::NonRootBringUp, i32), String> {
        // NonRootEnv.ensure (Java: dirs, symlinks, bundled geo extraction).
        let ensured = ops.call("nonroot.ensure", &json!({}));
        if let Value::Object(o) = &ensured {
            if o.contains_key("ok") && !org_json::opt_bool(&ensured, "ok", false) {
                return Err(org_json::opt_string(
                    &ensured,
                    "error",
                    "non-root environment setup failed",
                ));
            }
        }
        let env = ops.env();
        let layout = env.layout();
        let session_active = self.session_is_active(ops);
        let (override_active, override_dir, _workdir) =
            vpn_runtime::work_dirs(&env, session_active);
        let settings_path = layout.settings_file(override_active, &override_dir);
        let raw_settings = std::fs::read_to_string(&settings_path).unwrap_or_default();
        let settings_json = nonroot_env::parse_settings_base64(&raw_settings);
        let config_path = layout.config_file(override_active, &override_dir);
        // `refreshConfigBeforeStart`: pin the current network's DNS servers and
        // gateway addresses into the config before xray starts (best effort).
        let dns_log_line = refresh_dns.map(|why| {
            let result = {
                let dns_env = crate::android_host::AndroidDnsEnv::new(ops);
                match crate::dns_refresh::refresh_file(&config_path, &dns_env) {
                    Ok(status) => status,
                    Err(e) => format!("failed: {e}"),
                }
            };
            format!(
                "{}config before {}: {}\n",
                vpn_runtime::DNS_LOG_PREFIX,
                why,
                result
            )
        });
        let config_text = std::fs::read_to_string(&config_path)
            .map_err(|_| format!("no config: {}", config_path.display()))?;
        if config_text.trim().is_empty() {
            return Err(format!("no config: {}", config_path.display()));
        }
        let socks_spec = {
            let mut fresh = || Self::call_opt_string(ops, "socks.fresh", json!({}));
            nonroot_env::socks_loopback_with_file(&layout.socks_loopback_file(), &mut fresh)
        };
        let exclude_text =
            std::fs::read_to_string(layout.exclude_list_file(override_active, &override_dir)).ok();
        let session_exclude_text =
            std::fs::read_to_string(override_dir.join(nonroot_env::SESSION_EXCLUDE_FILE)).ok();
        let excluded = nonroot_env::excluded_apps(
            &settings_json,
            session_active,
            exclude_text.as_deref(),
            session_exclude_text.as_deref(),
        );
        let assets_dir = self.prepare_runtime_assets(ops, &env, session_active);
        let current_kind = match ops.call("net.kind", &json!({})) {
            Value::Number(n) => n
                .as_i64()
                .map(|x| x as i32)
                .unwrap_or(vpn_plan::NET_UNKNOWN),
            Value::String(s) => s.parse::<i32>().unwrap_or(vpn_plan::NET_UNKNOWN),
            Value::Bool(b) => {
                if b {
                    vpn_plan::NET_OTHER
                } else {
                    vpn_plan::NET_UNKNOWN
                }
            }
            _ => vpn_plan::NET_UNKNOWN,
        };
        let pid = std::process::id() as i32;
        let nano_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        let inputs = vpn_runtime::BringUpInputs {
            env: &env,
            session_active,
            settings_json: &settings_json,
            config_text: &config_text,
            socks_spec: &socks_spec,
            excluded_apps: &excluded,
            assets_dir: &assets_dir,
            sdk: env.sdk,
            pid,
            nano_time,
            current_kind,
        };
        let mut bring_up = vpn_runtime::plan_bring_up(&inputs)?;
        if let Some(want) = routed_override {
            if bring_up.routed != want {
                bring_up.routed = want;
                bring_up.tun = vpn_plan::build_tun_plan(
                    &settings_json,
                    want,
                    env.sdk,
                    &env.package_name,
                    &excluded,
                );
            }
        }
        let net_mode = bring_up.settings.network_mode;
        // Write config.nonroot.json (atomic replace).
        let cfg_dst = std::path::Path::new(&bring_up.runtime_config_path);
        if let Some(parent) = cfg_dst.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        let tmp = std::path::PathBuf::from(format!("{}.new", bring_up.runtime_config_path));
        std::fs::write(&tmp, bring_up.runtime_config_text.as_bytes())
            .map_err(|e| format!("cannot write config: {e}"))?;
        if std::fs::rename(&tmp, cfg_dst).is_err() {
            let _ = std::fs::remove_file(cfg_dst);
            std::fs::rename(&tmp, cfg_dst).map_err(|e| {
                let _ = std::fs::remove_file(&tmp);
                format!("cannot write config: {e}")
            })?;
        }
        let log_path = std::path::Path::new(&bring_up.log_file);
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if reset_log {
            // `resetLog`: start a new session with an empty xray.log.
            let _ = std::fs::File::create(log_path);
        }
        if let Some(line) = dns_log_line {
            use std::io::Write as _;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(log_path)
            {
                let _ = f.write_all(line.as_bytes());
            }
        }
        self.state.vpn.settings = bring_up.settings.clone();
        match state {
            PrepareState::BringUp => {
                let mut sw =
                    vpn_plan::NetworkSwitch::from_settings(&bring_up.settings, current_kind);
                sw.standby = !bring_up.routed;
                sw.tun_present = self.state.vpn.tun_present;
                self.state.vpn.switch = Some(sw);
                self.state.vpn.standby = !bring_up.routed;
            }
            PrepareState::Resume => {
                self.state.vpn.standby = false;
                if let Some(sw) = self.state.vpn.switch.as_mut() {
                    sw.standby = false;
                }
            }
            PrepareState::Suspend => {
                self.state.vpn.standby = true;
                if let Some(sw) = self.state.vpn.switch.as_mut() {
                    sw.standby = true;
                }
            }
            PrepareState::Reload => {}
        }
        Ok((bring_up, net_mode))
    }

    /// First phase of `VpnController.reload` for the JNI bridge: when the
    /// service is stopped/not running returns the final `stopped` result,
    /// otherwise `{done:false}` so the caller can invoke the blocking Java
    /// `vpn.reload` platform op outside the engine lock.
    pub fn vpn_reload_begin(&mut self, ops: &mut dyn PlatformOps) -> String {
        let running =
            self.state.vpn.service_present && self.state.vpn_ctl.state() == VpnState::Running;
        if !running {
            return plan(
                ops,
                json!({"done": true, "code": 0, "out": "stopped\n", "err": ""}),
            );
        }
        plan(ops, json!({"done": false}))
    }

    /// Second phase of `VpnController.reload`: turns the `vpn.reload`
    /// platform result into the `reloaded\n` / error result.
    pub fn vpn_reload_finish(&mut self, ops: &mut dyn PlatformOps, ok: bool, err: &str) -> String {
        if ok {
            plan(
                ops,
                json!({"done": true, "code": 0, "out": "reloaded\n", "err": ""}),
            )
        } else {
            plan(ops, json!({"done": true, "code": 1, "out": "", "err": err}))
        }
    }

    /// `MagicVpnService.bringUp` preparation: returns `{ok, routed, netMode,
    /// tun: {...}, start: {...}, configPath, logFile}` or `{ok:false,error}`.
    /// xray starts on every network; `routed == false` only makes the tunnel
    /// route-less (standby).
    pub fn vpn_prepare_bring_up(&mut self, ops: &mut dyn PlatformOps) -> String {
        match self.prepare_nonroot(ops, true, Some("start"), None, PrepareState::BringUp) {
            Ok((bring_up, _mode)) => plan(ops, vpn_runtime::bring_up_plan_json(&bring_up)),
            Err(e) => error_plan(&e, ops),
        }
    }

    /// `MagicVpnService.applyNetwork` resume ("back on the selected
    /// network"): like bring-up (tun plan + DNS refresh + xray start plan)
    /// but keeps the xray log.
    pub fn vpn_prepare_resume(&mut self, ops: &mut dyn PlatformOps) -> String {
        match self.prepare_nonroot(
            ops,
            false,
            Some("back on the selected network"),
            Some(true),
            PrepareState::Resume,
        ) {
            Ok((bring_up, _mode)) => plan(ops, vpn_runtime::bring_up_plan_json(&bring_up)),
            Err(e) => error_plan(&e, ops),
        }
    }

    /// `MagicVpnService.reloadXray`: regenerates `config.nonroot.json` and
    /// returns the start plan (no tun plan needed by the caller). Works in
    /// standby too; the cached network-switch state/standby flag is unchanged.
    pub fn vpn_prepare_xray(&mut self, ops: &mut dyn PlatformOps) -> String {
        match self.prepare_nonroot(ops, false, None, None, PrepareState::Reload) {
            Ok((bring_up, _)) => plan(
                ops,
                json!({
                    "routed": bring_up.routed,
                    "start": bring_up.start.to_json(),
                    "configPath": bring_up.runtime_config_path,
                    "logFile": bring_up.log_file,
                }),
            ),
            Err(e) => error_plan(&e, ops),
        }
    }

    /// `MagicVpnService.applyNetwork` suspend ("leaving the selected
    /// network"): route-less tun plan, refreshed DNS config/runtime config
    /// and the xray start plan for the standby tunnel (xray keeps running).
    pub fn vpn_suspend_plan(&mut self, ops: &mut dyn PlatformOps) -> String {
        match self.prepare_nonroot(
            ops,
            false,
            Some("leaving the selected network"),
            Some(false),
            PrepareState::Suspend,
        ) {
            Ok((bring_up, _mode)) => plan(ops, vpn_runtime::bring_up_plan_json(&bring_up)),
            Err(e) => error_plan(&e, ops),
        }
    }

    /// `KsuBridge` `exec` interception of `xhuskydg_helper proxy_control
    /// start|restart` (non-root): phase 1 under the engine lock (restart stop,
    /// already-running check, config/permission checks, service start). When
    /// `done` is false the JNI bridge polls `vpn.poll_update` outside the lock
    /// and calls [`Self::exec_proxy_control_finish`], so `MagicVpnService`
    /// callbacks (`nativeAttach`, `vpnOnCreate`, ...) cannot deadlock on the
    /// engine mutex.
    pub fn exec_proxy_control_start_phase(
        &mut self,
        ops: &mut dyn PlatformOps,
        callback: &str,
        verb: &str,
    ) -> String {
        if !ksu_bridge::valid_callback(Some(callback)) {
            return plan(ops, json!({"done": true, "error": "invalid callback"}));
        }
        if verb == "restart" {
            let mut host = AndroidVpnHost::new(ops, &mut self.state.vpn);
            self.state.vpn_ctl.stop(&mut host);
        }
        let already = {
            let mut host = AndroidVpnHost::new(ops, &mut self.state.vpn);
            self.state.vpn_ctl.is_running(&mut host)
        };
        if already {
            let r = VpnResult::new(0, "running\n", "");
            let js = ksu_bridge::deliver_js(callback, r.code, &r.out, &r.err);
            ops.action(json!({"op": "evalJs", "js": js}));
            return plan(
                ops,
                json!({"done": true, "code": r.code, "out": r.out, "err": r.err}),
            );
        }
        let res = {
            let mut host = AndroidVpnHost::new(ops, &mut self.state.vpn);
            self.state.vpn_ctl.begin_start(&mut host)
        };
        match res {
            Err(r) => {
                let js = ksu_bridge::deliver_js(callback, r.code, &r.out, &r.err);
                ops.action(json!({"op": "evalJs", "js": js}));
                plan(
                    ops,
                    json!({"done": true, "code": r.code, "out": r.out, "err": r.err}),
                )
            }
            Ok(()) => plan(ops, json!({"done": false})),
        }
    }

    /// Phase 2 of `proxy_control start|restart` through `exec`: applies the
    /// polled service update and delivers the `(code, out, err)` JS callback.
    pub fn exec_proxy_control_finish(
        &mut self,
        ops: &mut dyn PlatformOps,
        callback: &str,
        update_json: Option<&str>,
    ) -> String {
        let update = update_json.and_then(parse_service_update);
        let r = {
            let mut host = AndroidVpnHost::new(ops, &mut self.state.vpn);
            self.state.vpn_ctl.finish_start(&mut host, update)
        };
        if ksu_bridge::valid_callback(Some(callback)) {
            let js = ksu_bridge::deliver_js(callback, r.code, &r.out, &r.err);
            ops.action(json!({"op": "evalJs", "js": js}));
        }
        plan(
            ops,
            json!({"done": true, "code": r.code, "out": r.out, "err": r.err}),
        )
    }

    /// `exec` reload phase 1: stopped / not running answers immediately.
    pub fn exec_proxy_reload_begin(&mut self, ops: &mut dyn PlatformOps, callback: &str) -> String {
        if !ksu_bridge::valid_callback(Some(callback)) {
            return plan(ops, json!({"done": true, "error": "invalid callback"}));
        }
        let running =
            self.state.vpn.service_present && self.state.vpn_ctl.state() == VpnState::Running;
        if !running {
            let js = ksu_bridge::deliver_js(callback, 0, "stopped\n", "");
            ops.action(json!({"op": "evalJs", "js": js}));
            return plan(
                ops,
                json!({"done": true, "code": 0, "out": "stopped\n", "err": ""}),
            );
        }
        plan(ops, json!({"done": false}))
    }

    /// `exec` reload phase 2: turns the `vpn.reload` platform result into the
    /// JS callback (`reloaded\n` or the error message).
    pub fn exec_proxy_reload_finish(
        &mut self,
        ops: &mut dyn PlatformOps,
        callback: &str,
        ok: bool,
        err: &str,
    ) -> String {
        let r = if ok {
            VpnResult::new(0, "reloaded\n", "")
        } else {
            VpnResult::new(1, "", err)
        };
        if ksu_bridge::valid_callback(Some(callback)) {
            let js = ksu_bridge::deliver_js(callback, r.code, &r.out, &r.err);
            ops.action(json!({"op": "evalJs", "js": js}));
        }
        plan(
            ops,
            json!({"done": true, "code": r.code, "out": r.out, "err": r.err}),
        )
    }

    /// `MagicVpnService` watcher: xray exited unexpectedly (`xray exited
    /// (code N), see the log tab`): VpnController.setFailed + shutdown.
    pub fn vpn_engine_exited(&mut self, ops: &mut dyn PlatformOps, code: i32) -> String {
        let msg = vpn_plan::xray_exited_message(code);
        {
            let mut host = AndroidVpnHost::new(ops, &mut self.state.vpn);
            self.state.vpn_ctl.set_failed(&mut host, Some(&msg));
        }
        self.state.vpn.engine_up = false;
        self.state.vpn.starting = false;
        ops.action(json!({"op": "vpnShutdown"}));
        ops.action(json!({
            "op": "evalJs",
            "js": "window.onEngineStatus&&window.onEngineStatus()"
        }));
        plan(ops, json!({"error": msg, "code": code}))
    }

    // ---------------------------------------------------------- notifications / app log / logs export

    /// `ProxyNotifier.build` content (title/collapsed/big text) computed in
    /// Rust from the stored node/traffic prefs, the external session state and
    /// the traffic meter strings supplied by the shim.
    #[allow(clippy::too_many_arguments)]
    pub fn notif_content(
        &mut self,
        ops: &mut dyn PlatformOps,
        standby: bool,
        speed: Option<&str>,
        totals: Option<&str>,
        meter_running: bool,
    ) -> String {
        notif_content_with_ops(ops, standby, speed, totals, meter_running)
    }

    /// `LogExporter.build` over PlatformOps: full collection/redaction and
    /// ZIP creation. Returns `{ok:true,path}` or `{ok:false,error}`.
    pub fn logs_build_zip(
        &mut self,
        ops: &mut dyn PlatformOps,
        files_json: Option<&str>,
    ) -> String {
        match crate::log_export_host::build_zip(ops, &mut self.state.external, files_json) {
            Ok(path) => org_json::to_string(&json!({"ok": true, "path": path})),
            Err(e) => org_json::to_string(&json!({"ok": false, "error": e})),
        }
    }

    // ---------------------------------------------------------- CoreTileService

    fn tile_query(&mut self, ops: &mut dyn PlatformOps) -> (i32, &'static str, String) {
        let non_root = self.ops_env_non_root(ops);
        if non_root {
            let running = {
                let mut host = AndroidVpnHost::new(ops, &mut self.state.vpn);
                self.state.vpn_ctl.is_running(&mut host)
            };
            if running {
                return (2, "active", self.tile_subtitle(ops, true));
            }
            let ready = ops
                .call("vpn.config_ready", &json!({}))
                .as_bool()
                .unwrap_or(false);
            if ready {
                (1, "inactive", "Off".to_string())
            } else {
                (0, "unavailable", "Unavailable".to_string())
            }
        } else {
            let helper = format!("{ROOT_MODDIR}/bin/xhuskydg_helper");
            let script = format!(
                "[ -p {ROOT_STUB_DIR}/run/control.pipe ] || {{ echo none; exit 0; }}\n{} proxy_control status 2>/dev/null; exit 0",
                crate::shell_quote::sq(&helper),
            );
            let r = ops.run_script(&script, 15_000);
            let out = r.out.trim();
            if out.ends_with("running") {
                (2, "active", self.tile_subtitle(ops, true))
            } else if out.ends_with("stopped") || out.ends_with("crashed") {
                (1, "inactive", "Off".to_string())
            } else {
                (0, "unavailable", "Unavailable".to_string())
            }
        }
    }

    fn ops_env_non_root(&self, ops: &mut dyn PlatformOps) -> bool {
        ops.env().non_root
    }

    fn tile_subtitle(&mut self, ops: &mut dyn PlatformOps, active: bool) -> String {
        if !active {
            return "Off".to_string();
        }
        // active external session shows "RUNNING - <name>"
        let active_session = {
            let mut sh = AndroidSessionHost { ops: &mut *ops };
            self.state.external.is_active(&mut sh)
        };
        if active_session {
            let mut sh = AndroidSessionHost { ops: &mut *ops };
            let name = self.state.external.name(&mut sh);
            return format!("RUNNING - {name}");
        }
        "On".to_string()
    }

    pub fn tile_refresh(&mut self, ops: &mut dyn PlatformOps) -> String {
        let (tile_state, state, subtitle) = self.tile_query(ops);
        let non_root = self.ops_env_non_root(ops);
        if !non_root && state != "unavailable" {
            ops.action(json!({"op": "notifyRoot", "running": state == "active"}));
        }
        plan(
            ops,
            json!({"tileState": tile_state, "state": state, "subtitle": subtitle}),
        )
    }

    pub fn tile_click(&mut self, ops: &mut dyn PlatformOps, tile_state: i32) -> String {
        if tile_state == 0 {
            ops.action(json!({"op": "openApp"}));
            return plan(
                ops,
                json!({"action": "openApp", "tileState": 0, "state": "unavailable"}),
            );
        }
        if self.state.tile_busy {
            return plan(ops, json!({"action": "busy"}));
        }
        self.state.tile_busy = true;
        let turn_off = tile_state == 2;
        let non_root = self.ops_env_non_root(ops);
        let external_active = {
            let mut sh = AndroidSessionHost { ops: &mut *ops };
            self.state.external.is_active(&mut sh)
        };
        let mut code = 0;
        let mut out = String::new();
        let mut err = String::new();
        if turn_off && external_active {
            let mut sh = AndroidSessionHost { ops: &mut *ops };
            self.state.external.end(&mut sh);
        } else if non_root {
            let verb = if turn_off { "stop" } else { "start" };
            let r: VpnResult = {
                let mut host = AndroidVpnHost::new(ops, &mut self.state.vpn);
                self.state.vpn_ctl.handle(&mut host, verb)
            };
            code = r.code;
            out = r.out;
            err = r.err;
        } else {
            let helper = format!("{ROOT_MODDIR}/bin/xhuskydg_helper");
            let script = format!(
                "{} proxy_control {} 2>&1",
                crate::shell_quote::sq(&helper),
                if turn_off { "stop" } else { "start" }
            );
            let r = ops.run_script(&script, 60_000);
            code = r.code;
            out = r.out;
            err = r.err;
        }
        let (new_state, name, subtitle) = self.tile_query(ops);
        if !non_root && name != "unavailable" {
            ops.action(json!({"op": "notifyRoot", "running": name == "active"}));
        }
        let need_app = !turn_off && code != 0;
        if need_app && name != "active" {
            ops.action(json!({"op": "openApp"}));
        }
        ops.action(json!({
            "op": "evalJs",
            "js": "window.onEngineStatus&&window.onEngineStatus()"
        }));
        self.state.tile_busy = false;
        plan(
            ops,
            json!({
                "code": code,
                "out": out,
                "err": err,
                "tileState": new_state,
                "state": name,
                "subtitle": subtitle,
                "needApp": need_app,
            }),
        )
    }

    // ---------------------------------------------------------- External API

    fn node_access(
        &mut self,
        ops: &mut dyn PlatformOps,
        pkg: Option<&str>,
    ) -> (String, String, bool) {
        let Some(pkg) = pkg.filter(|p| !p.is_empty()) else {
            return (String::new(), String::new(), false);
        };
        let mut sh = AndroidSessionHost { ops: &mut *ops };
        let sig = external_session::ExternalSession::signature(&mut sh, pkg);
        let stored: std::collections::HashMap<String, String> =
            sh.pref_all(external_nodes::PREFS).into_iter().collect();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let level = external_nodes::access_level(
            Some(pkg),
            &sig,
            now,
            &mut self.state.once_grants,
            &stored,
        );
        let persistent = external_nodes::is_permanent(pkg, &sig, &stored);
        (level.to_string(), sig, persistent)
    }

    /// `ExternalApiProvider.call`: returns `{"bundle": {...typed...}|null}`.
    pub fn external_provider_call(
        &mut self,
        ops: &mut dyn PlatformOps,
        method: Option<&str>,
        _arg: Option<&str>,
        _extras_json: Option<&str>,
        caller_package: Option<&str>,
    ) -> String {
        const API_LEVEL: i32 = 4;
        let Some(method) = method.filter(|m| !m.is_empty()) else {
            return plan(ops, json!({"bundle": Value::Null}));
        };
        let caller = caller_package.unwrap_or("");
        if matches!(method, "getNodes" | "getActiveNode" | "getNodeAccess") {
            let mut fields = vec![("apiLevel", typed_int(API_LEVEL))];
            if caller.is_empty() || caller == self.env.package_name {
                fields.push(("status", typed_string("unknown_caller")));
                return plan(ops, json!({"bundle": bundle_map(fields)}));
            }
            let (level, _sig, persistent) = self.node_access(ops, Some(caller));
            fields.push(("level", typed_string(level.clone())));
            if method == "getNodeAccess" {
                fields.push(("status", typed_string("ok")));
                fields.push(("granted", typed_bool(!level.is_empty())));
                fields.push(("persistent", typed_bool(persistent)));
                fields.push((
                    "requestAction",
                    typed_string(external_nodes::ACTION_REQUEST_ACCESS),
                ));
                return plan(ops, json!({"bundle": bundle_map(fields)}));
            }
            if level.is_empty() {
                fields.push(("status", typed_string("permission_required")));
                fields.push((
                    "requestAction",
                    typed_string(external_nodes::ACTION_REQUEST_ACCESS),
                ));
                return plan(ops, json!({"bundle": bundle_map(fields)}));
            }
            if method == "getNodes" {
                let nodes = crate::android_host::platform_nodes_list(ops, &level);
                let active = crate::android_host::platform_nodes_active_id(ops);
                let count = nodes.as_array().map(|a| a.len()).unwrap_or(0) as i32;
                let j = org_json::to_string(&json!({"nodes": nodes, "activeId": active}));
                fields.push(("status", typed_string("ok")));
                fields.push(("json", typed_string(j)));
                fields.push(("count", typed_int(count)));
                fields.push(("activeId", typed_string(active)));
                return plan(ops, json!({"bundle": bundle_map(fields)}));
            }
            let active = crate::android_host::platform_nodes_active(&mut self.state, ops, &level);
            if !active.is_object() {
                fields.push(("status", typed_string("unavailable")));
                return plan(ops, json!({"bundle": bundle_map(fields)}));
            }
            let connected = org_json::opt_bool(&active, "connected", false);
            let source = org_json::opt_string(&active, "source", "");
            let j = org_json::to_string(&active);
            fields.push(("status", typed_string("ok")));
            fields.push(("json", typed_string(j)));
            fields.push(("connected", typed_bool(connected)));
            fields.push(("source", typed_string(source)));
            return plan(ops, json!({"bundle": bundle_map(fields)}));
        }
        match method {
            "getInfo" => {
                let info = external_api_info(ops, &mut self.state);
                let st = info.get("state").cloned().unwrap_or(Value::Null);
                let b = bundle_map(vec![
                    ("json", typed_string(org_json::to_string(&info))),
                    (
                        "versionName",
                        typed_string(org_json::opt_string(&info, "versionName", "")),
                    ),
                    (
                        "versionCode",
                        typed_long(org_json::opt_long(&info, "versionCode", 0)),
                    ),
                    ("apiLevel", typed_int(API_LEVEL)),
                    (
                        "mode",
                        typed_string(org_json::opt_string(&info, "mode", "")),
                    ),
                    (
                        "connected",
                        typed_bool(org_json::opt_bool(&st, "connected", false)),
                    ),
                    ("known", typed_bool(org_json::opt_bool(&st, "known", false))),
                ]);
                plan(ops, json!({"bundle": b}))
            }
            "getState" => {
                let info = external_api_info(ops, &mut self.state);
                let st = info.get("state").cloned().unwrap_or_else(|| json!({}));
                let b = bundle_map(vec![
                    ("json", typed_string(org_json::to_string(&st))),
                    (
                        "connected",
                        typed_bool(org_json::opt_bool(&st, "connected", false)),
                    ),
                    ("known", typed_bool(org_json::opt_bool(&st, "known", false))),
                    ("mode", typed_string(org_json::opt_string(&st, "mode", ""))),
                ]);
                plan(ops, json!({"bundle": b}))
            }
            _ => plan(ops, json!({"bundle": Value::Null})),
        }
    }

    /// `ExternalApiProvider.query`: one-row cursor for `.../info` or
    /// `.../state`; `{"cursor": null}` for other paths.
    pub fn external_provider_query(
        &mut self,
        ops: &mut dyn PlatformOps,
        path: Option<&str>,
    ) -> String {
        let path = path.unwrap_or("");
        let last = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        if last != "info" && last != "state" {
            return plan(ops, json!({"cursor": Value::Null}));
        }
        let info = external_api_info(ops, &mut self.state);
        let st = info.get("state").cloned().unwrap_or_else(|| json!({}));
        let json_field = if last == "state" {
            org_json::to_string(&st)
        } else {
            org_json::to_string(&info)
        };
        let columns = [
            "json",
            "versionName",
            "versionCode",
            "apiLevel",
            "connected",
            "mode",
        ];
        let row = vec![
            typed_string(json_field),
            typed_string(org_json::opt_string(&info, "versionName", "")),
            typed_long(org_json::opt_long(&info, "versionCode", 0)),
            typed_int(4),
            typed_int(if org_json::opt_bool(&st, "connected", false) {
                1
            } else {
                0
            }),
            typed_string(org_json::opt_string(&info, "mode", "")),
        ];
        plan(
            ops,
            json!({"columns": columns, "row": row, "stateUri": "content://com.huskydg.magicv2ray.api/state"}),
        )
    }

    /// `ExternalControlReceiver.onReceive`.
    pub fn external_control_on_receive(
        &mut self,
        ops: &mut dyn PlatformOps,
        action: Option<&str>,
        intent_json: Option<&str>,
        sent_from_package: Option<&str>,
        ordered: bool,
    ) -> String {
        let action = action.unwrap_or("");
        const ACTION_GET_INFO: &str = "com.huskydg.magicv2ray.action.GET_INFO";
        const ACTION_ENGINE_CHANGED: &str = "com.huskydg.magicv2ray.action.ENGINE_CHANGED";
        if action == ACTION_GET_INFO {
            if !ordered {
                return plan(ops, json!({"handled": false}));
            }
            let info = external_api_info(ops, &mut self.state);
            let json_text = org_json::to_string(&info);
            let extras = bundle_map(vec![
                ("json", typed_string(json_text.clone())),
                ("versionName", typed_string(self.env.version_name.clone())),
                ("apiLevel", typed_int(4)),
            ]);
            return plan(
                ops,
                json!({
                    "handled": true,
                    "resultCode": -1,
                    "resultData": json_text,
                    "resultExtras": extras,
                }),
            );
        }
        if action == ACTION_ENGINE_CHANGED {
            let _ = ops.call("engine.refresh", &json!({}));
            return plan(ops, json!({"handled": true}));
        }
        if action == external_session::ACTION_DISCONNECT
            || action == external_session::ACTION_CONNECT
        {
            let mut intent = json_opt(intent_json);
            if !intent.is_object() {
                intent = json!({"action": action});
            }
            if intent.get("action").and_then(Value::as_str).is_none() {
                intent["action"] = Value::String(action.to_string());
            }
            let caller = sent_from_package.filter(|p| *p != self.env.package_name && !p.is_empty());
            let res = self.process_external(ops, &intent, caller, true);
            return plan(
                ops,
                json!({"handled": true, "request": res.unwrap_or(Value::Null)}),
            );
        }
        plan(ops, json!({"handled": false}))
    }

    pub fn external_headless_on_start(&mut self, ops: &mut dyn PlatformOps) -> String {
        ops.action(json!({"op": "startForegroundHeadless"}));
        plan(ops, json!({"attached": true}))
    }

    pub fn external_headless_on_destroy(&mut self, ops: &mut dyn PlatformOps) -> String {
        plan(ops, json!({"attached": false}))
    }

    pub fn external_prompt_on_create(
        &mut self,
        ops: &mut dyn PlatformOps,
        intent_json: Option<&str>,
        caller_package: Option<&str>,
    ) -> String {
        let intent = json_opt(intent_json);
        // Prompt: validate only; the request is queued when the user approves
        // (`external_prompt_on_action`), so a denied request never reaches the WebUI.
        let req = self.request_external(ops, &intent, caller_package, true);
        plan(
            ops,
            json!({
                "request": req.unwrap_or(Value::Null),
                "title": "Connection request",
            }),
        )
    }

    /// `ExternalPromptActivity` buttons -> Rust: `"allow"` (once), `"trust"`
    /// (always allow) or `"deny"`/`"cancel"` with the request from
    /// [`Self::external_prompt_on_create`] as JSON. Approving marks the request
    /// `approved` and queues it for the WebUI (or the headless service); denying
    /// drops its staged assets and writes the app log.
    pub fn external_prompt_on_action(
        &mut self,
        ops: &mut dyn PlatformOps,
        action: Option<&str>,
        request_json: Option<&str>,
    ) -> String {
        let action = action.unwrap_or("");
        let mut req = json_opt(request_json);
        if !req.is_object() {
            return error_plan("no request", ops);
        }
        let caller = req
            .get("caller")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let browser = org_json::opt_bool(&req, "browser", false);
        let stage_id = org_json::opt_string(&req, "stageId", "");
        match action {
            "allow" | "trust" | "auto" => {
                let trust = action == "trust";
                let auto = action == "auto";
                if trust {
                    let mut sh = AndroidSessionHost { ops: &mut *ops };
                    self.state.external.trust_approved(&mut sh, Some(&req));
                }
                if !browser && !caller.is_empty() {
                    let kind = if auto {
                        external_app_log::K_CONNECT_AUTO
                    } else if trust {
                        external_app_log::K_CONNECT_ALWAYS
                    } else {
                        external_app_log::K_CONNECT_ONCE
                    };
                    let _ = ops.call(
                        "applog.add",
                        &json!({"pkg": caller, "kind": kind, "detail": ""}),
                    );
                }
                if let Some(obj) = req.as_object_mut() {
                    obj.insert("approved".into(), Value::Bool(true));
                    obj.insert("cold".into(), Value::Bool(!self.state.activity_alive));
                }
                let mut sh = AndroidSessionHost { ops: &mut *ops };
                self.state.external.queue(&mut sh, &req);
                if self.state.activity_alive {
                    ops.action(json!({
                        "op": "evalJs",
                        "js": "window.checkExternalRequest&&window.checkExternalRequest()"
                    }));
                } else {
                    self.state.external.notify_pending(&mut sh, &req);
                    ops.action(json!({"op": "openMainReview"}));
                }
                plan(
                    ops,
                    json!({
                        "action": "allow",
                        "approved": true,
                        "queued": true,
                        "cold": !self.state.activity_alive,
                    }),
                )
            }
            "deny" | "cancel" => {
                if !stage_id.is_empty() {
                    let mut sh = AndroidSessionHost { ops: &mut *ops };
                    self.state.external.discard_stage(&mut sh, &stage_id);
                }
                if action == "deny" && !browser && !caller.is_empty() {
                    let _ = ops.call(
                        "applog.add",
                        &json!({"pkg": caller, "kind": external_app_log::K_CONNECT_DENIED, "detail": ""}),
                    );
                }
                plan(
                    ops,
                    json!({"action": "deny", "approved": false, "cancelled": true}),
                )
            }
            _ => error_plan("bad action", ops),
        }
    }

    fn node_access_reply_fields(
        granted: bool,
        level: &str,
        persistent: bool,
        error: Option<&str>,
    ) -> Map<String, Value> {
        let mut extras = vec![
            ("granted", typed_bool(granted)),
            ("level", typed_string(level)),
            ("persistent", typed_bool(persistent)),
        ];
        if let Some(e) = error {
            extras.push(("error", typed_string(e)));
        }
        let mut m = Map::new();
        m.insert("granted".into(), Value::Bool(granted));
        m.insert("level".into(), Value::String(level.to_string()));
        m.insert("persistent".into(), Value::Bool(persistent));
        m.insert(
            "error".into(),
            match error {
                Some(e) => Value::String(e.to_string()),
                None => Value::Null,
            },
        );
        m.insert("resultExtras".into(), bundle_map(extras));
        m
    }

    pub fn external_node_access_on_create(
        &mut self,
        ops: &mut dyn PlatformOps,
        intent_json: Option<&str>,
        caller_package: Option<&str>,
    ) -> String {
        let intent = json_opt(intent_json);
        let extras = intent.get("extras").cloned().unwrap_or(Value::Null);
        let caller = caller_package
            .map(str::to_string)
            .or_else(|| opt_str(&intent, "caller").map(str::to_string))
            .unwrap_or_default();
        let label = {
            let mut sh = AndroidSessionHost { ops: &mut *ops };
            if caller.is_empty() {
                String::new()
            } else {
                sh.label_of(&caller)
            }
        };
        let level = opt_str(&extras, external_nodes::EXTRA_LEVEL)
            .or_else(|| opt_str(&intent, "level"))
            .unwrap_or(external_nodes::LEVEL_ANONYMOUS);
        let requested: &str = external_nodes::clean_level(level);
        if caller.is_empty() {
            let mut m = Self::node_access_reply_fields(false, "", false, Some("unknown_caller"));
            m.insert("done".into(), Value::Bool(true));
            m.insert("caller".into(), Value::String(caller));
            m.insert("label".into(), Value::String(label));
            m.insert(
                "requestedLevel".into(),
                Value::String(requested.to_string()),
            );
            return plan(ops, Value::Object(m));
        }
        // Already allowed for what was asked? Reply at once (reference
        // ExternalNodeAccessActivity.onCreate).
        let (have, _sig, persistent) = self.node_access(ops, Some(&caller));
        let sufficient = !have.is_empty()
            && !(requested == external_nodes::LEVEL_FULL
                && have == external_nodes::LEVEL_ANONYMOUS);
        if sufficient {
            let mut m = Self::node_access_reply_fields(true, &have, persistent, None);
            m.insert("done".into(), Value::Bool(true));
            m.insert("caller".into(), Value::String(caller));
            m.insert("label".into(), Value::String(label));
            m.insert(
                "requestedLevel".into(),
                Value::String(requested.to_string()),
            );
            return plan(ops, Value::Object(m));
        }
        plan(
            ops,
            json!({
                "done": false,
                "caller": caller,
                "label": label,
                "requestedLevel": requested,
                "levels": [external_nodes::LEVEL_ANONYMOUS, external_nodes::LEVEL_FULL],
                "requestAction": external_nodes::ACTION_REQUEST_ACCESS,
            }),
        )
    }

    /// `ExternalNodeAccessActivity` buttons -> Rust: `"grant"` (with `always`
    /// and the chosen `level`) or `"cancel"` for `caller_package`. Writes the
    /// permanent grant preference or records a 10-minute once grant in memory
    /// and returns the activity result extras.
    pub fn external_node_access_on_action(
        &mut self,
        ops: &mut dyn PlatformOps,
        action: Option<&str>,
        always: bool,
        level: Option<&str>,
        caller_package: Option<&str>,
    ) -> String {
        let action = action.unwrap_or("");
        let caller = caller_package.unwrap_or("");
        let level = external_nodes::clean_level(level.unwrap_or(""));
        if action == "cancel" {
            let mut m = Self::node_access_reply_fields(false, "", false, None);
            m.insert("action".into(), Value::String("cancel".into()));
            return plan(ops, Value::Object(m));
        }
        if action != "grant" {
            let mut m = Self::node_access_reply_fields(false, "", false, Some("bad_request"));
            m.insert("action".into(), Value::String("cancel".into()));
            return plan(ops, Value::Object(m));
        }
        if caller.is_empty() {
            let mut m = Self::node_access_reply_fields(false, "", false, Some("unknown_caller"));
            m.insert("action".into(), Value::String("grant".into()));
            return plan(ops, Value::Object(m));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let sig = {
            let mut sh = AndroidSessionHost { ops: &mut *ops };
            external_session::ExternalSession::signature(&mut sh, caller)
        };
        let mut ok = !sig.is_empty();
        if ok && always {
            let old = {
                let mut sh = AndroidSessionHost { ops: &mut *ops };
                sh.pref_get(external_nodes::PREFS, caller)
            };
            match external_nodes::grant_permanent(old.as_deref(), &sig, level, now) {
                Some(value) => {
                    let mut sh = AndroidSessionHost { ops: &mut *ops };
                    sh.pref_put(external_nodes::PREFS, caller, &value);
                }
                None => ok = false,
            }
        } else if ok && !level.is_empty() {
            self.state.once_grants.grant(caller, level, &sig, now);
        }
        if ok {
            let kind = if always {
                external_app_log::K_NODES_ALWAYS
            } else {
                external_app_log::K_NODES_ONCE
            };
            let _ = ops.call(
                "applog.add",
                &json!({"pkg": caller, "kind": kind, "detail": level}),
            );
        }
        let out_level = if ok { level } else { "" };
        let persistent = ok && always;
        let err = if ok { None } else { Some("grant_failed") };
        let mut m = Self::node_access_reply_fields(ok, out_level, persistent, err);
        m.insert("action".into(), Value::String("grant".into()));
        plan(ops, Value::Object(m))
    }

    pub fn provider_browser_on_create(
        &mut self,
        ops: &mut dyn PlatformOps,
        intent_json: Option<&str>,
    ) -> String {
        let intent = json_opt(intent_json);
        let data = opt_str(&intent, "data").unwrap_or("");
        let url = external_nodes::query_param(data, "url").unwrap_or_else(|| data.to_string());
        let category = external_nodes::query_param(data, "category").unwrap_or_default();
        plan(ops, json!({"url": url, "category": category}))
    }

    // ---------------------------------------------------------- RemoteWebService

    pub fn remote_web_on_start(&mut self, ops: &mut dyn PlatformOps) -> String {
        let text = remote_runtime::read_datadir_file(ops, crate::remote_config::FILE_NAME)
            .unwrap_or_default();
        let cfg = RemoteConfig::from_json(&text);
        if !cfg.is_usable() {
            self.stop_remote_server();
            self.state.remote_listening = false;
            self.remote_error.clear();
            ops.action(json!({"op": "stopSelf"}));
            return plan(ops, json!({"usable": false, "ret": 2, "error": ""}));
        }
        self.stop_remote_server();
        self.remote_error.clear();
        let mut listening = false;
        if let Some(platform) = ops.remote_platform() {
            let env = platform.env();
            let cfg_file =
                std::path::PathBuf::from(env.datadir()).join(crate::remote_config::FILE_NAME);
            let apk = match platform.call("app.source_dir", &json!({})) {
                Value::String(s) if !s.is_empty() => s,
                _ => format!("{}/app.apk", env.moddir()),
            };
            let engine =
                std::sync::Arc::new(remote_runtime::AndroidRemoteEngine::new(platform.clone()));
            let assets = std::sync::Arc::new(remote_runtime::ApkAssets::new(apk));
            let log_platform = platform.clone();
            let log: crate::remote_http::LogFn = std::sync::Arc::new(move |m| {
                let _ = log_platform.call("remote.log", &json!({"msg": m}));
            });
            match remote_runtime::start_server(engine, cfg.clone(), cfg_file, assets, log) {
                Ok(handle) => {
                    self.remote_server = Some(handle);
                    listening = true;
                }
                Err(e) => {
                    self.remote_error = e;
                }
            }
        } else {
            // Non-Android stub / host tests: plan only, no socket is bound.
            listening = true;
        }
        self.state.remote_listening = listening;
        ops.action(json!({"op": "startForegroundRemote"}));
        ops.action(json!({
            "op": "remoteWebStart",
            "port": cfg.port,
            "bind": cfg.bind,
            "enabled": cfg.enabled,
            "listening": listening,
        }));
        plan(
            ops,
            json!({
                "usable": true,
                "ret": 1,
                "port": cfg.port,
                "bind": cfg.bind,
                "listening": listening,
                "error": self.remote_error.clone(),
            }),
        )
    }

    fn stop_remote_server(&mut self) {
        if let Some(mut handle) = self.remote_server.take() {
            handle.stop();
        }
    }

    pub fn remote_web_on_destroy(&mut self, ops: &mut dyn PlatformOps) -> String {
        self.stop_remote_server();
        self.state.remote_listening = false;
        ops.action(json!({"op": "remoteWebStop"}));
        plan(ops, json!({"listening": false}))
    }

    // ---------------------------------------------------------- UpdateJobService

    fn auto_update_enabled(&mut self, ops: &mut dyn PlatformOps) -> bool {
        match ops.call(
            "prefs.get",
            &json!({"name": update_check::PREFS, "key": update_check::K_AUTO}),
        ) {
            Value::Null => update_check::DEFAULT_AUTO,
            Value::String(s) => s != "0" && !s.eq_ignore_ascii_case("false"),
            Value::Bool(b) => b,
            other => other
                .as_i64()
                .map(|n| n != 0)
                .unwrap_or(update_check::DEFAULT_AUTO),
        }
    }

    pub fn update_job_on_start(&mut self, ops: &mut dyn PlatformOps) -> String {
        let auto = self.auto_update_enabled(ops);
        let _ = ops.call("update.sync_job", &json!({"auto": auto}));
        if !auto {
            return plan(ops, json!({"work": false}));
        }
        let env = ops.env();
        let cur = update_check::CurrentVersion::new(env.version_name, env.version_code);
        let _ = cur;
        plan(ops, json!({"work": true}))
    }

    pub fn update_job_run(&mut self, ops: &mut dyn PlatformOps) -> String {
        // `update.check` (platform) returns the UpdateChecker.check result JSON.
        let result = ops.call("update.check", &json!({}));
        let json_text = if result.is_string() {
            result.as_str().unwrap_or("{}").to_string()
        } else if result.is_object() {
            org_json::to_string(&result)
        } else {
            "{}".to_string()
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let _ = ops.call(
            "prefs.put",
            &json!({"name": update_check::PREFS, "key": update_check::K_LAST_CHECK, "value": now.to_string()}),
        );
        let _ = ops.call(
            "prefs.put",
            &json!({"name": update_check::PREFS, "key": update_check::K_LAST_RESULT, "value": json_text}),
        );
        let v = crate::remote_json::parse(&json_text).unwrap_or(Value::Null);
        let seen_code = ops
            .call(
                "prefs.get",
                &json!({"name": update_check::PREFS, "key": update_check::K_NOTIFIED}),
            )
            .as_str()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(0);
        let seen_ver = ops
            .call(
                "prefs.get",
                &json!({"name": update_check::PREFS, "key": update_check::K_NOTIFIED_VER}),
            )
            .as_str()
            .unwrap_or("")
            .to_string();
        // real `UpdateChecker.check` results use `available` / `versionCode`; the
        // older fake/contract spelling (`hasUpdate` / `code`) stays accepted.
        let has_update = org_json::opt_bool(&v, "ok", false)
            && (org_json::opt_bool(&v, "available", false)
                || org_json::opt_bool(&v, "hasUpdate", false));
        let code = if v.get("versionCode").is_some() {
            org_json::opt_long(&v, "versionCode", 0)
        } else {
            org_json::opt_long(&v, "code", 0)
        };
        let version = org_json::opt_string(&v, "version", "");
        let notify = has_update
            && update_check::should_notify(
                seen_code,
                &seen_ver,
                code,
                &version,
                self.state.activity_resumed,
            );
        if notify {
            ops.action(json!({"op": "notifyUpdate", "version": version, "code": code}));
        }
        ops.action(json!({"op": "evalJs", "js": "window.onUpdateInfo&&window.onUpdateInfo()"}));
        plan(ops, json!({"result": v, "notified": notify}))
    }

    pub fn update_job_on_stop(&mut self, ops: &mut dyn PlatformOps) -> String {
        plan(ops, json!({"retry": false}))
    }

    // ---------------------------------------------------------- SubUpdateJobService

    pub fn subupdate_job_on_start(&mut self, ops: &mut dyn PlatformOps) -> String {
        let mode = ops.call(
            "prefs.get",
            &json!({"name": crate::app_prefs::RUN_MODE_PREFS, "key": crate::app_prefs::RUN_MODE_KEY}),
        );
        let nonroot = mode
            .as_str()
            .map(|m| crate::app_prefs::is_non_root(Some(m)))
            .unwrap_or(false);
        if !nonroot {
            let _ = ops.call("subupdate.sync_job", &json!({}));
            return plan(ops, json!({"work": false}));
        }
        if SUBUPDATE_RUNNING
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return plan(ops, json!({"work": false}));
        }
        SUBUPDATE_STOPPED.store(false, Ordering::SeqCst);
        plan(ops, json!({"work": true}))
    }

    pub fn subupdate_job_run(&mut self, ops: &mut dyn PlatformOps) -> String {
        struct ClearRunning;
        impl Drop for ClearRunning {
            fn drop(&mut self) {
                SUBUPDATE_RUNNING.store(false, Ordering::SeqCst);
            }
        }
        let _clear = ClearRunning;
        let env = ops.env();
        let layout = env.layout();
        let running = self.state.vpn.service_present && self.state.vpn.engine_up;
        let mut socks_spec: Option<String> = None;
        let mut fetch = |url: &str| -> Option<String> {
            if let Some(body) = sub_update_request(ops, url, "") {
                return Some(body);
            }
            if !running {
                return None;
            }
            if socks_spec.is_none() {
                let mut fresh = || call_opt_string(ops, "socks.fresh", json!({}));
                socks_spec = Some(nonroot_env::socks_loopback_with_file(
                    &layout.socks_loopback_file(),
                    &mut fresh,
                ));
            }
            sub_update_request(ops, url, socks_spec.as_deref().unwrap_or(""))
        };
        let result = crate::sub_updater::update_all(&layout.datadir(), &mut fetch, &|| {
            SUBUPDATE_STOPPED.load(Ordering::SeqCst)
        });
        match result {
            Ok(()) => plan(ops, json!({"ok": true})),
            Err(error) => plan(ops, json!({"ok": false, "error": error})),
        }
    }

    // ---------------------------------------------------------- HotspotService

    pub fn hotspot_contract_version(&mut self) -> i32 {
        shizuku_hotspot::CONTRACT_VERSION
    }

    pub fn hotspot_check_compatibility(&mut self, ops: &mut dyn PlatformOps) -> String {
        let s = {
            let mut host = AndroidHotspotHost { ops: &mut *ops };
            host.check_compatibility()
        };
        if s.is_empty() {
            let env = ops.env();
            shizuku_hotspot::compat_json(env.sdk, 2000, true, None, true, true)
        } else {
            s
        }
    }

    pub fn hotspot_prepare(&mut self, ops: &mut dyn PlatformOps, options: Option<&str>) -> String {
        let mut host = AndroidHotspotHost { ops };
        host.prepare(options.unwrap_or(""))
    }

    pub fn hotspot_activate(&mut self, ops: &mut dyn PlatformOps) -> String {
        let mut host = AndroidHotspotHost { ops };
        host.activate()
    }

    pub fn hotspot_stop(&mut self, ops: &mut dyn PlatformOps) -> String {
        let reply = {
            let mut host = AndroidHotspotHost { ops: &mut *ops };
            self.state.hotspot_session.stop(&mut host)
        };
        plan(
            ops,
            json!({"code": reply.code, "out": reply.out, "err": reply.err}),
        )
    }

    pub fn hotspot_get_status(&mut self, ops: &mut dyn PlatformOps) -> String {
        let s = match ops.call("hotspot.status", &json!({})) {
            Value::String(s) if !s.is_empty() => s,
            Value::Object(_) => {
                let v = ops.call("hotspot.status", &json!({}));
                org_json::to_string(&v)
            }
            _ => {
                let (want_wifi, want_usb) = (true, false);
                shizuku_hotspot::status_json(
                    &self.state.hotspot_session.state,
                    &self.state.hotspot_session.detail,
                    None,
                    0,
                    0,
                    0,
                    0,
                    want_wifi,
                    want_usb,
                    &[],
                )
            }
        };
        plan(ops, json!({"status": s}))
    }

    pub fn hotspot_destroy(&mut self, ops: &mut dyn PlatformOps) -> String {
        let _ = ops.call("hotspot.destroy", &json!({}));
        self.state.hotspot_session = shizuku_hotspot::HotspotSession::new();
        plan(ops, json!({"destroyed": true}))
    }

    /// `ksu.hotspotStart(options, callback)` worker (run off the UI thread):
    /// drives [`shizuku_hotspot::HotspotSession::do_start`] over the platform
    /// adapters and delivers `(code, out, err)` to the JS callback. Without a
    /// bundled Shizuku/ADB transport this fails cleanly with the matching code
    /// (`adb_not_paired` / `failed`).
    pub fn hotspot_bridge_start(
        &mut self,
        ops: &mut dyn PlatformOps,
        options: Option<&str>,
        callback: Option<&str>,
    ) -> String {
        let reply = {
            let mut host = AndroidHotspotHost { ops: &mut *ops };
            self.state.hotspot_session.do_start(&mut host, options)
        };
        let cb = callback.unwrap_or("");
        if ksu_bridge::valid_callback(Some(cb)) {
            ops.action(json!({
                "op": "evalJs",
                "js": ksu_bridge::deliver_js(cb, reply.code, &reply.out, &reply.err),
            }));
        }
        plan(
            ops,
            json!({"code": reply.code, "out": reply.out, "err": reply.err}),
        )
    }

    /// `ksu.hotspotStop(callback)` worker.
    pub fn hotspot_bridge_stop(
        &mut self,
        ops: &mut dyn PlatformOps,
        callback: Option<&str>,
    ) -> String {
        let reply = {
            let mut host = AndroidHotspotHost { ops: &mut *ops };
            self.state.hotspot_session.stop(&mut host)
        };
        let cb = callback.unwrap_or("");
        if ksu_bridge::valid_callback(Some(cb)) {
            ops.action(json!({
                "op": "evalJs",
                "js": ksu_bridge::deliver_js(cb, reply.code, &reply.out, &reply.err),
            }));
        }
        plan(
            ops,
            json!({"code": reply.code, "out": reply.out, "err": reply.err}),
        )
    }

    // ---------------------------------------------------------- ADB pairing

    pub fn adb_pairing_on_start(
        &mut self,
        ops: &mut dyn PlatformOps,
        action: Option<&str>,
        code: Option<&str>,
    ) -> String {
        let action = action.unwrap_or("");
        if action == crate::adb_ports::ACTION_PAIR_STOP {
            ops.action(json!({"op": "stopAdbPairing"}));
            return plan(ops, json!({"action": "stop"}));
        }
        let code = crate::adb_ports::parse_pairing_code(code);
        ops.action(json!({"op": "startForegroundAdbPairing", "code": code}));
        plan(ops, json!({"action": "start", "code": code}))
    }

    pub fn adb_pair_reply_on_receive(
        &mut self,
        ops: &mut dyn PlatformOps,
        port: i32,
        code: Option<&str>,
    ) -> String {
        use crate::adb_ports::PairReplyPlan;
        match crate::adb_ports::pair_reply_plan(port, code) {
            PairReplyPlan::Closed => plan(ops, json!({"action": "closed"})),
            PairReplyPlan::NoCode => plan(ops, json!({"action": "noCode"})),
            PairReplyPlan::Pair { port, code } => {
                ops.action(json!({"op": "adbPair", "port": port, "code": code}));
                plan(ops, json!({"action": "pair", "port": port}))
            }
        }
    }

    pub fn adb_pair_activity_on_create(
        &mut self,
        ops: &mut dyn PlatformOps,
        intent_json: Option<&str>,
    ) -> String {
        let intent = json_opt(intent_json);
        let extras = intent.get("extras").cloned().unwrap_or(Value::Null);
        let service = opt_str(&extras, "service_name")
            .or_else(|| opt_str(&extras, "serviceName"))
            .unwrap_or("")
            .to_string();
        let password = opt_str(&extras, "password").unwrap_or("").to_string();
        plan(
            ops,
            json!({"serviceName": service, "hasPassword": !password.is_empty()}),
        )
    }

    // ---------------------------------------------------------- receivers

    pub fn stop_proxy_on_receive(
        &mut self,
        ops: &mut dyn PlatformOps,
        action: Option<&str>,
    ) -> String {
        const ACTION_STOP: &str = "com.huskydg.magicv2ray.STOP_PROXY";
        if action != Some(ACTION_STOP) {
            return plan(ops, json!({"handled": false}));
        }
        let _ = ops.call("engine.stop", &json!({}));
        ops.action(json!({
            "op": "evalJs",
            "js": "window.onEngineStatus&&window.onEngineStatus()"
        }));
        plan(ops, json!({"handled": true, "stopped": true}))
    }

    pub fn apk_install_on_receive(
        &mut self,
        ops: &mut dyn PlatformOps,
        action: Option<&str>,
        status: i32,
        message: Option<&str>,
        has_confirm: bool,
    ) -> String {
        if action != Some(crate::apk_installer::ACTION_RESULT) {
            return plan(ops, json!({"handled": false}));
        }
        let msg = message.filter(|m| !m.is_empty());
        let (mut kind, mut event) = apk_receiver_event(status, msg);
        if kind == "confirm" {
            if has_confirm {
                ops.action(json!({"op": "startConfirmInstall"}));
            } else {
                kind = "failed";
                event = crate::apk_installer::error_event(
                    "failed",
                    "the system gave no confirmation screen",
                );
            }
        }
        ops.action(json!({"op": "apkEvent", "json": event}));
        plan(ops, json!({"handled": true, "kind": kind, "event": event}))
    }

    pub fn hotspot_binder_on_receive(
        &mut self,
        ops: &mut dyn PlatformOps,
        intent_json: Option<&str>,
    ) -> String {
        let intent = json_opt(intent_json);
        let reply = ops.call("hotspot.binder_received", &json!({"intent": intent}));
        plan(ops, json!({"handled": true, "reply": reply}))
    }

    pub fn hotspot_binder_on_call(
        &mut self,
        ops: &mut dyn PlatformOps,
        method: Option<&str>,
        arg: Option<&str>,
    ) -> String {
        let reply = ops.call(
            "hotspot.binder_call",
            &json!({"method": method.unwrap_or(""), "arg": arg.unwrap_or("")}),
        );
        plan(ops, json!({"reply": reply}))
    }
}

// ------------------------------------------------------------------ non-Android stub

/// Minimal non-Android stub of the JNI entry points: same names as the
/// `Java_com_huskydg_magicv2ray_NativeBridge_*` exported symbols, with plain
/// Rust signatures over a global [`Engine`] + [`crate::android_host::StubOps`].
#[cfg(not(target_os = "android"))]
pub mod stub {
    use super::*;
    use crate::android_host::StubOps;
    use std::sync::{Mutex, OnceLock};

    fn with_engine<F: FnOnce(&mut Engine, &mut StubOps) -> String>(f: F) -> String {
        static ENGINE: OnceLock<Mutex<Engine>> = OnceLock::new();
        let mut ops = StubOps::new();
        let mut guard = ENGINE
            .get_or_init(|| Mutex::new(Engine::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        f(&mut guard, &mut ops)
    }

    /// Mirrors `Java_com_huskydg_magicv2ray_NativeBridge_nativeBridgeInfo`.
    pub fn native_bridge_info() -> String {
        super::handlers::bridge_info()
    }
    pub fn native_mask_log_text(text: &str) -> String {
        super::handlers::mask_log_text(text)
    }
    pub fn native_redact_config(raw: &str) -> String {
        super::handlers::redact_config(raw)
    }
    pub fn native_update_no_cache_url(address: &str, now_ms: i64) -> String {
        super::handlers::update_no_cache_url(address, now_ms)
    }
    pub fn native_uid_lookup_reply(
        line: Option<&str>,
        sdk_int: i32,
        peer_is_owner: bool,
        owner_uid: i64,
    ) -> String {
        super::handlers::uid_lookup_reply(line, sdk_int, peer_is_owner, owner_uid)
    }

    pub fn native_attach(_context: Option<&str>, env_json: Option<&str>) -> String {
        with_engine(|e, _| e.attach(env_json))
    }
    pub fn activity_on_create(restored: bool, intent_json: Option<&str>) -> String {
        with_engine(|e, ops| e.activity_on_create(ops, restored, intent_json))
    }
    pub fn activity_on_resume() -> String {
        with_engine(|e, ops| e.activity_on_resume(ops))
    }
    pub fn activity_on_pause() -> String {
        with_engine(|e, ops| e.activity_on_pause(ops))
    }
    pub fn activity_on_new_intent(intent_json: Option<&str>) -> String {
        with_engine(|e, ops| e.activity_on_new_intent(ops, intent_json))
    }
    pub fn activity_on_destroy() -> String {
        with_engine(|e, ops| e.activity_on_destroy(ops))
    }
    pub fn ksu_call(method: &str, args_json: Option<&str>) -> String {
        with_engine(|e, ops| e.ksu_call(ops, method, args_json))
    }
    pub fn ksu_exec(
        command: Option<&str>,
        options: Option<&str>,
        callback: Option<&str>,
    ) -> String {
        with_engine(|e, ops| e.ksu_exec(ops, command, options, callback))
    }
    pub fn ksu_list_packages(ptype: Option<&str>) -> String {
        with_engine(|e, ops| e.ksu_list_packages(ops, ptype))
    }
    pub fn ksu_get_packages_info(names_json: Option<&str>) -> String {
        with_engine(|e, ops| e.ksu_get_packages_info(ops, names_json))
    }
    pub fn ksu_read_clipboard() -> String {
        with_engine(|e, ops| e.ksu_read_clipboard(ops))
    }
    pub fn ksu_write_clipboard(text: Option<&str>) -> String {
        with_engine(|e, ops| e.ksu_write_clipboard(ops, text))
    }
    pub fn ksu_storage_dir(which: Option<&str>) -> String {
        with_engine(|e, ops| e.ksu_storage_dir(ops, which))
    }
    pub fn ksu_set_mode(mode: Option<&str>) -> String {
        with_engine(|e, ops| e.ksu_set_mode(ops, mode))
    }
    pub fn vpn_on_create() -> String {
        with_engine(|e, ops| e.vpn_on_create(ops))
    }
    pub fn vpn_on_start_command(
        action: Option<&str>,
        intent_present: bool,
        tun_present: bool,
        starting: bool,
        can_auto_start: bool,
    ) -> String {
        with_engine(|e, ops| {
            e.vpn_on_start_command(
                ops,
                action,
                intent_present,
                tun_present,
                starting,
                can_auto_start,
            )
        })
    }
    pub fn vpn_on_revoke() -> String {
        with_engine(|e, ops| e.vpn_on_revoke(ops))
    }
    pub fn vpn_on_destroy() -> String {
        with_engine(|e, ops| e.vpn_on_destroy(ops))
    }
    pub fn vpn_set_service_state(
        present: bool,
        state_name: Option<&str>,
        detail: Option<&str>,
    ) -> String {
        with_engine(|e, ops| e.vpn_set_service_state(ops, present, state_name, detail))
    }
    pub fn vpn_build_tun_plan(
        settings_json: Option<&str>,
        routed: bool,
        sdk: i32,
        package_name: &str,
        excluded_apps_json: Option<&str>,
    ) -> String {
        with_engine(|e, ops| {
            e.vpn_build_tun_plan(
                ops,
                settings_json,
                routed,
                sdk,
                package_name,
                excluded_apps_json,
            )
        })
    }
    pub fn vpn_proxy_control(verb: &str) -> String {
        with_engine(|e, ops| e.vpn_proxy_control(ops, verb))
    }
    pub fn vpn_on_network_kind(kind: i32) -> String {
        with_engine(|e, ops| e.vpn_on_network_kind(ops, kind))
    }
    pub fn vpn_apply_network() -> String {
        with_engine(|e, ops| e.vpn_apply_network(ops))
    }
    pub fn vpn_prepare_bring_up() -> String {
        with_engine(|e, ops| e.vpn_prepare_bring_up(ops))
    }
    pub fn vpn_prepare_resume() -> String {
        with_engine(|e, ops| e.vpn_prepare_resume(ops))
    }
    pub fn vpn_prepare_xray() -> String {
        with_engine(|e, ops| e.vpn_prepare_xray(ops))
    }
    pub fn vpn_suspend_plan() -> String {
        with_engine(|e, ops| e.vpn_suspend_plan(ops))
    }
    pub fn vpn_engine_exited(code: i32) -> String {
        with_engine(|e, ops| e.vpn_engine_exited(ops, code))
    }
    pub fn notif_content(
        standby: bool,
        speed: Option<&str>,
        totals: Option<&str>,
        meter_running: bool,
    ) -> String {
        with_engine(|e, ops| e.notif_content(ops, standby, speed, totals, meter_running))
    }
    pub fn logs_build_zip(files_json: Option<&str>) -> String {
        with_engine(|e, ops| e.logs_build_zip(ops, files_json))
    }
    pub fn tile_refresh() -> String {
        with_engine(|e, ops| e.tile_refresh(ops))
    }
    pub fn tile_click(tile_state: i32) -> String {
        with_engine(|e, ops| e.tile_click(ops, tile_state))
    }
    pub fn external_provider_call(
        method: Option<&str>,
        arg: Option<&str>,
        extras_json: Option<&str>,
        caller_package: Option<&str>,
    ) -> String {
        with_engine(|e, ops| {
            e.external_provider_call(ops, method, arg, extras_json, caller_package)
        })
    }
    pub fn external_provider_query(path: Option<&str>) -> String {
        with_engine(|e, ops| e.external_provider_query(ops, path))
    }
    pub fn external_control_on_receive(
        action: Option<&str>,
        intent_json: Option<&str>,
        sent_from_package: Option<&str>,
        ordered: bool,
    ) -> String {
        with_engine(|e, ops| {
            e.external_control_on_receive(ops, action, intent_json, sent_from_package, ordered)
        })
    }
    pub fn external_headless_on_start() -> String {
        with_engine(|e, ops| e.external_headless_on_start(ops))
    }
    pub fn external_headless_on_destroy() -> String {
        with_engine(|e, ops| e.external_headless_on_destroy(ops))
    }
    pub fn external_prompt_on_create(
        intent_json: Option<&str>,
        caller_package: Option<&str>,
    ) -> String {
        with_engine(|e, ops| e.external_prompt_on_create(ops, intent_json, caller_package))
    }
    pub fn external_node_access_on_create(
        intent_json: Option<&str>,
        caller_package: Option<&str>,
    ) -> String {
        with_engine(|e, ops| e.external_node_access_on_create(ops, intent_json, caller_package))
    }
    pub fn external_prompt_on_action(action: Option<&str>, request_json: Option<&str>) -> String {
        with_engine(|e, ops| e.external_prompt_on_action(ops, action, request_json))
    }
    pub fn external_node_access_on_action(
        action: Option<&str>,
        always: bool,
        level: Option<&str>,
        caller_package: Option<&str>,
    ) -> String {
        with_engine(|e, ops| {
            e.external_node_access_on_action(ops, action, always, level, caller_package)
        })
    }
    pub fn provider_browser_on_create(intent_json: Option<&str>) -> String {
        with_engine(|e, ops| e.provider_browser_on_create(ops, intent_json))
    }
    pub fn remote_web_on_start() -> String {
        with_engine(|e, ops| e.remote_web_on_start(ops))
    }
    pub fn remote_web_on_destroy() -> String {
        with_engine(|e, ops| e.remote_web_on_destroy(ops))
    }
    pub fn update_job_on_start() -> String {
        with_engine(|e, ops| e.update_job_on_start(ops))
    }
    pub fn update_job_run() -> String {
        with_engine(|e, ops| e.update_job_run(ops))
    }
    pub fn update_job_on_stop() -> String {
        with_engine(|e, ops| e.update_job_on_stop(ops))
    }
    pub fn apk_install_run() -> String {
        let mut ops = crate::android_host::StubOps::new();
        let mut events: Vec<String> = Vec::new();
        crate::update_runtime::install_update_platform(&mut ops, &mut |e| {
            events.push(e.to_string())
        })
    }
    pub fn apk_install_cancel() -> String {
        crate::update_runtime::cancel_install();
        r#"{"ok":true}"#.to_string()
    }
    pub fn hotspot_contract_version() -> i32 {
        static ENGINE: OnceLock<Mutex<Engine>> = OnceLock::new();
        let mut guard = ENGINE
            .get_or_init(|| Mutex::new(Engine::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.hotspot_contract_version()
    }
    pub fn hotspot_check_compatibility() -> String {
        with_engine(|e, ops| e.hotspot_check_compatibility(ops))
    }
    pub fn hotspot_prepare(options: Option<&str>) -> String {
        with_engine(|e, ops| e.hotspot_prepare(ops, options))
    }
    pub fn hotspot_activate() -> String {
        with_engine(|e, ops| e.hotspot_activate(ops))
    }
    pub fn hotspot_stop() -> String {
        with_engine(|e, ops| e.hotspot_stop(ops))
    }
    pub fn hotspot_get_status() -> String {
        with_engine(|e, ops| e.hotspot_get_status(ops))
    }
    pub fn hotspot_destroy() -> String {
        with_engine(|e, ops| e.hotspot_destroy(ops))
    }
    pub fn hotspot_start_run(options: Option<&str>, callback: Option<&str>) -> String {
        with_engine(|e, ops| e.hotspot_bridge_start(ops, options, callback))
    }
    pub fn hotspot_stop_run(callback: Option<&str>) -> String {
        with_engine(|e, ops| e.hotspot_bridge_stop(ops, callback))
    }
    pub fn adb_pairing_on_start(action: Option<&str>, code: Option<&str>) -> String {
        with_engine(|e, ops| e.adb_pairing_on_start(ops, action, code))
    }
    pub fn adb_pair_reply_on_receive(port: i32, code: Option<&str>) -> String {
        with_engine(|e, ops| e.adb_pair_reply_on_receive(ops, port, code))
    }
    pub fn adb_pair_activity_on_create(intent_json: Option<&str>) -> String {
        with_engine(|e, ops| e.adb_pair_activity_on_create(ops, intent_json))
    }
    pub fn stop_proxy_on_receive(action: Option<&str>) -> String {
        with_engine(|e, ops| e.stop_proxy_on_receive(ops, action))
    }
    pub fn apk_install_on_receive(
        action: Option<&str>,
        status: i32,
        message: Option<&str>,
        has_confirm: bool,
    ) -> String {
        with_engine(|e, ops| e.apk_install_on_receive(ops, action, status, message, has_confirm))
    }
    pub fn hotspot_binder_on_receive(intent_json: Option<&str>) -> String {
        with_engine(|e, ops| e.hotspot_binder_on_receive(ops, intent_json))
    }
    pub fn hotspot_binder_on_call(method: Option<&str>, arg: Option<&str>) -> String {
        with_engine(|e, ops| e.hotspot_binder_on_call(ops, method, arg))
    }
}

/// The bridge implementation for the current target: the JNI symbols on
/// Android, [`stub`] elsewhere.
#[cfg(target_os = "android")]
pub use crate::jni_bridge as platform;
#[cfg(not(target_os = "android"))]
pub use stub as platform;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::android_host::test_support::FakeOps;
    use crate::ksu_bridge::ExecResult;

    fn ops_root() -> FakeOps {
        FakeOps::new().with_env(FakeOps::ops_with_env(false))
    }
    fn ops_nonroot() -> FakeOps {
        FakeOps::new().with_env(FakeOps::ops_with_env(true))
    }

    #[test]
    fn handlers_and_host_stub_agree() {
        let info = handlers::bridge_info();
        assert_eq!(info, platform::native_bridge_info());
        let v = crate::remote_json::parse(&info).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["bridge"], 2);
        assert_eq!(v["library"], "mv2r_android");
        assert_eq!(v["modules"].as_array().unwrap().len(), 38);
        assert!(info.contains("\"android_host\""));
        assert!(info.contains("\"ksu_bridge\""));

        let uuid = "11111111-2222-3333-4444-555555555555";
        assert_eq!(
            platform::native_mask_log_text(&format!("id={uuid}")),
            "id=xxxxx"
        );
        let cfg = format!(r#"{{"outbounds":[{{"id":"{uuid}","password":"secret"}}]}}"#);
        let redacted = platform::native_redact_config(&cfg);
        assert!(!redacted.contains(uuid));
        assert!(!redacted.contains("secret"));
        assert!(redacted.contains("xxxxx"));

        assert_eq!(
            platform::native_update_no_cache_url("https://a/b.json#f", 123),
            "https://a/b.json?nocache=123#f"
        );

        assert_eq!(
            platform::native_uid_lookup_reply(
                Some("tcp 10.0.0.2 40000 1.1.1.1 443"),
                34,
                true,
                10123
            ),
            "10123"
        );
        assert_eq!(
            platform::native_uid_lookup_reply(
                Some("tcp 10.0.0.2 40000 1.1.1.1 443"),
                34,
                false,
                10123
            ),
            "err forbidden"
        );
        assert_eq!(
            platform::native_uid_lookup_reply(None, 34, true, 0),
            "err empty request"
        );
    }

    #[test]
    fn deep_link_and_provider_add_parsing() {
        let view = json!({
            "action": "android.intent.action.VIEW",
            "data": "v2rayng://install-sub?url=https%3A%2F%2Fexample.com%2Fsub"
        });
        assert_eq!(link_url(&view).as_deref(), Some("https://example.com/sub"));
        let bad = json!({"action": "android.intent.action.VIEW", "data": "v2rayng://install-sub?url=ftp%3A%2F%2Fx"});
        assert!(link_url(&bad).is_none());
        let magic = json!({
            "action": "android.intent.action.VIEW",
            "data": "magicv2ray://install-config?url=https%3A%2F%2Fa.b%2Fc"
        });
        assert_eq!(link_url(&magic).as_deref(), Some("https://a.b/c"));

        let add = json!({
            "action": "android.intent.action.VIEW",
            "data": "magicv2ray://add-provider?url=https%3A%2F%2Fsite.example&remark=My%20Site"
        });
        assert_eq!(
            provider_add(&add).as_deref(),
            Some(r#"{"url":"https://site.example","remark":"My Site"}"#)
        );
        let add2 = json!({
            "action": "android.intent.action.VIEW",
            "data": "magicv2ray://add-privider?url=https%3A%2F%2Fsite.example&name=Name"
        });
        assert_eq!(
            provider_add(&add2).as_deref(),
            Some(r#"{"url":"https://site.example","remark":"Name"}"#)
        );
        assert!(provider_add(&json!({"action": "android.intent.action.VIEW", "data": "magicv2ray://add-provider?url="})).is_none());

        assert!(is_external_intent(&json!({
            "action": "android.intent.action.VIEW",
            "data": "magicv2ray://connect?uri=freedom%3A%2F%2Flocalhost"
        })));
        assert!(is_external_intent(
            &json!({"action": "com.huskydg.magicv2ray.action.CONNECT"})
        ));
        assert!(!is_external_intent(&view));
    }

    #[test]
    fn activity_on_create_and_new_intent_deep_links() {
        let mut engine = Engine::new();
        let mut ops = ops_root();
        let env = r#"{"packageName":"com.huskydg.magicv2ray","filesDir":"/f","cacheDir":"/c","nativeLibDir":"/l","sdk":34,"nonRoot":false,"versionName":"v7.1.6","versionCode":251}"#;
        let a = engine.attach(Some(env));
        assert!(a.contains("\"ok\":true"));
        assert_eq!(engine.env.sdk, 34);

        let intent = json!({
            "action": "android.intent.action.VIEW",
            "data": "v2rayng://install-sub?url=https%3A%2F%2Fexample.com%2Fsub"
        });
        let out = engine.activity_on_create(&mut ops, false, Some(&intent.to_string()));
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["link"], "https://example.com/sub");
        assert!(ops.called("prefs.get")); // sweep_stale reads prefs
        assert!(ops.called("remote.ensure"));
        assert!(provider_add(&json!({"action":"android.intent.action.VIEW","data":"magicv2ray://add-provider?url=https%3A%2F%2Fa"})).is_some());

        // takePendingLink via ksu bridge returns the link once
        let out = engine.ksu_call(&mut ops, "takePendingLink", Some("{}"));
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["result"], "https://example.com/sub");
        let out = engine.ksu_call(&mut ops, "takePendingLink", Some("{}"));
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["result"], "");

        // onNewIntent with add-provider
        let add = json!({"action":"android.intent.action.VIEW","data":"magicv2ray://add-provider?url=https%3A%2F%2Fa.b&remark=R"});
        let out = engine.activity_on_new_intent(&mut ops, Some(&add.to_string()));
        let v = crate::remote_json::parse(&out).unwrap();
        assert!(v["providerAdd"].as_str().unwrap().contains("https://a.b"));

        // restored create keeps the deep-link pending slots (only the external
        // request handling is skipped, like MainActivity's savedInstanceState guard)
        let out = engine.activity_on_create(&mut ops, true, Some(&intent.to_string()));
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["link"], "https://example.com/sub");

        // pause/resume/destroy flags
        assert_eq!(
            crate::remote_json::parse(&engine.activity_on_pause(&mut ops)).unwrap()["resumed"],
            false
        );
        assert_eq!(
            crate::remote_json::parse(&engine.activity_on_resume(&mut ops)).unwrap()["resumed"],
            true
        );
        let out = engine.activity_on_destroy(&mut ops);
        assert!(out.contains("\"ok\":true"));
    }

    #[test]
    fn activity_external_review_and_connect_intents() {
        let mut engine = Engine::new();
        let mut ops = ops_root()
            .respond("prefs.get", Value::Null)
            .respond("app.is_browser", json!(false))
            .respond("app.label", json!("Caller"))
            .respond("activity.present", json!(true));
        let review = json!({"action": "com.huskydg.magicv2ray.action.REVIEW"});
        let out = engine.activity_on_new_intent(&mut ops, Some(&review.to_string()));
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["external"], "review");
        assert!(v["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["op"] == "evalJs"));

        let connect = json!({
            "action": "android.intent.action.VIEW",
            "data": "magicv2ray://connect?uri=freedom%3A%2F%2Flocalhost&name=Test"
        });
        let out = engine.activity_on_new_intent(&mut ops, Some(&connect.to_string()));
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["external"]["action"], "connect");
        assert_eq!(v["external"]["uri"], "freedom://localhost");
        assert_eq!(v["external"]["name"], "Test");
        assert!(v["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["op"] == "evalJs"));

        // disconnect ends the queued session info; request returns disconnect
        let out = engine.activity_on_new_intent(
            &mut ops,
            Some(&json!({"action":"com.huskydg.magicv2ray.action.DISCONNECT"}).to_string()),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["external"]["action"], "disconnect");
    }

    #[test]
    fn ksu_call_exec_list_packages_and_storage() {
        let mut engine = Engine::new();
        let mut ops = FakeOps::new()
            .with_env(FakeOps::ops_with_env(false))
            .script("echo hi", ExecResult::new(0, "hi\n", ""))
            .respond(
                "packages.installed",
                json!([{"packageName":"com.a","isSystem":false},{"packageName":"com.b","isSystem":true}]),
            );
        let out = engine.ksu_exec(&mut ops, Some("echo hi"), Some("{}"), Some("cb"));
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["result"], "");
        let acts = v["actions"].as_array().unwrap();
        let js = acts[0]["js"].as_str().unwrap();
        assert!(js.starts_with("window['cb']&&window['cb'](0,"));
        assert!(js.contains("hi\\n"));

        // invalid callback: KsuBridge.exec ignores the call (dispatch returns
        // an empty result, no JS delivery action)
        let out = engine.ksu_exec(&mut ops, Some("echo hi"), None, Some("bad-cb"));
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["result"], "");
        assert!(v["actions"].as_array().unwrap().is_empty());

        let out = engine.ksu_list_packages(&mut ops, Some("user"));
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["result"], r#"["com.a"]"#);

        let out = engine.ksu_storage_dir(&mut ops, Some("moddir"));
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["result"], ROOT_MODDIR);
        let out = engine.ksu_storage_dir(&mut ops, Some("datadir"));
        assert!(out.contains("/data/adb/magic_v2ray"));
        let out = engine.ksu_storage_dir(&mut ops, Some("bogus"));
        assert!(out.contains("unknown storage dir"));

        ops.responses.insert("clipboard.read".into(), json!("clip"));
        let out = engine.ksu_read_clipboard(&mut ops);
        assert!(out.contains("\"result\":\"clip\""));
        let _ = engine.ksu_write_clipboard(&mut ops, Some("abc"));
        assert!(ops
            .calls
            .iter()
            .any(|(o, a)| o == "clipboard.write" && a["text"] == "abc"));
    }

    #[test]
    fn ksu_call_generic_dispatch_and_unknown_method() {
        let mut engine = Engine::new();
        let mut ops = ops_root().respond("clipboard.read", json!("x"));
        let out = engine.ksu_call(&mut ops, "readClipboard", None);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["result"], "x");
        let out = engine.ksu_call(&mut ops, "noSuchMethod", None);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"], "unknown method");
    }

    #[test]
    fn vpn_start_command_table_and_tun_plan() {
        let mut engine = Engine::new();
        let mut ops = ops_nonroot();
        let out = engine.vpn_on_create(&mut ops);
        assert!(out.contains("\"present\":true"));

        // ACTION_START -> bringUp plan
        let out = engine.vpn_on_start_command(
            &mut ops,
            Some(vpn_plan::ACTION_START),
            true,
            false,
            false,
            false,
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["plan"], "bringUp");
        assert_eq!(v["ret"], 2);
        let ops_list = v["actions"].as_array().unwrap();
        assert!(ops_list.iter().any(|a| a["op"] == "vpnBringUp"));
        assert!(ops_list.iter().any(|a| a["op"] == "startForeground"));

        // Always-on with already up -> ignore
        let out = engine.vpn_on_start_command(
            &mut ops,
            Some(vpn_plan::SERVICE_INTERFACE_ACTION),
            true,
            true,
            false,
            true,
        );
        assert_eq!(crate::remote_json::parse(&out).unwrap()["plan"], "ignore");

        // Always-on auto start
        let out = engine.vpn_on_start_command(
            &mut ops,
            Some(vpn_plan::SERVICE_INTERFACE_ACTION),
            true,
            false,
            false,
            true,
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["plan"], "autoStart");
        assert!(engine.state.vpn_ctl.is_starting());

        // Always-on cannot auto start
        let mut engine = Engine::new();
        let mut ops = ops_nonroot();
        let out = engine.vpn_on_start_command(
            &mut ops,
            Some(vpn_plan::SERVICE_INTERFACE_ACTION),
            true,
            false,
            false,
            false,
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["plan"], "failAlwaysOn");
        assert!(v["error"].as_str().unwrap().contains("Always-on VPN"));
        assert!(v["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["op"] == "stopSelf"));
        assert_eq!(engine.state.vpn_ctl.state(), vpn_plan::VpnState::Failed);

        // Unknown action while not starting -> stopSelf; while starting -> keep
        let out = engine.vpn_on_start_command(&mut ops, Some("X"), true, false, false, false);
        assert_eq!(crate::remote_json::parse(&out).unwrap()["plan"], "stopSelf");
        let out = engine.vpn_on_start_command(&mut ops, Some("X"), true, false, true, false);
        assert_eq!(crate::remote_json::parse(&out).unwrap()["plan"], "keep");

        // Tun plan JSON
        let out = engine.vpn_build_tun_plan(
            &mut ops,
            Some(r#"{"mtu":1400,"enableIPv6":true}"#),
            true,
            34,
            "com.huskydg.magicv2ray",
            Some(r#"["com.excluded"]"#),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["session"], "Magic V2Ray");
        assert_eq!(v["mtu"], 1400);
        assert_eq!(v["addresses"][0], json!(["198.18.0.1", 16]));
        assert_eq!(v["addresses"].as_array().unwrap().len(), 3);
        assert_eq!(v["routes"][0], json!(["0.0.0.0", 0]));
        assert_eq!(
            v["dnsServers"],
            json!(["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111"])
        );
        assert_eq!(v["metered"], false);
        assert_eq!(
            v["disallowed"],
            json!(["com.huskydg.magicv2ray", "com.excluded"])
        );
        assert_eq!(v["establishError"], "VPN permission not granted");
        assert!(!v["excludeRoutes"].as_array().unwrap().is_empty());

        // not routed + sdk 28: no routes/dns/excludeRoutes/metered
        let out = engine.vpn_build_tun_plan(&mut ops, None, false, 28, "pkg", None);
        let v = crate::remote_json::parse(&out).unwrap();
        assert!(v["routes"].as_array().unwrap().is_empty());
        assert_eq!(v["metered"], Value::Null);
        assert_eq!(v["mtu"], 1350);
    }

    #[test]
    fn vpn_revoke_destroy_and_state_reports() {
        let mut engine = Engine::new();
        let mut ops = ops_nonroot()
            .respond("vpn.config_ready", json!(true))
            .respond("vpn.prepare_required", json!(false))
            .respond("vpn.start_service", json!({"ok":true}))
            .respond("vpn.poll_update", json!({"state":"running"}));
        let _ = engine.vpn_on_create(&mut ops);
        let out = engine.vpn_on_start_command(
            &mut ops,
            Some(vpn_plan::ACTION_START),
            true,
            false,
            false,
            false,
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["plan"], "bringUp");
        let out = engine.vpn_proxy_control(&mut ops, "start");
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["code"], 0);
        assert_eq!(v["out"], "started\n");
        assert_eq!(engine.state.vpn_ctl.state(), vpn_plan::VpnState::Running);

        let out = engine.vpn_proxy_control(&mut ops, "status");
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["out"], "running\n");

        let out = engine.vpn_proxy_control(&mut ops, "stop");
        assert_eq!(crate::remote_json::parse(&out).unwrap()["out"], "stopped\n");

        let out = engine.vpn_set_service_state(&mut ops, true, Some("failed"), Some("boom"));
        assert!(out.contains("\"state\":\"failed\""));
        assert_eq!(engine.state.vpn_ctl.state(), vpn_plan::VpnState::Failed);

        let out = engine.vpn_on_revoke(&mut ops);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["error"], "VPN permission revoked");
        assert!(v["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["op"] == "closeTun"));
        let out = engine.vpn_on_destroy(&mut ops);
        assert!(out.contains("\"present\":false"));
        assert_eq!(engine.state.vpn_ctl.state(), vpn_plan::VpnState::Stopped);
    }

    #[test]
    fn vpn_network_switch_flow() {
        let mut engine = Engine::new();
        let mut ops = ops_nonroot();
        engine.state.vpn.settings = vpn_plan::VpnSettings {
            network_mode: 1,
            ..Default::default()
        };
        engine.state.vpn.switch = Some(vpn_plan::NetworkSwitch::from_settings(
            &engine.state.vpn.settings,
            vpn_plan::NET_OTHER,
        ));
        engine.state.vpn.tun_present = true;
        engine.state.vpn.switch.as_mut().unwrap().tun_present = true;
        let out = engine.vpn_on_network_kind(&mut ops, vpn_plan::NET_MOBILE);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["change"], "applyAfterDebounce");
        assert_eq!(v["delayMs"], 1500);
        let out = engine.vpn_apply_network(&mut ops);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["action"], "suspend");
        // The Java shim performs the unified switch (openTun, killXray,
        // refresh config, startXray, standby = !want, refreshNotification).
        assert!(v["actions"].as_array().unwrap().is_empty());
        assert!(engine.state.vpn.standby);
        assert!(engine.state.vpn.switch.as_ref().unwrap().standby);
        let out = engine.vpn_on_network_kind(&mut ops, vpn_plan::NET_OTHER);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["change"], "applyNow");
        let out = engine.vpn_apply_network(&mut ops);
        assert_eq!(crate::remote_json::parse(&out).unwrap()["action"], "resume");
        assert!(!engine.state.vpn.standby);
        assert!(!engine.state.vpn.switch.as_ref().unwrap().standby);
    }

    #[test]
    fn tile_refresh_click_root_and_nonroot() {
        // root mode: helper reports running
        let mut engine = Engine::new();
        let mut ops = ops_root()
            .script("proxy_control status", ExecResult::new(0, "running\n", ""))
            .script("proxy_control stop", ExecResult::new(0, "", ""));
        let out = engine.tile_refresh(&mut ops);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["state"], "active");
        assert_eq!(v["tileState"], 2);
        assert!(v["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["op"] == "notifyRoot"));

        let out = engine.tile_click(&mut ops, 2);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["code"], 0);
        assert_eq!(v["state"], "active"); // helper status still running in fake

        let out = engine.tile_click(&mut ops, 0);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["action"], "openApp");

        // non-root: not running, no config -> unavailable; with config -> inactive
        let mut engine = Engine::new();
        let mut ops = ops_nonroot().respond("vpn.config_ready", json!(true));
        let out = engine.tile_refresh(&mut ops);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["state"], "inactive");
        let out = engine.tile_click(&mut ops, 1);
        let v = crate::remote_json::parse(&out).unwrap();
        // start fails without permission/config; needApp becomes true when no config
        assert!(v.get("needApp").is_some());
    }

    #[test]
    fn external_provider_call_and_query() {
        let mut engine = Engine::new();
        let mut ops = ops_root()
            .respond("prefs.all", json!({}))
            .respond("prefs.get", Value::Null)
            .respond("nodes.list", json!([{"id":"n1"}]))
            .respond("nodes.active_id", json!("n1"))
            .respond("activity.present", json!(true));
        let _ = engine.attach(Some(
            r#"{"packageName":"com.huskydg.magicv2ray","filesDir":"/f","cacheDir":"/c","nativeLibDir":"/l","sdk":34,"nonRoot":false,"versionName":"v7.1.6","versionCode":251}"#,
        ));
        // own/unknown caller -> unknown_caller
        let out = engine.external_provider_call(
            &mut ops,
            Some("getNodes"),
            None,
            None,
            Some("com.huskydg.magicv2ray"),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["bundle"]["status"]["v"], "unknown_caller");
        let out = engine.external_provider_call(&mut ops, Some("getNodes"), None, None, Some(""));
        assert_eq!(
            crate::remote_json::parse(&out).unwrap()["bundle"]["status"]["v"],
            "unknown_caller"
        );

        // info
        let out = engine.external_provider_call(&mut ops, Some("getInfo"), None, None, None);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["bundle"]["apiLevel"]["v"], 4);
        assert_eq!(v["bundle"]["versionName"]["v"], "v7.1.6");
        assert!(v["bundle"]["json"]["v"]
            .as_str()
            .unwrap()
            .contains("\"api\""));
        // state
        let out = engine.external_provider_call(&mut ops, Some("getState"), None, None, None);
        let v = crate::remote_json::parse(&out).unwrap();
        assert!(v["bundle"]["json"]["v"]
            .as_str()
            .unwrap()
            .contains("\"connected\""));
        // unknown method
        let out = engine.external_provider_call(&mut ops, Some("nope"), None, None, None);
        assert_eq!(
            crate::remote_json::parse(&out).unwrap()["bundle"],
            Value::Null
        );

        // query info / state / other
        let out = engine
            .external_provider_query(&mut ops, Some("content://com.huskydg.magicv2ray.api/info"));
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["columns"][0], "json");
        assert_eq!(v["row"].as_array().unwrap().len(), 6);
        assert_eq!(v["row"][3]["v"], 4);
        let out = engine
            .external_provider_query(&mut ops, Some("content://com.huskydg.magicv2ray.api/state"));
        assert_eq!(
            crate::remote_json::parse(&out).unwrap()["columns"][0],
            "json"
        );
        let out = engine
            .external_provider_query(&mut ops, Some("content://com.huskydg.magicv2ray.api/other"));
        assert_eq!(
            crate::remote_json::parse(&out).unwrap()["cursor"],
            Value::Null
        );
    }

    #[test]
    fn external_control_receiver_actions() {
        let mut engine = Engine::new();
        let mut ops = ops_root().respond("prefs.get", Value::Null);
        let env = r#"{"packageName":"com.huskydg.magicv2ray","filesDir":"/f","cacheDir":"/c","nativeLibDir":"/l","sdk":34,"nonRoot":false,"versionName":"v7.1.6","versionCode":251}"#;
        let _ = engine.attach(Some(env));

        // GET_INFO needs an ordered broadcast
        let out = engine.external_control_on_receive(
            &mut ops,
            Some("com.huskydg.magicv2ray.action.GET_INFO"),
            None,
            None,
            false,
        );
        assert_eq!(crate::remote_json::parse(&out).unwrap()["handled"], false);
        let out = engine.external_control_on_receive(
            &mut ops,
            Some("com.huskydg.magicv2ray.action.GET_INFO"),
            None,
            None,
            true,
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["handled"], true);
        assert_eq!(v["resultCode"], -1);
        assert_eq!(v["resultExtras"]["apiLevel"]["v"], 4);
        assert!(v["resultData"].as_str().unwrap().contains("\"state\""));

        // ENGINE_CHANGED refreshes
        let out = engine.external_control_on_receive(
            &mut ops,
            Some("com.huskydg.magicv2ray.action.ENGINE_CHANGED"),
            None,
            None,
            false,
        );
        assert_eq!(crate::remote_json::parse(&out).unwrap()["handled"], true);
        assert!(ops.called("engine.refresh"));

        // CONNECT with uri queued (not resumed -> notification action)
        let intent = json!({
            "action": "com.huskydg.magicv2ray.action.CONNECT",
            "extras": {"uri": "freedom://localhost", "name": "Free"}
        });
        let out = engine.external_control_on_receive(
            &mut ops,
            Some("com.huskydg.magicv2ray.action.CONNECT"),
            Some(&intent.to_string()),
            Some("com.caller"),
            false,
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["request"]["action"], "connect");
        assert_eq!(v["request"]["uri"], "freedom://localhost");
        assert!(ops.called("app.is_browser"));

        // DISCONNECT
        let out = engine.external_control_on_receive(
            &mut ops,
            Some("com.huskydg.magicv2ray.action.DISCONNECT"),
            None,
            None,
            false,
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["request"]["action"], "disconnect");

        // unknown action
        let out =
            engine.external_control_on_receive(&mut ops, Some("com.other"), None, None, false);
        assert_eq!(crate::remote_json::parse(&out).unwrap()["handled"], false);
    }

    #[test]
    fn prompt_provider_browser_and_headless_handlers() {
        let mut engine = Engine::new();
        let mut ops = ops_root().respond("prefs.get", Value::Null);
        let out = engine.external_prompt_on_create(
            &mut ops,
            Some(
                &json!({
                    "action": "android.intent.action.VIEW",
                    "data": "magicv2ray://connect?uri=freedom%3A%2F%2Flocalhost"
                })
                .to_string(),
            ),
            Some("com.caller"),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["request"]["action"], "connect");
        assert_eq!(v["title"], "Connection request");

        let out = engine.external_node_access_on_create(
            &mut ops,
            Some(&json!({"extras":{"level":"anonymous"}}).to_string()),
            Some("com.caller"),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["caller"], "com.caller");
        assert_eq!(v["requestedLevel"], "anonymous");

        let out = engine.provider_browser_on_create(
            &mut ops,
            Some(
                &json!({"data":"magicv2ray://open?url=https%3A%2F%2Fsite.example&category=cat"})
                    .to_string(),
            ),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["url"], "https://site.example");
        assert_eq!(v["category"], "cat");

        let out = engine.external_headless_on_start(&mut ops);
        assert!(crate::remote_json::parse(&out).unwrap()["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["op"] == "startForegroundHeadless"));
        let out = engine.external_headless_on_destroy(&mut ops);
        assert!(out.contains("\"attached\":false"));
    }

    #[test]
    fn remote_web_service_plan() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = FakeOps::ops_with_env(true);
        env.files_dir = dir.path().join("files").to_string_lossy().into_owned();
        env.cache_dir = dir.path().join("cache").to_string_lossy().into_owned();
        let data = dir.path().join("files/data");
        std::fs::create_dir_all(&data).unwrap();
        let mut engine = Engine::new();
        // missing / empty config -> not usable, service stops itself
        let mut ops = FakeOps::new().with_env(env);
        let out = engine.remote_web_on_start(&mut ops);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["usable"], false);
        assert!(v["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["op"] == "stopSelf"));

        // usable config requires enabled + credentials
        let mut cfg = RemoteConfig {
            enabled: true,
            ..RemoteConfig::default()
        };
        assert!(cfg.set_credentials("admin", "password123").is_none());
        std::fs::write(data.join("webui_remote.json"), cfg.to_json()).unwrap();
        let out = engine.remote_web_on_start(&mut ops);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["usable"], true);
        assert_eq!(v["port"], 8080);
        assert_eq!(v["listening"], true);
        assert_eq!(v["error"], "");
        assert!(v["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["op"] == "remoteWebStart"));
        assert!(engine.state.remote_listening);
        let out = engine.remote_web_on_destroy(&mut ops);
        assert!(out.contains("\"listening\":false"));
        assert!(!engine.state.remote_listening);

        // ksu.remoteWebGet / remoteWebApply now run over Rust (remote_settings + files)
        ops.responses.insert(
            "remote.state".into(),
            json!({"listening": true, "log": "last line"}),
        );
        let out = engine.ksu_call(
            &mut ops,
            "remoteWebGet",
            Some(&json!({"callback": "cbGet"}).to_string()),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        let js = v["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["js"].as_str().unwrap_or("").contains("cbGet"))
            .unwrap()["js"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(js.contains("enabled"), "{js}");
        assert!(js.contains("listening"), "{js}");
        assert!(js.contains("nonroot"), "{js}");
        assert!(js.contains("last line"), "{js}");
        let apply = json!({"enabled":true,"bind":"127.0.0.1","port":18081,"user":"admin"});
        let out = engine.ksu_call(
            &mut ops,
            "remoteWebApply",
            Some(&json!({"json": apply.to_string(), "callback": "cbApply"}).to_string()),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        let js = v["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["js"].as_str().unwrap_or("").contains("cbApply"))
            .unwrap()["js"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(js.contains("\\\"ok\\\":true"), "{js}");
        assert!(ops.called("remote.ensure"));
        let saved = std::fs::read_to_string(data.join("webui_remote.json")).unwrap();
        let saved_cfg = RemoteConfig::from_json(&saved);
        assert_eq!(saved_cfg.port, 18081);
        assert!(saved_cfg.verify(Some("admin"), Some("password123")));
    }

    #[test]
    fn update_job_flow() {
        let mut engine = Engine::new();
        // auto defaults to true
        let mut ops = ops_nonroot().respond(
            "update.check",
            json!(r#"{"ok":true,"hasUpdate":true,"code":300,"version":"v8.0"}"#),
        );
        let out = engine.update_job_on_start(&mut ops);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["work"], true);
        assert!(ops
            .calls
            .iter()
            .any(|(o, a)| o == "update.sync_job" && a["auto"] == true));

        let out = engine.update_job_run(&mut ops);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["notified"], true);
        assert!(v["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["op"] == "notifyUpdate" && a["version"] == "v8.0"));
        assert!(ops
            .calls
            .iter()
            .any(|(o, a)| o == "prefs.put" && a["key"] == "last_check"));

        // auto off -> work false
        let mut ops2 = ops_nonroot().respond("prefs.get", json!("0"));
        let out = engine.update_job_on_start(&mut ops2);
        assert_eq!(crate::remote_json::parse(&out).unwrap()["work"], false);
        assert!(ops2
            .calls
            .iter()
            .any(|(o, a)| o == "update.sync_job" && a["auto"] == false));
        let out = engine.update_job_on_stop(&mut ops2);
        assert!(out.contains("\"retry\":false"));
    }

    #[test]
    fn subupdate_job_flow() {
        let dir = tempfile::tempdir().unwrap();
        let files = dir.path().join("files");
        std::fs::create_dir_all(files.join("data")).unwrap();
        std::fs::write(
            files.join("data/autocheck_sublist.txt"),
            "https://example.test/sub#Cat\n",
        )
        .unwrap();
        let mut env = FakeOps::ops_with_env(true);
        env.files_dir = files.to_string_lossy().replace('\\', "/");
        let mut engine = Engine::new();

        // Root mode (or unset): no work, but asks the platform to cancel the job.
        let mut ops = FakeOps::new()
            .with_env(env.clone())
            .respond("prefs.get", json!("root"));
        let out = engine.subupdate_job_on_start(&mut ops);
        assert_eq!(crate::remote_json::parse(&out).unwrap()["work"], false);
        assert!(ops.called("subupdate.sync_job"));

        // Non-root: runs one update round and writes pending_sublist.txt.
        let nodes = "vless://a@b:1#x\n";
        let body =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, nodes.as_bytes());
        let mut ops = FakeOps::new()
            .with_env(env.clone())
            .respond("prefs.get", json!("nonroot"))
            .respond(
                "http.request",
                json!({"code": 0, "body": body, "meta": "{}"}),
            );
        let out = engine.subupdate_job_on_start(&mut ops);
        assert_eq!(crate::remote_json::parse(&out).unwrap()["work"], true);
        let out = engine.subupdate_job_run(&mut ops);
        assert_eq!(crate::remote_json::parse(&out).unwrap()["ok"], true);
        let pending = std::fs::read_to_string(files.join("data/pending_sublist.txt")).unwrap();
        assert_eq!(
            pending,
            format!(
                "Cat:{}\n",
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    nodes.as_bytes()
                )
            )
        );
        let stop = crate::android_jni::sub_update_job_on_stop();
        assert!(stop.contains("\"retry\":false"));
    }

    #[test]
    fn hotspot_service_handlers() {
        let mut engine = Engine::new();
        let mut ops = ops_root()
            .respond("hotspot.contract_version", json!(1))
            .respond(
                "hotspot.check_compatibility",
                json!(r#"{"ok":true,"code":"ok","sdk":34,"uid":2000}"#),
            )
            .respond("hotspot.prepare", json!(r#"{"state":"PREPARED"}"#))
            .respond("hotspot.activate", json!(r#"{"state":"ACTIVE"}"#))
            .respond(
                "hotspot.status",
                json!(r#"{"state":"ACTIVE","detail":"active"}"#),
            );
        assert_eq!(engine.hotspot_contract_version(), 1);
        assert_eq!(
            engine.hotspot_check_compatibility(&mut ops),
            r#"{"ok":true,"code":"ok","sdk":34,"uid":2000}"#
        );
        assert_eq!(
            engine.hotspot_prepare(&mut ops, Some("{}")),
            r#"{"state":"PREPARED"}"#
        );
        assert_eq!(engine.hotspot_activate(&mut ops), r#"{"state":"ACTIVE"}"#);
        let out = engine.hotspot_get_status(&mut ops);
        assert!(out.contains("\"status\":\"{\\\"state\\\":\\\"ACTIVE\\\""));
        let out = engine.hotspot_stop(&mut ops);
        assert!(out.contains("\"code\":"));
        let out = engine.hotspot_destroy(&mut ops);
        assert!(out.contains("\"destroyed\":true"));
    }

    #[test]
    fn adb_receivers_and_stop_proxy_apk_receivers() {
        let mut engine = Engine::new();
        let mut ops = ops_root();
        let out =
            engine.adb_pairing_on_start(&mut ops, Some(crate::adb_ports::ACTION_PAIR_STOP), None);
        assert_eq!(crate::remote_json::parse(&out).unwrap()["action"], "stop");
        let out = engine.adb_pairing_on_start(
            &mut ops,
            Some(crate::adb_ports::ACTION_PAIR_START),
            Some(" 123456 "),
        );
        assert_eq!(crate::remote_json::parse(&out).unwrap()["code"], "123456");

        let out = engine.adb_pair_reply_on_receive(&mut ops, 0, Some("123456"));
        assert_eq!(crate::remote_json::parse(&out).unwrap()["action"], "closed");
        let out = engine.adb_pair_reply_on_receive(&mut ops, 37000, Some("  "));
        assert_eq!(crate::remote_json::parse(&out).unwrap()["action"], "noCode");
        let out = engine.adb_pair_reply_on_receive(&mut ops, 37000, Some(" 123456 "));
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["action"], "pair");
        assert!(v["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["op"] == "adbPair" && a["code"] == "123456"));

        let out = engine.adb_pair_activity_on_create(
            &mut ops,
            Some(
                &json!({"extras":{"service_name":"_adb-tls-pairing._tcp","password":"123456"}})
                    .to_string(),
            ),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["serviceName"], "_adb-tls-pairing._tcp");
        assert_eq!(v["hasPassword"], true);

        // StopProxyReceiver
        let out = engine.stop_proxy_on_receive(&mut ops, Some("com.other"));
        assert_eq!(crate::remote_json::parse(&out).unwrap()["handled"], false);
        let out = engine.stop_proxy_on_receive(&mut ops, Some("com.huskydg.magicv2ray.STOP_PROXY"));
        assert_eq!(crate::remote_json::parse(&out).unwrap()["handled"], true);
        assert!(ops.called("engine.stop"));

        // ApkInstallReceiver
        let out = engine.apk_install_on_receive(&mut ops, Some("com.other"), 0, None, false);
        assert_eq!(crate::remote_json::parse(&out).unwrap()["handled"], false);
        let out = engine.apk_install_on_receive(
            &mut ops,
            Some(crate::apk_installer::ACTION_RESULT),
            STATUS_SUCCESS,
            None,
            false,
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["kind"], "done");
        assert!(v["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["op"] == "apkEvent"));
        let out = engine.apk_install_on_receive(
            &mut ops,
            Some(crate::apk_installer::ACTION_RESULT),
            STATUS_PENDING_USER_ACTION,
            None,
            false,
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["kind"], "failed");
        assert!(v["event"]
            .as_str()
            .unwrap()
            .contains("no confirmation screen"));
        let out = engine.apk_install_on_receive(
            &mut ops,
            Some(crate::apk_installer::ACTION_RESULT),
            STATUS_PENDING_USER_ACTION,
            None,
            true,
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["kind"], "confirm");
        assert!(v["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["op"] == "startConfirmInstall"));
        let out = engine.apk_install_on_receive(
            &mut ops,
            Some(crate::apk_installer::ACTION_RESULT),
            STATUS_FAILURE_ABORTED,
            Some("cancelled"),
            false,
        );
        assert_eq!(crate::remote_json::parse(&out).unwrap()["kind"], "aborted");
        let out = engine.apk_install_on_receive(
            &mut ops,
            Some(crate::apk_installer::ACTION_RESULT),
            7,
            None,
            false,
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert!(v["event"].as_str().unwrap().contains("install status 7"));

        // hotspot binder hooks
        let _ = engine.hotspot_binder_on_receive(&mut ops, Some("{}"));
        assert!(ops.called("hotspot.binder_received"));
        let _ = engine.hotspot_binder_on_call(&mut ops, Some("getStatus"), None);
        assert!(ops.called("hotspot.binder_call"));
    }

    #[test]
    fn external_nodes_from_profiles_and_prompt_actions() {
        use base64::Engine as _;
        let dir = tempfile::tempdir().unwrap();
        let files = dir.path().join("files");
        let cache = dir.path().join("cache");
        let data = files.join("data");
        std::fs::create_dir_all(&data).unwrap();
        let profiles = json!({
            "main": [{
                "id": "n1",
                "name": "Node 1",
                "rawUri": "vless://uuid@example.com:443?type=tcp#Node%201",
                "protocol": "vless",
                "address": "example.com",
                "port": "443"
            }, {
                "id": "group",
                "name": "Group",
                "rawUri": "pgroup://localhost/?type=random&members=[]"
            }]
        })
        .to_string();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(profiles.as_bytes());
        std::fs::write(data.join("profiles.base64"), b64).unwrap();
        std::fs::write(data.join("active_config.txt"), "main:n1\n").unwrap();

        let cert_b64 = base64::engine::general_purpose::STANDARD.encode(b"cert");
        let sig = crate::external_session::sha256_hex(b"cert");
        let stored = json!({
            "com.caller": json!({"sig": sig, "level": "full", "since": 5}).to_string()
        });
        let patch = |s: &str| s.replace('\\', "/");
        let env_json = json!({
            "packageName": "com.huskydg.magicv2ray",
            "filesDir": patch(&files.to_string_lossy()),
            "cacheDir": patch(&cache.to_string_lossy()),
            "nativeLibraryDir": "/l",
            "sdk": 34,
            "nonRoot": true,
            "versionName": "v7.1.6",
            "versionCode": 251
        })
        .to_string();
        let mut ops = FakeOps::new().with_env(FakeOps::ops_with_env(true));
        ops.env.files_dir = patch(&files.to_string_lossy());
        ops.env.cache_dir = patch(&cache.to_string_lossy());
        ops = ops
            .respond("sig.certs", json!([cert_b64]))
            .respond("prefs.all", stored)
            .respond("app.is_browser", json!(false))
            .respond("app.label", json!("Caller App"))
            .respond("activity.present", json!(false))
            .respond("packages.installed", json!([]));
        let mut engine = Engine::new();
        let _ = engine.attach(Some(&env_json));

        // getNodes: full-level list shaped by ExternalNodes.nodeJson (policy groups left out)
        let out = engine.external_provider_call(
            &mut ops,
            Some("getNodes"),
            None,
            None,
            Some("com.caller"),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["bundle"]["status"]["v"], "ok", "{out}");
        assert_eq!(v["bundle"]["count"]["v"], 1);
        assert_eq!(v["bundle"]["activeId"]["v"], "n1");
        let listed = crate::remote_json::parse(v["bundle"]["json"]["v"].as_str().unwrap()).unwrap();
        assert_eq!(listed["nodes"][0]["id"], "n1");
        assert_eq!(
            listed["nodes"][0]["uri"],
            "vless://uuid@example.com:443?type=tcp#Node%201"
        );
        assert_eq!(listed["nodes"][0]["category"], "main");
        assert_eq!(listed["nodes"][0]["address"], "example.com");
        assert_eq!(listed["activeId"], "n1");

        // getActiveNode: selected node with connection state
        let out = engine.external_provider_call(
            &mut ops,
            Some("getActiveNode"),
            None,
            None,
            Some("com.caller"),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["bundle"]["status"]["v"], "ok", "{out}");
        assert_eq!(v["bundle"]["source"]["v"], "selected");
        assert_eq!(v["bundle"]["connected"]["v"], false);
        let active = crate::remote_json::parse(v["bundle"]["json"]["v"].as_str().unwrap()).unwrap();
        assert_eq!(active["known"], true);
        assert_eq!(active["node"]["id"], "n1");

        // getNodeAccess: permission reported
        let out = engine.external_provider_call(
            &mut ops,
            Some("getNodeAccess"),
            None,
            None,
            Some("com.caller"),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["bundle"]["granted"]["v"], true);
        assert_eq!(v["bundle"]["persistent"]["v"], true);

        // prompt: request is not queued until approved; deny leaves nothing queued
        let intent = json!({
            "action": "com.huskydg.magicv2ray.action.CONNECT",
            "extras": {"uri": "freedom://localhost", "name": "Free"}
        })
        .to_string();
        let out = engine.external_prompt_on_create(&mut ops, Some(&intent), Some("com.caller"));
        let v = crate::remote_json::parse(&out).unwrap();
        let req = v["request"].clone();
        assert_eq!(req["action"], "connect");
        assert_eq!(req["caller"], "com.caller");
        assert_eq!(req["trustable"], true);
        assert!(!engine.state.external.has_pending());
        let out = engine.external_prompt_on_action(&mut ops, Some("deny"), Some(&req.to_string()));
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["action"], "deny");
        assert!(!engine.state.external.has_pending());
        // approve (trust) queues the request with approved=true and trusts the caller
        let out = engine.external_prompt_on_create(&mut ops, Some(&intent), Some("com.caller"));
        let req = crate::remote_json::parse(&out).unwrap()["request"].clone();
        let out = engine.external_prompt_on_action(&mut ops, Some("trust"), Some(&req.to_string()));
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["action"], "allow");
        assert_eq!(v["approved"], true);
        assert!(engine.state.external.has_pending());
        let queued = engine.ksu_call(&mut ops, "takeExternalRequest", Some("{}"));
        let qv = crate::remote_json::parse(&queued).unwrap();
        let taken = crate::remote_json::parse(qv["result"].as_str().unwrap()).unwrap();
        assert_eq!(taken["action"], "connect");
        assert_eq!(taken["approved"], true);
        assert_eq!(taken["name"], "Free");
        assert!(ops.calls.iter().any(|(o, a)| o == "prefs.put"
            && a["name"] == "ext_trust"
            && a["key"] == "com.caller"));

        // node access grant (once, anonymous) then always full
        let mut ops2 = ops;
        let out = engine.external_node_access_on_create(
            &mut ops2,
            Some(r#"{"extras":{"level":"anonymous"}}"#),
            Some("com.caller"),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        // already permanently full from prefs.all fixture -> immediate grant
        assert_eq!(v["done"], true);
        assert_eq!(v["granted"], true);
        assert_eq!(v["level"], "full");
        assert_eq!(v["persistent"], true);

        let mut engine2 = Engine::new();
        let _ = engine2.attach(Some(&env_json));
        let mut ops3 = FakeOps::new()
            .with_env(engine2.env.clone())
            .respond(
                "sig.certs",
                json!([base64::engine::general_purpose::STANDARD.encode(b"cert")]),
            )
            .respond("prefs.all", json!({}))
            .respond("prefs.get", Value::Null)
            .respond("activity.present", json!(false));
        let out = engine2.external_node_access_on_create(
            &mut ops3,
            Some(r#"{"extras":{"level":"anonymous"}}"#),
            Some("com.caller"),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["done"], false);
        assert_eq!(v["caller"], "com.caller");
        assert_eq!(v["label"], "com.caller"); // app.label missing -> fallback
        let out = engine2.external_node_access_on_action(
            &mut ops3,
            Some("grant"),
            false,
            Some("anonymous"),
            Some("com.caller"),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["granted"], true);
        assert_eq!(v["level"], "anonymous");
        assert_eq!(v["persistent"], false);
        assert_eq!(v["resultExtras"]["granted"]["v"], true);
        assert!(ops3.calls.iter().any(|(o, a)| o == "applog.add"
            && a["kind"] == "nodes_once"
            && a["detail"] == "anonymous"));
        // once grant is now visible to getNodeAccess
        let out = engine2.external_provider_call(
            &mut ops3,
            Some("getNodeAccess"),
            None,
            None,
            Some("com.caller"),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["bundle"]["level"]["v"], "anonymous");
        assert_eq!(v["bundle"]["granted"]["v"], true);
        // always allow stores the permanent grant
        let out = engine2.external_node_access_on_action(
            &mut ops3,
            Some("grant"),
            true,
            Some("full"),
            Some("com.caller"),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["granted"], true);
        assert_eq!(v["persistent"], true);
        let saved = ops3
            .calls
            .iter()
            .find(|(o, a)| o == "prefs.put" && a["name"] == "ext_nodes")
            .expect("prefs.put ext_nodes");
        let rec = crate::remote_json::parse(saved.1["value"].as_str().unwrap()).unwrap();
        assert_eq!(rec["level"], "full");
        assert!(!rec["sig"].as_str().unwrap().is_empty());
        // cancel
        let out = engine2.external_node_access_on_action(
            &mut ops3,
            Some("cancel"),
            false,
            None,
            Some("com.caller"),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["granted"], false);
        assert_eq!(v["resultExtras"]["granted"]["v"], false);
    }

    #[test]
    fn hotspot_bridge_start_reports_missing_transport_and_info_is_honest() {
        let mut engine = Engine::new();
        let mut ops = ops_nonroot()
            .respond("vpn.engine_up", json!(true))
            .respond("shizuku.state", json!("not_running"))
            .respond("adb.paired", json!(false));
        let out = engine.hotspot_bridge_start(&mut ops, Some("{}"), Some("cb"));
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["code"], 1);
        assert_eq!(v["err"], "adb_not_paired|Shizuku is not_running");
        assert!(v["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["op"] == "evalJs" && a["js"].as_str().unwrap().contains("window['cb']")));
        let out = engine.hotspot_bridge_stop(&mut ops, Some("cb2"));
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["code"], 0);
        assert_eq!(v["out"], "stopped\n");
        // hotspotInfo via ksuCall uses the Rust shizuku_hotspot::info_json
        let out = engine.ksu_call(&mut ops, "hotspotInfo", Some("{}"));
        let v = crate::remote_json::parse(&out).unwrap();
        let info = crate::remote_json::parse(v["result"].as_str().unwrap()).unwrap();
        assert_eq!(info["root"], false);
        assert_eq!(info["shizuku"], "not_running");
        assert_eq!(info["engineRunning"], true);
        assert_eq!(info["state"], "IDLE");
        assert_eq!(info["busy"], false);
        assert_eq!(info["adbPaired"], false);
        // root mode: the helper is launched from the root shell and its Binder
        // hand-over is awaited through the expect/take platform ops.
        let mut root_ops = ops_root()
            .respond("app.source_dir", json!("/data/app/base.apk"))
            .respond("hotspot.take_binder", json!({"ok": true}))
            .script(
                "launched uid=",
                crate::ksu_bridge::ExecResult::new(0, "launched uid=2000\n", ""),
            );
        let out = engine.hotspot_bridge_start(&mut root_ops, Some("{}"), None);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["code"], 0);
        assert_eq!(v["out"], "started\n");
        assert!(root_ops.called("hotspot.expect_binder"));
        assert!(root_ops.called("hotspot.take_binder"));
        // root bind never calls the Shizuku platform op.
        assert!(!root_ops.called("hotspot.bind"));

        // non-root Shizuku transport failure is reported verbatim.
        engine.state.hotspot_session = crate::shizuku_hotspot::HotspotSession::new();
        let mut shizuku_ops = ops_nonroot()
            .respond("vpn.engine_up", json!(true))
            .respond("shizuku.state", json!("ready"))
            .respond(
                "hotspot.bind",
                json!({"ok": false, "code": "bind_failed",
                       "error": "Shizuku did not start the helper process"}),
            );
        let out = engine.hotspot_bridge_start(&mut shizuku_ops, Some("{}"), None);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["code"], 1);
        assert_eq!(
            v["err"],
            "bind_failed|Shizuku did not start the helper process"
        );
    }

    #[test]
    fn stub_entry_points_work_without_jvm() {
        let _ =
            platform::native_attach(None, Some(r#"{"packageName":"p","sdk":30,"nonRoot":true}"#));
        let out = platform::vpn_build_tun_plan(Some(r#"{"mtu":1500}"#), true, 34, "p", None);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["mtu"], 1500);
        let out = platform::ksu_storage_dir(Some("moddir"));
        assert!(out.contains("\"result\""));
        let out = platform::activity_on_create(false, None);
        assert!(out.contains("\"ok\":true"));
        let out = platform::apk_install_on_receive(
            Some(crate::apk_installer::ACTION_RESULT),
            STATUS_SUCCESS,
            None,
            false,
        );
        assert!(out.contains("\"kind\":\"done\""));
    }

    #[test]
    fn vpn_prepare_bring_up_xray_suspend_and_engine_exit() {
        use base64::Engine as _;
        let dir = tempfile::tempdir().unwrap();
        let files = dir.path().join("files");
        let cache = dir.path().join("cache");
        let data = files.join("data");
        let bin = files.join("module").join("bin");
        let logs = files.join("stubs").join("logs");
        for d in [&data, &bin, &logs] {
            std::fs::create_dir_all(d).unwrap();
        }
        let settings_b64 = base64::engine::general_purpose::STANDARD
            .encode(r#"{"networkMode":0,"mtu":1400,"enableIPv6":false,"excludeApps":true}"#);
        std::fs::write(data.join("settings.base64"), settings_b64).unwrap();
        std::fs::write(
            data.join("config.v3.json"),
            r#"{"inbounds":[{"tag":"socks-test-in","protocol":"socks","listen":"127.0.0.1","port":1}],"outbounds":[{"settings":{"sockopt":{"mark":255}}}]}"#,
        )
        .unwrap();
        std::fs::write(data.join("excludelist.txt"), "com.a.b\n").unwrap();
        std::fs::write(files.join("socks_loopback"), "127.9.8.7:45678\n").unwrap();
        std::fs::write(bin.join("geoip.dat"), b"GEOIP").unwrap();
        std::fs::write(bin.join("geosite.dat"), b"GEOSITE").unwrap();
        std::fs::write(logs.join("xray.log"), "old log\n").unwrap();

        let mut env = FakeOps::ops_with_env(true);
        env.files_dir = files.to_string_lossy().replace('\\', "/");
        env.cache_dir = cache.to_string_lossy().replace('\\', "/");
        let mut ops = FakeOps::new()
            .with_env(env.clone())
            .respond("nonroot.ensure", json!({"ok": true}))
            .respond("net.kind", json!(0));
        let mut engine = Engine::new();
        engine.attach(Some(&format!(
            r#"{{"packageName":"com.huskydg.magicv2ray","filesDir":"{}","cacheDir":"{}","sdk":34,"nonRoot":true}}"#,
            env.files_dir, env.cache_dir
        )));

        let out = engine.vpn_prepare_bring_up(&mut ops);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["ok"], true, "{out}");
        assert_eq!(v["routed"], true);
        assert_eq!(v["netMode"], 0);
        assert_eq!(v["tun"]["mtu"], 1400);
        let dis = v["tun"]["disallowed"].as_array().unwrap();
        assert_eq!(dis[0], "com.huskydg.magicv2ray");
        assert_eq!(dis[1], "com.a.b");
        let start = &v["start"];
        assert!(start["tunSock"].as_str().unwrap().starts_with("mv-tun-"));
        assert!(start["uidSock"].as_str().unwrap().starts_with("mv-uid-"));
        assert_eq!(
            start["helper"].as_str().unwrap(),
            format!("{}/module/bin/xhuskydg_helper", env.files_dir)
        );
        assert_eq!(
            start["xray"].as_str().unwrap(),
            format!("{}/module/bin/xray", env.files_dir)
        );
        assert_eq!(start["cwd"].as_str().unwrap(), env.files_dir);
        assert_eq!(
            start["assetsDir"].as_str().unwrap(),
            format!("{}/data/location_assets", env.files_dir)
        );
        let argv: Vec<&str> = start["argv"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        assert_eq!(argv[1], "vpnrun");
        assert_eq!(argv[4], "run");
        assert_eq!(argv[5], "-config");
        assert!(argv[6].ends_with("/data/config.nonroot.json"));
        assert_eq!(start["env"]["MV_UID_SOCK"], start["uidSock"]);

        // runtime config written, marks stripped, socks pinned, IPv6 drop rule.
        let cfg_path = v["configPath"].as_str().unwrap();
        let cfg_text = std::fs::read_to_string(cfg_path).unwrap();
        let cfg: Value = serde_json::from_str(&cfg_text).unwrap();
        assert_eq!(cfg["inbounds"][0]["listen"], "127.9.8.7");
        assert_eq!(cfg["inbounds"][0]["port"], 45678);
        assert!(cfg["outbounds"][0]["settings"]["sockopt"]
            .get("mark")
            .is_none());
        assert_eq!(cfg["routing"]["rules"][0]["outboundTag"], "drop");
        // xray.log truncated on a fresh bring-up (+ DNS refresh line); geo databases copied.
        let log_text = std::fs::read_to_string(logs.join("xray.log")).unwrap();
        assert!(!log_text.contains("old log"), "{log_text}");
        assert_eq!(
            log_text,
            "[dns-refresh] config before start: skipped: no dynamic DNS meta\n"
        );
        assert_eq!(
            std::fs::read(data.join("location_assets").join("geoip.dat")).unwrap(),
            b"GEOIP"
        );

        // Reload regeneration keeps the existing log.
        std::fs::write(logs.join("xray.log"), "kept\n").unwrap();
        let out = engine.vpn_prepare_xray(&mut ops);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["ok"], true);
        assert!(v["start"]["tunSock"]
            .as_str()
            .unwrap()
            .starts_with("mv-tun-"));
        assert_eq!(
            std::fs::read_to_string(logs.join("xray.log")).unwrap(),
            "kept\n"
        );

        // Suspend plan: route-less interface plus xray start plan (xray keeps
        // running on the unselected network) and DNS config refresh line.
        std::fs::write(logs.join("xray.log"), "kept\n").unwrap();
        let out = engine.vpn_suspend_plan(&mut ops);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["ok"], true, "{out}");
        assert_eq!(v["routed"], false);
        assert!(v["tun"]["routes"].as_array().unwrap().is_empty());
        assert!(v["tun"]["dnsServers"].as_array().unwrap().is_empty());
        assert!(v["start"]["argv"].as_array().is_some());
        assert!(v["start"]["tunSock"]
            .as_str()
            .unwrap()
            .starts_with("mv-tun-"));
        let log_text = std::fs::read_to_string(logs.join("xray.log")).unwrap();
        assert!(log_text.contains(
            "[dns-refresh] config before leaving the selected network: skipped: no dynamic DNS meta\n"
        ));
        assert!(engine.state.vpn.standby);
        assert!(engine.state.vpn.switch.as_ref().unwrap().standby);

        // Reload works in standby too and leaves the standby/switch state alone.
        let out = engine.vpn_prepare_xray(&mut ops);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["ok"], true);
        assert!(v["start"]["argv"].as_array().is_some());
        assert!(engine.state.vpn.standby);
        assert!(engine.state.vpn.switch.as_ref().unwrap().standby);
        assert!(!engine.state.vpn.switch.as_ref().unwrap().tun_present);

        // Missing config -> error plan.
        std::fs::remove_file(data.join("config.v3.json")).unwrap();
        let out = engine.vpn_prepare_bring_up(&mut ops);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["ok"], false);
        assert!(v["error"].as_str().unwrap().starts_with("no config"));
    }

    #[test]
    fn proxy_notifier_content_from_prefs_and_external_session() {
        let mut prefs = std::collections::HashMap::new();
        prefs.insert("proxy_state:node".to_string(), "Node A".to_string());
        prefs.insert("proxy_state:notif_traffic".to_string(), "false".to_string());
        let mut ops = ops_nonroot()
            .with_prefs(prefs)
            .respond("settings.global", json!("5"));
        let out = notif_content_with_ops(&mut ops, false, Some("↑ 1 B/s"), Some("Σ"), false);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["title"], "Proxy is active");
        assert_eq!(v["contentText"], "Node: Node A");
        assert_eq!(v["stopLabel"], "Turn off proxy");
        assert_eq!(v["channel"], "mv_vpn");
        assert_eq!(v["notifId"], 1);

        // Traffic enabled + meter running -> speed lines.
        ops.prefs
            .insert("proxy_state:notif_traffic".into(), "true".into());
        let out = notif_content_with_ops(&mut ops, true, Some("↑ 1 B/s"), Some("Σ ↑ 1 B"), true);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["title"], "Proxy paused");
        assert_eq!(
            v["contentText"],
            "↑ 1 B/s  ·  Node: Node A VPN connected, proxy paused on this network"
        );
        assert_eq!(
            v["bigText"],
            "↑ 1 B/s\nΣ ↑ 1 B\nNode: Node A\nVPN connected, proxy paused on this network"
        );

        // Active external session (boot matches) overrides node/title.
        ops.prefs.insert(
            "ext_session:session".into(),
            r#"{"boot":5,"name":"Session X","callerLabel":"Browser"}"#.into(),
        );
        let out = notif_content_with_ops(&mut ops, false, None, None, false);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["title"], "RUNNING - Session X");
        assert_eq!(v["contentText"], "Requested by Browser");
        assert_eq!(v["stopLabel"], "Disconnect");
        // Stale boot -> external session ignored.
        ops.prefs.insert(
            "ext_session:session".into(),
            r#"{"boot":4,"name":"Session X","callerLabel":"Browser"}"#.into(),
        );
        let out = notif_content_with_ops(&mut ops, false, None, None, false);
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["title"], "Proxy is active");
    }

    #[test]
    fn sync_status_stores_sanitized_node_and_updates_notification() {
        let mut ops = ops_nonroot();
        let mut engine = Engine::new();
        let out = engine.ksu_call(
            &mut ops,
            "syncStatus",
            Some(r#"{"running":true,"nodeName":"  A\r\nB  "}"#),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["ok"], true);
        let set_node = ops
            .calls
            .iter()
            .find(|(o, _)| o == "notif.setNode")
            .expect("notif.setNode call");
        assert_eq!(set_node.1["name"], "A B");
        assert!(ops.called("notif.updateVpnNode"));
        // Root mode: notifyRoot action instead.
        let mut root_ops = ops_root();
        let mut engine = Engine::new();
        let out = engine.ksu_call(
            &mut root_ops,
            "syncStatus",
            Some(r#"{"running":true,"nodeName":"N"}"#),
        );
        let v = crate::remote_json::parse(&out).unwrap();
        assert!(v["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["op"] == "notifyRoot" && a["running"] == true));
        assert!(!root_ops.called("notif.updateVpnNode"));
    }

    #[test]
    fn engine_logs_build_zip_produces_archive() {
        let dir = tempfile::tempdir().unwrap();
        let files = dir.path().join("files");
        std::fs::create_dir_all(files.join("data")).unwrap();
        std::fs::write(files.join("data").join("config.v3.json"), "{}").unwrap();
        let mut env = FakeOps::ops_with_env(true);
        env.files_dir = files.to_string_lossy().replace('\\', "/");
        env.cache_dir = dir
            .path()
            .join("cache")
            .to_string_lossy()
            .replace('\\', "/");
        let mut ops = FakeOps::new()
            .with_env(env)
            .respond(
                "device.info",
                json!({"manufacturer":"G","model":"M","packageName":"com.huskydg.magicv2ray",
                       "timeZone":"UTC","tzOffsetMinutes":0}),
            )
            .respond("log.logcat", json!("I/mv2r: hi\n"))
            .script(
                "getprop",
                ExecResult::new(0, "[ro.product.model]: [M]\n", ""),
            )
            .script("== Runtime ==", ExecResult::new(0, "== Runtime ==\n", ""))
            .script("### ip addr", ExecResult::new(0, "### ip addr\n", ""))
            .script("tail -c 2097152", ExecResult::new(0, "logline\n", ""))
            .script("cat '", ExecResult::new(0, "{}", ""));
        let mut engine = Engine::new();
        let out = engine.logs_build_zip(&mut ops, Some(r#"{"settings.txt":"x=1"}"#));
        let v = crate::remote_json::parse(&out).unwrap();
        assert_eq!(v["ok"], true, "{out}");
        let path = v["path"].as_str().unwrap();
        assert!(std::path::Path::new(path).is_file());
        let file = std::fs::File::open(path).unwrap();
        let mut archive = zip::ZipArchive::new(file).unwrap();
        assert!(archive.by_name("settings.txt").is_ok());
        assert!(archive.by_name("deviceinfo.txt").is_ok());
        assert!(archive.by_name("app.log").is_ok());
        assert!(archive.by_name("xray.log").is_ok());
        assert!(archive.by_name("config.json").is_ok());
        assert!(archive.by_name("network.txt").is_ok());
    }

    #[test]
    fn applog_jni_ops_use_rust_storage() {
        let mut prefs: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let mut call = |op: &str, args: &Value| -> Value {
            let name = org_json::opt_str(args, "name");
            let key = org_json::opt_str(args, "key");
            let full = format!("{name}:{key}");
            match op {
                "prefs.get" => prefs
                    .get(&full)
                    .map(|s| Value::String(s.clone()))
                    .unwrap_or(Value::Null),
                "prefs.put" => {
                    prefs.insert(full, org_json::opt_str(args, "value"));
                    Value::Null
                }
                "prefs.remove" => {
                    prefs.remove(&full);
                    Value::Null
                }
                "prefs.all" => {
                    let mut m = Map::new();
                    let prefix = format!("{name}:");
                    for (k, v) in &prefs {
                        if let Some(rest) = k.strip_prefix(&prefix) {
                            m.insert(rest.to_string(), Value::String(v.clone()));
                        }
                    }
                    Value::String(org_json::to_string(&Value::Object(m)))
                }
                _ => Value::Null,
            }
        };
        crate::external_app_log::platform_op_with(
            "applog.add",
            &json!({"pkg":"com.a","kind":"connected","detail":"d"}),
            &mut call,
        );
        let got = crate::external_app_log::platform_op_with(
            "applog.get",
            &json!({"pkg":"com.a"}),
            &mut call,
        )
        .unwrap();
        let Value::String(text) = got else {
            panic!("expected string")
        };
        let arr: Vec<Value> = serde_json::from_str(&text).unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["k"], "connected");
    }
}
