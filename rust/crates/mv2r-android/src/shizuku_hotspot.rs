//! Pure logic of `ShizukuHotspot.java` and the separable parts of
//! `HotspotService.java`: "Share proxy via Shizuku" / ADB / root helper.
//!
//! * State and replies: states `IDLE`/`STARTING`/`ACTIVE`/`ERROR`, failures
//!   reported as `"<code>|<detail>"` with exit code 1, success as
//!   `"started\n"` / `"active\n"` / `"stopped\n"`.
//! * [`info_json`] — everything the WebUI card shows, including the fixed
//!   remote status key selection (`interface`, `clientCount`, `bytesUp`,
//!   `bytesDown`, `activeSince`, `log`).
//! * Shizuku availability ([`shizuku_state`], [`request_permission`]) and
//!   `doStart` ([`HotspotSession::do_start`] over [`HotspotStartHost`]):
//!   SDK >= 30, main engine up, Shizuku vs ADB/root backend choice, contract
//!   version, compatibility JSON, `prepare`/`activate` replies.
//! * Poller outcomes ([`poll_problem`], [`ended_unexpectedly`]) and the
//!   teardown state rules.
//! * `HotspotService` helpers: option parsing (`wifi`/`usb`, default wifi when
//!   both are false), compatibility JSON, status JSON, `/proc/net/dev` counter
//!   parsing, the 60-line log ring and `tailLog`, and the TUN spec constants
//!   (addresses, prefixes, MTU, DNS).
//!
//! Binder/AIDL plumbing, Shizuku binding, `TestNetworkManager` reflection,
//! tethering calls and the bridge `xray` process stay platform glue.

use crate::external_nodes::java_trim;
use crate::org_json;
use crate::remote_json;
use serde_json::{Map, Value};
use std::collections::VecDeque;

// ---- ShizukuHotspot.java constants
pub const REQ_PERMISSION: i32 = 4001;
pub const SHIZUKU_PACKAGES: [&str; 2] = ["moe.shizuku.privileged.api", "moe.shizuku.redirect"];
pub const SHIZUKU_RELEASES: &str = "https://github.com/RikkaApps/Shizuku/releases";
pub const BIND_TIMEOUT_S: u64 = 35;
pub const POLL_MS: u64 = 3_000;
pub const LOG_MAX_BYTES: usize = 512 * 1024;
/// `ShizukuHotspot.engineUp`: root-mode status cache (4 s).
pub const ENGINE_CACHE_MS: i64 = 4_000;
/// `ShizukuHotspot.LOG_MAX_BYTES` is the bridge log cap; the helper log tail
/// comes from `HotspotService.LOG_LINES`.
pub const REMOTE_KEYS: [&str; 6] = [
    "interface",
    "clientCount",
    "bytesUp",
    "bytesDown",
    "activeSince",
    "log",
];
pub const STATE_IDLE: &str = "IDLE";
pub const STATE_STARTING: &str = "STARTING";
pub const STATE_ACTIVE: &str = "ACTIVE";
pub const STATE_ERROR: &str = "ERROR";

// ---- HotspotService.java constants
pub const CONTRACT_VERSION: i32 = 1;
pub const TUN_ADDRESS: &str = "192.0.2.2";
pub const TUN_PREFIX: u8 = 24;
pub const TUN_ADDRESS_V6: &str = "2001:db8::2";
pub const TUN_PREFIX_V6: u8 = 64;
/// Keep in sync with the `mtu` of the bridge's tun inbound (`NonRootEnv.hotspotConfig`).
pub const TUN_MTU: i32 = 1500;
pub const TUN_DNS: [&str; 2] = ["1.1.1.1", "2606:4700:4700::1111"];
pub const TETHERING_WIFI: i32 = 0;
pub const TETHERING_USB: i32 = 1;
pub const AVAILABILITY_TIMEOUT_MS: u64 = 10_000;
pub const DOWNSTREAM_SETTLE_MS: u64 = 10_000;
pub const UPSTREAM_SETTLE_MS: u64 = 8_000;
pub const UPSTREAM_RELEASE_MS: u64 = 4_000;
pub const STOP_SETTLE_MS: u64 = 3_000;
pub const START_TIMEOUT_MS: u64 = 15_000;
pub const WATCHDOG_INTERVAL_MS: u64 = 5_000;
pub const DOWNSTREAM_STOP_ATTEMPTS: i32 = 3;
/// `HotspotService.LOG_LINES`.
pub const LOG_LINES: usize = 60;
/// An upstream drifting to another interface leaks, so it is fatal after very few strikes.
pub const DRIFT_STRIKES: i32 = 2;
/// An absent upstream forwards nothing (nothing leaks), so it is tolerated much longer.
pub const ABSENT_STRIKES: i32 = 12;
pub const DEFAULT_SERVICE_DETAIL: &str = "not started";

/// The TUN `HotspotService.bringUpTun` asks `TestNetworkManager` for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunSpec {
    pub ipv4: (&'static str, u8),
    pub ipv6: (&'static str, u8),
    pub mtu: i32,
    pub dns: [&'static str; 2],
}

pub fn tun_spec() -> TunSpec {
    TunSpec {
        ipv4: (TUN_ADDRESS, TUN_PREFIX),
        ipv6: (TUN_ADDRESS_V6, TUN_PREFIX_V6),
        mtu: TUN_MTU,
        dns: TUN_DNS,
    }
}

// ------------------------------------------------------------------ Shizuku state

/// `ShizukuHotspot.shizukuState`: `not_installed` | `not_running` |
/// `permission` | `ready`. A throwing Shizuku call is modelled by passing
/// `ping_binder = false` (the Java catch returns the same installed-based
/// answer).
pub fn shizuku_state(
    ping_binder: bool,
    installed: bool,
    pre_v11: bool,
    permission_granted: bool,
) -> &'static str {
    if !ping_binder {
        return if installed {
            "not_running"
        } else {
            "not_installed"
        };
    }
    if pre_v11 {
        return "not_running";
    }
    if !permission_granted {
        return "permission";
    }
    "ready"
}

/// `ShizukuHotspot.shizukuUid`: Shizuku's uid when the binder pings, else `-1`.
pub fn shizuku_uid(ping_binder: bool, uid: i32) -> i32 {
    if ping_binder {
        uid
    } else {
        -1
    }
}

/// `ShizukuHotspot.requestPermission`: result string
/// (`"requested"` | `"denied_forever"` | `"unavailable"`) and whether
/// `Shizuku.requestPermission(REQ_PERMISSION)` is invoked.
pub fn request_permission(
    ping_binder: bool,
    pre_v11: bool,
    permission_granted: bool,
    should_show_rationale: bool,
) -> (&'static str, bool) {
    if !ping_binder || pre_v11 {
        return ("unavailable", false);
    }
    if permission_granted {
        return ("requested", false);
    }
    if should_show_rationale {
        return ("denied_forever", false);
    }
    ("requested", true)
}

/// `ShizukuHotspot.info` input.
#[derive(Debug, Clone, PartialEq)]
pub struct HotspotInfo {
    pub sdk: i32,
    pub root: bool,
    /// `shizukuState(ctx)` (ignored when `root`: `"ready"`).
    pub shizuku_state: &'static str,
    /// `Shizuku.getUid()` (ignored when `root`: `-1`).
    pub shizuku_uid: i32,
    pub adb_paired: bool,
    pub adb_tcp: bool,
    pub via_root: bool,
    pub via_adb: bool,
    pub engine_running: bool,
    pub state: String,
    pub detail: String,
    pub code: String,
    /// Latest helper status JSON object.
    pub remote: Value,
}

/// `ShizukuHotspot.info`: JSON text for the WebUI card, key order as Java.
pub fn info_json(info: &HotspotInfo) -> String {
    let mut o = Map::new();
    o.insert("supported".into(), Value::Bool(info.sdk >= 30));
    o.insert("sdk".into(), Value::from(info.sdk));
    o.insert("root".into(), Value::Bool(info.root));
    o.insert(
        "shizuku".into(),
        Value::String(
            if info.root {
                "ready"
            } else {
                info.shizuku_state
            }
            .to_string(),
        ),
    );
    o.insert(
        "shizukuUid".into(),
        Value::from(if info.root { -1 } else { info.shizuku_uid }),
    );
    o.insert(
        "adbPaired".into(),
        Value::Bool(info.root || info.adb_paired),
    );
    o.insert("adbTcp".into(), Value::Bool(!info.root && info.adb_tcp));
    o.insert(
        "backend".into(),
        Value::String(
            if info.via_root {
                "root"
            } else if info.via_adb {
                "adb"
            } else {
                "shizuku"
            }
            .to_string(),
        ),
    );
    o.insert("engineRunning".into(), Value::Bool(info.engine_running));
    o.insert("state".into(), Value::String(info.state.clone()));
    o.insert("detail".into(), Value::String(info.detail.clone()));
    o.insert("code".into(), Value::String(info.code.clone()));
    if let Some(remote) = info.remote.as_object() {
        for k in REMOTE_KEYS {
            if let Some(v) = remote.get(k) {
                o.insert(k.to_string(), v.clone());
            }
        }
    }
    o.insert("busy".into(), Value::Bool(info.state == STATE_STARTING));
    org_json::to_string(&Value::Object(o))
}

// ------------------------------------------------------------------ start / stop

/// The reply tuple of `Done.done(code, out, err)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartReply {
    pub code: i32,
    pub out: String,
    pub err: String,
}

impl StartReply {
    pub fn new(code: i32, out: impl Into<String>, err: impl Into<String>) -> Self {
        Self {
            code,
            out: out.into(),
            err: err.into(),
        }
    }
}

/// `ShizukuHotspot.fail`: `(1, "", "<code>|<why>")`.
pub fn failure_reply(code: &str, why: Option<&str>) -> StartReply {
    StartReply::new(1, "", format!("{code}|{}", why.unwrap_or("")))
}

/// `ShizukuHotspot.doStart` platform calls.
pub trait HotspotStartHost {
    fn sdk(&mut self) -> i32;
    fn is_root_mode(&mut self) -> bool;
    fn engine_up(&mut self) -> bool;
    fn shizuku_state(&mut self) -> String;
    fn adb_paired(&mut self) -> bool;
    /// `NonRootEnv.ensure(app)`; `Err` is the Throwable text (`ClassName: message`).
    fn ensure_env(&mut self) -> Result<(), String> {
        Ok(())
    }
    /// `bind(app)`; `Err((code, message))` carries a `Failure` code or a
    /// Throwable mapped to `("failed", "ClassName: message")`.
    fn bind(&mut self, _via_adb: bool, _via_root: bool) -> Result<(), (String, String)> {
        Ok(())
    }
    fn contract_version(&mut self) -> i32 {
        CONTRACT_VERSION
    }
    fn check_compatibility(&mut self) -> String {
        r#"{"ok":true,"code":"ok","sdk":33,"uid":2000}"#.to_string()
    }
    /// `svc.prepare(options, lifetime)`.
    fn prepare(&mut self, _options: &str) -> String {
        r#"{"state":"PREPARED","detail":"tun up: testtun0"}"#.to_string()
    }
    /// `svc.getTunFd()` + `startBridge(app, tun)`; `Err` is the Throwable text.
    fn start_bridge(&mut self) -> Result<(), String> {
        Ok(())
    }
    /// `svc.activate()`.
    fn activate(&mut self) -> String {
        r#"{"state":"ACTIVE","detail":"active"}"#.to_string()
    }
    /// `finishFailed`: fetches `svc.getStatus()` into `remote` when the helper is bound.
    fn refresh_remote_on_failure(&mut self, _remote: &mut Map<String, Value>) {}
    /// `teardown(app, newState, why, code)`.
    fn teardown(&mut self, _new_state: &str, _why: &str, _code: &str) {}
    fn start_poller(&mut self) {}
}

/// The fields of `ShizukuHotspot` that `doStart` / `teardown` / `info` keep.
#[derive(Debug, Clone, PartialEq)]
pub struct HotspotSession {
    pub state: String,
    pub detail: String,
    pub error_code: String,
    pub remote: Map<String, Value>,
    pub via_adb: bool,
    pub via_root: bool,
    pub stopping: bool,
}

impl Default for HotspotSession {
    fn default() -> Self {
        Self::new()
    }
}

impl HotspotSession {
    pub fn new() -> Self {
        Self {
            state: STATE_IDLE.to_string(),
            detail: String::new(),
            error_code: String::new(),
            remote: Map::new(),
            via_adb: false,
            via_root: false,
            stopping: false,
        }
    }

    /// `ShizukuHotspot.teardown` state updates (the glue does stopPoller /
    /// svc.stop / killBridge / unbind around it).
    pub fn apply_teardown(&mut self, new_state: &str, why: &str, code: &str) {
        self.stopping = true;
        self.state = new_state.to_string();
        self.detail = why.to_string();
        self.error_code = code.to_string();
        if new_state == STATE_IDLE {
            self.remote = Map::new();
        }
        self.stopping = false;
    }

    /// `finishFailed`: keep the helper's last status (log lines stay visible), teardown to ERROR.
    fn finish_failed(
        &mut self,
        host: &mut dyn HotspotStartHost,
        code: &str,
        why: &str,
    ) -> StartReply {
        let mut remote = self.remote.clone();
        host.refresh_remote_on_failure(&mut remote);
        host.teardown(STATE_ERROR, why, code);
        self.apply_teardown(STATE_ERROR, why, code);
        self.remote = remote;
        failure_reply(code, Some(why))
    }

    /// Reply of `stop`: teardown to IDLE ("stopped") and `(0, "stopped\n", "")`.
    pub fn stop(&mut self, host: &mut dyn HotspotStartHost) -> StartReply {
        host.teardown(STATE_IDLE, "stopped", "");
        self.apply_teardown(STATE_IDLE, "stopped", "");
        StartReply::new(0, "stopped\n", "")
    }

    /// `onEngineDown` gate: nothing to do when IDLE with no service and no bridge.
    pub fn engine_down_needed(&self, service_present: bool, bridge_present: bool) -> bool {
        !(self.state == STATE_IDLE && !service_present && !bridge_present)
    }

    /// `onEngineDown` teardown.
    pub fn engine_down(&mut self, host: &mut dyn HotspotStartHost) -> StartReply {
        host.teardown(STATE_IDLE, "stopped with the proxy", "");
        self.apply_teardown(STATE_IDLE, "stopped with the proxy", "");
        StartReply::new(0, "stopped\n", "")
    }

    /// `ShizukuHotspot.doStart(app, optionsJson)`.
    pub fn do_start(
        &mut self,
        host: &mut dyn HotspotStartHost,
        options_json: Option<&str>,
    ) -> StartReply {
        if self.state == STATE_ACTIVE {
            return StartReply::new(0, "active\n", "");
        }
        self.state = STATE_STARTING.to_string();
        self.detail.clear();
        self.error_code.clear();
        self.remote = Map::new();
        self.stopping = false;

        if host.sdk() < 30 {
            return self.finish_failed(host, "sdk", "Android 11 or newer is required");
        }
        if !host.engine_up() {
            return self.finish_failed(host, "engine_off", "the proxy is not running");
        }
        self.via_root = host.is_root_mode();
        if self.via_root {
            // Root mode: the helper is started from the root shell, nothing to pair.
            self.via_adb = true;
        } else {
            let sh = host.shizuku_state();
            self.via_adb = sh != "ready";
            if self.via_adb && !host.adb_paired() {
                return self.finish_failed(host, "adb_not_paired", &format!("Shizuku is {sh}"));
            }
        }

        if let Err(e) = host.ensure_env() {
            return self.finish_failed(host, "failed", &e);
        }
        if let Err((code, msg)) = host.bind(self.via_adb, self.via_root) {
            return self.finish_failed(host, &code, &msg);
        }
        let contract = host.contract_version();
        if contract != CONTRACT_VERSION {
            return self.finish_failed(
                host,
                "stale_helper",
                &format!("app contract {CONTRACT_VERSION}, helper reports {contract}"),
            );
        }
        let compat_text = host.check_compatibility();
        let compat = match remote_json::parse(&compat_text) {
            Ok(v @ Value::Object(_)) => v,
            _ => {
                return self.finish_failed(
                    host,
                    "failed",
                    "JSONException: cannot parse compatibility reply",
                )
            }
        };
        if !org_json::opt_bool(&compat, "ok", false) {
            let code = format!("compat_{}", org_json::opt_str(&compat, "code"));
            let reason = org_json::opt_str(&compat, "reason");
            return self.finish_failed(host, &code, &reason);
        }

        let prep_text = host.prepare(options_json.unwrap_or("{}"));
        let prep = match remote_json::parse(&prep_text) {
            Ok(v @ Value::Object(_)) => {
                self.remote = v.as_object().cloned().unwrap_or_default();
                v
            }
            _ => {
                return self.finish_failed(
                    host,
                    "failed",
                    "JSONException: cannot parse prepare reply",
                )
            }
        };
        if org_json::opt_str(&prep, "state") != "PREPARED" {
            let detail = org_json::opt_str(&prep, "detail");
            return self.finish_failed(host, "failed", &detail);
        }

        if let Err(e) = host.start_bridge() {
            return self.finish_failed(host, "failed", &e);
        }

        let act_text = host.activate();
        let act = match remote_json::parse(&act_text) {
            Ok(v @ Value::Object(_)) => {
                self.remote = v.as_object().cloned().unwrap_or_default();
                v
            }
            _ => {
                return self.finish_failed(
                    host,
                    "failed",
                    "JSONException: cannot parse activate reply",
                )
            }
        };
        if org_json::opt_str(&act, "state") != "ACTIVE" {
            let detail = org_json::opt_str(&act, "detail");
            return self.finish_failed(host, "failed", &detail);
        }

        self.state = STATE_ACTIVE.to_string();
        self.detail = org_json::opt_str(&act, "detail");
        host.start_poller();
        StartReply::new(0, "started\n", "")
    }

    /// `ShizukuHotspot.onEngineUp`: starts sharing when the user asked it to
    /// follow the proxy; returns the options JSON, or `None` to do nothing.
    pub fn auto_start_options(
        settings: &Value,
        active: bool,
        starting: bool,
        shizuku_or_adb_ready: bool,
    ) -> Option<String> {
        if !org_json::opt_bool(settings, "shizukuShareAuto", false) || active || starting {
            return None;
        }
        if !shizuku_or_adb_ready {
            return None;
        }
        let mut o = Map::new();
        o.insert(
            "wifi".into(),
            Value::Bool(org_json::opt_bool(settings, "shizukuShareWifi", true)),
        );
        o.insert(
            "usb".into(),
            Value::Bool(org_json::opt_bool(settings, "shizukuShareUsb", false)),
        );
        Some(org_json::to_string(&Value::Object(o)))
    }
}

/// `ShizukuHotspot.onHelperLost` gate: only while ACTIVE or STARTING, and
/// the queued teardown only runs when still ACTIVE.
pub fn helper_lost_teardown(state: &str, stopping: bool) -> bool {
    !stopping && (state == STATE_ACTIVE || state == STATE_STARTING)
}

// ------------------------------------------------------------------ poller

/// `ShizukuHotspot.pollLoop`: the problem text for one poll iteration, or
/// `None` when everything is fine. `status`: `None` = no helper service,
/// `Some(Err(class))` = `getStatus()` / JSON parsing threw that exception
/// class, `Some(Ok(json))` = status JSON.
pub fn poll_problem(
    svc_present: bool,
    engine_up: bool,
    status: Option<Result<&str, &str>>,
) -> Option<String> {
    if !svc_present {
        return Some("the Shizuku helper process went away".to_string());
    }
    if !engine_up {
        return Some("the proxy stopped".to_string());
    }
    match status {
        Some(Err(class)) => Some(format!("lost contact with the Shizuku helper: {class}")),
        Some(Ok(json)) => match remote_json::parse(json) {
            Ok(v @ Value::Object(_)) => {
                let s = org_json::opt_str(&v, "state");
                if s == "ACTIVE" {
                    None
                } else {
                    let detail = match v.get("detail") {
                        None | Some(Value::Null) => {
                            format!("the session ended ({s})")
                        }
                        Some(Value::String(d)) => d.clone(),
                        Some(other) => org_json::java_to_string(other),
                    };
                    Some(detail)
                }
            }
            _ => Some("lost contact with the Shizuku helper: JSONException".to_string()),
        },
        None => Some("the Shizuku helper process went away".to_string()),
    }
}

/// `ShizukuHotspot.endedUnexpectedly`: `(newState, why, code)` when still
/// ACTIVE, with the engine-gone case returning to IDLE and no error code.
pub fn ended_unexpectedly(state: &str, why: &str) -> Option<(&'static str, String, &'static str)> {
    if state != STATE_ACTIVE {
        return None;
    }
    let engine_gone = why == "the proxy stopped";
    Some((
        if engine_gone { STATE_IDLE } else { STATE_ERROR },
        why.to_string(),
        if engine_gone { "" } else { "ended" },
    ))
}

/// `ShizukuHotspot.startBridge` error strings.
pub const HANDOFF_ERROR: &str = "could not hand the TUN fd to the bridge xray";
pub fn bridge_exited_after_start(code: i32) -> String {
    format!("the bridge xray exited right after start (code {code}), see hotspot.log")
}
pub fn bridge_exited_unexpectedly(code: i32) -> String {
    format!("the bridge xray exited (code {code}), see hotspot.log")
}

/// `ShizukuHotspot.tailLog`: last `lines` lines of the text (Java
/// `BufferedReader.readLine` line splitting: `\n`, `\r` or `\r\n`).
pub fn tail_log(text: &str, lines: usize) -> Vec<String> {
    let all = split_lines_java(text);
    if lines == 0 {
        return Vec::new();
    }
    let start = all.len().saturating_sub(lines);
    all[start..].to_vec()
}

/// `BufferedReader.readLine` splitting: line terminators are `\n`, `\r` and
/// `\r\n`; a final terminator does not produce an extra empty line.
pub fn split_lines_java(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\n' {
            out.push(std::mem::take(&mut cur));
        } else if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

// ------------------------------------------------------------------ HotspotService pure parts

/// `HotspotService.parseOptions`: `(wantWifi, wantUsb)`; defaults
/// wifi=true, usb=false; malformed JSON ignored; both false -> wifi=true.
pub fn parse_options(options: Option<&str>) -> (bool, bool) {
    let mobj = match options {
        Some(s) if !s.is_empty() => match remote_json::parse(s) {
            Ok(v @ Value::Object(_)) => Some(v),
            _ => None,
        },
        _ => Some(Value::Object(Map::new())),
    };
    let (mut wifi, usb) = match &mobj {
        Some(v) => (
            org_json::opt_bool(v, "wifi", true),
            org_json::opt_bool(v, "usb", false),
        ),
        None => (true, false),
    };
    if !wifi && !usb {
        wifi = true;
    }
    (wifi, usb)
}

/// `HotspotService.checkCompatibility` JSON. `context_reason` is written as
/// `"reason"` *before* the other fields only when the SDK check passed and
/// the context is unusable (that is where Java puts it before throwing).
pub fn compat_json(
    sdk: i32,
    uid: i32,
    context_usable: bool,
    context_reason: Option<&str>,
    test_network_available: bool,
    prefer_test_networks_available: bool,
) -> String {
    let mut o = Map::new();
    let code = compat_code(
        sdk,
        context_usable,
        test_network_available,
        prefer_test_networks_available,
    );
    // `contextUsable(o)` writes "reason" into the same JSONObject before the
    // other fields are put, and only on the context failure branch.
    if code == "context" {
        if let Some(r) = context_reason {
            o.insert("reason".into(), Value::String(r.to_string()));
        }
    }
    o.insert("ok".into(), Value::Bool(code == "ok"));
    o.insert("code".into(), Value::String(code.to_string()));
    o.insert("sdk".into(), Value::from(sdk));
    o.insert("uid".into(), Value::from(uid));
    org_json::to_string(&Value::Object(o))
}

/// `HotspotService.statusLocked` JSON: `{state, detail, interface (null or
/// name), bytesUp, bytesDown, clientCount, activeSince, wifi, usb, log}`.
#[allow(clippy::too_many_arguments)]
pub fn status_json(
    state: &str,
    detail: &str,
    interface: Option<&str>,
    bytes_up: i64,
    bytes_down: i64,
    client_count: i64,
    active_since: i64,
    want_wifi: bool,
    want_usb: bool,
    log: &[String],
) -> String {
    let mut o = Map::new();
    o.insert("state".into(), Value::String(state.to_string()));
    o.insert("detail".into(), Value::String(detail.to_string()));
    o.insert(
        "interface".into(),
        match interface {
            Some(i) => Value::String(i.to_string()),
            None => Value::Null,
        },
    );
    o.insert("bytesUp".into(), Value::from(bytes_up));
    o.insert("bytesDown".into(), Value::from(bytes_down));
    let count = if state == "ACTIVE" { client_count } else { 0 };
    o.insert("clientCount".into(), Value::from(count));
    o.insert("activeSince".into(), Value::from(active_since));
    o.insert("wifi".into(), Value::Bool(want_wifi));
    o.insert("usb".into(), Value::Bool(want_usb));
    o.insert(
        "log".into(),
        Value::Array(log.iter().map(|l| Value::String(l.clone())).collect()),
    );
    org_json::to_string(&Value::Object(o))
}

/// `HotspotService.readCounters`: parses `/proc/net/dev` for `iface`; returns
/// `(up, down)` = `(bytes field 8 tx, bytes field 0 rx)`, or `(0, 0)` when
/// the interface is missing or a counter does not parse.
pub fn read_counters(proc_net_dev: &str, iface: &str) -> (i64, i64) {
    let prefix = format!("{iface}:");
    for line in split_lines_java(proc_net_dev) {
        let s = java_trim(&line);
        let Some(rest) = s.strip_prefix(&prefix) else {
            continue;
        };
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() <= 8 {
            continue;
        }
        let (Ok(tx), Ok(rx)) = (fields[8].parse::<i64>(), fields[0].parse::<i64>()) else {
            return (0, 0);
        };
        return (tx, rx);
    }
    (0, 0)
}

/// `HotspotService.note`: append to the log ring, keeping the last
/// [`LOG_LINES`] lines.
pub fn push_log_line(log: &mut VecDeque<String>, line: &str) {
    log.push_back(line.to_string());
    while log.len() > LOG_LINES {
        log.pop_front();
    }
}

/// `HotspotService.checkCompatibility` code evaluation (without the JSON).
pub fn compat_code(
    sdk: i32,
    context_usable: bool,
    test_network_available: bool,
    prefer_test_networks_available: bool,
) -> &'static str {
    if sdk < 30 {
        "sdk"
    } else if !context_usable {
        "context"
    } else if !test_network_available {
        "no_test_network"
    } else if !prefer_test_networks_available {
        "no_prefer"
    } else {
        "ok"
    }
}

/// `HotspotService.checkCompatibility` code from a JSON reply, mapped by
/// `ShizukuHotspot.doStart` to the failure `"compat_<code>"`.
pub fn compat_failure_code(compat: &Value) -> Option<String> {
    if org_json::opt_bool(compat, "ok", false) {
        None
    } else {
        Some(format!("compat_{}", org_json::opt_str(compat, "code")))
    }
}

/// `ShizukuHotspot` engine check cache: whether the cached value is still
/// fresh (`elapsed - at < 4000`).
pub fn engine_cache_fresh(now_ms: i64, checked_at_ms: i64) -> bool {
    now_ms - checked_at_ms < ENGINE_CACHE_MS
}

/// `ShizukuHotspot.info` tail diagnostics message helper (not in Java text,
/// convenience for glue): keep the log lines as JSON array text.
pub fn tail_log_json(text: &str, lines: usize) -> String {
    let arr: Vec<Value> = tail_log(text, lines)
        .into_iter()
        .map(Value::String)
        .collect();
    org_json::to_string(&Value::Array(arr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tun_spec_and_constants_match_hotspot_service() {
        let spec = tun_spec();
        assert_eq!(spec.ipv4, ("192.0.2.2", 24));
        assert_eq!(spec.ipv6, ("2001:db8::2", 64));
        assert_eq!(spec.mtu, 1500);
        assert_eq!(spec.dns, ["1.1.1.1", "2606:4700:4700::1111"]);
        assert_eq!(CONTRACT_VERSION, 1);
        assert_eq!(TETHERING_WIFI, 0);
        assert_eq!(TETHERING_USB, 1);
        assert_eq!(LOG_LINES, 60);
        assert_eq!(DRIFT_STRIKES, 2);
        assert_eq!(ABSENT_STRIKES, 12);
        assert_eq!(LOG_MAX_BYTES, 512 * 1024);
        assert_eq!(BIND_TIMEOUT_S, 35);
        assert_eq!(POLL_MS, 3000);
        assert_eq!(REQ_PERMISSION, 4001);
        assert_eq!(TUN_MTU, crate::nonroot_env::HOTSPOT_TUN_MTU as i32);
    }

    #[test]
    fn shizuku_state_and_permission_tables() {
        assert_eq!(shizuku_state(false, false, false, false), "not_installed");
        assert_eq!(shizuku_state(false, true, false, false), "not_running");
        assert_eq!(shizuku_state(true, true, true, true), "not_running");
        assert_eq!(shizuku_state(true, true, false, false), "permission");
        assert_eq!(shizuku_state(true, true, false, true), "ready");
        assert_eq!(shizuku_uid(true, 2000), 2000);
        assert_eq!(shizuku_uid(false, 2000), -1);

        assert_eq!(
            request_permission(false, false, true, false),
            ("unavailable", false)
        );
        assert_eq!(
            request_permission(true, true, true, false),
            ("unavailable", false)
        );
        assert_eq!(
            request_permission(true, false, true, true),
            ("requested", false)
        );
        assert_eq!(
            request_permission(true, false, false, true),
            ("denied_forever", false)
        );
        assert_eq!(
            request_permission(true, false, false, false),
            ("requested", true)
        );
    }

    #[test]
    fn info_json_shape_all_branches() {
        let base = HotspotInfo {
            sdk: 33,
            root: false,
            shizuku_state: "ready",
            shizuku_uid: 2000,
            adb_paired: false,
            adb_tcp: true,
            via_root: false,
            via_adb: false,
            engine_running: true,
            state: "ACTIVE".into(),
            detail: "tun up: testtun0".into(),
            code: "".into(),
            remote: json!({
                "state": "ACTIVE", "detail": "x", "interface": "testtun0", "clientCount": 2,
                "bytesUp": 10, "bytesDown": 20, "activeSince": 123, "log": ["a", "b"],
                "extra": "ignored"
            }),
        };
        assert_eq!(
            info_json(&base),
            r#"{"supported":true,"sdk":33,"root":false,"shizuku":"ready","shizukuUid":2000,"adbPaired":false,"adbTcp":true,"backend":"shizuku","engineRunning":true,"state":"ACTIVE","detail":"tun up: testtun0","code":"","interface":"testtun0","clientCount":2,"bytesUp":10,"bytesDown":20,"activeSince":123,"log":["a","b"],"busy":false}"#
        );
        // Root mode: shizuku "ready", uid -1, adbPaired true, adbTcp false, backend root; STARTING -> busy.
        let root = HotspotInfo {
            root: true,
            shizuku_state: "not_installed",
            shizuku_uid: 1234,
            adb_paired: false,
            adb_tcp: true,
            via_root: true,
            via_adb: true,
            state: "STARTING".into(),
            remote: json!({}),
            ..base.clone()
        };
        let v: Value = remote_json::parse(&info_json(&root)).unwrap();
        assert_eq!(v["root"], true);
        assert_eq!(v["shizuku"], "ready");
        assert_eq!(v["shizukuUid"], -1);
        assert_eq!(v["adbPaired"], true);
        assert_eq!(v["adbTcp"], false);
        assert_eq!(v["backend"], "root");
        assert_eq!(v["busy"], true);
        assert!(v.get("interface").is_none());
        // Non-root ADB backend, unsupported SDK, remote keys filtered/ordered even if remote order differs.
        let adb = HotspotInfo {
            sdk: 29,
            shizuku_state: "permission",
            shizuku_uid: 2000,
            adb_paired: true,
            adb_tcp: false,
            via_adb: true,
            remote: json!({"log": ["l"], "weird": 1, "interface": null, "bytesDown": 5}),
            state: "ERROR".into(),
            detail: "the proxy stopped".into(),
            code: "engine_off".into(),
            ..base
        };
        assert_eq!(
            info_json(&adb),
            r#"{"supported":false,"sdk":29,"root":false,"shizuku":"permission","shizukuUid":2000,"adbPaired":true,"adbTcp":false,"backend":"adb","engineRunning":true,"state":"ERROR","detail":"the proxy stopped","code":"engine_off","interface":null,"bytesDown":5,"log":["l"],"busy":false}"#
        );
    }

    #[test]
    fn parse_options_rules() {
        assert_eq!(parse_options(None), (true, false));
        assert_eq!(parse_options(Some("")), (true, false));
        assert_eq!(parse_options(Some("{}")), (true, false));
        assert_eq!(parse_options(Some("{bad")), (true, false));
        assert_eq!(parse_options(Some("[1]")), (true, false));
        assert_eq!(
            parse_options(Some(r#"{"wifi":false,"usb":true}"#)),
            (false, true)
        );
        // Both false -> wifi forced on.
        assert_eq!(
            parse_options(Some(r#"{"wifi":false,"usb":false}"#)),
            (true, false)
        );
        assert_eq!(parse_options(Some(r#"{"wifi":false}"#)), (true, false));
        assert_eq!(
            parse_options(Some(r#"{"wifi":"false","usb":"true"}"#)),
            (false, true)
        );
        assert_eq!(parse_options(Some(r#"{"usb":true}"#)), (true, true));
        assert_eq!(parse_options(Some(r#"{"wifi":1,"usb":0}"#)), (true, false));
    }

    #[test]
    fn compatibility_json_codes_and_reason_order() {
        assert_eq!(
            compat_json(30, 2000, true, None, true, true),
            r#"{"ok":true,"code":"ok","sdk":30,"uid":2000}"#
        );
        assert_eq!(compat_code(29, true, true, true), "sdk");
        assert_eq!(
            compat_json(29, 2000, false, Some("nope"), false, false),
            r#"{"ok":false,"code":"sdk","sdk":29,"uid":2000}"#
        );
        // Context failure: reason comes first (JSONObject.put before the rest).
        assert_eq!(
            compat_json(
                31,
                2000,
                false,
                Some("SecurityException: denied"),
                true,
                true
            ),
            r#"{"reason":"SecurityException: denied","ok":false,"code":"context","sdk":31,"uid":2000}"#
        );
        assert_eq!(
            compat_json(31, 2000, false, None, true, true),
            r#"{"ok":false,"code":"context","sdk":31,"uid":2000}"#
        );
        assert_eq!(compat_code(31, true, false, true), "no_test_network");
        assert_eq!(compat_code(31, true, true, false), "no_prefer");
        assert_eq!(
            compat_json(31, 0, true, None, false, true),
            r#"{"ok":false,"code":"no_test_network","sdk":31,"uid":0}"#
        );
        assert_eq!(
            compat_json(31, 0, true, None, true, false),
            r#"{"ok":false,"code":"no_prefer","sdk":31,"uid":0}"#
        );
        assert_eq!(
            compat_failure_code(&json!({"ok": true, "code": "ok"})),
            None
        );
        assert_eq!(
            compat_failure_code(&json!({"ok": false, "code": "no_prefer"})),
            Some("compat_no_prefer".into())
        );
        assert_eq!(compat_failure_code(&json!({})), Some("compat_".into()));
    }

    #[test]
    fn status_json_and_counters() {
        let log = vec![
            "prepare: wifi=true usb=false".to_string(),
            "tun up: testtun0".to_string(),
        ];
        assert_eq!(
            status_json(
                "ACTIVE",
                "tun up: testtun0",
                Some("testtun0"),
                100,
                200,
                3,
                99,
                true,
                false,
                &log
            ),
            r#"{"state":"ACTIVE","detail":"tun up: testtun0","interface":"testtun0","bytesUp":100,"bytesDown":200,"clientCount":3,"activeSince":99,"wifi":true,"usb":false,"log":["prepare: wifi=true usb=false","tun up: testtun0"]}"#
        );
        // Non-ACTIVE hides clientCount; null interface.
        assert_eq!(
            status_json("PREPARED", "x", None, 0, 0, 7, 0, false, true, &[]),
            r#"{"state":"PREPARED","detail":"x","interface":null,"bytesUp":0,"bytesDown":0,"clientCount":0,"activeSince":0,"wifi":false,"usb":true,"log":[]}"#
        );

        let proc = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n  tun0: 1200 10 0 0 0 0 0 0 3400 20 0 0 0 0 0 0\n wlan0: 1 2 3 4 5 6 7 8 9 10\n";
        assert_eq!(read_counters(proc, "tun0"), (3400, 1200));
        assert_eq!(read_counters(proc, "wlan0"), (9, 1));
        assert_eq!(read_counters(proc, "missing0"), (0, 0));
        // Parsing error aborts with (0, 0).
        let bad = "  tun0: 12x 1 2 3 4 5 6 7 8\n  tun0: 1 2 3 4 5 6 7 8 9\n";
        assert_eq!(read_counters(bad, "tun0"), (0, 0));
        // Too few fields is skipped (continues to the next line).
        let short = "  tun0: 1 2 3\n  tun0: 5 0 0 0 0 0 0 0 15\n";
        assert_eq!(read_counters(short, "tun0"), (15, 5));
        // Interface name must match exactly up to ":" (tun0 vs tun00).
        let prefix = "  tun00: 1 0 0 0 0 0 0 0 2\n";
        assert_eq!(read_counters(prefix, "tun0"), (0, 0));
    }

    #[test]
    fn log_ring_and_tail() {
        let mut ring = VecDeque::new();
        for i in 0..70 {
            push_log_line(&mut ring, &format!("line {i}"));
        }
        assert_eq!(ring.len(), 60);
        assert_eq!(ring.front().unwrap(), "line 10");
        assert_eq!(ring.back().unwrap(), "line 69");

        let text = "a\nb\nc\nd\n";
        assert_eq!(tail_log(text, 2), vec!["c", "d"]);
        assert_eq!(tail_log(text, 10), vec!["a", "b", "c", "d"]);
        assert_eq!(tail_log(text, 0), Vec::<String>::new());
        assert_eq!(tail_log("", 5), Vec::<String>::new());
        // Lone \r, \r\n and a last line without terminator.
        assert_eq!(split_lines_java("a\rb\r\nc\nd"), vec!["a", "b", "c", "d"]);
        assert_eq!(tail_log("1\r2\r\n3", 2), vec!["2", "3"]);
        assert_eq!(tail_log_json("x\ny\n", 1), r#"["y"]"#);
    }

    #[derive(Default)]
    struct FakeStart {
        sdk: i32,
        root: bool,
        engine_up: bool,
        shizuku: String,
        adb_paired: bool,
        ensure: Option<Result<(), String>>,
        bind: Option<Result<(), (String, String)>>,
        contract: i32,
        compat: String,
        prepare: String,
        bridge: Option<Result<(), String>>,
        activate: String,
        remote_on_failure: Option<String>,
        calls: Vec<String>,
        poller_started: usize,
    }

    impl FakeStart {
        fn ready() -> Self {
            Self {
                sdk: 33,
                engine_up: true,
                shizuku: "ready".into(),
                contract: CONTRACT_VERSION,
                compat: r#"{"ok":true,"code":"ok"}"#.into(),
                prepare: r#"{"state":"PREPARED","detail":"tun up: testtun0"}"#.into(),
                activate: r#"{"state":"ACTIVE","detail":"tun up: testtun0"}"#.into(),
                ..Default::default()
            }
        }
    }

    impl HotspotStartHost for FakeStart {
        fn sdk(&mut self) -> i32 {
            self.sdk
        }
        fn is_root_mode(&mut self) -> bool {
            self.root
        }
        fn engine_up(&mut self) -> bool {
            self.engine_up
        }
        fn shizuku_state(&mut self) -> String {
            self.shizuku.clone()
        }
        fn adb_paired(&mut self) -> bool {
            self.adb_paired
        }
        fn ensure_env(&mut self) -> Result<(), String> {
            self.calls.push("ensure".into());
            self.ensure.clone().unwrap_or(Ok(()))
        }
        fn bind(&mut self, via_adb: bool, via_root: bool) -> Result<(), (String, String)> {
            self.calls.push(format!("bind:{via_adb}:{via_root}"));
            self.bind.clone().unwrap_or(Ok(()))
        }
        fn contract_version(&mut self) -> i32 {
            self.contract
        }
        fn check_compatibility(&mut self) -> String {
            self.compat.clone()
        }
        fn prepare(&mut self, options: &str) -> String {
            self.calls.push(format!("prepare:{options}"));
            self.prepare.clone()
        }
        fn start_bridge(&mut self) -> Result<(), String> {
            self.calls.push("bridge".into());
            self.bridge.clone().unwrap_or(Ok(()))
        }
        fn activate(&mut self) -> String {
            self.calls.push("activate".into());
            self.activate.clone()
        }
        fn refresh_remote_on_failure(&mut self, remote: &mut Map<String, Value>) {
            if let Some(r) = &self.remote_on_failure {
                if let Ok(Value::Object(m)) = remote_json::parse(r) {
                    *remote = m;
                }
            }
        }
        fn teardown(&mut self, new_state: &str, why: &str, code: &str) {
            self.calls
                .push(format!("teardown:{new_state}:{why}:{code}"));
        }
        fn start_poller(&mut self) {
            self.poller_started += 1;
        }
    }

    #[test]
    fn do_start_success_and_already_active() {
        let mut host = FakeStart::ready();
        let mut sess = HotspotSession::new();
        let r = sess.do_start(&mut host, None);
        assert_eq!(r, StartReply::new(0, "started\n", ""));
        assert_eq!(sess.state, STATE_ACTIVE);
        assert_eq!(sess.detail, "tun up: testtun0");
        assert!(!sess.via_adb && !sess.via_root);
        assert_eq!(host.poller_started, 1);
        assert_eq!(
            host.calls,
            vec![
                "ensure",
                "bind:false:false",
                "prepare:{}",
                "bridge",
                "activate"
            ]
        );
        assert_eq!(sess.remote["state"], "ACTIVE");

        // Already ACTIVE: immediate "active\n", nothing called.
        host.calls.clear();
        let r = sess.do_start(&mut host, Some(r#"{"wifi":true}"#));
        assert_eq!(r, StartReply::new(0, "active\n", ""));
        assert!(host.calls.is_empty());

        // Options are passed through (null -> "{}", empty string stays empty).
        let mut host = FakeStart::ready();
        let mut sess = HotspotSession::new();
        sess.do_start(&mut host, Some(r#"{"usb":true}"#));
        assert!(host.calls.contains(&r#"prepare:{"usb":true}"#.to_string()));
        let mut host = FakeStart::ready();
        let mut sess = HotspotSession::new();
        sess.do_start(&mut host, Some(""));
        assert!(host.calls.contains(&"prepare:".to_string()));
    }

    #[test]
    fn do_start_backend_selection_and_failures() {
        // SDK < 30.
        let mut host = FakeStart::ready();
        host.sdk = 29;
        let mut sess = HotspotSession::new();
        let r = sess.do_start(&mut host, None);
        assert_eq!(
            r,
            StartReply::new(1, "", "sdk|Android 11 or newer is required")
        );
        assert_eq!(sess.state, STATE_ERROR);
        assert_eq!(sess.detail, "Android 11 or newer is required");
        assert_eq!(sess.error_code, "sdk");
        assert!(host
            .calls
            .iter()
            .any(|c| c == "teardown:ERROR:Android 11 or newer is required:sdk"));

        // Engine off.
        let mut host = FakeStart::ready();
        host.engine_up = false;
        let mut sess = HotspotSession::new();
        assert_eq!(
            sess.do_start(&mut host, None),
            StartReply::new(1, "", "engine_off|the proxy is not running")
        );

        // Shizuku not ready and ADB not paired.
        let mut host = FakeStart::ready();
        host.shizuku = "permission".into();
        host.adb_paired = false;
        let mut sess = HotspotSession::new();
        assert_eq!(
            sess.do_start(&mut host, None),
            StartReply::new(1, "", "adb_not_paired|Shizuku is permission")
        );
        assert!(sess.via_adb);

        // Shizuku not ready but ADB paired -> via_adb bind.
        let mut host = FakeStart::ready();
        host.shizuku = "not_running".into();
        host.adb_paired = true;
        let mut sess = HotspotSession::new();
        assert_eq!(sess.do_start(&mut host, None).code, 0);
        assert!(sess.via_adb && !sess.via_root);
        assert!(host.calls.contains(&"bind:true:false".to_string()));

        // Root mode: via_adb + via_root, no pairing needed.
        let mut host = FakeStart::ready();
        host.root = true;
        host.shizuku = "not_installed".into();
        host.adb_paired = false;
        let mut sess = HotspotSession::new();
        assert_eq!(sess.do_start(&mut host, None).code, 0);
        assert!(sess.via_adb && sess.via_root);
        assert!(host.calls.contains(&"bind:true:true".to_string()));

        // ensure() failure -> "failed|<text>".
        let mut host = FakeStart::ready();
        host.ensure = Some(Err("IOException: cannot create /x".into()));
        let mut sess = HotspotSession::new();
        assert_eq!(
            sess.do_start(&mut host, None),
            StartReply::new(1, "", "failed|IOException: cannot create /x")
        );

        // bind() Failure code/message.
        let mut host = FakeStart::ready();
        host.bind = Some(Err(("bind_failed".into(), "Shizuku did not start the helper process within 35 s (adb logcat -s ShizukuServiceStarter shows why)".into())));
        let mut sess = HotspotSession::new();
        let r = sess.do_start(&mut host, None);
        assert_eq!(r.code, 1);
        assert_eq!(r.out, "");
        assert_eq!(r.err, "bind_failed|Shizuku did not start the helper process within 35 s (adb logcat -s ShizukuServiceStarter shows why)");

        // Contract mismatch.
        let mut host = FakeStart::ready();
        host.contract = 2;
        let mut sess = HotspotSession::new();
        assert_eq!(
            sess.do_start(&mut host, None),
            StartReply::new(1, "", "stale_helper|app contract 1, helper reports 2")
        );

        // Compatibility failure -> compat_<code>|<reason>.
        let mut host = FakeStart::ready();
        host.compat = r#"{"ok":false,"code":"no_prefer","reason":"old module","sdk":31}"#.into();
        let mut sess = HotspotSession::new();
        assert_eq!(
            sess.do_start(&mut host, None),
            StartReply::new(1, "", "compat_no_prefer|old module")
        );
        assert_eq!(sess.error_code, "compat_no_prefer");
        assert_eq!(sess.state, STATE_ERROR);

        // Unparseable compatibility reply -> JSONException mapped to failed.
        let mut host = FakeStart::ready();
        host.compat = "{bad".into();
        let mut sess = HotspotSession::new();
        assert_eq!(
            sess.do_start(&mut host, None),
            StartReply::new(
                1,
                "",
                "failed|JSONException: cannot parse compatibility reply"
            )
        );

        // prepare fails -> "failed|<detail>"; bridge failure -> "failed|<throwable>".
        let mut host = FakeStart::ready();
        host.prepare = r#"{"state":"STARTING"}"#.into();
        let mut sess = HotspotSession::new();
        assert_eq!(
            sess.do_start(&mut host, None),
            StartReply::new(1, "", "failed|")
        );
        let mut host = FakeStart::ready();
        host.prepare = r#"{"state":"ERROR","detail":"test_network unavailable"}"#.into();
        let mut sess = HotspotSession::new();
        assert_eq!(
            sess.do_start(&mut host, None),
            StartReply::new(1, "", "failed|test_network unavailable")
        );
        let mut host = FakeStart::ready();
        host.bridge = Some(Err(
            "IOException: could not hand the TUN fd to the bridge xray".into(),
        ));
        let mut sess = HotspotSession::new();
        assert_eq!(
            sess.do_start(&mut host, None),
            StartReply::new(
                1,
                "",
                "failed|IOException: could not hand the TUN fd to the bridge xray"
            )
        );

        // activate not ACTIVE -> failed with detail; activate unparseable -> JSONException.
        let mut host = FakeStart::ready();
        host.activate = r#"{"state":"STARTING","detail":"no upstream"}"#.into();
        let mut sess = HotspotSession::new();
        assert_eq!(
            sess.do_start(&mut host, None),
            StartReply::new(1, "", "failed|no upstream")
        );
        assert!(sess.remote.contains_key("state"));
        assert_eq!(sess.remote["state"], "STARTING");
        let mut host = FakeStart::ready();
        host.activate = "nope".into();
        let mut sess = HotspotSession::new();
        assert_eq!(
            sess.do_start(&mut host, None),
            StartReply::new(1, "", "failed|JSONException: cannot parse activate reply")
        );

        // finishFailed keeps the helper status fetched at failure time.
        let mut host = FakeStart::ready();
        host.activate = r#"{"state":"ERROR","detail":"boom"}"#.into();
        host.remote_on_failure = Some(r#"{"state":"ERROR","detail":"boom","log":["a"]}"#.into());
        let mut sess = HotspotSession::new();
        assert_eq!(
            sess.do_start(&mut host, None),
            StartReply::new(1, "", "failed|boom")
        );
        assert_eq!(sess.remote["log"], json!(["a"]));
        assert_eq!(sess.remote["detail"], "boom");
    }

    #[test]
    fn teardown_stop_engine_down_and_helper_lost() {
        let mut host = FakeStart::ready();
        let mut sess = HotspotSession::new();
        assert!(!sess.engine_down_needed(false, false));
        assert!(sess.engine_down_needed(true, false));
        assert!(sess.engine_down_needed(false, true));
        sess.do_start(&mut host, None);
        assert!(sess.engine_down_needed(false, false));
        let r = sess.stop(&mut host);
        assert_eq!(r, StartReply::new(0, "stopped\n", ""));
        assert_eq!(sess.state, STATE_IDLE);
        assert_eq!(sess.detail, "stopped");
        assert!(sess.remote.is_empty());
        assert!(host.calls.contains(&"teardown:IDLE:stopped:".to_string()));

        // engine down -> IDLE "stopped with the proxy", remote cleared.
        let mut host = FakeStart::ready();
        let mut sess = HotspotSession::new();
        sess.do_start(&mut host, None);
        sess.engine_down(&mut host);
        assert_eq!(sess.state, STATE_IDLE);
        assert_eq!(sess.detail, "stopped with the proxy");
        assert!(sess.remote.is_empty());

        // Failed start keeps remote after teardown; a successful stop clears it again.
        let mut host = FakeStart::ready();
        host.remote_on_failure = Some(r#"{"state":"ERROR","log":["keep"]}"#.into());
        host.prepare = r#"{"state":"ERROR","detail":"x"}"#.into();
        let mut sess = HotspotSession::new();
        sess.do_start(&mut host, None);
        assert_eq!(sess.state, STATE_ERROR);
        assert_eq!(sess.remote["log"], json!(["keep"]));
        sess.stop(&mut host);
        assert!(sess.remote.is_empty());
        assert_eq!(sess.error_code, "");

        // onHelperLost gate.
        assert!(helper_lost_teardown(STATE_ACTIVE, false));
        assert!(helper_lost_teardown(STATE_STARTING, false));
        assert!(!helper_lost_teardown(STATE_ACTIVE, true));
        assert!(!helper_lost_teardown(STATE_IDLE, false));
        assert!(!helper_lost_teardown(STATE_ERROR, false));
    }

    #[test]
    fn poller_problem_and_ended_unexpectedly() {
        assert_eq!(
            poll_problem(false, true, None),
            Some("the Shizuku helper process went away".into())
        );
        assert_eq!(
            poll_problem(true, false, None),
            Some("the proxy stopped".into())
        );
        assert_eq!(
            poll_problem(true, true, Some(Ok(r#"{"state":"ACTIVE"}"#))),
            None
        );
        assert_eq!(
            poll_problem(
                true,
                true,
                Some(Ok(r#"{"state":"IDLE","detail":"tun gone"}"#))
            ),
            Some("tun gone".into())
        );
        assert_eq!(
            poll_problem(true, true, Some(Ok(r#"{"state":"ERROR"}"#))),
            Some("the session ended (ERROR)".into())
        );
        assert_eq!(
            poll_problem(true, true, Some(Ok(r#"{"state":"STARTING","detail":""}"#))),
            Some("".into())
        );
        assert_eq!(
            poll_problem(true, true, Some(Ok(r#"{"state":"ACTIVE"}"#))),
            None
        );
        assert_eq!(
            poll_problem(true, true, Some(Ok("{bad"))),
            Some("lost contact with the Shizuku helper: JSONException".into())
        );
        assert_eq!(
            poll_problem(true, true, Some(Err("DeadObjectException"))),
            Some("lost contact with the Shizuku helper: DeadObjectException".into())
        );

        // endedUnexpectedly.
        assert_eq!(ended_unexpectedly(STATE_STARTING, "x"), None);
        assert_eq!(ended_unexpectedly(STATE_IDLE, "the proxy stopped"), None);
        assert_eq!(
            ended_unexpectedly(STATE_ACTIVE, "the proxy stopped"),
            Some((STATE_IDLE, "the proxy stopped".into(), ""))
        );
        assert_eq!(
            ended_unexpectedly(
                STATE_ACTIVE,
                "the bridge xray exited (code 2), see hotspot.log"
            ),
            Some((
                STATE_ERROR,
                "the bridge xray exited (code 2), see hotspot.log".into(),
                "ended"
            ))
        );
        assert_eq!(
            ended_unexpectedly(STATE_ACTIVE, "the Shizuku helper process went away"),
            Some((
                STATE_ERROR,
                "the Shizuku helper process went away".into(),
                "ended"
            ))
        );
    }

    #[test]
    fn auto_start_and_bridge_messages() {
        let st =
            json!({"shizukuShareAuto": true, "shizukuShareWifi": false, "shizukuShareUsb": true});
        assert_eq!(
            HotspotSession::auto_start_options(&st, false, false, true),
            Some(r#"{"wifi":false,"usb":true}"#.to_string())
        );
        // Defaults wifi=true, usb=false.
        let st2 = json!({"shizukuShareAuto": true});
        assert_eq!(
            HotspotSession::auto_start_options(&st2, false, false, true),
            Some(r#"{"wifi":true,"usb":false}"#.to_string())
        );
        assert_eq!(
            HotspotSession::auto_start_options(&st2, false, false, false),
            None
        );
        assert_eq!(
            HotspotSession::auto_start_options(&st2, true, false, true),
            None
        );
        assert_eq!(
            HotspotSession::auto_start_options(&st2, false, true, true),
            None
        );
        assert_eq!(
            HotspotSession::auto_start_options(&json!({}), false, false, true),
            None
        );
        assert_eq!(
            HotspotSession::auto_start_options(
                &json!({"shizukuShareAuto": "true"}),
                false,
                false,
                true
            ),
            Some(r#"{"wifi":true,"usb":false}"#.to_string())
        );

        assert_eq!(
            HANDOFF_ERROR,
            "could not hand the TUN fd to the bridge xray"
        );
        assert_eq!(
            bridge_exited_after_start(7),
            "the bridge xray exited right after start (code 7), see hotspot.log"
        );
        assert_eq!(
            bridge_exited_unexpectedly(1),
            "the bridge xray exited (code 1), see hotspot.log"
        );
        assert!(engine_cache_fresh(3999, 0));
        assert!(!engine_cache_fresh(4000, 0)); // strict `< 4000`
        assert!(engine_cache_fresh(4000, 1)); // 3999 ms elapsed -> still fresh
        assert!(engine_cache_fresh(0, 0));
    }
}
