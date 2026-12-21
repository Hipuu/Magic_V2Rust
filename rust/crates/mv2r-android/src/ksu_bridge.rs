//! Port of `KsuBridge.java`: the `window.ksu` JavaScript bridge exposed to the
//! WebUI. Every `@JavascriptInterface` method becomes a function here that
//! validates its arguments exactly like the Java code, builds the same script
//! or JS callback snippet and delegates platform work to the [`BridgeHost`]
//! trait (WebView activity, PackageManager, root shell, HTTP client, clipboard,
//! notifications, external session, update checker, hotspot ...).
//!
//! Script building (`exec` -> [`build_script`]) uses `RootShell.sq` quoting and
//! the `PATH="$PATH:<activeModdir>/bin"` export. JS delivery snippets use
//! Android `JSONObject.quote` (`\/` escaping, see
//! [`crate::external_session::android_json_quote`]).
//!
//! `exec` in non-root mode hands the command to `VpnController.intercept`
//! first (`host.vpn_intercept`), falling back to `RootShell.run(script, 0)`
//! when it is not a `proxy_control` line.

use crate::external_session::android_json_quote;
use crate::geo_assets;
use crate::http_bridge::HttpReply;
use crate::org_json;
use crate::remote_json;
use crate::shell_quote::sq;
use crate::vpn_plan::VpnController;
use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;

pub const CB_RE: &str = r"^[A-Za-z0-9_]{1,64}$";
pub const ENV_KEY_RE: &str = r"^[A-Za-z_][A-Za-z0-9_]*$";
pub const IFACE_RE: &str = r"^[A-Za-z0-9_.:-]{1,15}$";
pub const APP_LOG_PKG_RE: &str = r"^[A-Za-z0-9_.]{1,255}$";
pub const APP_LOG_KIND_RE: &str = r"^[a-z_]{1,32}$";
/// `(?i)^https://\S+$` with Java's ASCII `\S`.
pub const HTTPS_URL_RE: &str = r"(?i)^https://[^ \t\n\x0B\x0C\r]+$";
/// `^https?://[^\s]+$` with Java's ASCII `\s`.
pub const OPEN_URL_RE: &str = r"^https?://[^ \t\n\x0B\x0C\r]+$";
pub const CHROME_COLOR_RE: &str = r"^#[0-9A-Fa-f]{6}$";
pub const ROOT_SOCKS_LOOPBACK: &str = "127.17.1.3:808";
pub const RUN_MODE_ROOT: &str = "root";
pub const RUN_MODE_NONROOT: &str = "nonroot";
pub const HELPER: &str = "/data/adb/modules/magic_v2ray/bin/xhuskydg_helper";
pub const CLIP_LABEL: &str = "Magic V2Ray";
pub const DEFAULT_SAVE_NAME: &str = "hosts.txt";

fn re(cell: &'static OnceLock<Regex>, pattern: &'static str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("valid regex"))
}
fn cb_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, CB_RE)
}
fn env_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, ENV_KEY_RE)
}
fn app_log_pkg_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, APP_LOG_PKG_RE)
}
fn app_log_kind_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, APP_LOG_KIND_RE)
}
fn https_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, HTTPS_URL_RE)
}
fn open_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, OPEN_URL_RE)
}
fn chrome_color_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, CHROME_COLOR_RE)
}

// ------------------------------------------------------------------ types

/// `RootShell.Result`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExecResult {
    pub code: i32,
    pub out: String,
    pub err: String,
}

impl ExecResult {
    pub fn new(code: i32, out: impl Into<String>, err: impl Into<String>) -> Self {
        Self {
            code,
            out: out.into(),
            err: err.into(),
        }
    }
    pub fn ok(&self) -> bool {
        self.code == 0
    }
}

/// A platform sensor / settings call threw (caught in Java).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeError;

/// `ApplicationInfo` subset for `listPackages`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppEntry {
    pub package_name: String,
    pub is_system: bool,
}

/// `PackageInfo` + `ApplicationInfo` subset for `getPackagesInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageInfoEntry {
    pub package_name: String,
    pub app_label: String,
    /// `PackageInfo.versionName`, `None` when null (written as `""`).
    pub version_name: Option<String>,
    pub version_code: i64,
    pub is_system: bool,
    pub uid: i64,
}

/// One-shot pending slots held by the host activity (`MainActivity.pending*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingSlot {
    Link,
    ProviderConnect,
    ProviderInfo,
    ProviderAdd,
    ProviderSync,
}

/// Platform side of `KsuBridge.java`.
pub trait BridgeHost {
    // ---- context / run mode
    fn is_non_root(&mut self) -> bool {
        false
    }
    /// `NonRootEnv.activeModdir(ctx)`.
    fn active_moddir(&mut self) -> String {
        String::new()
    }
    /// `activity != null`.
    fn has_activity(&mut self) -> bool {
        false
    }
    /// `activity instanceof MainActivity`.
    fn is_main_activity(&mut self) -> bool {
        false
    }

    // ---- exec
    /// `VpnController.intercept(app, activity, command)` in non-root mode.
    fn vpn_intercept(&mut self, _command: &str) -> Option<ExecResult> {
        None
    }
    /// `RootShell.run(script, timeoutMs)`.
    fn root_run(&mut self, _script: &str, _timeout_ms: u64) -> ExecResult {
        ExecResult::default()
    }

    // ---- http
    fn http_request(&mut self, _options: Option<&str>) -> HttpReply {
        HttpReply {
            code: 1,
            body: String::new(),
            meta: r#"{"ok":false,"totalMs":0,"error":"unavailable"}"#.to_string(),
        }
    }
    fn http_download(&mut self, _options: Option<&str>) -> HttpReply {
        self.http_request(None)
    }

    // ---- latency
    fn latency_probe(&mut self, _host: &str, _port: i32) -> i64 {
        -1
    }
    fn latency_probe_reset(&mut self) {}

    // ---- packages
    fn installed_apps(&mut self) -> Vec<AppEntry> {
        Vec::new()
    }
    fn package_info(&mut self, _pkg: &str) -> Option<PackageInfoEntry> {
        None
    }

    // ---- dialogs / files
    fn pick_geo_file(&mut self, _target: &str, _callback: &str) {}
    fn save_text_file(&mut self, _name: &str, _text: &str, _callback: &str) {}
    fn export_logs(&mut self, _files_json: Option<&str>, _callback: &str) {}

    // ---- storage / paths / pending slots
    fn assets_dir(&mut self) -> String {
        String::new()
    }
    fn moddir(&mut self) -> String {
        String::new()
    }
    fn datadir(&mut self) -> String {
        String::new()
    }
    fn stubdir(&mut self) -> String {
        String::new()
    }
    fn override_dir(&mut self) -> String {
        String::new()
    }
    fn take_pending(&mut self, _slot: PendingSlot) -> String {
        String::new()
    }

    // ---- external session
    fn take_external_request(&mut self) -> String {
        String::new()
    }
    fn ext_state(&mut self) -> String {
        "{}".to_string()
    }
    fn ext_begin(&mut self, _json: Option<&str>) -> bool {
        false
    }
    fn ext_end(&mut self) {}
    fn ext_abandon(&mut self) -> bool {
        false
    }
    fn ext_install_assets(&mut self, _stage_id: Option<&str>) -> Option<String> {
        None
    }
    fn ext_discard_stage(&mut self, _stage_id: &str) {}
    fn trust_list(&mut self) -> String {
        "[]".to_string()
    }
    fn trust_add(&mut self, _pkg: Option<&str>) -> bool {
        false
    }
    fn trust_remove(&mut self, _pkg: Option<&str>) {}
    fn node_access_level(&mut self, _pkg: Option<&str>) -> String {
        String::new()
    }
    fn app_log(&mut self, _pkg: Option<&str>) -> String {
        "[]".to_string()
    }
    fn app_log_add(&mut self, _pkg: &str, _kind: &str, _detail: Option<&str>) {}
    fn app_log_clear(&mut self, _pkg: Option<&str>) {}

    // ---- activity / provider browser
    fn headless_idle(&mut self) {}
    fn move_to_back(&mut self) {}
    fn recreate_activity(&mut self) {}
    fn open_provider(&mut self, _url: &str, _category: &str, _nodes_json: Option<&str>) {}
    fn store_provider_nodes(&mut self, _category: &str, _nodes_json: &str) {}
    fn pin_provider_shortcut(
        &mut self,
        _url: &str,
        _category: &str,
        _icon_data_uri: Option<&str>,
    ) -> bool {
        false
    }

    // ---- traffic / notifications
    fn notif_traffic_enabled(&mut self) -> bool {
        false
    }
    fn set_notif_traffic(&mut self, _on: bool) {}
    fn read_clipboard(&mut self) -> String {
        String::new()
    }
    fn write_clipboard(&mut self, _text: Option<&str>) {}
    /// `TrafficMeter.vpnInterfaceName(ctx)`; `Err(BridgeError)` models a RuntimeException.
    fn vpn_interface_name(&mut self) -> Result<Option<String>, BridgeError> {
        Ok(None)
    }
    fn iface_stat(&mut self, _iface: &str, _tx: bool) -> i64 {
        -1
    }
    fn sysfs_stat(&mut self, _iface: &str, _name: &str) -> i64 {
        -1
    }
    fn uid_tx_bytes(&mut self) -> Result<i64, BridgeError> {
        Ok(-1)
    }
    fn uid_rx_bytes(&mut self) -> Result<i64, BridgeError> {
        Ok(-1)
    }
    fn set_notification_node(&mut self, _node_name: Option<&str>) {}
    fn update_vpn_node(&mut self) {}
    fn show_root_notification(&mut self, _running: bool) {}

    // ---- always-on
    fn always_on_state(&mut self) -> String {
        "{}".to_string()
    }
    fn open_vpn_settings(&mut self) {}

    // ---- update
    fn auto_update_check(&mut self) -> bool {
        false
    }
    fn set_auto_update_check(&mut self, _on: bool) {}
    fn update_info(&mut self) -> String {
        "{}".to_string()
    }
    fn check_update(&mut self) -> Value {
        Value::Object(Map::new())
    }
    fn install_update(&mut self) {}
    fn cancel_update_install(&mut self) {}

    // ---- misc
    fn toast(&mut self, _msg: &str) {}
    fn open_url(&mut self, _url: &str) {}
    fn sdk(&mut self) -> i32 {
        0
    }
    /// `Settings.Global.getString(cr, "tether_offload_disabled")`; `Err(BridgeError)` = Throwable -> `"?"`.
    fn tether_offload_disabled(&mut self) -> Result<Option<String>, BridgeError> {
        Ok(None)
    }

    // ---- run mode
    fn stop_vpn(&mut self) {}
    fn set_run_mode(&mut self, _mode: &str) {}
    fn socks_loopback_nonroot(&mut self) -> String {
        String::new()
    }
    fn reroll_socks_loopback(&mut self) -> Option<String> {
        None
    }

    // ---- app appearance / network info
    fn get_app_settings(&mut self) -> String {
        String::new()
    }
    fn set_app_settings(&mut self, _json: Option<&str>) {}
    fn system_is_night(&mut self) -> bool {
        false
    }
    fn system_palette(&mut self) -> String {
        String::new()
    }
    fn apply_chrome(&mut self, _bg_hex: &str, _light_bars: bool) {}
    fn network_info(&mut self) -> String {
        String::new()
    }
    fn local_addresses(&mut self) -> String {
        "[]".to_string()
    }
    fn system_dns_servers(&mut self) -> String {
        "[]".to_string()
    }

    // ---- remote WebUI settings
    fn remote_web_get(&mut self) -> String {
        String::new()
    }
    fn remote_web_apply(&mut self, _json: Option<&str>) -> String {
        String::new()
    }

    // ---- hotspot (Shizuku / ADB)
    fn hotspot_info(&mut self) -> String {
        String::new()
    }
    fn hotspot_request_permission(&mut self) -> String {
        "unavailable".to_string()
    }
    fn open_shizuku(&mut self) {}
    fn open_adb_pairing(&mut self) {}
    fn hotspot_start(&mut self, _options: Option<&str>, _callback: &str) {}
    fn hotspot_stop(&mut self, _callback: &str) {}
}

// ------------------------------------------------------------------ helpers

/// `KsuBridge.CB_RE`: a callback name usable as `window['<name>']`.
pub fn valid_callback(callback: Option<&str>) -> bool {
    callback.is_some_and(|c| cb_re().is_match(c))
}

/// The JS snippet `KsuBridge.deliver`: `window['cb']&&window['cb'](code,out,err)`
/// with Android `JSONObject.quote` strings.
pub fn deliver_js(callback: &str, code: i32, out: &str, err: &str) -> String {
    format!(
        "window['{callback}']&&window['{callback}']({code},{},{})",
        android_json_quote(out),
        android_json_quote(err)
    )
}

/// `KsuBridge.deliverJson`: `window['cb']&&window['cb'](json)` (json quoted once).
pub fn deliver_json(callback: &str, json: &str) -> String {
    format!(
        "window['{callback}']&&window['{callback}']({})",
        android_json_quote(json)
    )
}

/// `KsuBridge.latencyProbe` / `checkUpdate` style numeric/JSON one-argument callback.
pub fn deliver_ms(callback: &str, ms: i64) -> String {
    format!("window['{callback}']&&window['{callback}']({ms})")
}

fn opt_string_at(arr: &[Value], i: usize) -> String {
    match arr.get(i) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => org_json::java_to_string(other),
    }
}

/// `KsuBridge.buildScript`: prepends the busybox PATH export, the `env`
/// exports (valid shell identifiers only, values single-quoted) and an
/// optional `cd` to the command. Malformed options JSON is ignored.
pub fn build_script(command: &str, options: Option<&str>, active_moddir: &str) -> String {
    let mut sb = format!("export PATH=\"$PATH:{active_moddir}/bin\"\n");
    let text = match options {
        Some(s) if !s.is_empty() => s,
        _ => "{}",
    };
    if let Ok(Value::Object(m)) = remote_json::parse(text) {
        let o = Value::Object(m);
        if let Some(Value::Object(env)) = o.get("env") {
            for (k, v) in env {
                if env_key_re().is_match(k) {
                    let val = match v {
                        Value::Null => String::new(),
                        Value::String(s) => s.clone(),
                        other => org_json::java_to_string(other),
                    };
                    sb.push_str(&format!("export {k}={}\n", sq(&val)));
                }
            }
        }
        let cwd = org_json::opt_string(&o, "cwd", "");
        if !cwd.is_empty() {
            sb.push_str(&format!("cd {} || exit 1\n", sq(&cwd)));
        }
    }
    sb.push_str(command);
    sb
}

/// `ksu.exec`: runs the command (through `VpnController.intercept` in
/// non-root mode first) and returns the JS callback snippet, or `None` when
/// `callback` is not a valid callback name.
pub fn exec(
    host: &mut dyn BridgeHost,
    command: Option<&str>,
    options: Option<&str>,
    callback: Option<&str>,
) -> Option<String> {
    let cb = callback.filter(|c| valid_callback(Some(c)))?;
    let command = command.unwrap_or("");
    let script = build_script(command, options, &host.active_moddir());
    let mut r = if host.is_non_root() {
        host.vpn_intercept(command)
    } else {
        None
    };
    if r.is_none() {
        r = Some(host.root_run(&script, 0));
    }
    let r = r.unwrap_or_default();
    Some(deliver_js(cb, r.code, &r.out, &r.err))
}

/// `ksu.httpRequest`.
pub fn http_request(
    host: &mut dyn BridgeHost,
    options: Option<&str>,
    callback: Option<&str>,
) -> Option<String> {
    let cb = callback.filter(|c| valid_callback(Some(c)))?;
    let r = host.http_request(options);
    Some(deliver_js(cb, r.code, &r.body, &r.meta))
}

/// `ksu.httpDownload`.
pub fn http_download(
    host: &mut dyn BridgeHost,
    options: Option<&str>,
    callback: Option<&str>,
) -> Option<String> {
    let cb = callback.filter(|c| valid_callback(Some(c)))?;
    let r = host.http_download(options);
    Some(deliver_js(cb, r.code, &r.body, &r.meta))
}

/// `ksu.latencyProbe`.
pub fn latency_probe(
    host: &mut dyn BridgeHost,
    socks_host: Option<&str>,
    port: i32,
    callback: Option<&str>,
) -> Option<String> {
    let cb = callback.filter(|c| valid_callback(Some(c)))?;
    let ms = host.latency_probe(socks_host.unwrap_or(""), port);
    Some(deliver_ms(cb, ms))
}

/// `ksu.latencyProbeReset`.
pub fn latency_probe_reset(host: &mut dyn BridgeHost) {
    host.latency_probe_reset();
}

/// `ksu.listPackages`: JSON array of package names; `type` filters
/// `"user"` (non-system) / `"system"` (system); anything else returns all.
pub fn list_packages(host: &mut dyn BridgeHost, ptype: Option<&str>) -> String {
    let apps = host.installed_apps();
    let mut arr: Vec<Value> = Vec::new();
    for ai in apps {
        if ptype == Some("user") && ai.is_system {
            continue;
        }
        if ptype == Some("system") && !ai.is_system {
            continue;
        }
        arr.push(Value::String(ai.package_name));
    }
    org_json::to_string(&Value::Array(arr))
}

/// `ksu.getPackagesInfo`: `[{packageName, appLabel, versionName, versionCode, isSystem, uid}]`
/// for the names that are installed (invalid JSON -> `[]`, empty names skipped).
pub fn get_packages_info(host: &mut dyn BridgeHost, names_json: Option<&str>) -> String {
    let mut out: Vec<Value> = Vec::new();
    if let Some(text) = names_json {
        if let Ok(Value::Array(names)) = remote_json::parse(text) {
            for i in 0..names.len() {
                let pkg = opt_string_at(&names, i);
                if pkg.is_empty() {
                    continue;
                }
                if let Some(pi) = host.package_info(&pkg) {
                    let mut o = Map::new();
                    o.insert("packageName".into(), Value::String(pkg));
                    o.insert("appLabel".into(), Value::String(pi.app_label));
                    o.insert(
                        "versionName".into(),
                        Value::String(pi.version_name.unwrap_or_default()),
                    );
                    o.insert("versionCode".into(), Value::from(pi.version_code));
                    o.insert("isSystem".into(), Value::Bool(pi.is_system));
                    o.insert("uid".into(), Value::from(pi.uid));
                    out.push(Value::Object(o));
                }
            }
        }
    }
    org_json::to_string(&Value::Array(out))
}

/// `ksu.importGeoFile`: opens the system file picker for a `.dat` file.
pub fn import_geo_file(host: &mut dyn BridgeHost, target: Option<&str>, callback: Option<&str>) {
    let Some(cb) = callback.filter(|c| valid_callback(Some(c))) else {
        return;
    };
    if !host.is_main_activity() {
        return;
    }
    let t = target.unwrap_or("");
    if !t.is_empty() && !geo_assets::name_re().is_match(t) {
        return;
    }
    host.pick_geo_file(t, cb);
}

/// `ksu.assetsdir`.
pub fn assetsdir(host: &mut dyn BridgeHost) -> String {
    host.assets_dir()
}

/// `KsuBridge.saveTextFile` name sanitising: every UTF-16 code unit outside
/// `[A-Za-z0-9._-]` becomes `_`; null name -> `hosts.txt`.
pub fn sanitize_save_name(name: Option<&str>) -> String {
    let raw = name.unwrap_or(DEFAULT_SAVE_NAME);
    let mut out = String::with_capacity(raw.len());
    for unit in raw.encode_utf16() {
        let c = char::from_u32(u32::from(unit));
        match c {
            Some(ch) if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') => out.push(ch),
            _ => out.push('_'),
        }
    }
    out
}

/// `ksu.saveTextFile`.
pub fn save_text_file(
    host: &mut dyn BridgeHost,
    name: Option<&str>,
    text: Option<&str>,
    callback: Option<&str>,
) {
    let Some(cb) = callback.filter(|c| valid_callback(Some(c))) else {
        return;
    };
    if !host.is_main_activity() {
        return;
    }
    let safe = sanitize_save_name(name);
    host.save_text_file(&safe, text.unwrap_or(""), cb);
}

/// `ksu.exportLogs`.
pub fn export_logs(host: &mut dyn BridgeHost, files_json: Option<&str>, callback: Option<&str>) {
    let Some(cb) = callback.filter(|c| valid_callback(Some(c))) else {
        return;
    };
    host.export_logs(files_json, cb);
}

/// `ksu.takePendingLink` and friends.
pub fn take_pending(host: &mut dyn BridgeHost, slot: PendingSlot) -> String {
    host.take_pending(slot)
}

/// `ksu.takePendingLink`.
pub fn take_pending_link(host: &mut dyn BridgeHost) -> String {
    host.take_pending(PendingSlot::Link)
}

// ---- external control

pub fn take_external_request(host: &mut dyn BridgeHost) -> String {
    host.take_external_request()
}

pub fn ext_state(host: &mut dyn BridgeHost) -> String {
    host.ext_state()
}

pub fn ext_begin(host: &mut dyn BridgeHost, json: Option<&str>) -> bool {
    host.ext_begin(json)
}

pub fn ext_end(host: &mut dyn BridgeHost, callback: Option<&str>) -> Option<String> {
    let cb = callback.filter(|c| valid_callback(Some(c)))?;
    host.ext_end();
    Some(deliver_js(cb, 0, "", ""))
}

pub fn ext_abandon(host: &mut dyn BridgeHost, callback: Option<&str>) -> Option<String> {
    let cb = callback.filter(|c| valid_callback(Some(c)))?;
    let dropped = host.ext_abandon();
    Some(deliver_js(cb, if dropped { 0 } else { 1 }, "", ""))
}

pub fn ext_install_assets(
    host: &mut dyn BridgeHost,
    stage_id: Option<&str>,
    callback: Option<&str>,
) -> Option<String> {
    let cb = callback.filter(|c| valid_callback(Some(c)))?;
    let err = host.ext_install_assets(stage_id);
    Some(match err {
        None => deliver_js(cb, 0, "", ""),
        Some(e) => deliver_js(cb, 1, "", &e),
    })
}

pub fn ext_discard_stage(host: &mut dyn BridgeHost, stage_id: Option<&str>) {
    let Some(stage_id) = stage_id.filter(|s| !s.is_empty()) else {
        return;
    };
    host.ext_discard_stage(stage_id);
}

pub fn override_dir(host: &mut dyn BridgeHost) -> String {
    host.override_dir()
}

pub fn trust_list(host: &mut dyn BridgeHost) -> String {
    host.trust_list()
}

pub fn trust_add(host: &mut dyn BridgeHost, pkg: Option<&str>) -> bool {
    host.trust_add(pkg)
}

pub fn node_access_level(host: &mut dyn BridgeHost, pkg: Option<&str>) -> String {
    host.node_access_level(pkg)
}

pub fn app_log(host: &mut dyn BridgeHost, pkg: Option<&str>) -> String {
    host.app_log(pkg)
}

pub fn app_log_add(
    host: &mut dyn BridgeHost,
    pkg: Option<&str>,
    kind: Option<&str>,
    detail: Option<&str>,
) {
    let (Some(pkg), Some(kind)) = (pkg, kind) else {
        return;
    };
    if !app_log_pkg_re().is_match(pkg) || !app_log_kind_re().is_match(kind) {
        return;
    }
    host.app_log_add(pkg, kind, detail);
}

pub fn app_log_clear(host: &mut dyn BridgeHost, pkg: Option<&str>) {
    host.app_log_clear(pkg);
}

pub fn trust_remove(host: &mut dyn BridgeHost, pkg: Option<&str>) {
    host.trust_remove(pkg);
}

/// `ksu.headlessIdle`: only the headless host (no activity) reacts.
pub fn headless_idle(host: &mut dyn BridgeHost) {
    if host.has_activity() {
        return;
    }
    host.headless_idle();
}

pub fn move_to_back(host: &mut dyn BridgeHost) {
    if !host.has_activity() {
        return;
    }
    host.move_to_back();
}

/// `ksu.openProvider`: https only, needs a screen.
pub fn open_provider(
    host: &mut dyn BridgeHost,
    url: Option<&str>,
    category: Option<&str>,
    nodes_json: Option<&str>,
) {
    let (Some(url), Some(category)) = (url, category) else {
        return;
    };
    if !https_url_re().is_match(url) {
        return;
    }
    if !host.has_activity() {
        return;
    }
    host.open_provider(url, category, nodes_json);
}

/// `ksu.storeProviderNodes`.
pub fn store_provider_nodes(
    host: &mut dyn BridgeHost,
    category: Option<&str>,
    nodes_json: Option<&str>,
) {
    let (Some(category), Some(nodes_json)) = (category, nodes_json) else {
        return;
    };
    host.store_provider_nodes(category, nodes_json);
}

/// `ksu.pinProviderShortcut`.
pub fn pin_provider_shortcut(
    host: &mut dyn BridgeHost,
    url: Option<&str>,
    category: Option<&str>,
    icon_data_uri: Option<&str>,
) -> bool {
    let (Some(url), Some(category)) = (url, category) else {
        return false;
    };
    if !https_url_re().is_match(url) {
        return false;
    }
    if !host.has_activity() {
        return false;
    }
    host.pin_provider_shortcut(url, category, icon_data_uri)
}

// ---- traffic / notifications / mode

/// `ksu.trafficStats`: tunnel interface byte counters as JSON
/// `{"iface","tx","rx","src","uidTx","uidRx"}`. Prefers `TrafficStats`
/// counters; falls back to sysfs (`tx_bytes`/`rx_bytes`) only when both
/// TrafficStats counters are negative; `-1` when neither source works.
pub fn traffic_stats(host: &mut dyn BridgeHost) -> String {
    let iface = match host.vpn_interface_name() {
        Ok(v) => v,
        // catch (Exception ignored) { return o.toString(); } with an empty object
        Err(BridgeError) => return org_json::to_string(&Value::Object(Map::new())),
    };
    let mut tx: i64 = -1;
    let mut rx: i64 = -1;
    let mut src = "";
    if let Some(name) = iface.as_deref() {
        let itx = host.iface_stat(name, true);
        let irx = host.iface_stat(name, false);
        if itx >= 0 && irx >= 0 {
            tx = itx;
            rx = irx;
            src = "TrafficStats";
        } else {
            let stx = host.sysfs_stat(name, "tx_bytes");
            let srx = host.sysfs_stat(name, "rx_bytes");
            if stx >= 0 && srx >= 0 {
                tx = stx;
                rx = srx;
                src = "sysfs";
            } else {
                tx = -1;
                rx = -1;
            }
        }
    }
    let mut o = Map::new();
    o.insert(
        "iface".into(),
        Value::String(iface.clone().unwrap_or_default()),
    );
    o.insert("tx".into(), Value::from(tx));
    o.insert("rx".into(), Value::from(rx));
    o.insert("src".into(), Value::String(src.to_string()));
    match host.uid_tx_bytes() {
        Ok(v) => {
            o.insert("uidTx".into(), Value::from(v));
        }
        Err(BridgeError) => return org_json::to_string(&Value::Object(o)),
    }
    match host.uid_rx_bytes() {
        Ok(v) => {
            o.insert("uidRx".into(), Value::from(v));
        }
        Err(BridgeError) => return org_json::to_string(&Value::Object(o)),
    }
    org_json::to_string(&Value::Object(o))
}

pub fn get_notif_traffic(host: &mut dyn BridgeHost) -> bool {
    host.notif_traffic_enabled()
}

pub fn set_notif_traffic(host: &mut dyn BridgeHost, on: bool) {
    host.set_notif_traffic(on);
}

/// `ksu.mode`: `"nonroot"` or `"root"`.
pub fn mode(host: &mut dyn BridgeHost) -> String {
    if host.is_non_root() {
        RUN_MODE_NONROOT.to_string()
    } else {
        RUN_MODE_ROOT.to_string()
    }
}

/// `ksu.socksLoopback`: non-root random loopback endpoint, root fixed 127.17.1.3:808.
pub fn socks_loopback(host: &mut dyn BridgeHost) -> String {
    if host.is_non_root() {
        host.socks_loopback_nonroot()
    } else {
        ROOT_SOCKS_LOOPBACK.to_string()
    }
}

/// `ksu.rerollSocksLoopback`: `""` in root mode or when no free endpoint was found.
pub fn reroll_socks_loopback(host: &mut dyn BridgeHost) -> String {
    if !host.is_non_root() {
        return String::new();
    }
    host.reroll_socks_loopback().unwrap_or_default()
}

pub fn moddir(host: &mut dyn BridgeHost) -> String {
    host.moddir()
}

pub fn datadir(host: &mut dyn BridgeHost) -> String {
    host.datadir()
}

pub fn stubdir(host: &mut dyn BridgeHost) -> String {
    host.stubdir()
}

pub fn network_info(host: &mut dyn BridgeHost) -> String {
    host.network_info()
}

pub fn local_addresses(host: &mut dyn BridgeHost) -> String {
    host.local_addresses()
}

pub fn get_system_dns_servers(host: &mut dyn BridgeHost) -> String {
    host.system_dns_servers()
}

pub fn sdk(host: &mut dyn BridgeHost) -> i32 {
    host.sdk()
}

/// `ksu.tetherOffloadDisabled`: `""` when unset, trimmed value otherwise, `"?"` on error.
pub fn tether_offload_disabled(host: &mut dyn BridgeHost) -> String {
    match host.tether_offload_disabled() {
        Ok(None) => String::new(),
        Ok(Some(v)) => v.trim_matches(|c: char| c <= ' ').to_string(),
        Err(BridgeError) => "?".to_string(),
    }
}

/// `ksu.setMode`: switches between root and non-root; the old engine is
/// stopped first (non-root `VpnController.stop()`, root
/// `xhuskydg_helper proxy_control stop` with a 30 s timeout).
pub fn set_mode(host: &mut dyn BridgeHost, new_mode: Option<&str>) {
    let Some(m) = new_mode else {
        return;
    };
    if m != RUN_MODE_ROOT && m != RUN_MODE_NONROOT {
        return;
    }
    if m == mode(host) {
        return;
    }
    if host.is_non_root() {
        host.stop_vpn();
    } else {
        let cmd = format!("{} proxy_control stop", sq(HELPER));
        host.root_run(&cmd, 30_000);
    }
    host.set_run_mode(m);
    if host.has_activity() {
        host.recreate_activity();
    }
}

/// `ksu.toast`: `String.valueOf(msg)` (null -> `"null"`).
pub fn toast(host: &mut dyn BridgeHost, msg: Option<&str>) {
    host.toast(msg.unwrap_or("null"));
}

pub fn read_clipboard(host: &mut dyn BridgeHost) -> String {
    host.read_clipboard()
}

pub fn write_clipboard(host: &mut dyn BridgeHost, text: Option<&str>) {
    host.write_clipboard(text);
}

// ---- always-on / update / misc

pub fn get_always_on_state(host: &mut dyn BridgeHost) -> String {
    host.always_on_state()
}

pub fn open_vpn_settings(host: &mut dyn BridgeHost) {
    if !host.has_activity() {
        return;
    }
    host.open_vpn_settings();
}

pub fn get_auto_update_check(host: &mut dyn BridgeHost) -> bool {
    host.auto_update_check()
}

pub fn set_auto_update_check(host: &mut dyn BridgeHost, on: bool) {
    host.set_auto_update_check(on);
}

pub fn get_update_info(host: &mut dyn BridgeHost) -> String {
    host.update_info()
}

/// `ksu.checkUpdate(callbackName)`: `window[callback](resultJson)`.
pub fn check_update(host: &mut dyn BridgeHost, callback: Option<&str>) -> Option<String> {
    let cb = callback.filter(|c| valid_callback(Some(c)))?;
    let r = host.check_update();
    let json = org_json::to_string(&r);
    Some(deliver_json(cb, &json))
}

pub fn install_update(host: &mut dyn BridgeHost) {
    host.install_update();
}

pub fn cancel_update_install(host: &mut dyn BridgeHost) {
    host.cancel_update_install();
}

/// `ksu.openUrl`: http(s) only, needs a screen.
pub fn open_url(host: &mut dyn BridgeHost, url: Option<&str>) {
    let Some(url) = url else {
        return;
    };
    if !open_url_re().is_match(url) {
        return;
    }
    if !host.has_activity() {
        return;
    }
    host.open_url(url);
}

/// `ksu.syncStatus`: updates the notification node name, then either the VPN
/// service notification (non-root) or the root notification (running flag).
pub fn sync_status(host: &mut dyn BridgeHost, running: bool, node_name: Option<&str>) {
    host.set_notification_node(node_name);
    if host.is_non_root() {
        host.update_vpn_node();
    } else {
        host.show_root_notification(running);
    }
}

// ---- hotspot

pub fn hotspot_info(host: &mut dyn BridgeHost) -> String {
    host.hotspot_info()
}

pub fn hotspot_request_permission(host: &mut dyn BridgeHost) -> String {
    host.hotspot_request_permission()
}

pub fn hotspot_open_shizuku(host: &mut dyn BridgeHost) {
    host.open_shizuku();
}

pub fn hotspot_open_adb_pairing(host: &mut dyn BridgeHost) {
    if !host.has_activity() {
        return;
    }
    host.open_adb_pairing();
}

/// `ksu.hotspotStart`: callback must be valid and a screen must exist.
pub fn hotspot_start(
    host: &mut dyn BridgeHost,
    options: Option<&str>,
    callback: Option<&str>,
) -> bool {
    let Some(cb) = callback.filter(|c| valid_callback(Some(c))) else {
        return false;
    };
    if !host.has_activity() {
        return false;
    }
    host.hotspot_start(options, cb);
    true
}

/// `ksu.hotspotStop`: callback must be valid and a screen must exist.
pub fn hotspot_stop(host: &mut dyn BridgeHost, callback: Option<&str>) -> bool {
    let Some(cb) = callback.filter(|c| valid_callback(Some(c))) else {
        return false;
    };
    if !host.has_activity() {
        return false;
    }
    host.hotspot_stop(cb);
    true
}

// ---- remote WebUI settings

pub fn remote_web_get(host: &mut dyn BridgeHost, callback: Option<&str>) -> Option<String> {
    let cb = callback.filter(|c| valid_callback(Some(c)))?;
    let json = host.remote_web_get();
    Some(deliver_json(cb, &json))
}

pub fn remote_web_apply(
    host: &mut dyn BridgeHost,
    json: Option<&str>,
    callback: Option<&str>,
) -> Option<String> {
    let cb = callback.filter(|c| valid_callback(Some(c)))?;
    let out = host.remote_web_apply(json);
    Some(deliver_json(cb, &out))
}

// ---- app appearance

pub fn get_app_settings(host: &mut dyn BridgeHost) -> String {
    host.get_app_settings()
}

pub fn set_app_settings(host: &mut dyn BridgeHost, json: Option<&str>) {
    host.set_app_settings(json);
}

pub fn apply_ui_scale(host: &mut dyn BridgeHost) {
    if !host.has_activity() {
        return;
    }
    host.recreate_activity();
}

pub fn is_system_night(host: &mut dyn BridgeHost) -> bool {
    host.system_is_night()
}

/// `ksu.getSystemPalette`: Android 13+ only, `""` when unavailable.
pub fn get_system_palette(host: &mut dyn BridgeHost) -> String {
    if host.sdk() < 33 {
        return String::new();
    }
    host.system_palette()
}

/// `ksu.setChrome`: `#RRGGBB` and the real MainActivity only.
pub fn set_chrome(host: &mut dyn BridgeHost, bg_hex: Option<&str>, light_bars: bool) {
    let Some(bg) = bg_hex else {
        return;
    };
    if !chrome_color_re().is_match(bg) || !host.is_main_activity() {
        return;
    }
    host.apply_chrome(bg, light_bars);
}

/// The `window.ksu` command surface as a single dispatcher over JSON calls
/// (`{method, args}`), handy for generated shims: returns the JS/JSON result
/// string when the Java method has a return value, or an empty string for
/// void methods. Unknown methods return `None`.
pub fn dispatch_json(host: &mut dyn BridgeHost, method: &str, args: &Value) -> Option<String> {
    let s = |k: &str| args.get(k).and_then(Value::as_str);
    let b = |k: &str| args.get(k).and_then(Value::as_bool);
    let i = |k: &str| args.get(k).and_then(Value::as_i64);
    let out = match method {
        "exec" => exec(host, s("command"), s("options"), s("callback")).unwrap_or_default(),
        "httpRequest" => http_request(host, s("options"), s("callback")).unwrap_or_default(),
        "httpDownload" => http_download(host, s("options"), s("callback")).unwrap_or_default(),
        "latencyProbe" => latency_probe(
            host,
            s("host"),
            i("port").unwrap_or(0) as i32,
            s("callback"),
        )
        .unwrap_or_default(),
        "latencyProbeReset" => {
            latency_probe_reset(host);
            String::new()
        }
        "listPackages" => list_packages(host, s("type")),
        "getPackagesInfo" => get_packages_info(host, s("names")),
        "importGeoFile" => {
            import_geo_file(host, s("target"), s("callback"));
            String::new()
        }
        "saveTextFile" => {
            save_text_file(host, s("name"), s("text"), s("callback"));
            String::new()
        }
        "exportLogs" => {
            export_logs(host, s("filesJson"), s("callback"));
            String::new()
        }
        "assetsdir" => assetsdir(host),
        "takePendingLink" => take_pending_link(host),
        "takeExternalRequest" => take_external_request(host),
        "extState" => ext_state(host),
        "extBegin" => ext_begin(host, s("json")).to_string(),
        "extEnd" => ext_end(host, s("callback")).unwrap_or_default(),
        "extAbandon" => ext_abandon(host, s("callback")).unwrap_or_default(),
        "extInstallAssets" => {
            ext_install_assets(host, s("stageId"), s("callback")).unwrap_or_default()
        }
        "extDiscardStage" => {
            ext_discard_stage(host, s("stageId"));
            String::new()
        }
        "overrideDir" => override_dir(host),
        "trustList" => trust_list(host),
        "trustAdd" => trust_add(host, s("pkg")).to_string(),
        "nodeAccessLevel" => node_access_level(host, s("pkg")),
        "appLog" => app_log(host, s("pkg")),
        "appLogAdd" => {
            app_log_add(host, s("pkg"), s("kind"), s("detail"));
            String::new()
        }
        "appLogClear" => {
            app_log_clear(host, s("pkg"));
            String::new()
        }
        "trustRemove" => {
            trust_remove(host, s("pkg"));
            String::new()
        }
        "headlessIdle" => {
            headless_idle(host);
            String::new()
        }
        "moveToBack" => {
            move_to_back(host);
            String::new()
        }
        "openProvider" => {
            open_provider(host, s("url"), s("category"), s("nodesJson"));
            String::new()
        }
        "storeProviderNodes" => {
            store_provider_nodes(host, s("category"), s("nodesJson"));
            String::new()
        }
        "pinProviderShortcut" => {
            pin_provider_shortcut(host, s("url"), s("category"), s("iconDataUri")).to_string()
        }
        "takeProviderConnect" => take_pending(host, PendingSlot::ProviderConnect),
        "takeProviderInfo" => take_pending(host, PendingSlot::ProviderInfo),
        "takeProviderAdd" => take_pending(host, PendingSlot::ProviderAdd),
        "takeProviderSync" => take_pending(host, PendingSlot::ProviderSync),
        "trafficStats" => traffic_stats(host),
        "getNotifTraffic" => get_notif_traffic(host).to_string(),
        "setNotifTraffic" => {
            set_notif_traffic(host, b("on").unwrap_or(false));
            String::new()
        }
        "mode" => mode(host),
        "socksLoopback" => socks_loopback(host),
        "rerollSocksLoopback" => reroll_socks_loopback(host),
        "moddir" => moddir(host),
        "datadir" => datadir(host),
        "stubdir" => stubdir(host),
        "networkInfo" => network_info(host),
        "localAddresses" => local_addresses(host),
        "getSystemDnsServers" => get_system_dns_servers(host),
        "sdk" => sdk(host).to_string(),
        "tetherOffloadDisabled" => tether_offload_disabled(host),
        "setMode" => {
            set_mode(host, s("mode"));
            String::new()
        }
        "toast" => {
            toast(host, s("msg"));
            String::new()
        }
        "readClipboard" => read_clipboard(host),
        "writeClipboard" => {
            write_clipboard(host, s("text"));
            String::new()
        }
        "getAlwaysOnState" => get_always_on_state(host),
        "openVpnSettings" => {
            open_vpn_settings(host);
            String::new()
        }
        "getAutoUpdateCheck" => get_auto_update_check(host).to_string(),
        "setAutoUpdateCheck" => {
            set_auto_update_check(host, b("on").unwrap_or(false));
            String::new()
        }
        "getUpdateInfo" => get_update_info(host),
        "checkUpdate" => check_update(host, s("callback")).unwrap_or_default(),
        "installUpdate" => {
            install_update(host);
            String::new()
        }
        "cancelUpdateInstall" => {
            cancel_update_install(host);
            String::new()
        }
        "openUrl" => {
            open_url(host, s("url"));
            String::new()
        }
        "syncStatus" => {
            sync_status(host, b("running").unwrap_or(false), s("nodeName"));
            String::new()
        }
        "hotspotInfo" => hotspot_info(host),
        "hotspotRequestPermission" => hotspot_request_permission(host),
        "hotspotOpenShizuku" => {
            hotspot_open_shizuku(host);
            String::new()
        }
        "hotspotOpenAdbPairing" => {
            hotspot_open_adb_pairing(host);
            String::new()
        }
        "remoteWebGet" => remote_web_get(host, s("callback")).unwrap_or_default(),
        "remoteWebApply" => remote_web_apply(host, s("json"), s("callback")).unwrap_or_default(),
        "getAppSettings" => get_app_settings(host),
        "setAppSettings" => {
            set_app_settings(host, s("json"));
            String::new()
        }
        "applyUiScale" => {
            apply_ui_scale(host);
            String::new()
        }
        "isSystemNight" => is_system_night(host).to_string(),
        "getSystemPalette" => get_system_palette(host),
        "setChrome" => {
            set_chrome(host, s("bgHex"), b("lightBars").unwrap_or(false));
            String::new()
        }
        _ => return None,
    };
    Some(out)
}

// Keep the VpnController type import meaningful for callers wiring the
// Android JNI shim (intercept is delegated through `BridgeHost::vpn_intercept`).
#[allow(dead_code)]
fn _vpn_controller_intercept<H: crate::vpn_plan::VpnHost>(
    ctl: &mut VpnController,
    host: &mut H,
    command: Option<&str>,
) -> Option<crate::vpn_plan::VpnResult> {
    ctl.intercept(host, command)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[derive(Default)]
    struct FakeBridge {
        non_root: bool,
        active_moddir: String,
        has_activity: bool,
        main_activity: bool,
        vpn: Option<ExecResult>,
        vpn_commands: Vec<String>,
        root_runs: Vec<(String, u64)>,
        root_result: Option<ExecResult>,
        http: Option<HttpReply>,
        http_calls: Vec<Option<String>>,
        latency_ms: i64,
        latency_calls: Vec<(String, i32)>,
        latency_resets: usize,
        apps: Vec<AppEntry>,
        infos: std::collections::HashMap<String, PackageInfoEntry>,
        geo_picks: Vec<(String, String)>,
        saved_text: Vec<(String, String, String)>,
        exports: Vec<(Option<String>, String)>,
        assets_dir: String,
        pending: std::collections::HashMap<u8, String>,
        calls: Vec<String>,
        traffic_iface: Option<Result<Option<String>, BridgeError>>,
        iface_stats: Vec<(String, bool, i64)>,
        sysfs: std::collections::HashMap<String, i64>,
        uid_tx: Option<Result<i64, BridgeError>>,
        uid_rx: Option<Result<i64, BridgeError>>,
        sdk: i32,
        tether: Option<Result<Option<String>, BridgeError>>,
        palette: String,
        strings: std::collections::HashMap<&'static str, String>,
    }

    impl FakeBridge {
        fn new() -> Self {
            Self {
                active_moddir: "/data/adb/modules/magic_v2ray".into(),
                ..Default::default()
            }
        }
        fn record(&mut self, s: &str) {
            self.calls.push(s.to_string());
        }
    }

    fn slot_id(slot: PendingSlot) -> u8 {
        slot as u8
    }

    impl BridgeHost for FakeBridge {
        fn is_non_root(&mut self) -> bool {
            self.non_root
        }
        fn active_moddir(&mut self) -> String {
            self.active_moddir.clone()
        }
        fn has_activity(&mut self) -> bool {
            self.has_activity
        }
        fn is_main_activity(&mut self) -> bool {
            self.main_activity
        }
        fn vpn_intercept(&mut self, command: &str) -> Option<ExecResult> {
            self.vpn_commands.push(command.to_string());
            self.vpn.clone()
        }
        fn root_run(&mut self, script: &str, timeout_ms: u64) -> ExecResult {
            self.root_runs.push((script.to_string(), timeout_ms));
            self.root_result.clone().unwrap_or_default()
        }
        fn http_request(&mut self, options: Option<&str>) -> HttpReply {
            self.http_calls.push(options.map(str::to_string));
            self.http.clone().unwrap_or(HttpReply {
                code: 1,
                body: String::new(),
                meta: r#"{"ok":false,"totalMs":0,"error":"x"}"#.into(),
            })
        }
        fn http_download(&mut self, options: Option<&str>) -> HttpReply {
            self.http_calls.push(options.map(str::to_string));
            self.http.clone().unwrap_or(HttpReply {
                code: 0,
                body: "/cache/dl.part".into(),
                meta: r#"{"ok":true}"#.into(),
            })
        }
        fn latency_probe(&mut self, host: &str, port: i32) -> i64 {
            self.latency_calls.push((host.to_string(), port));
            self.latency_ms
        }
        fn latency_probe_reset(&mut self) {
            self.latency_resets += 1;
        }
        fn installed_apps(&mut self) -> Vec<AppEntry> {
            self.apps.clone()
        }
        fn package_info(&mut self, pkg: &str) -> Option<PackageInfoEntry> {
            self.infos.get(pkg).cloned()
        }
        fn pick_geo_file(&mut self, target: &str, callback: &str) {
            self.geo_picks
                .push((target.to_string(), callback.to_string()));
        }
        fn save_text_file(&mut self, name: &str, text: &str, callback: &str) {
            self.saved_text
                .push((name.to_string(), text.to_string(), callback.to_string()));
        }
        fn export_logs(&mut self, files_json: Option<&str>, callback: &str) {
            self.exports
                .push((files_json.map(str::to_string), callback.to_string()));
        }
        fn assets_dir(&mut self) -> String {
            self.assets_dir.clone()
        }
        fn moddir(&mut self) -> String {
            "/m".into()
        }
        fn datadir(&mut self) -> String {
            "/d".into()
        }
        fn stubdir(&mut self) -> String {
            "/s".into()
        }
        fn override_dir(&mut self) -> String {
            "/o".into()
        }
        fn take_pending(&mut self, slot: PendingSlot) -> String {
            self.pending.remove(&slot_id(slot)).unwrap_or_default()
        }
        fn take_external_request(&mut self) -> String {
            self.record("takeExternalRequest");
            "{\"action\":\"connect\"}".into()
        }
        fn ext_state(&mut self) -> String {
            self.record("extState");
            "{\"active\":false}".into()
        }
        fn ext_begin(&mut self, json: Option<&str>) -> bool {
            self.record("extBegin");
            json.is_some_and(|j| j.contains("name"))
        }
        fn ext_end(&mut self) {
            self.record("extEnd");
        }
        fn ext_abandon(&mut self) -> bool {
            self.record("extAbandon");
            true
        }
        fn ext_install_assets(&mut self, stage_id: Option<&str>) -> Option<String> {
            self.record("extInstallAssets");
            match stage_id {
                Some("0123456789abcdef") => None,
                _ => Some("the staged files are gone (the request took too long)".into()),
            }
        }
        fn ext_discard_stage(&mut self, stage_id: &str) {
            self.record(&format!("discard:{stage_id}"));
        }
        fn trust_list(&mut self) -> String {
            "[{\"pkg\":\"com.a\"}]".into()
        }
        fn trust_add(&mut self, pkg: Option<&str>) -> bool {
            pkg == Some("com.a")
        }
        fn trust_remove(&mut self, pkg: Option<&str>) {
            self.record(&format!("trustRemove:{}", pkg.unwrap_or("null")));
        }
        fn node_access_level(&mut self, pkg: Option<&str>) -> String {
            if pkg == Some("com.a") {
                "full".into()
            } else {
                String::new()
            }
        }
        fn app_log(&mut self, pkg: Option<&str>) -> String {
            format!("[{}]", pkg.unwrap_or(""))
        }
        fn app_log_add(&mut self, pkg: &str, kind: &str, detail: Option<&str>) {
            self.record(&format!(
                "appLogAdd:{pkg}:{kind}:{}",
                detail.unwrap_or("null")
            ));
        }
        fn app_log_clear(&mut self, pkg: Option<&str>) {
            self.record(&format!("appLogClear:{}", pkg.unwrap_or("null")));
        }
        fn headless_idle(&mut self) {
            self.record("headlessIdle");
        }
        fn move_to_back(&mut self) {
            self.record("moveToBack");
        }
        fn recreate_activity(&mut self) {
            self.record("recreate");
        }
        fn open_provider(&mut self, url: &str, category: &str, nodes_json: Option<&str>) {
            self.record(&format!(
                "openProvider:{url}:{category}:{}",
                nodes_json.unwrap_or("null")
            ));
        }
        fn store_provider_nodes(&mut self, category: &str, nodes_json: &str) {
            self.record(&format!("storeProviderNodes:{category}:{nodes_json}"));
        }
        fn pin_provider_shortcut(
            &mut self,
            url: &str,
            category: &str,
            icon_data_uri: Option<&str>,
        ) -> bool {
            self.record(&format!(
                "pin:{url}:{category}:{}",
                icon_data_uri.unwrap_or("null")
            ));
            true
        }
        fn notif_traffic_enabled(&mut self) -> bool {
            true
        }
        fn set_notif_traffic(&mut self, on: bool) {
            self.record(&format!("notifTraffic:{on}"));
        }
        fn read_clipboard(&mut self) -> String {
            "clip / text".into()
        }
        fn write_clipboard(&mut self, text: Option<&str>) {
            self.record(&format!("writeClipboard:{}", text.unwrap_or("null")));
        }
        fn vpn_interface_name(&mut self) -> Result<Option<String>, BridgeError> {
            self.traffic_iface.clone().unwrap_or(Ok(None))
        }
        fn iface_stat(&mut self, iface: &str, tx: bool) -> i64 {
            self.iface_stats
                .iter()
                .find(|(i, t, _)| i == iface && *t == tx)
                .map(|(_, _, v)| *v)
                .unwrap_or(-1)
        }
        fn sysfs_stat(&mut self, iface: &str, name: &str) -> i64 {
            self.sysfs
                .get(&format!("{iface}:{name}"))
                .copied()
                .unwrap_or(-1)
        }
        fn uid_tx_bytes(&mut self) -> Result<i64, BridgeError> {
            self.uid_tx.unwrap_or(Ok(-1))
        }
        fn uid_rx_bytes(&mut self) -> Result<i64, BridgeError> {
            self.uid_rx.unwrap_or(Ok(-1))
        }
        fn set_notification_node(&mut self, node_name: Option<&str>) {
            self.record(&format!("setNode:{}", node_name.unwrap_or("null")));
        }
        fn update_vpn_node(&mut self) {
            self.record("updateVpnNode");
        }
        fn show_root_notification(&mut self, running: bool) {
            self.record(&format!("showRoot:{running}"));
        }
        fn always_on_state(&mut self) -> String {
            self.strings
                .get("alwaysOn")
                .cloned()
                .unwrap_or_else(|| r#"{"known":false,"alwaysOn":false,"lockdown":false}"#.into())
        }
        fn open_vpn_settings(&mut self) {
            self.record("openVpnSettings");
        }
        fn auto_update_check(&mut self) -> bool {
            true
        }
        fn set_auto_update_check(&mut self, on: bool) {
            self.record(&format!("autoUpdate:{on}"));
        }
        fn update_info(&mut self) -> String {
            r#"{"current":{"name":"7.1.6","code":171}}"#.into()
        }
        fn check_update(&mut self) -> Value {
            json!({"ok":true,"url":"https://example.com/app.apk"})
        }
        fn install_update(&mut self) {
            self.record("installUpdate");
        }
        fn cancel_update_install(&mut self) {
            self.record("cancelUpdateInstall");
        }
        fn toast(&mut self, msg: &str) {
            self.record(&format!("toast:{msg}"));
        }
        fn open_url(&mut self, url: &str) {
            self.record(&format!("openUrl:{url}"));
        }
        fn sdk(&mut self) -> i32 {
            self.sdk
        }
        fn tether_offload_disabled(&mut self) -> Result<Option<String>, BridgeError> {
            self.tether.clone().unwrap_or(Ok(None))
        }
        fn stop_vpn(&mut self) {
            self.record("stopVpn");
        }
        fn set_run_mode(&mut self, mode: &str) {
            self.record(&format!("setRunMode:{mode}"));
        }
        fn socks_loopback_nonroot(&mut self) -> String {
            "127.1.2.3:5555".into()
        }
        fn reroll_socks_loopback(&mut self) -> Option<String> {
            Some("127.9.8.7:6666".into())
        }
        fn get_app_settings(&mut self) -> String {
            self.strings.get("appSettings").cloned().unwrap_or_default()
        }
        fn set_app_settings(&mut self, json: Option<&str>) {
            self.record(&format!("setAppSettings:{}", json.unwrap_or("null")));
        }
        fn system_is_night(&mut self) -> bool {
            true
        }
        fn system_palette(&mut self) -> String {
            self.palette.clone()
        }
        fn apply_chrome(&mut self, bg_hex: &str, light_bars: bool) {
            self.record(&format!("chrome:{bg_hex}:{light_bars}"));
        }
        fn network_info(&mut self) -> String {
            "1: wlan0: <UP>\n".into()
        }
        fn local_addresses(&mut self) -> String {
            r#"[{"iface":"wlan0","addr":"192.168.1.2"}]"#.into()
        }
        fn system_dns_servers(&mut self) -> String {
            r#"["1.1.1.1"]"#.into()
        }
        fn remote_web_get(&mut self) -> String {
            r#"{"enabled":false}"#.into()
        }
        fn remote_web_apply(&mut self, json: Option<&str>) -> String {
            format!(r#"{{"ok":true,"echo":"{}"}}"#, json.unwrap_or(""))
        }
        fn hotspot_info(&mut self) -> String {
            r#"{"state":"off"}"#.into()
        }
        fn hotspot_request_permission(&mut self) -> String {
            "requested".into()
        }
        fn open_shizuku(&mut self) {
            self.record("openShizuku");
        }
        fn open_adb_pairing(&mut self) {
            self.record("openAdbPairing");
        }
        fn hotspot_start(&mut self, options: Option<&str>, callback: &str) {
            self.record(&format!(
                "hotspotStart:{}:{callback}",
                options.unwrap_or("null")
            ));
        }
        fn hotspot_stop(&mut self, callback: &str) {
            self.record(&format!("hotspotStop:{callback}"));
        }
    }

    #[test]
    fn callback_names_and_delivery_snippets() {
        assert!(valid_callback(Some("cb_1")));
        assert!(valid_callback(Some(&"a".repeat(64))));
        assert!(!valid_callback(Some(&"a".repeat(65))));
        assert!(!valid_callback(Some("")));
        assert!(!valid_callback(Some("a-b")));
        assert!(!valid_callback(Some("a.b")));
        assert!(!valid_callback(None));
        assert_eq!(
            deliver_js("cb", 0, "a/b", "err \"x\""),
            r#"window['cb']&&window['cb'](0,"a\/b","err \"x\"")"#
        );
        assert_eq!(
            deliver_json("cb", r#"{"ok":true}"#),
            r#"window['cb']&&window['cb']("{\"ok\":true}")"#
        );
        assert_eq!(deliver_ms("cb", -1), "window['cb']&&window['cb'](-1)");
    }

    #[test]
    fn build_script_matches_java() {
        assert_eq!(
            build_script("id\n", None, "/m"),
            "export PATH=\"$PATH:/m/bin\"\nid\n"
        );
        assert_eq!(
            build_script("id", Some(""), "/m"),
            "export PATH=\"$PATH:/m/bin\"\nid"
        );
        // env in JSON key order, valid shell identifiers only, sq quoting, cwd.
        let script = build_script(
            "run",
            Some(
                r#"{"env":{"B":"it's","BAD-KEY":"x","A":"a b","N":12,"Z":null,"_ok1":true},"cwd":"/a b's"}"#,
            ),
            "/mod",
        );
        assert_eq!(
            script,
            "export PATH=\"$PATH:/mod/bin\"\n\
             export B='it'\\''s'\n\
             export A='a b'\n\
             export N='12'\n\
             export Z=''\n\
             export _ok1='true'\n\
             cd '/a b'\\''s' || exit 1\n\
             run"
        );
        // Malformed JSON / non-object JSON is ignored (exception swallowed).
        assert_eq!(
            build_script("ls", Some("{oops"), "/m"),
            "export PATH=\"$PATH:/m/bin\"\nls"
        );
        assert_eq!(
            build_script("ls", Some("[1,2]"), "/m"),
            "export PATH=\"$PATH:/m/bin\"\nls"
        );
        // env not an object is ignored; empty cwd is skipped.
        assert_eq!(
            build_script("ls", Some(r#"{"env":"x","cwd":""}"#), "/m"),
            "export PATH=\"$PATH:/m/bin\"\nls"
        );
        // Numbers/booleans in env use optString coercion.
        assert_eq!(
            build_script("ls", Some(r#"{"env":{"X":["a",1]}}"#), "/m"),
            "export PATH=\"$PATH:/m/bin\"\nexport X='[\"a\",1]'\nls"
        );
    }

    #[test]
    fn exec_routes_root_and_nonroot_and_quotes_callback() {
        let mut host = FakeBridge::new();
        host.root_result = Some(ExecResult::new(0, "out / here", ""));
        // Invalid callback: nothing runs.
        assert!(exec(&mut host, Some("id"), None, None).is_none());
        assert!(exec(&mut host, Some("id"), None, Some("bad-cb")).is_none());
        assert!(host.root_runs.is_empty());

        // Root mode: root_run with script (timeout 0), no vpn intercept.
        let js = exec(
            &mut host,
            Some("echo hi"),
            Some(r#"{"cwd":"/tmp"}"#),
            Some("cb"),
        )
        .unwrap();
        assert_eq!(js, r#"window['cb']&&window['cb'](0,"out \/ here","")"#);
        assert!(host.vpn_commands.is_empty());
        assert_eq!(host.root_runs.len(), 1);
        assert_eq!(
            host.root_runs[0],
            (
                "export PATH=\"$PATH:/data/adb/modules/magic_v2ray/bin\"\ncd '/tmp' || exit 1\necho hi"
                    .to_string(),
                0
            )
        );

        // Non-root: intercept takes precedence when it returns Some.
        host.non_root = true;
        host.vpn = Some(ExecResult::new(2, "crashed\n", ""));
        host.root_runs.clear();
        let js = exec(
            &mut host,
            Some("xhuskydg_helper proxy_control status"),
            None,
            Some("cb"),
        )
        .unwrap();
        assert_eq!(js, r#"window['cb']&&window['cb'](2,"crashed\n","")"#);
        assert_eq!(
            host.vpn_commands,
            vec!["xhuskydg_helper proxy_control status"]
        );
        assert!(host.root_runs.is_empty());

        // Non-root, not intercepted: falls back to root_run(script, 0).
        host.vpn = None;
        host.root_result = Some(ExecResult::new(1, "", "boom"));
        let js = exec(&mut host, None, Some("{bad"), Some("cb")).unwrap();
        assert_eq!(js, r#"window['cb']&&window['cb'](1,"","boom")"#);
        assert_eq!(host.vpn_commands.len(), 2);
        assert_eq!(host.vpn_commands[1], "");
        assert_eq!(
            host.root_runs[0].0,
            "export PATH=\"$PATH:/data/adb/modules/magic_v2ray/bin\"\n"
        );
    }

    #[test]
    fn http_and_latency_callbacks() {
        let mut host = FakeBridge::new();
        host.http = Some(HttpReply {
            code: 0,
            body: "hello/world".into(),
            meta: r#"{"ok":true,"finalUrl":"https://example.com/a/b"}"#.into(),
        });
        assert!(http_request(&mut host, Some("{}"), Some("bad cb")).is_none());
        assert!(host.http_calls.is_empty());
        let js = http_request(&mut host, Some(r#"{"url":"https://e"}"#), Some("cb")).unwrap();
        assert_eq!(
            host.http_calls,
            vec![Some(r#"{"url":"https://e"}"#.to_string())]
        );
        assert_eq!(
            js,
            r#"window['cb']&&window['cb'](0,"hello\/world","{\"ok\":true,\"finalUrl\":\"https:\/\/example.com\/a\/b\"}")"#
        );
        let js = http_download(&mut host, None, Some("dl")).unwrap();
        assert_eq!(host.http_calls.len(), 2);
        assert_eq!(host.http_calls[1], None);
        assert!(js.starts_with("window['dl']&&window['dl'](0,"));
        assert!(http_download(&mut host, None, Some("")).is_none());

        // Latency probe: host/port passed, null host -> "", result delivered as ms.
        host.latency_ms = 42;
        assert!(latency_probe(&mut host, Some("127.0.0.1"), 808, Some("x-y")).is_none());
        let js = latency_probe(&mut host, Some("127.0.0.1"), 808, Some("lat")).unwrap();
        assert_eq!(js, "window['lat']&&window['lat'](42)");
        let js = latency_probe(&mut host, None, 1, Some("lat")).unwrap();
        assert_eq!(js, "window['lat']&&window['lat'](42)");
        assert_eq!(
            host.latency_calls,
            vec![("127.0.0.1".to_string(), 808), (String::new(), 1)]
        );
        latency_probe_reset(&mut host);
        assert_eq!(host.latency_resets, 1);
    }

    #[test]
    fn packages_listing_and_info() {
        let mut host = FakeBridge::new();
        host.apps = vec![
            AppEntry {
                package_name: "com.user.one".into(),
                is_system: false,
            },
            AppEntry {
                package_name: "com.android.settings".into(),
                is_system: true,
            },
            AppEntry {
                package_name: "com.user.two".into(),
                is_system: false,
            },
        ];
        assert_eq!(
            list_packages(&mut host, None),
            r#"["com.user.one","com.android.settings","com.user.two"]"#
        );
        assert_eq!(
            list_packages(&mut host, Some("all")),
            r#"["com.user.one","com.android.settings","com.user.two"]"#
        );
        assert_eq!(
            list_packages(&mut host, Some("user")),
            r#"["com.user.one","com.user.two"]"#
        );
        assert_eq!(
            list_packages(&mut host, Some("system")),
            r#"["com.android.settings"]"#
        );
        assert_eq!(
            list_packages(&mut host, Some("SYSTEM")),
            r#"["com.user.one","com.android.settings","com.user.two"]"#
        );

        host.infos.insert(
            "com.a".into(),
            PackageInfoEntry {
                package_name: "com.a".into(),
                app_label: "App A".into(),
                version_name: None,
                version_code: 42,
                is_system: true,
                uid: 10001,
            },
        );
        host.infos.insert(
            "com.b".into(),
            PackageInfoEntry {
                package_name: "com.b".into(),
                app_label: "App B".into(),
                version_name: Some("1.2".into()),
                version_code: 7,
                is_system: false,
                uid: 10002,
            },
        );
        assert_eq!(
            get_packages_info(
                &mut host,
                Some(r#"["com.a","","com.missing",5,"com.b",null]"#)
            ),
            r#"[{"packageName":"com.a","appLabel":"App A","versionName":"","versionCode":42,"isSystem":true,"uid":10001},{"packageName":"com.b","appLabel":"App B","versionName":"1.2","versionCode":7,"isSystem":false,"uid":10002}]"#
        );
        // Invalid / non-array / null -> [].
        assert_eq!(get_packages_info(&mut host, Some("{bad")), "[]");
        assert_eq!(get_packages_info(&mut host, Some(r#"{"a":1}"#)), "[]");
        assert_eq!(get_packages_info(&mut host, None), "[]");
        assert_eq!(get_packages_info(&mut host, Some("[]")), "[]");
    }

    #[test]
    fn dialogs_files_and_name_sanitising() {
        let mut host = FakeBridge::new();
        // importGeoFile: needs valid cb, MainActivity and a valid target (or empty).
        import_geo_file(&mut host, Some("custom.dat"), Some("cb"));
        assert!(host.geo_picks.is_empty(), "not MainActivity");
        host.main_activity = true;
        import_geo_file(&mut host, Some("custom.dat"), Some("cb"));
        import_geo_file(&mut host, Some(""), Some("cb2"));
        import_geo_file(&mut host, None, Some("cb3"));
        import_geo_file(&mut host, Some("../evil.dat"), Some("cb"));
        import_geo_file(&mut host, Some("bad name.dat"), Some("cb"));
        import_geo_file(&mut host, Some("ok.dat"), Some("bad-cb"));
        assert_eq!(
            host.geo_picks,
            vec![
                ("custom.dat".to_string(), "cb".to_string()),
                (String::new().to_string(), "cb2".to_string()),
                (String::new().to_string(), "cb3".to_string()),
            ]
        );
        assert_eq!(assetsdir(&mut host), "");
        host.assets_dir = "/data/adb/magic_v2ray/location_assets".into();
        assert_eq!(
            assetsdir(&mut host),
            "/data/adb/magic_v2ray/location_assets"
        );

        // saveTextFile.
        assert_eq!(sanitize_save_name(None), "hosts.txt");
        assert_eq!(sanitize_save_name(Some("my file!.txt")), "my_file_.txt");
        assert_eq!(sanitize_save_name(Some("a/b\\c:d")), "a_b_c_d");
        assert_eq!(sanitize_save_name(Some("😀")), "__");
        assert_eq!(sanitize_save_name(Some("ok-1_2.txt")), "ok-1_2.txt");
        save_text_file(&mut host, Some("a b.txt"), Some("hello"), Some("cb"));
        save_text_file(&mut host, None, None, Some("cb"));
        save_text_file(&mut host, Some("x.txt"), Some("t"), Some("no-cb"));
        assert_eq!(
            host.saved_text,
            vec![
                ("a_b.txt".to_string(), "hello".to_string(), "cb".to_string()),
                ("hosts.txt".to_string(), String::new(), "cb".to_string()),
            ]
        );
        host.main_activity = false;
        save_text_file(&mut host, Some("y.txt"), Some("t"), Some("cb"));
        assert_eq!(host.saved_text.len(), 2);

        // exportLogs.
        export_logs(&mut host, Some("{}"), Some("cb"));
        export_logs(&mut host, None, Some("bad cb"));
        assert_eq!(
            host.exports,
            vec![(Some("{}".to_string()), "cb".to_string())]
        );
    }

    #[test]
    fn pending_slots_external_session_and_app_log() {
        let mut host = FakeBridge::new();
        host.pending
            .insert(PendingSlot::Link as u8, "magicv2ray://connect?uri=x".into());
        host.pending.insert(
            PendingSlot::ProviderConnect as u8,
            r#"{"uri":"vless://x"}"#.into(),
        );
        host.pending
            .insert(PendingSlot::ProviderInfo as u8, r#"{"title":"t"}"#.into());
        host.pending.insert(
            PendingSlot::ProviderAdd as u8,
            r#"{"url":"https://p"}"#.into(),
        );
        host.pending
            .insert(PendingSlot::ProviderSync as u8, r#"{"cat":"c"}"#.into());
        assert_eq!(take_pending_link(&mut host), "magicv2ray://connect?uri=x");
        assert_eq!(take_pending_link(&mut host), "");
        assert_eq!(
            take_pending(&mut host, PendingSlot::ProviderConnect),
            r#"{"uri":"vless://x"}"#
        );
        assert_eq!(
            take_pending(&mut host, PendingSlot::ProviderInfo),
            r#"{"title":"t"}"#
        );
        assert_eq!(
            take_pending(&mut host, PendingSlot::ProviderAdd),
            r#"{"url":"https://p"}"#
        );
        assert_eq!(
            take_pending(&mut host, PendingSlot::ProviderSync),
            r#"{"cat":"c"}"#
        );

        assert_eq!(take_external_request(&mut host), r#"{"action":"connect"}"#);
        assert_eq!(ext_state(&mut host), r#"{"active":false}"#);
        assert!(ext_begin(&mut host, Some(r#"{"name":"n"}"#)));
        assert!(!ext_begin(&mut host, Some("{}")));
        assert!(!ext_begin(&mut host, None));
        assert_eq!(
            ext_end(&mut host, Some("cb")).unwrap(),
            r#"window['cb']&&window['cb'](0,"","")"#
        );
        assert!(ext_end(&mut host, Some("bad cb")).is_none());
        assert_eq!(
            ext_abandon(&mut host, Some("cb")).unwrap(),
            r#"window['cb']&&window['cb'](0,"","")"#
        );
        assert!(ext_abandon(&mut host, None).is_none());
        assert_eq!(
            ext_install_assets(&mut host, Some("0123456789abcdef"), Some("cb")).unwrap(),
            r#"window['cb']&&window['cb'](0,"","")"#
        );
        assert_eq!(
            ext_install_assets(&mut host, Some("ffffffffffffffff"), Some("cb")).unwrap(),
            r#"window['cb']&&window['cb'](1,"","the staged files are gone (the request took too long)")"#
        );
        assert!(ext_install_assets(&mut host, None, Some("bad cb")).is_none());
        ext_discard_stage(&mut host, Some("0123456789abcdef"));
        ext_discard_stage(&mut host, Some(""));
        ext_discard_stage(&mut host, None);
        assert_eq!(override_dir(&mut host), "/o");
        assert_eq!(trust_list(&mut host), r#"[{"pkg":"com.a"}]"#);
        assert!(trust_add(&mut host, Some("com.a")));
        assert!(!trust_add(&mut host, Some("com.b")));
        assert_eq!(node_access_level(&mut host, Some("com.a")), "full");
        assert_eq!(node_access_level(&mut host, Some("com.b")), "");
        assert_eq!(app_log(&mut host, Some("com.a")), "[com.a]");
        assert_eq!(app_log(&mut host, None), "[]");

        // appLogAdd validation (pkg [A-Za-z0-9_.]{1,255}, kind [a-z_]{1,32}).
        app_log_add(&mut host, Some("com.a_1"), Some("connect_ok"), Some("d"));
        app_log_add(&mut host, Some("com.a_1"), Some("connect_ok"), None);
        app_log_add(&mut host, Some("com.a-b"), Some("k"), None); // dash invalid
        app_log_add(&mut host, Some("com.a"), Some("K"), None); // uppercase invalid
        app_log_add(&mut host, Some("com.a"), Some("k"), None); // valid
        app_log_add(&mut host, Some(&"a".repeat(256)), Some("k"), None); // too long
        app_log_add(&mut host, Some("com.a"), Some(&"k".repeat(33)), None); // too long
        app_log_add(&mut host, None, Some("k"), None);
        app_log_add(&mut host, Some("com.a"), None, None);
        app_log_clear(&mut host, Some("com.a"));
        trust_remove(&mut host, Some("com.a"));
        assert_eq!(
            &host.calls[host.calls.len() - 5..],
            &[
                "appLogAdd:com.a_1:connect_ok:d",
                "appLogAdd:com.a_1:connect_ok:null",
                "appLogAdd:com.a:k:null",
                "appLogClear:com.a",
                "trustRemove:com.a",
            ]
        );
        assert!(host.calls.contains(&"discard:0123456789abcdef".to_string()));
    }

    #[test]
    fn activity_provider_and_url_guards() {
        let mut host = FakeBridge::new();
        headless_idle(&mut host);
        move_to_back(&mut host);
        assert_eq!(host.calls, vec!["headlessIdle"]);
        host.has_activity = true;
        headless_idle(&mut host);
        move_to_back(&mut host);
        assert_eq!(host.calls, vec!["headlessIdle", "moveToBack"]);

        // openProvider: https only, uppercase allowed, null category rejected, screen needed.
        open_provider(
            &mut host,
            Some("https://provider.example/x"),
            Some("cat"),
            Some("[]"),
        );
        open_provider(
            &mut host,
            Some("HTTPS://PROVIDER.EXAMPLE"),
            Some("cat"),
            None,
        );
        open_provider(
            &mut host,
            Some("http://provider.example"),
            Some("cat"),
            None,
        );
        open_provider(
            &mut host,
            Some("https://provider example"),
            Some("cat"),
            None,
        );
        open_provider(&mut host, Some("https://provider.example"), None, None);
        open_provider(&mut host, None, Some("cat"), None);
        assert_eq!(
            host.calls
                .iter()
                .filter(|c| c.starts_with("openProvider:"))
                .cloned()
                .collect::<Vec<_>>(),
            vec![
                "openProvider:https://provider.example/x:cat:[]",
                "openProvider:HTTPS://PROVIDER.EXAMPLE:cat:null",
            ]
        );
        host.has_activity = false;
        open_provider(&mut host, Some("https://p.example"), Some("cat"), None);
        assert_eq!(
            host.calls
                .iter()
                .filter(|c| c.starts_with("openProvider:"))
                .count(),
            2
        );

        store_provider_nodes(&mut host, Some("cat"), Some("{}"));
        store_provider_nodes(&mut host, None, Some("{}"));
        store_provider_nodes(&mut host, Some("cat"), None);
        assert_eq!(
            host.calls
                .iter()
                .filter(|c| c.starts_with("storeProviderNodes:"))
                .count(),
            1
        );

        assert!(!pin_provider_shortcut(
            &mut host,
            Some("https://p.example"),
            Some("cat"),
            None
        ));
        host.has_activity = true;
        assert!(pin_provider_shortcut(
            &mut host,
            Some("https://p.example"),
            Some("cat"),
            Some("data:x")
        ));
        assert!(!pin_provider_shortcut(
            &mut host,
            Some("http://p.example"),
            Some("cat"),
            None
        ));
        assert!(!pin_provider_shortcut(
            &mut host,
            Some("https://p.example"),
            None,
            None
        ));

        // openUrl: http/https only, screen needed.
        open_url(&mut host, Some("https://example.com/a?b=1"));
        open_url(&mut host, Some("http://example.com"));
        open_url(&mut host, Some("ftp://example.com"));
        open_url(&mut host, Some("https://example.com/a b"));
        open_url(&mut host, None);
        host.has_activity = false;
        open_url(&mut host, Some("https://example.com"));
        assert_eq!(
            host.calls
                .iter()
                .filter(|c| c.starts_with("openUrl:"))
                .cloned()
                .collect::<Vec<_>>(),
            vec![
                "openUrl:https://example.com/a?b=1",
                "openUrl:http://example.com"
            ]
        );

        // toast: null -> "null".
        toast(&mut host, Some("hi"));
        toast(&mut host, None);
        assert!(host.calls.contains(&"toast:hi".to_string()));
        assert!(host.calls.contains(&"toast:null".to_string()));

        // Clipboard.
        assert_eq!(read_clipboard(&mut host), "clip / text");
        write_clipboard(&mut host, Some("abc"));
        write_clipboard(&mut host, None);
        assert!(host.calls.contains(&"writeClipboard:abc".to_string()));
        assert!(host.calls.contains(&"writeClipboard:null".to_string()));
    }

    #[test]
    fn mode_paths_tether_and_socks() {
        let mut host = FakeBridge::new();
        assert_eq!(mode(&mut host), "root");
        assert_eq!(socks_loopback(&mut host), "127.17.1.3:808");
        assert_eq!(reroll_socks_loopback(&mut host), "");
        assert_eq!(moddir(&mut host), "/m");
        assert_eq!(datadir(&mut host), "/d");
        assert_eq!(stubdir(&mut host), "/s");
        host.non_root = true;
        assert_eq!(mode(&mut host), "nonroot");
        assert_eq!(socks_loopback(&mut host), "127.1.2.3:5555");
        assert_eq!(reroll_socks_loopback(&mut host), "127.9.8.7:6666");

        // setMode: invalid / same mode -> no-op.
        set_mode(&mut host, None);
        set_mode(&mut host, Some("other"));
        set_mode(&mut host, Some("nonroot"));
        assert!(host.calls.is_empty());
        // nonroot -> root: stopVpn, setRunMode, recreate only with activity.
        host.has_activity = true;
        set_mode(&mut host, Some("root"));
        assert_eq!(host.calls, vec!["stopVpn", "setRunMode:root", "recreate"]);
        // root -> nonroot: root script stop with sq(HELPER) and 30s.
        host.non_root = false; // simulate RunMode.set applied by the first switch
        host.calls.clear();
        host.root_runs.clear();
        host.has_activity = false;
        set_mode(&mut host, Some("nonroot"));
        assert_eq!(
            host.root_runs,
            vec![(
                "'/data/adb/modules/magic_v2ray/bin/xhuskydg_helper' proxy_control stop"
                    .to_string(),
                30_000
            )]
        );
        assert_eq!(host.calls, vec!["setRunMode:nonroot"]);

        // tetherOffloadDisabled.
        assert_eq!(tether_offload_disabled(&mut host), "");
        host.tether = Some(Ok(Some(" 1 \n".into())));
        assert_eq!(tether_offload_disabled(&mut host), "1");
        host.tether = Some(Err(BridgeError));
        assert_eq!(tether_offload_disabled(&mut host), "?");
    }

    #[test]
    fn traffic_stats_sources_and_partial_failures() {
        let mut host = FakeBridge::new();
        // No VPN network: iface "", tx/rx -1, src "", uid counters still reported.
        assert_eq!(
            traffic_stats(&mut host),
            r#"{"iface":"","tx":-1,"rx":-1,"src":"","uidTx":-1,"uidRx":-1}"#
        );

        // TrafficStats counters win when both >= 0.
        host.traffic_iface = Some(Ok(Some("tun0".into())));
        host.iface_stats = vec![("tun0".into(), true, 100), ("tun0".into(), false, 200)];
        host.sysfs.insert("tun0:tx_bytes".into(), 9);
        host.sysfs.insert("tun0:rx_bytes".into(), 9);
        host.uid_tx = Some(Ok(5));
        host.uid_rx = Some(Ok(6));
        assert_eq!(
            traffic_stats(&mut host),
            r#"{"iface":"tun0","tx":100,"rx":200,"src":"TrafficStats","uidTx":5,"uidRx":6}"#
        );

        // One negative TrafficStats counter -> sysfs fallback when both sysfs >= 0.
        host.iface_stats = vec![("tun0".into(), true, 100), ("tun0".into(), false, -1)];
        host.sysfs.insert("tun0:tx_bytes".into(), 11);
        host.sysfs.insert("tun0:rx_bytes".into(), 22);
        assert_eq!(
            traffic_stats(&mut host),
            r#"{"iface":"tun0","tx":11,"rx":22,"src":"sysfs","uidTx":5,"uidRx":6}"#
        );

        // Neither source works: -1/-1 with empty src.
        host.sysfs.remove("tun0:rx_bytes");
        assert_eq!(
            traffic_stats(&mut host),
            r#"{"iface":"tun0","tx":-1,"rx":-1,"src":"","uidTx":5,"uidRx":6}"#
        );

        // vpnInterfaceName throws -> empty object (nothing put yet).
        host.traffic_iface = Some(Err(BridgeError));
        assert_eq!(traffic_stats(&mut host), "{}");

        // uidTx throws -> partial object with iface/tx/rx/src written.
        host.traffic_iface = Some(Ok(Some("tun0".into())));
        host.uid_tx = Some(Err(BridgeError));
        assert_eq!(
            traffic_stats(&mut host),
            r#"{"iface":"tun0","tx":-1,"rx":-1,"src":""}"#
        );
        // uidRx throws -> partial object including uidTx.
        host.uid_tx = Some(Ok(7));
        host.uid_rx = Some(Err(BridgeError));
        assert_eq!(
            traffic_stats(&mut host),
            r#"{"iface":"tun0","tx":-1,"rx":-1,"src":"","uidTx":7}"#
        );

        // Notification traffic toggle and syncStatus.
        assert!(get_notif_traffic(&mut host));
        set_notif_traffic(&mut host, false);
        assert!(host.calls.contains(&"notifTraffic:false".to_string()));

        host.calls.clear();
        host.non_root = false;
        sync_status(&mut host, true, Some("Node / A"));
        assert_eq!(host.calls, vec!["setNode:Node / A", "showRoot:true"]);
        host.calls.clear();
        host.non_root = true;
        sync_status(&mut host, false, None);
        assert_eq!(host.calls, vec!["setNode:null", "updateVpnNode"]);
    }

    #[test]
    fn always_on_update_remote_and_appearance() {
        let mut host = FakeBridge::new();
        assert_eq!(
            get_always_on_state(&mut host),
            r#"{"known":false,"alwaysOn":false,"lockdown":false}"#
        );
        open_vpn_settings(&mut host);
        assert!(host.calls.is_empty());
        host.has_activity = true;
        open_vpn_settings(&mut host);
        assert_eq!(host.calls, vec!["openVpnSettings"]);

        assert!(get_auto_update_check(&mut host));
        set_auto_update_check(&mut host, false);
        assert_eq!(
            get_update_info(&mut host),
            r#"{"current":{"name":"7.1.6","code":171}}"#
        );
        assert_eq!(
            check_update(&mut host, Some("cb")).unwrap(),
            r#"window['cb']&&window['cb']("{\"ok\":true,\"url\":\"https:\/\/example.com\/app.apk\"}")"#
        );
        assert!(check_update(&mut host, Some("bad cb")).is_none());
        install_update(&mut host);
        cancel_update_install(&mut host);
        assert!(host.calls.contains(&"autoUpdate:false".to_string()));
        assert!(host.calls.contains(&"installUpdate".to_string()));
        assert!(host.calls.contains(&"cancelUpdateInstall".to_string()));

        // Remote WebUI settings.
        assert_eq!(
            remote_web_get(&mut host, Some("cb")).unwrap(),
            r#"window['cb']&&window['cb']("{\"enabled\":false}")"#
        );
        assert_eq!(
            remote_web_apply(&mut host, Some("x/y"), Some("cb")).unwrap(),
            r#"window['cb']&&window['cb']("{\"ok\":true,\"echo\":\"x\/y\"}")"#
        );
        assert!(remote_web_get(&mut host, Some("x y")).is_none());
        assert!(remote_web_apply(&mut host, Some("{}"), None).is_none());

        // Appearance.
        host.strings
            .insert("appSettings", r#"{"uiScale":1}"#.into());
        assert_eq!(get_app_settings(&mut host), r#"{"uiScale":1}"#);
        set_app_settings(&mut host, Some(r#"{"uiScale":1.2}"#));
        assert!(host
            .calls
            .contains(&r#"setAppSettings:{"uiScale":1.2}"#.to_string()));
        host.calls.clear();
        apply_ui_scale(&mut host);
        assert_eq!(host.calls, vec!["recreate"]);
        host.has_activity = false;
        apply_ui_scale(&mut host);
        assert_eq!(host.calls.len(), 1);
        assert!(is_system_night(&mut host));
        host.sdk = 32;
        host.palette = r#"{"a1":{}}"#.into();
        assert_eq!(get_system_palette(&mut host), "");
        host.sdk = 33;
        assert_eq!(get_system_palette(&mut host), r#"{"a1":{}}"#);

        // setChrome: needs MainActivity and #RRGGBB.
        host.main_activity = false;
        set_chrome(&mut host, Some("#112233"), true);
        host.main_activity = true;
        set_chrome(&mut host, Some("#11223"), true);
        set_chrome(&mut host, Some("112233"), true);
        set_chrome(&mut host, Some("#GGGGGG"), true);
        set_chrome(&mut host, None, true);
        set_chrome(&mut host, Some("#aBc123"), false);
        assert_eq!(
            host.calls
                .iter()
                .filter(|c| c.starts_with("chrome:"))
                .cloned()
                .collect::<Vec<_>>(),
            vec!["chrome:#aBc123:false"]
        );

        // Network info pass-throughs.
        assert_eq!(network_info(&mut host), "1: wlan0: <UP>\n");
        assert_eq!(
            local_addresses(&mut host),
            r#"[{"iface":"wlan0","addr":"192.168.1.2"}]"#
        );
        assert_eq!(get_system_dns_servers(&mut host), r#"["1.1.1.1"]"#);
        assert_eq!(sdk(&mut host), 33);
    }

    #[test]
    fn hotspot_bridge_rules() {
        let mut host = FakeBridge::new();
        assert_eq!(hotspot_info(&mut host), r#"{"state":"off"}"#);
        assert_eq!(hotspot_request_permission(&mut host), "requested");
        hotspot_open_shizuku(&mut host);
        hotspot_open_adb_pairing(&mut host);
        assert_eq!(host.calls, vec!["openShizuku"]);
        host.has_activity = true;
        hotspot_open_adb_pairing(&mut host);
        assert_eq!(host.calls, vec!["openShizuku", "openAdbPairing"]);

        assert!(!hotspot_start(
            &mut host,
            Some(r#"{"wifi":true}"#),
            Some("bad cb")
        ));
        assert!(hotspot_start(
            &mut host,
            Some(r#"{"wifi":true}"#),
            Some("cb")
        ));
        assert!(!hotspot_stop(&mut host, None));
        assert!(hotspot_stop(&mut host, Some("cb2")));
        assert!(host
            .calls
            .contains(&r#"hotspotStart:{"wifi":true}:cb"#.to_string()));
        assert!(host.calls.contains(&"hotspotStop:cb2".to_string()));
        host.has_activity = false;
        assert!(!hotspot_start(&mut host, None, Some("cb")));
        assert!(!hotspot_stop(&mut host, Some("cb")));
    }

    #[test]
    fn dispatch_json_covers_methods_and_unknown_returns_none() {
        let mut host = FakeBridge::new();
        host.root_result = Some(ExecResult::new(0, "ok", ""));
        assert_eq!(
            dispatch_json(&mut host, "exec", &json!({"command":"id","callback":"cb"})).unwrap(),
            r#"window['cb']&&window['cb'](0,"ok","")"#
        );
        assert_eq!(
            dispatch_json(&mut host, "mode", &json!({})).unwrap(),
            "root"
        );
        assert_eq!(dispatch_json(&mut host, "sdk", &json!({})).unwrap(), "0");
        assert_eq!(
            dispatch_json(&mut host, "trustAdd", &json!({"pkg":"com.a"})).unwrap(),
            "true"
        );
        assert_eq!(
            dispatch_json(&mut host, "listPackages", &json!({"type":"user"})).unwrap(),
            "[]"
        );
        assert_eq!(dispatch_json(&mut host, "nope", &json!({})), None);
        assert_eq!(
            dispatch_json(&mut host, "toast", &json!({"msg":"m"})).unwrap(),
            ""
        );
        assert!(host.calls.contains(&"toast:m".to_string()));
    }
}
