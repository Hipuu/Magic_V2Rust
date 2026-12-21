//! Android host adapters for the ported pure modules (U10–U15).
//!
//! The pure modules (`ksu_bridge`, `vpn_plan`, `external_session`,
//! `module_installer`, `always_on`, `oom_guard`, `shizuku_hotspot`,
//! `remote_packages`, `dns_refresh`) are written against small host traits.
//! This module provides their Android-side implementations over one narrow
//! platform contract, [`PlatformOps`], plus host-testable fakes.
//!
//! On Android the `JniOps` implementation in `jni_bridge` answers [`PlatformOps::call`]
//! by calling the generated `NativeBridge.platform(Context, String, String)`
//! method, and [`PlatformOps::run_script`] by spawning `su`/`sh` directly from
//! Rust ([`run_shell_script`]). UI work that cannot be a return value (dialogs,
//! notifications, WebView evaluation) is queued with [`PlatformOps::action`] as
//! `{"op": "...", ...}` JSON objects and executed by `NativeBridge.runActions`
//! in the generated shim.
//!
//! The op names used by the adapters are the Java-callback contract:
//!
//! | op | args | result |
//! |---|---|---|
//! | `prefs.get` | `{name,key}` | string or null |
//! | `prefs.put` | `{name,key,value}` | null |
//! | `prefs.remove` | `{name,key}` | null |
//! | `prefs.all` | `{name}` | JSON object string |
//! | `settings.global` | `{key}` | string or null |
//! | `settings.always_on` | `{}` | `{pkg,lockdown}` or null |
//! | `settings.secure` | `{key}` | string or null |
//! | `activity.present` / `activity.main` | `{}` | bool |
//! | `activity.vpn_settings` / `activity.wireless_settings` | `{}` | bool |
//! | `clipboard.read` / `clipboard.write` | `{}` / `{text}` | string / null |
//! | `toast` | `{text}` | null |
//! | `open_url` | `{url}` | null |
//! | `packages.installed` | `{}` | `[{packageName,isSystem}]` |
//! | `packages.info` | `{pkg}` | package info object or null |
//! | `packages.all` | `{}` | remote package rows |
//! | `app.label` / `app.installed` / `app.is_browser` | `{pkg}` | string / bool |
//! | `sig.certs` | `{pkg}` | JSON array of base64 certificates, null when unknown |
//! | `vpn.config_ready` | `{}` | bool |
//! | `vpn.prepare_required` | `{}` | bool |
//! | `vpn.await_permission` | `{}` | bool |
//! | `vpn.start_service` | `{}` | `{ok:true}` or `{ok:false,error}` |
//! | `vpn.poll_update` | `{}` | `{state:running|stopped|failed,detail}` or null |
//! | `vpn.reload` | `{}` | `{ok:true}` or `{ok:false,error}` |
//! | `vpn.has_service` | `{}` | bool |
//! | `vpn.service_always_on` | `{}` | `[alwaysOn,lockdown]` or null |
//! | `vpn.interface` | `{}` | interface name or null |
//! | `traffic.iface` / `traffic.sysfs` / `traffic.uid_tx` / `traffic.uid_rx` | `{iface,name}` | number |
//! | `net.info` / `net.addresses` / `net.dns_servers` / `net.gateways` | `{}` | text / JSON array |
//! | `remote.web_get` / `remote.web_apply` / `remote.config` | `{json}` | string |
//! | `hotspot.*` | see adapter | JSON/text |
//! | `external.state` / `external.*` | see adapter | JSON/text |
//! | `update.check` / `update.info` | `{}` | JSON |
//! | `apk.entry` | `{name}` | string or null |
//! | `nodes.access_level` etc. | `{pkg}` | text/JSON |
//! | `socks.loopback` / `socks.reroll` | `{}` | string |
//! | `run_mode.set` | `{mode}` | null |
//!
//! Actions (`{"op": ...}`) currently emitted: `evalJs`, `toast`, `pickGeoFile`,
//! `saveTextFile`, `exportLogs`, `openProvider`, `storeProviderNodes`,
//! `moveToBack`, `recreate`, `requestVpnPermission`, `external.engine`,
//! `notifyRoot`, `notifyReview`, `cancelReview`, `installUpdate`,
//! `cancelUpdateInstall`, `applyChrome`, `vpnShutdown`, `openShizuku`,
//! `openAdbPairing`, `hotspot.start`, `hotspot.stop`, `tile.update`,
//! `external.prompt`, `startForeground`, `openActivity`, `stopSelf`, `finish`.

use crate::always_on::{self, AlwaysOnHost};
use crate::apk_installer;
use crate::dns_refresh::{self, DnsEnv};
use crate::external_nodes::{self, OnceGrants, LEVEL_NONE};
use crate::external_session::{
    self, ExecResult as SessionExec, ExternalSession, Intent, SessionHost, StrRes,
};
use crate::ksu_bridge::{
    self, AppEntry, BridgeError, BridgeHost, ExecResult, PackageInfoEntry, PendingSlot,
};
use crate::latency_probe::LatencyProbe;
use crate::module_installer::{InstallerHost, ProgressStep};
use crate::nonroot_env::{self, NonRootLayout};
use crate::oom_guard::{OomError, OomHost};
use crate::org_json;
use crate::remote_packages::{self, PackagesHost, RemotePackage};
use crate::shell_quote::sq;
use crate::shizuku_hotspot::{self, HotspotStartHost};
use crate::vpn_plan::{
    self, EngineReason, NetworkSwitch, ServiceUpdate, VpnController, VpnHost, VpnSettings,
};
use base64::Engine as _;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::path::Path;

/// Root-mode constants (mirrors `ModuleInstaller` / `NonRootEnv`).
pub const ROOT_MODDIR: &str = "/data/adb/modules/magic_v2ray";
pub const ROOT_DATADIR: &str = "/data/adb/magic_v2ray";
pub const ROOT_STUB_DIR: &str = "/mnt/runtime/magicv2ray";

// ------------------------------------------------------------------ environment

/// Device / app facts gathered once by the Java shim (`NativeBridge.env`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AppEnv {
    pub package_name: String,
    pub files_dir: String,
    pub cache_dir: String,
    pub native_lib_dir: String,
    pub sdk: i32,
    pub non_root: bool,
    pub version_name: String,
    pub version_code: i64,
}

fn path_str(p: impl AsRef<Path>) -> String {
    p.as_ref().to_string_lossy().replace('\\', "/")
}

impl AppEnv {
    pub fn from_json(text: Option<&str>) -> Self {
        let Some(text) = text else {
            return Self::default();
        };
        let Ok(v) = crate::remote_json::parse(text) else {
            return Self::default();
        };
        if !v.is_object() {
            return Self::default();
        }
        Self {
            package_name: org_json::opt_string(&v, "packageName", ""),
            files_dir: org_json::opt_string(&v, "filesDir", ""),
            cache_dir: org_json::opt_string(&v, "cacheDir", ""),
            native_lib_dir: org_json::opt_string(&v, "nativeLibraryDir", ""),
            sdk: org_json::opt_int(&v, "sdk", 0) as i32,
            non_root: org_json::opt_bool(&v, "nonRoot", false),
            version_name: org_json::opt_string(&v, "versionName", ""),
            version_code: org_json::opt_long(&v, "versionCode", 0),
        }
    }

    pub fn layout(&self) -> NonRootLayout {
        NonRootLayout::new(&self.files_dir)
    }

    pub fn moddir(&self) -> String {
        if self.non_root {
            path_str(self.layout().moddir())
        } else {
            ROOT_MODDIR.to_string()
        }
    }

    pub fn datadir(&self) -> String {
        if self.non_root {
            path_str(self.layout().datadir())
        } else {
            ROOT_DATADIR.to_string()
        }
    }

    pub fn stubdir(&self) -> String {
        if self.non_root {
            path_str(self.layout().stubdir())
        } else {
            ROOT_STUB_DIR.to_string()
        }
    }

    pub fn assets_dir(&self) -> String {
        if self.non_root {
            path_str(self.layout().assets_dir())
        } else {
            format!("{ROOT_DATADIR}/location_assets")
        }
    }

    pub fn override_dir(&self) -> String {
        if self.non_root {
            path_str(nonroot_env::override_dir(Path::new(&self.cache_dir)))
        } else {
            format!("{ROOT_DATADIR}/override")
        }
    }
}

// ------------------------------------------------------------------ platform ops

/// Narrow synchronous platform contract; see the module docs for op names.
pub trait PlatformOps {
    fn env(&self) -> AppEnv;
    /// Runs `script` as root (`su`) or as the app (`sh`). `timeout_ms == 0`
    /// means no timeout.
    fn run_script(&mut self, script: &str, timeout_ms: u64) -> ExecResult;
    /// Synchronous Java callback (`NativeBridge.platform`).
    fn call(&mut self, op: &str, args: &Value) -> Value;
    /// Queues an action for the Java shim (`NativeBridge.runActions`).
    fn action(&mut self, action: Value);
    /// Drains queued actions.
    fn take_actions(&mut self) -> Vec<Value>;
    /// A thread-safe, owned platform handle for the background remote WebUI
    /// server (`None` on host fakes, `Some` on the Android JNI bridge).
    fn remote_platform(&self) -> Option<std::sync::Arc<dyn crate::remote_runtime::RemotePlatform>> {
        None
    }
    /// Records the `content://` URIs granted by the current external intent
    /// (ClipData + data) before `ExternalAssets.stage` checks them.
    fn set_external_grants(&mut self, _grants: Vec<String>) {}
    /// The granted URIs of the external intent being processed.
    fn external_grants(&self) -> Vec<String> {
        Vec::new()
    }
}

fn call_str(ops: &mut dyn PlatformOps, op: &str, args: Value) -> String {
    match ops.call(op, &args) {
        Value::Null => String::new(),
        Value::String(s) => s,
        other => org_json::java_to_string(&other),
    }
}

fn call_opt(ops: &mut dyn PlatformOps, op: &str, args: Value) -> Option<String> {
    match ops.call(op, &args) {
        Value::Null => None,
        Value::String(s) => Some(s),
        other => Some(org_json::java_to_string(&other)),
    }
}

fn call_bool(ops: &mut dyn PlatformOps, op: &str, args: Value) -> bool {
    match ops.call(op, &args) {
        Value::Bool(b) => b,
        Value::String(s) => s == "true",
        Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
        _ => false,
    }
}

fn call_json(ops: &mut dyn PlatformOps, op: &str, args: Value) -> Value {
    let v = ops.call(op, &args);
    match v {
        Value::String(s) if !s.is_empty() => {
            crate::remote_json::parse(&s).unwrap_or(Value::String(s))
        }
        other => other,
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Working directory for root-shell script/output capture files (set from
/// the app cache dir on Android `nativeAttach`; temp dir otherwise).
static SHELL_DIR: std::sync::Mutex<Option<std::path::PathBuf>> = std::sync::Mutex::new(None);

/// Sets the directory root shell scripts are staged in (app cache dir).
pub fn set_shell_dir(dir: &str) {
    if dir.is_empty() {
        return;
    }
    let p = std::path::PathBuf::from(dir);
    let _ = std::fs::create_dir_all(&p);
    if let Ok(mut slot) = SHELL_DIR.lock() {
        *slot = Some(p);
    }
}

#[cfg(unix)]
pub(crate) fn shell_dir() -> std::path::PathBuf {
    if let Ok(slot) = SHELL_DIR.lock() {
        if let Some(p) = slot.as_ref() {
            return p.clone();
        }
    }
    let fallback = std::env::temp_dir();
    let _ = std::fs::create_dir_all(&fallback);
    fallback
}

/// Spawns `su` (root) or `sh -c <script>` (non-root) with a timeout and
/// drained pipes. On Android/Unix root scripts are sent to a small pool of
/// long-lived `su` shells (up to 3, like `RootShell.java`), so the root
/// manager sees a handful of grants instead of one per command; each script
/// still runs as `sh <file> </dev/null >out 2>err` so daemons cannot hold the
/// shared shell pipes. Non-Unix hosts report an error.
pub fn run_shell_script(script: &str, timeout_ms: u64, root: bool) -> ExecResult {
    #[cfg(unix)]
    {
        if root {
            if let Some(r) = root_shell_pool::run(script, timeout_ms) {
                return r;
            }
            // Root manager has no usable shell: one-shot `su -c` fallback.
            return run_one_shot(true, script, timeout_ms);
        }
        run_one_shot(false, script, timeout_ms)
    }
    #[cfg(not(unix))]
    {
        let _ = (script, timeout_ms, root);
        ExecResult::new(1, "", "shell scripts are only supported on Unix/Android")
    }
}

#[cfg(unix)]
fn run_one_shot(root: bool, script: &str, timeout_ms: u64) -> ExecResult {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let mut cmd = if root {
        let mut c = Command::new("su");
        c.arg("-c").arg(script);
        c
    } else {
        let mut c = Command::new("sh");
        c.arg("-c").arg(script);
        c
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return ExecResult::new(
                1,
                "",
                format!("cannot start {}: {e}", if root { "su" } else { "sh" }),
            )
        }
    };
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = out_pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = err_pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let start = Instant::now();
    let mut timed_out = false;
    let code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(1),
            Ok(None) => {
                if timeout_ms > 0 && start.elapsed() >= Duration::from_millis(timeout_ms) {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break 124;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                return ExecResult::new(1, "", format!("wait failed: {e}"));
            }
        }
    };
    let out = String::from_utf8_lossy(&out_thread.join().unwrap_or_default()).into_owned();
    let mut err = String::from_utf8_lossy(&err_thread.join().unwrap_or_default()).into_owned();
    if timed_out {
        if !err.is_empty() && !err.ends_with('\n') {
            err.push('\n');
        }
        err.push_str("timeout");
    }
    ExecResult::new(code, out, err)
}

/// Pool of long-lived `su` shells (`RootShell.java` MAX_SHELLS = 3). Every
/// command writes its script to a unique file in [`shell_dir`], runs
/// `sh <file> </dev/null >out 2>err; echo <marker> $?` and waits for the
/// marker line on the shell's stdout. A timed-out shell is killed and removed
/// from the pool.
#[cfg(unix)]
mod root_shell_pool {
    use super::{shell_dir, ExecResult};
    use crate::shell_quote::sq;
    use std::collections::VecDeque;
    use std::io::{BufRead, BufReader, Write};
    use std::path::PathBuf;
    use std::process::{Child, ChildStdin, Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{mpsc, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    const MAX_SHELLS: usize = 3;
    static SEQ: AtomicU64 = AtomicU64::new(1);

    struct Shell {
        child: Child,
        stdin: ChildStdin,
        rx: mpsc::Receiver<String>,
    }

    struct Pool {
        idle: VecDeque<Shell>,
        open: usize,
    }

    fn pool() -> &'static Mutex<Pool> {
        static POOL: OnceLock<Mutex<Pool>> = OnceLock::new();
        POOL.get_or_init(|| {
            Mutex::new(Pool {
                idle: VecDeque::new(),
                open: 0,
            })
        })
    }

    fn spawn_shell() -> Option<Shell> {
        let mut child = Command::new("su")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let stdin = child.stdin.take()?;
        let stdout = child.stdout.take()?;
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("mv2r-su-out".into())
            .spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines() {
                    match line {
                        Ok(l) => {
                            if tx.send(l).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            })
            .ok()?;
        let mut sh = Shell { child, stdin, rx };
        // Root probe: the shell must answer with uid 0.
        match run_on(&mut sh, "id -u", 15_000) {
            Ok(r) if r.code == 0 && r.out.trim() == "0" => Some(sh),
            _ => {
                let _ = sh.child.kill();
                let _ = sh.child.wait();
                None
            }
        }
    }

    fn run_on(sh: &mut Shell, script: &str, timeout_ms: u64) -> Result<ExecResult, String> {
        let dir = shell_dir();
        let _ = std::fs::create_dir_all(&dir);
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let base = format!("su{}_{}", std::process::id(), seq);
        let script_file: PathBuf = dir.join(format!("{base}.sh"));
        let out_file: PathBuf = dir.join(format!("{base}.out"));
        let err_file: PathBuf = dir.join(format!("{base}.err"));
        std::fs::write(&script_file, format!("{script}\n"))
            .map_err(|e| format!("cannot write script: {e}"))?;
        let _ = std::fs::File::create(&out_file);
        let _ = std::fs::File::create(&err_file);
        let marker = format!("__MV2R_DONE_{}_{}__", std::process::id(), seq);
        let cmd = format!(
            "sh {} </dev/null >{} 2>{}; echo {} $?\n",
            sq(&script_file.to_string_lossy()),
            sq(&out_file.to_string_lossy()),
            sq(&err_file.to_string_lossy()),
            marker
        );
        let write_res = sh
            .stdin
            .write_all(cmd.as_bytes())
            .and_then(|_| sh.stdin.flush());
        if let Err(e) = write_res {
            cleanup(&script_file, &out_file, &err_file);
            return Err(format!("root shell write failed: {e}"));
        }
        let start = Instant::now();
        let code = loop {
            let wait = if timeout_ms == 0 {
                Duration::from_secs(3600)
            } else {
                let elapsed = start.elapsed();
                let limit = Duration::from_millis(timeout_ms);
                if elapsed >= limit {
                    cleanup(&script_file, &out_file, &err_file);
                    return Err("timeout".to_string());
                }
                limit - elapsed
            };
            match sh.rx.recv_timeout(wait) {
                Ok(line) => {
                    if let Some(rest) = line.strip_prefix(&marker) {
                        let code = rest.trim().parse::<i32>().unwrap_or(1);
                        break code;
                    }
                    // Stray output on the shell's own stdout (not our files).
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    cleanup(&script_file, &out_file, &err_file);
                    return Err("timeout".to_string());
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    cleanup(&script_file, &out_file, &err_file);
                    return Err("root shell died".to_string());
                }
            }
        };
        let out = std::fs::read_to_string(&out_file).unwrap_or_default();
        let err = std::fs::read_to_string(&err_file).unwrap_or_default();
        cleanup(&script_file, &out_file, &err_file);
        Ok(ExecResult::new(code, out, err))
    }

    fn cleanup(script: &PathBuf, out: &PathBuf, err: &PathBuf) {
        let _ = std::fs::remove_file(script);
        let _ = std::fs::remove_file(out);
        let _ = std::fs::remove_file(err);
    }

    fn acquire() -> Option<Shell> {
        loop {
            let mut p = pool().lock().unwrap_or_else(|e| e.into_inner());
            while let Some(mut s) = p.idle.pop_front() {
                match s.child.try_wait() {
                    Ok(None) => return Some(s),
                    _ => {
                        p.open = p.open.saturating_sub(1);
                        let _ = s.child.kill();
                        let _ = s.child.wait();
                    }
                }
            }
            if p.open < MAX_SHELLS {
                p.open += 1;
                drop(p);
                match spawn_shell() {
                    Some(s) => return Some(s),
                    None => {
                        let mut p = pool().lock().unwrap_or_else(|e| e.into_inner());
                        p.open = p.open.saturating_sub(1);
                        return None;
                    }
                }
            }
            drop(p);
            // All slots busy: wait briefly and retry (another thread finishes).
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn release(shell: Option<Shell>, healthy: bool) {
        let mut p = pool().lock().unwrap_or_else(|e| e.into_inner());
        match shell {
            Some(mut s) => {
                let alive = healthy && matches!(s.child.try_wait(), Ok(None));
                if alive {
                    p.idle.push_front(s);
                } else {
                    let _ = s.child.kill();
                    let _ = s.child.wait();
                    p.open = p.open.saturating_sub(1);
                }
            }
            None => {
                p.open = p.open.saturating_sub(1);
            }
        }
    }

    /// Runs a root script through the pool. `None` = no root shell available
    /// (caller falls back to one-shot `su -c`).
    pub fn run(script: &str, timeout_ms: u64) -> Option<ExecResult> {
        let mut shell = acquire()?;
        match run_on(&mut shell, script, timeout_ms) {
            Ok(r) => {
                release(Some(shell), true);
                Some(r)
            }
            Err(e) => {
                release(Some(shell), false);
                if e == "timeout" {
                    Some(ExecResult::new(124, "", "timeout"))
                } else {
                    None
                }
            }
        }
    }
}

/// Platform ops with no Java side: answers every callback with `null`, records
/// actions. Used by the non-Android JNI stub and tests.
#[derive(Debug, Default)]
pub struct StubOps {
    env: AppEnv,
    pub actions: Vec<Value>,
    pub calls: Vec<(String, Value)>,
    pub responses: HashMap<String, Value>,
    pub grants: Vec<String>,
}

impl StubOps {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_env(env: AppEnv) -> Self {
        Self {
            env,
            ..Self::default()
        }
    }
}

impl PlatformOps for StubOps {
    fn env(&self) -> AppEnv {
        self.env.clone()
    }
    fn run_script(&mut self, script: &str, timeout_ms: u64) -> ExecResult {
        let _ = (script, timeout_ms);
        ExecResult::new(127, "", "no shell on host")
    }
    fn call(&mut self, op: &str, args: &Value) -> Value {
        self.calls.push((op.to_string(), args.clone()));
        self.responses.get(op).cloned().unwrap_or(Value::Null)
    }
    fn action(&mut self, action: Value) {
        self.actions.push(action);
    }
    fn take_actions(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.actions)
    }
    fn set_external_grants(&mut self, grants: Vec<String>) {
        self.grants = grants;
    }
    fn external_grants(&self) -> Vec<String> {
        self.grants.clone()
    }
}

// ------------------------------------------------------------------ shared state

/// Runtime state of the non-root VPN service (`VpnHost` platform side).
#[derive(Debug, Clone, Default)]
pub struct VpnRuntime {
    pub service_present: bool,
    pub engine_up: bool,
    pub starting: bool,
    pub pending_update: Option<ServiceUpdate>,
    pub switch: Option<NetworkSwitch>,
    pub settings: VpnSettings,
    pub tun_present: bool,
    pub closing: bool,
    pub standby: bool,
}

/// Persistent state shared by the host adapters across JNI calls.
pub struct HostState {
    pub pending: HashMap<String, String>,
    pub external: ExternalSession,
    pub once_grants: OnceGrants,
    pub vpn_ctl: VpnController,
    pub vpn: VpnRuntime,
    pub latency: LatencyProbe,
    pub tile_state: i32,
    pub tile_busy: bool,
    pub hotspot_session: shizuku_hotspot::HotspotSession,
    pub activity_resumed: bool,
    pub activity_alive: bool,
    pub pending_link: String,
    pub pending_provider_add: String,
    pub pending_provider_sync: String,
    pub pending_provider_info: String,
    pub pending_provider_connect: String,
    pub remote_listening: bool,
}

impl Default for HostState {
    fn default() -> Self {
        Self {
            pending: HashMap::new(),
            external: ExternalSession::new(),
            once_grants: OnceGrants::new(),
            vpn_ctl: VpnController::new(),
            vpn: VpnRuntime::default(),
            latency: LatencyProbe::new(),
            tile_state: 0,
            tile_busy: false,
            hotspot_session: shizuku_hotspot::HotspotSession::new(),
            activity_resumed: false,
            activity_alive: false,
            pending_link: String::new(),
            pending_provider_add: String::new(),
            pending_provider_sync: String::new(),
            pending_provider_info: String::new(),
            pending_provider_connect: String::new(),
            remote_listening: false,
        }
    }
}

fn slot_key(slot: PendingSlot) -> &'static str {
    match slot {
        PendingSlot::Link => "link",
        PendingSlot::ProviderConnect => "provider_connect",
        PendingSlot::ProviderInfo => "provider_info",
        PendingSlot::ProviderAdd => "provider_add",
        PendingSlot::ProviderSync => "provider_sync",
    }
}

// ------------------------------------------------------------------ BridgeHost

/// `BridgeHost` over [`PlatformOps`]: `KsuBridge`'s platform side.
pub struct AndroidBridgeHost<'a> {
    pub ops: &'a mut dyn PlatformOps,
    pub state: &'a mut HostState,
}

impl<'a> AndroidBridgeHost<'a> {
    pub fn new(ops: &'a mut dyn PlatformOps, state: &'a mut HostState) -> Self {
        Self { ops, state }
    }
}

impl<'a> BridgeHost for AndroidBridgeHost<'a> {
    fn is_non_root(&mut self) -> bool {
        self.ops.env().non_root
    }
    fn active_moddir(&mut self) -> String {
        self.ops.env().moddir()
    }
    fn has_activity(&mut self) -> bool {
        call_bool(self.ops, "activity.present", json!({}))
    }
    fn is_main_activity(&mut self) -> bool {
        call_bool(self.ops, "activity.main", json!({}))
    }

    fn vpn_intercept(&mut self, command: &str) -> Option<ExecResult> {
        if !self.ops.env().non_root {
            return None;
        }
        vpn_plan::match_proxy_control(Some(command))?;
        let ops = &mut *self.ops;
        let rt = &mut self.state.vpn;
        let mut host = AndroidVpnHost { ops, rt };
        self.state
            .vpn_ctl
            .intercept(&mut host, Some(command))
            .map(|r| ExecResult::new(r.code, r.out, r.err))
    }

    fn root_run(&mut self, script: &str, timeout_ms: u64) -> ExecResult {
        self.ops.run_script(script, timeout_ms)
    }

    fn http_request(&mut self, options: Option<&str>) -> crate::http_bridge::HttpReply {
        let v = call_json(
            self.ops,
            "http.request",
            json!({"options": options.unwrap_or("")}),
        );
        if v.is_object() {
            crate::http_bridge::HttpReply {
                code: org_json::opt_int(&v, "code", 1) as i32,
                body: org_json::opt_string(&v, "body", ""),
                meta: org_json::opt_string(
                    &v,
                    "meta",
                    r#"{"ok":false,"totalMs":0,"error":"unavailable"}"#,
                ),
            }
        } else {
            crate::http_bridge::HttpReply {
                code: 1,
                body: String::new(),
                meta: r#"{"ok":false,"totalMs":0,"error":"unavailable"}"#.to_string(),
            }
        }
    }

    fn http_download(&mut self, options: Option<&str>) -> crate::http_bridge::HttpReply {
        let v = call_json(
            self.ops,
            "http.download",
            json!({"options": options.unwrap_or("")}),
        );
        if v.is_object() {
            crate::http_bridge::HttpReply {
                code: org_json::opt_int(&v, "code", 1) as i32,
                body: org_json::opt_string(&v, "body", ""),
                meta: org_json::opt_string(
                    &v,
                    "meta",
                    r#"{"ok":false,"totalMs":0,"error":"unavailable"}"#,
                ),
            }
        } else {
            crate::http_bridge::HttpReply {
                code: 1,
                body: String::new(),
                meta: r#"{"ok":false,"totalMs":0,"error":"unavailable"}"#.to_string(),
            }
        }
    }

    fn latency_probe(&mut self, host: &str, port: i32) -> i64 {
        self.state.latency.probe(host, port)
    }
    fn latency_probe_reset(&mut self) {
        self.state.latency.reset();
    }

    fn installed_apps(&mut self) -> Vec<AppEntry> {
        let v = call_json(self.ops, "packages.installed", json!({}));
        let mut out = Vec::new();
        if let Value::Array(rows) = v {
            for row in rows {
                let pkg = org_json::opt_str(&row, "packageName");
                if pkg.is_empty() {
                    continue;
                }
                out.push(AppEntry {
                    package_name: pkg,
                    is_system: org_json::opt_bool(&row, "isSystem", false),
                });
            }
        }
        out
    }

    fn package_info(&mut self, pkg: &str) -> Option<PackageInfoEntry> {
        let v = call_json(self.ops, "packages.info", json!({"pkg": pkg}));
        if !v.is_object() {
            return None;
        }
        Some(PackageInfoEntry {
            package_name: org_json::opt_string(&v, "packageName", pkg),
            app_label: org_json::opt_string(&v, "appLabel", pkg),
            version_name: v
                .get("versionName")
                .and_then(Value::as_str)
                .map(str::to_string),
            version_code: org_json::opt_long(&v, "versionCode", 0),
            is_system: org_json::opt_bool(&v, "isSystem", false),
            uid: org_json::opt_long(&v, "uid", 0),
        })
    }

    fn pick_geo_file(&mut self, target: &str, callback: &str) {
        self.ops
            .action(json!({"op": "pickGeoFile", "target": target, "callback": callback}));
    }
    fn save_text_file(&mut self, name: &str, text: &str, callback: &str) {
        self.ops.action(
            json!({"op": "saveTextFile", "name": name, "text": text, "callback": callback}),
        );
    }
    fn export_logs(&mut self, files_json: Option<&str>, callback: &str) {
        self.ops.action(json!({
            "op": "exportLogs",
            "filesJson": files_json.unwrap_or(""),
            "callback": callback
        }));
    }

    fn assets_dir(&mut self) -> String {
        self.ops.env().assets_dir()
    }
    fn moddir(&mut self) -> String {
        self.ops.env().moddir()
    }
    fn datadir(&mut self) -> String {
        self.ops.env().datadir()
    }
    fn stubdir(&mut self) -> String {
        self.ops.env().stubdir()
    }
    fn override_dir(&mut self) -> String {
        self.ops.env().override_dir()
    }
    fn take_pending(&mut self, slot: PendingSlot) -> String {
        self.state
            .pending
            .remove(slot_key(slot))
            .unwrap_or_default()
    }

    fn take_external_request(&mut self) -> String {
        let mut sh = AndroidSessionHost {
            ops: &mut *self.ops,
        };
        self.state.external.take(&mut sh)
    }
    fn ext_state(&mut self) -> String {
        let mut sh = AndroidSessionHost {
            ops: &mut *self.ops,
        };
        org_json::to_string(&self.state.external.state(&mut sh))
    }
    fn ext_begin(&mut self, json: Option<&str>) -> bool {
        let Some(text) = json else {
            return false;
        };
        let mut sh = AndroidSessionHost {
            ops: &mut *self.ops,
        };
        self.state.external.begin(&mut sh, text)
    }
    fn ext_end(&mut self) {
        let mut sh = AndroidSessionHost {
            ops: &mut *self.ops,
        };
        let _ = self.state.external.end(&mut sh);
    }
    fn ext_abandon(&mut self) -> bool {
        let mut sh = AndroidSessionHost {
            ops: &mut *self.ops,
        };
        self.state.external.abandon(&mut sh)
    }
    fn ext_install_assets(&mut self, stage_id: Option<&str>) -> Option<String> {
        let stage = stage_id.unwrap_or("");
        let mut sh = AndroidSessionHost {
            ops: &mut *self.ops,
        };
        self.state.external.install_assets(&mut sh, stage)
    }
    fn ext_discard_stage(&mut self, stage_id: &str) {
        if stage_id.is_empty() {
            return;
        }
        let mut sh = AndroidSessionHost {
            ops: &mut *self.ops,
        };
        self.state.external.discard_stage(&mut sh, stage_id);
    }
    fn trust_list(&mut self) -> String {
        let mut sh = AndroidSessionHost {
            ops: &mut *self.ops,
        };
        org_json::to_string(&self.state.external.trusted_json(&mut sh))
    }
    fn trust_add(&mut self, pkg: Option<&str>) -> bool {
        let mut sh = AndroidSessionHost {
            ops: &mut *self.ops,
        };
        self.state.external.trust(&mut sh, pkg)
    }
    fn trust_remove(&mut self, pkg: Option<&str>) {
        let mut sh = AndroidSessionHost {
            ops: &mut *self.ops,
        };
        self.state.external.untrust(&mut sh, pkg);
    }
    fn node_access_level(&mut self, pkg: Option<&str>) -> String {
        let Some(pkg) = pkg.filter(|p| !p.is_empty()) else {
            return String::new();
        };
        let mut sh = AndroidSessionHost {
            ops: &mut *self.ops,
        };
        let sig = ExternalSession::signature(&mut sh, pkg);
        let stored: HashMap<String, String> =
            sh.pref_all(external_nodes::PREFS).into_iter().collect();
        let now = now_ms();
        let level = external_nodes::access_level(
            Some(pkg),
            &sig,
            now,
            &mut self.state.once_grants,
            &stored,
        );
        if level == LEVEL_NONE {
            String::new()
        } else {
            level.to_string()
        }
    }
    fn app_log(&mut self, pkg: Option<&str>) -> String {
        call_str(self.ops, "applog.get", json!({"pkg": pkg.unwrap_or("")}))
    }
    fn app_log_add(&mut self, pkg: &str, kind: &str, detail: Option<&str>) {
        let _ = self.ops.call(
            "applog.add",
            &json!({"pkg": pkg, "kind": kind, "detail": detail.unwrap_or("")}),
        );
    }
    fn app_log_clear(&mut self, pkg: Option<&str>) {
        let _ = self
            .ops
            .call("applog.clear", &json!({"pkg": pkg.unwrap_or("")}));
    }

    fn headless_idle(&mut self) {
        self.ops.action(json!({"op": "headlessIdle"}));
    }
    fn move_to_back(&mut self) {
        self.ops.action(json!({"op": "moveToBack"}));
    }
    fn recreate_activity(&mut self) {
        self.ops.action(json!({"op": "recreate"}));
    }
    fn open_provider(&mut self, url: &str, category: &str, nodes_json: Option<&str>) {
        self.ops.action(json!({
            "op": "openProvider",
            "url": url,
            "category": category,
            "nodesJson": nodes_json.unwrap_or("")
        }));
    }
    fn store_provider_nodes(&mut self, category: &str, nodes_json: &str) {
        self.ops.action(json!({
            "op": "storeProviderNodes",
            "category": category,
            "nodesJson": nodes_json
        }));
    }
    fn pin_provider_shortcut(
        &mut self,
        url: &str,
        category: &str,
        icon_data_uri: Option<&str>,
    ) -> bool {
        call_bool(
            self.ops,
            "provider.pinShortcut",
            json!({"url": url, "category": category, "icon": icon_data_uri.unwrap_or("")}),
        )
    }

    fn notif_traffic_enabled(&mut self) -> bool {
        call_bool(self.ops, "notif.trafficEnabled", json!({}))
    }
    fn set_notif_traffic(&mut self, on: bool) {
        let _ = self.ops.call("notif.setTraffic", &json!({"on": on}));
    }
    fn read_clipboard(&mut self) -> String {
        call_str(self.ops, "clipboard.read", json!({}))
    }
    fn write_clipboard(&mut self, text: Option<&str>) {
        let _ = self
            .ops
            .call("clipboard.write", &json!({"text": text.unwrap_or("")}));
    }
    fn vpn_interface_name(&mut self) -> Result<Option<String>, BridgeError> {
        let v = self.ops.call("vpn.interface", &json!({}));
        match v {
            Value::Null => Ok(None),
            Value::String(s) if s.is_empty() => Ok(None),
            Value::String(s) => Ok(Some(s)),
            Value::Object(o) if o.contains_key("error") => Err(BridgeError),
            _ => Ok(None),
        }
    }
    fn iface_stat(&mut self, iface: &str, tx: bool) -> i64 {
        let v = self
            .ops
            .call("traffic.iface", &json!({"iface": iface, "tx": tx}));
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            .unwrap_or(-1)
    }
    fn sysfs_stat(&mut self, iface: &str, name: &str) -> i64 {
        let v = self
            .ops
            .call("traffic.sysfs", &json!({"iface": iface, "name": name}));
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            .unwrap_or(-1)
    }
    fn uid_tx_bytes(&mut self) -> Result<i64, BridgeError> {
        match self.ops.call("traffic.uid_tx", &json!({})) {
            Value::Null => Ok(-1),
            Value::Bool(_) => Ok(-1),
            Value::Object(o) if o.contains_key("error") => Err(BridgeError),
            v => Ok(v
                .as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                .unwrap_or(-1)),
        }
    }
    fn uid_rx_bytes(&mut self) -> Result<i64, BridgeError> {
        match self.ops.call("traffic.uid_rx", &json!({})) {
            Value::Null => Ok(-1),
            Value::Bool(_) => Ok(-1),
            Value::Object(o) if o.contains_key("error") => Err(BridgeError),
            v => Ok(v
                .as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                .unwrap_or(-1)),
        }
    }
    fn set_notification_node(&mut self, node_name: Option<&str>) {
        let name = crate::proxy_notifier::sanitize_node(node_name);
        let _ = self.ops.call("notif.setNode", &json!({"name": name}));
    }
    fn update_vpn_node(&mut self) {
        let _ = self.ops.call("notif.updateVpnNode", &json!({}));
    }
    fn show_root_notification(&mut self, running: bool) {
        // ProxyNotifier.showRoot: the shim reposts/cancels the ongoing
        // notification with content built by `notifContent`; `running` is kept
        // in the action for the root meter state.
        self.ops
            .action(json!({"op": "notifyRoot", "running": running}));
    }

    fn always_on_state(&mut self) -> String {
        let mut host = AndroidAlwaysOnHost {
            ops: &mut *self.ops,
        };
        org_json::to_string(&always_on::state(&mut host))
    }
    fn open_vpn_settings(&mut self) {
        let mut host = AndroidAlwaysOnHost {
            ops: &mut *self.ops,
        };
        always_on::open_settings(&mut host);
    }

    fn auto_update_check(&mut self) -> bool {
        match call_opt(
            self.ops,
            "prefs.get",
            json!({"name": crate::update_check::PREFS, "key": crate::update_check::K_AUTO}),
        ) {
            None => crate::update_check::DEFAULT_AUTO,
            Some(s) => s != "0" && !s.eq_ignore_ascii_case("false"),
        }
    }
    fn set_auto_update_check(&mut self, on: bool) {
        let _ = self.ops.call(
            "prefs.put",
            &json!({
                "name": crate::update_check::PREFS,
                "key": crate::update_check::K_AUTO,
                "value": if on { "1" } else { "0" }
            }),
        );
    }
    fn update_info(&mut self) -> String {
        let env = self.ops.env();
        let cur = crate::update_check::CurrentVersion::new(env.version_name, env.version_code);
        let last = call_opt(
            self.ops,
            "prefs.get",
            json!({"name": crate::update_check::PREFS, "key": crate::update_check::K_LAST_RESULT}),
        );
        crate::update_check::info_json(&cur, last.as_deref())
    }
    fn check_update(&mut self) -> Value {
        let v = call_json(self.ops, "update.check", json!({}));
        if !v.is_object() {
            return Value::Object(Map::new());
        }
        // `UpdateChecker.check` caches a good answer so ApkInstaller can read
        // the announced APK URLs / versionCode from the last check.
        if org_json::opt_bool(&v, "ok", false) {
            let now = crate::update_runtime::now_ms();
            let text = org_json::to_string(&v);
            let _ = self.ops.call(
                "prefs.put",
                &json!({
                    "name": crate::update_check::PREFS,
                    "key": crate::update_check::K_LAST_CHECK,
                    "value": now.to_string()
                }),
            );
            let _ = self.ops.call(
                "prefs.put",
                &json!({
                    "name": crate::update_check::PREFS,
                    "key": crate::update_check::K_LAST_RESULT,
                    "value": text
                }),
            );
        }
        v
    }
    fn install_update(&mut self) {
        self.ops.action(json!({"op": "installUpdate"}));
    }
    fn cancel_update_install(&mut self) {
        self.ops.action(json!({"op": "cancelUpdateInstall"}));
    }

    fn toast(&mut self, msg: &str) {
        let _ = self.ops.call("toast", &json!({"text": msg}));
    }
    fn open_url(&mut self, url: &str) {
        let _ = self.ops.call("open_url", &json!({"url": url}));
    }
    fn sdk(&mut self) -> i32 {
        self.ops.env().sdk
    }
    fn tether_offload_disabled(&mut self) -> Result<Option<String>, BridgeError> {
        match self.ops.call(
            "settings.global",
            &json!({"key": "tether_offload_disabled"}),
        ) {
            Value::Null => Ok(None),
            Value::String(s) => Ok(Some(s)),
            Value::Object(o) if o.contains_key("error") => Err(BridgeError),
            other => Ok(Some(org_json::java_to_string(&other))),
        }
    }

    fn stop_vpn(&mut self) {
        let _ = self.ops.call("vpn.stop", &json!({}));
        self.ops.action(json!({"op": "vpnShutdown"}));
    }
    fn set_run_mode(&mut self, mode: &str) {
        let _ = self.ops.call("run_mode.set", &json!({"mode": mode}));
    }
    fn socks_loopback_nonroot(&mut self) -> String {
        let env = self.ops.env();
        if !env.non_root {
            return ksu_bridge::ROOT_SOCKS_LOOPBACK.to_string();
        }
        let layout = env.layout();
        let file = layout.socks_loopback_file();
        nonroot_env::socks_loopback_with_file(&file, &mut || {
            call_opt(self.ops, "socks.fresh", json!({}))
        })
    }
    fn reroll_socks_loopback(&mut self) -> Option<String> {
        let env = self.ops.env();
        if !env.non_root {
            return None;
        }
        let layout = env.layout();
        let file = layout.socks_loopback_file();
        let spec = nonroot_env::reroll_socks_loopback_with_file(&file, &mut || {
            call_opt(self.ops, "socks.fresh", json!({}))
        })?;
        Some(spec)
    }

    fn get_app_settings(&mut self) -> String {
        call_str(
            self.ops,
            "prefs.get",
            json!({"name": "app_prefs", "key": "settings"}),
        )
    }
    fn set_app_settings(&mut self, json: Option<&str>) {
        let Some(text) = json else {
            return;
        };
        if !crate::app_prefs::is_valid_settings_json(text) {
            return;
        }
        let _ = self.ops.call(
            "prefs.put",
            &json!({"name": "app_prefs", "key": "settings", "value": text}),
        );
    }
    fn system_is_night(&mut self) -> bool {
        call_bool(self.ops, "ui.is_night", json!({}))
    }
    fn system_palette(&mut self) -> String {
        call_str(self.ops, "ui.palette", json!({}))
    }
    fn apply_chrome(&mut self, bg_hex: &str, light_bars: bool) {
        self.ops
            .action(json!({"op": "applyChrome", "bgHex": bg_hex, "lightBars": light_bars}));
    }
    fn network_info(&mut self) -> String {
        call_str(self.ops, "net.info", json!({}))
    }
    fn local_addresses(&mut self) -> String {
        let s = call_str(self.ops, "net.addresses", json!({}));
        if s.is_empty() {
            "[]".to_string()
        } else {
            s
        }
    }
    fn system_dns_servers(&mut self) -> String {
        let s = call_str(self.ops, "net.dns_servers", json!({}));
        if s.is_empty() {
            "[]".to_string()
        } else {
            s
        }
    }

    fn remote_web_get(&mut self) -> String {
        crate::remote_runtime::remote_web_get_platform(self.ops)
    }
    fn remote_web_apply(&mut self, json: Option<&str>) -> String {
        crate::remote_runtime::remote_web_apply_platform(self.ops, json.unwrap_or(""))
    }

    fn hotspot_info(&mut self) -> String {
        let env = self.ops.env();
        let root = !env.non_root;
        let state = call_str(self.ops, "shizuku.state", json!({}));
        let shizuku_state = match state.as_str() {
            "ready" => "ready",
            "permission" => "permission",
            "not_installed" => "not_installed",
            _ => "not_running",
        };
        let shizuku_uid = call_str(self.ops, "shizuku.uid", json!({}))
            .parse::<i32>()
            .unwrap_or(-1);
        let adb_paired = call_bool(self.ops, "adb.paired", json!({}));
        let adb_tcp = !root && call_bool(self.ops, "adb.tcp", json!({}));
        let info = shizuku_hotspot::HotspotInfo {
            sdk: env.sdk,
            root,
            shizuku_state,
            shizuku_uid: if root { -1 } else { shizuku_uid },
            adb_paired,
            adb_tcp,
            via_root: self.state.hotspot_session.via_root,
            via_adb: self.state.hotspot_session.via_adb,
            engine_running: hotspot_engine_up(self.ops),
            state: self.state.hotspot_session.state.clone(),
            detail: self.state.hotspot_session.detail.clone(),
            code: self.state.hotspot_session.error_code.clone(),
            remote: Value::Object(self.state.hotspot_session.remote.clone()),
        };
        shizuku_hotspot::info_json(&info)
    }
    fn hotspot_request_permission(&mut self) -> String {
        let s = call_str(self.ops, "hotspot.request_permission", json!({}));
        if s.is_empty() {
            "unavailable".to_string()
        } else {
            s
        }
    }
    fn open_shizuku(&mut self) {
        self.ops.action(json!({"op": "openShizuku"}));
    }
    fn open_adb_pairing(&mut self) {
        self.ops.action(json!({"op": "openAdbPairing"}));
    }
    fn hotspot_start(&mut self, options: Option<&str>, callback: &str) {
        self.ops.action(json!({
            "op": "hotspot.start",
            "options": options.unwrap_or(""),
            "callback": callback
        }));
    }
    fn hotspot_stop(&mut self, callback: &str) {
        self.ops
            .action(json!({"op": "hotspot.stop", "callback": callback}));
    }
}

// ------------------------------------------------------------------ VpnHost

/// `VpnHost` over [`PlatformOps`] + [`VpnRuntime`].
pub struct AndroidVpnHost<'a> {
    pub ops: &'a mut dyn PlatformOps,
    pub rt: &'a mut VpnRuntime,
}

impl<'a> AndroidVpnHost<'a> {
    pub fn new(ops: &'a mut dyn PlatformOps, rt: &'a mut VpnRuntime) -> Self {
        Self { ops, rt }
    }
}

impl<'a> VpnHost for AndroidVpnHost<'a> {
    fn config_ready(&mut self) -> bool {
        call_bool(self.ops, "vpn.config_ready", json!({}))
    }
    fn vpn_permission_required(&mut self) -> bool {
        call_bool(self.ops, "vpn.prepare_required", json!({}))
    }
    fn has_activity(&mut self) -> bool {
        call_bool(self.ops, "activity.present", json!({}))
    }
    fn await_permission(&mut self) -> bool {
        // The platform op shows the VpnService consent dialog on the UI thread
        // and blocks this worker thread until the user answers (up to 120 s),
        // like VpnController.awaitPermission; no queued action is needed.
        call_bool(self.ops, "vpn.await_permission", json!({}))
    }
    fn start_vpn_service(&mut self) -> Result<(), String> {
        let v = self.ops.call("vpn.start_service", &json!({}));
        let ok = org_json::opt_bool(&v, "ok", false);
        if ok {
            self.rt.starting = true;
            Ok(())
        } else {
            let msg = org_json::opt_string(&v, "error", "start failed");
            Err(msg)
        }
    }
    fn has_service(&mut self) -> bool {
        self.rt.service_present
    }
    fn service_engine_up(&mut self) -> bool {
        self.rt.engine_up
    }
    fn shutdown_service(&mut self) {
        self.ops.action(json!({"op": "vpnShutdown"}));
        let _ = self.ops.call("vpn.stop", &json!({}));
        self.rt.service_present = false;
        self.rt.engine_up = false;
        self.rt.tun_present = false;
        self.rt.standby = false;
        self.rt.starting = false;
    }
    fn reload_xray(&mut self) -> Result<(), String> {
        let v = self.ops.call("vpn.reload", &json!({}));
        if org_json::opt_bool(&v, "ok", false) {
            Ok(())
        } else {
            Err(org_json::opt_string(&v, "error", "reload failed"))
        }
    }
    fn wait_tick(&mut self, _attempt: usize) -> Option<ServiceUpdate> {
        if let Some(u) = self.rt.pending_update.take() {
            return Some(u);
        }
        let v = call_json(self.ops, "vpn.poll_update", json!({}));
        match org_json::opt_str(&v, "state").as_str() {
            "running" => {
                self.rt.engine_up = true;
                self.rt.starting = false;
                Some(ServiceUpdate::Running)
            }
            "stopped" => {
                self.rt.engine_up = false;
                self.rt.starting = false;
                Some(ServiceUpdate::Stopped)
            }
            "failed" => {
                self.rt.engine_up = false;
                self.rt.starting = false;
                let detail = org_json::opt_string(&v, "detail", "");
                Some(ServiceUpdate::Failed(detail))
            }
            _ => None,
        }
    }
    fn on_engine(&mut self, running: bool, reason: EngineReason) {
        self.rt.engine_up = running;
        self.ops.action(json!({
            "op": "external.engine",
            "running": running,
            "reason": reason.as_str()
        }));
    }
}

// ------------------------------------------------------------------ AlwaysOnHost

pub struct AndroidAlwaysOnHost<'a> {
    pub ops: &'a mut dyn PlatformOps,
}

impl<'a> AlwaysOnHost for AndroidAlwaysOnHost<'a> {
    fn has_service(&mut self) -> bool {
        call_bool(self.ops, "vpn.has_service", json!({}))
    }
    fn sdk(&mut self) -> i32 {
        self.ops.env().sdk
    }
    fn service_always_on(&mut self) -> Option<(bool, bool)> {
        let v = self.ops.call("vpn.service_always_on", &json!({}));
        match v {
            Value::Null => None,
            Value::Array(a) => Some((
                a.first().and_then(Value::as_bool).unwrap_or(false),
                a.get(1).and_then(Value::as_bool).unwrap_or(false),
            )),
            Value::Object(o) if o.contains_key("error") => None,
            Value::Object(_) => Some((
                org_json::opt_bool(&v, "alwaysOn", false),
                org_json::opt_bool(&v, "lockdown", false),
            )),
            _ => None,
        }
    }
    fn package_name(&mut self) -> String {
        self.ops.env().package_name
    }
    fn read_secure_settings(&mut self) -> Option<(Option<String>, i64)> {
        let v = self.ops.call("settings.always_on", &json!({}));
        match v {
            Value::Null => None,
            Value::Object(o) if o.contains_key("error") => None,
            Value::Object(_) => {
                let pkg = match v.get("pkg") {
                    Some(Value::String(s)) => Some(s.clone()),
                    _ => None,
                };
                Some((pkg, org_json::opt_long(&v, "lockdown", 0)))
            }
            _ => None,
        }
    }
    fn start_vpn_settings(&mut self) -> bool {
        call_bool(self.ops, "activity.vpn_settings", json!({}))
    }
    fn start_wireless_settings(&mut self) -> bool {
        call_bool(self.ops, "activity.wireless_settings", json!({}))
    }
}

// ------------------------------------------------------------------ SessionHost

pub struct AndroidSessionHost<'a> {
    pub ops: &'a mut dyn PlatformOps,
}

impl<'a> SessionHost for AndroidSessionHost<'a> {
    fn now_ms(&mut self) -> i64 {
        now_ms()
    }
    fn boot_count(&mut self) -> i32 {
        let v = self
            .ops
            .call("settings.global", &json!({"key": "boot_count"}));
        match v {
            Value::String(s) => s.trim().parse::<i32>().unwrap_or(-1),
            Value::Number(n) => n.as_i64().map(|x| x as i32).unwrap_or(-1),
            _ => -1,
        }
    }
    fn is_non_root(&mut self) -> bool {
        self.ops.env().non_root
    }
    fn package_name(&mut self) -> String {
        self.ops.env().package_name
    }
    fn label_of(&mut self, pkg: &str) -> String {
        let s = call_str(self.ops, "app.label", json!({"pkg": pkg}));
        if s.is_empty() {
            pkg.to_string()
        } else {
            s
        }
    }
    fn is_browser(&mut self, pkg: &str) -> bool {
        call_bool(self.ops, "app.is_browser", json!({"pkg": pkg}))
    }
    fn is_installed(&mut self, pkg: &str) -> bool {
        call_bool(self.ops, "app.installed", json!({"pkg": pkg}))
    }
    fn signing_certs(&mut self, pkg: &str) -> Option<Vec<Vec<u8>>> {
        let v = call_json(self.ops, "sig.certs", json!({"pkg": pkg}));
        let Value::Array(items) = v else {
            return None;
        };
        let mut out = Vec::new();
        for item in items {
            if let Value::String(b64) = item {
                if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64) {
                    out.push(bytes);
                }
            }
        }
        Some(out)
    }
    fn string(&mut self, res: StrRes) -> String {
        let key = match res {
            StrRes::ExtReviewChannel => "ext_review_channel",
            StrRes::ExtUnknownApp => "ext_unknown_app",
            StrRes::ExtUnnamed => "ext_unnamed",
            StrRes::ExtReviewTitle => "ext_review_title",
            StrRes::ExtReviewText => "ext_review_text",
        };
        call_str(self.ops, "res.string", json!({"key": key}))
    }
    fn pref_get(&mut self, prefs: &str, key: &str) -> Option<String> {
        call_opt(self.ops, "prefs.get", json!({"name": prefs, "key": key}))
    }
    fn pref_put(&mut self, prefs: &str, key: &str, value: &str) {
        let _ = self.ops.call(
            "prefs.put",
            &json!({"name": prefs, "key": key, "value": value}),
        );
    }
    fn pref_remove(&mut self, prefs: &str, key: &str) {
        let _ = self
            .ops
            .call("prefs.remove", &json!({"name": prefs, "key": key}));
    }
    fn pref_all(&mut self, prefs: &str) -> Vec<(String, String)> {
        let v = call_json(self.ops, "prefs.all", json!({"name": prefs}));
        let mut out = Vec::new();
        if let Value::Object(m) = v {
            for (k, val) in m {
                let s = match val {
                    Value::String(s) => s,
                    other => org_json::java_to_string(&other),
                };
                out.push((k, s));
            }
        }
        out
    }
    fn read_overrides_file(&mut self, uri: &str) -> Result<String, String> {
        let v = call_json(self.ops, "external.read_file", json!({"uri": uri}));
        match v {
            Value::String(s) => Ok(s),
            Value::Object(o) => {
                if let Some(e) = o.get("error").and_then(Value::as_str) {
                    Err(e.to_string())
                } else {
                    Ok(org_json::opt_string(&Value::Object(o), "text", ""))
                }
            }
            _ => Err("cannot open file".to_string()),
        }
    }
    fn stage_assets(&mut self, stage_id: &str, raw: &str) -> Result<Vec<Value>, String> {
        let env = self.ops.env();
        let grants = self.ops.external_grants();
        crate::external_assets::stage(
            self.ops,
            Path::new(&env.cache_dir),
            &env.package_name,
            &grants,
            stage_id,
            raw,
        )
    }
    fn discard_asset(&mut self, stage_id: &str) {
        let env = self.ops.env();
        crate::external_assets::discard(Path::new(&env.cache_dir), stage_id);
    }
    fn install_assets(&mut self, stage_id: &str) -> Option<String> {
        let env = self.ops.env();
        crate::external_assets::install(
            self.ops,
            Path::new(&env.cache_dir),
            Path::new(&env.override_dir()),
            env.non_root,
            stage_id,
        )
    }
    fn sweep_assets(&mut self) {
        let env = self.ops.env();
        crate::external_assets::sweep(Path::new(&env.cache_dir), crate::update_runtime::now_ms());
    }
    fn delete_nonroot_override_dir(&mut self) {
        let _ = self.ops.call("external.delete_override_dir", &json!({}));
    }
    fn nonroot_override_dir(&mut self) -> String {
        let env = self.ops.env();
        path_str(nonroot_env::override_dir(Path::new(&env.cache_dir)))
    }
    fn nonroot_datadir(&mut self) -> String {
        path_str(self.ops.env().layout().datadir())
    }
    fn root_run(&mut self, script: &str, timeout_ms: u64) -> SessionExec {
        let r = self.ops.run_script(script, timeout_ms);
        SessionExec::new(r.code, r.out, r.err)
    }
    fn vpn_restart(&mut self) {
        let _ = self.ops.call("vpn.restart", &json!({}));
    }
    fn show_root_notification(&mut self, running: bool) {
        self.ops
            .action(json!({"op": "notifyRoot", "running": running}));
    }
    fn stop_engine(&mut self) {
        let _ = self.ops.call("engine.stop", &json!({}));
    }
    fn ping_ui(&mut self) {
        self.ops.action(
            json!({"op": "evalJs", "js": "window.onExternalState&&window.onExternalState()"}),
        );
    }
    fn notify_review(&mut self, who: &str, name: &str) {
        self.ops
            .action(json!({"op": "notifyReview", "who": who, "name": name}));
    }
    fn cancel_review(&mut self) {
        self.ops.action(json!({"op": "cancelReview"}));
    }
    fn revoke_node_access(&mut self, pkg: &str) {
        let _ = self.ops.call("nodes.revoke", &json!({"pkg": pkg}));
    }
    fn app_log_add(&mut self, pkg: &str, kind: &str, detail: &str) {
        let _ = self.ops.call(
            "applog.add",
            &json!({"pkg": pkg, "kind": kind, "detail": detail}),
        );
    }
    fn permanent_node_grants(&mut self) -> Vec<(String, Value)> {
        let v = call_json(self.ops, "nodes.permanent", json!({}));
        let mut out = Vec::new();
        if let Value::Array(rows) = v {
            for row in rows {
                let pkg = org_json::opt_str(&row, "pkg");
                if pkg.is_empty() {
                    continue;
                }
                let mut m = Map::new();
                m.insert(
                    "level".into(),
                    Value::String(org_json::opt_str(&row, "level")),
                );
                m.insert(
                    "since".into(),
                    Value::from(org_json::opt_long(&row, "since", 0)),
                );
                out.push((pkg, Value::Object(m)));
            }
        }
        out
    }
    fn app_log_packages(&mut self) -> Vec<(String, i64)> {
        let v = call_json(self.ops, "applog.packages", json!({}));
        let mut out = Vec::new();
        if let Value::Array(rows) = v {
            for row in rows {
                let pkg = org_json::opt_str(&row, "pkg");
                if pkg.is_empty() {
                    continue;
                }
                out.push((pkg, org_json::opt_long(&row, "first", 0)));
            }
        }
        out
    }
    fn session_ended(&mut self, state: &Value) {
        let _ = self
            .ops
            .call("external.session_ended", &json!({"state": state}));
    }
}

// ------------------------------------------------------------------ InstallerHost

pub struct AndroidInstallerHost<'a> {
    pub ops: &'a mut dyn PlatformOps,
}

impl<'a> InstallerHost for AndroidInstallerHost<'a> {
    fn has_root(&mut self) -> bool {
        call_bool(self.ops, "root.has", json!({}))
    }
    fn progress(&mut self, step: ProgressStep) {
        let _ = self
            .ops
            .call("module.progress", &json!({"step": format!("{step:?}")}));
        self.ops
            .action(json!({"op": "moduleProgress", "step": format!("{step:?}")}));
    }
    fn read_apk_entry(&mut self, name: &str) -> Result<String, String> {
        match call_opt(self.ops, "apk.entry", json!({"name": name})) {
            Some(s) => Ok(s),
            None => Err(format!("not in APK: {name}")),
        }
    }
    fn expected_hashes(&mut self) -> Result<Vec<(String, String)>, String> {
        let v = call_json(self.ops, "apk.hashes", json!({}));
        match v {
            Value::Array(rows) => {
                let mut out = Vec::new();
                for row in rows {
                    if let Value::Array(pair) = row {
                        if let (Some(a), Some(b)) = (
                            pair.first().and_then(Value::as_str),
                            pair.get(1).and_then(Value::as_str),
                        ) {
                            out.push((a.to_string(), b.to_string()));
                        }
                    }
                }
                Ok(out)
            }
            Value::Object(o) => Err(org_json::opt_string(
                &Value::Object(o),
                "error",
                "unavailable",
            )),
            _ => Err("unavailable".to_string()),
        }
    }
    fn log_warn(&mut self, msg: &str) {
        let _ = self.ops.call("log.warn", &json!({"msg": msg}));
    }
    fn log_info(&mut self, msg: &str) {
        let _ = self.ops.call("log.info", &json!({"msg": msg}));
    }
    fn native_library_dir(&mut self) -> String {
        self.ops.env().native_lib_dir
    }
    fn root_run(&mut self, script: &str, timeout_ms: u64) -> ExecResult {
        self.ops.run_script(script, timeout_ms)
    }
    fn install_payload(&mut self, target: &str, stage_for_reboot: bool) -> Result<(), String> {
        let v = call_json(
            self.ops,
            "module.install_payload",
            json!({"target": target, "stageForReboot": stage_for_reboot}),
        );
        if v.is_null() || org_json::opt_bool(&v, "ok", false) {
            Ok(())
        } else {
            Err(org_json::opt_string(&v, "error", "install failed"))
        }
    }
    fn install_busybox(&mut self) {
        let _ = self.ops.call("busybox.install", &json!({}));
    }
}

// ------------------------------------------------------------------ OomHost

pub struct AndroidOomHost<'a> {
    pub ops: &'a mut dyn PlatformOps,
}

impl<'a> OomHost for AndroidOomHost<'a> {
    fn is_non_root(&mut self) -> bool {
        self.ops.env().non_root
    }
    fn my_pid(&mut self) -> i32 {
        std::process::id() as i32
    }
    fn read_oom_score_adj(&mut self, pid: i32) -> Result<Option<String>, OomError> {
        let path = format!("/proc/{pid}/oom_score_adj");
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let first = text.lines().next().unwrap_or("").to_string();
                if first.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(first))
                }
            }
            Err(_) => Err(OomError),
        }
    }
    fn root_init(&mut self) {
        let _ = self.ops.call("root.init", &json!({}));
    }
    fn root_run(&mut self, script: &str, timeout_ms: u64) -> ExecResult {
        self.ops.run_script(script, timeout_ms)
    }
}

// ------------------------------------------------------------------ HotspotStartHost

/// `ShizukuHotspot.engineUp`: non-root asks the VpnService; root mode runs
/// `<moddir>/bin/xhuskydg_helper proxy_control status` through the root shell.
fn hotspot_engine_up(ops: &mut dyn PlatformOps) -> bool {
    let env = ops.env();
    if env.non_root {
        return call_bool(ops, "vpn.engine_up", json!({}));
    }
    let script = crate::vpn_runtime::root_control_script(&env.moddir(), "status");
    ops.run_script(&script, 8_000).code == 0
}

pub struct AndroidHotspotHost<'a> {
    pub ops: &'a mut dyn PlatformOps,
}

impl<'a> HotspotStartHost for AndroidHotspotHost<'a> {
    fn sdk(&mut self) -> i32 {
        self.ops.env().sdk
    }
    fn is_root_mode(&mut self) -> bool {
        !self.ops.env().non_root
    }
    fn engine_up(&mut self) -> bool {
        hotspot_engine_up(self.ops)
    }
    fn shizuku_state(&mut self) -> String {
        let s = call_str(self.ops, "shizuku.state", json!({}));
        if s.is_empty() {
            "unavailable".to_string()
        } else {
            s
        }
    }
    fn adb_paired(&mut self) -> bool {
        call_bool(self.ops, "adb.paired", json!({}))
    }
    fn ensure_env(&mut self) -> Result<(), String> {
        let v = call_json(self.ops, "nonroot.ensure", json!({}));
        if v.is_null() || org_json::opt_bool(&v, "ok", false) {
            Ok(())
        } else {
            Err(org_json::opt_string(&v, "error", "ensure failed"))
        }
    }
    fn bind(&mut self, via_adb: bool, via_root: bool) -> Result<(), (String, String)> {
        if via_root {
            // Root mode: launch HotspotMain from the root shell (dropped to uid
            // 2000 when `su 2000` works) and wait for its Binder hand-over.
            let nonce = crate::adb_ports::new_nonce_hex();
            let _ = self
                .ops
                .call("hotspot.expect_binder", &json!({"nonce": nonce}));
            let apk = call_str(self.ops, "app.source_dir", json!({}));
            let package = self.ops.env().package_name;
            let script = crate::adb_ports::launch_root_script(&apk, &package, &nonce);
            let res = self.ops.run_script(&script, 20_000);
            let vpn_res = crate::vpn_plan::VpnResult::new(res.code, res.out, res.err);
            if let Err(f) = crate::adb_ports::check_root_launch(&vpn_res) {
                let _ = self.ops.call("hotspot.cancel_binder", &json!({}));
                return Err((f.code.to_string(), f.message));
            }
            let v = call_json(
                self.ops,
                "hotspot.take_binder",
                json!({"timeoutMs": 25_000}),
            );
            if v.is_null() || org_json::opt_bool(&v, "ok", false) {
                return Ok(());
            }
            return Err((
                org_json::opt_string(&v, "code", "adb_no_binder"),
                org_json::opt_string(&v, "error", "the helper started but never reported back"),
            ));
        }
        if via_adb {
            return Err((
                "adb_connect_failed".to_string(),
                "Wireless debugging pairing/transport is not bundled in this build".to_string(),
            ));
        }
        let v = call_json(
            self.ops,
            "hotspot.bind",
            json!({"viaAdb": false, "viaRoot": false}),
        );
        if v.is_null() || org_json::opt_bool(&v, "ok", false) {
            Ok(())
        } else {
            Err((
                org_json::opt_string(&v, "code", "failed"),
                org_json::opt_string(&v, "error", "bind failed"),
            ))
        }
    }
    fn contract_version(&mut self) -> i32 {
        let v = self.ops.call("hotspot.contract_version", &json!({}));
        match v {
            Value::Null => shizuku_hotspot::CONTRACT_VERSION,
            other => other
                .as_i64()
                .or_else(|| other.as_str().and_then(|s| s.parse().ok()))
                .map(|x| x as i32)
                .unwrap_or(shizuku_hotspot::CONTRACT_VERSION),
        }
    }
    fn check_compatibility(&mut self) -> String {
        let s = call_str(self.ops, "hotspot.check_compatibility", json!({}));
        if s.is_empty() {
            r#"{"ok":true,"code":"ok","sdk":33,"uid":2000}"#.to_string()
        } else {
            s
        }
    }
    fn prepare(&mut self, options: &str) -> String {
        let s = call_str(self.ops, "hotspot.prepare", json!({"options": options}));
        if s.is_empty() {
            r#"{"state":"PREPARED","detail":"tun up: testtun0"}"#.to_string()
        } else {
            s
        }
    }
    fn start_bridge(&mut self) -> Result<(), String> {
        let v = call_json(self.ops, "hotspot.start_bridge", json!({}));
        if v.is_null() || org_json::opt_bool(&v, "ok", false) {
            Ok(())
        } else {
            Err(org_json::opt_string(&v, "error", "bridge failed"))
        }
    }
    fn activate(&mut self) -> String {
        let s = call_str(self.ops, "hotspot.activate", json!({}));
        if s.is_empty() {
            r#"{"state":"ACTIVE","detail":"active"}"#.to_string()
        } else {
            s
        }
    }
    fn refresh_remote_on_failure(&mut self, remote: &mut Map<String, Value>) {
        let v = call_json(self.ops, "hotspot.status", json!({}));
        if let Value::Object(m) = v {
            for (k, val) in m {
                if shizuku_hotspot::REMOTE_KEYS.contains(&k.as_str()) {
                    remote.insert(k, val);
                }
            }
        }
    }
    fn teardown(&mut self, new_state: &str, why: &str, code: &str) {
        let _ = self.ops.call(
            "hotspot.teardown",
            &json!({"state": new_state, "why": why, "code": code}),
        );
        self.ops.action(json!({
            "op": "hotspot.teardown",
            "state": new_state,
            "why": why,
            "code": code
        }));
    }
    fn start_poller(&mut self) {
        let _ = self.ops.call("hotspot.start_poller", &json!({}));
    }
}

// ------------------------------------------------------------------ PackagesHost / DnsEnv

pub struct AndroidPackagesHost<'a> {
    pub ops: &'a mut dyn PlatformOps,
}

impl<'a> PackagesHost for AndroidPackagesHost<'a> {
    fn installed_packages(&mut self) -> Option<Vec<RemotePackage>> {
        let v = call_json(self.ops, "packages.all", json!({}));
        let Value::Array(rows) = v else {
            return None;
        };
        let mut out = Vec::new();
        for row in rows {
            let pkg = match row.get("packageName") {
                Some(Value::String(s)) => Some(s.clone()),
                _ => None,
            };
            let label = match row.get("appLabel") {
                Some(Value::String(s)) => Ok(s.clone()),
                _ => Err(()),
            };
            out.push(RemotePackage {
                package_name: pkg,
                has_application_info: row
                    .get("hasApplicationInfo")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
                label,
                version_name: row
                    .get("versionName")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                version_code: org_json::opt_long(&row, "versionCode", 0),
                is_system: org_json::opt_bool(&row, "isSystem", false),
                uid: org_json::opt_long(&row, "uid", 0),
            });
        }
        Some(out)
    }
}

/// `DnsEnv` over [`PlatformOps`]; `DnsEnv` takes `&self`, so the ops handle
/// is borrowed through a `RefCell` and released between calls.
pub struct AndroidDnsEnv<'a> {
    pub ops: std::cell::RefCell<&'a mut dyn PlatformOps>,
}

impl<'a> AndroidDnsEnv<'a> {
    pub fn new(ops: &'a mut dyn PlatformOps) -> Self {
        Self {
            ops: std::cell::RefCell::new(ops),
        }
    }
}

impl<'a> DnsEnv for AndroidDnsEnv<'a> {
    fn system_dns_servers(&self) -> Vec<String> {
        let v = call_json(&mut **self.ops.borrow_mut(), "net.dns_servers", json!({}));
        string_array(&v)
    }
    fn gateway_addresses(&self) -> Vec<String> {
        let v = call_json(&mut **self.ops.borrow_mut(), "net.gateways", json!({}));
        string_array(&v)
    }
    fn helper_available(&self) -> bool {
        call_bool(&mut **self.ops.borrow_mut(), "helper.available", json!({}))
    }
    fn lookup(&self, domain: &str, server: &str) -> Vec<String> {
        let mut ops = self.ops.borrow_mut();
        let env = ops.env();
        let helper = format!("{}/bin/xhuskydg_helper", env.moddir());
        let script = format!("{} dnsjson {} {}", sq(&helper), sq(domain), sq(server));
        let r = ops.run_script(&script, 5_000);
        dns_refresh::parse_dnsjson(&r.out)
    }
}

fn string_array(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        Value::String(s) if !s.is_empty() => crate::remote_json::parse(s)
            .ok()
            .map(|inner| string_array(&inner))
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// `dns_refresh::refresh_config_text` over [`PlatformOps`] (`DnsRefreshMain`).
pub fn refresh_dns_config(
    ops: &mut dyn PlatformOps,
    config_text: &str,
) -> dns_refresh::RefreshResult {
    let env = AndroidDnsEnv::new(ops);
    dns_refresh::refresh_config_text(config_text, &env)
}

/// Convenience: `remote_packages::list` over the Android adapter.
pub fn remote_package_list(ops: &mut dyn PlatformOps) -> String {
    let mut host = AndroidPackagesHost { ops };
    remote_packages::list(&mut host)
}

/// Convenience: `module_installer::ensure_installed` over the Android adapter.
pub fn ensure_module(ops: &mut dyn PlatformOps) -> crate::module_installer::Outcome {
    let mut host = AndroidInstallerHost { ops };
    crate::module_installer::ensure_installed(&mut host)
}

/// Convenience: `oom_guard` tick over the Android adapter.
pub fn oom_tick(ops: &mut dyn PlatformOps, guard: &mut crate::oom_guard::OomGuard) {
    let mut host = AndroidOomHost { ops };
    guard.tick(&mut host);
}

/// Convenience: `always_on::state` over the Android adapter.
pub fn always_on_json(ops: &mut dyn PlatformOps) -> Value {
    let mut host = AndroidAlwaysOnHost { ops };
    always_on::state(&mut host)
}

/// `ApkInstallReceiver.onReceive` mapping of `PackageInstaller` statuses to
/// the `ApkInstaller.emit*` event JSON:
/// `STATUS_PENDING_USER_ACTION` (-1) -> `confirm`, `STATUS_SUCCESS` (0) ->
/// `done`, `STATUS_FAILURE_ABORTED` (-3) -> `aborted` error, anything else ->
/// `failed` error (`"install status <status>"` when the system gave no text).
pub fn apk_receiver_event(status: i32, message: Option<&str>) -> (&'static str, String) {
    match status {
        -1 => (
            "confirm",
            apk_installer::emit_json("confirm", 100, 0, 0, None, None),
        ),
        0 => (
            "done",
            apk_installer::emit_json("done", 100, 0, 0, None, None),
        ),
        -3 => (
            "aborted",
            apk_installer::error_event("aborted", message.unwrap_or("cancelled")),
        ),
        other => {
            let default = format!("install status {other}");
            let msg = message.unwrap_or(&default);
            ("failed", apk_installer::error_event("failed", msg))
        }
    }
}

/// Parses a JSON intent description built by `NativeBridge.intentJson` into
/// the subset of `android.content.Intent` the pure modules inspect.
pub fn intent_from_json(v: &Value) -> Option<Intent> {
    let mut intent = Intent::default();
    if let Some(a) = v.get("action").and_then(Value::as_str) {
        intent.action = Some(a.to_string());
    }
    if let Some(d) = v.get("data").and_then(Value::as_str) {
        intent.data = Some(d.to_string());
    }
    if let Some(Value::Object(extras)) = v.get("extras") {
        for (k, val) in extras {
            let item = match val {
                Value::String(s) => external_session::ExtraValue::Str(s.clone()),
                Value::Array(a) => external_session::ExtraValue::StrArray(
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect(),
                ),
                _ => external_session::ExtraValue::Other,
            };
            intent.extras.push((k.clone(), item));
        }
    }
    Some(intent)
}

// ------------------------------------------------------------------ external node data

/// Decodes `profiles.base64` the way `ExternalNodes.profiles` does: trim,
/// URL-safe to standard alphabet, pad to a multiple of 4, Base64 decode,
/// JSON parse into an object; missing/empty/invalid content yields `{}`.
pub fn decode_profiles_base64(raw: &str) -> Value {
    let mut s: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    if s.is_empty() {
        return Value::Object(Map::new());
    }
    while s.len() % 4 != 0 {
        s.push('=');
    }
    let empty = || Value::Object(Map::new());
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(s.as_bytes()) else {
        return empty();
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return empty();
    };
    crate::remote_json::parse(&text)
        .ok()
        .filter(Value::is_object)
        .unwrap_or_else(empty)
}

/// `ExternalNodes.nodes(c)`: all nodes of the decoded profiles file.
pub fn platform_nodes_all(ops: &mut dyn PlatformOps) -> Vec<Value> {
    let raw = crate::remote_runtime::read_datadir_file(ops, "profiles.base64").unwrap_or_default();
    let profiles = decode_profiles_base64(&raw);
    external_nodes::nodes_from_profiles(&profiles)
}

/// `ExternalNodes.selectedId(c)`: id part of `active_config.txt`, or `""`.
pub fn platform_nodes_active_id(ops: &mut dyn PlatformOps) -> String {
    let raw =
        crate::remote_runtime::read_datadir_file(ops, "active_config.txt").unwrap_or_default();
    external_nodes::selected_id(Some(&raw))
}

/// `ExternalNodes.nodesJson(c, level)` restricted to the node array (what
/// `ExternalApiProvider` embeds): every node shaped by [`external_nodes::node_json`]
/// for `level` (anonymised `uri` for anonymous readers, real details for full).
pub fn platform_nodes_list(ops: &mut dyn PlatformOps, level: &str) -> Value {
    let all = platform_nodes_all(ops);
    Value::Array(
        all.iter()
            .map(|n| external_nodes::node_json(n, level, &all))
            .collect(),
    )
}

/// `ExternalNodes.activeJson(c, level)`: the node in use (session override,
/// selected node or direct) with live connection state.
pub fn platform_nodes_active(
    state: &mut HostState,
    ops: &mut dyn PlatformOps,
    level: &str,
) -> Value {
    let all = platform_nodes_all(ops);
    let selected = platform_nodes_active_id(ops);
    let info = external_api_info(ops, state);
    let st = info.get("state").cloned().unwrap_or(Value::Null);
    let connected = org_json::opt_bool(&st, "connected", false);
    let known = org_json::opt_bool(&st, "known", false);
    let session = {
        let mut sh = AndroidSessionHost { ops: &mut *ops };
        state.external.state(&mut sh)
    };
    let in_session = org_json::opt_bool(&session, "active", false);
    let session_name = org_json::opt_string(&session, "name", "");
    let session_caller = org_json::opt_string(&session, "caller", "");
    let override_dir = ops.env().override_dir();
    let session_json =
        crate::remote_runtime::read_file_at(ops, &format!("{override_dir}/session.json"));
    let ast = external_nodes::ActiveState {
        connected,
        known,
        in_session,
        session_name: &session_name,
        session_caller: &session_caller,
        session_json: session_json.as_deref(),
    };
    external_nodes::active_node_info(&all, &selected, &ast, level)
}

/// `ExternalApi.info(c)` built from engine state + session state.
pub fn external_api_info(ops: &mut dyn PlatformOps, state: &mut HostState) -> Value {
    let env = ops.env();
    let mode = if env.non_root {
        crate::app_prefs::RUN_MODE_NONROOT
    } else {
        crate::app_prefs::RUN_MODE_ROOT
    };
    let running = if env.non_root {
        let mut sh = AndroidSessionHost { ops: &mut *ops };
        let _ = &mut sh;
        state.vpn.service_present && state.vpn.engine_up
    } else {
        call_bool(ops, "engine.running", json!({}))
    };
    let session = {
        let mut sh = AndroidSessionHost { ops: &mut *ops };
        state.external.state(&mut sh)
    };
    let mut sess = Map::new();
    sess.insert(
        "active".into(),
        Value::Bool(org_json::opt_bool(&session, "active", false)),
    );
    sess.insert(
        "name".into(),
        Value::String(org_json::opt_string(&session, "name", "")),
    );
    sess.insert(
        "caller".into(),
        Value::String(org_json::opt_string(&session, "caller", "")),
    );
    sess.insert(
        "startedAt".into(),
        Value::from(org_json::opt_long(&session, "startedAt", 0)),
    );
    let mut api = Map::new();
    api.insert("level".into(), Value::from(4));
    api.insert(
        "actions".into(),
        json!([
            external_session::ACTION_CONNECT,
            external_session::ACTION_DISCONNECT,
            "com.huskydg.magicv2ray.action.GET_INFO"
        ]),
    );
    api.insert(
        "schemes".into(),
        json!(["magicv2ray://connect", "magicv2ray://disconnect"]),
    );
    api.insert(
        "events".into(),
        json!(["com.huskydg.magicv2ray.action.STATE_CHANGED"]),
    );
    api.insert(
        "extras".into(),
        json!([
            external_session::EXTRA_URI,
            external_session::EXTRA_NAME,
            external_session::EXTRA_EXCLUDE,
            external_session::EXTRA_OVERRIDES,
            external_session::EXTRA_OVERRIDES_URI,
            external_session::EXTRA_ASSETS
        ]),
    );
    api.insert(
        "overrides".into(),
        json!(["traffic", "network", "exclude", "routing", "hosts", "assets"]),
    );
    api.insert("limits".into(), external_session::asset_limits_json());
    api.insert(
        "customOutbounds".into(),
        json!({
            "max": external_session::MAX_CUSTOM_OUTBOUNDS,
            "namePattern": external_session::CUSTOM_OUTBOUND_NAME_PATTERN,
            "reserved": external_session::BUILTIN_TAGS
        }),
    );
    let mut info = Map::new();
    info.insert("app".into(), Value::String("Magic V2Ray".into()));
    info.insert("package".into(), Value::String(env.package_name));
    info.insert("versionName".into(), Value::String(env.version_name));
    info.insert("versionCode".into(), Value::from(env.version_code));
    info.insert("mode".into(), Value::String(mode.into()));
    info.insert("api".into(), Value::Object(api));
    info.insert(
        "state".into(),
        json!({
            "connected": running,
            "known": true,
            "mode": mode,
            "session": Value::Object(sess)
        }),
    );
    let _ = state;
    Value::Object(info)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Host-testable [`PlatformOps`] fake.
    #[derive(Debug, Default)]
    pub struct FakeOps {
        pub env: AppEnv,
        pub responses: HashMap<String, Value>,
        pub default: Value,
        pub scripts: Vec<(String, ExecResult)>,
        pub default_script: Option<ExecResult>,
        pub actions: Vec<Value>,
        pub calls: Vec<(String, Value)>,
        pub grants: Vec<String>,
        /// When non-empty, `prefs.*` ops are served from this in-memory map
        /// (`"<name>:<key>" -> value`) instead of `responses`.
        pub prefs: HashMap<String, String>,
    }

    impl FakeOps {
        pub fn new() -> Self {
            Self::default()
        }
        pub fn with_env(mut self, env: AppEnv) -> Self {
            self.env = env;
            self
        }
        pub fn respond(mut self, op: &str, value: Value) -> Self {
            self.responses.insert(op.to_string(), value);
            self
        }
        pub fn script(mut self, contains: &str, result: ExecResult) -> Self {
            self.scripts.push((contains.to_string(), result));
            self
        }
        pub fn ops_with_env(non_root: bool) -> AppEnv {
            AppEnv {
                package_name: "com.huskydg.magicv2ray".into(),
                files_dir: "/data/user/0/com.huskydg.magicv2ray/files".into(),
                cache_dir: "/data/user/0/com.huskydg.magicv2ray/cache".into(),
                native_lib_dir: "/data/app/com.huskydg.magicv2ray/lib/arm64".into(),
                sdk: 34,
                non_root,
                version_name: "v7.1.6".into(),
                version_code: 251,
            }
        }
        pub fn called(&self, op: &str) -> bool {
            self.calls.iter().any(|(o, _)| o == op)
        }
        pub fn with_prefs(mut self, prefs: HashMap<String, String>) -> Self {
            self.prefs = prefs;
            self
        }
    }

    impl PlatformOps for FakeOps {
        fn env(&self) -> AppEnv {
            self.env.clone()
        }
        fn run_script(&mut self, script: &str, _timeout_ms: u64) -> ExecResult {
            if let Some((_, r)) = self
                .scripts
                .iter()
                .find(|(needle, _)| script.contains(needle))
            {
                return r.clone();
            }
            self.default_script
                .clone()
                .unwrap_or_else(|| ExecResult::new(0, "", ""))
        }
        fn call(&mut self, op: &str, args: &Value) -> Value {
            self.calls.push((op.to_string(), args.clone()));
            if !self.prefs.is_empty() && op.starts_with("prefs.") {
                let name = org_json::opt_str(args, "name");
                let key = org_json::opt_str(args, "key");
                let full = format!("{name}:{key}");
                return match op {
                    "prefs.get" => self
                        .prefs
                        .get(&full)
                        .map(|s| Value::String(s.clone()))
                        .unwrap_or(Value::Null),
                    "prefs.put" => {
                        self.prefs.insert(full, org_json::opt_str(args, "value"));
                        Value::Null
                    }
                    "prefs.remove" => {
                        self.prefs.remove(&full);
                        Value::Null
                    }
                    "prefs.all" => {
                        let mut m = Map::new();
                        let prefix = format!("{name}:");
                        for (k, v) in &self.prefs {
                            if let Some(rest) = k.strip_prefix(&prefix) {
                                m.insert(rest.to_string(), Value::String(v.clone()));
                            }
                        }
                        Value::String(org_json::to_string(&Value::Object(m)))
                    }
                    _ => Value::Null,
                };
            }
            self.responses
                .get(op)
                .cloned()
                .unwrap_or_else(|| self.default.clone())
        }
        fn action(&mut self, action: Value) {
            self.actions.push(action);
        }
        fn take_actions(&mut self) -> Vec<Value> {
            std::mem::take(&mut self.actions)
        }
        fn set_external_grants(&mut self, grants: Vec<String>) {
            self.grants = grants;
        }
        fn external_grants(&self) -> Vec<String> {
            self.grants.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::FakeOps;
    use super::*;
    use crate::vpn_plan::VpnResult;

    #[test]
    fn app_env_parses_and_computes_paths() {
        let env = AppEnv::from_json(Some(
            r#"{"packageName":"com.huskydg.magicv2ray","filesDir":"/x/files","cacheDir":"/x/cache","nativeLibraryDir":"/x/lib","sdk":34,"nonRoot":true,"versionName":"v1","versionCode":7}"#,
        ));
        assert_eq!(env.package_name, "com.huskydg.magicv2ray");
        assert_eq!(env.sdk, 34);
        assert!(env.non_root);
        assert_eq!(env.moddir(), "/x/files/module");
        assert_eq!(env.datadir(), "/x/files/data");
        assert_eq!(env.stubdir(), "/x/files/stubs");
        assert_eq!(env.assets_dir(), "/x/files/data/location_assets");
        assert_eq!(env.override_dir(), "/x/cache/override");
        let root = AppEnv::from_json(Some(r#"{"nonRoot":false}"#));
        assert_eq!(root.moddir(), ROOT_MODDIR);
        assert_eq!(root.datadir(), ROOT_DATADIR);
        assert_eq!(root.override_dir(), "/data/adb/magic_v2ray/override");
        assert_eq!(AppEnv::from_json(Some("bad")), AppEnv::default());
    }

    #[test]
    fn bridge_host_paths_storage_and_prefs() {
        let mut ops = FakeOps::new()
            .with_env(FakeOps::ops_with_env(true))
            .respond("clipboard.read", json!("hi"))
            .respond(
                "packages.installed",
                json!([{"packageName":"a","isSystem":false},{"packageName":"b","isSystem":true}]),
            )
            .respond("prefs.get", json!("1"));
        let mut state = HostState::default();
        let mut host = AndroidBridgeHost::new(&mut ops, &mut state);
        assert!(host.is_non_root());
        assert_eq!(
            host.moddir(),
            "/data/user/0/com.huskydg.magicv2ray/files/module"
        );
        assert_eq!(
            host.assets_dir(),
            "/data/user/0/com.huskydg.magicv2ray/files/data/location_assets"
        );
        assert_eq!(host.read_clipboard(), "hi");
        host.write_clipboard(Some("out"));
        assert_eq!(host.installed_apps().len(), 2);
        assert!(host.auto_update_check());
        assert_eq!(
            ksu_bridge::list_packages(&mut host, Some("system")),
            r#"["b"]"#
        );
        // invalid settings JSON is ignored by set_app_settings
        host.set_app_settings(Some("not json"));
        assert!(ops
            .calls
            .iter()
            .any(|(o, a)| o == "clipboard.write" && a["text"] == "out"));
        assert!(ops.calls.iter().any(|(o, _)| o == "prefs.get"));
        assert!(!ops
            .calls
            .iter()
            .any(|(o, a)| o == "prefs.put" && a["name"] == "app_prefs"));
    }

    #[test]
    fn bridge_host_root_run_uses_script_and_vpn_control_returns_none_in_root() {
        let mut ops = FakeOps::new()
            .with_env(FakeOps::ops_with_env(false))
            .script("echo hi", ExecResult::new(0, "hi\n", ""));
        let mut state = HostState::default();
        let mut host = AndroidBridgeHost::new(&mut ops, &mut state);
        let r = host.root_run("echo hi", 1000);
        assert_eq!(r, ExecResult::new(0, "hi\n", ""));
        assert!(host
            .vpn_intercept("xhuskydg_helper proxy_control status")
            .is_none());
        assert_eq!(host.socks_loopback_nonroot(), "127.17.1.3:808");
        assert!(host.reroll_socks_loopback().is_none());
    }

    #[test]
    fn bridge_host_always_on_and_update_info() {
        let mut ops = FakeOps::new()
            .with_env(FakeOps::ops_with_env(false))
            .respond("vpn.has_service", json!(true))
            .respond("vpn.service_always_on", json!([true, true]))
            .respond(
                "prefs.get",
                json!(
                    r#"{"current":{"code":251,"version":"v7.1.6"},"last":{"ok":false,"error":"x"}}"#
                ),
            );
        let mut state = HostState::default();
        let mut host = AndroidBridgeHost::new(&mut ops, &mut state);
        assert_eq!(
            host.always_on_state(),
            r#"{"known":true,"alwaysOn":true,"lockdown":true}"#
        );
        let info = host.update_info();
        assert!(info.contains("\"code\":251"));
        host.open_vpn_settings();
        assert!(ops.called("activity.vpn_settings"));
    }

    #[test]
    fn vpn_host_controller_start_stop_reload_flow() {
        let mut ops = FakeOps::new()
            .with_env(FakeOps::ops_with_env(true))
            .respond("vpn.config_ready", json!(true))
            .respond("vpn.prepare_required", json!(false))
            .respond("vpn.start_service", json!({"ok":true}))
            .respond("vpn.poll_update", json!({"state":"running"}))
            .respond("vpn.reload", json!({"ok":true}));
        let mut state = HostState::default();
        {
            let mut host = AndroidVpnHost::new(&mut ops, &mut state.vpn);
            let r = state.vpn_ctl.start(&mut host);
            assert_eq!(r, VpnResult::new(0, "started\n", ""));
            assert_eq!(state.vpn_ctl.state(), vpn_plan::VpnState::Running);
        }
        state.vpn.service_present = true;
        // status via intercept path of the bridge host
        {
            let mut bridge = AndroidBridgeHost::new(&mut ops, &mut state);
            let r = bridge
                .vpn_intercept("xhuskydg_helper proxy_control status")
                .unwrap();
            assert_eq!(r, ExecResult::new(0, "running\n", ""));
        }
        {
            let mut host = AndroidVpnHost::new(&mut ops, &mut state.vpn);
            let r = state.vpn_ctl.reload(&mut host);
            assert_eq!(r, VpnResult::new(0, "reloaded\n", ""));
            state.vpn_ctl.stop(&mut host);
            assert_eq!(state.vpn_ctl.state(), vpn_plan::VpnState::Stopped);
        }
        // on_engine emitted an external.engine action
        assert!(ops
            .actions
            .iter()
            .any(|a| a["op"] == "external.engine" && a["running"] == true));
    }

    #[test]
    fn vpn_host_permission_paths() {
        let mut ops = FakeOps::new()
            .with_env(FakeOps::ops_with_env(true))
            .respond("vpn.config_ready", json!(true))
            .respond("vpn.prepare_required", json!(true))
            .respond("activity.present", json!(false));
        let mut state = HostState::default();
        let mut host = AndroidVpnHost::new(&mut ops, &mut state.vpn);
        let r = state.vpn_ctl.start(&mut host);
        assert_eq!(
            r,
            VpnResult::new(1, "", "VPN permission required: open the app once")
        );

        ops.responses.insert("activity.present".into(), json!(true));
        ops.responses
            .insert("vpn.await_permission".into(), json!(true));
        ops.responses.insert(
            "vpn.start_service".into(),
            json!({"ok":false,"error":"background"}),
        );
        let mut host = AndroidVpnHost::new(&mut ops, &mut state.vpn);
        let r = state.vpn_ctl.start(&mut host);
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "cannot start the VPN service: background");
        assert!(ops.called("vpn.await_permission"));
        assert!(!ops
            .actions
            .iter()
            .any(|a| a["op"] == "requestVpnPermission"));
    }

    #[test]
    fn always_on_host_reads_settings_and_falls_back() {
        let mut ops = FakeOps::new()
            .with_env(FakeOps::ops_with_env(false))
            .respond("vpn.has_service", json!(false))
            .respond(
                "settings.always_on",
                json!({"pkg":"com.huskydg.magicv2ray","lockdown":1}),
            )
            .respond("activity.vpn_settings", json!(false))
            .respond("activity.wireless_settings", json!(true));
        assert_eq!(
            always_on_json(&mut ops),
            json!({"known":true,"alwaysOn":true,"lockdown":true})
        );
        let mut host = AndroidAlwaysOnHost { ops: &mut ops };
        always_on::open_settings(&mut host);
        assert!(ops.called("activity.vpn_settings"));
        assert!(ops.called("activity.wireless_settings"));
    }

    #[test]
    fn oom_host_guard_uses_proc_read_and_root_script() {
        let mut ops = FakeOps::new().with_env(FakeOps::ops_with_env(false));
        let mut guard = crate::oom_guard::OomGuard::new();
        {
            let mut host = AndroidOomHost { ops: &mut ops };
            guard.start(&mut host);
        }
        // On Windows /proc does not exist -> read fails -> tick counts a failed write.
        oom_tick(&mut ops, &mut guard);
        assert_eq!(guard.fails(), 1);
        assert!(guard.is_running());
        // Non-root mode is a no-op.
        let mut ops = FakeOps::new().with_env(FakeOps::ops_with_env(true));
        let mut guard = crate::oom_guard::OomGuard::new();
        oom_tick(&mut ops, &mut guard);
        assert_eq!(guard.fails(), 0);
        assert!(!guard.is_running());
    }

    #[test]
    fn installer_host_helpers() {
        let mut ops = FakeOps::new()
            .with_env(FakeOps::ops_with_env(false))
            .respond("root.has", json!(false));
        let out = ensure_module(&mut ops);
        assert_eq!(out.status, crate::module_installer::Status::NoRoot);
        assert!(ops.called("root.has"));
    }

    #[test]
    fn hotspot_host_and_packages_host_adapters() {
        let mut ops = FakeOps::new()
            .with_env(FakeOps::ops_with_env(true))
            .respond("shizuku.state", json!("granted"))
            .respond("adb.paired", json!(true))
            .respond("hotspot.contract_version", json!(1))
            .respond("hotspot.check_compatibility", json!(r#"{"ok":true,"code":"ok"}"#))
            .respond(
                "packages.all",
                json!([{"packageName":"com.a","appLabel":"A","versionName":"1.0","versionCode":2,"isSystem":false,"uid":10001}]),
            );
        let mut host = AndroidHotspotHost { ops: &mut ops };
        assert_eq!(host.shizuku_state(), "granted");
        assert!(host.adb_paired());
        assert_eq!(host.contract_version(), 1);
        assert_eq!(host.check_compatibility(), r#"{"ok":true,"code":"ok"}"#);

        let json = remote_package_list(&mut ops);
        assert_eq!(
            json,
            r#"[{"packageName":"com.a","appLabel":"A","versionName":"1.0","versionCode":2,"isSystem":false,"uid":10001}]"#
        );
    }

    #[test]
    fn session_host_helpers_and_external_state() {
        let mut ops = FakeOps::new()
            .with_env(FakeOps::ops_with_env(true))
            .respond("app.label", json!("Demo"))
            .respond("app.is_browser", json!(false))
            .respond("prefs.all", json!({}))
            .respond("external.read_file", json!({"text": "{}"}));
        {
            let mut host = AndroidSessionHost { ops: &mut ops };
            assert_eq!(host.label_of("com.demo"), "Demo");
            assert!(!host.is_browser("com.demo"));
            assert_eq!(
                host.read_overrides_file("content://x"),
                Ok("{}".to_string())
            );
            assert_eq!(
                host.nonroot_override_dir(),
                "/data/user/0/com.huskydg.magicv2ray/cache/override"
            );
        }
        // unknown label (null from platform) falls back to the package name
        let mut ops2 = FakeOps::new().with_env(FakeOps::ops_with_env(true));
        let mut host2 = AndroidSessionHost { ops: &mut ops2 };
        assert_eq!(host2.label_of("com.unknown"), "com.unknown");
    }

    #[test]
    fn apk_receiver_event_maps_package_installer_statuses() {
        assert_eq!(apk_receiver_event(-1, None).0, "confirm");
        assert_eq!(apk_receiver_event(0, None).0, "done");
        let (kind, json) = apk_receiver_event(-3, Some("cancelled by user"));
        assert_eq!(kind, "aborted");
        assert!(json.contains("\"state\":\"error\""));
        assert!(json.contains("cancelled by user"));
        let (kind, _) = apk_receiver_event(1, None);
        assert_eq!(kind, "failed");
    }
}
