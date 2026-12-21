//! Android runtime glue for the remote WebUI (U13 remainder):
//!
//! * [`AndroidRemoteEngine`] â€” `RemoteWebService.AppEngine` / the root
//!   `RemoteRootEngine` wired to a [`RemotePlatform`] (the JNI bridge in the
//!   app process) or to real processes in root mode.
//! * [`ApkAssets`] â€” `RemoteWebServer.ApkAssets`: serves the WebUI files out
//!   of `assets/webroot/...` inside the APK (`ZipArchive`).
//! * [`start_server`] / [`RemoteServerHandle`] â€” binds and runs the real
//!   [`RemoteWebServer`] (`remote_http` + `remote_api`) on a background thread
//!   with its own Tokio runtime and stops it again (wakes the accept loops).
//! * [`run_root_main`] â€” `RemoteWebMain.main`: root mode `app_process` entry
//!   point (exit codes 0 = config changed, 2 = usage, 3 = off/no credentials,
//!   4 = cannot listen), polling the config file like the Java class.

use crate::android_host::{AppEnv, PlatformOps};
use crate::http_client;
use crate::org_json;
use crate::remote_api::RemoteApi;
use crate::remote_auth::RemoteAuth;
use crate::remote_config::RemoteConfig;
use crate::remote_engine::{
    default_geo_finalize, EngineResult, RemoteEngine, RemoteProbes, RemoteRootEngine, PROBE_TTL_MS,
};
use crate::remote_http::{AssetSource, LogFn, RemoteWebServer};
use serde_json::{json, Value};
use std::io::Read;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, SystemTime};

/// Platform primitive calls available to the remote server thread. On Android
/// this is backed by the JNI `NativeBridge.platform` callback (fresh
/// `JniOps` per call, HTTP ops executed in Rust); host tests use a fake.
pub trait RemotePlatform: Send + Sync {
    fn env(&self) -> AppEnv;
    fn call(&self, op: &str, args: &Value) -> Value;
}

fn platform_bool(platform: &dyn RemotePlatform, op: &str, args: Value) -> bool {
    match platform.call(op, &args) {
        Value::Bool(b) => b,
        Value::String(s) => s == "true",
        Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
        _ => false,
    }
}

fn platform_opt_str(platform: &dyn RemotePlatform, op: &str, args: Value) -> Option<String> {
    match platform.call(op, &args) {
        Value::Null => None,
        Value::String(s) if s.is_empty() => None,
        Value::String(s) => Some(s),
        other => Some(org_json::java_to_string(&other)),
    }
}

/// Remote engine for the app process (non-root `RemoteWebService` and the
/// `RemoteWebMain`-less fallback). Device actions go through [`RemotePlatform`].
pub struct AndroidRemoteEngine {
    platform: Arc<dyn RemotePlatform>,
    env: AppEnv,
    probes: Mutex<Option<Arc<RemoteProbes>>>,
}

impl AndroidRemoteEngine {
    pub fn new(platform: Arc<dyn RemotePlatform>) -> Self {
        let env = platform.env();
        Self {
            platform,
            env,
            probes: Mutex::new(None),
        }
    }

    pub fn env(&self) -> &AppEnv {
        &self.env
    }

    fn call(&self, op: &str, args: Value) -> Value {
        self.platform.call(op, &args)
    }

    fn probes(&self) -> Arc<RemoteProbes> {
        let mut g = self.probes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = g.as_ref() {
            return p.clone();
        }
        let layout = self.env.layout();
        let bin = layout.moddir().join("bin");
        let assets_dir = layout.datadir().join("location_assets");
        let assets = {
            let assets_dir = assets_dir.clone();
            let bin = bin.clone();
            Arc::new(move || {
                let ip = assets_dir.join("geoip.dat");
                let site = assets_dir.join("geosite.dat");
                let ok = std::fs::metadata(&ip).map(|m| m.len() > 0).unwrap_or(false)
                    && std::fs::metadata(&site)
                        .map(|m| m.len() > 0)
                        .unwrap_or(false);
                if ok {
                    Some(assets_dir.clone())
                } else {
                    Some(bin.clone())
                }
            }) as Arc<dyn Fn() -> Option<PathBuf> + Send + Sync>
        };
        let p = Arc::new(RemoteProbes::with_system_ops(
            bin.join("xray"),
            bin.join("xhuskydg_helper"),
            PathBuf::from(&self.env.files_dir)
                .join("run")
                .join("nodetest"),
            assets,
            PROBE_TTL_MS,
        ));
        *g = Some(p.clone());
        p
    }

    /// Non-root proxy control (`RemoteWebService.AppEngine.proxy`):
    /// `VpnController.handle` reduced to the platform calls the remote API
    /// needs (start / restart / stop / status).
    fn proxy_nonroot(&self, verb: &str) -> EngineResult {
        match verb {
            "status" => {
                if platform_bool(&*self.platform, "vpn.engine_up", json!({})) {
                    EngineResult::new(0, "running", "")
                } else {
                    EngineResult::new(0, "stopped", "")
                }
            }
            "stop" => {
                let _ = self.call("vpn.stop", json!({}));
                EngineResult::new(0, "stopped", "")
            }
            "start" | "restart" => {
                if verb == "restart" {
                    let _ = self.call("vpn.stop", json!({}));
                }
                if !platform_bool(&*self.platform, "vpn.config_ready", json!({})) {
                    return EngineResult::new(
                        1,
                        "",
                        "no config file, import or save a profile first",
                    );
                }
                let v = self.call("vpn.start_service", json!({}));
                if !org_json::opt_bool(&v, "ok", false) {
                    return EngineResult::new(
                        1,
                        "",
                        org_json::opt_string(&v, "error", "cannot start the VPN service"),
                    );
                }
                for _ in 0..300 {
                    let u = self.call("vpn.poll_update", json!({}));
                    match org_json::opt_str(&u, "state").as_str() {
                        "running" => return EngineResult::new(0, "running", ""),
                        "stopped" => return EngineResult::new(1, "", "VPN service stopped"),
                        "failed" => {
                            return EngineResult::new(
                                1,
                                "",
                                org_json::opt_string(&u, "detail", "VPN failed to start"),
                            )
                        }
                        _ => {}
                    }
                }
                EngineResult::new(1, "", "timed out waiting for the engine")
            }
            _ => EngineResult::new(1, "", "unsupported proxy verb"),
        }
    }
}

impl RemoteEngine for AndroidRemoteEngine {
    fn mode(&self) -> String {
        if self.env.non_root {
            "nonroot".to_string()
        } else {
            "root".to_string()
        }
    }

    fn moddir(&self) -> PathBuf {
        PathBuf::from(self.env.moddir())
    }

    fn datadir(&self) -> PathBuf {
        PathBuf::from(self.env.datadir())
    }

    fn rundir(&self) -> Option<PathBuf> {
        if self.env.non_root {
            None
        } else {
            Some(PathBuf::from(self.env.stubdir()).join("run"))
        }
    }

    fn proxy(&self, verb: &str) -> EngineResult {
        if self.env.non_root {
            self.proxy_nonroot(verb)
        } else {
            EngineResult::new(
                1,
                "",
                "root mode controls the proxy through the native service",
            )
        }
    }

    fn traffic(&self, _verb_with_args: &str) -> EngineResult {
        EngineResult::new(501, "", "Traffic Monitor needs root mode")
    }

    fn addr_info(&self) -> String {
        String::new()
    }

    fn socks_loopback(&self) -> String {
        if self.env.non_root {
            let layout = self.env.layout();
            let file = layout.socks_loopback_file();
            let mut fresh = || platform_opt_str(&*self.platform, "socks.fresh", json!({}));
            crate::nonroot_env::socks_loopback_with_file(&file, &mut fresh)
        } else {
            crate::local_proxy::ROOT_ENDPOINT.to_string()
        }
    }

    fn http(&self, options_json: &str) -> EngineResult {
        let r = http_client::request(Some(options_json));
        EngineResult::new(r.code, r.body, r.meta)
    }

    fn download(&self, options_json: &str, dest: &Path) -> EngineResult {
        let r = http_client::request_to(Some(options_json), dest);
        EngineResult::new(r.code, r.body, r.meta)
    }

    fn apps_json(&self) -> String {
        match self.call("packages.all", json!({})) {
            Value::String(s) if !s.is_empty() => s,
            Value::Array(a) => org_json::to_string(&Value::Array(a)),
            _ => "[]".to_string(),
        }
    }

    fn app_icon(&self, pkg: &str) -> Option<Vec<u8>> {
        use base64::Engine as _;
        match self.call("app.icon", json!({"pkg": pkg})) {
            Value::String(b64) if !b64.is_empty() => {
                base64::engine::general_purpose::STANDARD.decode(b64).ok()
            }
            _ => None,
        }
    }

    fn geo_finalize(&self, f: &Path) {
        if self.env.non_root {
            default_geo_finalize(f);
        }
    }

    fn probe_start(&self, slot: i32, config_json: &str) -> EngineResult {
        self.probes().start(slot, config_json)
    }

    fn probe_obs(&self, slot: i32, config_json: &str, wait_ms: i32) -> EngineResult {
        self.probes().obs(slot, config_json, wait_ms)
    }

    fn probe_stop(&self, handle: &str) {
        self.probes().stop(handle);
    }

    fn probe_socks(&self, addr: &str) -> bool {
        self.probes().has_socks(addr)
    }
}

// ------------------------------------------------------------------ APK assets

/// `RemoteWebServer.ApkAssets`: reads `assets/webroot/<rel>` from an APK.
pub struct ApkAssets {
    apk: PathBuf,
}

impl ApkAssets {
    pub fn new(apk: impl Into<PathBuf>) -> Self {
        Self { apk: apk.into() }
    }

    pub fn apk_path(&self) -> &Path {
        &self.apk
    }
}

const MAX_ASSET_BYTES: u64 = 32 * 1024 * 1024;

impl AssetSource for ApkAssets {
    fn read(&self, rel: &str) -> Option<Vec<u8>> {
        if rel.is_empty() || rel.contains("..") || rel.starts_with('/') || rel.contains('\\') {
            return None;
        }
        let file = std::fs::File::open(&self.apk).ok()?;
        let mut zip = zip::ZipArchive::new(file).ok()?;
        let name = format!("assets/webroot/{rel}");
        let mut entry = zip.by_name(&name).ok()?;
        if entry.size() > MAX_ASSET_BYTES {
            return None;
        }
        let mut buf = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut buf).ok()?;
        Some(buf)
    }
}

// ------------------------------------------------------------------ server lifecycle

fn listen_targets(cfg: &RemoteConfig) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for a in RemoteConfig::bind_list(Some(&cfg.bind)) {
        let host = match a.as_str() {
            "0.0.0.0" => "127.0.0.1".to_string(),
            "::" => "::1".to_string(),
            other => other.to_string(),
        };
        let text = if host.contains(':') {
            format!("[{host}]:{}", cfg.port)
        } else {
            format!("{host}:{}", cfg.port)
        };
        if let Ok(sa) = text.parse::<SocketAddr>() {
            if !out.contains(&sa) {
                out.push(sa);
            }
        }
    }
    out
}

/// Running remote WebUI server on a background thread.
pub struct RemoteServerHandle {
    server: Arc<RemoteWebServer>,
    targets: Vec<SocketAddr>,
    join: Option<std::thread::JoinHandle<()>>,
    done_rx: mpsc::Receiver<()>,
    stopped: bool,
    pub port: i32,
}

impl RemoteServerHandle {
    pub fn api(&self) -> &Arc<RemoteApi> {
        self.server.api()
    }

    pub fn server(&self) -> &Arc<RemoteWebServer> {
        &self.server
    }

    pub fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.server.stop();
        // Wake every accept loop with one short connection so it sees `closed`.
        for addr in &self.targets {
            let _ = TcpStream::connect_timeout(addr, Duration::from_millis(300));
        }
        if let Some(j) = self.join.take() {
            if self.done_rx.recv_timeout(Duration::from_secs(3)).is_ok() {
                let _ = j.join();
            }
        }
    }
}

impl Drop for RemoteServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Starts the real remote WebUI server (`RemoteWebServer` over `RemoteApi`):
/// binds every configured address on a background Tokio runtime and returns
/// once the listeners are up (or the bind failed).
pub fn start_server(
    engine: Arc<dyn RemoteEngine>,
    cfg: RemoteConfig,
    cfg_file: PathBuf,
    assets: Arc<dyn AssetSource>,
    log: LogFn,
) -> Result<RemoteServerHandle, String> {
    if !cfg.is_usable() {
        return Err("remote WebUI is off or has no user name / password".to_string());
    }
    let targets = listen_targets(&cfg);
    let api = Arc::new(RemoteApi::new(
        engine,
        RemoteAuth::new(),
        cfg.clone(),
        cfg_file,
    ));
    let server = Arc::new(RemoteWebServer::new(api, assets, log));
    let (bind_tx, bind_rx) = mpsc::channel::<Result<(), String>>();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let srv = server.clone();
    let cfg_thread = cfg.clone();
    let join = std::thread::Builder::new()
        .name("mv2r-remote".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = bind_tx.send(Err(e.to_string()));
                    let _ = done_tx.send(());
                    return;
                }
            };
            rt.block_on(async move {
                match srv.bind(&cfg_thread).await {
                    Ok(listeners) => {
                        let _ = bind_tx.send(Ok(()));
                        srv.run(listeners).await;
                    }
                    Err(e) => {
                        let _ = bind_tx.send(Err(e.to_string()));
                    }
                }
            });
            let _ = done_tx.send(());
        })
        .map_err(|e| e.to_string())?;
    match bind_rx.recv_timeout(Duration::from_secs(10)) {
        Ok(Ok(())) => Ok(RemoteServerHandle {
            server,
            targets,
            join: Some(join),
            done_rx,
            stopped: false,
            port: cfg.port,
        }),
        Ok(Err(e)) => {
            let _ = join.join();
            Err(e)
        }
        Err(_) => {
            server.stop();
            Err("timed out starting the remote WebUI".to_string())
        }
    }
}

fn file_stamp(path: &Path) -> (u128, u64, bool) {
    match std::fs::metadata(path) {
        Ok(m) => {
            let ms = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_millis())
                .unwrap_or(0);
            (ms, m.len(), m.is_file())
        }
        Err(_) => (0, 0, false),
    }
}

/// Root daemon engine: [`RemoteRootEngine`] plus the pure-Rust HTTP client
/// for `/api/http` and geo downloads (the Java `RemoteRootEngine` reached
/// `HttpBridge` through reflection; in `app_process` there is no Context, so
/// apps/icon keep the Java fallbacks `[]` / none).
pub struct RootAndroidEngine {
    inner: RemoteRootEngine,
}

impl RootAndroidEngine {
    pub fn new(moddir: PathBuf, datadir: PathBuf, rundir: PathBuf) -> Self {
        Self {
            inner: RemoteRootEngine::new(moddir, datadir, rundir, None),
        }
    }
}

impl RemoteEngine for RootAndroidEngine {
    fn mode(&self) -> String {
        self.inner.mode()
    }
    fn moddir(&self) -> PathBuf {
        self.inner.moddir()
    }
    fn datadir(&self) -> PathBuf {
        self.inner.datadir()
    }
    fn rundir(&self) -> Option<PathBuf> {
        self.inner.rundir()
    }
    fn proxy(&self, verb: &str) -> EngineResult {
        self.inner.proxy(verb)
    }
    fn traffic(&self, verb_with_args: &str) -> EngineResult {
        self.inner.traffic(verb_with_args)
    }
    fn addr_info(&self) -> String {
        self.inner.addr_info()
    }
    fn socks_loopback(&self) -> String {
        self.inner.socks_loopback()
    }
    fn resolve(&self, host: &str) -> EngineResult {
        self.inner.resolve(host)
    }
    fn tcping(&self, hosts: &str, port: i32, timeout_ms: i32) -> EngineResult {
        self.inner.tcping(hosts, port, timeout_ms)
    }
    fn xray_log(&self, lines: i32) -> Option<EngineResult> {
        self.inner.xray_log(lines)
    }
    fn xray_log_clear(&self) -> EngineResult {
        self.inner.xray_log_clear()
    }
    fn geo_finalize(&self, f: &Path) {
        self.inner.geo_finalize(f)
    }
    fn http(&self, options_json: &str) -> EngineResult {
        let r = http_client::request(Some(options_json));
        EngineResult::new(r.code, r.body, r.meta)
    }
    fn download(&self, options_json: &str, dest: &Path) -> EngineResult {
        let r = http_client::request_to(Some(options_json), dest);
        EngineResult::new(r.code, r.body, r.meta)
    }
    fn probe_start(&self, slot: i32, config_json: &str) -> EngineResult {
        self.inner.probe_start(slot, config_json)
    }
    fn probe_obs(&self, slot: i32, config_json: &str, wait_ms: i32) -> EngineResult {
        self.inner.probe_obs(slot, config_json, wait_ms)
    }
    fn probe_stop(&self, handle: &str) {
        self.inner.probe_stop(handle)
    }
    fn probe_socks(&self, addr: &str) -> bool {
        self.inner.probe_socks(addr)
    }
    fn apps_json(&self) -> String {
        // `RemoteWebMain` attaches the ActivityThread system Context, so the
        // package manager platform callbacks work in app_process too.
        #[cfg(target_os = "android")]
        {
            let v = crate::jni_bridge::platform_call("packages.all", &json!({}));
            let s = match v {
                Value::String(s) => s,
                Value::Array(a) => org_json::to_string(&Value::Array(a)),
                _ => String::new(),
            };
            if !s.is_empty() {
                return s;
            }
        }
        "[]".to_string()
    }
    fn app_icon(&self, pkg: &str) -> Option<Vec<u8>> {
        #[cfg(target_os = "android")]
        {
            use base64::Engine as _;
            if let Value::String(b64) =
                crate::jni_bridge::platform_call("app.icon", &json!({"pkg": pkg}))
            {
                if !b64.is_empty() {
                    return base64::engine::general_purpose::STANDARD.decode(b64).ok();
                }
            }
        }
        let _ = pkg;
        None
    }
}

/// `RemoteWebMain.main` (`app_process` in root mode): serves the WebUI from
/// `<moddir>/app.apk` with [`RootAndroidEngine`] until `webui_remote.json`
/// changes (exit 0) or the bind fails (exit 4). Returns 3 when the config is
/// off / has no credentials.
pub fn run_root_main(moddir: &str, datadir: &str, rundir: &str) -> i32 {
    let data = PathBuf::from(datadir);
    let cfg_file = data.join(crate::remote_config::FILE_NAME);
    let cfg = RemoteConfig::load(&cfg_file);
    if !cfg.is_usable() {
        eprintln!("remote WebUI is off or has no user name / password, not starting");
        return 3;
    }
    let engine = Arc::new(RootAndroidEngine::new(
        PathBuf::from(moddir),
        data.clone(),
        PathBuf::from(rundir),
    ));
    let apk = PathBuf::from(moddir).join("app.apk");
    let assets: Arc<dyn AssetSource> = Arc::new(ApkAssets::new(apk));
    let log: LogFn = Arc::new(|m| println!("{m}"));
    let handle = match start_server(engine, cfg, cfg_file.clone(), assets, log) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("cannot start the remote WebUI: {e}");
            return 4;
        }
    };
    let stamp = file_stamp(&cfg_file);
    loop {
        std::thread::sleep(Duration::from_millis(2000));
        if file_stamp(&cfg_file) != stamp {
            drop(handle);
            return 0;
        }
    }
}

// ------------------------------------------------------------------ platform ops wiring

/// Reads `<datadir>/<rel>` through [`PlatformOps`]: the app's own file in
/// non-root mode, `cat` through the root shell in root mode (missing file ->
/// empty text, like `ExternalNodes.readFile`).
pub fn read_datadir_file(ops: &mut dyn PlatformOps, rel: &str) -> Option<String> {
    let env = ops.env();
    let path = format!("{}/{}", env.datadir(), rel);
    read_file_at(ops, &path)
}

/// Reads an absolute file as the app (non-root) or through the root shell.
pub fn read_file_at(ops: &mut dyn PlatformOps, path: &str) -> Option<String> {
    let env = ops.env();
    if env.non_root {
        return match std::fs::read(path) {
            Ok(b) => Some(String::from_utf8_lossy(&b).into_owned()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(String::new()),
            Err(_) => None,
        };
    }
    let p = crate::shell_quote::sq(path);
    let script = format!("if [ -f {p} ]; then cat {p} 2>/dev/null; fi; exit 0");
    let r = ops.run_script(&script, 10_000);
    if r.code == 0 {
        Some(r.out)
    } else {
        None
    }
}

/// Writes `<datadir>/<rel>` on the non-root side (root mode goes through
/// `remote_web_apply`'s root script); creates parent directories.
pub fn write_datadir_file(ops: &mut dyn PlatformOps, rel: &str, text: &str) -> Result<(), String> {
    let env = ops.env();
    let path = PathBuf::from(env.datadir()).join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("cannot save: {e}"))?;
    }
    std::fs::write(&path, text.as_bytes()).map_err(|e| format!("cannot save: {e}"))
}

/// [`crate::remote_settings::get_json`] over [`PlatformOps`]
/// (`RemoteWebSettings.get`).
pub fn remote_web_get_platform(ops: &mut dyn PlatformOps) -> String {
    let env = ops.env();
    let root = !env.non_root;
    let cfg_file = format!("{}/{}", env.datadir(), crate::remote_config::FILE_NAME);
    let text = read_file_at(ops, &cfg_file).unwrap_or_default();
    let cfg = RemoteConfig::from_json(&text);
    let (listening, log) = if root {
        let dir = env.datadir();
        let script = format!(
            "pidof mv2r_webui >/dev/null 2>&1 && echo up || echo down; tail -n 3 {}/webui.log 2>/dev/null",
            crate::shell_quote::sq(&dir)
        );
        let r = ops.run_script(&script, 10_000);
        let mut lines = r.out.splitn(2, '\n');
        let up = lines.next().unwrap_or("").trim() == "up";
        let log = lines.next().unwrap_or("").trim().to_string();
        (up, log)
    } else {
        let st = ops.call("remote.state", &json!({}));
        let listening = match &st {
            Value::String(s) if !s.is_empty() => crate::remote_json::parse(s)
                .ok()
                .map(|v| org_json::opt_bool(&v, "listening", false))
                .unwrap_or(false),
            _ => org_json::opt_bool(&st, "listening", false),
        };
        let log = match &st {
            Value::String(s) if !s.is_empty() => crate::remote_json::parse(s)
                .ok()
                .map(|v| org_json::opt_string(&v, "log", ""))
                .unwrap_or_default(),
            _ => org_json::opt_string(&st, "log", ""),
        };
        (listening, log)
    };
    crate::remote_settings::get_json(&cfg, if root { "root" } else { "nonroot" }, listening, &log)
}

fn store_config(ops: &mut dyn PlatformOps, root: bool, cfg: &RemoteConfig) -> Result<(), String> {
    let env = ops.env();
    let file = format!("{}/{}", env.datadir(), crate::remote_config::FILE_NAME);
    let text = cfg.to_json();
    if !root {
        return write_datadir_file(ops, crate::remote_config::FILE_NAME, &text);
    }
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
    let p = crate::shell_quote::sq(&file);
    let t = crate::shell_quote::sq(&format!("{file}.new"));
    let script = format!(
        "umask 077; printf '%s' {} | base64 -d > {} && chmod 600 {} && mv -f {} {}",
        crate::shell_quote::sq(&b64),
        t,
        t,
        t,
        p
    );
    let r = ops.run_script(&script, 15_000);
    if r.code == 0 {
        Ok(())
    } else {
        Err(format!("cannot save: {}", r.err.trim()))
    }
}

/// [`crate::remote_settings::apply_json`] over [`PlatformOps`]
/// (`RemoteWebSettings.apply`), including storing the config and restarting
/// `RemoteWebService` in non-root mode (`remote.ensure`).
pub fn remote_web_apply_platform(ops: &mut dyn PlatformOps, text: &str) -> String {
    let env = ops.env();
    let root = !env.non_root;
    let cfg_file = format!("{}/{}", env.datadir(), crate::remote_config::FILE_NAME);
    let raw = read_file_at(ops, &cfg_file).unwrap_or_default();
    let mut cfg = RemoteConfig::from_json(&raw);
    let out =
        crate::remote_settings::apply_json(&mut cfg, text, root, |c| store_config(ops, root, c));
    if out.contains("\"ok\":true") && !root {
        let _ = ops.call("remote.ensure", &json!({}));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::android_host::test_support::FakeOps;
    use crate::remote_http::MemoryAssets;
    use std::io::Write as _;
    use std::time::Instant;

    struct FakeEngine;

    impl RemoteEngine for FakeEngine {
        fn mode(&self) -> String {
            "nonroot".into()
        }
        fn moddir(&self) -> PathBuf {
            PathBuf::from("/m")
        }
        fn datadir(&self) -> PathBuf {
            PathBuf::from("/d")
        }
        fn rundir(&self) -> Option<PathBuf> {
            None
        }
        fn proxy(&self, _verb: &str) -> EngineResult {
            EngineResult::new(0, "running", "")
        }
        fn traffic(&self, _v: &str) -> EngineResult {
            EngineResult::new(501, "", "no")
        }
        fn addr_info(&self) -> String {
            String::new()
        }
        fn socks_loopback(&self) -> String {
            "127.17.1.3:80128".into()
        }
        fn http(&self, options_json: &str) -> EngineResult {
            let r = http_client::request(Some(options_json));
            EngineResult::new(r.code, r.body, r.meta)
        }
    }

    fn free_port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    fn test_config(port: i32) -> RemoteConfig {
        let mut cfg = RemoteConfig {
            enabled: true,
            bind: "127.0.0.1".into(),
            port,
            ..RemoteConfig::default()
        };
        cfg.user = "admin".into();
        cfg.salt = "c2FsdA==".into();
        cfg.hash = "aGFzaA==".into();
        cfg
    }

    fn raw_get(port: u16, path: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn apk_assets_reads_webroot_entries_from_zip() {
        let dir = tempfile::tempdir().unwrap();
        let apk = dir.path().join("app.apk");
        {
            let f = std::fs::File::create(&apk).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zw.start_file("assets/webroot/index.html", opts).unwrap();
            zw.write_all(b"<html>hi</html>").unwrap();
            zw.start_file("classes.dex", opts).unwrap();
            zw.write_all(b"dex").unwrap();
            zw.finish().unwrap();
        }
        let assets = ApkAssets::new(&apk);
        assert_eq!(
            assets.read("index.html").as_deref(),
            Some(&b"<html>hi</html>"[..])
        );
        assert!(assets.read("missing.html").is_none());
        assert!(assets.read("../index.html").is_none());
        assert!(assets.read("/index.html").is_none());
    }

    #[test]
    fn start_server_serves_static_and_api_and_stops() {
        let port = free_port();
        let cfg = test_config(port as i32);
        let mut assets = MemoryAssets::new();
        assets.insert("login.html", b"<html>login</html>");
        let dir = tempfile::tempdir().unwrap();
        let cfg_file = dir.path().join("webui_remote.json");
        let handle = start_server(
            Arc::new(FakeEngine),
            cfg,
            cfg_file,
            Arc::new(assets),
            Arc::new(|_| {}),
        )
        .expect("server starts");
        assert_eq!(handle.port, port as i32);
        let resp = raw_get(port, "/login.html");
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("<html>login</html>"));
        let resp = raw_get(port, "/api/info");
        assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
        let resp = raw_get(port, "/");
        assert!(resp.starts_with("HTTP/1.1 302"), "{resp}");
        let started = Instant::now();
        drop(handle);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn start_server_rejects_unusable_config_and_bad_bind() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = RemoteConfig::default();
        let err = start_server(
            Arc::new(FakeEngine),
            cfg,
            dir.path().join("c.json"),
            Arc::new(MemoryAssets::new()),
            Arc::new(|_| {}),
        );
        assert!(err.is_err());
        // unusable because disabled / no credentials
        let mut cfg = test_config(free_port() as i32);
        cfg.enabled = false;
        assert!(start_server(
            Arc::new(FakeEngine),
            cfg,
            dir.path().join("c.json"),
            Arc::new(MemoryAssets::new()),
            Arc::new(|_| {}),
        )
        .is_err());
        // bind on a port already in use
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = held.local_addr().unwrap().port();
        let mut cfg = test_config(port as i32);
        cfg.enabled = true;
        let err = start_server(
            Arc::new(FakeEngine),
            cfg,
            dir.path().join("c.json"),
            Arc::new(MemoryAssets::new()),
            Arc::new(|_| {}),
        )
        .err()
        .unwrap();
        assert!(!err.is_empty());
    }

    #[test]
    fn apk_engine_uses_platform_ops_for_mode_apps_icon_and_proxy() {
        let env = FakeOps::ops_with_env(true);
        // Fake platform backed by FakeOps-like map
        struct P {
            env: AppEnv,
            responses: std::collections::HashMap<String, Value>,
        }
        impl RemotePlatform for P {
            fn env(&self) -> AppEnv {
                self.env.clone()
            }
            fn call(&self, op: &str, args: &Value) -> Value {
                if op == "packages.all" {
                    return json!([{"packageName":"a"}]);
                }
                if op == "app.icon" {
                    return if args["pkg"] == "a" {
                        json!("aWNvbg==")
                    } else {
                        Value::Null
                    };
                }
                if op == "vpn.config_ready" {
                    return json!(true);
                }
                if op == "vpn.start_service" {
                    return json!({"ok":true});
                }
                if op == "vpn.poll_update" {
                    return json!({"state":"running"});
                }
                if op == "vpn.engine_up" {
                    return json!(true);
                }
                self.responses.get(op).cloned().unwrap_or(Value::Null)
            }
        }
        let p = Arc::new(P {
            env: env.clone(),
            responses: Default::default(),
        });
        let eng = AndroidRemoteEngine::new(p);
        assert_eq!(eng.mode(), "nonroot");
        assert_eq!(eng.rundir(), None);
        assert_eq!(eng.datadir(), PathBuf::from(env.datadir()));
        assert_eq!(eng.apps_json(), r#"[{"packageName":"a"}]"#);
        assert_eq!(eng.app_icon("a"), Some(b"icon".to_vec()));
        assert_eq!(eng.app_icon("missing"), None);
        assert_eq!(eng.proxy("start").code, 0);
        assert_eq!(eng.proxy("status").out, "running");
        assert_eq!(eng.proxy("stop").code, 0);
        assert_eq!(eng.proxy("bogus").code, 1);
        assert_eq!(eng.traffic("traffic_status").code, 501);
        // http runs the real Rust client (invalid URL -> structured error result)
        let r = eng.http(r#"{"url":"ftp://x","schemes":"ftp"}"#);
        assert_eq!(r.code, 1);
        assert!(r.err.contains("no scheme allowed"));
    }

    #[test]
    fn remote_web_settings_get_apply_over_platform_ops() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = FakeOps::ops_with_env(true);
        env.files_dir = dir.path().join("files").to_string_lossy().into_owned();
        env.cache_dir = dir.path().join("cache").to_string_lossy().into_owned();
        std::fs::create_dir_all(&env.files_dir).unwrap();
        let mut ops = FakeOps::new()
            .with_env(env)
            .respond("remote.state", json!({"listening": false, "log": ""}));
        let got = remote_web_get_platform(&mut ops);
        let v = crate::remote_json::parse(&got).unwrap();
        assert_eq!(v["enabled"], false);
        assert_eq!(v["mode"], "nonroot");
        assert_eq!(v["listening"], false);
        // enabling without credentials is refused
        let out = remote_web_apply_platform(
            &mut ops,
            r#"{"enabled":true,"bind":"127.0.0.1","port":8080,"user":"admin"}"#,
        );
        assert!(out.contains("a user name and a password are required"));
        // valid apply writes the config and calls remote.ensure
        let out = remote_web_apply_platform(
            &mut ops,
            r#"{"enabled":true,"bind":"127.0.0.1","port":18080,"user":"admin","password":"password123"}"#,
        );
        assert_eq!(out, r#"{"ok":true}"#);
        assert!(ops.called("remote.ensure"));
        let file = PathBuf::from(&ops.env.files_dir).join("data/webui_remote.json");
        let text = std::fs::read_to_string(&file).unwrap();
        let cfg = RemoteConfig::from_json(&text);
        assert!(cfg.is_usable());
        assert_eq!(cfg.port, 18080);
        let got = remote_web_get_platform(&mut ops);
        let v = crate::remote_json::parse(&got).unwrap();
        assert_eq!(v["enabled"], true);
        assert_eq!(v["user"], "admin");
        assert!(!got.contains(&cfg.hash));
        // below 1024 refused in non-root
        let out = remote_web_apply_platform(
            &mut ops,
            r#"{"enabled":true,"bind":"127.0.0.1","port":80,"user":"admin"}"#,
        );
        assert!(out.contains("below 1024 needs root mode"));
    }

    #[test]
    fn root_web_main_exit_codes_and_config_watch() {
        let dir = tempfile::tempdir().unwrap();
        let datadir = dir.path().join("data");
        let moddir = dir.path().join("mod");
        let rundir = dir.path().join("run");
        std::fs::create_dir_all(&datadir).unwrap();
        std::fs::create_dir_all(moddir.join("bin")).unwrap();
        std::fs::create_dir_all(&rundir).unwrap();
        assert_eq!(run_root_main("", "", ""), 3);
        let port = free_port();
        let cfg_path = datadir.join(crate::remote_config::FILE_NAME);
        std::fs::write(&cfg_path, test_config(port as i32).to_json()).unwrap();
        let d = datadir.to_string_lossy().into_owned();
        let m = moddir.to_string_lossy().into_owned();
        let r = rundir.to_string_lossy().into_owned();
        let handle = std::thread::spawn(move || run_root_main(&m, &d, &r));
        // wait for the server to come up
        let mut up = false;
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                up = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(up, "server did not start");
        // touch the config -> process ends with exit code 0
        std::thread::sleep(Duration::from_millis(100));
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&cfg_path)
            .unwrap();
        f.write_all(b"\n").unwrap();
        let code = handle.join().unwrap();
        assert_eq!(code, 0);
    }

    #[test]
    fn read_and_write_datadir_files_nonroot_and_root() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = FakeOps::ops_with_env(true);
        env.files_dir = dir.path().join("files").to_string_lossy().into_owned();
        let mut ops = FakeOps::new().with_env(env);
        assert_eq!(
            read_datadir_file(&mut ops, "missing.txt").as_deref(),
            Some("")
        );
        write_datadir_file(&mut ops, "a/b.txt", "hello").unwrap();
        assert_eq!(
            read_datadir_file(&mut ops, "a/b.txt").as_deref(),
            Some("hello")
        );
        // root mode goes through the root shell
        let mut root = FakeOps::new()
            .with_env(FakeOps::ops_with_env(false))
            .respond("root.has", json!(true));
        let _ = read_datadir_file(&mut root, "profiles.base64");
        assert!(!root.calls.iter().any(|(o, _)| o == "root.has"));
        // root read uses the script runner (default_script returns empty output)
        assert_eq!(
            read_datadir_file(&mut root, "profiles.base64").as_deref(),
            Some("")
        );
    }
}
