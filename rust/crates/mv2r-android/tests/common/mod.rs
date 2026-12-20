#![allow(dead_code)]

use base64::Engine as _;
use mv2r_android::remote_api::{ApiRequest, ApiResponse, RemoteApi};
use mv2r_android::remote_auth::{RemoteAuth, Session};
use mv2r_android::remote_config::{pbkdf2_sha256, RemoteConfig};
use mv2r_android::remote_engine::{EngineResult, RemoteEngine};
use mv2r_android::remote_http::COOKIE;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

pub const USER: &str = "admin";
pub const PASS: &str = "S3cret-pass!";

/// Fast (10 000-iteration, still above the 10 000 minimum) credentials so the
/// debug-mode PBKDF2 in tests does not take seconds per login.
pub fn fast_config(enabled: bool, bind: &str, port: i32) -> RemoteConfig {
    let salt = [9u8; 16];
    let hash = pbkdf2_sha256(PASS, &salt, 10_000);
    RemoteConfig {
        enabled,
        bind: bind.to_string(),
        port,
        user: USER.to_string(),
        salt: base64::engine::general_purpose::STANDARD.encode(salt),
        hash: base64::engine::general_purpose::STANDARD.encode(hash),
        iter: 10_000,
    }
}

pub struct TestState {
    pub mode: String,
    pub socks: String,
    pub addr_info: String,
    pub proxy_results: HashMap<String, EngineResult>,
    pub traffic_result: EngineResult,
    pub resolve_out: String,
    pub tcping_result: EngineResult,
    pub http_result: EngineResult,
    pub download_result: EngineResult,
    pub download_payload: Vec<u8>,
    pub apps_json: String,
    pub apps_calls: usize,
    pub icons: HashMap<String, Vec<u8>>,
    pub xray_log_result: Option<EngineResult>,
    pub xray_log_clear_result: EngineResult,
    pub xray_log_cleared: bool,
    pub probe_start_result: EngineResult,
    pub probe_obs_result: EngineResult,
    pub probe_obs_err: String,
    pub probe_obs_code: i32,
    pub probe_socks: Vec<String>,
    pub proxy_out_overrides: HashMap<String, String>,
    pub calls: Vec<String>,
    pub last_http: Option<String>,
    pub last_download: Option<String>,
    pub last_probe_cfg: Option<String>,
    pub last_probe: Option<(i32, String, Option<i32>)>,
    pub probe_stopped: Vec<String>,
    pub tcping_calls: Vec<(String, i32, i32)>,
    pub resolve_calls: Vec<String>,
    pub geo_finalized: Vec<PathBuf>,
    pub cfg_changed: usize,
}

impl TestState {
    fn new() -> Self {
        let mut proxy_results = HashMap::new();
        proxy_results.insert("status".to_string(), EngineResult::new(0, "running\n", ""));
        Self {
            mode: "root".to_string(),
            socks: "127.17.1.3:808".to_string(),
            addr_info: "1: lo inet 127.0.0.1/8".to_string(),
            proxy_results,
            traffic_result: EngineResult::new(0, "", ""),
            resolve_out: "1.2.3.4,5.6.7.8".to_string(),
            tcping_result: EngineResult::new(0, "42\n", ""),
            http_result: EngineResult::new(0, "body-ok", "{\"ok\":true,\"status\":200}"),
            download_result: EngineResult::new(0, "", "{\"ok\":true}"),
            download_payload: {
                let mut d = vec![40u8; 40];
                d[0] = 0x0a;
                for (i, b) in d.iter_mut().enumerate().skip(1) {
                    *b = (i % 251) as u8;
                }
                d
            },
            apps_json: "[]".to_string(),
            apps_calls: 0,
            icons: HashMap::new(),
            xray_log_result: None,
            xray_log_clear_result: EngineResult::new(0, "", ""),
            xray_log_cleared: false,
            probe_start_result: EngineResult::new(0, "0123456789abcdef", "127.17.1.10:21000"),
            probe_obs_result: EngineResult::new(0, "proxy\t1\t123\n", ""),
            probe_obs_err: String::new(),
            probe_obs_code: 0,
            probe_socks: Vec::new(),
            proxy_out_overrides: HashMap::new(),
            calls: Vec::new(),
            last_http: None,
            last_download: None,
            last_probe_cfg: None,
            last_probe: None,
            probe_stopped: Vec::new(),
            tcping_calls: Vec::new(),
            resolve_calls: Vec::new(),
            geo_finalized: Vec::new(),
            cfg_changed: 0,
        }
    }
}

pub struct TestEngine {
    pub state: Mutex<TestState>,
    pub moddir: PathBuf,
    pub datadir: PathBuf,
    pub rundir: Option<PathBuf>,
}

impl TestEngine {
    pub fn new(moddir: PathBuf, datadir: PathBuf, rundir: Option<PathBuf>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(TestState::new()),
            moddir,
            datadir,
            rundir,
        })
    }

    pub fn set(&self, f: impl FnOnce(&mut TestState)) {
        let mut g = self.state.lock().unwrap();
        f(&mut g);
    }

    pub fn calls(&self) -> Vec<String> {
        self.state.lock().unwrap().calls.clone()
    }

    pub fn take_last_http(&self) -> Option<String> {
        self.state.lock().unwrap().last_http.clone()
    }

    pub fn take_last_download(&self) -> Option<String> {
        self.state.lock().unwrap().last_download.clone()
    }

    pub fn take_last_probe_cfg(&self) -> Option<String> {
        self.state.lock().unwrap().last_probe_cfg.clone()
    }
}

impl RemoteEngine for TestEngine {
    fn mode(&self) -> String {
        self.state.lock().unwrap().mode.clone()
    }
    fn moddir(&self) -> PathBuf {
        self.moddir.clone()
    }
    fn datadir(&self) -> PathBuf {
        self.datadir.clone()
    }
    fn rundir(&self) -> Option<PathBuf> {
        self.rundir.clone()
    }
    fn proxy(&self, verb: &str) -> EngineResult {
        let mut g = self.state.lock().unwrap();
        g.calls.push(format!("proxy:{verb}"));
        if let Some(out) = g.proxy_out_overrides.get(verb) {
            return EngineResult::new(0, out.clone(), "");
        }
        g.proxy_results
            .get(verb)
            .cloned()
            .unwrap_or_else(|| EngineResult::new(0, "ok\n", ""))
    }
    fn traffic(&self, verb_with_args: &str) -> EngineResult {
        let mut g = self.state.lock().unwrap();
        g.calls.push(format!("traffic:{verb_with_args}"));
        g.traffic_result.clone()
    }
    fn addr_info(&self) -> String {
        self.state.lock().unwrap().addr_info.clone()
    }
    fn xray_log_file(&self) -> PathBuf {
        self.datadir.join("xray.log")
    }
    fn xray_log(&self, lines: i32) -> Option<EngineResult> {
        let mut g = self.state.lock().unwrap();
        g.calls.push(format!("xray_log:{lines}"));
        g.xray_log_result.clone()
    }
    fn xray_log_clear(&self) -> EngineResult {
        let mut g = self.state.lock().unwrap();
        g.calls.push("xray_log_clear".to_string());
        g.xray_log_cleared = true;
        g.xray_log_clear_result.clone()
    }
    fn socks_loopback(&self) -> String {
        self.state.lock().unwrap().socks.clone()
    }
    fn on_config_changed(&self) {
        let mut g = self.state.lock().unwrap();
        g.calls.push("cfgchanged".to_string());
        g.cfg_changed += 1;
    }
    fn resolve(&self, host: &str) -> EngineResult {
        let mut g = self.state.lock().unwrap();
        g.calls.push(format!("resolve:{host}"));
        g.resolve_calls.push(host.to_string());
        EngineResult::new(0, g.resolve_out.clone(), "")
    }
    fn tcping(&self, hosts: &str, port: i32, timeout_ms: i32) -> EngineResult {
        let mut g = self.state.lock().unwrap();
        g.calls.push(format!("tcping:{hosts}:{port}:{timeout_ms}"));
        g.tcping_calls.push((hosts.to_string(), port, timeout_ms));
        g.tcping_result.clone()
    }
    fn http(&self, options_json: &str) -> EngineResult {
        let mut g = self.state.lock().unwrap();
        g.calls.push("http".to_string());
        g.last_http = Some(options_json.to_string());
        g.http_result.clone()
    }
    fn download(&self, options_json: &str, dest: &Path) -> EngineResult {
        let mut g = self.state.lock().unwrap();
        g.calls.push("download".to_string());
        g.last_download = Some(options_json.to_string());
        let res = g.download_result.clone();
        let payload = g.download_payload.clone();
        drop(g);
        if res.code == 0 {
            if let Some(parent) = dest.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if fs::write(dest, &payload).is_err() {
                return EngineResult::new(1, "", "{\"ok\":false,\"error\":\"write failed\"}");
            }
            EngineResult::new(0, dest.to_string_lossy().into_owned(), res.err)
        } else {
            res
        }
    }
    fn apps_json(&self) -> String {
        let mut g = self.state.lock().unwrap();
        g.apps_calls += 1;
        g.apps_json.clone()
    }
    fn app_icon(&self, pkg: &str) -> Option<Vec<u8>> {
        self.state.lock().unwrap().icons.get(pkg).cloned()
    }
    fn geo_finalize(&self, f: &Path) {
        let mut g = self.state.lock().unwrap();
        g.calls
            .push(format!("geo_finalize:{}", f.to_string_lossy()));
        g.geo_finalized.push(f.to_path_buf());
    }
    fn probe_start(&self, slot: i32, config_json: &str) -> EngineResult {
        let mut g = self.state.lock().unwrap();
        g.calls.push(format!("probe_start:{slot}"));
        g.last_probe_cfg = Some(config_json.to_string());
        g.last_probe = Some((slot, config_json.to_string(), None));
        if g.probe_start_result.code == 0 {
            EngineResult::new(
                0,
                g.probe_start_result.out.clone(),
                format!("127.17.1.{}:{}", 10 + slot, 21000 + slot),
            )
        } else {
            g.probe_start_result.clone()
        }
    }
    fn probe_obs(&self, slot: i32, config_json: &str, wait_ms: i32) -> EngineResult {
        let mut g = self.state.lock().unwrap();
        g.calls.push(format!("probe_obs:{slot}"));
        g.last_probe_cfg = Some(config_json.to_string());
        g.last_probe = Some((slot, config_json.to_string(), Some(wait_ms)));
        EngineResult::new(
            g.probe_obs_code,
            g.probe_obs_result.out.clone(),
            g.probe_obs_err.clone(),
        )
    }
    fn probe_stop(&self, handle: &str) {
        let mut g = self.state.lock().unwrap();
        g.calls.push(format!("probe_stop:{handle}"));
        g.probe_stopped.push(handle.to_string());
    }
    fn probe_socks(&self, addr: &str) -> bool {
        self.state
            .lock()
            .unwrap()
            .probe_socks
            .iter()
            .any(|a| a == addr)
    }
}

pub struct Env {
    pub tmp: tempfile::TempDir,
    pub moddir: PathBuf,
    pub datadir: PathBuf,
    pub rundir: Option<PathBuf>,
    pub cfg_file: PathBuf,
    pub engine: Arc<TestEngine>,
    pub clock: Arc<AtomicI64>,
    pub api: Arc<RemoteApi>,
    pub session: Session,
}

pub fn now_ms() -> i64 {
    1_700_000_000_000
}

/// Builds a temp env with moddir/bin, datadir, rundir, module.prop and the
/// bundled geo file, a fast-credential config saved to webui_remote.json and
/// a pre-authenticated session (no PBKDF2 cost).
pub fn env(root: bool, cfg: RemoteConfig) -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let root_dir = tmp.path();
    let moddir = root_dir.join("mod");
    let datadir = root_dir.join("data");
    let rundir = if root {
        Some(root_dir.join("run"))
    } else {
        None
    };
    fs::create_dir_all(moddir.join("bin")).unwrap();
    fs::create_dir_all(&datadir).unwrap();
    if let Some(r) = &rundir {
        fs::create_dir_all(r).unwrap();
    }
    fs::write(moddir.join("module.prop"), "id=x\nversion=v6.0.1\n").unwrap();
    let mut geo = vec![64u8; 64];
    geo[0] = 0x0a;
    for b in geo.iter_mut().skip(1) {
        *b = 7;
    }
    fs::write(moddir.join("bin").join("geoip.dat"), &geo).unwrap();

    let engine = TestEngine::new(moddir.clone(), datadir.clone(), rundir.clone());
    if !root {
        engine.set(|s| s.mode = "nonroot".into());
    }
    let cfg_file = datadir.join("webui_remote.json");
    cfg.save(&cfg_file).unwrap();

    let clock = Arc::new(AtomicI64::new(now_ms()));
    let clock2 = clock.clone();
    let now = clock.load(Ordering::SeqCst);
    let mut auth = RemoteAuth::new();
    let session = auth.login("127.0.0.1", now);
    let api = Arc::new(RemoteApi::with_clock(
        engine.clone(),
        auth,
        cfg,
        cfg_file.clone(),
        Arc::new(move || clock2.load(Ordering::SeqCst)),
    ));
    Env {
        tmp,
        moddir,
        datadir,
        rundir,
        cfg_file,
        engine,
        clock,
        api,
        session,
    }
}

pub fn root_env() -> Env {
    env(true, fast_config(true, "127.0.0.1", 18932))
}

pub fn nonroot_env() -> Env {
    env(false, fast_config(true, "127.0.0.1", 18933))
}

/// Builds a request with the env session attached.
pub fn req(env: &Env, method: &str, path: &str, body: &str) -> ApiRequest {
    ApiRequest {
        method: method.to_string(),
        path: path.to_string(),
        ip: "127.0.0.1".to_string(),
        body: body.to_string(),
        query: Vec::new(),
        session: Some(env.session.clone()),
    }
}

pub fn req_q(
    env: &Env,
    method: &str,
    path: &str,
    query: &[(&str, &str)],
    body: &str,
) -> ApiRequest {
    let mut r = req(env, method, path, body);
    r.query = query
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    r
}

pub fn json_of(resp: &ApiResponse) -> serde_json::Value {
    serde_json::from_str(&resp.text())
        .unwrap_or_else(|e| panic!("invalid JSON {:?}: {e}", resp.text()))
}

pub fn cookie_token(resp: &ApiResponse) -> String {
    let c = resp
        .set_cookie
        .first()
        .unwrap_or_else(|| panic!("no Set-Cookie in {:?}", resp));
    let prefix = format!("{COOKIE}=");
    let rest = c
        .strip_prefix(&prefix)
        .unwrap_or_else(|| panic!("bad cookie {c}"));
    rest.split(';').next().unwrap().to_string()
}

pub fn login_body(user: &str, password: &str) -> String {
    format!(
        "{{\"user\":\"{}\",\"password\":\"{}\"}}",
        user.replace('"', "\\\""),
        password.replace('"', "\\\"")
    )
}
