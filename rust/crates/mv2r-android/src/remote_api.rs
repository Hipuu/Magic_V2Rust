//! Port of `RemoteApi.java`: REST API of the remote WebUI.
//!
//! Nothing the client sends is ever part of a command line or a path: verbs
//! come from fixed sets, file keys map to fixed names inside the data
//! directory, and the few arguments (MAC address, number) are matched against
//! strict patterns. Process arguments are passed as an argument vector (no
//! shell) by [`crate::remote_engine::RemoteRootEngine`].
//!
//! Every operation is a typed endpoint:
//!
//! ```text
//!   POST /api/login            {"user","password"}                 -> {"ok":true,"csrf":".."} + session cookie
//!   POST /api/logout
//!   GET  /api/session                                              -> {"ok":true,"csrf":".."}
//!   GET  /api/info                                                 -> mode, version, socks ...
//!   GET  /api/proxy/status                                         -> {"state":"running|stopped|crashed"}
//!   POST /api/proxy/{verb}     verb in PROXY_VERBS                 -> {"code","out","err"}
//!   POST /api/tcping           {"host":"a[,b]","port","timeoutMs"} -> {"ok","ms"}   (ms -1 = no connection)
//!   POST /api/http             {"url", ...}                        -> {"ok","code","body","meta"}
//!   POST /api/probe/obs|start|stop   node probes (Check HTTP / Check IP), root mode
//!   GET  /api/geo, POST /api/geo/{delete,rename,download,install,chunk}   geo databases
//!   GET  /api/apps, GET /api/app/icon/{package}                   installed apps for the pickers
//!   GET|PUT|DELETE /api/files/{key}   key in FILES        PUT {"content":".."}
//!   GET  /api/log?src=service|xray&lines=N,  DELETE /api/log?src=xray
//!   GET  /api/latency                                              -> latest probe of the latency monitor (root)
//!   GET  /api/traffic                                              -> raw snapshot of the Traffic Monitor
//!   POST /api/traffic          {"verb":"traffic_block","args":["aa:bb:cc:dd:ee:ff"]}
//!   GET  /api/net/addr
//!   POST /api/account          {"current","user","password"}       -> new credentials, sessions end
//! ```

use crate::remote_auth::{RemoteAuth, Session, MAX_AGE_MS};
use crate::remote_config::RemoteConfig;
use crate::remote_engine::RemoteEngine;
use crate::remote_http::cookie;
use crate::remote_json::{self, number_to_long, ParseError};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const PROXY_VERBS: [&str; 10] = [
    "status",
    "start",
    "stop",
    "restart",
    "reload",
    "reapply",
    "start_monitor_latency",
    "stop_monitor_latency",
    "latency_heartbeat",
    "reset_mobile_network",
];

/// key -> (file name in the data directory, readable and writable).
/// `webui_remote.json` is deliberately not here.
pub const FILES: [(&str, &str, bool); 10] = [
    ("profiles", "profiles.base64", true),
    ("active", "active_config.txt", true),
    ("settings", "settings.base64", true),
    ("config", "config.v3.json", true),
    ("hosts", "hosts", true),
    ("excludelist", "excludelist.txt", true),
    ("bypassiface", "bypassIface.txt", true),
    ("autocheck", "autocheck_sublist.txt", true),
    ("pending", "pending_sublist.txt", true),
    ("iphunt", "ip_hunt.list", false),
];

pub const MAX_FILE_BYTES: usize = 8 << 20;
const MAX_HTTP_BODY: usize = 256 << 10;
const MAX_PROBE_CONFIG: usize = 6 << 20;
pub const PROBE_SLOTS: i32 = 16;
const MAX_GEO_BYTES: i64 = 256 << 20;
const MAX_CHUNK: usize = 4 << 20;
const LOG_WINDOW: u64 = 512 * 1024;
const TRAFFIC_WINDOW: u64 = 4 << 20;

const TRAFFIC_PLAIN: [&str; 5] = [
    "traffic_poll",
    "traffic_readonly",
    "traffic_start",
    "traffic_stop",
    "traffic_reset",
];
const TRAFFIC_MAC: [&str; 3] = ["traffic_block", "traffic_unblock", "traffic_reset_mac"];
const TRAFFIC_MAC_NUM: [&str; 1] = ["traffic_limit"];
const TRAFFIC_NUM: [&str; 1] = ["traffic_limit_all"];

const FORBIDDEN_HEADERS: [&str; 7] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "expect",
];

fn key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[a-z]{2,16}\z").unwrap())
}
fn mac_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[0-9a-f]{2}(?::[0-9a-f]{2}){5}\z").unwrap())
}
fn num_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[0-9]{1,12}\z").unwrap())
}
fn host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\A(?:[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?|[0-9A-Fa-f:.]{2,45})\z")
            .unwrap()
    })
}
fn header_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[A-Za-z0-9-]{1,64}\z").unwrap())
}
fn handle_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[0-9a-f]{16}\z").unwrap())
}
fn geo_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.dat\z").unwrap())
}
fn pkg_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\z").unwrap())
}
fn geo_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r##"\Ahttps?://[^\s'"`$\\]+\z"##).unwrap())
}
fn dl_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\Adl_[0-9a-f]{16}\.part\z").unwrap())
}

/// A request handed to [`RemoteApi::handle`] by the HTTP layer.
#[derive(Debug, Clone, Default)]
pub struct ApiRequest {
    pub method: String,
    pub path: String,
    pub ip: String,
    pub body: String,
    pub query: Vec<(String, String)>,
    pub session: Option<Session>,
}

impl ApiRequest {
    pub fn new(method: &str, path: &str) -> Self {
        Self {
            method: method.to_string(),
            path: path.to_string(),
            ip: "?".to_string(),
            body: String::new(),
            query: Vec::new(),
            session: None,
        }
    }

    pub fn query_get(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// `RemoteApi.Resp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    pub set_cookie: Vec<String>,
    pub retry_after: i32,
}

pub const JSON_TYPE: &str = "application/json; charset=utf-8";

impl ApiResponse {
    pub fn json(status: u16, v: &Value) -> Self {
        Self {
            status,
            content_type: JSON_TYPE.to_string(),
            body: remote_json::write(v).into_bytes(),
            set_cookie: Vec::new(),
            retry_after: 0,
        }
    }

    pub fn error(status: u16, msg: &str) -> Self {
        Self::json(status, &json!({"ok": false, "error": msg}))
    }

    pub fn bytes(content_type: &str, data: Vec<u8>) -> Self {
        Self {
            status: 200,
            content_type: content_type.to_string(),
            body: data,
            set_cookie: Vec::new(),
            retry_after: 0,
        }
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Errors of `checkProbeConfig`: `IllegalArgumentException` becomes
/// `{"ok":false,"error":<message>}`; a JSON parse error is reported as
/// `400 bad JSON: <message>` by the top-level handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeConfigError {
    Illegal(String),
    Parse(ParseError),
}

impl std::fmt::Display for ProbeConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeConfigError::Illegal(m) => f.write_str(m),
            ProbeConfigError::Parse(e) => write!(f, "{e}"),
        }
    }
}

enum ApiError {
    Parse(ParseError),
    Io,
}

impl From<ParseError> for ApiError {
    fn from(e: ParseError) -> Self {
        ApiError::Parse(e)
    }
}
impl From<std::io::Error> for ApiError {
    fn from(_: std::io::Error) -> Self {
        ApiError::Io
    }
}

/// Counting semaphore with the Java `Semaphore.tryAcquire(timeout)` shape
/// (used for the `/api/http`, `/api/tcping` and geo download limits).
struct SlotGate {
    max: usize,
    state: Mutex<usize>,
    cv: Condvar,
}

impl SlotGate {
    fn new(max: usize) -> Self {
        Self {
            max,
            state: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    fn try_acquire(&self) -> bool {
        let mut n = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if *n < self.max {
            *n += 1;
            true
        } else {
            false
        }
    }

    fn acquire_timeout(&self, timeout: Duration) -> bool {
        let mut n = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if *n < self.max {
            *n += 1;
            return true;
        }
        let deadline = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (g, res) = self
                .cv
                .wait_timeout(n, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            n = g;
            if *n < self.max {
                *n += 1;
                return true;
            }
            if res.timed_out() {
                return false;
            }
        }
    }

    fn release(&self) {
        let mut n = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if *n > 0 {
            *n -= 1;
        }
        self.cv.notify_one();
    }
}

pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

fn system_clock() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// The `/api/...` handler (`RemoteApi.java`).
pub struct RemoteApi {
    engine: Arc<dyn RemoteEngine>,
    auth: Mutex<RemoteAuth>,
    cfg: RwLock<RemoteConfig>,
    cfg_file: PathBuf,
    clock: Clock,
    http_slots: SlotGate,
    tcp_slots: SlotGate,
    download_slots: SlotGate,
    apps_cache: Mutex<Option<(String, i64)>>,
}

impl RemoteApi {
    pub fn new(
        engine: Arc<dyn RemoteEngine>,
        auth: RemoteAuth,
        cfg: RemoteConfig,
        cfg_file: PathBuf,
    ) -> Self {
        Self::with_clock(engine, auth, cfg, cfg_file, Arc::new(system_clock))
    }

    pub fn with_clock(
        engine: Arc<dyn RemoteEngine>,
        auth: RemoteAuth,
        cfg: RemoteConfig,
        cfg_file: PathBuf,
        clock: Clock,
    ) -> Self {
        Self {
            engine,
            auth: Mutex::new(auth),
            cfg: RwLock::new(cfg),
            cfg_file,
            clock,
            http_slots: SlotGate::new(6),
            tcp_slots: SlotGate::new(12),
            download_slots: SlotGate::new(2),
            apps_cache: Mutex::new(None),
        }
    }

    pub fn now(&self) -> i64 {
        (self.clock)()
    }

    pub fn set_config(&self, c: RemoteConfig) {
        *self.cfg.write().unwrap_or_else(|e| e.into_inner()) = c;
    }

    pub fn config(&self) -> RemoteConfig {
        self.cfg.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Session lookup for the HTTP layer (refreshes `last_seen`).
    pub fn session(&self, token: Option<&str>, now: i64) -> Option<Session> {
        self.auth
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(token, now)
    }

    /// Ends every session (server stop, credentials changed).
    pub fn clear_sessions(&self) {
        self.auth.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// Endpoints that need no session.
    pub fn is_public(method: &str, path: &str) -> bool {
        method == "POST" && path == "/api/login"
    }

    pub fn handle(&self, r: &ApiRequest) -> ApiResponse {
        match self.handle_inner(r) {
            Ok(resp) => resp,
            Err(ApiError::Parse(e)) => ApiResponse::error(400, &format!("bad JSON: {e}")),
            Err(ApiError::Io) => ApiResponse::error(500, "I/O error"),
        }
    }

    fn handle_inner(&self, r: &ApiRequest) -> Result<ApiResponse, ApiError> {
        let path = r.path.as_str();
        if Self::is_public(&r.method, path) {
            return self.login(r);
        }
        let Some(session) = &r.session else {
            return Ok(ApiResponse::error(401, "login required"));
        };
        if path == "/api/session" {
            return Ok(ApiResponse::json(
                200,
                &json!({"ok": true, "csrf": session.csrf}),
            ));
        }
        if path == "/api/logout" && r.method == "POST" {
            self.auth
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .logout(Some(&session.token));
            let mut o = ApiResponse::json(200, &json!({"ok": true}));
            o.set_cookie.push(cookie("", 0));
            return Ok(o);
        }
        if path == "/api/info" && r.method == "GET" {
            return Ok(self.info());
        }
        if let Some(verb) = path.strip_prefix("/api/proxy/") {
            return self.proxy(r, verb);
        }
        if let Some(key) = path.strip_prefix("/api/files/") {
            return self.files(r, key);
        }
        if path == "/api/log" && r.method == "GET" {
            return self.log(r);
        }
        if path == "/api/log" && r.method == "DELETE" && r.query_get("src") == Some("xray") {
            let x = self.engine.xray_log_clear();
            return Ok(ApiResponse::json(
                200,
                &json!({"ok": x.code == 0, "error": x.err}),
            ));
        }
        if path == "/api/latency" && r.method == "GET" {
            return self.latency();
        }
        if path == "/api/traffic" {
            return self.traffic(r);
        }
        if path == "/api/net/addr" && r.method == "GET" {
            return Ok(ApiResponse::json(
                200,
                &json!({"ok": true, "text": self.engine.addr_info()}),
            ));
        }
        if path == "/api/tcping" && r.method == "POST" {
            return self.tcping(r);
        }
        if path == "/api/resolve" && r.method == "POST" {
            return self.resolve(r);
        }
        if path == "/api/http" && r.method == "POST" {
            return self.http(r);
        }
        if let Some(what) = path.strip_prefix("/api/probe/") {
            if r.method == "POST" {
                return self.probe(r, what);
            }
        }
        if (path == "/api/geo" && r.method == "GET")
            || (path.starts_with("/api/geo/") && r.method == "POST")
        {
            return self.geo(r, &path["/api/geo".len()..]);
        }
        if path == "/api/apps" && r.method == "GET" {
            return self.apps();
        }
        if let Some(pkg) = path.strip_prefix("/api/app/icon/") {
            if r.method == "GET" {
                return Ok(self.app_icon(pkg));
            }
        }
        if path == "/api/account" && r.method == "POST" {
            return self.account(r);
        }
        Ok(ApiResponse::error(404, "unknown endpoint"))
    }

    // ---------------------------------------------------------------- session

    fn login(&self, r: &ApiRequest) -> Result<ApiResponse, ApiError> {
        let now = self.now();
        let wait = self
            .auth
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retry_after(&r.ip, now);
        if wait > 0 {
            let mut o = ApiResponse::error(429, &format!("too many attempts, wait {wait} s"));
            o.retry_after = wait as i32;
            return Ok(o);
        }
        let b = remote_json::parse_object(&r.body)?;
        let u = str_field(&b, "user");
        let p = str_field(&b, "password");
        let c = self.config();
        if !c.is_usable() || !c.verify(Some(&u), Some(&p)) {
            self.auth
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .failed(&r.ip, now);
            return Ok(ApiResponse::error(401, "wrong user name or password"));
        }
        let s = self
            .auth
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .login(&r.ip, now);
        let mut o = ApiResponse::json(200, &json!({"ok": true, "csrf": s.csrf}));
        o.set_cookie
            .push(cookie(&s.token, (MAX_AGE_MS / 1000) as i32));
        Ok(o)
    }

    fn account(&self, r: &ApiRequest) -> Result<ApiResponse, ApiError> {
        let b = remote_json::parse_object(&r.body)?;
        let cur = str_field(&b, "current");
        let u = str_field(&b, "user");
        let p = str_field(&b, "password");
        let c = self.config();
        if !c.verify(Some(&c.user), Some(&cur)) {
            let now = self.now();
            self.auth
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .failed(&r.ip, now);
            return Ok(ApiResponse::error(403, "current password is wrong"));
        }
        let mut n = RemoteConfig::load(&self.cfg_file);
        if let Some(e) = n.set_credentials(&u, &p) {
            return Ok(ApiResponse::error(400, &e));
        }
        n.save(&self.cfg_file)?;
        self.set_config(n);
        self.clear_sessions(); // every session, this one included, must log in again
        self.engine.on_config_changed();
        Ok(ApiResponse::json(200, &json!({"ok": true})))
    }

    // ------------------------------------------------------------------- info

    fn info(&self) -> ApiResponse {
        let mut version = String::new();
        let mp = self.engine.moddir().join("module.prop");
        if let Ok(meta) = fs::metadata(&mp) {
            if meta.is_file() && meta.len() < 8192 {
                if let Ok(bytes) = fs::read(&mp) {
                    let text = String::from_utf8_lossy(&bytes);
                    for line in text.split('\n') {
                        if let Some(v) = line.strip_prefix("version=") {
                            version = java_trim(v).to_string();
                            break;
                        }
                    }
                }
            }
        }
        let stubdir = match self.engine.rundir() {
            None => String::new(),
            Some(run) => run.parent().map(path_str).unwrap_or_default(),
        };
        ApiResponse::json(
            200,
            &json!({
                "ok": true,
                "mode": self.engine.mode(),
                "version": version,
                "moddir": path_str(&self.engine.moddir()),
                "datadir": path_str(&self.engine.datadir()),
                "stubdir": stubdir,
                "socks": self.engine.socks_loopback(),
            }),
        )
    }

    // ------------------------------------------------------------------ proxy

    fn proxy(&self, r: &ApiRequest, verb: &str) -> Result<ApiResponse, ApiError> {
        if !PROXY_VERBS.contains(&verb) {
            return Ok(ApiResponse::error(404, "unknown verb"));
        }
        let method_ok = if verb == "status" {
            r.method == "GET" || r.method == "POST"
        } else {
            r.method == "POST"
        };
        if !method_ok {
            return Ok(ApiResponse::error(405, "method not allowed"));
        }
        let x = self.engine.proxy(verb);
        let mut o = Map::new();
        o.insert("ok".into(), Value::Bool(x.code == 0));
        o.insert("code".into(), Value::from(x.code as i64));
        o.insert("out".into(), Value::String(x.out.clone()));
        o.insert("err".into(), Value::String(x.err.clone()));
        if verb == "status" {
            let s = java_trim(&x.out);
            let state = if s == "running" || s == "crashed" {
                s
            } else {
                "stopped"
            };
            o.insert("state".into(), Value::String(state.to_string()));
        }
        Ok(ApiResponse::json(200, &Value::Object(o)))
    }

    // ------------------------------------------------------------------ files

    fn files(&self, r: &ApiRequest, key: &str) -> Result<ApiResponse, ApiError> {
        let ent = if key_re().is_match(key) {
            FILES.iter().find(|(k, _, _)| *k == key)
        } else {
            None
        };
        let Some((_, file_name, rw)) = ent else {
            return Ok(ApiResponse::error(404, "unknown file"));
        };
        let f = self.engine.datadir().join(file_name);
        let rw = *rw;
        match r.method.as_str() {
            "GET" => {
                let meta = fs::metadata(&f).ok();
                let is_file = meta.as_ref().map(|m| m.is_file()).unwrap_or(false);
                if !is_file {
                    return Ok(ApiResponse::json(
                        200,
                        &json!({"ok": true, "exists": false, "content": ""}),
                    ));
                }
                if meta.as_ref().map(|m| m.len()).unwrap_or(0) > MAX_FILE_BYTES as u64 {
                    return Ok(ApiResponse::error(413, "file too large"));
                }
                let bytes = fs::read(&f)?;
                let text = String::from_utf8_lossy(&bytes).into_owned();
                Ok(ApiResponse::json(
                    200,
                    &json!({"ok": true, "exists": true, "content": text}),
                ))
            }
            "PUT" => {
                if !rw {
                    return Ok(ApiResponse::error(403, "read-only file"));
                }
                let b = remote_json::parse_object(&r.body)?;
                let Some(Value::String(content)) = b.get("content") else {
                    return Ok(ApiResponse::error(400, "content (string) required"));
                };
                let data = content.as_bytes();
                if data.len() > MAX_FILE_BYTES {
                    return Ok(ApiResponse::error(413, "content too large"));
                }
                if data.contains(&0) {
                    return Ok(ApiResponse::error(400, "NUL byte in content"));
                }
                write_atomic(&f, data)?;
                Ok(ApiResponse::json(
                    200,
                    &json!({"ok": true, "size": data.len() as i64}),
                ))
            }
            "DELETE" => {
                if !rw {
                    return Ok(ApiResponse::error(403, "read-only file"));
                }
                let _ = fs::remove_file(&f);
                Ok(ApiResponse::json(200, &json!({"ok": true})))
            }
            _ => Ok(ApiResponse::error(405, "method not allowed")),
        }
    }

    // -------------------------------------------------------------------- log

    fn log(&self, r: &ApiRequest) -> Result<ApiResponse, ApiError> {
        let src = r.query_get("src").unwrap_or("service");
        let f: PathBuf = if src == "service" {
            self.engine.datadir().join("service.log")
        } else if src == "xray" {
            self.engine.xray_log_file()
        } else {
            return Ok(ApiResponse::error(400, "src: service or xray"));
        };
        let mut lines: i32 = 200;
        if let Some(v) = r.query_get("lines") {
            if let Ok(n) = v.parse::<i32>() {
                lines = n.clamp(1, 5000);
            }
        }
        if src == "xray" {
            if let Some(x) = self.engine.xray_log(lines) {
                return Ok(ApiResponse::json(
                    200,
                    &json!({"ok": x.code == 0, "text": x.out, "error": x.err}),
                ));
            }
        }
        let is_file = fs::metadata(&f).map(|m| m.is_file()).unwrap_or(false);
        if !is_file {
            return Ok(ApiResponse::json(200, &json!({"ok": true, "text": ""})));
        }
        let mut file = fs::File::open(&f)?;
        let len = file.metadata()?.len();
        let n = len.min(LOG_WINDOW) as usize;
        let mut buf = vec![0u8; n];
        file.seek(SeekFrom::Start(len - n as u64))?;
        file.read_exact(&mut buf)?;
        let text = String::from_utf8_lossy(&buf).into_owned();
        let chars: Vec<char> = text.chars().collect();
        let mut count: i32 = 0;
        let mut i: isize = chars.len() as isize;
        while i > 0 && count <= lines {
            let from = (i - 1) as usize;
            let mut found: Option<usize> = None;
            for j in (0..=from).rev() {
                if chars[j] == '\n' {
                    found = Some(j);
                    break;
                }
            }
            match found {
                Some(j) => {
                    i = j as isize;
                    count += 1;
                }
                None => {
                    i = -1;
                    break;
                }
            }
        }
        let start = if i < 0 { 0 } else { (i + 1) as usize };
        let out: String = chars[start.min(chars.len())..].iter().collect();
        Ok(ApiResponse::json(200, &json!({"ok": true, "text": out})))
    }

    /// Root mode: keeps the service's latency probe alive (heartbeat) and
    /// returns its latest result.
    fn latency(&self) -> Result<ApiResponse, ApiError> {
        let Some(run) = self.engine.rundir() else {
            return Ok(ApiResponse::error(501, "root mode only"));
        };
        let hb = run.join("latency.hb");
        let time = run.join("time_res");
        let addr = run.join("addr_info");
        if fs::metadata(&hb).map(|m| m.is_file()).unwrap_or(false) {
            let mut o = fs::File::create(&hb)?;
            o.write_all(format!("{}\n", self.now() / 1000).as_bytes())?;
        }
        let running = fs::metadata(&time).map(|m| m.is_file()).unwrap_or(false);
        Ok(ApiResponse::json(
            200,
            &json!({
                "ok": true,
                "running": running,
                "time": small_file(&time),
                "addr": small_file(&addr),
            }),
        ))
    }

    // ------------------------------------------------------- network tests

    fn tcping(&self, r: &ApiRequest) -> Result<ApiResponse, ApiError> {
        let b = remote_json::parse_object(&r.body)?;
        let host = java_trim(&str_field(&b, "host")).to_string();
        if host.is_empty() || utf16_len(&host) > 700 {
            return Ok(ApiResponse::error(400, "bad host"));
        }
        let parts: Vec<&str> = host.split(',').collect();
        if parts.len() > 8 {
            return Ok(ApiResponse::error(400, "too many hosts"));
        }
        for h in &parts {
            if !host_re().is_match(h) {
                return Ok(ApiResponse::error(400, "bad host"));
            }
        }
        let Some(Value::Number(port_n)) = b.get("port") else {
            return Ok(ApiResponse::error(400, "bad port"));
        };
        let port = number_to_long(port_n);
        if !(1..=65535).contains(&port) {
            return Ok(ApiResponse::error(400, "bad port"));
        }
        let timeout = num(b.get("timeoutMs"), 1000, 200, 10_000);
        if !self.tcp_slots.acquire_timeout(Duration::from_secs(10)) {
            return Ok(ApiResponse::error(429, "too many network tests at once"));
        }
        let x = self.engine.tcping(&host, port as i32, timeout as i32);
        self.tcp_slots.release();
        let ms: i64 = java_trim(&x.out).parse::<i64>().unwrap_or(-1);
        Ok(ApiResponse::json(200, &json!({"ok": ms >= 0, "ms": ms})))
    }

    /// A server domain -> its IPs, looked up on the device.
    fn resolve(&self, r: &ApiRequest) -> Result<ApiResponse, ApiError> {
        let b = remote_json::parse_object(&r.body)?;
        let host = java_trim(&str_field(&b, "host")).to_string();
        if host.is_empty() || utf16_len(&host) > 253 || !host_re().is_match(&host) {
            return Ok(ApiResponse::error(400, "bad host"));
        }
        if !self.tcp_slots.acquire_timeout(Duration::from_secs(10)) {
            return Ok(ApiResponse::error(429, "too many network tests at once"));
        }
        let x = self.engine.resolve(&host);
        self.tcp_slots.release();
        let mut ips: Vec<Value> = Vec::new();
        for ip in x.out.split(',') {
            let t = java_trim(ip);
            if !t.is_empty() && ips.len() < 8 {
                ips.push(Value::String(t.to_string()));
            }
        }
        let ok = !ips.is_empty();
        Ok(ApiResponse::json(200, &json!({"ok": ok, "ips": ips})))
    }

    fn http(&self, r: &ApiRequest) -> Result<ApiResponse, ApiError> {
        let b = remote_json::parse_object(&r.body)?;
        let url = str_field(&b, "url");
        if url.is_empty() || utf16_len(&url) > 4096 {
            return Ok(ApiResponse::error(400, "bad URL"));
        }
        let method = match b.get("method") {
            Some(Value::String(m)) => m.to_uppercase(),
            _ => "GET".to_string(),
        };
        if method != "GET" && method != "HEAD" && method != "POST" {
            return Ok(ApiResponse::error(400, "bad method"));
        }
        let socks = match b.get("socks") {
            Some(Value::String(s)) => java_trim(s).to_string(),
            _ => String::new(),
        };
        if !socks.is_empty()
            && socks != self.engine.socks_loopback()
            && !self.engine.probe_socks(&socks)
        {
            return Ok(ApiResponse::error(400, "SOCKS address not allowed"));
        }
        let enc = if matches!(b.get("encoding"), Some(Value::String(e)) if e == "base64") {
            "base64"
        } else {
            "text"
        };

        let mut o = Map::new();
        o.insert("url".into(), Value::String(url.clone()));
        o.insert("method".into(), Value::String(method.clone()));
        o.insert("schemes".into(), Value::String("http,https".into()));
        o.insert("blockLocal".into(), Value::Bool(true));
        o.insert("encoding".into(), Value::String(enc.into()));
        if !socks.is_empty() {
            o.insert("socks".into(), Value::String(socks));
        }
        if method == "POST" {
            let body = str_field(&b, "body");
            if utf16_len(&body) > MAX_HTTP_BODY {
                return Ok(ApiResponse::error(400, "request body too large"));
            }
            o.insert("body".into(), Value::String(body));
        }
        if let Some(Value::Object(headers)) = b.get("headers") {
            let mut hs = Map::new();
            for (k, val) in headers {
                if hs.len() >= 16 {
                    break;
                }
                if !header_name_re().is_match(k)
                    || FORBIDDEN_HEADERS.contains(&k.to_lowercase().as_str())
                {
                    continue;
                }
                let Value::String(v) = val else {
                    continue;
                };
                if utf16_len(v) > 1024 || v.contains('\r') || v.contains('\n') {
                    continue;
                }
                hs.insert(k.clone(), Value::String(v.clone()));
            }
            if !hs.is_empty() {
                o.insert("headers".into(), Value::Object(hs));
            }
        }
        o.insert(
            "maxRedirects".into(),
            Value::from(num(b.get("maxRedirects"), 3, 0, 5)),
        );
        o.insert(
            "timeoutMs".into(),
            Value::from(num(b.get("timeoutMs"), 15_000, 1000, 60_000)),
        );
        o.insert(
            "connectTimeoutMs".into(),
            Value::from(num(b.get("connectTimeoutMs"), 15_000, 1000, 60_000)),
        );
        o.insert(
            "maxBytes".into(),
            Value::from(num(b.get("maxBytes"), 4 << 20, 1, 16 << 20)),
        );
        o.insert(
            "failOnError".into(),
            Value::Bool(!matches!(b.get("failOnError"), Some(Value::Bool(false)))),
        );
        o.insert(
            "allowInsecureTls".into(),
            Value::Bool(matches!(b.get("allowInsecureTls"), Some(Value::Bool(true)))),
        );

        if !self.http_slots.acquire_timeout(Duration::from_secs(10)) {
            return Ok(ApiResponse::error(429, "too many requests at once"));
        }
        let x = self.engine.http(&remote_json::write(&Value::Object(o)));
        self.http_slots.release();
        Ok(ApiResponse::json(
            200,
            &json!({
                "ok": x.code == 0,
                "code": x.code as i64,
                "body": x.out,
                "meta": x.err,
            }),
        ))
    }

    // ------------------------------------------------------------ node probes

    fn probe(&self, r: &ApiRequest, what: &str) -> Result<ApiResponse, ApiError> {
        let b = remote_json::parse_object(&r.body)?;
        if what == "stop" {
            let h = str_field(&b, "handle");
            if !handle_re().is_match(&h) {
                return Ok(ApiResponse::error(400, "bad handle"));
            }
            self.engine.probe_stop(&h);
            return Ok(ApiResponse::json(200, &json!({"ok": true})));
        }
        let obs = what == "obs";
        if !obs && what != "start" {
            return Ok(ApiResponse::error(404, "unknown endpoint"));
        }
        let slot = num(b.get("slot"), -1, -1, 1000);
        if !(0..PROBE_SLOTS as i64).contains(&slot) {
            return Ok(ApiResponse::error(400, "bad slot"));
        }
        let cfg_b64 = str_field(&b, "config");
        let strip = self.engine.mode() != "root";
        let cfg = match check_probe_config(&cfg_b64, slot as i32, obs, strip) {
            Ok(c) => c,
            Err(ProbeConfigError::Illegal(m)) => return Ok(ApiResponse::error(400, &m)),
            Err(ProbeConfigError::Parse(e)) => {
                return Ok(ApiResponse::error(400, &format!("bad JSON: {e}")))
            }
        };
        if obs {
            let wait_ms = num(b.get("waitMs"), 12_000, 1000, 20_000);
            let x = self.engine.probe_obs(slot as i32, &cfg, wait_ms as i32);
            return Ok(ApiResponse::json(
                200,
                &json!({
                    "ok": x.code == 0,
                    "code": x.code as i64,
                    "out": x.out,
                    "err": if x.code == 0 { String::new() } else { x.err },
                }),
            ));
        }
        let x = self.engine.probe_start(slot as i32, &cfg);
        if x.code != 0 {
            let e = if x.err.is_empty() {
                "cannot start the probe".to_string()
            } else {
                x.err
            };
            return Ok(ApiResponse::json(200, &json!({"ok": false, "error": e})));
        }
        Ok(ApiResponse::json(
            200,
            &json!({"ok": true, "handle": x.out, "addr": x.err}),
        ))
    }

    // ------------------------------------------------------------ geo databases

    fn geo_dir(&self) -> PathBuf {
        self.engine.datadir().join("location_assets")
    }

    fn stage_dir(&self) -> PathBuf {
        self.engine.datadir().join("dl")
    }

    fn geo(&self, r: &ApiRequest, what: &str) -> Result<ApiResponse, ApiError> {
        if what.is_empty() {
            return Ok(ApiResponse::json(
                200,
                &json!({"ok": true, "text": self.geo_list()?}),
            ));
        }
        let b = remote_json::parse_object(&r.body)?;
        match what {
            "/delete" => {
                let Some(n) = name_of(&b, "name") else {
                    return Ok(ApiResponse::error(400, "bad name"));
                };
                let f = self.geo_dir().join(&n);
                match fs::remove_file(&f) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
                self.reseed(&n)?;
                Ok(ApiResponse::json(200, &json!({"ok": true})))
            }
            "/rename" => {
                let (Some(from), Some(to)) = (name_of(&b, "from"), name_of(&b, "to")) else {
                    return Ok(ApiResponse::error(400, "bad name"));
                };
                let d = self.geo_dir();
                if !d.is_dir() {
                    return Ok(ApiResponse::json(
                        200,
                        &json!({"ok": false, "result": "FAIL"}),
                    ));
                }
                let src = d.join(&from);
                let dst = d.join(&to);
                if from == to {
                    return Ok(ApiResponse::json(200, &json!({"ok": true, "result": "OK"})));
                }
                if fs::symlink_metadata(&dst).is_ok() {
                    return Ok(ApiResponse::json(
                        200,
                        &json!({"ok": false, "result": "EXISTS"}),
                    ));
                }
                if fs::rename(&src, &dst).is_err() {
                    return Ok(ApiResponse::json(
                        200,
                        &json!({"ok": false, "result": "FAIL"}),
                    ));
                }
                self.reseed(&from)?;
                Ok(ApiResponse::json(200, &json!({"ok": true, "result": "OK"})))
            }
            "/download" => self.geo_download(&b),
            "/install" => {
                let name = name_of(&b, "name");
                let src = str_field(&b, "src");
                let Some(n) = name else {
                    return Ok(ApiResponse::error(400, "bad name"));
                };
                let f = PathBuf::from(&src);
                let sd = self.stage_dir();
                let fname_ok = f
                    .file_name()
                    .map(|n| dl_name_re().is_match(&n.to_string_lossy()))
                    .unwrap_or(false);
                let Some(parent) = f.parent() else {
                    return Ok(ApiResponse::error(400, "unknown download"));
                };
                if !fname_ok {
                    return Ok(ApiResponse::error(400, "unknown download"));
                }
                let same_dir = canonical_or_absolute(parent)? == canonical_or_absolute(&sd)?;
                if !same_dir || !fs::metadata(&f).map(|m| m.is_file()).unwrap_or(false) {
                    return Ok(ApiResponse::error(400, "unknown download"));
                }
                let res = self.install_geo(&f, &n)?;
                Ok(ApiResponse::json(
                    200,
                    &json!({"ok": res == "OK", "result": res}),
                ))
            }
            "/chunk" => self.geo_chunk(&b),
            _ => Ok(ApiResponse::error(404, "unknown endpoint")),
        }
    }

    /// `name|size|mtime|bundled`, one line per `*.dat`.
    fn geo_list(&self) -> Result<String, ApiError> {
        let dir = self.geo_dir();
        let Ok(rd) = fs::read_dir(&dir) else {
            return Ok(String::new());
        };
        let mut names: Vec<String> = Vec::new();
        for e in rd.flatten() {
            names.push(e.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        let modbin = self.engine.moddir().join("bin");
        let mut sb = String::new();
        for name in names {
            if !geo_name_re().is_match(&name) {
                continue;
            }
            let f = dir.join(&name);
            let Ok(meta) = fs::metadata(&f) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let len = meta.len();
            let bundled = modbin.join(&name);
            let same = fs::metadata(&bundled)
                .map(|m| m.is_file() && m.len() == len)
                .unwrap_or(false)
                && same_content(&f, &bundled)?;
            let mtime_sec = meta
                .modified()
                .map(|t| match t.duration_since(UNIX_EPOCH) {
                    Ok(d) => d.as_millis() as i64 / 1000,
                    Err(e) => -(e.duration().as_millis() as i64) / 1000,
                })
                .unwrap_or(0);
            sb.push_str(&format!(
                "{}|{}|{}|{}\n",
                name,
                len,
                mtime_sec,
                if same { 1 } else { 0 }
            ));
        }
        Ok(sb)
    }

    /// `geoip.dat` / `geosite.dat`: put a copy of the bundled file back.
    fn reseed(&self, name: &str) -> Result<(), ApiError> {
        if name != "geoip.dat" && name != "geosite.dat" {
            return Ok(());
        }
        let src = self.engine.moddir().join("bin").join(name);
        if !fs::metadata(&src).map(|m| m.is_file()).unwrap_or(false) {
            return Ok(());
        }
        let d = self.geo_dir();
        let _ = fs::create_dir_all(&d);
        let tmp = d.join(format!("{name}.new"));
        fs::copy(&src, &tmp)?;
        self.engine.geo_finalize(&tmp);
        move_replace(&tmp, &d.join(name))?;
        Ok(())
    }

    /// Same sanity checks as the native importer: not tiny, and a protobuf
    /// list (first byte 0x0a).
    fn install_geo(&self, src: &Path, name: &str) -> Result<String, ApiError> {
        let res = (|| -> Result<String, ApiError> {
            let len = fs::metadata(src).map(|m| m.len()).unwrap_or(0);
            if len < 16 {
                return Ok("FAIL_SIZE".to_string());
            }
            let mut f = fs::File::open(src)?;
            let mut first = [0u8; 1];
            let n = f.read(&mut first)?;
            if n != 1 || first[0] != 0x0a {
                return Ok("FAIL_FORMAT".to_string());
            }
            let d = self.geo_dir();
            let _ = fs::create_dir_all(&d);
            make_world_readable_exec(&d);
            let tmp = d.join(format!("{name}.new"));
            if src != tmp && move_replace(src, &tmp).is_err() {
                fs::copy(src, &tmp)?;
            }
            self.engine.geo_finalize(&tmp);
            let dest = d.join(name);
            let out = match move_replace(&tmp, &dest) {
                Ok(()) => "OK".to_string(),
                Err(_) => {
                    let _ = fs::remove_file(&tmp);
                    "FAIL_MV".to_string()
                }
            };
            Ok(out)
        })();
        let del = match fs::remove_file(src) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        };
        let out = res?;
        del?;
        Ok(out)
    }

    fn geo_download(&self, b: &Map<String, Value>) -> Result<ApiResponse, ApiError> {
        let url = str_field(b, "url");
        if !geo_url_re().is_match(&url) || utf16_len(&url) > 4096 {
            return Ok(ApiResponse::error(400, "bad URL"));
        }
        let mut o = Map::new();
        o.insert("url".into(), Value::String(url));
        o.insert("schemes".into(), Value::String("http,https".into()));
        o.insert("blockLocal".into(), Value::Bool(true));
        o.insert(
            "maxRedirects".into(),
            Value::from(num(b.get("maxRedirects"), 5, 0, 5)),
        );
        o.insert("connectTimeoutMs".into(), Value::from(15_000));
        o.insert("timeoutMs".into(), Value::from(600_000));
        o.insert("maxBytes".into(), Value::from(MAX_GEO_BYTES));
        let sd = self.stage_dir();
        let _ = fs::create_dir_all(&sd);
        let now = self.now();
        if let Ok(old) = fs::read_dir(&sd) {
            for f in old.flatten() {
                let mtime = fs::metadata(f.path())
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                if now - mtime > 3_600_000 {
                    let _ = fs::remove_file(f.path());
                }
            }
        }
        let mut rnd = [0u8; 8];
        if getrandom::fill(&mut rnd).is_err() {
            return Err(ApiError::Io);
        }
        let mut h = String::with_capacity(16);
        for x in rnd {
            use std::fmt::Write as _;
            let _ = write!(h, "{x:02x}");
        }
        let dest = sd.join(format!("dl_{h}.part"));
        if !self.download_slots.try_acquire() {
            return Ok(ApiResponse::error(429, "a download is already running"));
        }
        let x = self
            .engine
            .download(&remote_json::write(&Value::Object(o)), &dest);
        self.download_slots.release();
        let path = if x.code == 0 {
            path_str(&dest)
        } else {
            String::new()
        };
        Ok(ApiResponse::json(
            200,
            &json!({
                "ok": x.code == 0,
                "code": x.code as i64,
                "path": path,
                "meta": x.err,
            }),
        ))
    }

    fn geo_chunk(&self, b: &Map<String, Value>) -> Result<ApiResponse, ApiError> {
        let Some(n) = name_of(b, "name") else {
            return Ok(ApiResponse::error(400, "bad name"));
        };
        let offset = num(b.get("offset"), -1, -1, MAX_GEO_BYTES);
        if offset < 0 {
            return Ok(ApiResponse::error(400, "bad offset"));
        }
        let data_b64 = str_field(b, "data");
        let Ok(data) = b64_decode_java(&data_b64) else {
            return Ok(ApiResponse::error(400, "bad data"));
        };
        if data.len() > MAX_CHUNK {
            return Ok(ApiResponse::error(413, "chunk too large"));
        }
        if offset + data.len() as i64 > MAX_GEO_BYTES {
            return Ok(ApiResponse::error(413, "file too large"));
        }
        let d = self.geo_dir();
        let _ = fs::create_dir_all(&d);
        make_world_readable_exec(&d);
        let tmp = d.join(format!("{n}.new"));
        if offset == 0 {
            match fs::remove_file(&tmp) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        } else {
            let ok = fs::metadata(&tmp)
                .map(|m| m.is_file() && m.len() == offset as u64)
                .unwrap_or(false);
            if !ok {
                return Ok(ApiResponse::error(409, "upload out of order"));
            }
        }
        {
            let mut o = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&tmp)?;
            o.write_all(&data)?;
        }
        if !matches!(b.get("last"), Some(Value::Bool(true))) {
            let size = fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0) as i64;
            return Ok(ApiResponse::json(200, &json!({"ok": true, "size": size})));
        }
        let res = self.install_geo(&tmp, &n)?;
        Ok(ApiResponse::json(
            200,
            &json!({"ok": res == "OK", "result": res}),
        ))
    }

    // ------------------------------------------------------------ installed apps

    fn apps(&self) -> Result<ApiResponse, ApiError> {
        let now = self.now();
        let cached = {
            let g = self.apps_cache.lock().unwrap_or_else(|e| e.into_inner());
            match g.as_ref() {
                Some((c, at)) if now - *at <= 30_000 => Some(c.clone()),
                _ => None,
            }
        };
        let c = match cached {
            Some(c) => c,
            None => {
                let c = self.engine.apps_json();
                *self.apps_cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((c.clone(), now));
                c
            }
        };
        let apps_json = if c.is_empty() { "[]" } else { c.as_str() };
        let mut o = remote_json::parse_object(&format!("{{\"apps\":{apps_json}}}"))?;
        o.insert("ok".into(), Value::Bool(true));
        Ok(ApiResponse::json(200, &Value::Object(o)))
    }

    fn app_icon(&self, pkg: &str) -> ApiResponse {
        if utf16_len(pkg) > 200 || !pkg_re().is_match(pkg) {
            return ApiResponse::error(400, "bad package name");
        }
        match self.engine.app_icon(pkg) {
            Some(png) if !png.is_empty() => ApiResponse::bytes("image/png", png),
            _ => ApiResponse::error(404, "no icon"),
        }
    }

    // ---------------------------------------------------------------- traffic

    fn traffic(&self, r: &ApiRequest) -> Result<ApiResponse, ApiError> {
        let Some(rd) = self.engine.rundir() else {
            return Ok(ApiResponse::error(501, "Traffic Monitor needs root mode"));
        };
        if r.method == "GET" {
            let x = self.engine.traffic("traffic_poll");
            if x.code != 0 {
                return Ok(ApiResponse::json(
                    200,
                    &json!({"ok": false, "text": "", "err": x.err}),
                ));
            }
            let f = rd.join("traffic");
            let mut t = String::new();
            let meta = fs::metadata(&f).ok();
            if let Some(m) = meta {
                if m.is_file() && m.len() < TRAFFIC_WINDOW {
                    match fs::read(&f) {
                        Ok(bytes) => t = String::from_utf8_lossy(&bytes).into_owned(),
                        Err(_) => return Ok(ApiResponse::error(500, "cannot read the snapshot")),
                    }
                }
            }
            return Ok(ApiResponse::json(200, &json!({"ok": true, "text": t})));
        }
        if r.method != "POST" {
            return Ok(ApiResponse::error(405, "method not allowed"));
        }
        let b = remote_json::parse_object(&r.body)?;
        let verb = str_field(&b, "verb");
        let mut args: Vec<String> = Vec::new();
        if let Some(Value::Array(items)) = b.get("args") {
            for o in items {
                let Some(s) = o.as_str() else {
                    return Ok(ApiResponse::error(400, "args must be strings"));
                };
                args.push(s.to_string());
            }
        }
        let Some(line) = build_traffic_line(&verb, &args) else {
            return Ok(ApiResponse::error(400, "bad traffic verb or arguments"));
        };
        let x = self.engine.traffic(&line);
        Ok(ApiResponse::json(
            200,
            &json!({
                "ok": x.code == 0,
                "code": x.code as i64,
                "out": x.out,
                "err": x.err,
            }),
        ))
    }
}

// ------------------------------------------------------------------ pure helpers

/// `RemoteApi.buildTrafficLine`: the one place where client text becomes part
/// of a service request; strict patterns only.
pub fn build_traffic_line(verb: &str, args: &[String]) -> Option<String> {
    if TRAFFIC_PLAIN.contains(&verb) {
        return if args.is_empty() {
            Some(verb.to_string())
        } else {
            None
        };
    }
    if TRAFFIC_MAC.contains(&verb) {
        return if args.len() == 1 && mac_re().is_match(&args[0]) {
            Some(format!("{} {}", verb, args[0]))
        } else {
            None
        };
    }
    if TRAFFIC_MAC_NUM.contains(&verb) {
        return if args.len() == 2 && mac_re().is_match(&args[0]) && num_re().is_match(&args[1]) {
            Some(format!("{} {} {}", verb, args[0], args[1]))
        } else {
            None
        };
    }
    if TRAFFIC_NUM.contains(&verb) {
        return if args.len() == 1 && num_re().is_match(&args[0]) {
            Some(format!("{} {}", verb, args[0]))
        } else {
            None
        };
    }
    None
}

/// `RemoteApi.checkProbeConfig`: validates the page-built probe config of one
/// node and re-serialises it so what runs is what was checked.
///
/// Either no inbound plus an observatory-only API on
/// `127.17.1.(10+slot):(21000+slot)`, or one SOCKS inbound there. Nothing else
/// is accepted (no other listener, no file logs). `strip_marks` is for
/// non-root mode, where the probe runs as the app and may not set `SO_MARK`.
pub fn check_probe_config(
    b64: &str,
    slot: i32,
    obs: bool,
    strip_marks: bool,
) -> Result<String, ProbeConfigError> {
    let illegal = |m: &str| Err(ProbeConfigError::Illegal(m.to_string()));
    if b64.is_empty() || utf16_len(b64) > MAX_PROBE_CONFIG * 4 / 3 + 8 {
        return illegal("bad config");
    }
    let Ok(raw) = b64_decode_java(b64) else {
        return illegal("bad config");
    };
    let text = String::from_utf8_lossy(&raw);
    let mut cfg = match remote_json::parse_object(&text) {
        Ok(c) => c,
        Err(e) => return Err(ProbeConfigError::Parse(e)),
    };
    let ip = format!("127.17.1.{}", 10 + slot);
    let port = 21000 + slot as i64;
    if obs {
        if let Some(inb) = cfg.get("inbounds") {
            if !inb.is_null() {
                let empty_list = matches!(inb, Value::Array(a) if a.is_empty());
                if !empty_list {
                    return illegal("probe config must have no inbound");
                }
            }
        }
        let Some(Value::Object(api)) = cfg.get("api") else {
            return illegal("probe config needs the observatory API");
        };
        let listen_ok =
            matches!(api.get("listen"), Some(Value::String(s)) if *s == format!("{ip}:{port}"));
        let services_ok = matches!(api.get("services"), Some(Value::Array(sv)) if sv.len() == 1 && sv[0] == Value::String("ObservatoryService".into()));
        if !listen_ok || !services_ok {
            return illegal("probe API must be the observatory on its own address");
        }
    } else {
        let Some(Value::Array(inb)) = cfg.get("inbounds") else {
            return illegal("probe config needs exactly one inbound");
        };
        if inb.len() != 1 || !inb[0].is_object() {
            return illegal("probe config needs exactly one inbound");
        }
        let i = inb[0].as_object().unwrap();
        let proto_ok = matches!(i.get("protocol"), Some(Value::String(s)) if s == "socks");
        let listen_ok = matches!(i.get("listen"), Some(Value::String(s)) if *s == ip);
        let port_ok = matches!(i.get("port"), Some(Value::Number(n)) if number_to_long(n) == port);
        if !proto_ok || !listen_ok || !port_ok {
            return illegal("probe inbound must be SOCKS on its own address");
        }
        cfg.remove("api");
    }
    cfg.insert("log".into(), json!({"loglevel": "none"}));
    let mut v = Value::Object(cfg);
    if strip_marks {
        strip_sockopt_marks(&mut v);
    }
    Ok(remote_json::write(&v))
}

/// Removes every `sockopt.mark` recursively (non-root node probes).
pub fn strip_sockopt_marks(v: &mut Value) {
    match v {
        Value::Array(items) => {
            for x in items {
                strip_sockopt_marks(x);
            }
        }
        Value::Object(m) => {
            if let Some(Value::Object(sockopt)) = m.get_mut("sockopt") {
                sockopt.remove("mark");
            }
            for x in m.values_mut() {
                strip_sockopt_marks(x);
            }
        }
        _ => {}
    }
}

/// `RemoteApi.writeAtomic`: temp file in the same directory, fsync, atomic
/// rename over the target.
pub fn write_atomic(f: &Path, data: &[u8]) -> std::io::Result<()> {
    let parent = f.parent().unwrap_or_else(|| Path::new(""));
    let name = f
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let tmp = parent.join(format!("{name}.tmp.{nanos:x}"));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if fs::rename(&tmp, f).is_err() {
        // Windows cannot rename over an existing file.
        let _ = fs::remove_file(f);
        if let Err(e) = fs::rename(&tmp, f) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    }
    Ok(())
}

/// Like Java `File.getCanonicalFile()`: resolves symlinks when the path
/// exists, and still normalises an absolute path when the directory has not
/// been created yet (so `/api/geo/install` before any download answers
/// `400 unknown download` rather than an I/O error).
fn canonical_or_absolute(p: &Path) -> std::io::Result<PathBuf> {
    match fs::canonicalize(p) {
        Ok(c) => Ok(c),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::path::absolute(p),
        Err(e) => Err(e),
    }
}

fn move_replace(src: &Path, dst: &Path) -> std::io::Result<()> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    let _ = fs::remove_file(dst);
    fs::rename(src, dst)
}

fn make_world_readable_exec(d: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(d) {
            let mode = meta.permissions().mode() | 0o555;
            let _ = fs::set_permissions(d, fs::Permissions::from_mode(mode));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = d;
    }
}

fn read_full(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

fn same_content(a: &Path, b: &Path) -> std::io::Result<bool> {
    let mut fa = fs::File::open(a)?;
    let mut fb = fs::File::open(b)?;
    let mut pa = [0u8; 64 << 10];
    let mut pb = [0u8; 64 << 10];
    loop {
        let na = read_full(&mut fa, &mut pa)?;
        if na == 0 {
            return Ok(read_full(&mut fb, &mut pb)? == 0);
        }
        let nb = read_full(&mut fb, &mut pb)?;
        if nb != na || pa[..na] != pb[..nb] {
            return Ok(false);
        }
    }
}

fn small_file(f: &Path) -> String {
    if fs::metadata(f).map(|m| m.is_file()).unwrap_or(false) {
        match fs::read(f) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(_) => String::new(), // replaced by the service while being read
        }
    } else {
        String::new()
    }
}

fn name_of(b: &Map<String, Value>, key: &str) -> Option<String> {
    match b.get(key) {
        Some(Value::String(s)) if geo_name_re().is_match(s) => Some(s.clone()),
        _ => None,
    }
}

fn str_field(b: &Map<String, Value>, key: &str) -> String {
    match b.get(key) {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

/// `RemoteApi.num`: `o instanceof Number ? longValue() : def`, clamped.
fn num(o: Option<&Value>, def: i64, lo: i64, hi: i64) -> i64 {
    let v = match o {
        Some(Value::Number(n)) => number_to_long(n),
        _ => def,
    };
    v.max(lo).min(hi)
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Java `String.trim`: removes chars <= U+0020 from both ends.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| (c as u32) <= 0x20)
}

fn path_str(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// `Base64.getDecoder().decode` (standard alphabet; unpadded input is
/// accepted like Java's basic decoder).
fn b64_decode_java(s: &str) -> Result<Vec<u8>, ()> {
    STANDARD
        .decode(s)
        .or_else(|_| STANDARD_NO_PAD.decode(s))
        .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_lines_are_strictly_whitelisted() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            build_traffic_line("traffic_poll", &[]).as_deref(),
            Some("traffic_poll")
        );
        assert_eq!(build_traffic_line("traffic_poll", &args(&["x"])), None);
        assert_eq!(
            build_traffic_line("traffic_block", &args(&["aa:bb:cc:dd:ee:ff"])).as_deref(),
            Some("traffic_block aa:bb:cc:dd:ee:ff")
        );
        for bad in [
            vec!["aa:bb;rm -rf /"],
            vec!["AA:BB:CC:DD:EE:FF"],
            vec!["aa:bb:cc:dd:ee"],
            vec!["aa:bb:cc:dd:ee:ff", "extra"],
            vec![],
        ] {
            assert_eq!(
                build_traffic_line("traffic_block", &args(&bad)),
                None,
                "{bad:?}"
            );
        }
        assert_eq!(
            build_traffic_line("traffic_limit", &args(&["aa:bb:cc:dd:ee:ff", "1000"])).as_deref(),
            Some("traffic_limit aa:bb:cc:dd:ee:ff 1000")
        );
        assert_eq!(
            build_traffic_line("traffic_limit", &args(&["aa:bb:cc:dd:ee:ff", "12a"])),
            None
        );
        assert_eq!(
            build_traffic_line(
                "traffic_limit",
                &args(&["aa:bb:cc:dd:ee:ff", "1234567890123"])
            ),
            None
        );
        assert_eq!(
            build_traffic_line("traffic_limit_all", &args(&["1000"])).as_deref(),
            Some("traffic_limit_all 1000")
        );
        assert_eq!(
            build_traffic_line("traffic_limit_all", &args(&["1000", "2"])),
            None
        );
        assert_eq!(build_traffic_line("traffic_block; id", &[]), None);
        assert_eq!(build_traffic_line("start;reboot", &[]), None);
        for v in [
            "traffic_poll",
            "traffic_readonly",
            "traffic_start",
            "traffic_stop",
            "traffic_reset",
        ] {
            assert_eq!(build_traffic_line(v, &[]).as_deref(), Some(v));
        }
        for v in ["traffic_unblock", "traffic_reset_mac"] {
            assert!(build_traffic_line(v, &args(&["aa:bb:cc:dd:ee:ff"])).is_some());
        }
    }

    fn b64(s: &str) -> String {
        STANDARD.encode(s.as_bytes())
    }

    const OBS_CFG: &str = "{\"inbounds\":[],\"api\":{\"tag\":\"api\",\"listen\":\"127.17.1.10:21000\",\"services\":[\"ObservatoryService\"]},\"observatory\":{\"subjectSelector\":[\"proxy\"],\"probeUrl\":\"https://www.gstatic.com/generate_204\"},\"log\":{\"access\":\"/data/evil\"},\"outbounds\":[]}";

    const SOCK_CFG: &str = "{\"inbounds\":[{\"tag\":\"socks-test-in\",\"port\":21000,\"listen\":\"127.17.1.10\",\"protocol\":\"socks\",\"settings\":{\"auth\":\"noauth\",\"udp\":true}}],\"api\":{\"tag\":\"api\",\"listen\":\"0.0.0.0:9999\",\"services\":[\"HandlerService\"]},\"outbounds\":[]}";

    #[test]
    fn probe_config_observatory_validation_and_rewrite() {
        let out = check_probe_config(&b64(OBS_CFG), 0, true, false).unwrap();
        assert!(out.contains("\"loglevel\":\"none\""));
        assert!(!out.contains("evil"));
        // log was replaced in place, keeping its key position (before outbounds)
        let log_pos = out.find("\"log\":{\"loglevel\":\"none\"}").unwrap();
        let out_pos = out.find("\"outbounds\"").unwrap();
        assert!(log_pos < out_pos);
        // key order of the original object is preserved
        assert!(out.starts_with(
            "{\"inbounds\":[],\"api\":{\"tag\":\"api\",\"listen\":\"127.17.1.10:21000\""
        ));

        let bad = [
            OBS_CFG.replace("127.17.1.10:21000", "0.0.0.0:21000"),
            OBS_CFG.replace("\"ObservatoryService\"", "\"HandlerService\""),
            OBS_CFG.replace(
                "\"inbounds\":[]",
                "\"inbounds\":[{\"protocol\":\"socks\",\"listen\":\"0.0.0.0\",\"port\":1080}]",
            ),
            OBS_CFG.replace(
                "\"services\":[\"ObservatoryService\"]",
                "\"services\":[\"ObservatoryService\",\"StatsService\"]",
            ),
            "{\"inbounds\":[]}".to_string(),
            "not json".to_string(),
        ];
        for (i, cfg) in bad.iter().enumerate() {
            let r = check_probe_config(&b64(cfg), 0, true, false);
            assert!(r.is_err(), "case {i}");
        }
        // exact messages
        assert_eq!(
            check_probe_config(&b64(&bad[0]), 0, true, false).unwrap_err(),
            ProbeConfigError::Illegal(
                "probe API must be the observatory on its own address".into()
            )
        );
        assert_eq!(
            check_probe_config(&b64(&bad[1]), 0, true, false).unwrap_err(),
            ProbeConfigError::Illegal(
                "probe API must be the observatory on its own address".into()
            )
        );
        assert_eq!(
            check_probe_config(&b64(&bad[2]), 0, true, false).unwrap_err(),
            ProbeConfigError::Illegal("probe config must have no inbound".into())
        );
        assert_eq!(
            check_probe_config(&b64(&bad[3]), 0, true, false).unwrap_err(),
            ProbeConfigError::Illegal(
                "probe API must be the observatory on its own address".into()
            )
        );
        assert_eq!(
            check_probe_config(&b64(&bad[4]), 0, true, false).unwrap_err(),
            ProbeConfigError::Illegal("probe config needs the observatory API".into())
        );
        assert!(matches!(
            check_probe_config(&b64(&bad[5]), 0, true, false).unwrap_err(),
            ProbeConfigError::Parse(_)
        ));
        // slot must match the address
        assert_eq!(
            check_probe_config(&b64(OBS_CFG), 1, true, false).unwrap_err(),
            ProbeConfigError::Illegal(
                "probe API must be the observatory on its own address".into()
            )
        );
        // bad base64 / empty / too long
        for bad_b64 in ["***", "", "AAAA="] {
            assert_eq!(
                check_probe_config(bad_b64, 0, true, false).unwrap_err(),
                ProbeConfigError::Illegal("bad config".into())
            );
        }
        let huge = "A".repeat(MAX_PROBE_CONFIG * 4 / 3 + 9);
        assert_eq!(
            check_probe_config(&huge, 0, true, false).unwrap_err(),
            ProbeConfigError::Illegal("bad config".into())
        );
        // inbounds: null is treated as absent (ok), non-empty map is not
        let null_inb = OBS_CFG.replace("\"inbounds\":[]", "\"inbounds\":null");
        assert!(check_probe_config(&b64(&null_inb), 0, true, false).is_ok());
        let obj_inb = OBS_CFG.replace("\"inbounds\":[]", "\"inbounds\":{}");
        assert_eq!(
            check_probe_config(&b64(&obj_inb), 0, true, false).unwrap_err(),
            ProbeConfigError::Illegal("probe config must have no inbound".into())
        );
    }

    #[test]
    fn probe_config_socks_validation_strips_foreign_api_and_marks() {
        let out = check_probe_config(&b64(SOCK_CFG), 0, false, false).unwrap();
        assert!(
            !out.contains("9999") && !out.contains("HandlerService") && !out.contains("\"api\"")
        );
        assert!(out.contains("\"loglevel\":\"none\""));

        let bad_inbounds = SOCK_CFG.replace("127.17.1.10\"", "0.0.0.0\"");
        assert_eq!(
            check_probe_config(&b64(&bad_inbounds), 0, false, false).unwrap_err(),
            ProbeConfigError::Illegal("probe inbound must be SOCKS on its own address".into())
        );
        let two = SOCK_CFG.replace(
            "\"inbounds\":[",
            "\"inbounds\":[{\"protocol\":\"http\",\"port\":8080,\"listen\":\"0.0.0.0\"},",
        );
        assert_eq!(
            check_probe_config(&b64(&two), 0, false, false).unwrap_err(),
            ProbeConfigError::Illegal("probe config needs exactly one inbound".into())
        );
        let empty = SOCK_CFG.replace(
            "\"inbounds\":[{\"tag\":\"socks-test-in\",\"port\":21000,\"listen\":\"127.17.1.10\",\"protocol\":\"socks\",\"settings\":{\"auth\":\"noauth\",\"udp\":true}}]",
            "\"inbounds\":[]",
        );
        assert_eq!(
            check_probe_config(&b64(&empty), 0, false, false).unwrap_err(),
            ProbeConfigError::Illegal("probe config needs exactly one inbound".into())
        );
        let not_proto = SOCK_CFG.replace("\"protocol\":\"socks\"", "\"protocol\":\"http\"");
        assert!(check_probe_config(&b64(&not_proto), 0, false, false).is_err());
        let wrong_port = SOCK_CFG.replace("\"port\":21000", "\"port\":21001");
        assert!(check_probe_config(&b64(&wrong_port), 0, false, false).is_err());
        let float_port = SOCK_CFG.replace("\"port\":21000", "\"port\":21000.0");
        assert!(check_probe_config(&b64(&float_port), 0, false, false).is_ok());

        let with_mark = "{\"inbounds\":[{\"tag\":\"socks-test-in\",\"port\":21000,\"listen\":\"127.17.1.10\",\"protocol\":\"socks\"}],\"outbounds\":[{\"tag\":\"proxy\",\"streamSettings\":{\"sockopt\":{\"mark\":255,\"tcpFastOpen\":true}}}]}";
        let kept = check_probe_config(&b64(with_mark), 0, false, false).unwrap();
        let stripped = check_probe_config(&b64(with_mark), 0, false, true).unwrap();
        assert!(kept.contains("\"mark\":255"));
        assert!(!stripped.contains("\"mark\"") && stripped.contains("tcpFastOpen"));
        assert!(!stripped.contains("255"));
    }
}
