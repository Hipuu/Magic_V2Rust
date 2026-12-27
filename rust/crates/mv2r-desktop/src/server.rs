//! HTTP server (`api.go`, `main.go`, `geo.go`, `net.go`, `obs.go`):
//! browser guard, manual Go-ServeMux-compatible routing, REST handlers,
//! static file serving with remote shim injection, probes and geo routes.

use crate::engine::{bind_outbounds, start_by_user, stop_by_user, Engine, State};
use crate::geo::{download_geo, geo_delete, geo_install, geo_list_text, geo_rename};
use crate::json::{go_marshal_compact, go_quote};
use crate::net::{
    is_link_local_unicast, is_loopback, is_unspecified, parse_ip, split_host_port, TUN_NAME,
};
use crate::obs::wait_observatory;
use crate::paths::{rand_hex, Paths};
use crate::util::{b64_std_decode, b64_std_encode, ensure_tls_provider, write_file_mode};
use axum::body::Body;
use axum::extract::{Request, State as AxumState};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::Router;
use percent_encoding::percent_decode_str;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;

pub const MAX_BODY: usize = 8 << 20;
pub const PROBE_START_DELAY: Duration = Duration::from_millis(500);
const PROBE_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// `passwordMode`: set when the panel has a login (`/api/info` reports it as
/// `auth`).
static PASSWORD_MODE: AtomicBool = AtomicBool::new(false);

pub fn password_mode() -> bool {
    PASSWORD_MODE.load(Ordering::SeqCst)
}

pub fn set_password_mode(on: bool) {
    PASSWORD_MODE.store(on, Ordering::SeqCst);
}

/// Go's `runtime.GOOS` value (`darwin` instead of Rust's `macos`).
pub fn go_os() -> &'static str {
    if cfg!(target_os = "macos") {
        "darwin"
    } else {
        std::env::consts::OS
    }
}

/// Route hooks that tests can replace so no real network / browser / process
/// enumeration is needed.
#[derive(Clone)]
pub struct Hooks {
    pub addr_text: Arc<dyn Fn() -> String + Send + Sync>,
    pub tun_counters: Arc<dyn Fn() -> (u64, u64, bool) + Send + Sync>,
    pub process_names: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    pub iface_names: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    pub open_browser: Arc<dyn Fn(&str) + Send + Sync>,
}

impl Default for Hooks {
    fn default() -> Self {
        Self {
            addr_text: Arc::new(crate::net::addr_text),
            tun_counters: Arc::new(crate::net::tun_counters),
            process_names: Arc::new(crate::net::process_names),
            iface_names: Arc::new(crate::net::iface_names),
            open_browser: Arc::new(crate::net::open_browser),
        }
    }
}

pub struct AppState {
    pub paths: Paths,
    pub engine: Engine,
    pub csrf: String,
    pub probes: Mutex<HashMap<String, oneshot::Sender<()>>>,
    pub hooks: Hooks,
}

impl AppState {
    pub fn new(paths: Paths, engine: Engine, csrf: impl Into<String>) -> Self {
        Self {
            paths,
            engine,
            csrf: csrf.into(),
            probes: Mutex::new(HashMap::new()),
            hooks: Hooks::default(),
        }
    }
}

#[derive(Clone)]
struct GuardedState {
    app: Arc<AppState>,
    host_port: String,
    token: String,
}

/// The unguarded application handler (`appHandler`), used by tests and by a
/// native WebView host.
pub fn app_router(state: Arc<AppState>) -> Router {
    Router::new().fallback(handle_app).with_state(state)
}

/// The browser-mode handler (`guard(appHandler())`): Host check, `?token=`
/// cookie redirect, `mv` cookie auth, `X-MV-CSRF` on non-GET, 8 MiB body cap.
pub fn guarded_router(
    state: Arc<AppState>,
    host_port: impl Into<String>,
    token: impl Into<String>,
) -> Router {
    let guarded = GuardedState {
        app: state,
        host_port: host_port.into(),
        token: token.into(),
    };
    Router::new().fallback(handle_guarded).with_state(guarded)
}

async fn handle_app(AxumState(state): AxumState<Arc<AppState>>, req: Request) -> Response {
    let method = req.method().clone();
    let res = dispatch_app(&state, req).await;
    finish_head(&method, res)
}

async fn handle_guarded(AxumState(g): AxumState<GuardedState>, req: Request) -> Response {
    let method = req.method().clone();
    let res = guard_inner(&g, req).await;
    finish_head(&method, res)
}

pub(crate) fn finish_head(method: &Method, mut res: Response) -> Response {
    if method == Method::HEAD {
        *res.body_mut() = Body::empty();
    }
    res
}

async fn guard_inner(g: &GuardedState, req: Request) -> Response {
    if request_host(&req) != g.host_port {
        return http_error("bad host", 403);
    }
    let decoded_path = percent_decode_str(req.uri().path()).decode_utf8_lossy();
    if decoded_path == "/"
        && find_query_param(req.uri().query(), "token").as_deref() == Some(g.token.as_str())
    {
        let cookie = format!("mv={}; Path=/; HttpOnly; SameSite=Strict", g.token);
        let mut res = http_redirect(req.method(), "/index.html", 302);
        if let Ok(v) = HeaderValue::from_str(&cookie) {
            res.headers_mut().insert(header::SET_COOKIE, v);
        }
        return res;
    }
    if cookie_value(req.headers(), "mv").as_deref() != Some(g.token.as_str()) {
        return http_error("open the URL printed by magicv2ray-pc", 401);
    }
    if req.method().as_str() != "GET" {
        let got = req
            .headers()
            .get("x-mv-csrf")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if got != g.app.csrf {
            return http_error("csrf", 403);
        }
    }
    dispatch_app(&g.app, req).await
}

fn request_host(req: &Request) -> String {
    if let Some(h) = req.headers().get(header::HOST) {
        if let Ok(s) = h.to_str() {
            return s.to_string();
        }
    }
    if let Some(a) = req.uri().authority() {
        return a.as_str().to_string();
    }
    String::new()
}

pub(crate) fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for hv in headers.get_all(header::COOKIE).iter() {
        let Ok(s) = hv.to_str() else {
            continue;
        };
        for part in s.split(';') {
            let part = part.trim();
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            if k.trim() == name {
                let v = v.trim();
                let unquoted = if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
                    &v[1..v.len() - 1]
                } else {
                    v
                };
                return Some(unquoted.to_string());
            }
        }
    }
    None
}

fn find_query_param(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    form_urlencoded::parse(q.as_bytes())
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

pub(crate) fn json_reply(status: u16, value: &Value) -> Response {
    let body = format!("{}\n", go_marshal_compact(value));
    let len = body.len();
    let mut res = Response::new(Body::from(body));
    *res.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, v);
    }
    res
}

fn ok_reply(mut map: Map<String, Value>) -> Response {
    map.insert("ok".to_string(), Value::Bool(true));
    json_reply(200, &Value::Object(map))
}

fn ok_empty() -> Response {
    ok_reply(Map::new())
}

pub(crate) fn http_error(msg: &str, code: u16) -> Response {
    let body = format!("{msg}\n");
    let len = body.len();
    let mut res = Response::new(Body::from(body));
    *res.status_mut() = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, v);
    }
    res
}

fn status_text(code: u16) -> &'static str {
    match code {
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        _ => "",
    }
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Go's `http.Redirect(w, r, url, code)`.
pub(crate) fn http_redirect(method: &Method, location: &str, code: u16) -> Response {
    let is_get = *method == Method::GET;
    let is_head = *method == Method::HEAD;
    let body = if is_get {
        format!(
            "<a href=\"{}\">{}</a>.\n\n",
            html_escape(location),
            status_text(code)
        )
    } else {
        String::new()
    };
    let mut res = Response::new(Body::from(body.clone()));
    *res.status_mut() = StatusCode::from_u16(code).unwrap_or(StatusCode::FOUND);
    let headers = res.headers_mut();
    if let Ok(v) = HeaderValue::from_str(location) {
        headers.insert(header::LOCATION, v);
    }
    if is_get || is_head {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
    }
    if let Ok(v) = HeaderValue::from_str(&body.len().to_string()) {
        headers.insert(header::CONTENT_LENGTH, v);
    }
    res
}

/// Go's `localRedirect`: 301 with Location only, no body.
fn local_redirect(location: &str) -> Response {
    let mut res = Response::new(Body::empty());
    *res.status_mut() = StatusCode::MOVED_PERMANENTLY;
    if let Ok(v) = HeaderValue::from_str(location) {
        res.headers_mut().insert(header::LOCATION, v);
    }
    res
}

fn with_query(path: &str, query: &str) -> String {
    if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    }
}

/// Go's `path.Clean` on the escaped request path, plus preserving a trailing
/// slash like `cleanPath` in net/http.
pub fn clean_path(p: &str) -> String {
    if p.is_empty() {
        return "/".to_string();
    }
    let owned;
    let p = if p.starts_with('/') {
        p
    } else {
        owned = format!("/{p}");
        &owned
    };
    let trailing = p.ends_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            x => parts.push(x),
        }
    }
    let mut res = format!("/{}", parts.join("/"));
    if trailing && res != "/" {
        res.push('/');
    }
    res
}

fn path_segments(raw_path: &str) -> Vec<String> {
    raw_path
        .split('/')
        .skip(1)
        .map(|s| percent_decode_str(s).decode_utf8_lossy().into_owned())
        .collect()
}

pub(crate) async fn dispatch_app(state: &Arc<AppState>, req: Request) -> Response {
    let method = req.method().clone();
    let raw_path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let cleaned = clean_path(&raw_path);
    if cleaned != raw_path {
        return http_redirect(&method, &with_query(&cleaned, &query), 301);
    }
    if raw_path == "/api" {
        return http_redirect(&method, &with_query("/api/", &query), 301);
    }
    let segs = path_segments(&raw_path);
    let m = method.as_str();
    if m == "GET" || m == "HEAD" {
        match segs.as_slice() {
            [a, b] if a == "api" && b == "session" => return handle_session(state),
            [a, b] if a == "api" && b == "info" => return handle_info(),
            [a, b] if a == "api" && b == "apps" => return handle_apps(state),
            [a, b] if a == "api" && b == "latency" => return handle_latency(state),
            [a, b, c] if a == "api" && b == "net" && c == "addr" => return handle_net_addr(state),
            [a, b, c] if a == "api" && b == "net" && c == "ifaces" => {
                return handle_net_ifaces(state)
            }
            [a, b, c] if a == "api" && b == "traffic" && c == "host" => {
                return handle_traffic_host(state)
            }
            [a, b] if a == "api" && b == "geo" => {
                return json_reply(
                    200,
                    &json!({"ok": true, "text": geo_list_text(&state.paths)}),
                );
            }
            _ => {}
        }
    }
    if m == "POST" {
        match segs.as_slice() {
            [a, b] if a == "api" && b == "resolve" => return handle_resolve(req).await,
            [a, b] if a == "api" && b == "tcping" => return handle_tcping(req).await,
            [a, b] if a == "api" && b == "http" => return handle_http_fetch(req).await,
            [a, b] if a == "api" && b == "open" => return handle_open(state, req).await,
            [a, b, c] if a == "api" && b == "probe" && c == "start" => {
                return handle_probe_start(state, req).await
            }
            [a, b, c] if a == "api" && b == "probe" && c == "stop" => {
                return handle_probe_stop(state, req).await
            }
            [a, b, c] if a == "api" && b == "probe" && c == "obs" => {
                return handle_probe_obs(state, req).await
            }
            [a, b, c] if a == "api" && b == "geo" && c == "delete" => {
                let b = body_map(req).await;
                let name = str_val(&b, "name");
                return geo_done(geo_delete(&state.paths, &name));
            }
            [a, b, c] if a == "api" && b == "geo" && c == "rename" => {
                let b = body_map(req).await;
                let from = str_val(&b, "from");
                let to = str_val(&b, "to");
                return geo_done(geo_rename(&state.paths, &from, &to));
            }
            [a, b, c] if a == "api" && b == "geo" && c == "download" => {
                let b = body_map(req).await;
                return handle_geo_download(state, &b).await;
            }
            [a, b, c] if a == "api" && b == "geo" && c == "install" => {
                let b = body_map(req).await;
                let src = str_val(&b, "src");
                let name = str_val(&b, "name");
                return geo_done(geo_install(&state.paths, &src, &name));
            }
            _ => {}
        }
    }
    // Patterns registered without a method.
    if segs.len() == 3 && segs[0] == "api" && segs[1] == "proxy" && !segs[2].is_empty() {
        return handle_proxy(state, &segs[2], req).await;
    }
    if segs.len() == 3 && segs[0] == "api" && segs[1] == "files" && !segs[2].is_empty() {
        return handle_files(state, &segs[2], req).await;
    }
    if segs.len() == 2 && segs[0] == "api" && segs[1] == "log" {
        return handle_log(state, req).await;
    }
    if segs.len() >= 2 && segs[0] == "api" {
        return json_reply(
            501,
            &json!({"ok": false, "error": "not available on PC yet"}),
        );
    }
    handle_static(state, req).await
}

fn str_val(m: &Map<String, Value>, k: &str) -> String {
    m.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

fn num_val(m: &Map<String, Value>, k: &str) -> f64 {
    m.get(k).and_then(Value::as_f64).unwrap_or(0.0)
}

async fn body_map(req: Request) -> Map<String, Value> {
    let bytes = match axum::body::to_bytes(req.into_body(), MAX_BODY).await {
        Ok(b) => b,
        Err(_) => return Map::new(),
    };
    let mut de = serde_json::Deserializer::from_slice(&bytes).into_iter::<Value>();
    match de.next() {
        Some(Ok(Value::Object(m))) => m,
        _ => Map::new(),
    }
}

fn handle_session(state: &Arc<AppState>) -> Response {
    ok_reply(Map::from_iter([(
        "csrf".to_string(),
        Value::String(state.csrf.clone()),
    )]))
}

fn handle_info() -> Response {
    ok_reply(Map::from_iter([
        ("mode".to_string(), Value::String("nonroot".to_string())),
        ("platform".to_string(), Value::String("pc".to_string())),
        ("os".to_string(), Value::String(go_os().to_string())),
        ("auth".to_string(), Value::Bool(password_mode())),
        (
            "version".to_string(),
            Value::String(crate::cli::VERSION.to_string()),
        ),
        ("moddir".to_string(), Value::String("/mv/mod".to_string())),
        ("datadir".to_string(), Value::String("/mv/data".to_string())),
        (
            "stubdir".to_string(),
            Value::String("/mv/stubs".to_string()),
        ),
        (
            "socks".to_string(),
            Value::String("127.17.1.3:808".to_string()),
        ),
    ]))
}

async fn handle_proxy(state: &Arc<AppState>, verb: &str, req: Request) -> Response {
    let method = req.method().clone();
    if verb != "status" && method != Method::POST {
        return json_reply(405, &json!({"ok": false}));
    }
    let mut err: Option<String> = None;
    match verb {
        "start" => {
            err = start_by_user(&state.engine, &state.paths).await.err();
        }
        "stop" => {
            stop_by_user(&state.engine, &state.paths).await;
        }
        "restart" | "reload" => {
            state.engine.stop().await;
            err = start_by_user(&state.engine, &state.paths).await.err();
        }
        "reapply" if state.engine.status() == State::Running => {
            state.engine.stop().await;
            err = state.engine.start().await.err();
        }
        _ => {}
    }
    let s = state.engine.status();
    let mut code: i64 = 0;
    let mut msg = String::new();
    if verb == "status" {
        code = s.status_code();
    }
    if let Some(e) = err {
        code = 1;
        msg = e;
        state
            .engine
            .ring()
            .write(format!("[magicv2ray] {msg}\n").as_bytes());
    }
    json_reply(
        200,
        &json!({
            "ok": code == 0,
            "code": code,
            "out": format!("{}\n", s.as_str()),
            "err": msg,
            "state": s.as_str(),
        }),
    )
}

fn data_file_name(key: &str) -> Option<&'static str> {
    Some(match key {
        "profiles" => "profiles.base64",
        "active" => "active_config.txt",
        "settings" => "settings.base64",
        "config" => "config.v3.json",
        "hosts" => "hosts",
        "excludelist" => "excludelist.txt",
        "bypassiface" => "bypassIface.txt",
        "autocheck" => "autocheck_sublist.txt",
        "pending" => "pending_sublist.txt",
        "iphunt" => "ip_hunt.list",
        _ => return None,
    })
}

fn path_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

async fn handle_files(state: &Arc<AppState>, key: &str, req: Request) -> Response {
    let Some(name) = data_file_name(key) else {
        return json_reply(404, &json!({"ok": false, "error": "unknown file"}));
    };
    let p = state.paths.data_dir.join(name);
    let method = req.method().clone();
    let mut err: Option<String> = None;
    match method.as_str() {
        "GET" => match std::fs::read(&p) {
            Ok(b) => {
                let mut m = Map::new();
                m.insert("exists".to_string(), Value::Bool(true));
                m.insert(
                    "content".to_string(),
                    Value::String(String::from_utf8_lossy(&b).into_owned()),
                );
                return ok_reply(m);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut m = Map::new();
                m.insert("exists".to_string(), Value::Bool(false));
                m.insert("content".to_string(), Value::String(String::new()));
                return ok_reply(m);
            }
            Err(e) => err = Some(e.to_string()),
        },
        "PUT" => {
            let b = body_map(req).await;
            match b.get("content") {
                Some(Value::String(s)) => {
                    let tmp = path_with_suffix(&p, ".tmp");
                    match write_file_mode(&tmp, s.as_bytes(), 0o600) {
                        Ok(()) => {
                            if let Err(e) = std::fs::rename(&tmp, &p) {
                                err = Some(e.to_string());
                            }
                        }
                        Err(e) => err = Some(e.to_string()),
                    }
                }
                _ => err = Some("content required".to_string()),
            }
        }
        "DELETE" => match std::fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => err = Some(e.to_string()),
        },
        _ => {}
    }
    if let Some(e) = err {
        return json_reply(500, &json!({"ok": false, "error": e}));
    }
    ok_empty()
}

async fn handle_log(state: &Arc<AppState>, req: Request) -> Response {
    if req.method() == Method::DELETE {
        state.engine.ring().clear();
        return ok_empty();
    }
    let raw = find_query_param(req.uri().query(), "lines");
    let n: i64 = match raw.as_deref().map(str::parse::<i64>) {
        Some(Ok(v)) if (1..=5000).contains(&v) => v,
        _ => 200,
    };
    let text = state.engine.ring().tail(n as usize);
    ok_reply(Map::from_iter([("text".to_string(), Value::String(text))]))
}

async fn handle_resolve(req: Request) -> Response {
    let b = body_map(req).await;
    let host = str_val(&b, "host");
    let ips: Option<Vec<String>> = if host.is_empty() {
        None
    } else {
        match tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((host.as_str(), 0)),
        )
        .await
        {
            Ok(Ok(addrs)) => {
                let mut list: Vec<String> = addrs.map(|a| a.ip().to_string()).collect();
                // Go's LookupHost returns all addresses; keep order but dedup
                // duplicates just in case a resolver repeats an address.
                let mut seen = std::collections::HashSet::new();
                list.retain(|ip| seen.insert(ip.clone()));
                if list.len() > 8 {
                    list.truncate(8);
                }
                Some(list)
            }
            _ => None,
        }
    };
    let ok = ips.as_ref().is_some_and(|v| !v.is_empty());
    let ips_val = match ips {
        Some(v) => json!(v),
        None => Value::Null,
    };
    json_reply(200, &json!({"ok": ok, "ips": ips_val}))
}

fn num_clamp_ms(v: f64, low: f64, high: f64) -> i64 {
    // Go: time.Duration(max(low, min(high, num))) * time.Millisecond
    // Both min/max are float64; converting to time.Duration truncates.
    v.min(high).max(low) as i64
}

async fn handle_tcping(req: Request) -> Response {
    let b = body_map(req).await;
    let mut ms: i64 = -1;
    let timeout_ms = num_clamp_ms(num_val(&b, "timeoutMs"), 200.0, 10000.0).max(0) as u64;
    let port = num_val(&b, "port") as i64;
    let host = str_val(&b, "host");
    for h in host.split(',') {
        let addr = if h.contains(':') {
            format!("[{h}]:{port}")
        } else {
            format!("{h}:{port}")
        };
        let t = Instant::now();
        let dial = tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            tokio::net::TcpStream::connect(addr.as_str()),
        )
        .await;
        if let Ok(Ok(stream)) = dial {
            drop(stream);
            ms = (t.elapsed().as_millis() as i64).max(1);
            break;
        }
    }
    json_reply(200, &json!({"ok": ms >= 0, "ms": ms}))
}

async fn handle_open(state: &Arc<AppState>, req: Request) -> Response {
    let b = body_map(req).await;
    let raw = str_val(&b, "url");
    match url::Url::parse(&raw) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => {
            (state.hooks.open_browser)(u.as_str());
            ok_empty()
        }
        _ => json_reply(400, &json!({"ok": false})),
    }
}

fn handle_apps(state: &Arc<AppState>) -> Response {
    let apps: Vec<Value> = (state.hooks.process_names)()
        .into_iter()
        .map(|n| json!({"packageName": n, "appLabel": n, "isSystem": false}))
        .collect();
    ok_reply(Map::from_iter([("apps".to_string(), Value::Array(apps))]))
}

fn handle_latency(state: &Arc<AppState>) -> Response {
    ok_reply(Map::from_iter([
        ("running".to_string(), Value::Bool(false)),
        ("time".to_string(), Value::String(String::new())),
        ("addr".to_string(), Value::String((state.hooks.addr_text)())),
    ]))
}

fn handle_net_addr(state: &Arc<AppState>) -> Response {
    ok_reply(Map::from_iter([(
        "text".to_string(),
        Value::String((state.hooks.addr_text)()),
    )]))
}

fn handle_net_ifaces(state: &Arc<AppState>) -> Response {
    let text = (state.hooks.iface_names)().join("\n");
    ok_reply(Map::from_iter([("text".to_string(), Value::String(text))]))
}

fn handle_traffic_host(state: &Arc<AppState>) -> Response {
    let (tx, rx, up) = (state.hooks.tun_counters)();
    json_reply(
        200,
        &json!({"ok": up, "iface": TUN_NAME, "tx": tx, "rx": rx}),
    )
}

fn geo_done(result: &str) -> Response {
    json_reply(200, &json!({"ok": result == "OK", "result": result}))
}

async fn handle_geo_download(state: &Arc<AppState>, b: &Map<String, Value>) -> Response {
    let raw = str_val(b, "url");
    let result = match url::Url::parse(&raw) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => {
            download_geo(&state.paths, u.as_str()).await
        }
        _ => Err("bad URL".to_string()),
    };
    match result {
        Ok(path) => json_reply(
            200,
            &json!({"ok": true, "code": 0, "path": path, "meta": "{\"ok\":true}"}),
        ),
        Err(e) => {
            let meta = format!("{{\"ok\":false,\"error\":{}}}", go_quote(&e));
            json_reply(
                200,
                &json!({"ok": false, "code": 1, "path": "", "meta": meta}),
            )
        }
    }
}

async fn handle_probe_start(state: &Arc<AppState>, req: Request) -> Response {
    let b = body_map(req).await;
    let raw_config = str_val(&b, "config");
    let slot = num_val(&b, "slot") as i64;
    let h = format!("p{slot}");
    let p = state.paths.data_dir.join(format!("probe-{h}.json"));
    let mut child: Option<tokio::process::Child> = None;
    let mut err: Option<String> = None;
    match b64_std_decode(&raw_config) {
        Err(e) => err = Some(e),
        Ok(mut cfg) => {
            if state.engine.status() == State::Running {
                cfg = bind_outbounds(&cfg, &state.engine.physical());
            }
            if let Err(e) = write_file_mode(&p, &cfg, 0o600) {
                err = Some(e.to_string());
            } else {
                let mut cmd = (state.engine.command_builder())(&p);
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                match cmd.spawn() {
                    Ok(c) => child = Some(c),
                    Err(e) => err = Some(e.to_string()),
                }
            }
        }
    }
    if let Some(e) = err {
        return json_reply(500, &json!({"ok": false, "error": e}));
    }
    let Some(child) = child else {
        return json_reply(500, &json!({"ok": false, "error": "probe failed to start"}));
    };
    let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
    {
        let mut probes = state.probes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = probes.remove(&h) {
            let _ = old.send(());
        }
        probes.insert(h.clone(), cancel_tx);
    }
    let _waiter = spawn_child_waiter(child, cancel_rx);
    tokio::time::sleep(PROBE_START_DELAY).await;
    ok_reply(Map::from_iter([("handle".to_string(), Value::String(h))]))
}

fn spawn_child_waiter(
    mut child: tokio::process::Child,
    mut cancel_rx: oneshot::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {}
                Err(_) => break,
            }
            tokio::select! {
                _ = &mut cancel_rx => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                    break;
                }
                _ = tokio::time::sleep(PROBE_POLL_INTERVAL) => {}
            }
        }
    })
}

async fn handle_probe_stop(state: &Arc<AppState>, req: Request) -> Response {
    let b = body_map(req).await;
    let h = str_val(&b, "handle");
    {
        let mut probes = state.probes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sender) = probes.remove(&h) {
            let _ = sender.send(());
        }
    }
    ok_empty()
}

fn parse_obs_listen(cfg: &[u8]) -> Result<String, ()> {
    let v: Value = serde_json::from_slice(cfg).map_err(|_| ())?;
    match v {
        Value::Null => Ok(String::new()),
        Value::Object(map) => match map.get("api") {
            None | Some(Value::Null) => Ok(String::new()),
            Some(Value::Object(api)) => match api.get("listen") {
                None | Some(Value::Null) => Ok(String::new()),
                Some(Value::String(s)) => Ok(s.clone()),
                Some(_) => Err(()),
            },
            Some(_) => Err(()),
        },
        _ => Err(()),
    }
}

async fn handle_probe_obs(state: &Arc<AppState>, req: Request) -> Response {
    let b = body_map(req).await;
    let raw_cfg = str_val(&b, "config");
    let decoded = match b64_std_decode(&raw_cfg) {
        Ok(d) => d,
        Err(_) => return json_reply(400, &json!({"ok": false, "error": "bad config"})),
    };
    let listen = match parse_obs_listen(&decoded) {
        Ok(l) => l,
        Err(()) => return json_reply(400, &json!({"ok": false, "error": "bad config"})),
    };
    let loopback_ok = match split_host_port(&listen) {
        Ok((host, _port)) => match parse_ip(&host) {
            Some(ip) => is_loopback(ip),
            None => false,
        },
        Err(_) => false,
    };
    if !loopback_ok {
        return json_reply(
            400,
            &json!({"ok": false, "error": "api must listen on loopback"}),
        );
    }
    let mut cfg = decoded;
    if state.engine.status() == State::Running {
        cfg = bind_outbounds(&cfg, &state.engine.physical());
    }
    let hex = match rand_hex() {
        Ok(h) => h,
        Err(e) => return json_reply(500, &json!({"ok": false, "error": e})),
    };
    let p = state
        .paths
        .data_dir
        .join(format!("obs-{}.json", &hex[..12]));
    if let Err(e) = write_file_mode(&p, &cfg, 0o600) {
        return json_reply(500, &json!({"ok": false, "error": e.to_string()}));
    }
    let mut cmd = (state.engine.command_builder())(&p);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&p);
            return json_reply(500, &json!({"ok": false, "error": e.to_string()}));
        }
    };
    let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
    let waiter = spawn_child_waiter(child, cancel_rx);
    let wait_ms = num_clamp_ms(num_val(&b, "waitMs"), 1000.0, 30000.0).max(0) as u64;
    let wait = Duration::from_millis(wait_ms);
    let out = wait_observatory(&listen, wait).await;
    let _ = cancel_tx.send(());
    let _ = waiter.await;
    let _ = std::fs::remove_file(&p);
    json_reply(200, &json!({"ok": true, "out": out}))
}

// ---------------------------------------------------------------------------
// /api/http

#[derive(Debug)]
struct RestrictedResolver;

impl reqwest::dns::Resolve for RestrictedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let host = name.as_str().to_string();
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            let allowed: Vec<SocketAddr> = addrs
                .into_iter()
                .filter(|a| {
                    !(is_loopback(a.ip())
                        || is_link_local_unicast(a.ip())
                        || is_unspecified(a.ip()))
                })
                .collect();
            if allowed.is_empty() {
                return Err(Box::<dyn std::error::Error + Send + Sync>::from(
                    "local address not allowed",
                ));
            }
            Ok(Box::new(allowed.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn error_chain_contains(err: &(dyn std::error::Error + 'static), needle: &str) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.to_string().contains(needle) {
            return true;
        }
        cur = e.source();
    }
    false
}

fn url_error_op(method: &str) -> String {
    if method.is_empty() {
        return "Get".to_string();
    }
    let mut chars = method.chars();
    match chars.next() {
        Some(first) => {
            let rest: String = chars.as_str().to_lowercase();
            format!("{first}{rest}")
        }
        None => "Get".to_string(),
    }
}

fn url_hostname(url: &url::Url) -> String {
    url.host_str()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string()
}

async fn read_response_limited(
    res: &mut reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, String> {
    let mut b = Vec::new();
    while b.len() < limit {
        match res.chunk().await {
            Ok(Some(chunk)) => {
                let take = chunk.len().min(limit - b.len());
                b.extend_from_slice(&chunk[..take]);
            }
            Ok(None) => break,
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(b)
}

async fn handle_http_fetch(req: Request) -> Response {
    let o = body_map(req).await;
    let start = Instant::now();
    let fail = |msg: String| -> Response {
        let meta = go_marshal_compact(&json!({"ok": false, "error": msg}));
        json_reply(200, &json!({"code": 1, "body": "", "meta": meta}))
    };
    let url_str = str_val(&o, "url");
    let parsed = match url::Url::parse(&url_str) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => u,
        _ => return fail("bad URL".to_string()),
    };
    let method_str = {
        let m = str_val(&o, "method");
        if m.is_empty() {
            "GET".to_string()
        } else {
            m
        }
    };
    let method = match reqwest::Method::from_bytes(method_str.as_bytes()) {
        Ok(m) => m,
        Err(e) => return fail(e.to_string()),
    };
    let op = url_error_op(&method_str);
    let socks = str_val(&o, "socks");
    ensure_tls_provider();
    let mut builder = reqwest::Client::builder().no_proxy();
    let mut use_socks = false;
    if !socks.is_empty() {
        let socks_ok = match split_host_port(&socks) {
            Ok((h, _)) => matches!(parse_ip(&h), Some(ip) if is_loopback(ip)),
            Err(_) => false,
        };
        if !socks_ok {
            return fail("SOCKS address not allowed".to_string());
        }
        let hostname = url_hostname(&parsed);
        let local_target = hostname == "localhost"
            || matches!(parse_ip(&hostname), Some(ip) if is_loopback(ip) || is_link_local_unicast(ip));
        if local_target {
            return fail("local address not allowed".to_string());
        }
        match reqwest::Proxy::all(format!("socks5h://{socks}")) {
            Ok(p) => builder = builder.proxy(p),
            Err(e) => return fail(e.to_string()),
        }
        use_socks = true;
    } else {
        let hostname = url_hostname(&parsed);
        let local_target = hostname == "localhost"
            || matches!(parse_ip(&hostname), Some(ip) if is_loopback(ip) || is_link_local_unicast(ip) || is_unspecified(ip));
        if local_target {
            return fail(format!(
                "{op} \"{}\": local address not allowed",
                parsed.as_str()
            ));
        }
        builder = builder.dns_resolver(Arc::new(RestrictedResolver));
    }
    let limit: i64 = if o.contains_key("maxRedirects") {
        let c = num_val(&o, "maxRedirects").clamp(0.0, 5.0);
        c as i64
    } else {
        3
    };
    let timeout_f = num_val(&o, "timeoutMs");
    let timeout_ms = if timeout_f == 0.0 {
        15000.0
    } else {
        timeout_f.min(60000.0)
    };
    let timeout_i = timeout_ms as i64;
    if timeout_i > 0 {
        builder = builder.timeout(Duration::from_millis(timeout_i as u64));
    }
    let no_socks = !use_socks;
    builder = builder.redirect(reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() as i64 > limit {
            return attempt.error("too many redirects");
        }
        if no_socks {
            let h = url_hostname(attempt.url());
            if h == "localhost"
                || matches!(parse_ip(&h), Some(ip) if is_loopback(ip) || is_link_local_unicast(ip) || is_unspecified(ip))
            {
                return attempt.error("local address not allowed");
            }
        }
        attempt.follow()
    }));
    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => return fail(e.to_string()),
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        header::USER_AGENT,
        HeaderValue::from_static("Go-http-client/1.1"),
    );
    if let Some(Value::Object(hs)) = o.get("headers") {
        for (k, v) in hs {
            if let Value::String(s) = v {
                let name = match HeaderName::from_bytes(k.as_bytes()) {
                    Ok(n) => n,
                    Err(e) => return fail(e.to_string()),
                };
                let value = match HeaderValue::from_str(s) {
                    Ok(val) => val,
                    Err(e) => return fail(e.to_string()),
                };
                headers.insert(name, value);
            }
        }
    }
    let reqb = client
        .request(method, parsed.clone())
        .headers(headers)
        .body(str_val(&o, "body"));
    let mut res = match reqb.send().await {
        Ok(r) => r,
        Err(e) => {
            let msg = if error_chain_contains(&e, "local address not allowed") {
                format!("{op} \"{}\": local address not allowed", parsed.as_str())
            } else if error_chain_contains(&e, "too many redirects") {
                format!("{op} \"{}\": too many redirects", parsed.as_str())
            } else {
                format!("{op} \"{}\": {e}", parsed.as_str())
            };
            return fail(msg);
        }
    };
    let ttfb = (start.elapsed().as_millis() as i64).max(1);
    let status = res.status().as_u16();
    let final_url = res.url().to_string();
    let userinfo = res
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let mut hmap = Map::new();
    for (name, value) in res.headers() {
        let lk = name.as_str().to_ascii_lowercase();
        if !hmap.contains_key(&lk) {
            hmap.insert(lk, Value::String(value.to_str().unwrap_or("").to_string()));
        }
    }
    let data = match read_response_limited(&mut res, 16 << 20).await {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    let total_ms = start.elapsed().as_millis() as i64;
    let meta = go_marshal_compact(&json!({
        "ok": true,
        "status": status,
        "url": final_url,
        "finalUrl": final_url,
        "userinfo": userinfo,
        "headers": Value::Object(hmap),
        "size": data.len(),
        "ttfbMs": ttfb,
        "totalMs": total_ms,
    }));
    let text = if str_val(&o, "encoding") == "base64" {
        b64_std_encode(&data)
    } else {
        String::from_utf8_lossy(&data).into_owned()
    };
    json_reply(200, &json!({"code": 0, "body": text, "meta": meta}))
}

// ---------------------------------------------------------------------------
// Static files and index injection

/// Historically injected the remote shim/override scripts into index.html.
/// After the WebUI WASM cut-over the bundle's `webuiInit()` installs both
/// (`remote_shim::install` / `remote_override::init`), so the page is served
/// unchanged; the function stays as the single place `serve_index` passes
/// through.
pub fn inject_index_html(s: String) -> String {
    s
}

fn serve_index(state: &Arc<AppState>) -> Response {
    let path = state.paths.webroot.join("index.html");
    let b = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => return http_error(&e.to_string(), 500),
    };
    let text = inject_index_html(String::from_utf8_lossy(&b).into_owned());
    let len = text.len();
    let mut res = Response::new(Body::from(text));
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, v);
    }
    res
}

async fn handle_static(state: &Arc<AppState>, req: Request) -> Response {
    let raw_path = req.uri().path().to_string();
    let decoded = percent_decode_str(&raw_path)
        .decode_utf8_lossy()
        .into_owned();
    if decoded == "/" || decoded == "/index.html" {
        return serve_index(state);
    }
    let method = req.method().clone();
    let query = req.uri().query().unwrap_or("").to_string();
    serve_file(state, req, &decoded, &method, &query).await
}

async fn serve_file(
    state: &Arc<AppState>,
    req: Request,
    decoded: &str,
    method: &Method,
    query: &str,
) -> Response {
    if decoded.ends_with("/index.html") {
        return local_redirect(&with_query("./", query));
    }
    let cleaned = clean_path(decoded);
    let rel = cleaned.trim_start_matches('/');
    // Go's http.Dir on Windows rejects backslashes and volume separators.
    if rel.contains('\\') || rel.contains(':') {
        return http_error("500 Internal Server Error", 500);
    }
    let mut fs_path = state.paths.webroot.clone();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return http_error("404 page not found", 404);
        }
        fs_path.push(seg);
    }
    let meta = match std::fs::metadata(&fs_path) {
        Ok(m) => m,
        Err(e) => {
            return match e.kind() {
                std::io::ErrorKind::NotFound => http_error("404 page not found", 404),
                std::io::ErrorKind::PermissionDenied => http_error("403 Forbidden", 403),
                _ => http_error("500 Internal Server Error", 500),
            };
        }
    };
    if meta.is_dir() {
        if !decoded.ends_with('/') {
            let base = decoded.rsplit('/').next().unwrap_or("");
            return local_redirect(&with_query(&format!("{base}/"), query));
        }
        let index = fs_path.join("index.html");
        if let Ok(im) = std::fs::metadata(&index) {
            if !im.is_dir() {
                return serve_file_bytes(&index, &im, "", method, req.headers(), true);
            }
        }
        return dir_list(&fs_path, &meta, req.headers());
    }
    if decoded.ends_with('/') {
        let base = decoded
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or("");
        return local_redirect(&with_query(&format!("../{base}"), query));
    }
    serve_file_bytes(&fs_path, &meta, decoded, method, req.headers(), false)
}

fn mime_by_ext(path: &str) -> Option<&'static str> {
    let ext = Path::new(path).extension()?.to_str()?.to_ascii_lowercase();
    Some(match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "wasm" => "application/wasm",
        "txt" => "text/plain; charset=utf-8",
        "xml" => "text/xml; charset=utf-8",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        _ => return None,
    })
}

fn sniff_content_type(data: &[u8]) -> &'static str {
    let sample = &data[..data.len().min(512)];
    let trimmed = sample
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &sample[i..])
        .unwrap_or(&[]);
    let lower = String::from_utf8_lossy(trimmed).to_ascii_lowercase();
    if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
        "text/html; charset=utf-8"
    } else if lower.starts_with("<?xml") {
        "text/xml; charset=utf-8"
    } else if std::str::from_utf8(sample).is_ok() {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

fn set_last_modified(headers: &mut HeaderMap, modtime: Option<SystemTime>) {
    if let Some(mtime) = modtime {
        if let Ok(v) = HeaderValue::from_str(&http_date(mtime)) {
            headers.insert(header::LAST_MODIFIED, v);
        }
    }
}

fn unix_secs(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn valid_civil_date(year: i64, month: i64, day: i64) -> bool {
    if !(1..=12).contains(&month) || year < 1 {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_day).contains(&day)
}

fn parse_hms(s: &str) -> Option<(i64, i64, i64)> {
    let mut parts = s.split(':');
    let h: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let sec: i64 = parts.next()?.parse().ok()?;
    if parts.next().is_some()
        || !(0..=23).contains(&h)
        || !(0..=59).contains(&m)
        || !(0..=59).contains(&sec)
    {
        return None;
    }
    Some((h, m, sec))
}

fn make_http_time(year: i64, month: i64, day: i64, h: i64, m: i64, sec: i64) -> Option<SystemTime> {
    if !valid_civil_date(year, month, day) {
        return None;
    }
    let secs = days_from_civil(year, month, day) * 86400 + h * 3600 + m * 60 + sec;
    if secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(secs as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs()))
    }
}

fn month_from_name(name: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    MONTHS
        .iter()
        .position(|m| m.eq_ignore_ascii_case(name))
        .map(|i| i as i64 + 1)
}

/// Parses the HTTP-date forms accepted by Go's `http.ParseTime`: RFC 1123
/// (the format `Last-Modified` is emitted in), RFC 850 and ANSI C asctime.
fn parse_http_date(s: &str) -> Option<SystemTime> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    // RFC 1123: "Sun, 06 Nov 1994 08:49:37 GMT"
    if let [_, day, mon, year, time, zone] = parts.as_slice() {
        if zone.eq_ignore_ascii_case("GMT") || zone.eq_ignore_ascii_case("UTC") {
            let day: i64 = day.parse().ok()?;
            let month = month_from_name(mon)?;
            let year: i64 = year.parse().ok()?;
            let (h, m, sec) = parse_hms(time)?;
            return make_http_time(year, month, day, h, m, sec);
        }
        return None;
    }
    // RFC 850: "Sunday, 06-Nov-94 08:49:37 GMT"
    if let [_, date, time, zone] = parts.as_slice() {
        if !(zone.eq_ignore_ascii_case("GMT") || zone.eq_ignore_ascii_case("UTC")) {
            return None;
        }
        let date_parts: Vec<&str> = date.split('-').collect();
        if date_parts.len() != 3 {
            return None;
        }
        let d: i64 = date_parts[0].parse().ok()?;
        let month = month_from_name(date_parts[1])?;
        let mut year: i64 = date_parts[2].parse().ok()?;
        if date_parts[2].len() == 2 {
            year += if year >= 69 { 1900 } else { 2000 };
        }
        let (h, m, sec) = parse_hms(time)?;
        return make_http_time(year, month, d, h, m, sec);
    }
    // ANSI C asctime: "Sun Nov  6 08:49:37 1994"
    if let [_, mon, day, time, year] = parts.as_slice() {
        let day: i64 = day.parse().ok()?;
        let month = month_from_name(mon)?;
        let year: i64 = year.parse().ok()?;
        let (h, m, sec) = parse_hms(time)?;
        return make_http_time(year, month, day, h, m, sec);
    }
    None
}

/// Parses a `Range: bytes=...` header into `(start, end)` half-open byte
/// ranges for a resource of `size` bytes. Returns `Err(())` when the header is
/// malformed or has no satisfiable range (Go's `parseRange` → 416).
fn parse_range(header: &str, size: usize) -> Result<Vec<(usize, usize)>, ()> {
    let Some(spec) = header.strip_prefix("bytes=") else {
        return Err(());
    };
    let mut ranges = Vec::new();
    for raw in spec.split(',') {
        let ra = raw.trim();
        if ra.is_empty() {
            continue;
        }
        let Some((start_s, end_s)) = ra.split_once('-') else {
            return Err(());
        };
        let start_s = start_s.trim();
        let end_s = end_s.trim();
        let all_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        if start_s.is_empty() {
            // Suffix form: last N bytes.
            if !all_digits(end_s) {
                return Err(());
            }
            let n: usize = end_s.parse().map_err(|_| ())?;
            if n == 0 || size == 0 {
                continue;
            }
            let start = size.saturating_sub(n);
            ranges.push((start, size));
        } else {
            if !all_digits(start_s) {
                return Err(());
            }
            let start: usize = start_s.parse().map_err(|_| ())?;
            let end = if end_s.is_empty() {
                size
            } else {
                if !all_digits(end_s) {
                    return Err(());
                }
                let end_inclusive: usize = end_s.parse().map_err(|_| ())?;
                if end_inclusive < start {
                    return Err(());
                }
                if end_inclusive >= size {
                    size
                } else {
                    end_inclusive + 1
                }
            };
            if size == 0 || start >= size || end <= start {
                continue;
            }
            ranges.push((start, end.min(size)));
        }
    }
    if ranges.is_empty() {
        return Err(());
    }
    Ok(ranges)
}

fn serve_file_bytes(
    path: &Path,
    meta: &std::fs::Metadata,
    name_hint: &str,
    method: &Method,
    req_headers: &HeaderMap,
    _from_index: bool,
) -> Response {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            return match e.kind() {
                std::io::ErrorKind::NotFound => http_error("404 page not found", 404),
                std::io::ErrorKind::PermissionDenied => http_error("403 Forbidden", 403),
                _ => http_error("500 Internal Server Error", 500),
            };
        }
    };
    let ctype = if name_hint.is_empty() {
        match path.to_str().and_then(mime_by_ext) {
            Some(c) => c,
            None => sniff_content_type(&data),
        }
    } else {
        match mime_by_ext(name_hint) {
            Some(c) => c,
            None => sniff_content_type(&data),
        }
    };
    let len = data.len();
    let modtime = meta.modified().ok().filter(|t| !is_zero_time(*t));
    let is_get_or_head = *method == Method::GET || *method == Method::HEAD;

    // If-Modified-Since: modtime truncated to seconds <= header time -> 304
    // (no body, no Content-Type/Length, Last-Modified kept, like Go's
    // serveContent/writeNotModified).
    if is_get_or_head {
        if let Some(ims) = req_headers
            .get(header::IF_MODIFIED_SINCE)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_http_date)
        {
            if let Some(mt) = modtime {
                if unix_secs(mt) <= unix_secs(ims) {
                    let mut res = Response::new(Body::empty());
                    *res.status_mut() = StatusCode::NOT_MODIFIED;
                    set_last_modified(res.headers_mut(), modtime);
                    return res;
                }
            }
        }
    }

    // Range: honor If-Range only when its date matches Last-Modified.
    let mut range_header = if is_get_or_head {
        req_headers.get(header::RANGE).and_then(|v| v.to_str().ok())
    } else {
        None
    };
    if range_header.is_some() {
        if let Some(ir) = req_headers
            .get(header::IF_RANGE)
            .and_then(|v| v.to_str().ok())
        {
            let honor = match (parse_http_date(ir), modtime) {
                (Some(t), Some(mt)) => unix_secs(mt) == unix_secs(t),
                _ => false,
            };
            if !honor {
                range_header = None;
            }
        }
    }
    if let Some(rh) = range_header {
        return match parse_range(rh, len) {
            Ok(ranges) if ranges.len() == 1 => {
                let (start, end) = ranges[0];
                let slice = &data[start..end];
                let mut res = Response::new(if *method == Method::HEAD {
                    Body::empty()
                } else {
                    Body::from(slice.to_vec())
                });
                *res.status_mut() = StatusCode::PARTIAL_CONTENT;
                let headers = res.headers_mut();
                headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
                headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                if let Ok(v) = HeaderValue::from_str(&format!("bytes {start}-{}/{len}", end - 1)) {
                    headers.insert(header::CONTENT_RANGE, v);
                }
                if let Ok(v) = HeaderValue::from_str(&(end - start).to_string()) {
                    headers.insert(header::CONTENT_LENGTH, v);
                }
                set_last_modified(headers, modtime);
                res
            }
            Ok(ranges) => {
                let boundary = format!(
                    "mv2r-{}",
                    rand_hex().unwrap_or_else(|_| "boundary".to_string())
                );
                let mut body = Vec::new();
                for (i, (start, end)) in ranges.iter().enumerate() {
                    if i > 0 {
                        body.extend_from_slice(b"\r\n");
                    }
                    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
                    body.extend_from_slice(format!("Content-Type: {ctype}\r\n").as_bytes());
                    body.extend_from_slice(
                        format!("Content-Range: bytes {}-{}/{len}\r\n\r\n", start, end - 1)
                            .as_bytes(),
                    );
                    body.extend_from_slice(&data[*start..*end]);
                }
                body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
                let body_len = body.len();
                let mut res = Response::new(if *method == Method::HEAD {
                    Body::empty()
                } else {
                    Body::from(body)
                });
                *res.status_mut() = StatusCode::PARTIAL_CONTENT;
                let headers = res.headers_mut();
                if let Ok(v) =
                    HeaderValue::from_str(&format!("multipart/byteranges; boundary={boundary}"))
                {
                    headers.insert(header::CONTENT_TYPE, v);
                }
                headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                if let Ok(v) = HeaderValue::from_str(&body_len.to_string()) {
                    headers.insert(header::CONTENT_LENGTH, v);
                }
                set_last_modified(headers, modtime);
                res
            }
            Err(()) => {
                let mut res = http_error("invalid range", 416);
                if let Ok(v) = HeaderValue::from_str(&format!("bytes */{len}")) {
                    res.headers_mut().insert(header::CONTENT_RANGE, v);
                }
                res
            }
        };
    }

    let body = if *method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(data)
    };
    let mut res = Response::new(body);
    let headers = res.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, v);
    }
    set_last_modified(headers, modtime);
    res
}

fn is_zero_time(t: SystemTime) -> bool {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() == 0 && d.subsec_nanos() == 0,
        Err(_) => false,
    }
}

fn dir_list(dir: &Path, meta: &std::fs::Metadata, _req_headers: &HeaderMap) -> Response {
    let rd = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return http_error("Error reading directory", 500),
    };
    let mut entries: Vec<(String, bool)> = Vec::new();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
        entries.push((name, is_dir));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut html = String::from(
        "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n",
    );
    for (name, is_dir) in entries {
        let display = if is_dir {
            format!("{name}/")
        } else {
            name.clone()
        };
        let mut href = display.clone();
        href = href
            .replace('%', "%25")
            .replace('?', "%3F")
            .replace('#', "%23");
        html.push_str(&format!(
            "<a href=\"{}\">{}</a>\n",
            href,
            html_escape(&display)
        ));
    }
    html.push_str("</pre>\n");
    let len = html.len();
    let mut res = Response::new(Body::from(html));
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(mtime) = meta.modified() {
        if !is_zero_time(mtime) {
            if let Ok(v) = HeaderValue::from_str(&http_date(mtime)) {
                headers.insert(header::LAST_MODIFIED, v);
            }
        }
    }
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, v);
    }
    res
}

/// RFC 1123 HTTP date in GMT, as Go's `TimeFormat`.
pub fn http_date(t: SystemTime) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    };
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    let weekday = (days + 4).rem_euclid(7) as usize;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        DAYS[weekday],
        d,
        MONTHS[(m - 1) as usize],
        year,
        hour,
        minute,
        second
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_path_matches_go_clean_plus_trailing_slash() {
        assert_eq!(clean_path(""), "/");
        assert_eq!(clean_path("/"), "/");
        assert_eq!(clean_path("//a//b"), "/a/b");
        assert_eq!(clean_path("/a/./b/../c/"), "/a/c/");
        assert_eq!(clean_path("/.."), "/");
        assert_eq!(clean_path("/a/.."), "/");
        assert_eq!(clean_path("/api/"), "/api/");
    }

    #[test]
    fn index_injection_matches_serve_index() {
        // After the WASM cut-over the page is served unchanged: the bundle's
        // webuiInit installs the remote shim and override itself.
        let html = "<html>\n<script type=\"module\" src=\"loader.js\"></script>\n</html>";
        assert_eq!(inject_index_html(html.to_string()), html);
        assert_eq!(inject_index_html("no scripts".into()), "no scripts");
    }

    #[test]
    fn query_param_parsing_like_go_url_query() {
        assert_eq!(
            find_query_param(Some("token=abc"), "token").as_deref(),
            Some("abc")
        );
        assert_eq!(
            find_query_param(Some("a=1&token=a+b%20c"), "token").as_deref(),
            Some("a b c")
        );
        assert_eq!(
            find_query_param(Some("token=one&token=two"), "token").as_deref(),
            Some("one")
        );
        assert_eq!(find_query_param(Some("x=1"), "token"), None);
        assert_eq!(find_query_param(None, "token"), None);
    }

    #[test]
    fn cookie_parsing_finds_first_mv_cookie() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("a=1; mv=abc; b=2"));
        assert_eq!(cookie_value(&h, "mv").as_deref(), Some("abc"));
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("mv=\"q\""));
        assert_eq!(cookie_value(&h, "mv").as_deref(), Some("q"));
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("nomv=1"));
        assert_eq!(cookie_value(&h, "mv"), None);
    }

    #[test]
    fn http_date_formats_rfc1123_gmt() {
        assert_eq!(http_date(UNIX_EPOCH), "Thu, 01 Jan 1970 00:00:00 GMT");
        let t = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert_eq!(http_date(t), "Tue, 14 Nov 2023 22:13:20 GMT");
    }

    #[test]
    fn parse_http_date_roundtrips_rfc1123_and_accepts_legacy_forms() {
        let t = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert_eq!(parse_http_date(&http_date(t)), Some(t));
        assert_eq!(
            parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"),
            Some(UNIX_EPOCH)
        );
        // RFC 850 and ANSI C asctime, as accepted by Go's http.ParseTime.
        assert_eq!(parse_http_date("Tuesday, 14-Nov-23 22:13:20 GMT"), Some(t));
        assert_eq!(parse_http_date("Tue Nov 14 22:13:20 2023"), Some(t));
        // Invalid dates/times are rejected.
        assert_eq!(parse_http_date("not a date"), None);
        assert_eq!(parse_http_date("Tue, 31 Feb 2023 22:13:20 GMT"), None);
        assert_eq!(parse_http_date("Tue, 14 Nov 2023 24:00:00 GMT"), None);
        assert_eq!(parse_http_date("Tue, 14 Nov 2023 22:13:20 PST"), None);
    }

    #[test]
    fn parse_range_handles_single_suffix_open_and_multiple_ranges() {
        assert_eq!(parse_range("bytes=0-3", 10), Ok(vec![(0, 4)]));
        assert_eq!(parse_range("bytes=5-", 10), Ok(vec![(5, 10)]));
        assert_eq!(parse_range("bytes=7-99", 10), Ok(vec![(7, 10)]));
        assert_eq!(parse_range("bytes=-3", 10), Ok(vec![(7, 10)]));
        assert_eq!(parse_range("bytes=-99", 10), Ok(vec![(0, 10)]));
        assert_eq!(parse_range("bytes=0-1, 5-6", 10), Ok(vec![(0, 2), (5, 7)]));
        // No overlap / malformed / wrong unit -> Err (416).
        assert_eq!(parse_range("bytes=10-", 10), Err(()));
        assert_eq!(parse_range("bytes=5-2", 10), Err(()));
        assert_eq!(parse_range("bytes=0-", 0), Err(()));
        assert_eq!(parse_range("bytes=-0", 10), Err(()));
        assert_eq!(parse_range("bytes=abc-def", 10), Err(()));
        assert_eq!(parse_range("items=0-1", 10), Err(()));
    }

    #[test]
    fn num_clamp_matches_go_float_to_duration_conversion() {
        assert_eq!(num_clamp_ms(0.0, 200.0, 10000.0), 200);
        assert_eq!(num_clamp_ms(50.0, 200.0, 10000.0), 200);
        assert_eq!(num_clamp_ms(500.9, 200.0, 10000.0), 500);
        assert_eq!(num_clamp_ms(99999.0, 200.0, 10000.0), 10000);
        assert_eq!(num_clamp_ms(-5.0, 1000.0, 30000.0), 1000);
    }

    #[test]
    fn parse_obs_listen_matches_go_struct_unmarshal() {
        assert_eq!(
            parse_obs_listen(br#"{"api":{"listen":"127.0.0.1:1080"}}"#),
            Ok("127.0.0.1:1080".into())
        );
        assert_eq!(parse_obs_listen(br#"{}"#), Ok("".into()));
        assert_eq!(parse_obs_listen(b"null"), Ok("".into()));
        assert_eq!(parse_obs_listen(br#"{"api":null}"#), Ok("".into()));
        assert_eq!(
            parse_obs_listen(br#"{"api":{"listen":null}}"#),
            Ok("".into())
        );
        assert_eq!(parse_obs_listen(br#"{"api":{"listen":123}}"#), Err(()));
        assert_eq!(parse_obs_listen(br#"{"api":[]}"#), Err(()));
        assert_eq!(parse_obs_listen(b"[]"), Err(()));
        assert_eq!(parse_obs_listen(b"not json"), Err(()));
    }
}
