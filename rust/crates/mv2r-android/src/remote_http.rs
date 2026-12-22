//! Port of `RemoteWebServer.java`: the plain HTTP/1.1 server behind "Expose
//! WebUI" on Android.
//!
//! What it guarantees, in the order a request meets it (same as Java):
//!
//! 1. The server only starts with a switched-on [`RemoteConfig`] that has a
//!    user name and a password hash.
//! 2. Hard limits: 16 KB of headers, 12 MB of body (`Content-Length` only, no
//!    chunked), 15 s socket timeout, 64 concurrent connections and 16 per
//!    client address.
//! 3. Everything except the login page (plus its scripts/icon) and
//!    `POST /api/login` needs a valid session cookie (`mv_session`).
//! 4. A request that changes something must carry the session's CSRF token,
//!    be JSON, and come from the same origin when the browser says where it
//!    comes from.
//! 5. Only a fixed file name pattern is served from the webroot asset source;
//!    there is no file system access from the request path.
//!
//! The HTTP/1.1 framing is hand-rolled (like the Java `ServerSocket` code) so
//! malformed requests produce the exact same statuses and plain-text bodies
//! (400/405/411/413/431/501). The listener uses `tokio` for accept loops and
//! hands each connection to a blocking worker with the Java socket timeouts;
//! the parsing, dispatch and serialization functions are pure and unit-tested
//! in memory.
//!
//! Note: the Android server uses cookie login (`POST /api/login` ->
//! `mv_session`) and an `Origin` check, not the desktop edition's
//! `?token=` / `mv` cookie browser guard (`mv2r-desktop`). This module follows
//! `RemoteWebServer.java` as the source of truth.

use crate::remote_api::{ApiRequest, ApiResponse, RemoteApi};
use crate::remote_auth::{const_eq, Session};
use crate::remote_config::RemoteConfig;
use regex::Regex;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::net::{TcpListener, TcpSocket};

pub const COOKIE: &str = "mv_session";
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_BODY: usize = 12 << 20;
pub const MAX_CONN: usize = 64;
pub const MAX_PER_IP: usize = 16;
pub const SOCKET_TIMEOUT_SECS: u64 = 15;
const PLAIN_TYPE: &str = "text/plain; charset=utf-8";
pub const CSP: &str = "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; \
script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
/// Pages and scripts an anonymous visitor may fetch: the login screen, its
/// stylesheet/icon and the WebUI WASM bootstrap it loads (`loader.js` +
/// `pkg/` bundle), nothing else.
pub const ANON: [&str; 8] = [
    "/login.html",
    "/loader.js",
    "/pkg/mv2r-webui.js",
    "/pkg/mv2r-webui_bg.wasm",
    "/remote-login.css",
    "/favicon.svg",
    "/favicon.png",
    "/apple-touch-icon.png",
];

fn static_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\A/[A-Za-z0-9_-]+(?:[./][A-Za-z0-9_-]+)*\.[A-Za-z0-9]{1,5}\z").unwrap()
    })
}

// ------------------------------------------------------------------ assets

/// Source of the bundled WebUI files (`assets/webroot/<rel>` inside the APK
/// in Java).
pub trait AssetSource: Send + Sync {
    fn read(&self, rel: &str) -> Option<Vec<u8>>;
    fn close(&self) {}
}

/// In-memory assets for tests and embedded use.
#[derive(Default)]
pub struct MemoryAssets {
    files: HashMap<String, Vec<u8>>,
}

impl MemoryAssets {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, rel: impl Into<String>, data: impl Into<Vec<u8>>) -> &mut Self {
        self.files.insert(rel.into(), data.into());
        self
    }
}

impl AssetSource for MemoryAssets {
    fn read(&self, rel: &str) -> Option<Vec<u8>> {
        self.files.get(rel).cloned()
    }
}

/// Directory-backed assets (`<root>/<rel>`), with the Java `ApkAssets` 8 MiB
/// entry limit. Useful for host development and tests against the real
/// `app/src/main/assets/webroot`.
pub struct DirAssets {
    root: PathBuf,
}

impl DirAssets {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
}

impl AssetSource for DirAssets {
    fn read(&self, rel: &str) -> Option<Vec<u8>> {
        if rel.is_empty()
            || rel.starts_with('/')
            || rel.starts_with('\\')
            || rel.contains("..")
            || rel.contains('\\')
            || rel.contains("//")
        {
            return None;
        }
        let path = self.root.join(rel);
        let meta = std::fs::metadata(&path).ok()?;
        if !meta.is_file() || meta.len() > (8 << 20) {
            return None;
        }
        std::fs::read(&path).ok()
    }
}

// ------------------------------------------------------------------ HTTP/1.1 parsing

/// `RemoteWebServer.HttpError`: status + plain-text message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpError {
    pub status: u16,
    pub message: String,
}

impl HttpError {
    fn new(status: u16, message: &str) -> Self {
        Self {
            status,
            message: message.to_string(),
        }
    }
}

/// A parsed HTTP/1.1 request (one request per connection, `Connection: close`).
#[derive(Debug, Clone, Default)]
pub struct HttpRequest {
    pub method: String,
    pub target: String,
    pub path: String,
    pub host: Option<String>,
    pub origin: Option<String>,
    pub content_type: Option<String>,
    pub cookie: Option<String>,
    pub csrf: Option<String>,
    pub content_length: i64,
    pub chunked: bool,
    pub query: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Result of reading one request from a stream.
#[derive(Debug)]
pub enum ParseOutcome {
    /// A complete request was read.
    Request(Box<HttpRequest>),
    /// The peer closed before a full request head (no response is sent).
    Closed,
    /// A protocol error answered with the given status/message.
    Error(HttpError),
    /// Socket I/O error (timeout, reset): the connection is simply closed.
    Io(std::io::Error),
}

fn java_split_space(s: &str) -> Vec<&str> {
    let mut parts: Vec<&str> = s.split(' ').collect();
    while parts.last() == Some(&"") {
        parts.pop();
    }
    parts
}

fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| (c as u32) <= 0x20)
}

fn form_decode(s: &str) -> Result<String, ()> {
    let chars: Vec<char> = s.chars().collect();
    let mut bytes: Vec<u8> = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '+' {
            bytes.push(b' ');
            i += 1;
        } else if c == '%' {
            if i + 2 >= chars.len() {
                return Err(());
            }
            let h1 = chars[i + 1].to_digit(16).ok_or(())?;
            let h2 = chars[i + 2].to_digit(16).ok_or(())?;
            bytes.push((h1 * 16 + h2) as u8);
            i += 3;
        } else {
            let mut buf = [0u8; 4];
            bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            i += 1;
        }
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// `RemoteWebServer.parseQuery`: up to 16 entries, malformed escapes skipped,
/// duplicate keys overwrite the value in place.
pub fn parse_query(qs: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for kv in qs.split('&') {
        let (k, v) = match kv.find('=') {
            Some(e) => (&kv[..e], &kv[e + 1..]),
            None => (kv, ""),
        };
        if !k.is_empty() && out.len() < 16 {
            if let (Ok(dk), Ok(dv)) = (form_decode(k), form_decode(v)) {
                if let Some(slot) = out.iter_mut().find(|(ek, _)| *ek == dk) {
                    slot.1 = dv;
                } else {
                    out.push((dk, dv));
                }
            }
        }
    }
    out
}

/// Reads one request from `input` exactly like `RemoteWebServer.parse`.
pub fn parse_http<R: Read>(input: &mut R) -> ParseOutcome {
    let mut head: Vec<u8> = Vec::with_capacity(1024);
    let mut m = 0u8;
    let mut b = [0u8; 1];
    loop {
        match input.read(&mut b) {
            Ok(0) => {
                if m < 4 {
                    return ParseOutcome::Closed;
                }
                break;
            }
            Ok(_) => {
                let c = b[0];
                head.push(c);
                if head.len() > MAX_HEADER_BYTES {
                    return ParseOutcome::Error(HttpError::new(431, "headers too large"));
                }
                if c == b'\r' {
                    m = if m == 0 || m == 2 { m + 1 } else { 1 };
                } else if c == b'\n' {
                    m = if m == 1 || m == 3 { m + 1 } else { 0 };
                } else {
                    m = 0;
                }
                if m == 4 {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return ParseOutcome::Io(e),
        }
    }
    let head_str: String = head.iter().map(|&x| x as char).collect();
    let mut lines: Vec<&str> = head_str.split("\r\n").collect();
    while lines.last() == Some(&"") {
        lines.pop();
    }
    let Some(first_line) = lines.first().copied() else {
        return ParseOutcome::Error(HttpError::new(400, "bad request line"));
    };
    let rl = java_split_space(first_line);
    if rl.len() != 3 || !rl[2].starts_with("HTTP/1.") {
        return ParseOutcome::Error(HttpError::new(400, "bad request line"));
    }
    let mut h = HttpRequest {
        method: rl[0].to_string(),
        target: rl[1].to_string(),
        content_length: -1,
        ..HttpRequest::default()
    };
    if !matches!(
        h.method.as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE"
    ) {
        return ParseOutcome::Error(HttpError::new(405, "method not allowed"));
    }
    if h.target.chars().count() > 2048 || !h.target.starts_with('/') {
        return ParseOutcome::Error(HttpError::new(400, "bad target"));
    }
    match h.target.find('?') {
        None => h.path = h.target.clone(),
        Some(q) => {
            h.path = h.target[..q].to_string();
            h.query = parse_query(&h.target[q + 1..]);
        }
    }
    for line in &lines[1..] {
        if line.is_empty() {
            break;
        }
        let col = match line.find(':') {
            Some(c) if c > 0 => c,
            _ => return ParseOutcome::Error(HttpError::new(400, "bad header")),
        };
        let k = java_trim(&line[..col]).to_ascii_lowercase();
        let v = java_trim(&line[col + 1..]);
        match k.as_str() {
            "host" => h.host = Some(v.to_string()),
            "origin" => h.origin = Some(v.to_string()),
            "content-type" => h.content_type = Some(v.to_lowercase()),
            "cookie" => h.cookie = Some(v.to_string()),
            "x-mv-csrf" => h.csrf = Some(v.to_string()),
            "transfer-encoding" => h.chunked = true,
            "content-length" => match v.parse::<i64>() {
                Ok(n) => h.content_length = n,
                Err(_) => return ParseOutcome::Error(HttpError::new(400, "bad Content-Length")),
            },
            _ => {}
        }
    }
    if h.chunked {
        return ParseOutcome::Error(HttpError::new(501, "chunked bodies are not supported"));
    }
    if h.content_length > MAX_BODY as i64 {
        return ParseOutcome::Error(HttpError::new(413, "body too large"));
    }
    if h.content_length > 0 {
        let n = h.content_length as usize;
        let mut body = vec![0u8; n];
        let mut off = 0;
        while off < n {
            match input.read(&mut body[off..]) {
                Ok(0) => return ParseOutcome::Error(HttpError::new(400, "truncated body")),
                Ok(k) => off += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return ParseOutcome::Io(e),
            }
        }
        h.body = body;
    } else if (h.method == "POST" || h.method == "PUT") && h.content_length < 0 {
        return ParseOutcome::Error(HttpError::new(411, "Content-Length required"));
    }
    ParseOutcome::Request(Box::new(h))
}

// ------------------------------------------------------------------ responses

/// A response ready to be serialized on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    /// `None` only for the redirect, which has no `Content-Type` header.
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    pub set_cookie: Vec<String>,
    pub retry_after: i32,
    /// HEAD: send headers (with the real Content-Length) but no body.
    pub suppress_body: bool,
    pub location: Option<String>,
}

impl HttpResponse {
    pub fn plain(status: u16, msg: &str) -> Self {
        Self::plain_for_head(status, msg, false)
    }

    pub fn plain_for_head(status: u16, msg: &str, head: bool) -> Self {
        Self {
            status,
            content_type: Some(PLAIN_TYPE.to_string()),
            body: msg.as_bytes().to_vec(),
            set_cookie: Vec::new(),
            retry_after: 0,
            suppress_body: head,
            location: None,
        }
    }

    pub fn redirect(to: &str) -> Self {
        Self {
            status: 302,
            content_type: None,
            body: Vec::new(),
            set_cookie: Vec::new(),
            retry_after: 0,
            suppress_body: false,
            location: Some(to.to_string()),
        }
    }

    pub fn from_api(r: &ApiResponse, head: bool) -> Self {
        Self {
            status: r.status,
            content_type: Some(r.content_type.clone()),
            body: r.body.clone(),
            set_cookie: r.set_cookie.clone(),
            retry_after: r.retry_after,
            suppress_body: head,
            location: None,
        }
    }
}

/// `RemoteWebServer.reason`.
pub fn reason(s: u16) -> &'static str {
    match s {
        200 => "OK",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        s if s >= 500 => "Internal Server Error",
        _ => "Error",
    }
}

/// `RemoteWebServer.write` / `redirect`, byte for byte.
pub fn serialize_response(resp: &HttpResponse) -> Vec<u8> {
    let mut head = String::with_capacity(320);
    head.push_str("HTTP/1.1 ");
    head.push_str(&resp.status.to_string());
    head.push(' ');
    head.push_str(reason(resp.status));
    head.push_str("\r\n");
    if let Some(loc) = &resp.location {
        head.push_str("Location: ");
        head.push_str(loc);
        head.push_str("\r\n");
    }
    if let Some(ct) = &resp.content_type {
        head.push_str("Content-Type: ");
        head.push_str(ct);
        head.push_str("\r\n");
    }
    head.push_str("Content-Length: ");
    head.push_str(&resp.body.len().to_string());
    head.push_str("\r\nConnection: close\r\n");
    head.push_str("Cache-Control: no-store\r\n");
    head.push_str("X-Content-Type-Options: nosniff\r\n");
    head.push_str("X-Frame-Options: DENY\r\n");
    head.push_str("Referrer-Policy: no-referrer\r\n");
    head.push_str("Content-Security-Policy: ");
    head.push_str(CSP);
    head.push_str("\r\n");
    if resp.retry_after > 0 {
        head.push_str("Retry-After: ");
        head.push_str(&resp.retry_after.to_string());
        head.push_str("\r\n");
    }
    for c in &resp.set_cookie {
        head.push_str("Set-Cookie: ");
        head.push_str(c);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    if !resp.suppress_body {
        out.extend_from_slice(&resp.body);
    }
    out
}

/// `RemoteWebServer.cookie`.
pub fn cookie(token: &str, max_age_sec: i32) -> String {
    format!("{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age_sec}")
}

/// `RemoteWebServer.cookieValue`: first matching `name=` part of the header.
pub fn cookie_value(header: Option<&str>, name: &str) -> Option<String> {
    let header = header?;
    let prefix = format!("{name}=");
    for part in header.split(';') {
        let p = java_trim(part);
        if let Some(rest) = p.strip_prefix(prefix.as_str()) {
            return Some(rest.to_string());
        }
    }
    None
}

/// `RemoteWebServer.sameOrigin`.
pub fn same_origin(h: &HttpRequest) -> bool {
    let Some(origin) = &h.origin else {
        return true; // not a browser cross-site request
    };
    let Some(host) = &h.host else {
        return false;
    };
    let o = origin.to_lowercase();
    let host = host.to_lowercase();
    o == format!("http://{host}") || o == format!("https://{host}")
}

/// `RemoteWebServer.injectShim`: the remote shim has to run before anything
/// that touches `window.ksu`.
pub fn inject_shim(html: &[u8]) -> Vec<u8> {
    let s = String::from_utf8_lossy(html);
    let tag = "<script src=\"theme.js\"></script>";
    let Some(i) = s.find(tag) else {
        return html.to_vec();
    };
    let (before, rest) = s.split_at(i);
    let rest = rest.replace(
        "<script src=\"main.js\"></script>",
        "<script src=\"main.js\"></script>\n    <script src=\"remote-override.js\"></script>",
    );
    format!("{before}<script src=\"remote-shim.js\"></script>\n    {rest}").into_bytes()
}

/// `RemoteWebServer.mime`.
pub fn mime(path: &str) -> &'static str {
    let p = path.to_lowercase();
    if p.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if p.ends_with(".js") {
        "application/javascript; charset=utf-8"
    } else if p.ends_with(".wasm") {
        "application/wasm"
    } else if p.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if p.ends_with(".json") {
        "application/json; charset=utf-8"
    } else if p.ends_with(".png") {
        "image/png"
    } else if p.ends_with(".svg") {
        "image/svg+xml"
    } else if p.ends_with(".jpg") || p.ends_with(".jpeg") {
        "image/jpeg"
    } else if p.ends_with(".webp") {
        "image/webp"
    } else if p.ends_with(".ico") {
        "image/x-icon"
    } else if p.ends_with(".woff2") {
        "font/woff2"
    } else {
        "application/octet-stream"
    }
}

// ------------------------------------------------------------------ admission

#[derive(Default)]
struct Admission {
    open: usize,
    per_ip: HashMap<String, usize>,
}

impl Admission {
    fn admit(&mut self, ip: &str) -> bool {
        let n = self.per_ip.get(ip).copied().unwrap_or(0);
        if self.open >= MAX_CONN || n >= MAX_PER_IP {
            return false;
        }
        self.open += 1;
        self.per_ip.insert(ip.to_string(), n + 1);
        true
    }

    fn release(&mut self, ip: &str) {
        self.open = self.open.saturating_sub(1);
        match self.per_ip.get(ip).copied() {
            None => {}
            Some(n) if n <= 1 => {
                self.per_ip.remove(ip);
            }
            Some(n) => {
                self.per_ip.insert(ip.to_string(), n - 1);
            }
        }
    }
}

/// Log sink (`RemoteWebServer.Log`).
pub type LogFn = Arc<dyn Fn(&str) + Send + Sync>;

pub fn no_log() -> LogFn {
    Arc::new(|_| {})
}

/// The remote WebUI HTTP server (`RemoteWebServer.java`).
pub struct RemoteWebServer {
    api: Arc<RemoteApi>,
    assets: Arc<dyn AssetSource>,
    log: LogFn,
    admission: Mutex<Admission>,
    closed: AtomicBool,
}

impl RemoteWebServer {
    pub fn new(api: Arc<RemoteApi>, assets: Arc<dyn AssetSource>, log: LogFn) -> Self {
        Self {
            api,
            assets,
            log,
            admission: Mutex::new(Admission::default()),
            closed: AtomicBool::new(false),
        }
    }

    pub fn api(&self) -> &Arc<RemoteApi> {
        &self.api
    }

    fn log(&self, msg: &str) {
        (self.log)(msg);
    }

    pub fn stop(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.api.clear_sessions();
        self.assets.close();
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn admit(&self, ip: &str) -> bool {
        self.admission
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .admit(ip)
    }

    fn release(&self, ip: &str) {
        self.admission
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .release(ip);
    }

    /// Dispatches one parsed request (Java `dispatch`), at an explicit clock
    /// value.
    pub fn handle_request_at(&self, h: &HttpRequest, ip: &str, now: i64) -> HttpResponse {
        let token = cookie_value(h.cookie.as_deref(), COOKIE);
        let session: Option<Session> = self.api.session(token.as_deref(), now);
        let head = h.method == "HEAD";

        if h.path.starts_with("/api/") {
            let mutating = h.method != "GET" && !head;
            if mutating {
                if !same_origin(h) {
                    return HttpResponse::from_api(
                        &ApiResponse::error(403, "cross-origin request refused"),
                        head,
                    );
                }
                let json_ok = h
                    .content_type
                    .as_deref()
                    .map(|c| c.starts_with("application/json"))
                    .unwrap_or(false);
                if !h.body.is_empty() && !json_ok {
                    return HttpResponse::from_api(
                        &ApiResponse::error(415, "application/json required"),
                        head,
                    );
                }
                if let Some(s) = &session {
                    let got = h.csrf.as_deref();
                    if !const_eq(Some(s.csrf.as_bytes()), got.map(|x| x.as_bytes())) {
                        return HttpResponse::from_api(
                            &ApiResponse::error(403, "missing or wrong CSRF token"),
                            head,
                        );
                    }
                }
            }
            let r = ApiRequest {
                method: h.method.clone(),
                path: h.path.clone(),
                ip: ip.to_string(),
                query: h.query.clone(),
                body: String::from_utf8_lossy(&h.body).into_owned(),
                session,
            };
            let resp = self.api.handle(&r);
            return HttpResponse::from_api(&resp, head);
        }

        if h.method != "GET" && !head {
            return HttpResponse::plain(405, "method not allowed");
        }
        let path = if h.path == "/" {
            "/index.html"
        } else {
            h.path.as_str()
        };
        let anon = ANON.contains(&path);
        if !anon && session.is_none() {
            if path == "/index.html" {
                return HttpResponse::redirect("/login.html");
            }
            return HttpResponse::plain_for_head(401, "login required", head);
        }
        if !static_re().is_match(path) || path.contains("..") || path.contains("//") {
            return HttpResponse::plain_for_head(404, "not found", head);
        }
        let Some(mut data) = self.assets.read(&path[1..]) else {
            return HttpResponse::plain_for_head(404, "not found", head);
        };
        if path == "/index.html" {
            data = inject_shim(&data);
        }
        HttpResponse {
            status: 200,
            content_type: Some(mime(path).to_string()),
            body: data,
            set_cookie: Vec::new(),
            retry_after: 0,
            suppress_body: head,
            location: None,
        }
    }

    pub fn handle_request(&self, h: &HttpRequest, ip: &str) -> HttpResponse {
        self.handle_request_at(h, ip, self.api.now())
    }

    /// Serves one complete in-memory request (for tests and native callers):
    /// returns `None` when the peer closed before a full head or the socket
    /// would have timed out, otherwise the exact wire bytes of the response.
    pub fn serve_bytes(&self, raw: &[u8], ip: &str) -> Option<Vec<u8>> {
        let mut cursor = std::io::Cursor::new(raw);
        match parse_http(&mut cursor) {
            ParseOutcome::Closed | ParseOutcome::Io(_) => None,
            ParseOutcome::Error(e) => Some(serialize_response(&HttpResponse::plain(
                e.status, &e.message,
            ))),
            ParseOutcome::Request(req) => {
                let resp = self.handle_request(&req, ip);
                Some(serialize_response(&resp))
            }
        }
    }

    /// Serves one connection on a blocking socket with the Java 15 s
    /// read/write timeouts (`serve`).
    pub fn serve_connection(&self, mut stream: std::net::TcpStream, ip: &str) {
        let timeout = Some(Duration::from_secs(SOCKET_TIMEOUT_SECS));
        let _ = stream.set_read_timeout(timeout);
        let _ = stream.set_write_timeout(timeout);
        let _ = stream.set_nodelay(true);
        match parse_http(&mut stream) {
            ParseOutcome::Closed | ParseOutcome::Io(_) => {}
            ParseOutcome::Error(e) => {
                let resp = HttpResponse::plain(e.status, &e.message);
                let _ = stream.write_all(&serialize_response(&resp));
                let _ = stream.flush();
            }
            ParseOutcome::Request(req) => {
                let resp = self.handle_request(&req, ip);
                let _ = stream.write_all(&serialize_response(&resp));
                let _ = stream.flush();
            }
        }
    }

    /// Binds every address of `cfg.bind`, IPv6 first (a `::` socket is
    /// normally dual-stack); a failed bind is fine when something is already
    /// listening. Only when nothing could be bound is it an error, and a
    /// configuration without credentials is refused before binding.
    pub async fn bind(&self, cfg: &RemoteConfig) -> std::io::Result<Vec<TcpListener>> {
        if !cfg.is_usable() {
            return Err(std::io::Error::other(
                "remote WebUI is off or has no user name / password",
            ));
        }
        let mut list = RemoteConfig::bind_list(Some(&cfg.bind));
        list.sort_by_key(|a| {
            if RemoteConfig::is_ipv6_literal(a) {
                0
            } else {
                1
            }
        });
        let mut listeners: Vec<TcpListener> = Vec::new();
        let mut bound: Vec<String> = Vec::new();
        let mut first: Option<std::io::Error> = None;
        for a in &list {
            let res: std::io::Result<TcpListener> = (|| {
                let ip: IpAddr = a.parse().map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad address")
                })?;
                let sock = match ip {
                    IpAddr::V4(_) => TcpSocket::new_v4()?,
                    IpAddr::V6(_) => TcpSocket::new_v6()?,
                };
                sock.set_reuseaddr(true)?;
                sock.bind(SocketAddr::new(ip, cfg.port as u16))?;
                sock.listen(50)
            })();
            match res {
                Ok(l) => {
                    listeners.push(l);
                    bound.push(if a.contains(':') {
                        format!("[{a}]:{}", cfg.port)
                    } else {
                        format!("{a}:{}", cfg.port)
                    });
                }
                Err(e) => {
                    self.log(&format!(
                        "not listening on {a}:{} ({e}){}",
                        cfg.port,
                        if listeners.is_empty() {
                            ""
                        } else {
                            " - already covered by the socket bound before"
                        }
                    ));
                    if first.is_none() {
                        first = Some(e);
                    }
                }
            }
        }
        if listeners.is_empty() {
            return Err(first.unwrap_or_else(|| std::io::Error::other("no listen address")));
        }
        self.log(&format!("remote WebUI listening on {}", bound.join(", ")));
        Ok(listeners)
    }

    /// Accepts connections on all bound listeners until they fail or `stop`
    /// is called; each admitted connection is served on a blocking worker
    /// with the Java per-IP / total connection limits.
    pub async fn run(self: Arc<Self>, listeners: Vec<TcpListener>) {
        let mut tasks = Vec::new();
        for l in listeners {
            let s = self.clone();
            tasks.push(tokio::spawn(async move {
                s.accept_loop(l).await;
            }));
        }
        for t in tasks {
            let _ = t.await;
        }
    }

    async fn accept_loop(self: Arc<Self>, listener: TcpListener) {
        loop {
            if self.closed.load(Ordering::SeqCst) {
                return;
            }
            let (stream, peer) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => return,
            };
            let ip = peer.ip().to_string();
            if !self.admit(&ip) {
                drop(stream);
                continue;
            }
            let std_stream = match stream.into_std() {
                Ok(s) => s,
                Err(_) => {
                    self.release(&ip);
                    continue;
                }
            };
            let _ = std_stream.set_nonblocking(false);
            let server = self.clone();
            let worker_ip = ip.clone();
            tokio::task::spawn_blocking(move || {
                struct ReleaseOnDrop<'a>(&'a RemoteWebServer, &'a str);
                impl Drop for ReleaseOnDrop<'_> {
                    fn drop(&mut self) {
                        self.0.release(self.1);
                    }
                }
                let _guard = ReleaseOnDrop(&server, &worker_ip);
                server.serve_connection(std_stream, &worker_ip);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_request_line_headers_query_and_body() {
        let raw = b"POST /api/tcping?src=x&a=1+2&b=%2F&a=last HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Type: Application/JSON; charset=utf-8\r\nCookie: mv_session=abc\r\nX-MV-CSRF: tok\r\nContent-Length: 10\r\n\r\n{\"host\":1}";
        let mut cur = std::io::Cursor::new(&raw[..]);
        match parse_http(&mut cur) {
            ParseOutcome::Request(h) => {
                assert_eq!(h.method, "POST");
                assert_eq!(h.path, "/api/tcping");
                assert_eq!(h.host.as_deref(), Some("127.0.0.1:8080"));
                assert_eq!(
                    h.content_type.as_deref(),
                    Some("application/json; charset=utf-8")
                );
                assert_eq!(h.cookie.as_deref(), Some("mv_session=abc"));
                assert_eq!(h.csrf.as_deref(), Some("tok"));
                assert_eq!(
                    h.query,
                    vec![
                        ("src".to_string(), "x".to_string()),
                        ("a".to_string(), "last".to_string()),
                        ("b".to_string(), "/".to_string())
                    ]
                );
                assert_eq!(h.body, b"{\"host\":1}");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn parse_errors_match_java_statuses_and_messages() {
        let cases: &[(&[u8], u16, &str)] = &[
            (b"GET / HTTP/2.0\r\n\r\n", 400, "bad request line"),
            (b"GET /\r\n\r\n", 400, "bad request line"),
            (b"GET  / HTTP/1.1\r\n\r\n", 400, "bad request line"),
            (b"PATCH / HTTP/1.1\r\n\r\n", 405, "method not allowed"),
            (b"GET relative HTTP/1.1\r\n\r\n", 400, "bad target"),
            (b"GET / HTTP/1.1\r\nBadHeader\r\n\r\n", 400, "bad header"),
            (b"GET / HTTP/1.1\r\n: x\r\n\r\n", 400, "bad header"),
            (
                b"GET / HTTP/1.1\r\nContent-Length: nope\r\n\r\n",
                400,
                "bad Content-Length",
            ),
            (
                b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
                501,
                "chunked bodies are not supported",
            ),
            (
                b"GET / HTTP/1.1\r\nContent-Length: 12582913\r\n\r\n",
                413,
                "body too large",
            ),
            (
                b"POST /api/login HTTP/1.1\r\nHost: x\r\n\r\n",
                411,
                "Content-Length required",
            ),
            (
                b"PUT /api/files/hosts HTTP/1.1\r\nHost: x\r\n\r\n",
                411,
                "Content-Length required",
            ),
            (
                b"POST /api/login HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc",
                400,
                "truncated body",
            ),
        ];
        for (raw, status, msg) in cases {
            let mut cur = std::io::Cursor::new(*raw);
            match parse_http(&mut cur) {
                ParseOutcome::Error(e) => {
                    assert_eq!(e.status, *status, "{:?}", String::from_utf8_lossy(raw));
                    assert_eq!(e.message, *msg, "{:?}", String::from_utf8_lossy(raw));
                }
                other => panic!("{:?} -> {other:?}", String::from_utf8_lossy(raw)),
            }
        }
        // HTTP/1.0 is accepted by the "HTTP/1." prefix check
        let mut cur = std::io::Cursor::new(&b"GET / HTTP/1.0\r\n\r\n"[..]);
        assert!(matches!(parse_http(&mut cur), ParseOutcome::Request(h) if h.method == "GET"));
        // closed before a full head -> None (no response)
        let mut cur = std::io::Cursor::new(&b"GET / HTTP/1.1\r\nHost: x\r\n"[..]);
        assert!(matches!(parse_http(&mut cur), ParseOutcome::Closed));
        let mut cur = std::io::Cursor::new(&b""[..]);
        assert!(matches!(parse_http(&mut cur), ParseOutcome::Closed));
        // header limit: 16384 bytes allowed, one more is 431
        let mut ok = b"GET / HTTP/1.1\r\nX: ".to_vec();
        ok.resize(MAX_HEADER_BYTES - 4, b'a');
        ok.extend_from_slice(b"\r\n\r\n");
        assert_eq!(ok.len(), MAX_HEADER_BYTES);
        let mut cur = std::io::Cursor::new(&ok[..]);
        assert!(matches!(parse_http(&mut cur), ParseOutcome::Request(_)));
        let mut too_big = b"GET / HTTP/1.1\r\nX: ".to_vec();
        too_big.resize(MAX_HEADER_BYTES - 3, b'a');
        too_big.extend_from_slice(b"\r\n\r\n");
        let mut cur = std::io::Cursor::new(&too_big[..]);
        match parse_http(&mut cur) {
            ParseOutcome::Error(e) => {
                assert_eq!((e.status, e.message.as_str()), (431, "headers too large"))
            }
            other => panic!("unexpected {other:?}"),
        }
        // trailing spaces in the request line are dropped like Java split(" ")
        let mut cur = std::io::Cursor::new(&b"GET / HTTP/1.1 \r\n\r\n"[..]);
        assert!(matches!(parse_http(&mut cur), ParseOutcome::Request(_)));
        // target longer than 2048
        let long = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(2048));
        let mut cur = std::io::Cursor::new(long.as_bytes());
        match parse_http(&mut cur) {
            ParseOutcome::Error(e) => assert_eq!(e.message, "bad target"),
            other => panic!("unexpected {other:?}"),
        }
        // negative content length on GET is ignored, on POST it is 411
        let mut cur = std::io::Cursor::new(&b"GET / HTTP/1.1\r\nContent-Length: -5\r\n\r\n"[..]);
        assert!(matches!(parse_http(&mut cur), ParseOutcome::Request(_)));
        let mut cur = std::io::Cursor::new(&b"POST / HTTP/1.1\r\nContent-Length: -5\r\n\r\n"[..]);
        assert!(matches!(parse_http(&mut cur), ParseOutcome::Error(e) if e.status == 411));
        // duplicate headers: last wins; content-length 0 body allowed
        let mut cur = std::io::Cursor::new(
            &b"POST /api/login HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 0\r\n\r\n"[..],
        );
        assert!(matches!(parse_http(&mut cur), ParseOutcome::Request(h) if h.body.is_empty()));
    }

    #[test]
    fn query_parsing_handles_encoding_limits_and_duplicates() {
        assert_eq!(
            parse_query("a=1&b&c=&=skip&&d=%E2%9C%93&e=%zz"),
            vec![
                ("a".into(), "1".into()),
                ("b".into(), "".into()),
                ("c".into(), "".into()),
                ("d".into(), "✓".into()),
            ]
        );
        let mut qs = String::new();
        for i in 0..20 {
            qs.push_str(&format!("k{i}={i}&"));
        }
        let got = parse_query(&qs);
        assert_eq!(got.len(), 16);
        assert_eq!(got[0], ("k0".into(), "0".into()));
        assert_eq!(got[15], ("k15".into(), "15".into()));
        // duplicate key overwrites in place, keeping the original position
        assert_eq!(
            parse_query("x=1&y=2&x=3"),
            vec![("x".into(), "3".into()), ("y".into(), "2".into())]
        );
    }

    #[test]
    fn cookies_origin_mime_and_shim() {
        assert_eq!(
            cookie("abc", 43200),
            "mv_session=abc; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200"
        );
        assert_eq!(
            cookie("", 0),
            "mv_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
        );
        assert_eq!(
            cookie_value(Some("a=1; mv_session=tok; b=2"), COOKIE).as_deref(),
            Some("tok")
        );
        assert_eq!(
            cookie_value(Some("xmv_session=no;mv_session=a=b"), COOKIE).as_deref(),
            Some("a=b")
        );
        assert_eq!(cookie_value(Some("other=1"), COOKIE), None);
        assert_eq!(cookie_value(None, COOKIE), None);

        let mut h = HttpRequest::default();
        assert!(same_origin(&h));
        h.origin = Some("http://127.0.0.1:8080".into());
        assert!(!same_origin(&h));
        h.host = Some("127.0.0.1:8080".into());
        assert!(same_origin(&h));
        h.origin = Some("HTTPS://127.0.0.1:8080".into());
        assert!(same_origin(&h));
        h.origin = Some("http://evil.example".into());
        assert!(!same_origin(&h));

        assert_eq!(mime("/a/index.HTML"), "text/html; charset=utf-8");
        assert_eq!(mime("/a.js"), "application/javascript; charset=utf-8");
        assert_eq!(mime("/a.wasm"), "application/wasm");
        assert_eq!(mime("/a.css"), "text/css; charset=utf-8");
        assert_eq!(mime("/a.json"), "application/json; charset=utf-8");
        assert_eq!(mime("/a.png"), "image/png");
        assert_eq!(mime("/a.svg"), "image/svg+xml");
        assert_eq!(mime("/a.jpg"), "image/jpeg");
        assert_eq!(mime("/a.jpeg"), "image/jpeg");
        assert_eq!(mime("/a.webp"), "image/webp");
        assert_eq!(mime("/a.ico"), "image/x-icon");
        assert_eq!(mime("/a.woff2"), "font/woff2");
        assert_eq!(mime("/a.txt"), "application/octet-stream");

        let html = b"<html>\n<script src=\"theme.js\"></script>\n<script src=\"main.js\"></script>\n<script src=\"main.js\"></script>\n</html>";
        assert_eq!(
            String::from_utf8(inject_shim(html)).unwrap(),
            "<html>\n<script src=\"remote-shim.js\"></script>\n    <script src=\"theme.js\"></script>\n<script src=\"main.js\"></script>\n    <script src=\"remote-override.js\"></script>\n<script src=\"main.js\"></script>\n    <script src=\"remote-override.js\"></script>\n</html>"
        );
        assert_eq!(inject_shim(b"no scripts"), b"no scripts");
        // the shim is only injected when the theme.js anchor is present
        assert_eq!(
            inject_shim(b"<script src=\"main.js\"></script>"),
            b"<script src=\"main.js\"></script>"
        );
        assert_eq!(
            String::from_utf8(inject_shim(
                b"<script src=\"theme.js\"></script>\n<script src=\"main.js\"></script>"
            ))
            .unwrap(),
            "<script src=\"remote-shim.js\"></script>\n    <script src=\"theme.js\"></script>\n<script src=\"main.js\"></script>\n    <script src=\"remote-override.js\"></script>"
        );
    }

    #[test]
    fn response_serialization_matches_java_headers() {
        let r = HttpResponse::plain(404, "not found");
        let wire = String::from_utf8(serialize_response(&r)).unwrap();
        assert_eq!(
            wire,
            format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 9\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: {CSP}\r\n\r\nnot found"
            )
        );
        // HEAD keeps the body length but sends no body
        let mut hr = r.clone();
        hr.suppress_body = true;
        let hw = serialize_response(&hr);
        assert!(String::from_utf8_lossy(&hw).ends_with("\r\n\r\n"));
        assert!(String::from_utf8_lossy(&hw).contains("Content-Length: 9\r\n"));
        // redirect has Location right after the status line and no Content-Type
        let red =
            String::from_utf8(serialize_response(&HttpResponse::redirect("/login.html"))).unwrap();
        assert_eq!(
            red,
            format!(
                "HTTP/1.1 302 Found\r\nLocation: /login.html\r\nContent-Length: 0\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: {CSP}\r\n\r\n"
            )
        );
        // Retry-After + Set-Cookie, and the odd 409 reason "Error"
        let mut api = ApiResponse::json(429, &serde_json::json!({"ok": false}));
        api.retry_after = 30;
        api.set_cookie.push(cookie("t", 10));
        let wire =
            String::from_utf8(serialize_response(&HttpResponse::from_api(&api, false))).unwrap();
        assert!(wire.starts_with(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json; charset=utf-8\r\n"
        ));
        assert!(wire.contains("\r\nRetry-After: 30\r\nSet-Cookie: mv_session=t; Path=/; HttpOnly; SameSite=Strict; Max-Age=10\r\n\r\n"));
        assert_eq!(reason(409), "Error");
        assert_eq!(reason(500), "Internal Server Error");
        assert_eq!(reason(503), "Internal Server Error");
        assert_eq!(reason(418), "Error");
    }

    #[test]
    fn admission_limits_total_and_per_ip() {
        let mut a = Admission::default();
        for i in 0..MAX_PER_IP {
            assert!(a.admit("1.2.3.4"), "{i}");
        }
        assert!(!a.admit("1.2.3.4"));
        assert_eq!(a.open, MAX_PER_IP);
        assert!(a.admit("5.6.7.8"));
        a.release("1.2.3.4");
        assert!(a.admit("1.2.3.4"));
        for _ in 0..100 {
            a.admit("9.9.9.9");
        }
        assert_eq!(a.open, 2 * MAX_PER_IP + 1);
        // fill to MAX_CONN total
        let mut count = 0;
        while a.admit(&format!("ip{count}")) {
            count += 1;
            assert!(count <= MAX_CONN);
        }
        assert_eq!(count, MAX_CONN - (2 * MAX_PER_IP + 1));
        assert_eq!(a.open, MAX_CONN);
        // releasing an unknown address still decrements the open count (Java quirk)
        a.release("unknown");
        assert_eq!(a.open, MAX_CONN - 1);
        assert!(a.admit("fresh"));
    }

    #[test]
    fn dir_assets_refuse_traversal_and_large_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("index.html"), b"hello").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let a = DirAssets::new(dir.path());
        assert_eq!(a.read("index.html"), Some(b"hello".to_vec()));
        assert_eq!(a.read("../index.html"), None);
        assert_eq!(a.read("sub"), None);
        assert_eq!(a.read("missing.js"), None);
    }
}
