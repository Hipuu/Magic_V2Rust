//! Password login for server mode (`auth.go`): `auth.json` account storage,
//! `-set-password`, PBKDF2 hashing, session cookie, login lockout and the
//! password guard that replaces the one-time token guard once an account
//! exists.

use crate::json::go_marshal_string;
use crate::paths::rand_hex;
use crate::server::{
    cookie_value, dispatch_app, finish_head, http_error, http_redirect, json_reply, AppState,
};
use crate::util::write_file_mode;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method};
use axum::response::Response;
use axum::Router;
use http_body_util::BodyExt;
use percent_encoding::percent_decode_str;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::BufRead;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

pub const AUTH_ITER: u32 = 600_000;
pub const SESSION_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_LOGIN_BODY: usize = 4096;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Account {
    pub user: String,
    pub salt: String,
    pub hash: String,
}

#[derive(Default)]
struct AuthState {
    sessions: HashMap<String, Instant>,
    fails: HashMap<String, i64>,
    locked_to: HashMap<String, Instant>,
}

static AUTH: LazyLock<Mutex<AuthState>> = LazyLock::new(|| Mutex::new(AuthState::default()));
static HASH_SLOTS: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(2));

fn lock_auth() -> std::sync::MutexGuard<'static, AuthState> {
    AUTH.lock().unwrap_or_else(|e| e.into_inner())
}

/// Peer address of the connection, attached by the HTTP server accept loop
/// (Go's `r.RemoteAddr`).
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub SocketAddr);

/// Present on requests received over a TLS listener (Go's `r.TLS != nil`).
#[derive(Clone, Copy, Debug)]
pub struct TlsConn;

pub fn auth_file(data_dir: &Path) -> PathBuf {
    data_dir.join("auth.json")
}

/// PBKDF2-HMAC-SHA256(pass, salt, 600000, 32) as lowercase hex. Uses ring's
/// assembly-backed SHA-256/HMAC so 600k iterations stay fast even in debug
/// builds (to match Go's crypto/pbkdf2 output byte for byte).
pub fn hash_password(pass: &str, salt: &str) -> String {
    hash_password_bytes(pass.as_bytes(), salt)
}

fn hash_password_bytes(pass: &[u8], salt: &str) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, pass);
    let mut ctx = ring::hmac::Context::with_key(&key);
    ctx.update(salt.as_bytes());
    ctx.update(&1u32.to_be_bytes());
    let mut u = [0u8; 32];
    u.copy_from_slice(ctx.sign().as_ref());
    let mut out = u;
    for _ in 1..AUTH_ITER {
        let tag = ring::hmac::sign(&key, &u);
        u.copy_from_slice(tag.as_ref());
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    let mut s = String::with_capacity(64);
    for b in out {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn account_to_json(a: &Account) -> String {
    format!(
        "{{\"User\":{},\"Salt\":{},\"Hash\":{}}}",
        go_marshal_string(&a.user),
        go_marshal_string(&a.salt),
        go_marshal_string(&a.hash)
    )
}

fn json_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn get_account_field(m: &Map<String, Value>, field: &str) -> Result<String, String> {
    // Go's encoding/json prefers an exact key match, then falls back to a
    // case-insensitive one.
    let v = m.get(field).or_else(|| {
        m.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(field))
            .map(|(_, v)| v)
    });
    match v {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(other) => Err(format!(
            "json: cannot unmarshal {} into Go struct field account.{} of type string",
            json_kind(other),
            field
        )),
    }
}

fn parse_account(b: &[u8]) -> Result<Account, String> {
    let v: Value = serde_json::from_slice(b).map_err(|e| e.to_string())?;
    match v {
        Value::Null => Ok(Account::default()),
        Value::Object(m) => Ok(Account {
            user: get_account_field(&m, "User")?,
            salt: get_account_field(&m, "Salt")?,
            hash: get_account_field(&m, "Hash")?,
        }),
        other => Err(format!(
            "json: cannot unmarshal {} into Go value of type main.account",
            json_kind(&other)
        )),
    }
}

/// `loadAccount`: `None` when `auth.json` does not exist, `Err` when it cannot
/// be read or decoded.
pub fn load_account(data_dir: &Path) -> Result<Option<Account>, String> {
    let p = auth_file(data_dir);
    match std::fs::read(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
        Ok(b) => parse_account(&b).map(Some),
    }
}

/// `setPassword`: reads the password from the first line of `reader` so it
/// never shows up in `ps`, hashes it and writes `auth.json` with mode 0600.
pub fn set_password_from_reader(
    data_dir: &Path,
    user: &str,
    reader: &mut dyn BufRead,
) -> Result<(), String> {
    let mut buf = Vec::new();
    // Go: pass, _ := bufio.NewReader(os.Stdin).ReadString('\n')
    let _ = reader.read_until(b'\n', &mut buf);
    while matches!(buf.last(), Some(b'\r' | b'\n')) {
        buf.pop();
    }
    if user.is_empty() || buf.len() < 8 {
        return Err("user required, password needs at least 8 characters".to_string());
    }
    let salt = rand_hex()?;
    let hash = hash_password_bytes(&buf, &salt);
    let account = Account {
        user: user.to_string(),
        salt,
        hash,
    };
    let path = auth_file(data_dir);
    write_file_mode(&path, account_to_json(&account).as_bytes(), 0o600).map_err(|e| e.to_string())
}

pub fn set_password(data_dir: &Path, user: &str) -> Result<(), String> {
    let stdin = std::io::stdin();
    let mut lock = stdin.lock();
    set_password_from_reader(data_dir, user, &mut lock)
}

fn valid_session(headers: &HeaderMap) -> bool {
    let Some(c) = cookie_value(headers, "mv") else {
        return false;
    };
    let st = lock_auth();
    matches!(st.sessions.get(&c), Some(exp) if Instant::now() < *exp)
}

/// Go's `subtle.ConstantTimeCompare(a, b) == 1`.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Lockout duration after the `fails`-th consecutive failure: 30s, doubling
/// each further failure up to 16 min (Go: `30 * time.Second << min(fails-5, 5)`).
fn lockout_seconds(fails: i64) -> u64 {
    let shift = (fails - 5).clamp(0, 5) as u32;
    30u64 << shift
}

fn ci_str(m: &Map<String, Value>, key: &str) -> String {
    if let Some(v) = m.get(key) {
        return v.as_str().unwrap_or("").to_string();
    }
    for (k, v) in m {
        if k.eq_ignore_ascii_case(key) {
            return v.as_str().unwrap_or("").to_string();
        }
    }
    String::new()
}

async fn login(app: &Arc<AppState>, account: &Account, req: Request) -> Response {
    let ip = req
        .extensions()
        .get::<PeerAddr>()
        .map(|p| p.0.ip().to_string())
        .unwrap_or_default();
    let secure = req.extensions().get::<TlsConn>().is_some();
    {
        let st = lock_auth();
        if let Some(&until) = st.locked_to.get(&ip) {
            if Instant::now() < until {
                return json_reply(
                    429,
                    &json!({"ok": false, "error": "too many attempts, try again later"}),
                );
            }
        }
    }
    // json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in):
    // read at most 4096 bytes and decode the first JSON value, ignoring errors.
    let mut body = req.into_body();
    let mut buf: Vec<u8> = Vec::new();
    while buf.len() < MAX_LOGIN_BODY {
        match body.frame().await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    let take = data.len().min(MAX_LOGIN_BODY - buf.len());
                    buf.extend_from_slice(&data[..take]);
                    if take < data.len() {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    let mut user = String::new();
    let mut password = String::new();
    if let Some(Ok(Value::Object(m))) = serde_json::Deserializer::from_slice(&buf)
        .into_iter::<Value>()
        .next()
    {
        user = ci_str(&m, "user");
        password = ci_str(&m, "password");
    }

    let permit = HASH_SLOTS.acquire().await.ok();
    let salt = account.salt.clone();
    let h: String = tokio::task::spawn_blocking(move || hash_password(&password, &salt))
        .await
        .unwrap_or_default();
    drop(permit);
    let ok = constant_time_eq(h.as_bytes(), account.hash.as_bytes()) && user == account.user;

    let mut st = lock_auth();
    if !ok {
        let n = st.fails.entry(ip.clone()).or_insert(0);
        *n += 1;
        let n = *n;
        if n >= 5 {
            st.locked_to
                .insert(ip, Instant::now() + Duration::from_secs(lockout_seconds(n)));
        }
        drop(st);
        return json_reply(
            401,
            &json!({"ok": false, "error": "wrong user name or password"}),
        );
    }
    st.fails.remove(&ip);
    st.locked_to.remove(&ip);
    let now = Instant::now();
    st.sessions.retain(|_, exp| now <= *exp);
    let token = match rand_hex() {
        Ok(t) => t,
        Err(_) => {
            drop(st);
            return json_reply(500, &json!({"ok": false}));
        }
    };
    st.sessions.insert(token.clone(), now + SESSION_TTL);
    drop(st);
    let cookie = format!(
        "mv={token}; Path=/; Max-Age={}; HttpOnly{}; SameSite=Strict",
        SESSION_TTL.as_secs(),
        if secure { "; Secure" } else { "" }
    );
    let mut res = json_reply(200, &json!({"ok": true, "csrf": app.csrf}));
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        res.headers_mut().insert(header::SET_COOKIE, v);
    }
    res
}

// The login screen of the Rust/WASM page shell also needs loader.js and the
// pkg/ bundle (the upstream page loads remote-login.js instead; both are safe
// anonymous assets) and favicons.
const PUBLIC_FILES: &[&str] = &[
    "/login.html",
    "/remote-login.js",
    "/remote-login.css",
    "/loader.js",
    "/pkg/mv2r-webui.js",
    "/pkg/mv2r-webui_bg.wasm",
    "/favicon.svg",
    "/favicon.png",
    "/apple-touch-icon.png",
];

#[derive(Clone)]
struct PasswordGuarded {
    app: Arc<AppState>,
    account: Account,
}

/// `passwordGuard(account, appHandler())`: replaces the one-time token guard
/// once an account exists. No Host check: the panel is reached by any of the
/// server's names, and a rebound domain never receives the session cookie.
pub fn password_guard(app: Arc<AppState>, account: Account) -> Router {
    Router::new()
        .fallback(handle_password_guarded)
        .with_state(PasswordGuarded { app, account })
}

async fn handle_password_guarded(State(g): State<PasswordGuarded>, req: Request) -> Response {
    let method = req.method().clone();
    let mut res = password_guarded_inner(&g, req).await;
    let headers = res.headers_mut();
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    finish_head(&method, res)
}

async fn password_guarded_inner(g: &PasswordGuarded, req: Request) -> Response {
    let path = percent_decode_str(req.uri().path())
        .decode_utf8_lossy()
        .into_owned();
    let method = req.method().clone();
    if path == "/api/login" && method == Method::POST {
        return login(&g.app, &g.account, req).await;
    }
    if PUBLIC_FILES.contains(&path.as_str()) {
        return dispatch_app(&g.app, req).await;
    }
    if !valid_session(req.headers()) {
        if path == "/" || path == "/index.html" {
            return http_redirect(&method, "/login.html", 302);
        }
        return json_reply(401, &json!({"ok": false, "error": "login required"}));
    }
    if method != Method::GET {
        let got = req
            .headers()
            .get("x-mv-csrf")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if got != g.app.csrf {
            return http_error("csrf", 403);
        }
    }
    match path.as_str() {
        "/api/logout" => {
            if let Some(c) = cookie_value(req.headers(), "mv") {
                lock_auth().sessions.remove(&c);
            }
            json_reply(200, &json!({"ok": true}))
        }
        "/api/open" => json_reply(501, &json!({"ok": false})),
        _ => dispatch_app(&g.app, req).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn hash_password_matches_pbkdf2_hmac_sha256_600k() {
        assert_eq!(
            hash_password("password123", "salt"),
            "c56901b594261452a36c64417b8867198eef4bfc53f56e5d7bb3c7f2a52df6ea"
        );
        assert_eq!(
            hash_password("password", "salt"),
            "669cfe52482116fda1aa2cbe409b2f56c8e4563752b7a28f6eaab614ee005178"
        );
    }

    #[test]
    fn account_json_field_order_and_parsing() {
        let a = Account {
            user: "alice".into(),
            salt: "abc".into(),
            hash: "def".into(),
        };
        assert_eq!(
            account_to_json(&a),
            r#"{"User":"alice","Salt":"abc","Hash":"def"}"#
        );
        assert_eq!(parse_account(&account_to_json(&a).into_bytes()), Ok(a));

        // Go's decoder matches keys case-insensitively and ignores unknown fields.
        assert_eq!(
            parse_account(br#"{"user":"bob","SALT":"s","hash":"h","extra":1}"#),
            Ok(Account {
                user: "bob".into(),
                salt: "s".into(),
                hash: "h".into()
            })
        );
        assert_eq!(parse_account(b"null"), Ok(Account::default()));
        assert_eq!(parse_account(b"{}"), Ok(Account::default()));
        assert!(parse_account(b"{not json").is_err());
        assert!(parse_account(br#"{"User":5}"#).is_err());
        assert!(parse_account(b"[]").is_err());
    }

    #[test]
    fn load_account_missing_malformed_and_valid() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load_account(dir.path()), Ok(None));
        std::fs::write(auth_file(dir.path()), b"{oops").unwrap();
        assert!(load_account(dir.path()).is_err());
        let a = Account {
            user: "u".into(),
            salt: "s".into(),
            hash: "h".into(),
        };
        std::fs::write(auth_file(dir.path()), account_to_json(&a)).unwrap();
        assert_eq!(load_account(dir.path()), Ok(Some(a)));
    }

    #[test]
    fn set_password_validates_and_writes_auth_json() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Cursor::new(b"short\r\n".to_vec());
        assert_eq!(
            set_password_from_reader(dir.path(), "alice", &mut r).unwrap_err(),
            "user required, password needs at least 8 characters"
        );
        assert!(!auth_file(dir.path()).exists());

        // Empty user also fails even with a long password.
        let mut r = Cursor::new(b"password123\n".to_vec());
        assert_eq!(
            set_password_from_reader(dir.path(), "", &mut r).unwrap_err(),
            "user required, password needs at least 8 characters"
        );

        // Trailing CR/LF is stripped; only the first line is read.
        let mut r = Cursor::new(b"password123\r\nsecond line\n".to_vec());
        set_password_from_reader(dir.path(), "alice", &mut r).unwrap();
        let a = load_account(dir.path()).unwrap().unwrap();
        assert_eq!(a.user, "alice");
        assert_eq!(a.salt.len(), 48);
        assert_eq!(a.hash, hash_password("password123", &a.salt));
    }

    #[test]
    fn lockout_duration_doubles_up_to_sixteen_minutes() {
        assert_eq!(lockout_seconds(5), 30);
        assert_eq!(lockout_seconds(6), 60);
        assert_eq!(lockout_seconds(7), 120);
        assert_eq!(lockout_seconds(8), 240);
        assert_eq!(lockout_seconds(9), 480);
        assert_eq!(lockout_seconds(10), 960);
        assert_eq!(lockout_seconds(11), 960);
        assert_eq!(lockout_seconds(50), 960);
    }

    #[cfg(unix)]
    #[test]
    fn set_password_writes_private_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mut r = Cursor::new(b"password123\n".to_vec());
        set_password_from_reader(dir.path(), "alice", &mut r).unwrap();
        let mode = std::fs::metadata(auth_file(dir.path()))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}
