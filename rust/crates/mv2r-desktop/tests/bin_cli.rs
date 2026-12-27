use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::Duration;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mv2r-desktop"))
}

#[test]
fn help_prints_usage_and_flags_to_stderr() {
    let out = bin().arg("--help").output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.starts_with("Usage of "), "{stderr}");
    for needle in [
        "-cert string",
        "TLS certificate file (plain HTTP without -cert and -key)",
        "-data string",
        "data directory",
        "-key string",
        "TLS key file",
        "-listen string",
        "WebUI address; anything but loopback needs a password",
        "(default \"127.0.0.1\")",
        "-no-browser",
        "do not open the browser",
        "-port int",
        "WebUI port (default 8970)",
        "-set-password user",
        "set the login user, read the password from stdin, and exit",
        "-tray",
        "start hidden in the tray and reconnect",
        "-webroot string",
        "WebUI directory",
        "-xray string",
        "Xray binary (wintun.dll next to it on Windows)",
        "-version",
    ] {
        assert!(stderr.contains(needle), "missing {needle:?} in:\n{stderr}");
    }
    assert!(!stderr.contains("WebUI port on 127.0.0.1"), "{stderr}");
    // ADR-002: default engine binary is xray-rs(.exe) next to the exe.
    if cfg!(windows) {
        assert!(stderr.contains("xray-rs.exe"), "{stderr}");
    } else {
        assert!(stderr.contains("xray-rs\""), "{stderr}");
    }
    assert!(stderr.contains("magic_v2ray"), "{stderr}");
}

#[test]
fn help_short_forms_and_version() {
    for flag in ["-h", "-help", "--h"] {
        let out = bin().arg(flag).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{flag}");
        assert!(String::from_utf8_lossy(&out.stderr).starts_with("Usage of "));
    }
    for flag in ["--version", "-version", "-v"] {
        let out = bin().arg(flag).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{flag}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(stdout.trim(), "magicv2ray-pc v8.1.3", "{flag}: {stdout}");
    }
}

#[test]
fn unknown_and_invalid_flags_exit_two() {
    let out = bin().arg("--definitely-unknown").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.starts_with("flag provided but not defined: -definitely-unknown\n"),
        "{stderr}"
    );
    assert!(stderr.contains("Usage of "));

    let out = bin().args(["--port", "not-a-number"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.starts_with("invalid value \"not-a-number\" for flag -port: parse error\n"),
        "{stderr}"
    );

    let out = bin().arg("-port").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).starts_with("flag needs an argument: -port\n"));

    let out = bin().arg("-no-browser=maybe").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr)
        .starts_with("invalid boolean value \"maybe\" for -no-browser: parse error\n"));
}

struct KillOnDrop(std::process::Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn raw_get(port: u16, path: &str, host: &str, extra_headers: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req =
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{extra_headers}\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = stream.read_to_string(&mut out);
    out
}

#[test]
fn server_smoke_guarded_browser_flow_with_single_dash_flags() {
    let dir = tempfile::tempdir().unwrap();
    let webroot = dir.path().join("webroot");
    let data = dir.path().join("data");
    std::fs::create_dir_all(webroot.join("pkg")).unwrap();
    std::fs::write(
        webroot.join("index.html"),
        "<html>\n<script type=\"module\" src=\"loader.js\"></script>\n</html>\n",
    )
    .unwrap();
    std::fs::write(
        webroot.join("loader.js"),
        "import init from './pkg/mv2r-webui.js';\n",
    )
    .unwrap();
    std::fs::write(
        webroot.join("pkg").join("mv2r-webui.js"),
        "export default {};\n",
    )
    .unwrap();
    std::fs::write(
        webroot.join("pkg").join("mv2r-webui_bg.wasm"),
        b"\0asm\x01\0\0\0",
    )
    .unwrap();
    let probe_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe_listener.local_addr().unwrap().port();
    drop(probe_listener);

    let mut child = bin()
        .args([
            "-webroot",
            &webroot.to_string_lossy(),
            "-data",
            &data.to_string_lossy(),
            "-xray",
            &dir.path().join("missing-xray-rs").to_string_lossy(),
            "-port",
            &port.to_string(),
            "-no-browser",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let child = KillOnDrop(child);
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let first = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("server did not print its URL");
    // Upstream prints a single line: "Magic V2Ray PC: <url> (TUN needs root)".
    let rest = first
        .strip_prefix("Magic V2Ray PC: ")
        .unwrap_or_else(|| panic!("unexpected first line: {first:?}"));
    let url = rest
        .strip_suffix(" (TUN needs root)")
        .unwrap_or_else(|| panic!("missing TUN note in {first:?}"));
    assert!(
        rx.recv_timeout(Duration::from_millis(200)).is_err(),
        "unexpected extra output line"
    );
    let token = url
        .split("?token=")
        .nth(1)
        .unwrap_or_else(|| panic!("no token in {url:?}"));
    assert_eq!(token.len(), 48);
    let host = format!("127.0.0.1:{port}");

    // Token URL sets the cookie and redirects.
    let resp = raw_get(port, &format!("/?token={token}"), &host, "");
    assert!(resp.starts_with("HTTP/1.1 302"), "{resp}");
    assert!(resp.contains("location: /index.html") || resp.contains("Location: /index.html"));
    assert!(resp.contains("set-cookie: mv=") || resp.contains("Set-Cookie: mv="));

    // Bad Host is rejected even with the token.
    let resp = raw_get(port, &format!("/?token={token}"), "evil.example", "");
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    assert!(resp.ends_with("bad host\n"), "{resp}");

    // No cookie is 401; cookie + GET /index.html returns the page, which loads
    // the WASM bootstrap (`loader.js`); the bundle's webuiInit installs the
    // remote shim/override itself after the cut-over.
    let resp = raw_get(port, "/index.html", &host, "");
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
    let resp = raw_get(
        port,
        "/index.html",
        &host,
        &format!("Cookie: mv={token}\r\n"),
    );
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains("src=\"loader.js\""), "{resp}");
    assert!(!resp.contains("remote-shim.js"));

    // The WASM bundle is served from webroot/pkg with web MIME types.
    let resp = raw_get(
        port,
        "/pkg/mv2r-webui_bg.wasm",
        &host,
        &format!("Cookie: mv={token}\r\n"),
    );
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(
        resp.to_ascii_lowercase()
            .contains("content-type: application/wasm"),
        "{resp}"
    );
    let resp = raw_get(
        port,
        "/pkg/mv2r-webui.js",
        &host,
        &format!("Cookie: mv={token}\r\n"),
    );
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(
        resp.to_ascii_lowercase()
            .contains("content-type: text/javascript"),
        "{resp}"
    );

    // API session with cookie returns the CSRF token; without it 401.
    let resp = raw_get(
        port,
        "/api/session",
        &host,
        &format!("Cookie: mv={token}\r\n"),
    );
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains("\"csrf\":\""), "{resp}");
    assert!(resp.contains("\"ok\":true"));
    let resp = raw_get(port, "/api/session", &host, "");
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");

    // The data directory's location_assets folder was created on startup.
    assert!(data.join("location_assets").is_dir());

    drop(child);
}

#[test]
fn missing_or_incomplete_webroot_exits_one_with_actionable_guidance() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let xray = dir.path().join("missing-xray-rs");

    // Missing webroot directory.
    let out = bin()
        .args([
            "-webroot",
            &dir.path().join("nope").to_string_lossy(),
            "-data",
            &data.to_string_lossy(),
            "-xray",
            &xray.to_string_lossy(),
            "-no-browser",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("WebUI directory not found"), "{stderr}");
    assert!(stderr.contains("xtask"), "{stderr}");

    // Pre-cut-over webroot without pkg/ (the WASM bundle).
    let webroot = dir.path().join("webroot");
    std::fs::create_dir_all(&webroot).unwrap();
    std::fs::write(webroot.join("index.html"), "<html></html>").unwrap();
    std::fs::write(webroot.join("loader.js"), "import './pkg/mv2r-webui.js';").unwrap();
    let out = bin()
        .args([
            "-webroot",
            &webroot.to_string_lossy(),
            "-data",
            &data.to_string_lossy(),
            "-xray",
            &xray.to_string_lossy(),
            "-no-browser",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("WebUI is incomplete"), "{stderr}");
    assert!(stderr.contains("pkg/mv2r-webui.js"), "{stderr}");
    assert!(stderr.contains("pkg/mv2r-webui_bg.wasm"), "{stderr}");
    assert!(stderr.contains("xtask -- webui"), "{stderr}");
}

fn make_webroot(dir: &std::path::Path) -> std::path::PathBuf {
    let webroot = dir.join("webroot");
    std::fs::create_dir_all(webroot.join("pkg")).unwrap();
    std::fs::write(
        webroot.join("index.html"),
        "<html>\n<script type=\"module\" src=\"loader.js\"></script>\n</html>\n",
    )
    .unwrap();
    std::fs::write(
        webroot.join("login.html"),
        "<!doctype html><title>login</title>login page\n",
    )
    .unwrap();
    std::fs::write(webroot.join("remote-login.js"), "console.log('login');\n").unwrap();
    std::fs::write(
        webroot.join("loader.js"),
        "import init from './pkg/mv2r-webui.js';\n",
    )
    .unwrap();
    std::fs::write(
        webroot.join("pkg").join("mv2r-webui.js"),
        "export default {};\n",
    )
    .unwrap();
    std::fs::write(
        webroot.join("pkg").join("mv2r-webui_bg.wasm"),
        b"\0asm\x01\0\0\0",
    )
    .unwrap();
    webroot
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

fn raw_http_host(
    port: u16,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = stream.read_to_string(&mut out);
    out
}

fn raw_http(port: u16, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> String {
    raw_http_host(
        port,
        &format!("127.0.0.1:{port}"),
        method,
        path,
        headers,
        body,
    )
}

fn http_body(resp: &str) -> &str {
    resp.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("")
}

fn header_value(resp: &str, name: &str) -> Option<String> {
    let head = resp.split_once("\r\n\r\n").map(|(h, _)| h).unwrap_or(resp);
    let want = format!("{}:", name.to_ascii_lowercase());
    for line in head.split("\r\n").skip(1) {
        if line.to_ascii_lowercase().starts_with(&want) {
            return Some(line[want.len()..].trim().to_string());
        }
    }
    None
}

#[test]
fn set_password_writes_auth_json_and_prints_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let mut child = bin()
        .args(["-data", &data.to_string_lossy(), "-set-password", "alice"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"password123\r\nsecond line\n").unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stdout.is_empty(),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Go's main() creates <data>/location_assets before run().
    assert!(data.join("location_assets").is_dir());
    let raw = std::fs::read_to_string(data.join("auth.json")).unwrap();
    assert!(raw.starts_with("{\"User\":\"alice\",\"Salt\":\""), "{raw}");
    let a: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(a["User"], "alice");
    let salt = a["Salt"].as_str().unwrap();
    assert_eq!(salt.len(), 48);
    assert_eq!(
        a["Hash"],
        mv2r_desktop::auth::hash_password("password123", salt)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(data.join("auth.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Too short: exit 1 with the Go error, no auth.json.
    let data2 = dir.path().join("data2");
    let mut child = bin()
        .args(["-data", &data2.to_string_lossy(), "-set-password", "alice"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"short\n").unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("user required, password needs at least 8 characters"),
        "{stderr}"
    );
    assert!(!data2.join("auth.json").exists());
    // The data dir is still created before the check, like Go's main().
    assert!(data2.join("location_assets").is_dir());
}

#[test]
fn server_flag_validation_errors_match_go() {
    let dir = tempfile::tempdir().unwrap();
    let webroot = make_webroot(dir.path());
    let data = dir.path().join("data");
    let xray = dir.path().join("missing-xray-rs");
    let run = |extra: &[&str], data_dir: &std::path::Path| -> std::process::Output {
        let mut args: Vec<String> = vec![
            "-webroot".into(),
            webroot.to_string_lossy().into_owned(),
            "-data".into(),
            data_dir.to_string_lossy().into_owned(),
            "-xray".into(),
            xray.to_string_lossy().into_owned(),
            "-no-browser".into(),
        ];
        args.extend(extra.iter().map(|s| s.to_string()));
        bin().args(&args).output().unwrap()
    };

    let out = run(&["-listen", "not-an-ip"], &data);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("-listen must be an IP address"), "{err}");

    let out = run(&["-listen", "0.0.0.0"], &data);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("refusing to listen on 0.0.0.0 without -set-password"),
        "{err}"
    );

    let out = run(&["-cert", "c.pem"], &data);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("-cert and -key go together"), "{err}");

    let out = run(&["-key", "k.pem"], &data);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("-cert and -key go together"), "{err}");

    // Corrupt auth.json -> fatal load error.
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("auth.json"), b"{oops").unwrap();
    let out = run(&[], &data);
    assert_eq!(out.status.code(), Some(1));
    assert!(!out.stderr.is_empty());
}

#[test]
fn password_mode_server_smoke_auth_flow_and_lockout() {
    let dir = tempfile::tempdir().unwrap();
    let webroot = make_webroot(dir.path());
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    // Account for user "alice" with password "password123" and salt "salt".
    std::fs::write(
        data.join("auth.json"),
        r#"{"User":"alice","Salt":"salt","Hash":"c56901b594261452a36c64417b8867198eef4bfc53f56e5d7bb3c7f2a52df6ea"}"#,
    )
    .unwrap();
    let port = free_port();
    let mut child = bin()
        .args([
            "-webroot",
            &webroot.to_string_lossy(),
            "-data",
            &data.to_string_lossy(),
            "-xray",
            &dir.path().join("missing-xray-rs").to_string_lossy(),
            "-listen",
            "127.0.0.1",
            "-port",
            &port.to_string(),
            "-no-browser",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let child = KillOnDrop(child);
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let first = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("server did not print its panel line");
    assert_eq!(first, format!("Magic V2Ray panel on 127.0.0.1:{port}"));
    assert!(
        rx.recv_timeout(Duration::from_millis(200)).is_err(),
        "unexpected extra output line"
    );

    let secure_headers = |resp: &str| {
        assert_eq!(
            header_value(resp, "x-frame-options").as_deref(),
            Some("DENY"),
            "{resp}"
        );
        assert_eq!(
            header_value(resp, "x-content-type-options").as_deref(),
            Some("nosniff"),
            "{resp}"
        );
        assert_eq!(
            header_value(resp, "referrer-policy").as_deref(),
            Some("no-referrer"),
            "{resp}"
        );
    };

    // Unauthenticated / and /index.html redirect to /login.html.
    for path in ["/", "/index.html"] {
        let resp = raw_http(port, "GET", path, &[], "");
        assert!(resp.starts_with("HTTP/1.1 302"), "{resp}");
        assert_eq!(
            header_value(&resp, "location").as_deref(),
            Some("/login.html")
        );
        secure_headers(&resp);
    }
    // Public files are served without auth.
    let resp = raw_http(port, "GET", "/login.html", &[], "");
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(http_body(&resp).contains("login page"));
    secure_headers(&resp);
    let resp = raw_http(port, "GET", "/remote-login.js", &[], "");
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(http_body(&resp).contains("console.log('login')"));

    // Other unauthenticated paths are 401 JSON; there is no Host check.
    let resp = raw_http(port, "GET", "/api/session", &[], "");
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
    assert_eq!(
        http_body(&resp),
        "{\"error\":\"login required\",\"ok\":false}\n"
    );
    secure_headers(&resp);
    let resp = raw_http_host(port, "evil.example", "GET", "/api/session", &[], "");
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");

    let login = |body: &str| {
        raw_http(
            port,
            "POST",
            "/api/login",
            &[("Content-Type", "application/json")],
            body,
        )
    };
    let resp = login(r#"{"user":"alice","password":"wrongpass"}"#);
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
    assert_eq!(
        http_body(&resp),
        "{\"error\":\"wrong user name or password\",\"ok\":false}\n"
    );
    secure_headers(&resp);

    let resp = login(r#"{"user":"alice","password":"password123"}"#);
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    let body: serde_json::Value = serde_json::from_str(http_body(&resp)).unwrap();
    assert_eq!(body["ok"], true);
    let csrf = body["csrf"].as_str().unwrap().to_string();
    assert_eq!(csrf.len(), 48);
    let set_cookie = header_value(&resp, "set-cookie").unwrap();
    assert!(set_cookie.starts_with("mv="), "{set_cookie}");
    assert!(set_cookie.contains("; Path=/"), "{set_cookie}");
    assert!(set_cookie.contains("; Max-Age=86400"), "{set_cookie}");
    assert!(set_cookie.contains("; HttpOnly"), "{set_cookie}");
    assert!(set_cookie.contains("; SameSite=Strict"), "{set_cookie}");
    assert!(!set_cookie.contains("; Secure"), "{set_cookie}");
    let cookie = format!(
        "mv={}",
        set_cookie
            .strip_prefix("mv=")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
    );
    secure_headers(&resp);

    // Session cookie works; /api/info reports auth true, version and os.
    let resp = raw_http(port, "GET", "/api/session", &[("Cookie", &cookie)], "");
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    let session: serde_json::Value = serde_json::from_str(http_body(&resp)).unwrap();
    assert_eq!(session["csrf"], csrf.as_str());
    let resp = raw_http(port, "GET", "/api/info", &[("Cookie", &cookie)], "");
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    let info: serde_json::Value = serde_json::from_str(http_body(&resp)).unwrap();
    assert_eq!(info["auth"], true);
    assert_eq!(info["version"], "v8.1.3");
    assert_eq!(info["mode"], "nonroot");
    assert!(!info["os"].as_str().unwrap_or("").is_empty());

    // Non-GET without CSRF is 403 "csrf"; /api/open is always 501 in password mode.
    let resp = raw_http(port, "POST", "/api/proxy/stop", &[("Cookie", &cookie)], "");
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    assert_eq!(http_body(&resp), "csrf\n");
    secure_headers(&resp);
    let resp = raw_http(
        port,
        "POST",
        "/api/open",
        &[("Cookie", &cookie), ("X-MV-CSRF", &csrf)],
        r#"{"url":"http://example.com/"}"#,
    );
    assert!(resp.starts_with("HTTP/1.1 501"), "{resp}");
    assert_eq!(http_body(&resp), "{\"ok\":false}\n");
    let resp = raw_http(port, "GET", "/api/open", &[("Cookie", &cookie)], "");
    assert!(resp.starts_with("HTTP/1.1 501"), "{resp}");
    assert_eq!(http_body(&resp), "{\"ok\":false}\n");

    // Logout deletes the session (GET needs no CSRF header).
    let resp = raw_http(port, "GET", "/api/logout", &[("Cookie", &cookie)], "");
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert_eq!(http_body(&resp), "{\"ok\":true}\n");
    let resp = raw_http(port, "GET", "/api/session", &[("Cookie", &cookie)], "");
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");

    // The successful login above reset the failure counter; 5 wrong attempts
    // now lock this IP for 30 s.
    for _ in 0..5 {
        let resp = login(r#"{"user":"alice","password":"nope-nope"}"#);
        assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
    }
    let resp = login(r#"{"user":"alice","password":"password123"}"#);
    assert!(resp.starts_with("HTTP/1.1 429"), "{resp}");
    assert_eq!(
        http_body(&resp),
        "{\"error\":\"too many attempts, try again later\",\"ok\":false}\n"
    );
    secure_headers(&resp);

    drop(child);
}
