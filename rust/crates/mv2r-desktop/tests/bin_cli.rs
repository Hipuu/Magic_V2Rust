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
        "-data string",
        "data directory",
        "-no-browser",
        "do not open the browser",
        "-port int",
        "WebUI port on 127.0.0.1",
        "(default 8970)",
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
        assert!(stdout.contains("pc-0.1"), "{flag}: {stdout}");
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
    let second = rx.recv_timeout(Duration::from_secs(5)).unwrap_or_default();
    assert_eq!(second, "TUN needs root.");
    let url = first
        .strip_prefix("Magic V2Ray PC: ")
        .unwrap_or_else(|| panic!("unexpected first line: {first:?}"));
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
