mod common;

use common::*;
use mv2r_android::remote_http::{
    cookie, inject_shim, parse_http, serialize_response, DirAssets, HttpRequest, HttpResponse,
    MemoryAssets, ParseOutcome, RemoteWebServer, ANON, CSP, MAX_BODY, MAX_HEADER_BYTES,
};
use std::fs;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const INDEX_HTML: &str = "<html><head><script src=\"theme.js\"></script></head><body><script src=\"main.js\"></script></body></html>";

fn assets() -> Arc<MemoryAssets> {
    let mut a = MemoryAssets::new();
    a.insert("index.html", INDEX_HTML)
        .insert("login.html", "<html>login</html>")
        .insert("loader.js", "//loader")
        .insert("pkg/mv2r-webui.js", "//pkg")
        .insert("pkg/mv2r-webui_bg.wasm", [0u8, 0x61, 0x73, 0x6d])
        .insert("remote-login.css", "body{}")
        .insert("favicon.svg", "<svg xmlns=\"http://www.w3.org/2000/svg\"/>")
        .insert("favicon.png", vec![0x89, b'P', b'N', b'G'])
        .insert("main.js", "//main")
        .insert("theme.js", "//theme")
        .insert("style.css", "a{}")
        .insert("data.json", "{\"a\":1}")
        .insert("pic.jpg", [1u8, 2])
        .insert("pic.jpeg", [1u8, 2])
        .insert("pic.webp", [1u8, 2])
        .insert("fav.ico", [1u8, 2])
        .insert("font.woff2", [1u8, 2])
        .insert("blob.bin", [1u8, 2]);
    Arc::new(a)
}

fn server(env: &Env, assets: Arc<dyn mv2r_android::remote_http::AssetSource>) -> RemoteWebServer {
    RemoteWebServer::new(env.api.clone(), assets, mv2r_android::remote_http::no_log())
}

struct Wire {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Wire {
    fn header(&self, name: &str) -> Option<&str> {
        let n = name.to_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == n)
            .map(|(_, v)| v.as_str())
    }
    fn header_values(&self, name: &str) -> Vec<&str> {
        let n = name.to_lowercase();
        self.headers
            .iter()
            .filter(|(k, _)| *k == n)
            .map(|(_, v)| v.as_str())
            .collect()
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn parse_wire(raw: &[u8]) -> Wire {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("no header terminator");
    let head = String::from_utf8_lossy(&raw[..sep]).into_owned();
    let body = raw[sep + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let parts: Vec<&str> = status_line.splitn(3, ' ').collect();
    assert_eq!(parts[0], "HTTP/1.1", "status line {status_line:?}");
    let status: u16 = parts[1].parse().unwrap();
    let reason = parts.get(2).copied().unwrap_or("").to_string();
    let mut headers = Vec::new();
    for l in lines {
        let (k, v) = l.split_once(':').expect("bad response header");
        headers.push((k.trim().to_lowercase(), v.trim().to_string()));
    }
    Wire {
        status,
        reason,
        headers,
        body,
    }
}

fn send(server: &RemoteWebServer, raw: impl AsRef<[u8]>, ip: &str) -> Option<Wire> {
    server.serve_bytes(raw.as_ref(), ip).map(|b| parse_wire(&b))
}

fn req_raw(method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
    let mut s = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:18932\r\n");
    for (k, v) in headers {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method == "POST" || method == "PUT" {
        s.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    s.push_str("\r\n");
    s.push_str(body);
    s.into_bytes()
}

fn assert_security_headers(w: &Wire) {
    assert_eq!(w.header("cache-control"), Some("no-store"));
    assert_eq!(w.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(w.header("x-frame-options"), Some("DENY"));
    assert_eq!(w.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(w.header("content-security-policy"), Some(CSP));
    assert_eq!(w.header("connection"), Some("close"));
}

#[test]
fn static_serving_redirects_anon_page_shim_and_traversal() {
    let env = root_env();
    let srv = server(&env, assets());
    let token = env.session.token.clone();

    // anonymous: / and /index.html redirect to the login page with exact headers
    for path in ["/", "/index.html", "/?x=1"] {
        let w = send(&srv, req_raw("GET", path, &[], ""), "127.0.0.1").unwrap();
        assert_eq!(w.status, 302, "{path}");
        assert_eq!(w.reason, "Found");
        assert_eq!(w.header("location"), Some("/login.html"));
        assert_eq!(w.header("content-length"), Some("0"));
        assert!(w.header("content-type").is_none());
        assert_security_headers(&w);
        assert!(w.body.is_empty());
        assert_eq!(
            w.headers
                .iter()
                .map(|(k, _)| k.as_str())
                .collect::<Vec<_>>(),
            vec![
                "location",
                "content-length",
                "connection",
                "cache-control",
                "x-content-type-options",
                "x-frame-options",
                "referrer-policy",
                "content-security-policy"
            ]
        );
    }

    // anonymous public files: login screen, scripts, styles, icons
    for (path, mime) in [
        ("/login.html", "text/html; charset=utf-8"),
        ("/loader.js", "application/javascript; charset=utf-8"),
        (
            "/pkg/mv2r-webui.js",
            "application/javascript; charset=utf-8",
        ),
        ("/pkg/mv2r-webui_bg.wasm", "application/wasm"),
        ("/remote-login.css", "text/css; charset=utf-8"),
        ("/favicon.svg", "image/svg+xml"),
        ("/favicon.png", "image/png"),
    ] {
        let w = send(&srv, req_raw("GET", path, &[], ""), "127.0.0.1").unwrap();
        assert_eq!(w.status, 200, "{path}");
        assert_eq!(w.header("content-type"), Some(mime), "{path}");
        assert_security_headers(&w);
        assert_eq!(
            w.header("content-length"),
            Some(w.body.len().to_string().as_str())
        );
    }
    assert_eq!(
        send(&srv, req_raw("GET", "/login.html", &[], ""), "1.1.1.1")
            .unwrap()
            .text(),
        "<html>login</html>"
    );

    // anonymous non-public paths: 401, API included
    for path in ["/main.js", "/theme.js", "/api/info", "/api/", "/nope"] {
        let w = send(&srv, req_raw("GET", path, &[], ""), "127.0.0.1").unwrap();
        assert_eq!(w.status, 401, "{path}");
        assert_eq!(w.reason, "Unauthorized");
        if path.starts_with("/api/") {
            assert_eq!(
                w.header("content-type"),
                Some("application/json; charset=utf-8")
            );
            assert_eq!(w.text(), "{\"ok\":false,\"error\":\"login required\"}");
        } else {
            assert_eq!(w.header("content-type"), Some("text/plain; charset=utf-8"));
            assert_eq!(w.text(), "login required");
        }
        assert_security_headers(&w);
    }
    // login page with a query string still resolves to the allowlisted path
    let w = send(
        &srv,
        req_raw("GET", "/login.html?x=1", &[], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 200);

    // authenticated: / serves index with shim injected before theme.js and override after main.js
    let cookie = format!("mv_session={token}");
    let w = send(
        &srv,
        req_raw("GET", "/", &[("Cookie", &cookie)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 200);
    assert_eq!(w.header("content-type"), Some("text/html; charset=utf-8"));
    let idx = w.text();
    assert!(idx.find("remote-shim.js").unwrap() < idx.find("theme.js").unwrap());
    assert!(idx.find("main.js").unwrap() < idx.find("remote-override.js").unwrap());
    assert_eq!(
        idx,
        "<html><head><script src=\"remote-shim.js\"></script>\n    <script src=\"theme.js\"></script></head><body><script src=\"main.js\"></script>\n    <script src=\"remote-override.js\"></script></body></html>"
    );
    // Cookie parsing: other cookies around it, exact name match
    let w = send(
        &srv,
        req_raw(
            "GET",
            "/main.js",
            &[("Cookie", &format!("a=1; mv_session={token}; b=2"))],
            "",
        ),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 200);
    assert_eq!(w.text(), "//main");
    for bad_cookie in [
        format!("mv_session={}", "0".repeat(64)),
        format!("xmv_session={token}"),
        format!("mv_session={token}x"),
        "other=1".to_string(),
    ] {
        let w = send(
            &srv,
            req_raw("GET", "/main.js", &[("Cookie", &bad_cookie)], ""),
            "127.0.0.1",
        )
        .unwrap();
        assert_eq!(w.status, 401, "{bad_cookie}");
    }
    // session lookup refreshes last_seen and works until it expires
    env.clock.fetch_add(1_000, Ordering::SeqCst);
    let w = send(
        &srv,
        req_raw("GET", "/main.js", &[("Cookie", &cookie)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 200);

    // shim only for /index.html, not other html files (login.html is served as is)
    let w = send(
        &srv,
        req_raw("GET", "/login.html", &[("Cookie", &cookie)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.text(), "<html>login</html>");

    // MIME types and unknown extensions
    for (path, mime) in [
        ("/main.js", "application/javascript; charset=utf-8"),
        ("/theme.js", "application/javascript; charset=utf-8"),
        ("/style.css", "text/css; charset=utf-8"),
        ("/data.json", "application/json; charset=utf-8"),
        ("/favicon.png", "image/png"),
        ("/favicon.svg", "image/svg+xml"),
        ("/pic.jpg", "image/jpeg"),
        ("/pic.jpeg", "image/jpeg"),
        ("/pic.webp", "image/webp"),
        ("/fav.ico", "image/x-icon"),
        ("/font.woff2", "font/woff2"),
        ("/blob.bin", "application/octet-stream"),
    ] {
        let w = send(
            &srv,
            req_raw("GET", path, &[("Cookie", &cookie)], ""),
            "127.0.0.1",
        )
        .unwrap();
        assert_eq!(w.status, 200, "{path}");
        assert_eq!(w.header("content-type"), Some(mime), "{path}");
    }
    // uppercase extension also maps
    let w = send(
        &srv,
        req_raw("GET", "/data.JSON", &[("Cookie", &cookie)], ""),
        "127.0.0.1",
    )
    .unwrap();
    // not an asset (case-sensitive lookup), but the MIME rule itself is case-insensitive
    assert_eq!(w.status, 404);
    assert_eq!(
        mv2r_android::remote_http::mime("/X.JSON"),
        "application/json; charset=utf-8"
    );

    // static traversal / invalid paths with a session: all 404 "not found"
    for bad in [
        "/../etc/passwd",
        "/..%2f..%2fetc/passwd",
        "/a//b.js",
        "/data/adb/x",
        "/main.js%00.png",
        "/.hidden.js",
        "/webui_remote.json",
        "/a..b.js",
        "/missing.js",
        "/login.html/",
        "/sub/",
    ] {
        let w = send(
            &srv,
            req_raw("GET", bad, &[("Cookie", &cookie)], ""),
            "127.0.0.1",
        )
        .unwrap();
        assert_eq!(w.status, 404, "{bad}");
        assert_eq!(w.reason, "Not Found");
        assert_eq!(w.header("content-type"), Some("text/plain; charset=utf-8"));
        assert_eq!(w.text(), "not found");
        assert_security_headers(&w);
    }
    // a directory entry is not served: assets.read returns bytes only for files

    // non-api methods on static paths are always 405 (before auth)
    for method in ["POST", "PUT", "DELETE"] {
        let w = send(&srv, req_raw(method, "/login.html", &[], ""), "127.0.0.1").unwrap();
        assert_eq!(w.status, 405, "{method}");
        assert_eq!(w.reason, "Method Not Allowed");
        assert_eq!(w.text(), "method not allowed");
        assert_security_headers(&w);
    }

    // HEAD: headers with the real Content-Length, no body
    let w = send(&srv, req_raw("HEAD", "/login.html", &[], ""), "127.0.0.1").unwrap();
    assert_eq!(w.status, 200);
    assert_eq!(w.header("content-length"), Some("18"));
    assert!(w.body.is_empty());
    let w = send(&srv, req_raw("HEAD", "/", &[], ""), "127.0.0.1").unwrap();
    assert_eq!(w.status, 302);
    assert_eq!(w.header("location"), Some("/login.html"));
    assert!(w.body.is_empty());
    let w = send(&srv, req_raw("HEAD", "/main.js", &[], ""), "127.0.0.1").unwrap();
    assert_eq!(w.status, 401);
    assert_eq!(w.header("content-length"), Some("14"));
    assert!(w.body.is_empty());
    let w = send(
        &srv,
        req_raw("HEAD", "/", &[("Cookie", &cookie)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 200);
    assert!(
        w.header("content-length")
            .unwrap()
            .parse::<usize>()
            .unwrap()
            > 0
    );
    assert!(w.body.is_empty());
    let w = send(
        &srv,
        req_raw("HEAD", "/missing.js", &[("Cookie", &cookie)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 404);
    assert_eq!(w.header("content-length"), Some("9"));
    assert!(w.body.is_empty());

    // server stop clears sessions; closed flag
    assert!(!srv.is_closed());
    srv.stop();
    assert!(srv.is_closed());
    let w = send(
        &srv,
        req_raw("GET", "/main.js", &[("Cookie", &cookie)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 401);
}

#[test]
fn api_guard_csrf_origin_content_type_head_and_login_flow() {
    let env = root_env();
    let srv = server(&env, assets());
    let token = env.session.token.clone();
    let csrf = env.session.csrf.clone();
    let cookie_h = format!("mv_session={token}");
    let json_ct = "application/json";

    // authenticated GET
    let w = send(
        &srv,
        req_raw("GET", "/api/session", &[("Cookie", &cookie_h)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 200);
    assert_eq!(
        w.header("content-type"),
        Some("application/json; charset=utf-8")
    );
    assert_eq!(w.text(), format!("{{\"ok\":true,\"csrf\":\"{csrf}\"}}"));
    assert_security_headers(&w);

    // mutating API requires CSRF when a session exists
    env.engine.set(|s| s.calls.clear());
    let w = send(
        &srv,
        req_raw(
            "POST",
            "/api/proxy/restart",
            &[("Cookie", &cookie_h), ("Content-Type", json_ct)],
            "{}",
        ),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 403);
    assert_eq!(
        w.text(),
        "{\"ok\":false,\"error\":\"missing or wrong CSRF token\"}"
    );
    let w = send(
        &srv,
        req_raw(
            "POST",
            "/api/proxy/restart",
            &[
                ("Cookie", &cookie_h),
                ("Content-Type", json_ct),
                ("X-MV-CSRF", "deadbeef"),
            ],
            "{}",
        ),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 403);
    assert_eq!(
        w.text(),
        "{\"ok\":false,\"error\":\"missing or wrong CSRF token\"}"
    );
    assert!(env.engine.calls().is_empty());

    // cross-origin refused before content-type / CSRF checks
    let w = send(
        &srv,
        req_raw(
            "POST",
            "/api/proxy/restart",
            &[
                ("Cookie", &cookie_h),
                ("Content-Type", "text/plain"),
                ("Origin", "http://evil.example"),
            ],
            "x",
        ),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 403);
    assert_eq!(
        w.text(),
        "{\"ok\":false,\"error\":\"cross-origin request refused\"}"
    );
    // matching Origin (http or https, case-insensitive) passes
    for origin in [
        "http://127.0.0.1:18932",
        "https://127.0.0.1:18932",
        "HTTP://127.0.0.1:18932",
    ] {
        let w = send(
            &srv,
            req_raw(
                "POST",
                "/api/proxy/restart",
                &[
                    ("Cookie", &cookie_h),
                    ("Content-Type", json_ct),
                    ("X-MV-CSRF", &csrf),
                    ("Origin", origin),
                ],
                "{}",
            ),
            "127.0.0.1",
        )
        .unwrap();
        assert_eq!(w.status, 200, "{origin}: {}", w.text());
    }
    // Origin present but Host missing -> refused
    let raw = format!(
        "POST /api/proxy/restart HTTP/1.1\r\nOrigin: http://x\r\nCookie: {cookie_h}\r\nX-MV-CSRF: {csrf}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
    );
    let w = send(&srv, raw, "127.0.0.1").unwrap();
    assert_eq!(w.status, 403);
    assert_eq!(
        w.text(),
        "{\"ok\":false,\"error\":\"cross-origin request refused\"}"
    );

    // body with non-JSON Content-Type -> 415 before CSRF check (even with a bad token)
    for ct in [
        None,
        Some("text/plain"),
        Some("application/x-www-form-urlencoded"),
    ] {
        let mut headers = vec![("Cookie", cookie_h.as_str())];
        if let Some(c) = ct {
            headers.push(("Content-Type", c));
        }
        let w = send(
            &srv,
            req_raw("POST", "/api/proxy/restart", &headers, "x=1"),
            "127.0.0.1",
        )
        .unwrap();
        assert_eq!(w.status, 415, "ct={ct:?}");
        assert_eq!(
            w.text(),
            "{\"ok\":false,\"error\":\"application/json required\"}"
        );
    }
    // application/json with parameters is fine; empty body needs no Content-Type
    env.engine.set(|s| s.calls.clear());
    let w = send(
        &srv,
        req_raw(
            "POST",
            "/api/proxy/restart",
            &[
                ("Cookie", &cookie_h),
                ("Content-Type", "Application/JSON; charset=utf-8"),
                ("X-MV-CSRF", &csrf),
            ],
            "{}",
        ),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 200, "{}", w.text());
    assert!(env.engine.calls().contains(&"proxy:restart".to_string()));
    let raw = format!(
        "POST /api/proxy/stop HTTP/1.1\r\nHost: 127.0.0.1:18932\r\nCookie: {cookie_h}\r\nX-MV-CSRF: {csrf}\r\nContent-Length: 0\r\n\r\n"
    );
    let w = send(&srv, raw, "127.0.0.1").unwrap();
    assert_eq!(w.status, 200, "{}", w.text());

    // GET has no CSRF requirement; API enforces the method
    let w = send(
        &srv,
        req_raw("GET", "/api/proxy/restart", &[("Cookie", &cookie_h)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 405);
    assert_eq!(w.text(), "{\"ok\":false,\"error\":\"method not allowed\"}");

    // no session: mutating API skips CSRF check and gets 401 from the API
    let w = send(
        &srv,
        req_raw(
            "POST",
            "/api/proxy/restart",
            &[("Content-Type", json_ct)],
            "{}",
        ),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 401);
    assert_eq!(w.text(), "{\"ok\":false,\"error\":\"login required\"}");
    // ...unless cross-origin, which is refused first
    let w = send(
        &srv,
        req_raw(
            "POST",
            "/api/proxy/restart",
            &[("Origin", "http://evil.example")],
            "{}",
        ),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 403);
    assert_eq!(
        w.text(),
        "{\"ok\":false,\"error\":\"cross-origin request refused\"}"
    );

    // HEAD is not mutating: no CSRF needed, API replies with headers only
    let w = send(
        &srv,
        req_raw("HEAD", "/api/session", &[("Cookie", &cookie_h)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 200);
    let full_len = format!("{{\"ok\":true,\"csrf\":\"{csrf}\"}}").len();
    assert_eq!(
        w.header("content-length"),
        Some(full_len.to_string().as_str())
    );
    assert!(w.body.is_empty());
    let w = send(
        &srv,
        req_raw("HEAD", "/api/info", &[("Cookie", &cookie_h)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 404);
    assert_eq!(w.text(), "");

    // login page flow: POST /api/login without cookie; cross-origin login refused
    let w = send(
        &srv,
        req_raw(
            "POST",
            "/api/login",
            &[("Content-Type", json_ct), ("Origin", "http://evil.example")],
            &login_body(USER, PASS),
        ),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 403);
    assert_eq!(
        w.text(),
        "{\"ok\":false,\"error\":\"cross-origin request refused\"}"
    );
    let w = send(
        &srv,
        req_raw(
            "POST",
            "/api/login",
            &[("Content-Type", json_ct)],
            &login_body(USER, PASS),
        ),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 200, "{}", w.text());
    let set_cookie = w.header_values("set-cookie");
    assert_eq!(set_cookie.len(), 1);
    assert!(set_cookie[0].starts_with("mv_session="));
    assert!(set_cookie[0].contains("; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200"));
    let new_cookie = set_cookie[0].split(';').next().unwrap().to_string();
    let new_csrf = mv2r_android::remote_json::parse_object(&w.text()).unwrap()["csrf"]
        .as_str()
        .unwrap()
        .to_string();
    // the fresh cookie authenticates again
    let w = send(
        &srv,
        req_raw("GET", "/api/session", &[("Cookie", &new_cookie)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.text(), format!("{{\"ok\":true,\"csrf\":\"{new_csrf}\"}}"));

    // logged-in session posting to /api/login: CSRF check applies (session != null)
    let w = send(
        &srv,
        req_raw(
            "POST",
            "/api/login",
            &[("Cookie", &cookie_h), ("Content-Type", json_ct)],
            &login_body(USER, PASS),
        ),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 403);
    assert_eq!(
        w.text(),
        "{\"ok\":false,\"error\":\"missing or wrong CSRF token\"}"
    );

    // logout over HTTP sets the expired cookie and ends the session
    let w = send(
        &srv,
        req_raw(
            "POST",
            "/api/logout",
            &[("Cookie", &new_cookie), ("X-MV-CSRF", &new_csrf)],
            "",
        ),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 200);
    assert_eq!(w.text(), "{\"ok\":true}");
    assert_eq!(
        w.header_values("set-cookie"),
        vec!["mv_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"]
    );
    let w = send(
        &srv,
        req_raw("GET", "/api/session", &[("Cookie", &new_cookie)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 401);

    // PUT /api/files/config: form-style body refused with 415 and no engine/file change
    let w = send(
        &srv,
        req_raw(
            "PUT",
            "/api/files/config",
            &[
                ("Cookie", &cookie_h),
                ("X-MV-CSRF", &csrf),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            "content=x",
        ),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 415);
    assert!(!env.datadir.join("config.v3.json").exists());
    let w = send(
        &srv,
        req_raw(
            "PUT",
            "/api/files/config",
            &[
                ("Cookie", &cookie_h),
                ("X-MV-CSRF", &csrf),
                ("Content-Type", json_ct),
            ],
            "{\"content\":\"{\\\"a\\\":1}\"}",
        ),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 200, "{}", w.text());
    assert_eq!(
        fs::read_to_string(env.datadir.join("config.v3.json")).unwrap(),
        "{\"a\":1}"
    );
    let w = send(
        &srv,
        req_raw("GET", "/api/files/config", &[("Cookie", &cookie_h)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 200);
    assert_eq!(
        w.text(),
        "{\"ok\":true,\"exists\":true,\"content\":\"{\\\"a\\\":1}\"}"
    );
}

#[test]
fn login_rate_limit_over_http_sets_retry_after() {
    let env = root_env();
    let srv = server(&env, assets());
    let ip = "198.51.100.77";
    for i in 0..5 {
        let w = send(
            &srv,
            req_raw(
                "POST",
                "/api/login",
                &[("Content-Type", "application/json")],
                &login_body(USER, &format!("wrong-guess-{i}")),
            ),
            ip,
        )
        .unwrap();
        assert_eq!(w.status, 401, "attempt {i}");
        assert!(w.header("retry-after").is_none());
    }
    let w = send(
        &srv,
        req_raw(
            "POST",
            "/api/login",
            &[("Content-Type", "application/json")],
            &login_body(USER, PASS),
        ),
        ip,
    )
    .unwrap();
    assert_eq!(w.status, 429);
    assert_eq!(w.reason, "Too Many Requests");
    assert_eq!(w.header("retry-after"), Some("30"));
    assert_eq!(
        w.text(),
        "{\"ok\":false,\"error\":\"too many attempts, wait 30 s\"}"
    );
    // Retry-After appears after CSP and before Set-Cookie; no Set-Cookie on failure
    let keys: Vec<&str> = w.headers.iter().map(|(k, _)| k.as_str()).collect();
    let csp_i = keys
        .iter()
        .position(|k| *k == "content-security-policy")
        .unwrap();
    let ra_i = keys.iter().position(|k| *k == "retry-after").unwrap();
    assert!(csp_i < ra_i);
    assert!(w.header_values("set-cookie").is_empty());
    // another client address can still log in
    env.clock.fetch_add(31_000, Ordering::SeqCst);
    let w = send(
        &srv,
        req_raw(
            "POST",
            "/api/login",
            &[("Content-Type", "application/json")],
            &login_body(USER, PASS),
        ),
        ip,
    )
    .unwrap();
    assert_eq!(w.status, 200, "{}", w.text());
    // wrong content type on login -> 415
    let w = send(
        &srv,
        req_raw(
            "POST",
            "/api/login",
            &[("Content-Type", "text/plain")],
            &login_body(USER, PASS),
        ),
        "198.51.100.78",
    )
    .unwrap();
    assert_eq!(w.status, 415);
}

#[test]
fn protocol_limits_and_parse_errors_over_http() {
    let env = root_env();
    let srv = server(&env, assets());
    // peer closed before a full head -> no response bytes at all
    assert!(srv.serve_bytes(b"", "127.0.0.1").is_none());
    assert!(srv
        .serve_bytes(b"GET / HTTP/1.1\r\nHost: x\r\n", "127.0.0.1")
        .is_none());

    let cases: &[(&[u8], u16, &str, &str)] = &[
        (
            b"PATCH / HTTP/1.1\r\nHost: x\r\n\r\n",
            405,
            "Method Not Allowed",
            "method not allowed",
        ),
        (
            b"GET / HTTP/2.0\r\nHost: x\r\n\r\n",
            400,
            "Bad Request",
            "bad request line",
        ),
        (
            b"GET relative HTTP/1.1\r\nHost: x\r\n\r\n",
            400,
            "Bad Request",
            "bad target",
        ),
        (
            b"GET / HTTP/1.1\r\nBadHeader\r\n\r\n",
            400,
            "Bad Request",
            "bad header",
        ),
        (
            b"GET / HTTP/1.1\r\nContent-Length: nope\r\n\r\n",
            400,
            "Bad Request",
            "bad Content-Length",
        ),
        (
            b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            501,
            "Not Implemented",
            "chunked bodies are not supported",
        ),
        (
            b"GET / HTTP/1.1\r\nTransfer-Encoding: identity\r\n\r\n",
            501,
            "Not Implemented",
            "chunked bodies are not supported",
        ),
        (
            b"GET / HTTP/1.1\r\nContent-Length: 12582913\r\n\r\n",
            413,
            "Payload Too Large",
            "body too large",
        ),
        (
            b"POST /api/login HTTP/1.1\r\nHost: x\r\n\r\n",
            411,
            "Length Required",
            "Content-Length required",
        ),
        (
            b"PUT /api/files/hosts HTTP/1.1\r\nHost: x\r\n\r\n",
            411,
            "Length Required",
            "Content-Length required",
        ),
        (
            b"POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc",
            400,
            "Bad Request",
            "truncated body",
        ),
    ];
    for (raw, status, reason, msg) in cases {
        let wire = srv
            .serve_bytes(raw, "127.0.0.1")
            .unwrap_or_else(|| panic!("no response for {:?}", String::from_utf8_lossy(raw)));
        let w = parse_wire(&wire);
        assert_eq!(w.status, *status, "{:?}", String::from_utf8_lossy(raw));
        assert_eq!(w.reason, *reason);
        assert_eq!(w.header("content-type"), Some("text/plain; charset=utf-8"));
        assert_eq!(w.text(), *msg);
        assert_security_headers(&w);
        assert!(w.header("retry-after").is_none());
        assert!(w.header_values("set-cookie").is_empty());
    }
    // MAX_BODY is accepted by the framing check; the in-memory input then ends inside the body (400 truncated)
    let ok_max = b"POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Length: 12582912\r\n\r\n";
    let w = parse_wire(&srv.serve_bytes(ok_max, "127.0.0.1").unwrap());
    assert_eq!(w.status, 400);
    assert_eq!(w.text(), "truncated body");
    // header limit: 16 KiB accepted, one byte more -> 431
    let mut h = b"GET /login.html HTTP/1.1\r\nHost: x\r\nX: ".to_vec();
    h.resize(MAX_HEADER_BYTES - 4, b'a');
    h.extend_from_slice(b"\r\n\r\n");
    assert_eq!(h.len(), MAX_HEADER_BYTES);
    let w = parse_wire(&srv.serve_bytes(&h, "127.0.0.1").unwrap());
    assert_eq!(w.status, 200);
    let mut h = b"GET /login.html HTTP/1.1\r\nHost: x\r\nX: ".to_vec();
    h.resize(MAX_HEADER_BYTES - 3, b'a');
    h.extend_from_slice(b"\r\n\r\n");
    let w = parse_wire(&srv.serve_bytes(&h, "127.0.0.1").unwrap());
    assert_eq!(w.status, 431);
    assert_eq!(w.reason, "Request Header Fields Too Large");
    assert_eq!(w.text(), "headers too large");
    const {
        assert!(MAX_BODY == 12 << 20);
    }

    // duplicate headers: last value wins; Content-Length 0 lets POST through
    let raw = b"POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nContent-Length: 0\r\n\r\n";
    let w = parse_wire(&srv.serve_bytes(raw, "127.0.0.1").unwrap());
    // empty body -> bad JSON from MiniJson (Content-Type only matters for non-empty bodies)
    assert_eq!(w.status, 400);
    assert_eq!(
        w.text(),
        "{\"ok\":false,\"error\":\"bad JSON: unexpected end\"}"
    );

    // direct parser check: content-type is lowercased, header names too
    let raw = b"GET /login.html?A=%E2%9C%93 HTTP/1.1\r\nHOST:  Example.COM \r\nContent-Type: TEXT/HTML; Charset=UTF-8\r\n\r\n";
    let mut cur = std::io::Cursor::new(&raw[..]);
    match parse_http(&mut cur) {
        ParseOutcome::Request(h) => {
            let HttpRequest {
                host,
                content_type,
                query,
                ..
            } = *h;
            assert_eq!(host.as_deref(), Some("Example.COM"));
            assert_eq!(content_type.as_deref(), Some("text/html; charset=utf-8"));
            assert_eq!(query, vec![("A".to_string(), "✓".to_string())]);
        }
        other => panic!("unexpected {other:?}"),
    }
    // raw serialization sanity: Content-Length is the byte length for UTF-8 bodies
    let r = HttpResponse::plain(200, "é");
    let wire = String::from_utf8(serialize_response(&r)).unwrap();
    assert!(wire.contains("Content-Length: 2\r\n"));
    assert!(wire.ends_with("\r\n\r\né"));
}

#[test]
fn dir_assets_serve_real_webroot_like_apk_assets() {
    // Build a tiny webroot directory and serve through DirAssets
    let env = root_env();
    let web = env.tmp.path().join("webroot");
    std::fs::create_dir_all(&web).unwrap();
    std::fs::write(web.join("index.html"), INDEX_HTML).unwrap();
    std::fs::write(web.join("login.html"), "<html>login</html>").unwrap();
    std::fs::write(web.join("main.js"), "//main").unwrap();
    std::fs::write(web.join("theme.js"), "//theme").unwrap();
    std::fs::write(web.join("big.js"), vec![b'x'; (8 << 20) + 1]).unwrap();
    let srv = server(&env, Arc::new(DirAssets::new(&web)));
    let cookie = format!("mv_session={}", env.session.token);
    let w = send(
        &srv,
        req_raw("GET", "/", &[("Cookie", &cookie)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 200);
    assert!(w.text().contains("remote-shim.js"));
    // files over 8 MiB are treated as missing
    let w = send(
        &srv,
        req_raw("GET", "/big.js", &[("Cookie", &cookie)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 404);
    // anonymous login page allowed
    let w = send(&srv, req_raw("GET", "/login.html", &[], ""), "127.0.0.1").unwrap();
    assert_eq!(w.status, 200);
    // asset root escape is impossible through the static regex even if an
    // asset source is sloppy: DirAssets itself refuses traversal names
    let da = DirAssets::new(&web);
    use mv2r_android::remote_http::AssetSource;
    assert!(da.read("../index.html").is_none());
}

#[test]
fn real_repository_webroot_serves_index_login_and_shim() {
    // The repository's real WebUI assets, when present next to the crate:
    // after the WASM cut-over index.html loads `loader.js` (which imports
    // `pkg/mv2r-webui.js`), all three are anonymously fetchable for the login
    // screen, and the rest of the webroot stays behind the session cookie.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../app/src/main/assets/webroot");
    if !root.join("index.html").is_file() {
        return;
    }
    let env = root_env();
    let srv = server(&env, Arc::new(DirAssets::new(&root)));
    let cookie = format!("mv_session={}", env.session.token);
    let w = send(
        &srv,
        req_raw("GET", "/", &[("Cookie", &cookie)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 200, "{}", w.text());
    let idx = w.text();
    assert!(idx.contains("src=\"loader.js\""), "{idx}");
    assert!(!idx.contains("src=\"remote-shim.js\""));
    assert!(!idx.contains("src=\"main.js\""));
    // the anonymous login page, its stylesheet/icon and the WASM bootstrap are served
    for (path, mime) in [
        ("/login.html", "text/html; charset=utf-8"),
        ("/loader.js", "application/javascript; charset=utf-8"),
        ("/remote-login.css", "text/css; charset=utf-8"),
        ("/favicon.svg", "image/svg+xml"),
    ] {
        let w = send(&srv, req_raw("GET", path, &[], ""), "127.0.0.1").unwrap();
        assert_eq!(w.status, 200, "{path}");
        assert_eq!(w.header("content-type"), Some(mime), "{path}");
    }
    if root.join("pkg/mv2r-webui.js").is_file() {
        for (path, mime) in [
            (
                "/pkg/mv2r-webui.js",
                "application/javascript; charset=utf-8",
            ),
            ("/pkg/mv2r-webui_bg.wasm", "application/wasm"),
        ] {
            let w = send(&srv, req_raw("GET", path, &[], ""), "127.0.0.1").unwrap();
            assert_eq!(w.status, 200, "{path}");
            assert_eq!(w.header("content-type"), Some(mime), "{path}");
        }
    }
    // the stylesheet stays behind login
    let w = send(&srv, req_raw("GET", "/style.css", &[], ""), "127.0.0.1").unwrap();
    assert_eq!(w.status, 401);
    let w = send(
        &srv,
        req_raw("GET", "/style.css", &[("Cookie", &cookie)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 200);
    assert_eq!(w.header("content-type"), Some("text/css; charset=utf-8"));
    // webui_remote.json is never part of the webroot
    let w = send(
        &srv,
        req_raw("GET", "/webui_remote.json", &[("Cookie", &cookie)], ""),
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(w.status, 404);
}

#[test]
fn memory_assets_and_inject_helpers() {
    let mut a = MemoryAssets::new();
    a.insert("x.js", "x");
    use mv2r_android::remote_http::AssetSource;
    assert_eq!(a.read("x.js"), Some(b"x".to_vec()));
    assert_eq!(a.read("y.js"), None);
    // ANON list: login screen + its stylesheet/icons + the WASM bootstrap bundle
    assert_eq!(
        ANON,
        [
            "/login.html",
            "/loader.js",
            "/pkg/mv2r-webui.js",
            "/pkg/mv2r-webui_bg.wasm",
            "/remote-login.css",
            "/favicon.svg",
            "/favicon.png",
            "/apple-touch-icon.png"
        ]
    );
    // inject_shim returns original bytes byte-for-byte when the anchor is absent
    let raw = b"\xff<html>no anchor</html>";
    assert_eq!(inject_shim(raw), raw);
    // cookie helper
    assert_eq!(
        cookie("t", 1),
        "mv_session=t; Path=/; HttpOnly; SameSite=Strict; Max-Age=1"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_loopback_server_end_to_end_and_bind_refusal() {
    let env = root_env();
    let srv = Arc::new(server(&env, assets()));
    // unusable configs are refused before binding
    let mut bad = fast_config(true, "127.0.0.1", 8080);
    bad.user = "ab".into();
    let err = srv.bind(&bad).await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "remote WebUI is off or has no user name / password"
    );
    let mut disabled = fast_config(false, "127.0.0.1", 8080);
    disabled.enabled = false;
    assert!(srv.bind(&disabled).await.is_err());
    let mut badbind = fast_config(true, "localhost", 8080);
    badbind.bind = "localhost".into();
    assert!(srv.bind(&badbind).await.is_err());

    // pick a free loopback port
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let cfg = fast_config(true, "127.0.0.1", port as i32);
    let listeners = srv.bind(&cfg).await.unwrap();
    assert_eq!(listeners.len(), 1);
    assert_eq!(listeners[0].local_addr().unwrap().port(), port);
    tokio::spawn(srv.clone().run(listeners));

    // simple HTTP client over loopback (tokio)
    async fn roundtrip(port: u16, raw: Vec<u8>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        s.write_all(&raw).await.unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
                Ok(Err(_)) => break,
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    let raw =
        format!("GET /login.html HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
            .into_bytes();
    let resp = roundtrip(port, raw).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
    assert!(resp.ends_with("<html>login</html>"), "{resp}");
    assert!(resp.contains("X-Frame-Options: DENY\r\n"));

    let raw = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
        .into_bytes();
    let resp = roundtrip(port, raw).await;
    assert!(resp.starts_with("HTTP/1.1 302 Found\r\n"), "{resp}");
    assert!(resp.contains("Location: /login.html\r\n"));

    let cookie = format!("mv_session={}", env.session.token);
    let raw = format!(
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    let resp = roundtrip(port, raw).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
    assert!(resp.contains("remote-shim.js"));

    let raw = format!(
        "GET /api/session HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    let resp = roundtrip(port, raw).await;
    assert!(resp.contains(&env.session.csrf), "{resp}");

    // a client that closes without sending anything gets no response and does
    // not hang the server; another request still works
    {
        let s = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        drop(s);
    }
    let raw = format!(
        "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        login_body(USER, PASS).len(),
        login_body(USER, PASS)
    )
    .into_bytes();
    let resp = roundtrip(port, raw).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
    assert!(resp.contains("Set-Cookie: mv_session="), "{resp}");

    srv.stop();
}
