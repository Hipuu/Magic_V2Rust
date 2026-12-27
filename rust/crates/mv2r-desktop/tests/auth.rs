mod common;

use axum::body::Body;
use axum::http::Request;
use common::*;
use mv2r_desktop::auth::{password_guard, Account, PeerAddr, TlsConn};
use std::net::SocketAddr;

const SALT: &str = "salt";
// hash_password("password123", "salt")
const HASH: &str = "c56901b594261452a36c64417b8867198eef4bfc53f56e5d7bb3c7f2a52df6ea";

fn test_account() -> Account {
    Account {
        user: "alice".into(),
        salt: SALT.into(),
        hash: HASH.into(),
    }
}

fn pw_router(env: &TestEnv) -> axum::Router {
    password_guard(env.state.clone(), test_account())
}

fn preq(
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: impl Into<Body>,
    peer: &str,
    tls: bool,
) -> Request<Body> {
    // Deliberately not the server's Host: password mode has no Host check.
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "evil.example");
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let mut req = b.body(body.into()).unwrap();
    if !peer.is_empty() {
        req.extensions_mut()
            .insert(PeerAddr(peer.parse::<SocketAddr>().unwrap()));
    }
    if tls {
        req.extensions_mut().insert(TlsConn);
    }
    req
}

fn login_req(body: &str, peer: &str, tls: bool) -> Request<Body> {
    preq(
        "POST",
        "/api/login",
        &[("content-type", "application/json")],
        Body::from(body.to_string()),
        peer,
        tls,
    )
}

fn cookie_from(resp: &Resp) -> String {
    let sc = resp.header("set-cookie").expect("set-cookie");
    format!(
        "mv={}",
        sc.strip_prefix("mv=").unwrap().split(';').next().unwrap()
    )
}

#[tokio::test]
async fn password_guard_public_paths_redirects_and_security_headers() {
    let env = TestEnv::new();
    let webroot = env.webroot();
    std::fs::write(webroot.join("login.html"), "<html>login</html>").unwrap();
    std::fs::write(webroot.join("remote-login.js"), "js").unwrap();
    std::fs::write(webroot.join("loader.js"), "loader").unwrap();
    std::fs::create_dir_all(webroot.join("pkg")).unwrap();
    std::fs::write(webroot.join("pkg").join("mv2r-webui.js"), "shim").unwrap();
    std::fs::write(webroot.join("pkg").join("mv2r-webui_bg.wasm"), b"\0asm").unwrap();
    std::fs::write(webroot.join("index.html"), "<html>index</html>").unwrap();
    let router = pw_router(&env);
    let check_headers = |r: &Resp| {
        assert_eq!(
            r.header("x-frame-options").as_deref(),
            Some("DENY"),
            "{:?}",
            r.headers
        );
        assert_eq!(
            r.header("x-content-type-options").as_deref(),
            Some("nosniff")
        );
        assert_eq!(r.header("referrer-policy").as_deref(), Some("no-referrer"));
    };

    // No Host check (the request carries Host: evil.example).
    let r = send(&router, preq("GET", "/", &[], "", "10.0.0.1:1234", false)).await;
    assert_eq!(r.status, 302);
    assert_eq!(r.header("location").as_deref(), Some("/login.html"));
    assert_eq!(r.text, "<a href=\"/login.html\">Found</a>.\n\n");
    check_headers(&r);

    // HEAD /index.html redirects without a body.
    let r = send(
        &router,
        preq("HEAD", "/index.html", &[], "", "10.0.0.1:1234", false),
    )
    .await;
    assert_eq!(r.status, 302);
    assert_eq!(r.header("location").as_deref(), Some("/login.html"));
    assert_eq!(r.text, "");
    check_headers(&r);

    // Public files do not need a session (and skip the CSRF check entirely).
    let r = send(
        &router,
        preq("GET", "/login.html", &[], "", "10.0.0.1:1234", false),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "<html>login</html>");
    check_headers(&r);
    let r = send(
        &router,
        preq("POST", "/remote-login.js", &[], "", "10.0.0.1:1234", false),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "js");
    // The Rust/WASM login page needs its loader and pkg bundle before a session exists.
    for (path, body) in [
        ("/loader.js", "loader"),
        ("/pkg/mv2r-webui.js", "shim"),
        ("/pkg/mv2r-webui_bg.wasm", "\0asm"),
    ] {
        let r = send(&router, preq("GET", path, &[], "", "10.0.0.1:1234", false)).await;
        assert_eq!(r.status, 200, "{path}");
        assert_eq!(r.text, body, "{path}");
    }
    // Percent-decoded path is matched, like Go's r.URL.Path.
    let r = send(
        &router,
        preq("GET", "/login%2ehtml", &[], "", "10.0.0.1:1234", false),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "<html>login</html>");

    // Missing public file reaches the app handler (404).
    let r = send(
        &router,
        preq("GET", "/favicon.svg", &[], "", "10.0.0.1:1234", false),
    )
    .await;
    assert_eq!(r.status, 404);
    check_headers(&r);

    // Unauthenticated API/other paths are 401 JSON.
    for path in ["/api/session", "/api/info", "/nope.txt", "/api/login"] {
        let r = send(&router, preq("GET", path, &[], "", "10.0.0.1:1234", false)).await;
        assert_eq!(r.status, 401, "{path}");
        assert_eq!(
            r.text, "{\"error\":\"login required\",\"ok\":false}\n",
            "{path}"
        );
        check_headers(&r);
    }
    // Wrong cookie value.
    let r = send(
        &router,
        preq(
            "GET",
            "/api/session",
            &[("cookie", "mv=wrong")],
            "",
            "10.0.0.1:1234",
            false,
        ),
    )
    .await;
    assert_eq!(r.status, 401);
}

#[tokio::test]
async fn password_guard_login_session_csrf_logout_and_body_limit() {
    let env = TestEnv::new();
    let router = pw_router(&env);
    let peer = "10.0.0.2:4321";

    // Malformed / empty bodies decode to empty credentials -> 401.
    for body in ["", "not json", "[]", "null"] {
        let r = send(&router, login_req(body, peer, false)).await;
        assert_eq!(r.status, 401, "{body}");
        assert_eq!(
            r.text,
            "{\"error\":\"wrong user name or password\",\"ok\":false}\n"
        );
        assert_eq!(r.header("x-frame-options").as_deref(), Some("DENY"));
    }

    // Correct login (also proves 4 failures do not lock yet, and resets
    // them on success).
    let r = send(
        &router,
        login_req(r#"{"user":"alice","password":"password123"}"#, peer, false),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "{\"csrf\":\"csrf-token-123456\",\"ok\":true}\n");
    let cookie = cookie_from(&r);
    assert_eq!(cookie.len(), 3 + 48);
    assert_eq!(
        r.header("set-cookie").as_deref(),
        Some(format!("{cookie}; Path=/; Max-Age=86400; HttpOnly; SameSite=Strict").as_str())
    );

    // TLS listener gets "; Secure" in Go's cookie attribute order.
    let r_tls = send(
        &router,
        login_req(
            r#"{"user":"alice","password":"password123"}"#,
            "10.0.0.3:1",
            true,
        ),
    )
    .await;
    assert_eq!(r_tls.status, 200);
    let sc = r_tls.header("set-cookie").unwrap();
    assert!(
        sc.ends_with("; Max-Age=86400; HttpOnly; Secure; SameSite=Strict"),
        "{sc}"
    );

    // A login body with trailing padding beyond 4096 bytes still succeeds
    // because the JSON decoder stops at the end of the first value.
    let big = format!(
        r#"{{"user":"alice","password":"password123"}}{}"#,
        " ".repeat(5000)
    );
    let r = send(&router, login_req(&big, "10.0.0.4:1", false)).await;
    assert_eq!(r.status, 200, "{}", r.text);

    // Case-insensitive JSON keys like Go's struct decoding.
    let r = send(
        &router,
        login_req(
            r#"{"USER":"alice","Password":"password123"}"#,
            "10.0.0.5:1",
            false,
        ),
    )
    .await;
    assert_eq!(r.status, 200);

    // Session cookie grants GET access.
    let r = send(
        &router,
        preq(
            "GET",
            "/api/session",
            &[("cookie", &cookie)],
            "",
            peer,
            false,
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "{\"csrf\":\"csrf-token-123456\",\"ok\":true}\n");

    // Non-GET (including HEAD) requires X-MV-CSRF == csrf.
    let r = send(
        &router,
        preq(
            "POST",
            "/api/proxy/stop",
            &[("cookie", &cookie)],
            "",
            peer,
            false,
        ),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.text, "csrf\n");
    let r = send(
        &router,
        preq(
            "POST",
            "/api/proxy/stop",
            &[("cookie", &cookie), ("x-mv-csrf", "wrong")],
            "",
            peer,
            false,
        ),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.text, "csrf\n");
    let r = send(
        &router,
        preq(
            "HEAD",
            "/api/session",
            &[("cookie", &cookie)],
            "",
            peer,
            false,
        ),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.text, "");
    let r = send(
        &router,
        preq(
            "HEAD",
            "/api/session",
            &[("cookie", &cookie), ("x-mv-csrf", CSRF)],
            "",
            peer,
            false,
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "");
    let r = send(
        &router,
        preq(
            "POST",
            "/api/proxy/nope",
            &[("cookie", &cookie), ("x-mv-csrf", CSRF)],
            "",
            peer,
            false,
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["ok"], true);
    // POST /api/login while logged in still runs the login handler.
    let r = send(
        &router,
        login_req(r#"{"user":"alice","password":"password123"}"#, peer, false),
    )
    .await;
    assert_eq!(r.status, 200);

    // /api/open is 501 in password mode (after the CSRF check for non-GET).
    let r = send(
        &router,
        preq("GET", "/api/open", &[("cookie", &cookie)], "", peer, false),
    )
    .await;
    assert_eq!(r.status, 501);
    assert_eq!(r.text, "{\"ok\":false}\n");
    let r = send(
        &router,
        preq(
            "POST",
            "/api/open",
            &[("cookie", &cookie)],
            "{}",
            peer,
            false,
        ),
    )
    .await;
    assert_eq!(r.status, 403);
    let r = send(
        &router,
        preq(
            "POST",
            "/api/open",
            &[("cookie", &cookie), ("x-mv-csrf", CSRF)],
            "{}",
            peer,
            false,
        ),
    )
    .await;
    assert_eq!(r.status, 501);
    assert_eq!(r.text, "{\"ok\":false}\n");

    // 8 MiB body cap on the app handler (oversized PUT becomes "content
    // required", like the token guard).
    let mut huge = String::with_capacity((8 << 20) + 64);
    huge.push_str("{\"content\":\"");
    huge.push_str(&"a".repeat(8 << 20));
    huge.push_str("\"}");
    let r = send(
        &router,
        preq(
            "PUT",
            "/api/files/profiles",
            &[("cookie", &cookie), ("x-mv-csrf", CSRF)],
            Body::from(huge),
            peer,
            false,
        ),
    )
    .await;
    assert_eq!(r.status, 500);
    assert_eq!(r.text, "{\"error\":\"content required\",\"ok\":false}\n");

    // Logout removes the session (GET works without CSRF).
    let r = send(
        &router,
        preq(
            "GET",
            "/api/logout",
            &[("cookie", &cookie)],
            "",
            peer,
            false,
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "{\"ok\":true}\n");
    let r = send(
        &router,
        preq(
            "GET",
            "/api/session",
            &[("cookie", &cookie)],
            "",
            peer,
            false,
        ),
    )
    .await;
    assert_eq!(r.status, 401);
    // Logout requires a session too.
    let r = send(&router, preq("GET", "/api/logout", &[], "", peer, false)).await;
    assert_eq!(r.status, 401);
    // POST logout requires CSRF.
    let r2 = send(
        &router,
        login_req(
            r#"{"user":"alice","password":"password123"}"#,
            "10.0.0.6:1",
            false,
        ),
    )
    .await;
    let cookie2 = cookie_from(&r2);
    let r = send(
        &router,
        preq(
            "POST",
            "/api/logout",
            &[("cookie", &cookie2)],
            "",
            "10.0.0.6:1",
            false,
        ),
    )
    .await;
    assert_eq!(r.status, 403);
    let r = send(
        &router,
        preq(
            "POST",
            "/api/logout",
            &[("cookie", &cookie2), ("x-mv-csrf", CSRF)],
            "",
            "10.0.0.6:1",
            false,
        ),
    )
    .await;
    assert_eq!(r.status, 200);
}

#[tokio::test]
async fn password_guard_lockout_after_five_failures() {
    let env = TestEnv::new();
    let router = pw_router(&env);
    let peer = "10.0.0.9:1000";
    for i in 1..=5 {
        let r = send(
            &router,
            login_req(r#"{"user":"alice","password":"bad-password"}"#, peer, false),
        )
        .await;
        assert_eq!(r.status, 401, "attempt {i}");
        assert_eq!(
            r.text,
            "{\"error\":\"wrong user name or password\",\"ok\":false}\n"
        );
    }
    // Locked: even the right password gets 429 (and no hash is attempted).
    let r = send(
        &router,
        login_req(r#"{"user":"alice","password":"password123"}"#, peer, false),
    )
    .await;
    assert_eq!(r.status, 429);
    assert_eq!(
        r.text,
        "{\"error\":\"too many attempts, try again later\",\"ok\":false}\n"
    );
    // Another IP is unaffected.
    let r = send(
        &router,
        login_req(
            r#"{"user":"alice","password":"password123"}"#,
            "10.0.0.10:1000",
            false,
        ),
    )
    .await;
    assert_eq!(r.status, 200);
}
