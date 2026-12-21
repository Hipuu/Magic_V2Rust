mod common;

use axum::body::Body;
use common::*;

const HOST: &str = "127.0.0.1:8970";

fn write_index(env: &TestEnv, html: &str) {
    std::fs::write(env.webroot().join("index.html"), html).unwrap();
}

#[tokio::test]
async fn guard_rejects_bad_host_before_anything_else() {
    let env = TestEnv::new();
    let router = env.guarded_router(HOST);
    let req = guarded_request(
        "GET",
        "/?token=invalid",
        "evil.example:8970",
        &[],
        None::<Body>,
    );
    let r = send(&router, req).await;
    assert_eq!(r.status, 403);
    assert_eq!(r.text, "bad host\n");
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(
        r.header("x-content-type-options").as_deref(),
        Some("nosniff")
    );
}

#[tokio::test]
async fn guard_token_query_sets_cookie_and_redirects() {
    let env = TestEnv::new();
    let router = env.guarded_router(HOST);
    let req = guarded_request("GET", "/?token=wrong&x=1", HOST, &[], None::<Body>);
    let r = send(&router, req).await;
    assert_eq!(r.status, 401);
    assert_eq!(r.text, "open the URL printed by magicv2ray-pc\n");
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("text/plain; charset=utf-8")
    );

    let req = guarded_request(
        "GET",
        &format!("/?x=1&token={TOKEN}"),
        HOST,
        &[],
        None::<Body>,
    );
    let r = send(&router, req).await;
    assert_eq!(r.status, 302);
    assert_eq!(r.header("location").as_deref(), Some("/index.html"));
    assert_eq!(
        r.header("set-cookie").as_deref(),
        Some(format!("mv={TOKEN}; Path=/; HttpOnly; SameSite=Strict").as_str())
    );
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(r.text, "<a href=\"/index.html\">Found</a>.\n\n");

    // POST with the token redirects too (without an HTML body).
    let req = guarded_request("POST", &format!("/?token={TOKEN}"), HOST, &[], None::<Body>);
    let r = send(&router, req).await;
    assert_eq!(r.status, 302);
    assert_eq!(r.header("location").as_deref(), Some("/index.html"));
    assert!(r.header("set-cookie").is_some());
    assert_eq!(r.text, "");
    assert!(r.header("content-type").is_none());

    // Wrong host with the right token is still rejected.
    let req = guarded_request(
        "GET",
        &format!("/?token={TOKEN}"),
        "localhost:8970",
        &[],
        None::<Body>,
    );
    let r = send(&router, req).await;
    assert_eq!(r.status, 403);
    assert_eq!(r.text, "bad host\n");
}

#[tokio::test]
async fn guard_requires_mv_cookie_and_matching_value() {
    let env = TestEnv::new();
    write_index(
        &env,
        "<html><script type=\"module\" src=\"loader.js\"></script></html>",
    );
    let router = env.guarded_router(HOST);

    let req = guarded_request("GET", "/index.html", HOST, &[], None::<Body>);
    let r = send(&router, req).await;
    assert_eq!(r.status, 401);
    assert_eq!(r.text, "open the URL printed by magicv2ray-pc\n");

    let req = guarded_request(
        "GET",
        "/index.html",
        HOST,
        &[("cookie", "mv=other")],
        None::<Body>,
    );
    let r = send(&router, req).await;
    assert_eq!(r.status, 401);

    let cookie = format!("other=1; mv={TOKEN}; z=2");
    let req = guarded_request("GET", "/", HOST, &[("cookie", &cookie)], None::<Body>);
    let r = send(&router, req).await;
    assert_eq!(r.status, 200);
    // After the WASM cut-over the page is served as-is; the bundle's webuiInit
    // installs the remote shim/override itself.
    assert!(r.text.contains("src=\"loader.js\""), "{}", r.text);
    assert!(!r.text.contains("remote-shim.js"));
}

#[tokio::test]
async fn guard_csrf_header_required_on_non_get() {
    let env = TestEnv::new();
    let router = env.guarded_router(HOST);
    let cookie = format!("mv={TOKEN}");

    let req = guarded_request(
        "DELETE",
        "/api/log",
        HOST,
        &[("cookie", &cookie)],
        None::<Body>,
    );
    let r = send(&router, req).await;
    assert_eq!(r.status, 403);
    assert_eq!(r.text, "csrf\n");

    let req = guarded_request(
        "DELETE",
        "/api/log",
        HOST,
        &[("cookie", &cookie), ("x-mv-csrf", "wrong")],
        None::<Body>,
    );
    let r = send(&router, req).await;
    assert_eq!(r.status, 403);
    assert_eq!(r.text, "csrf\n");

    let req = guarded_request(
        "DELETE",
        "/api/log",
        HOST,
        &[("cookie", &cookie), ("x-mv-csrf", CSRF)],
        None::<Body>,
    );
    let r = send(&router, req).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "{\"ok\":true}\n");

    // GET works with only the cookie.
    let req = guarded_request(
        "GET",
        "/api/session",
        HOST,
        &[("cookie", &cookie)],
        None::<Body>,
    );
    let r = send(&router, req).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["csrf"], CSRF);

    // HEAD counts as a non-GET for the CSRF check.
    let req = guarded_request(
        "HEAD",
        "/api/session",
        HOST,
        &[("cookie", &cookie)],
        None::<Body>,
    );
    let r = send(&router, req).await;
    assert_eq!(r.status, 403);
    assert_eq!(r.text, "");
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("text/plain; charset=utf-8")
    );

    let req = guarded_request(
        "HEAD",
        "/api/session",
        HOST,
        &[("cookie", &cookie), ("x-mv-csrf", CSRF)],
        None::<Body>,
    );
    let r = send(&router, req).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "");
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("application/json")
    );
    assert!(r.header("content-length").is_some());
}

#[tokio::test]
async fn guard_limits_request_body_to_8_mib_at_handler_level() {
    let env = TestEnv::new();
    let router = env.guarded_router(HOST);
    let cookie = format!("mv={TOKEN}");

    // 8 MiB + a little JSON wrapper: the body read fails, body() returns an
    // empty map, so PUT /api/files says "content required" (not 413).
    let mut huge = String::with_capacity((8 << 20) + 64);
    huge.push_str("{\"content\":\"");
    huge.push_str(&"a".repeat(8 << 20));
    huge.push_str("\"}");
    let req = guarded_request(
        "PUT",
        "/api/files/profiles",
        HOST,
        &[("cookie", &cookie), ("x-mv-csrf", CSRF)],
        Some(Body::from(huge)),
    );
    let r = send(&router, req).await;
    assert_eq!(r.status, 500);
    assert_eq!(r.text, "{\"error\":\"content required\",\"ok\":false}\n");

    // An oversized body on a route that never reads the body is ignored.
    let req = guarded_request(
        "POST",
        "/api/proxy/nope",
        HOST,
        &[("cookie", &cookie), ("x-mv-csrf", CSRF)],
        Some(Body::from(vec![b'x'; (8 << 20) + 10])),
    );
    let r = send(&router, req).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["ok"], true);
    assert_eq!(r.json["code"], 0);
    assert_eq!(r.json["state"], "stopped");

    // A body under the limit is accepted and written.
    let content = format!("{{\"content\":\"{}\"}}", "b".repeat(1 << 20));
    let req = guarded_request(
        "PUT",
        "/api/files/settings",
        HOST,
        &[("cookie", &cookie), ("x-mv-csrf", CSRF)],
        Some(Body::from(content)),
    );
    let r = send(&router, req).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "{\"ok\":true}\n");
    assert_eq!(
        std::fs::read_to_string(env.data_dir().join("settings.base64"))
            .unwrap()
            .len(),
        1 << 20
    );
}
