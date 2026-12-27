mod common;

use axum::body::Body;
use axum::http::Request;
use common::*;
use mv2r_desktop::engine::EngineOptions;
use mv2r_desktop::util::{b64_std_encode, write_file_mode};
use serde_json::json;
use std::sync::{Arc, Mutex};
use tokio::process::Command;

#[tokio::test]
async fn session_info_and_proxy_basic_routes() {
    let env = TestEnv::new();
    let router = env.app_router();

    let r = send(&router, request("GET", "/api/session")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(r.text, "{\"csrf\":\"csrf-token-123456\",\"ok\":true}\n");

    let r = send(&router, request("GET", "/api/info")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.text,
        format!(
            "{{\"auth\":false,\"datadir\":\"/mv/data\",\"moddir\":\"/mv/mod\",\"mode\":\"nonroot\",\"ok\":true,\"os\":\"{}\",\"platform\":\"pc\",\"socks\":\"127.17.1.3:808\",\"stubdir\":\"/mv/stubs\",\"version\":\"v8.1.3\"}}\n",
            mv2r_desktop::server::go_os()
        )
    );

    let r = send(&router, request("GET", "/api/proxy/status")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.text,
        "{\"code\":1,\"err\":\"\",\"ok\":false,\"out\":\"stopped\\n\",\"state\":\"stopped\"}\n"
    );

    // POST status also works (the handler accepts any method for status).
    let r = send(&router, request("POST", "/api/proxy/status")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["state"], "stopped");
    assert_eq!(r.json["code"], 1);

    // GET on a verb other than status is the handler's own 405 JSON.
    let r = send(&router, request("GET", "/api/proxy/start")).await;
    assert_eq!(r.status, 405);
    assert_eq!(r.text, "{\"ok\":false}\n");
    let r = send(&router, request("DELETE", "/api/proxy/nope")).await;
    assert_eq!(r.status, 405);
    assert_eq!(r.text, "{\"ok\":false}\n");

    // Unknown verb with POST is a no-op that reports code 0 (Go quirk).
    let r = send(&router, request("POST", "/api/proxy/nope")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.text,
        "{\"code\":0,\"err\":\"\",\"ok\":true,\"out\":\"stopped\\n\",\"state\":\"stopped\"}\n"
    );

    // stop / reapply while stopped are no-ops with code 0.
    let r = send(&router, request("POST", "/api/proxy/stop")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["ok"], true);
    assert_eq!(r.json["code"], 0);
    let r = send(&router, request("POST", "/api/proxy/reapply")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["ok"], true);
    assert_eq!(r.json["code"], 0);

    // start without config.v3.json fails with the exact Go message and is
    // written to the log ring with the magicv2ray prefix.
    let r = send(&router, request("POST", "/api/proxy/start")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.text,
        "{\"code\":1,\"err\":\"no config yet: select a node first\",\"ok\":false,\"out\":\"stopped\\n\",\"state\":\"stopped\"}\n"
    );
    let r = send(&router, request("POST", "/api/proxy/restart")).await;
    assert_eq!(r.json["err"], "no config yet: select a node first");
    let r = send(&router, request("GET", "/api/log?lines=10")).await;
    assert_eq!(r.status, 200);
    let text = r.json["text"].as_str().unwrap();
    assert_eq!(
        text.matches("[magicv2ray] no config yet: select a node first\n")
            .count(),
        2
    );

    let r = send(&router, request("DELETE", "/api/log")).await;
    assert_eq!(r.text, "{\"ok\":true}\n");
    let r = send(&router, request("GET", "/api/log")).await;
    assert_eq!(r.json["text"], "");

    // HEAD matches GET routes and has the body stripped.
    let r = send(&router, request("HEAD", "/api/session")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "");
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(r.header("content-length").as_deref(), Some("39"));

    // HEAD on a no-method route runs the handler (any method) and strips body.
    let r = send(&router, request("HEAD", "/api/files/profiles")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "");
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(r.header("content-length").as_deref(), Some("12"));
}

#[tokio::test]
async fn files_routes_status_and_content() {
    let env = TestEnv::new();
    let router = env.app_router();

    let r = send(&router, request("GET", "/api/files/nope")).await;
    assert_eq!(r.status, 404);
    assert_eq!(r.text, "{\"error\":\"unknown file\",\"ok\":false}\n");

    let r = send(&router, request("GET", "/api/files/profiles")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "{\"content\":\"\",\"exists\":false,\"ok\":true}\n");

    let r = send(
        &router,
        request_body(
            "PUT",
            "/api/files/profiles",
            json_body(json!({"content": "abc"})),
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "{\"ok\":true}\n");
    assert_eq!(
        std::fs::read(env.data_dir().join("profiles.base64")).unwrap(),
        b"abc"
    );
    assert!(!env.data_dir().join("profiles.base64.tmp").exists());

    let r = send(&router, request("GET", "/api/files/profiles")).await;
    assert_eq!(
        r.text,
        "{\"content\":\"abc\",\"exists\":true,\"ok\":true}\n"
    );

    // Overwrite via the temp file + rename path.
    let r = send(
        &router,
        request_body(
            "PUT",
            "/api/files/profiles",
            json_body(json!({"content": "xyz"})),
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(
        std::fs::read_to_string(env.data_dir().join("profiles.base64")).unwrap(),
        "xyz"
    );

    for bad in [
        json!({}),
        json!({"content": 5}),
        json!({"content": null}),
        json!(["content"]),
    ] {
        let r = send(
            &router,
            request_body("PUT", "/api/files/profiles", json_body(bad)),
        )
        .await;
        assert_eq!(r.status, 500);
        assert_eq!(r.text, "{\"error\":\"content required\",\"ok\":false}\n");
    }
    let r = send(
        &router,
        request_body("PUT", "/api/files/profiles", Body::from("not json")),
    )
    .await;
    assert_eq!(r.status, 500);
    assert_eq!(r.text, "{\"error\":\"content required\",\"ok\":false}\n");
    // JSON with trailing data still decodes the first value like json.Decoder.
    let r = send(
        &router,
        request_body(
            "PUT",
            "/api/files/profiles",
            Body::from("{\"content\":\"first\"}trailing"),
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(
        std::fs::read_to_string(env.data_dir().join("profiles.base64")).unwrap(),
        "first"
    );

    let r = send(&router, request("DELETE", "/api/files/profiles")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "{\"ok\":true}\n");
    assert!(!env.data_dir().join("profiles.base64").exists());
    let r = send(&router, request("DELETE", "/api/files/profiles")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "{\"ok\":true}\n");

    // Methods other than GET/PUT/DELETE fall through and return ok:true.
    let r = send(&router, request("POST", "/api/files/hosts")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "{\"ok\":true}\n");
    assert!(!env.data_dir().join("hosts").exists());

    // Key is percent-decoded like Go wildcard path values.
    let r = send(&router, request("GET", "/api/files/pro%66iles")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["exists"], false);

    // Every RemoteApi.FILES key maps to the same file name as Go.
    let mapping = [
        ("profiles", "profiles.base64"),
        ("active", "active_config.txt"),
        ("settings", "settings.base64"),
        ("config", "config.v3.json"),
        ("hosts", "hosts"),
        ("excludelist", "excludelist.txt"),
        ("bypassiface", "bypassIface.txt"),
        ("autocheck", "autocheck_sublist.txt"),
        ("pending", "pending_sublist.txt"),
        ("iphunt", "ip_hunt.list"),
    ];
    for (key, name) in mapping {
        let content = format!("content-{key}");
        let r = send(
            &router,
            request_body(
                "PUT",
                &format!("/api/files/{key}"),
                json_body(json!({"content": content})),
            ),
        )
        .await;
        assert_eq!(r.status, 200, "{key}");
        assert_eq!(
            std::fs::read_to_string(env.data_dir().join(name)).unwrap(),
            content,
            "{key}"
        );
    }

    // Reading a directory gives the 500 error path.
    std::fs::remove_file(env.data_dir().join("hosts")).unwrap();
    std::fs::create_dir(env.data_dir().join("hosts")).unwrap();
    let r = send(&router, request("GET", "/api/files/hosts")).await;
    assert_eq!(r.status, 500);
    assert_eq!(r.json["ok"], false);
    assert!(r.json["error"].as_str().is_some_and(|s| !s.is_empty()));
}

#[tokio::test]
async fn log_route_tail_defaults_and_clear() {
    let env = TestEnv::new();
    let router = env.app_router();
    let ring = env.state.engine.ring();

    let mut all = String::new();
    for i in 1..=300 {
        all.push_str(&format!("line{i}\n"));
    }
    ring.write(all.as_bytes());

    let r = send(&router, request("GET", "/api/log?src=xray&lines=2")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["text"], "line299\nline300\n");

    // Missing, non-numeric and out-of-range values default to 200 lines.
    for q in [
        "",
        "?lines=abc",
        "?lines=0",
        "?lines=-1",
        "?lines=5001",
        "?lines=99999999999999999999",
    ] {
        let r = send(&router, request("GET", &format!("/api/log{q}"))).await;
        assert_eq!(r.status, 200, "{q}");
        let text = r.json["text"].as_str().unwrap();
        assert_eq!(text.lines().count(), 200, "{q}");
        assert!(!text.contains("line100\n"), "{q}");
        assert!(text.starts_with("line101\n"), "{q}");
    }

    // Other methods than DELETE read the log too.
    let r = send(&router, request("POST", "/api/log?lines=1")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["text"], "line300\n");

    let r = send(&router, request("DELETE", "/api/log?src=xray")).await;
    assert_eq!(r.text, "{\"ok\":true}\n");
    let r = send(&router, request("GET", "/api/log")).await;
    assert_eq!(r.json["text"], "");
}

#[tokio::test]
async fn open_apps_latency_addr_and_traffic_hooks() {
    let mut env = TestEnv::new();
    let opened: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let opened_for_hook = opened.clone();
    {
        let hooks = env.hooks_mut();
        hooks.addr_text = Arc::new(|| "1: lo    inet 127.0.0.1/8 scope host\n".to_string());
        hooks.tun_counters = Arc::new(|| (10, 20, true));
        hooks.process_names = Arc::new(|| vec!["a.exe".to_string(), "b.exe".to_string()]);
        hooks.iface_names = Arc::new(|| vec!["eth0".to_string(), "wlan0".to_string()]);
        hooks.open_browser =
            Arc::new(move |url| opened_for_hook.lock().unwrap().push(url.to_string()));
    }
    let router = env.app_router();

    let r = send(&router, request("GET", "/api/apps")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.text,
        "{\"apps\":[{\"appLabel\":\"a.exe\",\"isSystem\":false,\"packageName\":\"a.exe\"},{\"appLabel\":\"b.exe\",\"isSystem\":false,\"packageName\":\"b.exe\"}],\"ok\":true}\n"
    );

    let r = send(&router, request("GET", "/api/latency")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.text,
        "{\"addr\":\"1: lo    inet 127.0.0.1/8 scope host\\n\",\"ok\":true,\"running\":false,\"time\":\"\"}\n"
    );

    let r = send(&router, request("GET", "/api/net/addr")).await;
    assert_eq!(
        r.text,
        "{\"ok\":true,\"text\":\"1: lo    inet 127.0.0.1/8 scope host\\n\"}\n"
    );

    let r = send(&router, request("GET", "/api/net/ifaces")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "{\"ok\":true,\"text\":\"eth0\\nwlan0\"}\n");

    let r = send(&router, request("GET", "/api/traffic/host")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.text,
        "{\"iface\":\"xraytun0\",\"ok\":true,\"rx\":20,\"tx\":10}\n"
    );

    for bad in [
        json!({}),
        json!({"url": "ftp://example.com/x"}),
        json!({"url": "not a url"}),
        json!({"url": 5}),
    ] {
        let r = send(&router, request_body("POST", "/api/open", json_body(bad))).await;
        assert_eq!(r.status, 400);
        assert_eq!(r.text, "{\"ok\":false}\n");
    }
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/open",
            json_body(json!({"url": "http://example.com/x?y=1"})),
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "{\"ok\":true}\n");
    assert_eq!(
        *opened.lock().unwrap(),
        vec!["http://example.com/x?y=1".to_string()]
    );

    // Separate env for the tunCounters failure shape.
    let mut env2 = TestEnv::new();
    env2.hooks_mut().tun_counters = Arc::new(|| (0, 0, false));
    let router2 = env2.app_router();
    let r = send(&router2, request("GET", "/api/traffic/host")).await;
    assert_eq!(
        r.text,
        "{\"iface\":\"xraytun0\",\"ok\":false,\"rx\":0,\"tx\":0}\n"
    );

    // Empty process list serializes as an empty array, not null.
    let mut env3 = TestEnv::new();
    env3.hooks_mut().process_names = Arc::new(Vec::new);
    let router3 = env3.app_router();
    let r = send(&router3, request("GET", "/api/apps")).await;
    assert_eq!(r.text, "{\"apps\":[],\"ok\":true}\n");

    // No upstream interfaces -> empty text (not null).
    let mut env4 = TestEnv::new();
    env4.hooks_mut().iface_names = Arc::new(Vec::new);
    let router4 = env4.app_router();
    let r = send(&router4, request("GET", "/api/net/ifaces")).await;
    assert_eq!(r.text, "{\"ok\":true,\"text\":\"\"}\n");
}

#[tokio::test]
async fn resolve_and_tcping_routes() {
    let env = TestEnv::new();
    let router = env.app_router();

    // Numeric literal hosts resolve locally without any DNS network traffic.
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/resolve",
            json_body(json!({"host": "127.0.0.1"})),
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["ok"], true);
    assert_eq!(r.json["ips"], json!(["127.0.0.1"]));

    let r = send(
        &router,
        request_body("POST", "/api/resolve", json_body(json!({"host": "::1"}))),
    )
    .await;
    assert_eq!(r.json["ok"], true);
    assert_eq!(r.json["ips"], json!(["::1"]));

    for body in [
        json!({}),
        json!({"host": 5}),
        json!({"host": "bad\u{0}host"}),
    ] {
        let r = send(
            &router,
            request_body("POST", "/api/resolve", json_body(body)),
        )
        .await;
        assert_eq!(r.status, 200);
        assert_eq!(r.json["ok"], false);
        assert_eq!(r.json["ips"], serde_json::Value::Null);
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accept = tokio::spawn(async move {
        let _ = listener.accept().await;
    });
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/tcping",
            json_body(json!({"host": "127.0.0.1", "port": port, "timeoutMs": 2000})),
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["ok"], true);
    assert!(r.json["ms"].as_i64().unwrap() >= 1);
    accept.abort();

    // Comma separated hosts: first closed, second open.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port2 = listener.local_addr().unwrap().port();
    let accept2 = tokio::spawn(async move {
        let _ = listener.accept().await;
    });
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/tcping",
            json_body(json!({"host": "127.0.0.2,127.0.0.1", "port": port2, "timeoutMs": 2000})),
        ),
    )
    .await;
    assert_eq!(r.json["ok"], true);
    assert!(r.json["ms"].as_i64().unwrap() >= 1);
    accept2.abort();

    // Closed port: failure is ok:false with ms:-1.
    let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/tcping",
            json_body(json!({"host": "127.0.0.1", "port": dead_port, "timeoutMs": 300})),
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "{\"ms\":-1,\"ok\":false}\n");

    // Missing host/port also ends in ms:-1 without panicking.
    let r = send(
        &router,
        request_body("POST", "/api/tcping", json_body(json!({}))),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["ok"], false);
    assert_eq!(r.json["ms"], -1);
}

#[tokio::test]
async fn unknown_api_and_method_fallthrough() {
    let env = TestEnv::new();
    let router = env.app_router();

    for (method, path) in [
        ("GET", "/api/unknown"),
        ("POST", "/api/unknown"),
        ("POST", "/api/session"),
        ("GET", "/api/resolve"),
        ("GET", "/api/probe/start"),
        ("GET", "/api/geo/delete"),
        ("GET", "/api/geo/"),
        ("GET", "/api/"),
        ("GET", "/api/proxy/"),
        ("GET", "/api/proxy/status/"),
        ("GET", "/api/files/"),
        ("GET", "/api/log/"),
    ] {
        let r = send(&router, request(method, path)).await;
        assert_eq!(r.status, 501, "{method} {path}");
        assert_eq!(
            r.text, "{\"error\":\"not available on PC yet\",\"ok\":false}\n",
            "{method} {path}"
        );
    }

    // /api redirects to /api/ (trailing slash pattern exact match).
    let r = send(&router, request("GET", "/api")).await;
    assert_eq!(r.status, 301);
    assert_eq!(r.header("location").as_deref(), Some("/api/"));
    assert_eq!(r.text, "<a href=\"/api/\">Moved Permanently</a>.\n\n");
    let r = send(&router, request("POST", "/api?x=1")).await;
    assert_eq!(r.status, 301);
    assert_eq!(r.header("location").as_deref(), Some("/api/?x=1"));
    assert_eq!(r.text, "");

    // Unclean paths are redirected to the cleaned path before routing.
    let r = send(&router, request("GET", "/api//session")).await;
    assert_eq!(r.status, 301);
    assert_eq!(r.header("location").as_deref(), Some("/api/session"));
    assert_eq!(
        r.text,
        "<a href=\"/api/session\">Moved Permanently</a>.\n\n"
    );

    // Missing non-API files go to the static handler's 404.
    let r = send(&router, request("GET", "/nope.txt")).await;
    assert_eq!(r.status, 404);
    assert_eq!(r.text, "404 page not found\n");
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
async fn static_files_index_injection_and_directory_behaviour() {
    let env = TestEnv::new();
    let webroot = env.webroot();
    let html = "<!doctype html>\n<html>\n<script type=\"module\" src=\"loader.js\"></script>\n<script src=\"main.js\"></script>\n</html>\n";
    std::fs::write(webroot.join("index.html"), html).unwrap();
    std::fs::write(webroot.join("main.js"), "console.log('hi');").unwrap();
    std::fs::write(webroot.join("style.css"), "body{}").unwrap();
    std::fs::create_dir_all(webroot.join("sub")).unwrap();
    std::fs::write(webroot.join("sub").join("index.html"), "<p>sub</p>").unwrap();
    std::fs::create_dir_all(webroot.join("flag").join("dir")).unwrap();
    std::fs::write(webroot.join("flag").join("one.txt"), "1").unwrap();
    std::fs::write(env.dir.path().join("secret.txt"), "outside").unwrap();
    let router = env.app_router();

    // After the WASM cut-over the remote shim/override are installed by the
    // bundle's webuiInit(), so index.html is served unchanged.
    let want_index = html;
    for path in ["/", "/index.html"] {
        let r = send(&router, request("GET", path)).await;
        assert_eq!(r.status, 200, "{path}");
        assert_eq!(
            r.header("content-type").as_deref(),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(r.text, want_index, "{path}");
        assert_eq!(
            r.header("content-length")
                .unwrap()
                .parse::<usize>()
                .unwrap(),
            want_index.len()
        );
    }

    let r = send(&router, request("GET", "/main.js")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("text/javascript; charset=utf-8")
    );
    assert_eq!(r.header("accept-ranges").as_deref(), Some("bytes"));
    assert!(r.header("last-modified").is_some());
    assert_eq!(r.text, "console.log('hi');");

    let r = send(&router, request("HEAD", "/main.js")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "");
    assert_eq!(r.header("content-length").as_deref(), Some("18"));

    let r = send(&router, request("GET", "/style.css")).await;
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("text/css; charset=utf-8")
    );
    assert_eq!(r.text, "body{}");

    // Directory redirects are relative localRedirects with no body.
    let r = send(&router, request("GET", "/sub?x=1")).await;
    assert_eq!(r.status, 301);
    assert_eq!(r.header("location").as_deref(), Some("sub/?x=1"));
    assert_eq!(r.text, "");

    let r = send(&router, request("GET", "/sub/")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(r.text, "<p>sub</p>");

    let r = send(&router, request("GET", "/sub/index.html")).await;
    assert_eq!(r.status, 301);
    assert_eq!(r.header("location").as_deref(), Some("./"));
    assert_eq!(r.text, "");

    let r = send(&router, request("GET", "/flag/")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );
    assert!(r.text.starts_with(
        "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n"
    ));
    assert!(r.text.contains("<a href=\"dir/\">dir/</a>\n"));
    assert!(r.text.contains("<a href=\"one.txt\">one.txt</a>\n"));
    assert!(r.text.ends_with("</pre>\n"));

    // Traversing out of the webroot is clamped to the root and 404s.
    let r = send(&router, request("GET", "/..%2fsecret.txt")).await;
    assert_eq!(r.status, 404);
    assert_eq!(r.text, "404 page not found\n");

    // A present index.html keeps the custom injection even with a query.
    let r = send(&router, request("GET", "/?x=1")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, want_index);
}

#[tokio::test]
async fn missing_index_returns_plain_text_500() {
    let env = TestEnv::new();
    let router = env.app_router();
    let r = send(&router, request("GET", "/")).await;
    assert_eq!(r.status, 500);
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(
        r.header("x-content-type-options").as_deref(),
        Some("nosniff")
    );
    assert!(r.text.ends_with('\n'));
    assert!(!r.text.contains("{\""));
}

#[tokio::test]
async fn geo_routes_parity() {
    let env = TestEnv::new();
    let bin = env.paths.geo_source_dir();
    let geo_dir = env.paths.geo_dir();
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&geo_dir).unwrap();
    std::fs::write(bin.join("geoip.dat"), b"shipped-ip").unwrap();
    std::fs::write(geo_dir.join("geoip.dat"), b"shipped-ip").unwrap();
    std::fs::write(geo_dir.join("zeta.dat"), b"12345").unwrap();
    std::fs::write(geo_dir.join("bad name.dat"), b"x").unwrap();
    std::fs::create_dir_all(geo_dir.join("dir.dat")).unwrap();
    let router = env.app_router();

    let r = send(&router, request("GET", "/api/geo")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["ok"], true);
    let text = r.json["text"].as_str().unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    let f0: Vec<&str> = lines[0].split('|').collect();
    assert_eq!(f0[0], "geoip.dat");
    assert_eq!(f0[1], "10");
    assert_eq!(f0[3], "1");
    let f1: Vec<&str> = lines[1].split('|').collect();
    assert_eq!(f1[0], "zeta.dat");
    assert_eq!(f1[1], "5");
    assert_eq!(f1[3], "0");

    let r = send(
        &router,
        request_body(
            "POST",
            "/api/geo/delete",
            json_body(json!({"name": "../geoip.dat"})),
        ),
    )
    .await;
    assert_eq!(r.text, "{\"ok\":false,\"result\":\"FAIL\"}\n");

    let r = send(
        &router,
        request_body(
            "POST",
            "/api/geo/delete",
            json_body(json!({"name": "geoip.dat"})),
        ),
    )
    .await;
    assert_eq!(r.text, "{\"ok\":true,\"result\":\"OK\"}\n");
    // Deleted local file was re-seeded from the engine directory.
    assert_eq!(
        std::fs::read(geo_dir.join("geoip.dat")).unwrap(),
        b"shipped-ip"
    );

    let r = send(
        &router,
        request_body(
            "POST",
            "/api/geo/rename",
            json_body(json!({"from": "bad", "to": "zeta.dat"})),
        ),
    )
    .await;
    assert_eq!(r.text, "{\"ok\":false,\"result\":\"FAIL\"}\n");

    let r = send(
        &router,
        request_body(
            "POST",
            "/api/geo/rename",
            json_body(json!({"from": "zeta.dat", "to": "geoip.dat"})),
        ),
    )
    .await;
    assert_eq!(r.text, "{\"ok\":false,\"result\":\"EXISTS\"}\n");

    let r = send(
        &router,
        request_body(
            "POST",
            "/api/geo/rename",
            json_body(json!({"from": "zeta.dat", "to": "renamed.dat"})),
        ),
    )
    .await;
    assert_eq!(r.text, "{\"ok\":true,\"result\":\"OK\"}\n");
    assert!(geo_dir.join("renamed.dat").exists());
    assert!(!geo_dir.join("zeta.dat").exists());

    let r = send(
        &router,
        request_body(
            "POST",
            "/api/geo/rename",
            json_body(json!({"from": "missing.dat", "to": "x.dat"})),
        ),
    )
    .await;
    assert_eq!(r.text, "{\"ok\":false,\"result\":\"FAIL\"}\n");

    // Download rejects bad URLs before any network access.
    for bad in [
        json!({}),
        json!({"url": "ftp://example.com/x"}),
        json!({"url": "not a url"}),
    ] {
        let r = send(
            &router,
            request_body("POST", "/api/geo/download", json_body(bad)),
        )
        .await;
        assert_eq!(r.status, 200);
        assert_eq!(
            r.text,
            "{\"code\":1,\"meta\":\"{\\\"ok\\\":false,\\\"error\\\":\\\"bad URL\\\"}\",\"ok\":false,\"path\":\"\"}\n"
        );
    }

    // Install moves a staged .part file into location_assets.
    let stage = env.paths.geo_stage_dir();
    std::fs::create_dir_all(&stage).unwrap();
    let staged = stage.join("dl_test.part");
    std::fs::write(&staged, b"new-geo").unwrap();
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/geo/install",
            json_body(json!({"src": staged.to_string_lossy(), "name": "installed.dat"})),
        ),
    )
    .await;
    assert_eq!(r.text, "{\"ok\":true,\"result\":\"OK\"}\n");
    assert_eq!(
        std::fs::read(geo_dir.join("installed.dat")).unwrap(),
        b"new-geo"
    );

    let staged2 = stage.join("dl_other.part");
    std::fs::write(&staged2, b"x").unwrap();
    let bad_name = send(
        &router,
        request_body(
            "POST",
            "/api/geo/install",
            json_body(json!({"src": staged2.to_string_lossy(), "name": "bad name.dat"})),
        ),
    )
    .await;
    assert_eq!(bad_name.text, "{\"ok\":false,\"result\":\"FAIL_DL\"}\n");
    assert!(staged2.exists());

    let wrong_suffix = stage.join("dl_other.bin");
    std::fs::write(&wrong_suffix, b"x").unwrap();
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/geo/install",
            json_body(json!({"src": wrong_suffix.to_string_lossy(), "name": "ok.dat"})),
        ),
    )
    .await;
    assert_eq!(r.text, "{\"ok\":false,\"result\":\"FAIL_DL\"}\n");

    let outside = env.data_dir().join("outside.part");
    std::fs::write(&outside, b"x").unwrap();
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/geo/install",
            json_body(json!({"src": outside.to_string_lossy(), "name": "ok.dat"})),
        ),
    )
    .await;
    assert_eq!(r.text, "{\"ok\":false,\"result\":\"FAIL_DL\"}\n");

    let ok = send(
        &router,
        request_body(
            "POST",
            "/api/geo/install",
            json_body(json!({"src": staged2.to_string_lossy(), "name": "ok.dat"})),
        ),
    )
    .await;
    assert_eq!(ok.text, "{\"ok\":true,\"result\":\"OK\"}\n");
    assert_eq!(std::fs::read(geo_dir.join("ok.dat")).unwrap(), b"x");
}

#[tokio::test]
async fn probe_validation_and_start_stop() {
    let env = TestEnv::new();
    let router = env.app_router();

    let bad_cfgs = [
        "!!!",
        &b64_std_encode(b"not json"),
        &b64_std_encode(br#"{"api":{"listen":123}}"#),
        &b64_std_encode(b"[]"),
    ];
    for cfg in bad_cfgs {
        let r = send(
            &router,
            request_body("POST", "/api/probe/obs", json_body(json!({"config": cfg}))),
        )
        .await;
        assert_eq!(r.status, 400);
        assert_eq!(r.text, "{\"error\":\"bad config\",\"ok\":false}\n");
    }
    for listen in [
        "0.0.0.0:1080",
        "localhost:1080",
        "127.0.0.1",
        "",
        "[::1]",
        "example.com:1",
    ] {
        let cfg = b64_std_encode(
            format!(
                "{{\"api\":{{\"listen\":{}}}}}",
                serde_json::to_string(listen).unwrap()
            )
            .as_bytes(),
        );
        let r = send(
            &router,
            request_body("POST", "/api/probe/obs", json_body(json!({"config": cfg}))),
        )
        .await;
        assert_eq!(r.status, 400, "{listen}");
        assert_eq!(
            r.text, "{\"error\":\"api must listen on loopback\",\"ok\":false}\n",
            "{listen}"
        );
    }

    // Invalid base64 on probe/start is a 500 with the decoder error.
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/probe/start",
            json_body(json!({"slot": 1, "config": "!!!"})),
        ),
    )
    .await;
    assert_eq!(r.status, 500);
    assert_eq!(r.json["ok"], false);
    assert!(r.json["error"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(!env.data_dir().join("probe-p1.json").exists());

    // Successful spawn with the stub command; probe file holds the decoded
    // config and the handle is p<slot>.
    let cfg = br#"{"outbounds":[{"protocol":"vless"}]}"#;
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/probe/start",
            json_body(json!({"slot": 3, "config": b64_std_encode(cfg)})),
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "{\"handle\":\"p3\",\"ok\":true}\n");
    assert_eq!(
        std::fs::read(env.data_dir().join("probe-p3.json")).unwrap(),
        cfg
    );

    let r = send(
        &router,
        request_body(
            "POST",
            "/api/probe/stop",
            json_body(json!({"handle": "p3"})),
        ),
    )
    .await;
    assert_eq!(r.text, "{\"ok\":true}\n");
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/probe/stop",
            json_body(json!({"handle": "missing"})),
        ),
    )
    .await;
    assert_eq!(r.text, "{\"ok\":true}\n");
}

#[tokio::test]
async fn obsolete_and_failing_spawn_paths_clean_up_obs_files() {
    // A command builder pointing at a missing binary makes spawn fail fast.
    let options = EngineOptions {
        command_builder: Some(Arc::new(|_| {
            Command::new("mv2r-definitely-missing-engine-binary")
        })),
        iface_provider: Some(Arc::new(|| "eth9".to_string())),
        protect_on: Some(Arc::new(|| Ok(()))),
        protect_off: Some(Arc::new(|| {})),
    };
    let env = TestEnv::with_options(Some(options));
    std::fs::create_dir_all(env.paths.geo_dir()).unwrap();
    let router = env.app_router();

    let cfg = b64_std_encode(br#"{"api":{"listen":"127.0.0.1:1080"}}"#);
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/probe/obs",
            json_body(json!({"config": cfg, "waitMs": 0})),
        ),
    )
    .await;
    assert_eq!(r.status, 500);
    assert_eq!(r.json["ok"], false);
    assert!(r.json["error"].as_str().is_some_and(|s| !s.is_empty()));
    // The obs-*.json file was removed after the spawn failure.
    let leftovers: Vec<_> = std::fs::read_dir(env.data_dir())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("obs-"))
        .collect();
    assert!(leftovers.is_empty());

    let r = send(
        &router,
        request_body(
            "POST",
            "/api/probe/start",
            json_body(json!({"slot": 0, "config": b64_std_encode(b"{}")})),
        ),
    )
    .await;
    assert_eq!(r.status, 500);
    assert_eq!(r.json["ok"], false);
    assert!(r.json["error"].as_str().is_some_and(|s| !s.is_empty()));
    // probe start writes the config file before spawning; the file stays on
    // failure exactly like the Go code.
    assert_eq!(
        std::fs::read(env.data_dir().join("probe-p0.json")).unwrap(),
        b"{}"
    );
}

#[tokio::test]
async fn config_building_uses_settings_and_writes_private_run_file() {
    let env = TestEnv::new();
    std::fs::write(env.paths.config_v3(), valid_tun_config()).unwrap();
    write_file_mode(
        &env.paths.settings_file(),
        b64_std_encode(br#"{"excludeApps":true}"#).as_bytes(),
        0o600,
    )
    .unwrap();
    std::fs::write(
        env.paths.data_path("excludelist.txt"),
        "game.exe\r\nother.exe\n",
    )
    .unwrap();
    let router = env.app_router();

    let r = send(&router, request("POST", "/api/proxy/reapply")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["code"], 0, "reapply is a no-op while stopped");

    // Starting with the default stub (exits immediately) early-exits with the
    // Go error string but first builds config.run.json from settings.
    let r = send(&router, request("POST", "/api/proxy/start")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["ok"], false);
    assert_eq!(r.json["err"], "xray exited, see the Xray log");
    assert_eq!(r.json["state"], "crashed");
    let run: serde_json::Value =
        serde_json::from_slice(&std::fs::read(env.paths.config_run()).unwrap()).unwrap();
    let rules = run["routing"]["rules"].as_array().unwrap();
    // No enableIPv6 in settings -> IPv6 off -> drop rule prepended first.
    assert_eq!(rules.len(), 4);
    assert_eq!(rules[0]["outboundTag"], "drop");
    assert_eq!(rules[0]["ip"], json!(["::/0"]));
    assert_eq!(rules[0]["inboundTag"], json!(["tun-in"]));
    assert_eq!(rules[2]["outboundTag"], "direct");
    assert_eq!(rules[2]["process"], json!(["game.exe", "other.exe"]));
    assert_eq!(run["outbounds"][0]["tag"], "drop");
    assert_eq!(run["inbounds"][0]["settings"]["name"], "xraytun0");
    assert_eq!(run["inbounds"][0]["settings"]["mtu"], 1350);
    // The marker is written only after a successful start() (early exit -> no marker).
    assert!(!env.paths.marker().exists());
}

#[tokio::test]
async fn static_wasm_mime_range_and_conditional_requests() {
    let env = TestEnv::new();
    let webroot = env.webroot();
    std::fs::write(webroot.join("data.txt"), "0123456789").unwrap();
    std::fs::create_dir_all(webroot.join("pkg")).unwrap();
    std::fs::write(
        webroot.join("pkg").join("mv2r-webui_bg.wasm"),
        b"\0asm\x01\0\0\0",
    )
    .unwrap();
    std::fs::write(webroot.join("pkg").join("mv2r-webui.js"), "export {};").unwrap();
    let router = env.app_router();

    // The post-cut-over bundle is served with web MIME types.
    let r = send(&router, request("GET", "/pkg/mv2r-webui_bg.wasm")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("application/wasm")
    );
    assert_eq!(r.bytes, b"\0asm\x01\0\0\0");
    let r = send(&router, request("GET", "/pkg/mv2r-webui.js")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("text/javascript; charset=utf-8")
    );

    let data_req = |method: &str, headers: &[(&str, &str)]| {
        let mut b = Request::builder().method(method).uri("/data.txt");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(Body::empty()).unwrap()
    };

    // Full response advertises byte ranges and Last-Modified.
    let full = send(&router, request("GET", "/data.txt")).await;
    assert_eq!(full.status, 200);
    assert_eq!(full.header("accept-ranges").as_deref(), Some("bytes"));
    assert_eq!(full.text, "0123456789");
    let lm = full.header("last-modified").expect("last-modified");

    // Single, suffix and open-ended ranges.
    for (spec, range, body) in [
        ("bytes=2-5", "bytes 2-5/10", "2345"),
        ("bytes=-3", "bytes 7-9/10", "789"),
        ("bytes=7-", "bytes 7-9/10", "789"),
        ("bytes=0-99", "bytes 0-9/10", "0123456789"),
    ] {
        let r = send(&router, data_req("GET", &[("range", spec)])).await;
        assert_eq!(r.status, 206, "{spec}");
        assert_eq!(r.header("content-range").as_deref(), Some(range), "{spec}");
        assert_eq!(r.header("accept-ranges").as_deref(), Some("bytes"));
        assert_eq!(r.header("last-modified").as_deref(), Some(lm.as_str()));
        assert_eq!(r.text, body, "{spec}");
    }

    // Multiple ranges become multipart/byteranges.
    let r = send(&router, data_req("GET", &[("range", "bytes=0-1,8-9")])).await;
    assert_eq!(r.status, 206);
    let ctype = r.header("content-type").unwrap();
    assert!(
        ctype.starts_with("multipart/byteranges; boundary="),
        "{ctype}"
    );
    assert!(
        r.text.contains("Content-Range: bytes 0-1/10\r\n\r\n01"),
        "{}",
        r.text
    );
    assert!(
        r.text.contains("Content-Range: bytes 8-9/10\r\n\r\n89"),
        "{}",
        r.text
    );
    assert!(r.text.starts_with("--"), "{}", r.text);
    assert!(r.text.ends_with("--\r\n"), "{}", r.text);

    // Unsatisfiable/invalid ranges are 416 with Content-Range: bytes */size.
    for spec in ["bytes=20-", "bytes=5-2", "bytes=x-y"] {
        let r = send(&router, data_req("GET", &[("range", spec)])).await;
        assert_eq!(r.status, 416, "{spec}");
        assert_eq!(r.header("content-range").as_deref(), Some("bytes */10"));
        assert_eq!(r.text, "invalid range\n");
        assert_eq!(
            r.header("content-type").as_deref(),
            Some("text/plain; charset=utf-8")
        );
    }

    // HEAD with Range keeps the 206 headers but has no body.
    let r = send(&router, data_req("HEAD", &[("range", "bytes=2-5")])).await;
    assert_eq!(r.status, 206);
    assert_eq!(r.header("content-range").as_deref(), Some("bytes 2-5/10"));
    assert_eq!(r.header("content-length").as_deref(), Some("4"));
    assert_eq!(r.text, "");

    // If-Modified-Since: same/newer date -> 304 without body/type/length.
    let r = send(
        &router,
        data_req("GET", &[("if-modified-since", lm.as_str())]),
    )
    .await;
    assert_eq!(r.status, 304);
    assert_eq!(r.text, "");
    assert_eq!(r.header("last-modified").as_deref(), Some(lm.as_str()));
    assert!(r.header("content-type").is_none(), "{:?}", r.headers);
    // Go's writeNotModified drops Content-Length; axum's router adds `0` from
    // the empty body's exact size hint, which is harmless (body is empty).
    assert!(
        matches!(r.header("content-length").as_deref(), None | Some("0")),
        "{:?}",
        r.headers
    );
    // Older date -> full 200.
    let r = send(
        &router,
        data_req(
            "GET",
            &[("if-modified-since", "Thu, 01 Jan 1970 00:00:00 GMT")],
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "0123456789");

    // If-Range: matching date honors the range, mismatch returns the full file.
    let r = send(
        &router,
        data_req("GET", &[("range", "bytes=2-5"), ("if-range", lm.as_str())]),
    )
    .await;
    assert_eq!(r.status, 206);
    assert_eq!(r.text, "2345");
    let r = send(
        &router,
        data_req(
            "GET",
            &[
                ("range", "bytes=2-5"),
                ("if-range", "Thu, 01 Jan 1970 00:00:00 GMT"),
            ],
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "0123456789");
    assert!(r.header("content-range").is_none());
}
