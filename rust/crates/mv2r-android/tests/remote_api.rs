mod common;

use common::*;
use mv2r_android::remote_api::{
    check_probe_config, ApiRequest, ApiResponse, RemoteApi, MAX_FILE_BYTES, PROXY_VERBS,
};
use mv2r_android::remote_config::RemoteConfig;
use mv2r_android::remote_engine::EngineResult;
use mv2r_android::remote_json;
use mv2r_android::remote_net::{check_http_url, parse_schemes};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use url::Url;

fn err_json(msg: &str) -> String {
    format!("{{\"ok\":false,\"error\":\"{msg}\"}}")
}

fn assert_err(resp: &ApiResponse, status: u16, msg: &str) {
    assert_eq!(resp.status, status, "body: {}", resp.text());
    assert_eq!(resp.content_type, "application/json; charset=utf-8");
    assert_eq!(resp.text(), err_json(msg));
}

fn b64(s: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
}

#[test]
fn login_session_logout_flow_and_json_errors() {
    let env = root_env();
    // no session: login required, exact shape
    let mut r = req(&env, "GET", "/api/info", "");
    r.session = None;
    assert_err(&env.api.handle(&r), 401, "login required");
    let mut r = req(&env, "GET", "/api/login", "");
    r.session = None;
    assert_err(&env.api.handle(&r), 401, "login required");
    let mut r = req(&env, "POST", "/api/session", "");
    r.session = None;
    assert_err(&env.api.handle(&r), 401, "login required");

    // login: bad JSON shapes
    let mut r = req(&env, "POST", "/api/login", "{");
    r.session = None;
    assert_err(&env.api.handle(&r), 400, "bad JSON: key expected at 1");
    let mut r = req(&env, "POST", "/api/login", "[]");
    r.session = None;
    assert_err(&env.api.handle(&r), 400, "bad JSON: JSON object expected");
    let mut r = req(&env, "POST", "/api/login", "");
    r.session = None;
    assert_err(&env.api.handle(&r), 400, "bad JSON: unexpected end");

    // wrong password / unknown user / non-string fields
    for body in [
        login_body(USER, "wrong-password"),
        login_body("other", PASS),
        "{\"user\":1,\"password\":2}".to_string(),
        "{}".to_string(),
    ] {
        let mut r = req(&env, "POST", "/api/login", &body);
        r.session = None;
        let resp = env.api.handle(&r);
        assert_err(&resp, 401, "wrong user name or password");
        assert!(resp.set_cookie.is_empty());
    }

    // successful login: cookie flags + csrf, session works
    let mut r = req(&env, "POST", "/api/login", &login_body(USER, PASS));
    r.session = None;
    let resp = env.api.handle(&r);
    assert_eq!(resp.status, 200);
    assert_eq!(resp.content_type, "application/json; charset=utf-8");
    let v = json_of(&resp);
    let csrf = v["csrf"].as_str().unwrap().to_string();
    assert_eq!(csrf.len(), 64);
    assert_eq!(resp.text(), format!("{{\"ok\":true,\"csrf\":\"{csrf}\"}}"));
    let token = cookie_token(&resp);
    assert_eq!(token.len(), 64);
    assert_eq!(
        resp.set_cookie,
        vec![format!(
            "mv_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200"
        )]
    );

    let s = env.api.session(Some(&token), env.api.now()).unwrap();
    assert_eq!(s.csrf, csrf);
    let r = req(&env, "GET", "/api/session", "");
    let full = ApiRequest {
        session: Some(s.clone()),
        ip: "127.0.0.1".into(),
        ..r
    };
    let resp = env.api.handle(&full);
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text(), format!("{{\"ok\":true,\"csrf\":\"{csrf}\"}}"));
    // /api/session has no method check in Java: any method returns the csrf
    for m in ["POST", "PUT", "DELETE"] {
        let r = ApiRequest {
            session: Some(s.clone()),
            ..ApiRequest::new(m, "/api/session")
        };
        let resp = env.api.handle(&r);
        assert_eq!(resp.status, 200);
        assert_eq!(resp.text(), format!("{{\"ok\":true,\"csrf\":\"{csrf}\"}}"));
    }
    // /api/login is public regardless of an existing session (creates a new one)
    let r = req(&env, "POST", "/api/login", &login_body(USER, PASS));
    let resp = env.api.handle(&r);
    assert_eq!(resp.status, 200);
    assert_ne!(cookie_token(&resp), token);

    // logout
    let r = ApiRequest {
        session: Some(s.clone()),
        ..ApiRequest::new("POST", "/api/logout")
    };
    let resp = env.api.handle(&r);
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text(), "{\"ok\":true}");
    assert_eq!(
        resp.set_cookie,
        vec!["mv_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"]
    );
    assert!(env.api.session(Some(&token), env.api.now()).is_none());
    // GET /api/logout with a session is not an endpoint (404)
    let r = ApiRequest {
        session: Some(s.clone()),
        ..ApiRequest::new("GET", "/api/logout")
    };
    assert_err(&env.api.handle(&r), 404, "unknown endpoint");
    // GET /api/login with a session also falls through to 404
    let r = ApiRequest {
        session: Some(s),
        ..ApiRequest::new("GET", "/api/login")
    };
    assert_err(&env.api.handle(&r), 404, "unknown endpoint");

    // disabled config: login refused (and counted as a failed attempt)
    let mut disabled = fast_config(false, "127.0.0.1", 18932);
    disabled.port = 18932;
    let e2 = common::env(true, disabled);
    let mut r = ApiRequest::new("POST", "/api/login");
    r.ip = "10.0.0.9".into();
    r.body = login_body(USER, PASS);
    assert_err(&e2.api.handle(&r), 401, "wrong user name or password");
}

#[test]
fn login_rate_limit_retry_after_and_clock() {
    let env = root_env();
    let ip = "203.0.113.5";
    let attempt = |password: &str| {
        let mut r = ApiRequest::new("POST", "/api/login");
        r.ip = ip.to_string();
        r.body = login_body(USER, password);
        env.api.handle(&r)
    };
    for i in 0..5 {
        let resp = attempt(&format!("wrong-guess-{i}"));
        assert_err(&resp, 401, "wrong user name or password");
    }
    // locked: even the right password is refused before hashing, with Retry-After
    let resp = attempt(PASS);
    assert_eq!(resp.status, 429);
    assert_eq!(resp.retry_after, 30);
    assert_eq!(
        resp.text(),
        "{\"ok\":false,\"error\":\"too many attempts, wait 30 s\"}"
    );
    assert!(resp.set_cookie.is_empty());
    // another address is unaffected
    let mut r = ApiRequest::new("POST", "/api/login");
    r.ip = "203.0.113.6".into();
    r.body = login_body(USER, PASS);
    assert_eq!(env.api.handle(&r).status, 200);
    // halfway through the lock the wait is rounded up
    env.clock.fetch_add(10_000, Ordering::SeqCst);
    let resp = attempt(PASS);
    assert_eq!(resp.status, 429);
    assert_eq!(resp.retry_after, 20);
    assert_eq!(
        resp.text(),
        "{\"ok\":false,\"error\":\"too many attempts, wait 20 s\"}"
    );
    // after the lock expires the right password works again
    env.clock.fetch_add(20_000, Ordering::SeqCst);
    assert_eq!(attempt(PASS).status, 200);
}

#[test]
fn account_change_updates_file_ends_sessions_and_calls_engine() {
    let env = root_env();
    // wrong current password -> 403 and a failed-login record
    let r = req(
        &env,
        "POST",
        "/api/account",
        "{\"current\":\"wrongwrong\",\"user\":\"root2\",\"password\":\"another-pass-1\"}",
    );
    assert_err(&env.api.handle(&r), 403, "current password is wrong");
    // bad JSON
    let r = req(&env, "POST", "/api/account", "nope");
    assert!(env
        .api
        .handle(&r)
        .text()
        .starts_with("{\"ok\":false,\"error\":\"bad JSON:"));
    // weak new password / bad user name -> 400 with RemoteConfig messages
    let r = req(
        &env,
        "POST",
        "/api/account",
        &format!("{{\"current\":\"{PASS}\",\"user\":\"root2\",\"password\":\"x\"}}"),
    );
    assert_err(&env.api.handle(&r), 400, "password: at least 8 characters");
    let r = req(
        &env,
        "POST",
        "/api/account",
        &format!("{{\"current\":\"{PASS}\",\"user\":\"a;b\",\"password\":\"another-pass-1\"}}"),
    );
    assert_err(
        &env.api.handle(&r),
        400,
        "user: 3-32 characters of A-Z a-z 0-9 . _ -",
    );
    // success: new file credentials, old session ends, engine notified
    let r = req(
        &env,
        "POST",
        "/api/account",
        &format!("{{\"current\":\"{PASS}\",\"user\":\"root2\",\"password\":\"another-pass-1\"}}"),
    );
    let resp = env.api.handle(&r);
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(resp.text(), "{\"ok\":true}");
    assert!(env.engine.calls().contains(&"cfgchanged".to_string()));
    let saved = RemoteConfig::load(&env.cfg_file);
    assert_eq!(saved.user, "root2");
    assert!(saved.verify(Some("root2"), Some("another-pass-1")));
    assert!(!saved.verify(Some(USER), Some(PASS)));
    // old session is gone (the HTTP layer would look it up and get None)
    assert!(env
        .api
        .session(Some(&env.session.token), env.api.now())
        .is_none());
    assert_eq!(env.api.config().user, "root2");
    // old password refused, new password works
    let mut r = ApiRequest::new("POST", "/api/login");
    r.ip = "198.51.100.1".into();
    r.body = login_body(USER, PASS);
    assert_err(&env.api.handle(&r), 401, "wrong user name or password");
    let mut r = ApiRequest::new("POST", "/api/login");
    r.ip = "198.51.100.2".into();
    r.body = login_body("root2", "another-pass-1");
    let resp = env.api.handle(&r);
    assert_eq!(resp.status, 200, "{}", resp.text());
}

#[test]
fn info_and_net_addr() {
    let env = root_env();
    let resp = env.api.handle(&req(&env, "GET", "/api/info", ""));
    assert_eq!(resp.status, 200);
    let expected = remote_json::write(&json!({
        "ok": true,
        "mode": "root",
        "version": "v6.0.1",
        "moddir": env.moddir.to_string_lossy(),
        "datadir": env.datadir.to_string_lossy(),
        "stubdir": env.tmp.path().to_string_lossy(),
        "socks": "127.17.1.3:808",
    }));
    assert_eq!(resp.text(), expected);
    // exact key order: ok, mode, version, moddir, datadir, stubdir, socks
    let text = resp.text();
    let positions: Vec<usize> = [
        "\"ok\"",
        "\"mode\"",
        "\"version\"",
        "\"moddir\"",
        "\"datadir\"",
        "\"stubdir\"",
        "\"socks\"",
    ]
    .iter()
    .map(|k| text.find(k).unwrap())
    .collect();
    let mut sorted = positions.clone();
    sorted.sort_unstable();
    assert_eq!(positions, sorted);
    // POST /api/info -> 404 (not GET)
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/info", "")),
        404,
        "unknown endpoint",
    );
    // non-root: stubdir "", mode nonroot
    let nr = nonroot_env();
    let resp = nr.api.handle(&req(&nr, "GET", "/api/info", ""));
    let v = json_of(&resp);
    assert_eq!(v["mode"], "nonroot");
    assert_eq!(v["stubdir"], "");
    // missing module.prop -> empty version
    fs::remove_file(nr.moddir.join("module.prop")).unwrap();
    let v = json_of(&nr.api.handle(&req(&nr, "GET", "/api/info", "")));
    assert_eq!(v["version"], "");
    // module.prop without version or with spaces around it
    fs::write(nr.moddir.join("module.prop"), "id=x\nversion=  v9.9  \n").unwrap();
    let v = json_of(&nr.api.handle(&req(&nr, "GET", "/api/info", "")));
    assert_eq!(v["version"], "v9.9");

    // net addr
    env.engine
        .set(|s| s.addr_info = "1: lo inet 127.0.0.1/8\n2: wlan0 inet 10.0.0.2/24".into());
    let resp = env.api.handle(&req(&env, "GET", "/api/net/addr", ""));
    assert_eq!(
        resp.text(),
        "{\"ok\":true,\"text\":\"1: lo inet 127.0.0.1/8\\n2: wlan0 inet 10.0.0.2/24\"}"
    );
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/net/addr", "")),
        404,
        "unknown endpoint",
    );
}

#[test]
fn proxy_verbs_status_shapes_and_methods() {
    let env = root_env();
    // all verbs are in the fixed set
    for v in PROXY_VERBS {
        let r = req(&env, "POST", &format!("/api/proxy/{v}"), "");
        let resp = env.api.handle(&r);
        assert_eq!(resp.status, 200, "{v}");
    }
    env.engine.set(|s| s.calls.clear());
    let resp = env.api.handle(&req(&env, "GET", "/api/proxy/status", ""));
    assert_eq!(
        resp.text(),
        "{\"ok\":true,\"code\":0,\"out\":\"running\\n\",\"err\":\"\",\"state\":\"running\"}"
    );
    // POST status is allowed too
    let resp = env.api.handle(&req(&env, "POST", "/api/proxy/status", ""));
    assert_eq!(resp.status, 200);
    // crashed / stopped states and failed result
    for (out, state) in [
        ("crashed\n", "crashed"),
        ("weird\n", "stopped"),
        ("  running  ", "running"),
        ("", "stopped"),
    ] {
        env.engine.set(|s| {
            s.proxy_results
                .insert("status".into(), EngineResult::new(1, out, "boom"));
        });
        let resp = env.api.handle(&req(&env, "GET", "/api/proxy/status", ""));
        assert_eq!(resp.status, 200);
        let v = json_of(&resp);
        assert_eq!(v["state"], state);
        assert_eq!(v["ok"], false);
        assert_eq!(v["code"], 1);
        assert_eq!(v["out"], out);
        assert_eq!(v["err"], "boom");
    }
    env.engine.set(|s| {
        s.proxy_results
            .insert("restart".into(), EngineResult::new(0, "ok\n", ""));
    });
    let resp = env
        .api
        .handle(&req(&env, "POST", "/api/proxy/restart", "{}"));
    assert_eq!(
        resp.text(),
        "{\"ok\":true,\"code\":0,\"out\":\"ok\\n\",\"err\":\"\"}"
    );
    // non-status verbs require POST
    for v in PROXY_VERBS.iter().filter(|v| **v != "status") {
        let resp = env
            .api
            .handle(&req(&env, "GET", &format!("/api/proxy/{v}"), ""));
        assert_err(&resp, 405, "method not allowed");
    }
    // unknown / injected verbs never reach the engine
    env.engine.set(|s| s.calls.clear());
    for bad in [
        "start;reboot",
        "start%20;id",
        "$(id)",
        "status%0aid",
        "..%2fstart",
        "exec",
        "rm",
        "",
    ] {
        let resp = env
            .api
            .handle(&req(&env, "POST", &format!("/api/proxy/{bad}"), ""));
        assert_err(&resp, 404, "unknown verb");
    }
    assert!(env.engine.calls().is_empty());
    // DELETE /api/proxy/status -> 405
    assert_err(
        &env.api
            .handle(&req(&env, "DELETE", "/api/proxy/status", "")),
        405,
        "method not allowed",
    );
}

#[test]
fn files_get_put_delete_mapping_and_errors() {
    let env = root_env();
    // mapping: each key reads/writes its fixed file
    for (key, file, rw) in [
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
    ] {
        let resp = env
            .api
            .handle(&req(&env, "GET", &format!("/api/files/{key}"), ""));
        assert_eq!(resp.status, 200, "{key}");
        assert_eq!(
            resp.text(),
            "{\"ok\":true,\"exists\":false,\"content\":\"\"}"
        );
        if rw {
            let body = format!("{{\"content\":\"data-{key}\"}}");
            let resp = env
                .api
                .handle(&req(&env, "PUT", &format!("/api/files/{key}"), &body));
            assert_eq!(resp.status, 200, "{key}");
            assert_eq!(
                resp.text(),
                format!("{{\"ok\":true,\"size\":{}}}", 5 + key.len())
            );
            assert_eq!(
                fs::read_to_string(env.datadir.join(file)).unwrap(),
                format!("data-{key}")
            );
            let resp = env
                .api
                .handle(&req(&env, "GET", &format!("/api/files/{key}"), ""));
            assert_eq!(
                resp.text(),
                format!("{{\"ok\":true,\"exists\":true,\"content\":\"data-{key}\"}}")
            );
            let resp = env
                .api
                .handle(&req(&env, "DELETE", &format!("/api/files/{key}"), ""));
            assert_eq!(resp.text(), "{\"ok\":true}");
            assert!(!env.datadir.join(file).exists(), "{key}");
        } else {
            let resp = env.api.handle(&req(
                &env,
                "PUT",
                &format!("/api/files/{key}"),
                "{\"content\":\"x\"}",
            ));
            assert_err(&resp, 403, "read-only file");
            let resp = env
                .api
                .handle(&req(&env, "DELETE", &format!("/api/files/{key}"), ""));
            assert_err(&resp, 403, "read-only file");
        }
    }
    // errors
    for bad in [
        "webui_remote",
        "passwd",
        "A",
        "ab1",
        "..%2f..%2fetc%2fcron",
        "",
    ] {
        let resp = env
            .api
            .handle(&req(&env, "GET", &format!("/api/files/{bad}"), ""));
        assert_err(&resp, 404, "unknown file");
    }
    assert_err(
        &env.api.handle(&req(&env, "PUT", "/api/files/hosts", "{}")),
        400,
        "content (string) required",
    );
    assert_err(
        &env.api
            .handle(&req(&env, "PUT", "/api/files/hosts", "{\"content\":5}")),
        400,
        "content (string) required",
    );
    assert_err(
        &env.api
            .handle(&req(&env, "PUT", "/api/files/hosts", "{bad")),
        400,
        "bad JSON: key expected at 1",
    );
    assert_err(
        &env.api.handle(&req(
            &env,
            "PUT",
            "/api/files/hosts",
            "{\"content\":\"a\\u0000b\"}",
        )),
        400,
        "NUL byte in content",
    );
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/files/hosts", "")),
        405,
        "method not allowed",
    );
    // UTF-8 content round-trips
    let resp = env.api.handle(&req(
        &env,
        "PUT",
        "/api/files/hosts",
        "{\"content\":\"é → ✓\"}",
    ));
    assert_eq!(resp.status, 200);
    let resp = env.api.handle(&req(&env, "GET", "/api/files/hosts", ""));
    assert_eq!(
        resp.text(),
        "{\"ok\":true,\"exists\":true,\"content\":\"é → ✓\"}"
    );
    // no temp files left behind
    let leftovers: Vec<_> = fs::read_dir(&env.datadir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty());
    // GET file over 8 MiB -> 413
    let big = env.datadir.join("config.v3.json");
    fs::File::create(&big)
        .unwrap()
        .set_len((MAX_FILE_BYTES + 1) as u64)
        .unwrap();
    assert_err(
        &env.api.handle(&req(&env, "GET", "/api/files/config", "")),
        413,
        "file too large",
    );
    // PUT content over 8 MiB -> 413
    let huge = format!("{{\"content\":\"{}\"}}", "x".repeat(MAX_FILE_BYTES + 1));
    assert_err(
        &env.api.handle(&req(&env, "PUT", "/api/files/hosts", &huge)),
        413,
        "content too large",
    );
    // write failure (target is a directory) -> 500 I/O error
    fs::remove_file(env.datadir.join("hosts")).unwrap();
    fs::create_dir_all(env.datadir.join("hosts")).unwrap();
    let resp = env
        .api
        .handle(&req(&env, "PUT", "/api/files/hosts", "{\"content\":\"x\"}"));
    assert_err(&resp, 500, "I/O error");
}

#[test]
fn log_service_and_xray_routes() {
    let env = root_env();
    // missing service.log -> empty text
    let resp = env.api.handle(&req(&env, "GET", "/api/log", ""));
    assert_eq!(resp.text(), "{\"ok\":true,\"text\":\"\"}");
    // basic tail behaviour
    let log = env.datadir.join("service.log");
    fs::write(&log, "line1\nline2\nline3\n").unwrap();
    let resp = env
        .api
        .handle(&req_q(&env, "GET", "/api/log", &[("lines", "2")], ""));
    assert_eq!(resp.text(), "{\"ok\":true,\"text\":\"line2\\nline3\\n\"}");
    let resp = env.api.handle(&req_q(
        &env,
        "GET",
        "/api/log",
        &[("src", "service"), ("lines", "1")],
        "",
    ));
    assert_eq!(resp.text(), "{\"ok\":true,\"text\":\"line3\\n\"}");
    // no trailing newline with one separator -> Java returns the whole text
    fs::write(&log, "a\nb").unwrap();
    let resp = env
        .api
        .handle(&req_q(&env, "GET", "/api/log", &[("lines", "1")], ""));
    assert_eq!(resp.text(), "{\"ok\":true,\"text\":\"a\\nb\"}");
    // invalid lines keep default 200; 0 clamps to 1
    let many: String = (0..300).map(|i| format!("l{i}\n")).collect();
    fs::write(&log, &many).unwrap();
    let resp = env
        .api
        .handle(&req_q(&env, "GET", "/api/log", &[("lines", "abc")], ""));
    let last_200: String = (100..300).map(|i| format!("l{i}\n")).collect();
    assert_eq!(
        resp.text(),
        remote_json::write(&json!({"ok": true, "text": last_200}))
    );
    let resp = env
        .api
        .handle(&req_q(&env, "GET", "/api/log", &[("lines", "0")], ""));
    assert_eq!(resp.text(), "{\"ok\":true,\"text\":\"l299\\n\"}");

    // bad src
    assert_err(
        &env.api
            .handle(&req_q(&env, "GET", "/api/log", &[("src", "other")], "")),
        400,
        "src: service or xray",
    );
    // xray: engine ring buffer result (Some) wins over the file
    fs::write(env.datadir.join("xray.log"), "file-line\n").unwrap();
    env.engine.set(|s| {
        s.xray_log_result = Some(EngineResult::new(0, "ring1\nring2\n", ""));
    });
    let resp = env.api.handle(&req_q(
        &env,
        "GET",
        "/api/log",
        &[("src", "xray"), ("lines", "50")],
        "",
    ));
    assert_eq!(
        resp.text(),
        "{\"ok\":true,\"text\":\"ring1\\nring2\\n\",\"error\":\"\"}"
    );
    assert_eq!(
        env.engine.calls().last().map(|s| s.as_str()),
        Some("xray_log:50")
    );
    env.engine.set(|s| {
        s.xray_log_result = Some(EngineResult::new(1, "", "log ring unavailable"));
    });
    let resp = env
        .api
        .handle(&req_q(&env, "GET", "/api/log", &[("src", "xray")], ""));
    assert_eq!(
        resp.text(),
        "{\"ok\":false,\"text\":\"\",\"error\":\"log ring unavailable\"}"
    );
    // xray log: fallback to reading the file when the engine returns None
    env.engine.set(|s| s.xray_log_result = None);
    let resp = env
        .api
        .handle(&req_q(&env, "GET", "/api/log", &[("src", "xray")], ""));
    assert_eq!(resp.text(), "{\"ok\":true,\"text\":\"file-line\\n\"}");
    // missing xray log file -> empty
    fs::remove_file(env.datadir.join("xray.log")).unwrap();
    let resp = env
        .api
        .handle(&req_q(&env, "GET", "/api/log", &[("src", "xray")], ""));
    assert_eq!(resp.text(), "{\"ok\":true,\"text\":\"\"}");
    // window: only the last 512 KiB are read
    let mut big = vec![b'x'; 600 * 1024];
    big.extend_from_slice(b"\nTAIL\n");
    fs::write(env.datadir.join("service.log"), &big).unwrap();
    let resp = env
        .api
        .handle(&req_q(&env, "GET", "/api/log", &[("lines", "1")], ""));
    assert!(resp.text().ends_with("TAIL\\n\"}"));
    assert!(!resp.text().contains("xxxx"));
    // DELETE /api/log?src=xray clears through the engine
    let resp = env
        .api
        .handle(&req_q(&env, "DELETE", "/api/log", &[("src", "xray")], ""));
    assert_eq!(resp.text(), "{\"ok\":true,\"error\":\"\"}");
    assert_eq!(
        env.engine.calls().last().map(|s| s.as_str()),
        Some("xray_log_clear")
    );
    env.engine.set(|s| {
        s.xray_log_clear_result = EngineResult::new(1, "", "flush failed");
    });
    let resp = env
        .api
        .handle(&req_q(&env, "DELETE", "/api/log", &[("src", "xray")], ""));
    assert_eq!(resp.text(), "{\"ok\":false,\"error\":\"flush failed\"}");
    // DELETE with src=service or missing is not handled -> 404
    assert_err(
        &env.api.handle(&req_q(
            &env,
            "DELETE",
            "/api/log",
            &[("src", "service")],
            "",
        )),
        404,
        "unknown endpoint",
    );
    assert_err(
        &env.api.handle(&req(&env, "DELETE", "/api/log", "")),
        404,
        "unknown endpoint",
    );
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/log", "")),
        404,
        "unknown endpoint",
    );
}

#[test]
fn latency_and_traffic_monitor() {
    // non-root: both need root mode
    let nr = nonroot_env();
    assert_err(
        &nr.api.handle(&req(&nr, "GET", "/api/latency", "")),
        501,
        "root mode only",
    );
    for m in ["GET", "POST", "DELETE"] {
        assert_err(
            &nr.api.handle(&req(&nr, m, "/api/traffic", "")),
            501,
            "Traffic Monitor needs root mode",
        );
    }

    let env = root_env();
    let run = env.rundir.clone().unwrap();
    // no files yet: heartbeat not created, running false, empty texts
    let resp = env.api.handle(&req(&env, "GET", "/api/latency", ""));
    assert_eq!(
        resp.text(),
        "{\"ok\":true,\"running\":false,\"time\":\"\",\"addr\":\"\"}"
    );
    assert!(!run.join("latency.hb").exists());
    // with files + heartbeat: hb rewritten with the current second
    fs::write(run.join("latency.hb"), "old").unwrap();
    fs::write(run.join("time_res"), "123").unwrap();
    fs::write(run.join("addr_info"), "1.2.3.4").unwrap();
    env.clock.store(1_700_000_123_456, Ordering::SeqCst);
    let resp = env.api.handle(&req(&env, "GET", "/api/latency", ""));
    assert_eq!(
        resp.text(),
        "{\"ok\":true,\"running\":true,\"time\":\"123\",\"addr\":\"1.2.3.4\"}"
    );
    assert_eq!(
        fs::read_to_string(run.join("latency.hb")).unwrap(),
        "1700000123\n"
    );
    // POST /api/latency is not an endpoint
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/latency", "")),
        404,
        "unknown endpoint",
    );

    // traffic GET: polls and reads run/traffic
    fs::write(run.join("traffic"), "UP 1 DN 2\n").unwrap();
    let resp = env.api.handle(&req(&env, "GET", "/api/traffic", ""));
    assert_eq!(resp.text(), "{\"ok\":true,\"text\":\"UP 1 DN 2\\n\"}");
    assert_eq!(
        env.engine.calls().last().map(|s| s.as_str()),
        Some("traffic:traffic_poll")
    );
    // poll failure -> {"ok":false,"text":"","err":...}
    env.engine
        .set(|s| s.traffic_result = EngineResult::new(1, "", "service down"));
    let resp = env.api.handle(&req(&env, "GET", "/api/traffic", ""));
    assert_eq!(
        resp.text(),
        "{\"ok\":false,\"text\":\"\",\"err\":\"service down\"}"
    );
    env.engine
        .set(|s| s.traffic_result = EngineResult::new(0, "", ""));
    // missing snapshot -> empty
    fs::remove_file(run.join("traffic")).unwrap();
    let resp = env.api.handle(&req(&env, "GET", "/api/traffic", ""));
    assert_eq!(resp.text(), "{\"ok\":true,\"text\":\"\"}");
    // snapshot >= 4 MiB is ignored (empty text)
    fs::write(run.join("traffic"), vec![b'x'; 4 << 20]).unwrap();
    let resp = env.api.handle(&req(&env, "GET", "/api/traffic", ""));
    assert_eq!(resp.text(), "{\"ok\":true,\"text\":\"\"}");
    // snapshot being a directory -> isFile false -> empty
    fs::remove_file(run.join("traffic")).unwrap();
    fs::create_dir(run.join("traffic")).unwrap();
    let resp = env.api.handle(&req(&env, "GET", "/api/traffic", ""));
    assert_eq!(resp.text(), "{\"ok\":true,\"text\":\"\"}");

    // POST traffic: strict whitelist, args must be strings
    env.engine.set(|s| s.calls.clear());
    let resp = env.api.handle(&req(
        &env,
        "POST",
        "/api/traffic",
        "{\"verb\":\"traffic_limit\",\"args\":[\"aa:bb:cc:dd:ee:ff\",\"1000\"]}",
    ));
    assert_eq!(
        resp.text(),
        "{\"ok\":true,\"code\":0,\"out\":\"\",\"err\":\"\"}"
    );
    assert!(env
        .engine
        .calls()
        .contains(&"traffic:traffic_limit aa:bb:cc:dd:ee:ff 1000".to_string()));
    for body in [
        "{\"verb\":\"traffic_block\",\"args\":[\"aa:bb;rm -rf /\"]}",
        "{\"verb\":\"traffic_block; id\",\"args\":[]}",
        "{\"verb\":\"traffic_poll\",\"args\":[\"x\"]}",
        "{\"verb\":\"nope\",\"args\":[]}",
        "{}",
    ] {
        assert_err(
            &env.api.handle(&req(&env, "POST", "/api/traffic", body)),
            400,
            "bad traffic verb or arguments",
        );
    }
    assert_err(
        &env.api.handle(&req(
            &env,
            "POST",
            "/api/traffic",
            "{\"verb\":\"traffic_start\",\"args\":[\"x\",1]}",
        )),
        400,
        "args must be strings",
    );
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/traffic", "{bad")),
        400,
        "bad JSON: key expected at 1",
    );
    // non-list args are ignored (empty args)
    let resp = env.api.handle(&req(
        &env,
        "POST",
        "/api/traffic",
        "{\"verb\":\"traffic_start\",\"args\":\"x\"}",
    ));
    assert_eq!(resp.status, 200);
    assert!(env
        .engine
        .calls()
        .contains(&"traffic:traffic_start".to_string()));
    // engine failure reflected in ok/code
    env.engine
        .set(|s| s.traffic_result = EngineResult::new(2, "partial", "nope"));
    let resp = env.api.handle(&req(
        &env,
        "POST",
        "/api/traffic",
        "{\"verb\":\"traffic_stop\"}",
    ));
    assert_eq!(
        resp.text(),
        "{\"ok\":false,\"code\":2,\"out\":\"partial\",\"err\":\"nope\"}"
    );
    // DELETE /api/traffic -> 405
    assert_err(
        &env.api.handle(&req(&env, "DELETE", "/api/traffic", "")),
        405,
        "method not allowed",
    );
}

#[test]
fn tcping_and_resolve_validation_and_shapes() {
    let env = root_env();
    env.engine.set(|s| {
        s.tcping_result = EngineResult::new(0, "  42 \n", "");
        s.resolve_out =
            " 1.2.3.4 , 5.6.7.8 ,, 9.9.9.9, 10.0.0.1, ::1, 1.1.1.1, 8.8.8.8, 2.2.2.2, 3.3.3.3 "
                .into();
    });
    let resp = env.api.handle(&req(
        &env,
        "POST",
        "/api/tcping",
        "{\"host\":\"a.b,1.2.3.4\",\"port\":443,\"timeoutMs\":50}",
    ));
    assert_eq!(resp.text(), "{\"ok\":true,\"ms\":42}");
    // timeout clamped to 200; port kept; host kept trimmed as a whole
    assert_eq!(
        env.engine
            .state
            .lock()
            .unwrap()
            .tcping_calls
            .last()
            .cloned(),
        Some(("a.b,1.2.3.4".to_string(), 443, 200))
    );
    // default timeout 1000 and upper clamp 10000
    env.api.handle(&req(
        &env,
        "POST",
        "/api/tcping",
        "{\"host\":\"a.b\",\"port\":443}",
    ));
    assert_eq!(
        env.engine
            .state
            .lock()
            .unwrap()
            .tcping_calls
            .last()
            .unwrap()
            .2,
        1000
    );
    env.api.handle(&req(
        &env,
        "POST",
        "/api/tcping",
        "{\"host\":\"a.b\",\"port\":443,\"timeoutMs\":999999}",
    ));
    assert_eq!(
        env.engine
            .state
            .lock()
            .unwrap()
            .tcping_calls
            .last()
            .unwrap()
            .2,
        10_000
    );
    // float port is truncated like Number.longValue()
    env.api.handle(&req(
        &env,
        "POST",
        "/api/tcping",
        "{\"host\":\"  a.b  \",\"port\":443.9}",
    ));
    assert_eq!(
        env.engine
            .state
            .lock()
            .unwrap()
            .tcping_calls
            .last()
            .unwrap(),
        &("a.b".to_string(), 443, 1000)
    );
    // unreachable / garbage output -> ms -1, ok false
    for out in ["-1", "", "oops", "12x"] {
        env.engine
            .set(|s| s.tcping_result = EngineResult::new(1, out, ""));
        let resp = env.api.handle(&req(
            &env,
            "POST",
            "/api/tcping",
            "{\"host\":\"a.b\",\"port\":443}",
        ));
        assert_eq!(resp.text(), "{\"ok\":false,\"ms\":-1}", "out={out:?}");
    }
    // validation errors
    let bad_hosts = [
        "",
        "   ",
        "-oProxyCommand=id",
        "a;id",
        "a b",
        "$(id)",
        "a,,b",
        "host\nx",
        &"a".repeat(701),
        "a.b,1.1.1.1,1.1.1.2,1.1.1.3,1.1.1.4,1.1.1.5,1.1.1.6,1.1.1.7,1.1.1.8",
    ];
    for h in bad_hosts {
        let body = json!({"host": h, "port": 443}).to_string();
        let resp = env.api.handle(&req(&env, "POST", "/api/tcping", &body));
        assert_eq!(resp.status, 400, "host={h:?}");
        let v = json_of(&resp);
        assert!(
            v["error"] == "bad host" || v["error"] == "too many hosts",
            "{h:?}: {}",
            resp.text()
        );
    }
    for body in [
        "{\"host\":\"a.b\"}",
        "{\"host\":\"a.b\",\"port\":\"443\"}",
        "{\"host\":\"a.b\",\"port\":0}",
        "{\"host\":\"a.b\",\"port\":70000}",
        "{\"host\":\"a.b\",\"port\":-1}",
    ] {
        assert_err(
            &env.api.handle(&req(&env, "POST", "/api/tcping", body)),
            400,
            "bad port",
        );
    }
    assert_eq!(
        env.api
            .handle(&req(&env, "POST", "/api/tcping", "{bad"))
            .status,
        400
    );
    assert_err(
        &env.api.handle(&req(&env, "GET", "/api/tcping", "")),
        404,
        "unknown endpoint",
    );

    // resolve: trims entries, drops empties, caps at 8
    let resp = env.api.handle(&req(
        &env,
        "POST",
        "/api/resolve",
        "{\"host\":\" example.com \"}",
    ));
    assert_eq!(
        resp.text(),
        "{\"ok\":true,\"ips\":[\"1.2.3.4\",\"5.6.7.8\",\"9.9.9.9\",\"10.0.0.1\",\"::1\",\"1.1.1.1\",\"8.8.8.8\",\"2.2.2.2\"]}"
    );
    assert_eq!(
        env.engine
            .state
            .lock()
            .unwrap()
            .resolve_calls
            .last()
            .map(|s| s.as_str()),
        Some("example.com")
    );
    env.engine.set(|s| s.resolve_out = " , ,".into());
    let resp = env
        .api
        .handle(&req(&env, "POST", "/api/resolve", "{\"host\":\"a.b\"}"));
    assert_eq!(resp.text(), "{\"ok\":false,\"ips\":[]}");
    for h in [
        "",
        " ",
        "a b",
        "bad/host",
        "a".repeat(254).as_str(),
        "a;b",
        "ho\nst",
    ] {
        let body = json!({"host": h}).to_string();
        assert_err(
            &env.api.handle(&req(&env, "POST", "/api/resolve", &body)),
            400,
            "bad host",
        );
    }
    assert_err(
        &env.api.handle(&req(&env, "GET", "/api/resolve", "")),
        404,
        "unknown endpoint",
    );
}

#[test]
fn http_options_are_reduced_clamped_and_filtered() {
    let env = root_env();
    // defaults for a GET
    let resp = env.api.handle(&req(
        &env,
        "POST",
        "/api/http",
        "{\"url\":\"https://example.com/x\"}",
    ));
    assert_eq!(
        resp.text(),
        "{\"ok\":true,\"code\":0,\"body\":\"body-ok\",\"meta\":\"{\\\"ok\\\":true,\\\"status\\\":200}\"}"
    );
    assert_eq!(
        env.engine.take_last_http().unwrap(),
        "{\"url\":\"https://example.com/x\",\"method\":\"GET\",\"schemes\":\"http,https\",\"blockLocal\":true,\"encoding\":\"text\",\"maxRedirects\":3,\"timeoutMs\":15000,\"connectTimeoutMs\":15000,\"maxBytes\":4194304,\"failOnError\":true,\"allowInsecureTls\":false}"
    );

    // every option at once, plus extra fields the page should never pass on
    let headers = [
        ("User-Agent", "clash"),
        ("Host", "evil.example"),
        ("content-length", "1"),
        ("Transfer-Encoding", "chunked"),
        ("Connection", "keep-alive"),
        ("Upgrade", "h2c"),
        ("TE", "trailers"),
        ("Expect", "100-continue"),
        ("Bad Name", "x"),
        ("X-Bad", "a\r\nInjected: 1"),
        ("X-Long", &"v".repeat(1025)),
        ("X-Num", "5"),
    ];
    let mut hs = serde_json::Map::new();
    for (k, v) in headers {
        hs.insert(k.to_string(), json!(v));
    }
    hs.insert("X-Num".into(), json!(5));
    hs.insert("X-Ok".into(), json!("1"));
    let body = json!({
        "url": "https://example.com/sub",
        "method": "post",
        "socks": " 127.17.1.3:808 ",
        "encoding": "base64",
        "headers": hs,
        "maxRedirects": 99,
        "timeoutMs": 999999,
        "connectTimeoutMs": 1,
        "maxBytes": 999999999,
        "failOnError": false,
        "allowInsecureTls": true,
        "body": "hello",
        "schemes": "file",
        "blockLocal": false,
        "path": "/etc/passwd",
    })
    .to_string();
    let resp = env.api.handle(&req(&env, "POST", "/api/http", &body));
    assert_eq!(resp.status, 200);
    let sent = env.engine.take_last_http().unwrap();
    assert_eq!(
        sent,
        "{\"url\":\"https://example.com/sub\",\"method\":\"POST\",\"schemes\":\"http,https\",\"blockLocal\":true,\"encoding\":\"base64\",\"socks\":\"127.17.1.3:808\",\"body\":\"hello\",\"headers\":{\"User-Agent\":\"clash\",\"X-Ok\":\"1\"},\"maxRedirects\":5,\"timeoutMs\":60000,\"connectTimeoutMs\":1000,\"maxBytes\":16777216,\"failOnError\":false,\"allowInsecureTls\":true}"
    );
    assert!(!sent.contains("evil") && !sent.contains("Injected") && !sent.contains("passwd"));
    assert!(!sent.contains("file"));

    // only boolean true enables allowInsecureTls; only boolean false disables failOnError
    env.api.handle(&req(
        &env,
        "POST",
        "/api/http",
        "{\"url\":\"https://a.b\",\"allowInsecureTls\":\"true\",\"failOnError\":0,\"encoding\":\"base64x\",\"method\":\"head\"}",
    ));
    let sent = env.engine.take_last_http().unwrap();
    assert!(sent.contains("\"method\":\"HEAD\""));
    assert!(sent.contains("\"encoding\":\"text\""));
    assert!(sent.contains("\"failOnError\":true"));
    assert!(sent.contains("\"allowInsecureTls\":false"));

    // at most 16 headers are kept (and the loop stops at the 16th valid one)
    let mut h16 = serde_json::Map::new();
    for i in 0..20 {
        h16.insert(format!("X-{i}"), json!("v"));
    }
    let body = json!({"url": "https://a.b", "headers": h16}).to_string();
    env.api.handle(&req(&env, "POST", "/api/http", &body));
    let sent = env.engine.take_last_http().unwrap();
    assert_eq!(sent.matches("\"X-").count(), 16);
    assert!(sent.contains("\"X-15\":\"v\"") && !sent.contains("\"X-16\""));

    // POST body limit (UTF-16 length > 256 KiB) -> 400 before calling the engine
    let big = json!({"url": "https://a.b", "method": "POST", "body": "x".repeat(256 * 1024 + 1)})
        .to_string();
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/http", &big)),
        400,
        "request body too large",
    );

    // validation table
    for (body, msg) in [
        (r#"{"url":""}"#, "bad URL"),
        (r#"{}"#, "bad URL"),
        (&format!("{{\"url\":\"{}\"}}", "h".repeat(4097)), "bad URL"),
        (r#"{"url":"https://a.b","method":"DELETE"}"#, "bad method"),
        (
            r#"{"url":"https://a.b","socks":"127.0.0.1:9050"}"#,
            "SOCKS address not allowed",
        ),
        (
            r#"{"url":"https://a.b","socks":"10.0.0.1:1080"}"#,
            "SOCKS address not allowed",
        ),
        (
            r#"{"url":"https://a.b","socks":"127.17.1.11:21001"}"#,
            "SOCKS address not allowed",
        ),
        (
            r#"{"url":"https://a.b","method":"POST","body":5,"socks":"1.2.3.4:1"}"#,
            "SOCKS address not allowed",
        ),
    ] {
        assert_err(
            &env.api.handle(&req(&env, "POST", "/api/http", body)),
            400,
            msg,
        );
    }
    // probe SOCKS addresses are allowed while the probe runs
    env.engine
        .set(|s| s.probe_socks = vec!["127.17.1.10:21000".into()]);
    let resp = env.api.handle(&req(
        &env,
        "POST",
        "/api/http",
        "{\"url\":\"https://icanhazip.com\",\"socks\":\"127.17.1.10:21000\"}",
    ));
    assert_eq!(resp.status, 200);
    assert!(env
        .engine
        .take_last_http()
        .unwrap()
        .contains("\"socks\":\"127.17.1.10:21000\""));

    // engine failure shape
    env.engine
        .set(|s| s.http_result = EngineResult::new(1, "", "{\"ok\":false,\"error\":\"timeout\"}"));
    let resp = env
        .api
        .handle(&req(&env, "POST", "/api/http", "{\"url\":\"https://a.b\"}"));
    assert_eq!(
        resp.text(),
        "{\"ok\":false,\"code\":1,\"body\":\"\",\"meta\":\"{\\\"ok\\\":false,\\\"error\\\":\\\"timeout\\\"}\"}"
    );
    assert_eq!(
        env.api.handle(&req(&env, "GET", "/api/http", "")).status,
        404
    );
}

#[test]
fn ssrf_and_scheme_policy_helpers_match_http_bridge() {
    // The options /api/http hands to the device client always force http(s)
    // only and blockLocal; the pure checker enforces them on the URL and
    // every redirect hop.
    let schemes = parse_schemes("http,https");
    let no_dns = |_: &str| Vec::new();
    let fake = |h: &str| -> Vec<std::net::IpAddr> {
        match h {
            "localhost" | "local.test" => vec!["127.0.0.1".parse().unwrap()],
            "metadata.test" => vec!["169.254.169.254".parse().unwrap()],
            "v6.test" => vec!["fe80::1".parse().unwrap()],
            _ => vec!["93.184.216.34".parse().unwrap()],
        }
    };
    let base = Url::parse("https://public.test/sub/page").unwrap();
    for good in [
        "http://public.test/a",
        "https://93.184.216.34/x",
        "http://10.0.0.1/private/allowed-by-java",
    ] {
        assert!(
            check_http_url(None, good, &schemes, true, false, &fake).is_ok(),
            "{good}"
        );
    }
    for (bad, msg) in [
        ("file:///etc/passwd", "scheme not allowed: file"),
        ("ftp://public.test/", "scheme not allowed: ftp"),
        ("http://localhost/", "local address not allowed"),
        ("http://127.0.0.1:8080/", "local address not allowed"),
        ("http://[::1]/", "local address not allowed"),
        ("http://0.0.0.0/", "local address not allowed"),
        ("http://local.test/", "local address not allowed"),
        ("http://metadata.test/latest", "local address not allowed"),
        ("http://v6.test/", "local address not allowed"),
        ("http://224.0.0.1/", "local address not allowed"),
        (
            "https://user:pw@public.test/",
            "credentials in the URL are not allowed",
        ),
        ("not a url", "invalid URL"),
    ] {
        assert_eq!(
            check_http_url(None, bad, &schemes, true, false, &fake).unwrap_err(),
            msg,
            "{bad}"
        );
    }
    // redirects: relative ok, to local/file refused, absolute public ok
    let u = check_http_url(Some(&base), "/next", &schemes, true, false, &fake).unwrap();
    assert_eq!(u.as_str(), "https://public.test/next");
    assert_eq!(
        check_http_url(
            Some(&base),
            "http://127.0.0.1/x",
            &schemes,
            true,
            false,
            &fake
        )
        .unwrap_err(),
        "local address not allowed"
    );
    assert_eq!(
        check_http_url(
            Some(&base),
            "file:///etc/passwd",
            &schemes,
            true,
            false,
            &fake
        )
        .unwrap_err(),
        "scheme not allowed: file"
    );
    // unresolved host: nothing to check here, the request itself reports it
    assert!(check_http_url(
        None,
        "https://unknown.test/",
        &schemes,
        true,
        false,
        &no_dns
    )
    .is_ok());
}

#[test]
fn http_options_feed_the_ssrf_validator() {
    use mv2r_android::remote_net::validate_http_options;
    let env = root_env();
    let sent = |body: &str| {
        let resp = env.api.handle(&req(&env, "POST", "/api/http", body));
        assert_eq!(resp.status, 200, "{}", resp.text());
        env.engine.take_last_http().unwrap()
    };
    let public = |_: &str| vec!["93.184.216.34".parse().unwrap()];
    let noisy = |h: &str| {
        if h == "local.test" {
            vec!["127.0.0.1".parse().unwrap()]
        } else {
            vec![]
        }
    };
    let plan = validate_http_options(
        &sent(r#"{"url":"https://public.test/sub","headers":{"User-Agent":"x"}}"#),
        &public,
    )
    .unwrap();
    assert_eq!(plan.url.as_str(), "https://public.test/sub");
    assert!(plan.block_local && !plan.via_proxy);
    assert_eq!(plan.schemes, vec!["http", "https"]);
    assert_eq!(
        plan.headers,
        vec![("User-Agent".to_string(), "x".to_string())]
    );
    // RemoteApi itself (like Java) only reduces options; scheme and local
    // address checks are enforced by the device client with these flags.
    let file_opts = sent(r#"{"url":"file:///etc/passwd"}"#);
    assert!(file_opts.contains("\"schemes\":\"http,https\""));
    assert!(file_opts.contains("\"blockLocal\":true"));
    assert_eq!(
        validate_http_options(&file_opts, &public).unwrap_err(),
        "scheme not allowed: file"
    );
    let local_opts = sent(r#"{"url":"http://127.0.0.1:8080/secret"}"#);
    assert_eq!(
        validate_http_options(&local_opts, &public).unwrap_err(),
        "local address not allowed"
    );
    let host_opts = sent(r#"{"url":"http://localhost/"}"#);
    assert_eq!(
        validate_http_options(&host_opts, &public).unwrap_err(),
        "local address not allowed"
    );
    // own SOCKS option is kept and marked as proxied; the proxy resolves domains
    let proxied = sent(r#"{"url":"http://local.test/","socks":"127.17.1.3:808"}"#);
    let plan = validate_http_options(&proxied, &noisy).unwrap();
    assert!(plan.via_proxy);
    assert_eq!(plan.socks.as_deref(), Some("127.17.1.3:808"));
    // and the direct request to that local domain is refused
    let direct = sent(r#"{"url":"http://local.test/"}"#);
    assert_eq!(
        validate_http_options(&direct, &noisy).unwrap_err(),
        "local address not allowed"
    );
}

#[test]
fn probe_routes_validation_and_engine_calls() {
    let env = root_env();
    let obs_cfg = "{\"inbounds\":[],\"api\":{\"tag\":\"api\",\"listen\":\"127.17.1.10:21000\",\"services\":[\"ObservatoryService\"]},\"observatory\":{\"subjectSelector\":[\"proxy\"],\"probeUrl\":\"https://www.gstatic.com/generate_204\"},\"log\":{\"access\":\"/data/evil\"},\"outbounds\":[]}";
    let b64cfg = b64(obs_cfg);

    // obs ok: engine result code 0 forces err "" even if engine sent text
    env.engine.set(|s| {
        s.probe_obs_code = 0;
        s.probe_obs_result = EngineResult::new(0, "proxy\t1\t123\n", "ignored");
    });
    let body = format!("{{\"slot\":0,\"config\":\"{b64cfg}\"}}");
    let resp = env.api.handle(&req(&env, "POST", "/api/probe/obs", &body));
    assert_eq!(
        resp.text(),
        "{\"ok\":true,\"code\":0,\"out\":\"proxy\\t1\\t123\\n\",\"err\":\"\"}"
    );
    let recorded = env.engine.take_last_probe_cfg().unwrap();
    assert!(recorded.contains("\"loglevel\":\"none\""));
    assert!(!recorded.contains("evil"));
    assert!(recorded.contains("\"api\":{\"tag\":\"api\",\"listen\":\"127.17.1.10:21000\""));
    // root mode keeps sockopt.mark; default waitMs 12000
    assert_eq!(
        env.engine.state.lock().unwrap().last_probe,
        Some((0, recorded.clone(), Some(12000)))
    );
    // obs failure: error text kept; waitMs clamped to 1000..20000
    env.engine.set(|s| {
        s.probe_obs_code = 2;
        s.probe_obs_result = EngineResult::new(2, "partial", "probe failed");
        s.probe_obs_err = "probe failed".into();
    });
    let body = format!("{{\"slot\":0,\"config\":\"{b64cfg}\",\"waitMs\":999999}}");
    let resp = env.api.handle(&req(&env, "POST", "/api/probe/obs", &body));
    assert_eq!(
        resp.text(),
        "{\"ok\":false,\"code\":2,\"out\":\"partial\",\"err\":\"probe failed\"}"
    );
    assert_eq!(
        env.engine
            .state
            .lock()
            .unwrap()
            .last_probe
            .as_ref()
            .unwrap()
            .2,
        Some(20000)
    );
    let body = format!("{{\"slot\":0,\"config\":\"{b64cfg}\",\"waitMs\":1}}");
    env.api.handle(&req(&env, "POST", "/api/probe/obs", &body));
    assert_eq!(
        env.engine
            .state
            .lock()
            .unwrap()
            .last_probe
            .as_ref()
            .unwrap()
            .2,
        Some(1000)
    );

    // validation errors for obs
    let bad_obs = [
        obs_cfg.replace("127.17.1.10:21000", "0.0.0.0:21000"),
        obs_cfg.replace("\"ObservatoryService\"", "\"HandlerService\""),
        obs_cfg.replace(
            "\"inbounds\":[]",
            "\"inbounds\":[{\"protocol\":\"socks\",\"listen\":\"0.0.0.0\",\"port\":1080}]",
        ),
        obs_cfg.replace(
            "\"services\":[\"ObservatoryService\"]",
            "\"services\":[\"ObservatoryService\",\"StatsService\"]",
        ),
        "{\"inbounds\":[]}".to_string(),
    ];
    for bad in &bad_obs {
        let body = format!("{{\"slot\":0,\"config\":\"{}\"}}", b64(bad));
        assert_eq!(
            env.api
                .handle(&req(&env, "POST", "/api/probe/obs", &body))
                .status,
            400,
            "{bad}"
        );
    }
    // exact messages for the config errors
    let body = json!({"slot": 0, "config": b64("not json")}).to_string();
    let resp = env.api.handle(&req(&env, "POST", "/api/probe/obs", &body));
    assert_eq!(resp.status, 400);
    assert!(resp
        .text()
        .starts_with("{\"ok\":false,\"error\":\"bad JSON: "));
    let body = json!({"slot": 0, "config": b64("[1,2]")}).to_string();
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/probe/obs", &body)),
        400,
        "bad JSON: JSON object expected",
    );
    assert_err(
        &env.api.handle(&req(
            &env,
            "POST",
            "/api/probe/obs",
            &format!("{{\"slot\":0,\"config\":\"{}\"}}", b64("{\"inbounds\":[]}")),
        )),
        400,
        "probe config needs the observatory API",
    );
    let body = format!("{{\"slot\":99,\"config\":\"{b64cfg}\"}}");
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/probe/obs", &body)),
        400,
        "bad slot",
    );
    let body = format!("{{\"slot\":16,\"config\":\"{b64cfg}\"}}");
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/probe/obs", &body)),
        400,
        "bad slot",
    );
    let body = format!("{{\"slot\":1,\"config\":\"{b64cfg}\"}}");
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/probe/obs", &body)),
        400,
        "probe API must be the observatory on its own address",
    );
    assert_err(
        &env.api.handle(&req(
            &env,
            "POST",
            "/api/probe/obs",
            "{\"slot\":0,\"config\":\"***\"}",
        )),
        400,
        "bad config",
    );
    assert_err(
        &env.api
            .handle(&req(&env, "POST", "/api/probe/obs", "{\"slot\":0}")),
        400,
        "bad config",
    );

    // start: SOCKS config, foreign api dropped
    let sock_cfg = "{\"inbounds\":[{\"tag\":\"socks-test-in\",\"port\":21000,\"listen\":\"127.17.1.10\",\"protocol\":\"socks\",\"settings\":{\"auth\":\"noauth\",\"udp\":true}}],\"api\":{\"tag\":\"api\",\"listen\":\"0.0.0.0:9999\",\"services\":[\"HandlerService\"]},\"outbounds\":[]}";
    let body = format!("{{\"slot\":0,\"config\":\"{}\"}}", b64(sock_cfg));
    let resp = env
        .api
        .handle(&req(&env, "POST", "/api/probe/start", &body));
    assert_eq!(
        resp.text(),
        "{\"ok\":true,\"handle\":\"0123456789abcdef\",\"addr\":\"127.17.1.10:21000\"}"
    );
    let recorded = env.engine.take_last_probe_cfg().unwrap();
    assert!(
        !recorded.contains("9999")
            && !recorded.contains("HandlerService")
            && !recorded.contains("\"api\"")
    );
    // start failure: engine code != 0 -> default or engine error text
    env.engine
        .set(|s| s.probe_start_result = EngineResult::new(1, "", ""));
    let resp = env
        .api
        .handle(&req(&env, "POST", "/api/probe/start", &body));
    assert_eq!(
        resp.text(),
        "{\"ok\":false,\"error\":\"cannot start the probe\"}"
    );
    env.engine
        .set(|s| s.probe_start_result = EngineResult::new(1, "", "xray not found"));
    let resp = env
        .api
        .handle(&req(&env, "POST", "/api/probe/start", &body));
    assert_eq!(resp.text(), "{\"ok\":false,\"error\":\"xray not found\"}");
    env.engine
        .set(|s| s.probe_start_result = EngineResult::new(0, "0123456789abcdef", ""));
    // non-root: marks are stripped
    let nr = nonroot_env();
    let with_mark = "{\"inbounds\":[{\"tag\":\"socks-test-in\",\"port\":21000,\"listen\":\"127.17.1.10\",\"protocol\":\"socks\"}],\"outbounds\":[{\"tag\":\"proxy\",\"streamSettings\":{\"sockopt\":{\"mark\":255,\"tcpFastOpen\":true}}}]}";
    let body = format!("{{\"slot\":0,\"config\":\"{}\"}}", b64(with_mark));
    assert_eq!(
        nr.api
            .handle(&req(&nr, "POST", "/api/probe/start", &body))
            .status,
        200
    );
    let nr_cfg = nr.engine.take_last_probe_cfg().unwrap();
    assert!(!nr_cfg.contains("\"mark\"") && nr_cfg.contains("tcpFastOpen"));
    let body = format!("{{\"slot\":0,\"config\":\"{}\"}}", b64(with_mark));
    env.api
        .handle(&req(&env, "POST", "/api/probe/start", &body));
    assert!(env
        .engine
        .take_last_probe_cfg()
        .unwrap()
        .contains("\"mark\":255"));

    // start validation
    let sock_cfg = "{\"inbounds\":[{\"tag\":\"socks-test-in\",\"port\":21000,\"listen\":\"127.17.1.10\",\"protocol\":\"socks\",\"settings\":{\"auth\":\"noauth\",\"udp\":true}}],\"api\":{\"tag\":\"api\",\"listen\":\"0.0.0.0:9999\",\"services\":[\"HandlerService\"]},\"outbounds\":[]}";
    let body = format!(
        "{{\"slot\":0,\"config\":\"{}\"}}",
        b64(&sock_cfg.replace("127.17.1.10\"", "0.0.0.0\""))
    );
    assert_err(
        &env.api
            .handle(&req(&env, "POST", "/api/probe/start", &body)),
        400,
        "probe inbound must be SOCKS on its own address",
    );
    let two = sock_cfg.replace(
        "\"inbounds\":[",
        "\"inbounds\":[{\"protocol\":\"http\",\"port\":8080,\"listen\":\"0.0.0.0\"},",
    );
    let body = format!("{{\"slot\":0,\"config\":\"{}\"}}", b64(&two));
    assert_err(
        &env.api
            .handle(&req(&env, "POST", "/api/probe/start", &body)),
        400,
        "probe config needs exactly one inbound",
    );

    // stop
    env.engine.set(|s| s.probe_stopped.clear());
    let resp = env.api.handle(&req(
        &env,
        "POST",
        "/api/probe/stop",
        "{\"handle\":\"0123456789abcdef\"}",
    ));
    assert_eq!(resp.text(), "{\"ok\":true}");
    assert_eq!(
        env.engine.state.lock().unwrap().probe_stopped,
        vec!["0123456789abcdef"]
    );
    for bad in [
        "../../x",
        "ABCDEF0123456789",
        "0123456789abcde",
        "0123456789abcdef0",
        "",
    ] {
        let body = json!({"handle": bad}).to_string();
        assert_err(
            &env.api.handle(&req(&env, "POST", "/api/probe/stop", &body)),
            400,
            "bad handle",
        );
    }
    // unknown what / methods: body is parsed first
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/probe/other", "{}")),
        404,
        "unknown endpoint",
    );
    assert_eq!(
        env.api
            .handle(&req(&env, "POST", "/api/probe/other", "not json"))
            .status,
        400
    );
    assert_err(
        &env.api.handle(&req(&env, "GET", "/api/probe/start", "")),
        404,
        "unknown endpoint",
    );
    // direct helper check for strip marks false keeps order and replaces log
    let out = check_probe_config(&b64(sock_cfg), 0, false, false).unwrap();
    assert!(out.contains("\"log\":{\"loglevel\":\"none\"}"));
}

#[test]
fn geo_databases_chunk_install_rename_delete_and_list() {
    let env = root_env();
    let geo = env.datadir.join("location_assets");
    // empty list (dir missing)
    let resp = env.api.handle(&req(&env, "GET", "/api/geo", ""));
    assert_eq!(resp.text(), "{\"ok\":true,\"text\":\"\"}");

    let mut g1 = vec![40u8; 40];
    g1[0] = 0x0a;
    for b in g1.iter_mut().skip(1) {
        *b = 5;
    }
    // base64 of raw bytes helper
    fn b64_bytes(d: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(d)
    }
    let d1 = b64_bytes(&g1[..25]);
    let d2 = b64_bytes(&g1[25..]);

    let body = format!("{{\"name\":\"my.dat\",\"offset\":0,\"data\":\"{d1}\",\"last\":false}}");
    let resp = env.api.handle(&req(&env, "POST", "/api/geo/chunk", &body));
    assert_eq!(resp.text(), "{\"ok\":true,\"size\":25}");
    // out of order -> 409
    let body = format!("{{\"name\":\"my.dat\",\"offset\":7,\"data\":\"{d2}\",\"last\":true}}");
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/geo/chunk", &body)),
        409,
        "upload out of order",
    );
    // wrong offset that doesn't match the size -> 409
    let body = format!("{{\"name\":\"my.dat\",\"offset\":24,\"data\":\"{d2}\",\"last\":true}}");
    assert_eq!(
        env.api
            .handle(&req(&env, "POST", "/api/geo/chunk", &body))
            .status,
        409
    );
    // finishing chunk installs the file
    let body = format!("{{\"name\":\"my.dat\",\"offset\":25,\"data\":\"{d2}\",\"last\":true}}");
    let resp = env.api.handle(&req(&env, "POST", "/api/geo/chunk", &body));
    assert_eq!(resp.text(), "{\"ok\":true,\"result\":\"OK\"}");
    assert_eq!(fs::read(geo.join("my.dat")).unwrap(), g1);
    assert!(!geo.join("my.dat.new").exists());
    assert!(!env.engine.state.lock().unwrap().geo_finalized.is_empty());
    // list shows it, not bundled: name|size|mtime|0
    let resp = env.api.handle(&req(&env, "GET", "/api/geo", ""));
    let v = json_of(&resp);
    let text = v["text"].as_str().unwrap();
    assert!(text.starts_with("my.dat|40|"), "{text:?}");
    assert!(text.ends_with("|0\n"), "{text:?}");

    // wrong format / too small / bad names / bad offset / bad data
    let body = format!(
        "{{\"name\":\"bad.dat\",\"offset\":0,\"data\":\"{}\",\"last\":true}}",
        b64_bytes(&[0u8; 40])
    );
    let resp = env.api.handle(&req(&env, "POST", "/api/geo/chunk", &body));
    assert_eq!(resp.text(), "{\"ok\":false,\"result\":\"FAIL_FORMAT\"}");
    assert!(!geo.join("bad.dat").exists());
    let body = format!(
        "{{\"name\":\"tiny.dat\",\"offset\":0,\"data\":\"{}\",\"last\":true}}",
        b64_bytes(&[0x0a, 1, 2])
    );
    let resp = env.api.handle(&req(&env, "POST", "/api/geo/chunk", &body));
    assert_eq!(resp.text(), "{\"ok\":false,\"result\":\"FAIL_SIZE\"}");
    for bn in [
        "../x.dat", "a/b.dat", "x.txt", ".dat", "a b.dat", "", "x.DAT",
    ] {
        let body = format!("{{\"name\":\"{bn}\",\"offset\":0,\"data\":\"AA==\",\"last\":true}}");
        assert_err(
            &env.api.handle(&req(&env, "POST", "/api/geo/chunk", &body)),
            400,
            "bad name",
        );
    }
    let body = "{\"name\":\"my.dat\",\"data\":\"AA==\"}".to_string();
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/geo/chunk", &body)),
        400,
        "bad offset",
    );
    let body = "{\"name\":\"x.dat\",\"offset\":-5,\"data\":\"AA==\"}".to_string();
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/geo/chunk", &body)),
        400,
        "bad offset",
    );
    let body = "{\"name\":\"x.dat\",\"offset\":0,\"data\":\"***\"}".to_string();
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/geo/chunk", &body)),
        400,
        "bad data",
    );
    // chunk too large: 4 MiB + 1 raw -> base64
    let big = b64_bytes(&vec![0u8; (4 << 20) + 1]);
    let body = format!("{{\"name\":\"big.dat\",\"offset\":0,\"data\":\"{big}\",\"last\":true}}");
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/geo/chunk", &body)),
        413,
        "chunk too large",
    );
    // offset + len > 256 MiB -> 413 file too large (checked before the temp file)
    let small = b64_bytes(&[1u8]);
    let body = format!(
        "{{\"name\":\"big2.dat\",\"offset\":{},\"data\":\"{small}\",\"last\":false}}",
        256i64 << 20
    );
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/geo/chunk", &body)),
        413,
        "file too large",
    );
    // offset above the max is clamped down to the max, so a 1-byte chunk still overflows
    let body = format!(
        "{{\"name\":\"big2.dat\",\"offset\":{},\"data\":\"{small}\",\"last\":false}}",
        999i64 << 20
    );
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/geo/chunk", &body)),
        413,
        "file too large",
    );

    // rename
    let resp = env.api.handle(&req(
        &env,
        "POST",
        "/api/geo/rename",
        "{\"from\":\"my.dat\",\"to\":\"your.dat\"}",
    ));
    assert_eq!(resp.text(), "{\"ok\":true,\"result\":\"OK\"}");
    assert!(geo.join("your.dat").is_file() && !geo.join("my.dat").exists());
    // rename onto existing -> EXISTS
    fs::write(geo.join("other.dat"), &g1).unwrap();
    let resp = env.api.handle(&req(
        &env,
        "POST",
        "/api/geo/rename",
        "{\"from\":\"your.dat\",\"to\":\"other.dat\"}",
    ));
    assert_eq!(resp.text(), "{\"ok\":false,\"result\":\"EXISTS\"}");
    assert!(geo.join("your.dat").is_file());
    // rename to the same name is OK even if the file does not exist
    let resp = env.api.handle(&req(
        &env,
        "POST",
        "/api/geo/rename",
        "{\"from\":\"missing.dat\",\"to\":\"missing.dat\"}",
    ));
    assert_eq!(resp.text(), "{\"ok\":true,\"result\":\"OK\"}");
    // rename missing source -> FAIL
    let resp = env.api.handle(&req(
        &env,
        "POST",
        "/api/geo/rename",
        "{\"from\":\"missing.dat\",\"to\":\"new.dat\"}",
    ));
    assert_eq!(resp.text(), "{\"ok\":false,\"result\":\"FAIL\"}");
    // bad names
    for body in [
        "{\"from\":\"your.dat\",\"to\":\"../evil.dat\"}",
        "{\"from\":\"../your.dat\",\"to\":\"x.dat\"}",
        "{\"from\":\"your.dat\"}",
        "{\"to\":\"x.dat\"}",
    ] {
        assert_err(
            &env.api.handle(&req(&env, "POST", "/api/geo/rename", body)),
            400,
            "bad name",
        );
    }
    // delete
    let resp = env.api.handle(&req(
        &env,
        "POST",
        "/api/geo/delete",
        "{\"name\":\"other.dat\"}",
    ));
    assert_eq!(resp.text(), "{\"ok\":true}");
    assert!(!geo.join("other.dat").exists());
    // delete geoip.dat puts the bundled copy back
    fs::write(geo.join("geoip.dat"), &g1).unwrap();
    let resp = env.api.handle(&req(
        &env,
        "POST",
        "/api/geo/delete",
        "{\"name\":\"geoip.dat\"}",
    ));
    assert_eq!(resp.text(), "{\"ok\":true}");
    let bundled = fs::read(env.moddir.join("bin").join("geoip.dat")).unwrap();
    assert_eq!(fs::read(geo.join("geoip.dat")).unwrap(), bundled);
    let resp = env.api.handle(&req(&env, "GET", "/api/geo", ""));
    let text = json_of(&resp)["text"].as_str().unwrap().to_string();
    assert!(text.contains(&format!("geoip.dat|{}|", bundled.len())));
    assert!(text.contains("|1\n"), "{text:?}");
    // delete geosite.dat without bundled copy -> removed, not recreated
    fs::write(geo.join("geosite.dat"), &g1).unwrap();
    let resp = env.api.handle(&req(
        &env,
        "POST",
        "/api/geo/delete",
        "{\"name\":\"geosite.dat\"}",
    ));
    assert_eq!(resp.status, 200);
    assert!(!geo.join("geosite.dat").exists());
    // non-.dat files / directories / bad names are ignored in the listing
    fs::write(geo.join("notes.txt"), "x").unwrap();
    fs::create_dir(geo.join("dir.dat")).unwrap();
    let body = "{\"name\":\"../x.dat\"}";
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/geo/delete", body)),
        400,
        "bad name",
    );
    let resp = env.api.handle(&req(&env, "GET", "/api/geo", ""));
    let v = json_of(&resp);
    let text = v["text"].as_str().unwrap();
    assert!(!text.contains("notes.txt") && !text.contains("dir.dat"));
    // list ordering is sorted by file name
    let names: Vec<&str> = text.lines().map(|l| l.split('|').next().unwrap()).collect();
    let sorted = {
        let mut s = names.clone();
        s.sort();
        s
    };
    assert_eq!(names, sorted);
    // delete when the geo dir does not exist (name valid): reseed still creates it for geoip
    let nr = nonroot_env();
    let resp = nr.api.handle(&req(
        &nr,
        "POST",
        "/api/geo/delete",
        "{\"name\":\"other.dat\"}",
    ));
    assert_eq!(resp.text(), "{\"ok\":true}");
    // rename when the geo dir does not exist -> FAIL
    let resp = nr.api.handle(&req(
        &nr,
        "POST",
        "/api/geo/rename",
        "{\"from\":\"a.dat\",\"to\":\"b.dat\"}",
    ));
    assert_eq!(resp.text(), "{\"ok\":false,\"result\":\"FAIL\"}");
    // unknown geo sub-paths & methods
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/geo/nope", "{}")),
        404,
        "unknown endpoint",
    );
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/geo/", "{}")),
        404,
        "unknown endpoint",
    );
    assert_err(
        &env.api.handle(&req(&env, "GET", "/api/geo/delete", "")),
        404,
        "unknown endpoint",
    );
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/geo", "")),
        404,
        "unknown endpoint",
    );
    // bad JSON on a geo action is reported as bad JSON
    assert_eq!(
        env.api
            .handle(&req(&env, "POST", "/api/geo/delete", "{bad"))
            .status,
        400
    );
}

#[test]
fn geo_download_and_install_flows() {
    let env = root_env();
    let dl = env.datadir.join("dl");
    // old leftovers (> 1h by the API clock) are removed, recent ones kept
    fs::create_dir_all(&dl).unwrap();
    let old = dl.join("dl_0000000000000000.part");
    let recent = dl.join("dl_0000000000000001.part");
    fs::write(&old, "old").unwrap();
    fs::write(&recent, "recent").unwrap();
    let base_time =
        std::time::UNIX_EPOCH + std::time::Duration::from_millis((now_ms() - 7_200_000) as u64);
    fs::File::options()
        .write(true)
        .open(&old)
        .unwrap()
        .set_modified(base_time)
        .unwrap();
    let response = env.api.handle(&req(
        &env,
        "POST",
        "/api/geo/download",
        "{\"url\":\"https://example.com/geosite-x.dat\",\"maxRedirects\":99}",
    ));
    assert_eq!(response.status, 200, "{}", response.text());
    let v = json_of(&response);
    assert_eq!(v["ok"], true);
    assert_eq!(v["code"], 0);
    assert_eq!(v["meta"], "{\"ok\":true}");
    let path = PathBuf::from(v["path"].as_str().unwrap());
    assert!(path.is_file(), "{path:?}");
    assert_eq!(path.parent().unwrap(), dl.as_path());
    let fname = path.file_name().unwrap().to_string_lossy().into_owned();
    assert!(fname.starts_with("dl_") && fname.ends_with(".part"));
    assert_eq!(fname.len(), "dl_".len() + 16 + ".part".len());
    assert!(!old.exists());
    assert!(recent.is_file());
    assert_eq!(
        env.engine.take_last_download().unwrap(),
        "{\"url\":\"https://example.com/geosite-x.dat\",\"schemes\":\"http,https\",\"blockLocal\":true,\"maxRedirects\":5,\"connectTimeoutMs\":15000,\"timeoutMs\":600000,\"maxBytes\":268435456}"
    );

    // bad URLs / clamps
    for bad in [
        "file:///etc/passwd",
        "https://a.b/x'y.dat",
        "https://a.b/x y.dat",
        "https://a.b/x$y",
        "https://a.b/x`y",
        "https://a.b/x\\y",
        "https://a.b/x\ny",
        "ftp://a.b/x.dat",
        "",
    ] {
        let body = json!({"url": bad}).to_string();
        assert_err(
            &env.api
                .handle(&req(&env, "POST", "/api/geo/download", &body)),
            400,
            "bad URL",
        );
    }
    let body = json!({"url": format!("https://a.b/{}", "x".repeat(4100))}).to_string();
    assert_err(
        &env.api
            .handle(&req(&env, "POST", "/api/geo/download", &body)),
        400,
        "bad URL",
    );
    env.api.handle(&req(
        &env,
        "POST",
        "/api/geo/download",
        "{\"url\":\"https://a.b/x.dat\",\"maxRedirects\":-3}",
    ));
    assert!(env
        .engine
        .take_last_download()
        .unwrap()
        .contains("\"maxRedirects\":0"));
    env.api.handle(&req(
        &env,
        "POST",
        "/api/geo/download",
        "{\"url\":\"https://a.b/x.dat\",\"maxRedirects\":2}",
    ));
    assert!(env
        .engine
        .take_last_download()
        .unwrap()
        .contains("\"maxRedirects\":2"));
    // engine download failure -> ok false, empty path, meta kept
    env.engine.set(|s| {
        s.download_result = EngineResult::new(1, "", "{\"ok\":false,\"error\":\"HTTP 404\"}");
    });
    let resp = env.api.handle(&req(
        &env,
        "POST",
        "/api/geo/download",
        "{\"url\":\"https://a.b/x.dat\"}",
    ));
    assert_eq!(
        resp.text(),
        "{\"ok\":false,\"code\":1,\"path\":\"\",\"meta\":\"{\\\"ok\\\":false,\\\"error\\\":\\\"HTTP 404\\\"}\"}"
    );
    env.engine
        .set(|s| s.download_result = EngineResult::new(0, "", "{\"ok\":true}"));

    // install the downloaded file
    let body = json!({"src": path.to_string_lossy(), "name": "geosite-x.dat"}).to_string();
    let resp = env
        .api
        .handle(&req(&env, "POST", "/api/geo/install", &body));
    assert_eq!(resp.text(), "{\"ok\":true,\"result\":\"OK\"}");
    assert!(env
        .datadir
        .join("location_assets")
        .join("geosite-x.dat")
        .is_file());
    assert!(!path.exists());

    // install outside the download folder / traversal / wrong name -> 400
    let geo = env.datadir.join("location_assets");
    fs::write(geo.join("keep.dat"), vec![0x0au8; 32]).unwrap();
    for src in [
        geo.join("keep.dat"),
        dl.join("..").join("location_assets").join("keep.dat"),
        dl.join("not_a_download.part"),
        dl.join("dl_zzzzzzzzzzzzzzzz.part"),
        PathBuf::from(""),
        PathBuf::from("relative.part"),
    ] {
        let body = json!({"src": src.to_string_lossy(), "name": "z.dat"}).to_string();
        assert_err(
            &env.api
                .handle(&req(&env, "POST", "/api/geo/install", &body)),
            400,
            "unknown download",
        );
    }
    assert!(geo.join("keep.dat").is_file());
    let body = json!({"src": "whatever", "name": "../evil.dat"}).to_string();
    assert_err(
        &env.api
            .handle(&req(&env, "POST", "/api/geo/install", &body)),
        400,
        "bad name",
    );
    // install before any download (dl dir absent) is still "unknown download"
    let nr = nonroot_env();
    let ghost = nr.datadir.join("dl").join("dl_00000000000000aa.part");
    let body = json!({"src": ghost.to_string_lossy(), "name": "a.dat"}).to_string();
    assert_err(
        &nr.api.handle(&req(&nr, "POST", "/api/geo/install", &body)),
        400,
        "unknown download",
    );
    // install of a download folder file named correctly: tiny / wrong format
    let tiny = dl.join("dl_00000000000000aa.part");
    fs::write(&tiny, [0x0au8, 1, 2]).unwrap();
    let body = json!({"src": tiny.to_string_lossy(), "name": "tiny.dat"}).to_string();
    let resp = env
        .api
        .handle(&req(&env, "POST", "/api/geo/install", &body));
    assert_eq!(resp.text(), "{\"ok\":false,\"result\":\"FAIL_SIZE\"}");
    assert!(!tiny.exists() && !geo.join("tiny.dat").exists());
    let badfmt = dl.join("dl_00000000000000bb.part");
    fs::write(&badfmt, vec![0u8; 40]).unwrap();
    let body = json!({"src": badfmt.to_string_lossy(), "name": "bad.dat"}).to_string();
    let resp = env
        .api
        .handle(&req(&env, "POST", "/api/geo/install", &body));
    assert_eq!(resp.text(), "{\"ok\":false,\"result\":\"FAIL_FORMAT\"}");
    assert!(!badfmt.exists() && !geo.join("bad.dat").exists());
    // missing src file with a valid-looking path -> unknown download
    let ghost = dl.join("dl_00000000000000cc.part");
    let body = json!({"src": ghost.to_string_lossy(), "name": "g.dat"}).to_string();
    assert_err(
        &env.api
            .handle(&req(&env, "POST", "/api/geo/install", &body)),
        400,
        "unknown download",
    );
    // solar: install a good file written directly into dl
    let good = dl.join("dl_00000000000000dd.part");
    let mut g = vec![0x0au8; 40];
    for (i, b) in g.iter_mut().enumerate().skip(1) {
        *b = (i as u8).wrapping_mul(3);
    }
    fs::write(&good, &g).unwrap();
    let body = json!({"src": good.to_string_lossy(), "name": "good.dat"}).to_string();
    let resp = env
        .api
        .handle(&req(&env, "POST", "/api/geo/install", &body));
    assert_eq!(resp.text(), "{\"ok\":true,\"result\":\"OK\"}");
    assert_eq!(fs::read(geo.join("good.dat")).unwrap(), g);
    assert!(!good.exists());
    assert!(!env
        .datadir
        .join("location_assets")
        .join("good.dat.new")
        .exists());
}

#[test]
fn apps_icon_and_cache() {
    let env = root_env();
    env.engine.set(|s| {
        s.apps_json = "[{\"packageName\":\"com.a.b\",\"appLabel\":\"Aa\",\"isSystem\":false,\"uid\":10001,\"versionName\":\"1\",\"versionCode\":1}]".into();
        s.icons.insert("com.a.b".into(), vec![0x89, b'P', b'N', b'G']);
        s.icons.insert("com.empty.icon".into(), Vec::new());
    });
    let resp = env.api.handle(&req(&env, "GET", "/api/apps", ""));
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.text(),
        "{\"apps\":[{\"packageName\":\"com.a.b\",\"appLabel\":\"Aa\",\"isSystem\":false,\"uid\":10001,\"versionName\":\"1\",\"versionCode\":1}],\"ok\":true}"
    );
    assert_eq!(env.engine.state.lock().unwrap().apps_calls, 1);
    // cached for 30 s
    let resp = env.api.handle(&req(&env, "GET", "/api/apps", ""));
    assert_eq!(resp.status, 200);
    assert_eq!(env.engine.state.lock().unwrap().apps_calls, 1);
    env.clock.fetch_add(30_001, Ordering::SeqCst);
    env.engine.set(|s| s.apps_calls = 0);
    env.api.handle(&req(&env, "GET", "/api/apps", ""));
    assert_eq!(env.engine.state.lock().unwrap().apps_calls, 1);
    // empty apps json -> []
    env.clock.fetch_add(31_000, Ordering::SeqCst);
    env.engine.set(|s| s.apps_json = String::new());
    let resp = env.api.handle(&req(&env, "GET", "/api/apps", ""));
    assert_eq!(resp.text(), "{\"apps\":[],\"ok\":true}");
    // invalid apps json -> 400 bad JSON
    env.clock.fetch_add(31_000, Ordering::SeqCst);
    env.engine.set(|s| s.apps_json = "not json".into());
    let resp = env.api.handle(&req(&env, "GET", "/api/apps", ""));
    assert_eq!(resp.status, 400);
    assert!(resp
        .text()
        .starts_with("{\"ok\":false,\"error\":\"bad JSON: "));
    // wrong method
    assert_err(
        &env.api.handle(&req(&env, "POST", "/api/apps", "")),
        404,
        "unknown endpoint",
    );

    // icons
    let resp = env
        .api
        .handle(&req(&env, "GET", "/api/app/icon/com.a.b", ""));
    assert_eq!(resp.status, 200);
    assert_eq!(resp.content_type, "image/png");
    assert_eq!(resp.body, vec![0x89, b'P', b'N', b'G']);
    assert_err(
        &env.api
            .handle(&req(&env, "GET", "/api/app/icon/com.no.such", "")),
        404,
        "no icon",
    );
    assert_err(
        &env.api
            .handle(&req(&env, "GET", "/api/app/icon/com.empty.icon", "")),
        404,
        "no icon",
    );
    for bad in [
        "nodots",
        "",
        "a..b",
        "a..b%2f..",
        "1abc.def",
        ".a.b",
        "a.b-c",
        "a.b c",
    ] {
        assert_err(
            &env.api
                .handle(&req(&env, "GET", &format!("/api/app/icon/{bad}"), "")),
            400,
            "bad package name",
        );
    }
    let long_pkg = format!("a.{}", "b".repeat(200));
    assert_err(
        &env.api
            .handle(&req(&env, "GET", &format!("/api/app/icon/{long_pkg}"), "")),
        400,
        "bad package name",
    );
    assert_err(
        &env.api
            .handle(&req(&env, "POST", "/api/app/icon/com.a.b", "")),
        404,
        "unknown endpoint",
    );
}

#[test]
fn unknown_routes_and_methods_return_404() {
    let env = root_env();
    let cases = [
        ("GET", "/api/"),
        ("GET", "/api/nope"),
        ("POST", "/api/session/extra"),
        ("POST", "/api/logout/"),
        ("POST", "/api/info"),
        ("DELETE", "/api/info"),
        ("GET", "/api/account"),
        ("GET", "/api/http"),
        ("GET", "/api/tcping"),
        ("GET", "/api/resolve"),
        ("POST", "/api/traffic/"),
        ("POST", "/api/net/addr"),
        ("DELETE", "/api/net/addr"),
        ("GET", "/api/geo/delete"),
        ("DELETE", "/api/geo"),
        ("POST", "/api/geo"),
        ("PUT", "/api/geo/chunk"),
        ("GET", "/api/probe/stop"),
        ("PUT", "/api/probe/start"),
        ("POST", "/api/probe/start/extra"),
        ("GET", "/api/proxy"),
        ("GET", "/api/files"),
        ("POST", "/api/files"),
        ("GET", "/api/app/icon"),
        ("PUT", "/api/apps"),
        ("DELETE", "/api/latency"),
        ("HEAD", "/api/info"),
    ];
    for (method, path) in cases {
        let body = if method == "GET" || method == "HEAD" {
            ""
        } else {
            "{}"
        };
        let resp = env.api.handle(&req(&env, method, path, body));
        assert_eq!(resp.status, 404, "{method} {path}: {}", resp.text());
        assert_eq!(
            resp.text(),
            "{\"ok\":false,\"error\":\"unknown endpoint\"}",
            "{method} {path}"
        );
    }
    // without a session every /api path is 401 (even unknown ones, except POST /api/login)
    for (method, path) in cases {
        let mut r = req(&env, method, path, "");
        r.session = None;
        let resp = env.api.handle(&r);
        assert_eq!(resp.status, 401, "{method} {path}");
        assert_eq!(resp.text(), "{\"ok\":false,\"error\":\"login required\"}");
    }
    // direct check of a few pure helpers
    assert!(RemoteApi::is_public("POST", "/api/login"));
    assert!(!RemoteApi::is_public("GET", "/api/login"));
    assert!(!RemoteApi::is_public("POST", "/api/login/"));
    let _ = remote_json::write(&json!({}));
}

#[test]
fn empty_and_malformed_bodies_on_json_endpoints_are_400() {
    let env = root_env();
    for (method, path) in [
        ("POST", "/api/tcping"),
        ("POST", "/api/resolve"),
        ("POST", "/api/http"),
        ("POST", "/api/traffic"),
        ("POST", "/api/account"),
        ("POST", "/api/probe/stop"),
        ("POST", "/api/probe/start"),
        ("POST", "/api/probe/obs"),
        ("POST", "/api/traffic"),
        ("POST", "/api/geo/chunk"),
    ] {
        let resp = env.api.handle(&req(&env, method, path, ""));
        assert_eq!(resp.status, 400, "{path}: {}", resp.text());
        assert!(
            resp.text()
                .starts_with("{\"ok\":false,\"error\":\"bad JSON: "),
            "{path}: {}",
            resp.text()
        );
    }
    // /api/files PUT parses JSON only for rw keys (read-only reports 403 first)
    assert_err(
        &env.api
            .handle(&req(&env, "PUT", "/api/files/iphunt", "not json")),
        403,
        "read-only file",
    );
    // geo list GET ignores body; geo delete parses it
    let resp = env.api.handle(&req(&env, "GET", "/api/geo", "not json"));
    assert_eq!(resp.status, 200);
    let resp = env
        .api
        .handle(&req(&env, "POST", "/api/geo/delete", "not json"));
    assert_eq!(resp.status, 400);
    // unknown geo action still parses the body first
    let resp = env
        .api
        .handle(&req(&env, "POST", "/api/geo/unknown", "not json"));
    assert_eq!(resp.status, 400);
    let resp = env.api.handle(&req(&env, "POST", "/api/geo/unknown", "{}"));
    assert_err(&resp, 404, "unknown endpoint");
    // a RemoteApi built by hand with default clock works
    let api = RemoteApi::new(
        env.engine.clone(),
        mv2r_android::remote_auth::RemoteAuth::new(),
        env.api.config(),
        env.cfg_file.clone(),
    );
    api.set_config(env.api.config());
    assert!(api.now() > 0);
    assert_eq!(api.config().user, USER);
    let _ = Arc::new(());
}
