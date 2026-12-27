mod common;

use axum::body::Body;
use axum::extract::{Request as AxumRequest, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Router;
use common::*;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use mv2r_desktop::obs::{observatory, wait_observatory};
use mv2r_desktop::ring::Ring;
use mv2r_desktop::subupdate::{fetch_sub_with, sub_loop, sum_hex, update_subs_with};
use mv2r_desktop::util::b64_std_encode;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct LocalServer {
    addr: SocketAddr,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for LocalServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_router(router: Router) -> LocalServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    LocalServer { addr, handle }
}

fn meta_of(resp: &Resp) -> Value {
    let s = resp.json["meta"].as_str().expect("meta must be a string");
    serde_json::from_str(s).expect("meta must be JSON")
}

// ---------------------------------------------------------------------------
// /api/http fetch

type RecordedRequest = (String, String, HashMap<String, String>, Vec<u8>);

#[derive(Default)]
struct SocksState {
    records: Mutex<Vec<RecordedRequest>>,
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > (1 << 20) {
            return None;
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end - 4]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split_whitespace();
    let method = first.next()?.to_string();
    let target = first.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let cl: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[header_end..].to_vec();
    while body.len() < cl {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(cl);
    Some((method, target, headers, body))
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    headers: &[(&str, &str)],
    body: &[u8],
) {
    let reason = match status {
        200 => "OK",
        302 => "Found",
        404 => "Not Found",
        _ => "Status",
    };
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    let _ = stream.write_all(out.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.shutdown().await;
}

async fn handle_fake_socks(mut stream: TcpStream, state: Arc<SocksState>) {
    let mut head = [0u8; 2];
    if stream.read_exact(&mut head).await.is_err() || head[0] != 5 {
        return;
    }
    let nmethods = head[1] as usize;
    let mut methods = vec![0u8; nmethods];
    if stream.read_exact(&mut methods).await.is_err() {
        return;
    }
    if stream.write_all(&[5, 0]).await.is_err() {
        return;
    }
    let mut req = [0u8; 4];
    if stream.read_exact(&mut req).await.is_err() {
        return;
    }
    let atyp = req[3];
    let mut addr = Vec::new();
    match atyp {
        1 => {
            addr.resize(4, 0);
            if stream.read_exact(&mut addr).await.is_err() {
                return;
            }
        }
        3 => {
            let mut l = [0u8; 1];
            if stream.read_exact(&mut l).await.is_err() {
                return;
            }
            addr.resize(l[0] as usize, 0);
            if stream.read_exact(&mut addr).await.is_err() {
                return;
            }
        }
        4 => {
            addr.resize(16, 0);
            if stream.read_exact(&mut addr).await.is_err() {
                return;
            }
        }
        _ => return,
    }
    let mut port = [0u8; 2];
    if stream.read_exact(&mut port).await.is_err() {
        return;
    }
    if stream
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .is_err()
    {
        return;
    }
    let Some((method, target, headers, body)) = read_http_request(&mut stream).await else {
        return;
    };
    let path = target.split('?').next().unwrap_or(&target).to_string();
    state
        .records
        .lock()
        .unwrap()
        .push((method, path.clone(), headers, body));
    match path.as_str() {
        "/ok" => {
            write_http_response(
                &mut stream,
                200,
                &[
                    ("Content-Type", "text/plain"),
                    ("Subscription-Userinfo", "upload=1; download=2; total=3"),
                    ("X-Multi", "a"),
                ],
                b"hello body",
            )
            .await;
        }
        "/base64" => {
            write_http_response(&mut stream, 200, &[], &[0u8, 1, 2, 255]).await;
        }
        "/redir1" => {
            write_http_response(&mut stream, 302, &[("Location", "/redir2")], b"").await;
        }
        "/redir2" => {
            write_http_response(&mut stream, 302, &[("Location", "/redir3")], b"").await;
        }
        "/redir3" => {
            write_http_response(&mut stream, 302, &[("Location", "/ok")], b"").await;
        }
        "/slow" => {
            tokio::time::sleep(Duration::from_secs(2)).await;
            write_http_response(&mut stream, 200, &[], b"late").await;
        }
        _ => {
            write_http_response(&mut stream, 404, &[], b"missing").await;
        }
    }
}

async fn spawn_fake_socks() -> (String, Arc<SocksState>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(SocksState::default());
    let state2 = state.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = state2.clone();
            tokio::spawn(async move {
                handle_fake_socks(stream, st).await;
            });
        }
    });
    (format!("127.0.0.1:{}", addr.port()), state, handle)
}

#[tokio::test]
async fn http_fetch_validation_errors_match_go() {
    let env = TestEnv::new();
    let router = env.app_router();

    for body in [
        json!({}),
        json!({"url": "ftp://example.com/x"}),
        json!({"url": 5}),
        json!({"url": "http://"}),
    ] {
        let r = send(&router, request_body("POST", "/api/http", json_body(body))).await;
        assert_eq!(r.status, 200);
        assert_eq!(
            r.text,
            "{\"body\":\"\",\"code\":1,\"meta\":\"{\\\"error\\\":\\\"bad URL\\\",\\\"ok\\\":false}\"}\n"
        );
    }

    for socks in [
        "127.0.0.1",
        "localhost:1080",
        "example.com:1080",
        "8.8.8.8:1080",
        "0.0.0.0:1080",
    ] {
        let r = send(
            &router,
            request_body(
                "POST",
                "/api/http",
                json_body(json!({"url": "http://example.com/", "socks": socks})),
            ),
        )
        .await;
        assert_eq!(r.json["code"], 1, "{socks}");
        let meta = meta_of(&r);
        assert_eq!(meta["ok"], false, "{socks}");
        assert_eq!(meta["error"], "SOCKS address not allowed", "{socks}");
    }

    for target in [
        "http://localhost:1/",
        "http://127.0.0.1:1/",
        "http://[::1]:1/",
        "http://169.254.1.1/",
        "http://[fe80::1]/",
    ] {
        let r = send(
            &router,
            request_body(
                "POST",
                "/api/http",
                json_body(json!({"url": target, "socks": "127.0.0.1:1080"})),
            ),
        )
        .await;
        let meta = meta_of(&r);
        assert_eq!(meta["error"], "local address not allowed", "{target}");
    }

    for target in [
        "http://localhost:1/",
        "http://127.0.0.1:1/",
        "http://[::1]:1/",
        "http://169.254.1.1/",
        "http://0.0.0.0:1/",
    ] {
        let r = send(
            &router,
            request_body("POST", "/api/http", json_body(json!({"url": target}))),
        )
        .await;
        let meta = meta_of(&r);
        let err = meta["error"].as_str().unwrap();
        assert!(err.contains("local address not allowed"), "{target}: {err}");
        assert!(err.starts_with("Get \""), "{target}: {err}");
    }

    // Invalid method / header tokens fail before any connection is made.
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/http",
            json_body(json!({"url": "http://93.184.216.34/", "socks": "127.0.0.1:1", "method": "BAD METHOD"})),
        ),
    )
    .await;
    assert_eq!(r.json["code"], 1);
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/http",
            json_body(json!({"url": "http://93.184.216.34/", "socks": "127.0.0.1:1", "headers": {"bad header": "x"}})),
        ),
    )
    .await;
    assert_eq!(r.json["code"], 1);
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/http",
            json_body(json!({"url": "http://93.184.216.34/", "socks": "127.0.0.1:1", "headers": {"X-Bad": "a\nb"}})),
        ),
    )
    .await;
    assert_eq!(r.json["code"], 1);
}

#[tokio::test]
async fn http_fetch_success_headers_redirects_and_timeout_via_fake_socks() {
    let (socks, socks_state, socks_handle) = spawn_fake_socks().await;
    let env = TestEnv::new();
    let router = env.app_router();
    let base = "http://93.184.216.34";

    // Normal GET with custom headers through the local SOCKS proxy.
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/http",
            json_body(json!({
                "url": format!("{base}/ok"),
                "socks": socks,
                "headers": {"X-Test": "yes", "User-Agent": "MyUA"}
            })),
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["code"], 0);
    assert_eq!(r.json["body"], "hello body");
    let meta = meta_of(&r);
    assert_eq!(meta["ok"], true);
    assert_eq!(meta["status"], 200);
    assert_eq!(meta["size"], 10);
    assert_eq!(meta["userinfo"], "upload=1; download=2; total=3");
    assert_eq!(
        meta["headers"]["subscription-userinfo"],
        "upload=1; download=2; total=3"
    );
    assert_eq!(meta["headers"]["content-type"], "text/plain");
    assert_eq!(meta["headers"]["x-multi"], "a");
    assert!(meta["url"].as_str().unwrap().ends_with("/ok"));
    assert_eq!(meta["url"], meta["finalUrl"]);
    assert!(meta["ttfbMs"].as_i64().unwrap() >= 1);
    assert!(meta["totalMs"].as_i64().unwrap() >= 0);
    // Meta JSON is encoded with sorted keys like Go's json.Marshal.
    let meta_str = r.json["meta"].as_str().unwrap();
    assert!(meta_str.starts_with("{\"finalUrl\":"));
    {
        let records = socks_state.records.lock().unwrap();
        let (method, path, headers, body) = records.last().unwrap();
        assert_eq!(method, "GET");
        assert_eq!(path, "/ok");
        assert_eq!(headers.get("x-test").map(String::as_str), Some("yes"));
        assert_eq!(headers.get("user-agent").map(String::as_str), Some("MyUA"));
        assert!(body.is_empty());
    }

    // Default User-Agent is Go-http-client/1.1 and non-string headers are ignored.
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/http",
            json_body(json!({
                "url": format!("{base}/base64"),
                "socks": socks,
                "encoding": "base64",
                "headers": {"X-Ignored": 7}
            })),
        ),
    )
    .await;
    assert_eq!(r.json["code"], 0);
    assert_eq!(r.json["body"], "AAEC/w==");
    assert_eq!(meta_of(&r)["size"], 4);
    {
        let records = socks_state.records.lock().unwrap();
        let (_, path, headers, _) = records.last().unwrap();
        assert_eq!(path, "/base64");
        assert_eq!(
            headers.get("user-agent").map(String::as_str),
            Some("Go-http-client/1.1")
        );
        assert!(!headers.contains_key("x-ignored"));
    }

    // POST with a request body.
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/http",
            json_body(json!({
                "url": format!("{base}/ok"),
                "socks": socks,
                "method": "POST",
                "body": "payload"
            })),
        ),
    )
    .await;
    assert_eq!(r.json["code"], 0);
    {
        let records = socks_state.records.lock().unwrap();
        let (method, _, _, body) = records.last().unwrap();
        assert_eq!(method, "POST");
        assert_eq!(body, b"payload");
    }

    // Three redirects are allowed by default (maxRedirects default is 3).
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/http",
            json_body(json!({"url": format!("{base}/redir1"), "socks": socks})),
        ),
    )
    .await;
    assert_eq!(r.json["code"], 0, "{:?}", r.json);
    assert_eq!(r.json["body"], "hello body");
    assert!(meta_of(&r)["finalUrl"].as_str().unwrap().ends_with("/ok"));
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/http",
            json_body(json!({"url": format!("{base}/redir1"), "socks": socks, "maxRedirects": 3})),
        ),
    )
    .await;
    assert_eq!(r.json["code"], 0);

    for body in [
        json!({"url": format!("{base}/redir1"), "socks": socks, "maxRedirects": 2}),
        json!({"url": format!("{base}/redir1"), "socks": socks, "maxRedirects": 0}),
        json!({"url": format!("{base}/redir1"), "socks": socks, "maxRedirects": -1}),
        json!({"url": format!("{base}/redir1"), "socks": socks, "maxRedirects": "x"}),
    ] {
        let r = send(&router, request_body("POST", "/api/http", json_body(body))).await;
        assert_eq!(r.json["code"], 1, "{}", r.json);
        let meta = meta_of(&r);
        assert_eq!(meta["ok"], false);
        let err = meta["error"].as_str().unwrap();
        assert!(err.contains("too many redirects"), "{err}");
    }

    // Timeout: 150 ms on a 2 s response fails quickly with code 1.
    let started = Instant::now();
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/http",
            json_body(json!({"url": format!("{base}/slow"), "socks": socks, "timeoutMs": 150})),
        ),
    )
    .await;
    assert_eq!(r.json["code"], 1);
    assert_eq!(meta_of(&r)["ok"], false);
    assert!(started.elapsed() < Duration::from_millis(1500));
    assert!(socks_state
        .records
        .lock()
        .unwrap()
        .iter()
        .any(|(_, p, _, _)| p == "/slow"));

    // fetchSub tries direct first (connection refused on port 1) and then the
    // SOCKS proxy, using the v2rayNG User-Agent.
    let body = fetch_sub_with("http://127.0.0.1:1/ok", &socks)
        .await
        .unwrap();
    assert_eq!(body, "hello body");
    {
        let records = socks_state.records.lock().unwrap();
        let (_, path, headers, _) = records.last().unwrap();
        assert_eq!(path, "/ok");
        assert_eq!(
            headers.get("user-agent").map(String::as_str),
            Some("v2rayNG/2.2.3")
        );
    }

    socks_handle.abort();
}

// ---------------------------------------------------------------------------
// Observatory gRPC over h2c

fn put_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn pb_varint(field: u64, value: u64, out: &mut Vec<u8>) {
    put_varint(field << 3, out);
    put_varint(value, out);
}

fn pb_bytes(field: u64, data: &[u8], out: &mut Vec<u8>) {
    put_varint((field << 3) | 2, out);
    put_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

fn observatory_reply(statuses: &[(&str, u64, u64)]) -> Vec<u8> {
    let mut out = vec![0u8; 5];
    for (tag, alive, delay) in statuses {
        let mut st = Vec::new();
        pb_varint(1, *alive, &mut st);
        pb_varint(2, *delay, &mut st);
        pb_bytes(4, tag.as_bytes(), &mut st);
        let mut wrapper = Vec::new();
        pb_bytes(1, &st, &mut wrapper);
        pb_bytes(1, &wrapper, &mut out);
    }
    out
}

async fn spawn_h2c_server(body: Vec<u8>) -> LocalServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let body = body.clone();
            tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(stream);
                let service = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let body = body.clone();
                        async move {
                            assert_eq!(req.method(), hyper::Method::POST);
                            assert_eq!(
                            req.uri().path(),
                            "/xray.core.app.observatory.command.ObservatoryService/GetOutboundStatus"
                        );
                            assert_eq!(
                                req.headers()
                                    .get("content-type")
                                    .and_then(|v| v.to_str().ok()),
                                Some("application/grpc")
                            );
                            assert_eq!(
                                req.headers().get("te").and_then(|v| v.to_str().ok()),
                                Some("trailers")
                            );
                            let collected = req.into_body().collect().await.unwrap().to_bytes();
                            assert_eq!(&collected[..], &[0u8, 0, 0, 0, 0]);
                            let resp = hyper::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap();
                            Ok::<_, Infallible>(resp)
                        }
                    },
                );
                let _ =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
            });
        }
    });
    LocalServer { addr, handle }
}

#[tokio::test]
async fn observatory_h2c_parses_status_and_wait_polls() {
    let server = spawn_h2c_server(observatory_reply(&[("proxy", 1, 42), ("direct", 0, 7)])).await;
    let out = observatory(&server.addr.to_string()).await.unwrap();
    assert_eq!(out, "proxy\t1\t42\ndirect\t0\t7\n");

    let waited = wait_observatory(&server.addr.to_string(), Duration::from_secs(1)).await;
    assert_eq!(waited, "proxy\t1\t42\ndirect\t0\t7\n");

    // No "proxy" line: wait until the deadline and return the last answer.
    let direct_server = spawn_h2c_server(observatory_reply(&[("direct", 1, 9)])).await;
    let started = Instant::now();
    // The request must finish inside the wait window even on a slow host, so
    // leave room for the first h2 handshake; the loop still sleeps past it.
    let out = wait_observatory(&direct_server.addr.to_string(), Duration::from_millis(500)).await;
    assert_eq!(out, "direct\t1\t9\n");
    assert!(started.elapsed() >= Duration::from_millis(250));

    // Unreachable API address returns "" after the wait (connection refused).
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);
    let out = wait_observatory(&dead_addr.to_string(), Duration::from_millis(20)).await;
    assert_eq!(out, "");

    // Tiny/empty response is "no observatory answer".
    let short_server = spawn_h2c_server(vec![0, 0, 0]).await;
    let err = observatory(&short_server.addr.to_string())
        .await
        .unwrap_err();
    assert_eq!(err, "no observatory answer");
}

#[tokio::test]
async fn probe_obs_route_returns_observatory_output_and_removes_temp_file() {
    let server = spawn_h2c_server(observatory_reply(&[("proxy", 1, 55)])).await;
    let env = TestEnv::new();
    let router = env.app_router();
    let cfg = b64_std_encode(format!("{{\"api\":{{\"listen\":\"{}\"}}}}", server.addr).as_bytes());
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/probe/obs",
            json_body(json!({"config": cfg, "waitMs": 0})),
        ),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.text);
    assert_eq!(r.text, "{\"ok\":true,\"out\":\"proxy\\t1\\t55\\n\"}\n");
    let leftovers: Vec<_> = std::fs::read_dir(env.data_dir())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("obs-"))
        .collect();
    assert!(leftovers.is_empty());
}

// ---------------------------------------------------------------------------
// Subscriptions

struct SubServerState {
    content: Mutex<HashMap<String, (u16, String)>>,
    agents: Mutex<Vec<String>>,
}

async fn sub_test_handler(State(st): State<Arc<SubServerState>>, req: AxumRequest) -> Response {
    let agent = req
        .headers()
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    st.agents.lock().unwrap().push(agent);
    let path = req.uri().path().to_string();
    let (status, body) = st
        .content
        .lock()
        .unwrap()
        .get(&path)
        .cloned()
        .unwrap_or((404, String::new()));
    let mut res = Response::new(Body::from(body));
    *res.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::NOT_FOUND);
    res
}

#[tokio::test]
async fn update_subs_writes_pending_and_tracks_changes() {
    let mut content = HashMap::new();
    content.insert(
        "/sub1".to_string(),
        (200, "vless://a@b:1#x\r\njunk\nss://y\n".to_string()),
    );
    content.insert(
        "/sub2".to_string(),
        (200, b64_std_encode(b"trojan://p@q:2#n\n")),
    );
    content.insert("/sub3".to_string(), (200, "no links here".to_string()));
    let state = Arc::new(SubServerState {
        content: Mutex::new(content),
        agents: Mutex::new(Vec::new()),
    });
    let server = spawn_router(
        Router::new()
            .fallback(sub_test_handler)
            .with_state(state.clone()),
    )
    .await;
    let base = format!("http://{}", server.addr);

    // Unused local port: the second (SOCKS) attempt of failing subscriptions
    // is refused immediately.
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    let socks = format!("127.0.0.1:{dead_port}");

    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let entry1 = format!("{base}/sub1#cat1");
    let entry2 = format!("{base}/sub2#cat2");
    let list = format!(
        "{entry1}\n{entry2}\nnot an entry\nftp://x/sub#cat3\n{base}/sub3#empty\n{base}/404#badcat\n{base}/sub1#cat:bad\n{base}/sub1#\n"
    );
    std::fs::write(data.join("autocheck_sublist.txt"), list).unwrap();
    let ring = Ring::new();

    update_subs_with(data, &ring, &socks).await;

    let nodes1 = "vless://a@b:1#x\nss://y\n";
    let nodes2 = "trojan://p@q:2#n\n";
    let line1 = format!("cat1:{}\n", b64_std_encode(nodes1.as_bytes()));
    let line2 = format!("cat2:{}\n", b64_std_encode(nodes2.as_bytes()));
    let cache = data.join("sublist_cache");
    let key1 = cache.join(sum_hex(&entry1));
    let key2 = cache.join(sum_hex(&entry2));
    assert_eq!(
        std::fs::read_to_string(format!("{}.line", key1.display())).unwrap(),
        line1
    );
    assert_eq!(
        std::fs::read_to_string(format!("{}.sum", key1.display())).unwrap(),
        sum_hex(nodes1)
    );
    assert_eq!(
        std::fs::read_to_string(format!("{}.line", key2.display())).unwrap(),
        line2
    );
    assert_eq!(
        std::fs::read_to_string(format!("{}.sum", key2.display())).unwrap(),
        sum_hex(nodes2)
    );
    // pending_sublist.txt concatenates the cache *.line files sorted by path.
    let mut expected_pending: Vec<(String, String)> = vec![
        (format!("{}.line", key1.display()), line1.clone()),
        (format!("{}.line", key2.display()), line2.clone()),
    ];
    expected_pending.sort();
    let expected_pending: String = expected_pending.into_iter().map(|(_, l)| l).collect();
    let pending = data.join("pending_sublist.txt");
    assert_eq!(std::fs::read_to_string(&pending).unwrap(), expected_pending);

    let log = ring.tail(100);
    assert!(
        log.contains("[magicv2ray] subscription update failed: empty\n"),
        "{log:?}"
    );
    assert!(
        log.contains("[magicv2ray] subscription update failed: badcat\n"),
        "{log:?}"
    );
    assert!(!log.contains("cat:bad"));
    assert!(!log.contains("cat3"));

    {
        let agents = state.agents.lock().unwrap();
        assert!(!agents.is_empty());
        assert!(agents.iter().all(|a| a == "v2rayNG/2.2.3"));
    }

    // Removing pending makes the next run clean *.line; unchanged subscriptions
    // are skipped via their .sum files, so pending is not recreated.
    std::fs::remove_file(&pending).unwrap();
    update_subs_with(data, &ring, &socks).await;
    assert!(!pending.exists());
    assert!(!std::path::Path::new(&format!("{}.line", key1.display())).exists());
    assert!(!std::path::Path::new(&format!("{}.line", key2.display())).exists());
    assert!(std::path::Path::new(&format!("{}.sum", key1.display())).exists());
    assert!(std::path::Path::new(&format!("{}.sum", key2.display())).exists());

    // Changing one subscription writes only that category to pending.
    state.content.lock().unwrap().insert(
        "/sub1".to_string(),
        (200, "vless://changed@b:2#z\n".to_string()),
    );
    update_subs_with(data, &ring, &socks).await;
    let nodes1b = "vless://changed@b:2#z\n";
    let line1b = format!("cat1:{}\n", b64_std_encode(nodes1b.as_bytes()));
    assert_eq!(std::fs::read_to_string(&pending).unwrap(), line1b);
    assert_eq!(
        std::fs::read_to_string(format!("{}.line", key1.display())).unwrap(),
        line1b
    );
    assert_eq!(
        std::fs::read_to_string(format!("{}.sum", key1.display())).unwrap(),
        sum_hex(nodes1b)
    );
    // Unchanged sub2 has a sum file but no .line after the cleanup.
    assert!(!std::path::Path::new(&format!("{}.line", key2.display())).exists());

    // With pending present, cleanup is skipped and pending is rewritten.
    update_subs_with(data, &ring, &socks).await;
    assert_eq!(std::fs::read_to_string(&pending).unwrap(), line1b);

    // Missing autocheck file is a silent no-op.
    let empty = tempfile::tempdir().unwrap();
    update_subs_with(empty.path(), &ring, &socks).await;
    assert!(!empty.path().join("sublist_cache").exists());
    assert!(!empty.path().join("pending_sublist.txt").exists());

    server.handle.abort();
}

#[tokio::test]
async fn sub_loop_runs_update_after_initial_delay() {
    let mut content = HashMap::new();
    content.insert(
        "/sub1".to_string(),
        (200, "vless://loop@h:1#x\n".to_string()),
    );
    let state = Arc::new(SubServerState {
        content: Mutex::new(content),
        agents: Mutex::new(Vec::new()),
    });
    let server = spawn_router(
        Router::new()
            .fallback(sub_test_handler)
            .with_state(state.clone()),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().to_path_buf();
    std::fs::write(
        data.join("autocheck_sublist.txt"),
        format!("http://{}/sub1#cat\n", server.addr),
    )
    .unwrap();
    let ring = Arc::new(Ring::new());
    let task = tokio::spawn(sub_loop(
        data.clone(),
        ring,
        Duration::from_millis(10),
        Duration::from_millis(50),
    ));
    let pending = data.join("pending_sublist.txt");
    let mut found = None;
    for _ in 0..100 {
        if let Ok(text) = std::fs::read_to_string(&pending) {
            if !text.is_empty() {
                found = Some(text);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    task.abort();
    let text = found.expect("sub_loop did not write pending_sublist.txt");
    assert_eq!(
        text,
        format!("cat:{}\n", b64_std_encode(b"vless://loop@h:1#x\n"))
    );
}

// ---------------------------------------------------------------------------
// Geo download

async fn geo_test_handler(req: AxumRequest) -> Response {
    let path = req.uri().path().to_string();
    let mut res = match path.as_str() {
        "/ok" => Response::new(Body::from("geo-bytes")),
        "/empty" => Response::new(Body::from("")),
        "/redirect" => {
            let mut r = Response::new(Body::empty());
            *r.status_mut() = StatusCode::FOUND;
            r.headers_mut()
                .insert("location", axum::http::HeaderValue::from_static("/ok"));
            r
        }
        _ => {
            let mut r = Response::new(Body::from("missing"));
            *r.status_mut() = StatusCode::NOT_FOUND;
            r
        }
    };
    if path == "/ok" || path == "/empty" {
        *res.status_mut() = StatusCode::OK;
    }
    res
}

#[tokio::test]
async fn geo_download_route_uses_local_http_server() {
    let server = spawn_router(Router::new().fallback(geo_test_handler)).await;
    let base = format!("http://{}", server.addr);
    let env = TestEnv::new();
    std::fs::create_dir_all(env.paths.geo_dir()).unwrap();
    let router = env.app_router();

    let r = send(
        &router,
        request_body(
            "POST",
            "/api/geo/download",
            json_body(json!({"url": format!("{base}/ok")})),
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["ok"], true);
    assert_eq!(r.json["code"], 0);
    assert_eq!(r.json["meta"], "{\"ok\":true}");
    let path = r.json["path"].as_str().unwrap().to_string();
    assert!(path.ends_with(".part"), "{path}");
    assert!(path.contains("geo_stage"), "{path}");
    assert_eq!(std::fs::read(&path).unwrap(), b"geo-bytes");

    // Empty body: bad file size and the partial file is removed.
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/geo/download",
            json_body(json!({"url": format!("{base}/empty")})),
        ),
    )
    .await;
    assert_eq!(r.json["ok"], false);
    assert_eq!(r.json["code"], 1);
    assert_eq!(r.json["path"], "");
    assert_eq!(r.json["meta"], "{\"ok\":false,\"error\":\"bad file size\"}");
    let stage_files: Vec<_> = std::fs::read_dir(env.paths.geo_stage_dir())
        .unwrap()
        .flatten()
        .collect();
    assert_eq!(stage_files.len(), 1);
    assert_eq!(stage_files[0].path(), std::path::Path::new(&path));

    // Non-200 status.
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/geo/download",
            json_body(json!({"url": format!("{base}/404")})),
        ),
    )
    .await;
    assert_eq!(r.json["ok"], false);
    assert_eq!(r.json["meta"], "{\"ok\":false,\"error\":\"HTTP 404\"}");

    // Redirects are followed.
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/geo/download",
            json_body(json!({"url": format!("{base}/redirect")})),
        ),
    )
    .await;
    assert_eq!(r.json["ok"], true);
    let path2 = r.json["path"].as_str().unwrap();
    assert_eq!(std::fs::read(path2).unwrap(), b"geo-bytes");

    server.handle.abort();
}
