//! In-process request bridge used by the native WebView host. Mirrors `serve()`
//! in `app_windows.go`: the unguarded app handler (`appHandler`) is invoked
//! directly (no TCP port), non-GET requests must carry the session CSRF header
//! or get 403, request bodies are capped at 8 MiB, and responses only carry
//! `Cache-Control: no-store` plus the handler's `Content-Type`.

use crate::server::{app_router, AppState, MAX_BODY};
use axum::body::Body;
use axum::http::{header, Method, Request, Response, StatusCode};
use std::sync::Arc;
use tower::ServiceExt;

/// Go `serve`: `if method != "GET" && r.Header.Get("X-MV-CSRF") != csrf { 403 }`.
pub fn csrf_allowed(method: &Method, csrf_header: Option<&str>, csrf: &str) -> bool {
    *method == Method::GET || csrf_header == Some(csrf)
}

/// Runs an in-process WebView request through `app_router`, exactly like Go's
/// WebView2 `WebResourceRequested` callback (which used `httptest.NewRecorder`
/// and `handler.ServeHTTP`). The caller is responsible for only routing
/// requests of the app origin here (wry's custom-protocol filter does that on
/// Windows).
pub async fn serve_request(
    state: &Arc<AppState>,
    csrf: &str,
    req: Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let method = req.method().clone();
    let csrf_header = req.headers().get("x-mv-csrf").and_then(|v| v.to_str().ok());
    if !csrf_allowed(&method, csrf_header, csrf) {
        // Go: rec.WriteHeader(403) without touching headers/body, then the
        // response headers string is just "Cache-Control: no-store".
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(header::CACHE_CONTROL, "no-store")
            .body(Vec::new())
            .expect("static response");
    }

    let (parts, body) = req.into_parts();
    // Go reads the WebView2 request body through io.LimitReader(stream, 8<<20).
    let body = if body.len() > MAX_BODY {
        Body::from(body[..MAX_BODY].to_vec())
    } else {
        Body::from(body)
    };
    let app_req = Request::from_parts(parts, body);
    let res = app_router(state.clone())
        .oneshot(app_req)
        .await
        .unwrap_or_else(|never| match never {});

    let (parts, body) = res.into_parts();
    let bytes = axum::body::to_bytes(body, usize::MAX)
        .await
        .map(|b| b.to_vec())
        .unwrap_or_default();
    let mut builder = Response::builder()
        .status(parts.status)
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(ct) = parts.headers.get(header::CONTENT_TYPE) {
        builder = builder.header(header::CONTENT_TYPE, ct.clone());
    }
    builder.body(bytes).unwrap_or_else(|_| {
        Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .header(header::CACHE_CONTROL, "no-store")
            .body(Vec::new())
            .expect("static response")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Engine, EngineOptions};
    use crate::paths::Paths;
    use axum::http::Request;
    use std::path::PathBuf;
    use std::sync::Arc;

    const CSRF: &str = "csrf-test-token";

    fn test_state() -> (tempfile::TempDir, Arc<AppState>) {
        let dir = tempfile::tempdir().unwrap();
        let webroot = dir.path().join("webroot");
        let data = dir.path().join("data");
        std::fs::create_dir_all(&webroot).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(
            webroot.join("index.html"),
            "<html>\n<script type=\"module\" src=\"loader.js\"></script>\n</html>\n",
        )
        .unwrap();
        let paths = Paths::new(&webroot, &data, PathBuf::from("xray-rs"));
        let engine = Engine::with_options(
            paths.clone(),
            EngineOptions {
                command_builder: Some(Arc::new(|_| {
                    let mut c = tokio::process::Command::new("cmd");
                    c.args(["/C", "exit 0"]);
                    c
                })),
                iface_provider: Some(Arc::new(|| "eth9".to_string())),
                protect_on: Some(Arc::new(|| Ok(()))),
                protect_off: Some(Arc::new(|| {})),
            },
        );
        let state = Arc::new(AppState::new(paths, engine, CSRF));
        (dir, state)
    }

    fn get(uri: &str) -> Request<Vec<u8>> {
        Request::builder()
            .method("GET")
            .uri(uri)
            .body(Vec::new())
            .unwrap()
    }

    #[tokio::test]
    async fn get_index_serves_injected_page_with_no_store() {
        let (_dir, state) = test_state();
        let res = serve_request(&state, CSRF, get("magicv2ray://invalid/index.html")).await;
        assert_eq!(res.status(), 200);
        assert_eq!(
            res.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(
            res.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        let body = String::from_utf8(res.into_body()).unwrap();
        assert!(body.contains("<script type=\"module\" src=\"loader.js\"></script>"));
        assert!(!body.contains("remote-shim.js"));
    }

    #[tokio::test]
    async fn get_api_session_works_without_csrf() {
        let (_dir, state) = test_state();
        let res = serve_request(&state, CSRF, get("magicv2ray://invalid/api/session")).await;
        assert_eq!(res.status(), 200);
        assert_eq!(
            res.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        let body = String::from_utf8(res.into_body()).unwrap();
        assert!(body.contains("\"csrf\":\"csrf-test-token\""), "{body}");
    }

    #[tokio::test]
    async fn non_get_without_csrf_is_403_with_empty_body() {
        let (_dir, state) = test_state();
        // POST without header.
        let req = Request::builder()
            .method("POST")
            .uri("magicv2ray://invalid/api/proxy/stop")
            .body(Vec::new())
            .unwrap();
        let res = serve_request(&state, CSRF, req).await;
        assert_eq!(res.status(), 403);
        assert_eq!(
            res.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert!(res.headers().get(header::CONTENT_TYPE).is_none());
        assert!(res.into_body().is_empty());

        // Wrong header value.
        let req = Request::builder()
            .method("POST")
            .uri("magicv2ray://invalid/api/proxy/stop")
            .header("X-MV-CSRF", "wrong")
            .body(Vec::new())
            .unwrap();
        let res = serve_request(&state, CSRF, req).await;
        assert_eq!(res.status(), 403);
        assert!(res.into_body().is_empty());

        // HEAD is not GET in Go's check, so it also needs the CSRF header.
        let req = Request::builder()
            .method("HEAD")
            .uri("magicv2ray://invalid/index.html")
            .body(Vec::new())
            .unwrap();
        assert_eq!(serve_request(&state, CSRF, req).await.status(), 403);
    }

    #[tokio::test]
    async fn non_get_with_csrf_reaches_the_app_handler() {
        let (_dir, state) = test_state();
        let req = Request::builder()
            .method("POST")
            .uri("magicv2ray://invalid/api/proxy/stop")
            .header("Content-Type", "application/json")
            .header("X-MV-CSRF", CSRF)
            .body(b"{}".to_vec())
            .unwrap();
        let res = serve_request(&state, CSRF, req).await;
        assert_eq!(res.status(), 200);
        assert_eq!(
            res.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        let body = String::from_utf8(res.into_body()).unwrap();
        assert!(body.contains("\"ok\":true"), "{body}");
    }

    #[tokio::test]
    async fn csrf_predicate_matches_go() {
        assert!(csrf_allowed(&Method::GET, None, CSRF));
        assert!(!csrf_allowed(&Method::POST, None, CSRF));
        assert!(!csrf_allowed(&Method::POST, Some("x"), CSRF));
        assert!(csrf_allowed(&Method::POST, Some(CSRF), CSRF));
        assert!(!csrf_allowed(&Method::HEAD, None, CSRF));
        assert!(csrf_allowed(&Method::HEAD, Some(CSRF), CSRF));
    }

    #[tokio::test]
    async fn request_body_is_capped_at_eight_mebibytes() {
        let (_dir, state) = test_state();
        // Valid JSON only after byte 8 MiB: truncation leaves invalid JSON, so
        // PUT /api/files/settings fails with "content required" like Go's
        // io.LimitReader cap would.
        let mut body = vec![b' '; MAX_BODY];
        body.extend_from_slice(br#"{"content":"x"}"#);
        let req = Request::builder()
            .method("PUT")
            .uri("magicv2ray://invalid/api/files/settings")
            .header("X-MV-CSRF", CSRF)
            .body(body)
            .unwrap();
        let res = serve_request(&state, CSRF, req).await;
        assert_eq!(res.status(), 500);
        let text = String::from_utf8(res.into_body()).unwrap();
        assert!(text.contains("content required"), "{text}");

        // Just under the cap is accepted.
        let pad = MAX_BODY - br#"{"content":"x"}"#.len();
        let mut body = vec![b' '; pad];
        body.extend_from_slice(br#"{"content":"x"}"#);
        let req = Request::builder()
            .method("PUT")
            .uri("magicv2ray://invalid/api/files/settings")
            .header("X-MV-CSRF", CSRF)
            .body(body)
            .unwrap();
        let res = serve_request(&state, CSRF, req).await;
        assert_eq!(res.status(), 200);
    }
}
