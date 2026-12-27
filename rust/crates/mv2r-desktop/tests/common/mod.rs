#![allow(dead_code)]

use axum::body::Body;
use axum::http::{HeaderMap, Request};
use axum::Router;
use mv2r_desktop::engine::{Engine, EngineOptions};
use mv2r_desktop::paths::Paths;
use mv2r_desktop::server::{AppState, Hooks};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::process::Command;
use tower::ServiceExt;

pub const CSRF: &str = "csrf-token-123456";
pub const TOKEN: &str = "url-token-abcdef";

pub struct Resp {
    pub status: u16,
    pub headers: HeaderMap,
    pub bytes: Vec<u8>,
    pub text: String,
    pub json: Value,
}

impl Resp {
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    }
}

pub struct TestEnv {
    pub dir: TempDir,
    pub paths: Paths,
    pub state: Arc<AppState>,
    pub csrf: String,
}

impl TestEnv {
    pub fn new() -> Self {
        Self::with_options(None)
    }

    pub fn with_options(options: Option<EngineOptions>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let webroot = dir.path().join("webroot");
        let data_dir = dir.path().join("data");
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&webroot).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        let paths = Paths::new(&webroot, &data_dir, bin.join("xray-rs"));
        let engine = match options {
            Some(o) => Engine::with_options(paths.clone(), o),
            None => Engine::with_options(
                paths.clone(),
                EngineOptions {
                    command_builder: Some(Arc::new(|_| exit_zero_command())),
                    iface_provider: Some(Arc::new(|| "eth9".to_string())),
                    protect_on: Some(Arc::new(|| Ok(()))),
                    protect_off: Some(Arc::new(|| {})),
                },
            ),
        };
        let state = Arc::new(AppState::new(paths.clone(), engine, CSRF));
        Self {
            dir,
            paths,
            state,
            csrf: CSRF.to_string(),
        }
    }

    pub fn app_router(&self) -> Router {
        mv2r_desktop::app_router(self.state.clone())
    }

    pub fn guarded_router(&self, host: &str) -> Router {
        mv2r_desktop::guarded_router(self.state.clone(), host, TOKEN)
    }

    pub fn webroot(&self) -> PathBuf {
        self.paths.webroot.clone()
    }

    pub fn data_dir(&self) -> PathBuf {
        self.paths.data_dir.clone()
    }

    pub fn hooks_mut(&mut self) -> &mut Hooks {
        &mut Arc::get_mut(&mut self.state)
            .expect("state must not be cloned yet")
            .hooks
    }
}

pub fn exit_zero_command() -> Command {
    #[cfg(windows)]
    {
        let mut c = Command::new("cmd");
        c.args(["/C", "exit 0"]);
        c
    }
    #[cfg(not(windows))]
    {
        Command::new("true")
    }
}

pub fn long_running_command() -> Command {
    #[cfg(windows)]
    {
        let mut c = Command::new("ping");
        c.args(["-n", "30", "127.0.0.1"]);
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = Command::new("sleep");
        c.arg("30");
        c
    }
}

pub fn early_exit_command() -> Command {
    #[cfg(windows)]
    {
        let mut c = Command::new("cmd");
        c.args(["/C", "echo stub-out & echo stub-err 1>&2 & exit /b 1"]);
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = Command::new("sh");
        c.args(["-c", "echo stub-out; echo stub-err >&2; exit 1"]);
        c
    }
}

pub fn request(method: &str, path: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .body(Body::empty())
        .unwrap()
}

pub fn request_body(method: &str, path: &str, body: impl Into<Body>) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(body.into())
        .unwrap()
}

pub fn guarded_request(
    method: &str,
    path: &str,
    host: &str,
    headers: &[(&str, &str)],
    body: Option<impl Into<Body>>,
) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("host", host);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let body = match body {
        Some(b) => b.into(),
        None => Body::empty(),
    };
    b.body(body).unwrap()
}

pub async fn send(router: &Router, req: Request<Body>) -> Resp {
    let res = router.clone().oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let headers = res.headers().clone();
    let bytes = axum::body::to_bytes(res.into_body(), 64 << 20)
        .await
        .unwrap()
        .to_vec();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Resp {
        status,
        headers,
        bytes,
        text,
        json,
    }
}

pub fn json_body(v: Value) -> Body {
    Body::from(serde_json::to_vec(&v).unwrap())
}

pub fn valid_tun_config() -> String {
    serde_json::to_string(&serde_json::json!({
        "inbounds": [{"tag": "tun-in", "protocol": "tun", "settings": {"mtu": 1350}}],
        "routing": {"rules": [{"port": "53", "outboundTag": "dns-out"}, {"outboundTag": "proxy"}]}
    }))
    .unwrap()
}
