//! Engine supervisor (`engine.go`): patch the WebUI config for a self-managed
//! TUN, start/stop the engine binary, detect early exits, keep the process
//! state and capture its output in a ring buffer.

use crate::json::{go_marshal_compact, go_marshal_pretty};
use crate::net::TUN_NAME;
use crate::paths::Paths;
use crate::ring::Ring;
use crate::util::{b64_std_decode, write_file_mode};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::{oneshot, watch};

pub const XRAY_START_WAIT: Duration = Duration::from_millis(700);
pub const XRAY_STOP_WAIT: Duration = Duration::from_secs(5);
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(10);
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub type CommandBuilder = Arc<dyn Fn(&Path) -> Command + Send + Sync>;
pub type StringProvider = Arc<dyn Fn() -> String + Send + Sync>;
pub type ProtectOnFn = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;
pub type ProtectOffFn = Arc<dyn Fn() + Send + Sync>;

/// Builds the engine command: `<xray_bin> run -c <config>` with
/// `XRAY_LOCATION_ASSET=<geo dir>`, no console window on Windows and standard
/// streams pointed at the null device (callers override stdout/stderr when
/// they want to capture them, like `xrayCmd` + `c.Stdout = &log` in Go).
pub fn default_command_builder(xray_bin: PathBuf, geo_dir: PathBuf) -> CommandBuilder {
    Arc::new(move |config: &Path| {
        let mut cmd = Command::new(&xray_bin);
        cmd.arg("run").arg("-c").arg(config);
        cmd.env("XRAY_LOCATION_ASSET", &geo_dir);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    })
}

#[derive(Default)]
pub struct EngineOptions {
    pub command_builder: Option<CommandBuilder>,
    pub iface_provider: Option<StringProvider>,
    /// Replaces `protect::protect_on`/`protect_off` (tests on hosts where
    /// running `ip rule` would touch the real network stack).
    pub protect_on: Option<ProtectOnFn>,
    pub protect_off: Option<ProtectOffFn>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Stopped,
    Running,
    Crashed,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Stopped => "stopped",
            State::Running => "running",
            State::Crashed => "crashed",
        }
    }

    /// Code used by `/api/proxy/status`: running 0, stopped 1, crashed 2.
    pub fn status_code(self) -> i64 {
        match self {
            State::Running => 0,
            State::Stopped => 1,
            State::Crashed => 2,
        }
    }
}

struct Inner {
    iface: String,
    state: State,
    current: Option<u64>,
    cancel: Option<oneshot::Sender<()>>,
    /// True once a child was spawned by `start()` and until `stop()` handles
    /// it (Go's `e.cmd != nil`) — controls whether `stop()` calls `protectOff`.
    started: bool,
    next_id: u64,
    exit_seq: u64,
}

pub struct Engine {
    paths: Paths,
    command_builder: CommandBuilder,
    iface_provider: StringProvider,
    protect_on: ProtectOnFn,
    protect_off: ProtectOffFn,
    log: Arc<Ring>,
    inner: Arc<Mutex<Inner>>,
    op_lock: tokio::sync::Mutex<()>,
    exit_tx: watch::Sender<u64>,
}

impl Engine {
    pub fn new(paths: Paths) -> Self {
        Self::with_options(paths, EngineOptions::default())
    }

    pub fn with_options(paths: Paths, options: EngineOptions) -> Self {
        let command_builder = options
            .command_builder
            .unwrap_or_else(|| default_command_builder(paths.xray_bin.clone(), paths.geo_dir()));
        let iface_provider = options
            .iface_provider
            .unwrap_or_else(|| Arc::new(crate::net::physical_iface));
        let paths_for_protect = paths.clone();
        let protect_on = options
            .protect_on
            .unwrap_or_else(|| Arc::new(move || crate::protect::protect_on(&paths_for_protect)));
        let protect_off = options
            .protect_off
            .unwrap_or_else(|| Arc::new(crate::protect::protect_off));
        let (exit_tx, _) = watch::channel(0u64);
        Self {
            paths,
            command_builder,
            iface_provider,
            protect_on,
            protect_off,
            log: Arc::new(Ring::new()),
            inner: Arc::new(Mutex::new(Inner {
                iface: String::new(),
                state: State::Stopped,
                current: None,
                cancel: None,
                started: false,
                next_id: 0,
                exit_seq: 0,
            })),
            op_lock: tokio::sync::Mutex::new(()),
            exit_tx,
        }
    }

    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    pub fn ring(&self) -> Arc<Ring> {
        self.log.clone()
    }

    pub fn command_builder(&self) -> CommandBuilder {
        self.command_builder.clone()
    }

    pub fn physical(&self) -> String {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iface
            .clone()
    }

    pub fn status(&self) -> State {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).state
    }

    pub fn status_str(&self) -> &'static str {
        self.status().as_str()
    }

    /// Start the engine. Returns `Ok(())` when it is already running or stays
    /// alive for the early-exit window (700 ms); returns the Go error string
    /// when config building fails, spawn fails, or the child exits right away.
    pub async fn start(&self) -> Result<(), String> {
        let _op = self.op_lock.lock().await;
        if self.status() == State::Running {
            return Ok(());
        }
        let cfg = build_run_config(&self.paths)?;
        let iface = match upstream_iface(&self.paths) {
            name if !name.is_empty() => name,
            _ => (self.iface_provider)(),
        };
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.iface = iface;
        }
        (self.protect_on)()?;

        let mut cmd = (self.command_builder)(&cfg);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| {
            format!(
                "cannot start engine {}: {e} (build it with `cargo run -p xtask -- desktop` \
                 or pass -xray <path>)",
                self.paths.xray_bin.display()
            )
        })?;

        let out_task = child
            .stdout
            .take()
            .map(|s| spawn_reader(s, self.log.clone()));
        let err_task = child
            .stderr
            .take()
            .map(|s| spawn_reader(s, self.log.clone()));

        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let mut exit_rx = self.exit_tx.subscribe();
        let id = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.next_id = inner.next_id.saturating_add(1);
            let id = inner.next_id;
            inner.state = State::Running;
            inner.current = Some(id);
            inner.cancel = Some(cancel_tx);
            inner.started = true;
            id
        };

        {
            let inner = self.inner.clone();
            let exit_tx = self.exit_tx.clone();
            tokio::spawn(async move {
                run_supervisor(
                    child,
                    cancel_rx,
                    out_task,
                    err_task,
                    inner.clone(),
                    exit_tx.clone(),
                    id,
                )
                .await;
            });
        }

        let deadline = tokio::time::Instant::now() + XRAY_START_WAIT;
        loop {
            {
                let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if inner.current != Some(id) || inner.state != State::Running {
                    return Err("xray exited, see the Xray log".to_string());
                }
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(());
            }
            tokio::select! {
                changed = exit_rx.changed() => {
                    if changed.is_err() {
                        tokio::time::sleep_until(deadline).await;
                        return Ok(());
                    }
                }
                _ = tokio::time::sleep_until(deadline) => return Ok(()),
            }
        }
    }

    /// Stop the engine: mark it stopped immediately, ask the child to die,
    /// wait for its output readers, and do not return before it has exited
    /// (with the same 5 s wait window as Go).
    pub async fn stop(&self) {
        let _op = self.op_lock.lock().await;
        let (cancel, had_process, seq_before) = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let had = inner.started;
            let seq = inner.exit_seq;
            let cancel = inner.cancel.take();
            inner.current = None;
            inner.state = State::Stopped;
            inner.started = false;
            (cancel, had, seq)
        };
        if !had_process {
            return;
        }
        if let Some(cancel) = cancel {
            let mut exit_rx = self.exit_tx.subscribe();
            let _ = cancel.send(());
            if *exit_rx.borrow() == seq_before {
                let wait_for_exit = async {
                    while *exit_rx.borrow() == seq_before {
                        if exit_rx.changed().await.is_err() {
                            break;
                        }
                    }
                };
                if tokio::time::timeout(XRAY_STOP_WAIT, wait_for_exit)
                    .await
                    .is_err()
                {
                    // The supervisor already called start_kill when it received
                    // the cancel signal; wait for it to finish reaping.
                    while *exit_rx.borrow() == seq_before {
                        if exit_rx.changed().await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
        (self.protect_off)();
    }
}

async fn run_supervisor(
    mut child: tokio::process::Child,
    mut cancel_rx: oneshot::Receiver<()>,
    out_task: Option<tokio::task::JoinHandle<()>>,
    err_task: Option<tokio::task::JoinHandle<()>>,
    inner: Arc<Mutex<Inner>>,
    exit_tx: watch::Sender<u64>,
    id: u64,
) {
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {}
            Err(_) => break,
        }
        tokio::select! {
            _ = &mut cancel_rx => {
                stop_child(&mut child, XRAY_STOP_WAIT).await;
                break;
            }
            _ = tokio::time::sleep(CHILD_POLL_INTERVAL) => {}
        }
    }
    if let Some(h) = out_task {
        let _ = h.await;
    }
    if let Some(h) = err_task {
        let _ = h.await;
    }
    {
        let mut inner = inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.current == Some(id) {
            if inner.state == State::Running {
                inner.state = State::Crashed;
            }
            inner.current = None;
            inner.cancel = None;
        }
        inner.exit_seq = inner.exit_seq.saturating_add(1);
    }
    exit_tx.send_modify(|v| *v = v.saturating_add(1));
}

/// Stops a child process the way Go's `core.stop()` does: on Unix send SIGINT
/// (`os.Interrupt`) so the engine can undo routes/DNS, wait up to `grace` for
/// it to exit, then kill it; on Windows `os.Interrupt` cannot be delivered to
/// a detached process (Go's Signal fails and falls back to Kill), so kill
/// immediately. On Unix a failed SIGINT also falls back to kill right away.
async fn stop_child(child: &mut tokio::process::Child, grace: Duration) {
    #[cfg(unix)]
    {
        let signaled = match child.id() {
            Some(pid) => {
                // SAFETY: `pid` is the live child process this supervisor
                // spawned; kill(2) with SIGINT has no memory-safety
                // preconditions and errors (ESRCH) are handled by the fallback.
                unsafe { libc::kill(pid as libc::pid_t, libc::SIGINT) == 0 }
            }
            None => false,
        };
        if signaled {
            let deadline = tokio::time::Instant::now() + grace;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) => {}
                    Err(_) => break,
                }
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(CHILD_POLL_INTERVAL).await;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = grace;
    let _ = child.start_kill();
    let _ = child.wait().await;
}

fn spawn_reader<R: AsyncRead + Unpin + Send + 'static>(
    mut reader: R,
    ring: Arc<Ring>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = [0u8; 32 * 1024];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    ring.write(&buf[..n]);
                }
                Err(_) => break,
            }
        }
    })
}

/// `startByUser`: start and leave the autoconnect marker when it succeeded.
pub async fn start_by_user(engine: &Engine, paths: &Paths) -> Result<(), String> {
    engine.start().await?;
    let _ = write_file_mode(&paths.marker(), b"", 0o600);
    Ok(())
}

/// `stopByUser`: remove the marker and stop the engine.
pub async fn stop_by_user(engine: &Engine, paths: &Paths) {
    let _ = std::fs::remove_file(paths.marker());
    engine.stop().await;
}

/// `readSettings`: decode `settings.base64` into a JSON object (empty map on
/// any error).
pub fn read_settings(paths: &Paths) -> Map<String, Value> {
    let raw = match std::fs::read(paths.settings_file()) {
        Ok(b) => b,
        Err(_) => return Map::new(),
    };
    let text = String::from_utf8_lossy(&raw);
    let trimmed = text.trim();
    let Ok(dec) = b64_std_decode(trimmed) else {
        return Map::new();
    };
    match serde_json::from_slice::<Value>(&dec) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

fn setting_bool(settings: &Map<String, Value>, key: &str) -> bool {
    matches!(settings.get(key), Some(Value::Bool(true)))
}

/// `upstreamIface`: the interface chosen on the Network tab, or `""` for
/// automatic. A saved interface that is not up right now also means
/// automatic, as on Android.
pub fn upstream_iface(paths: &Paths) -> String {
    let settings = read_settings(paths);
    upstream_iface_from(&settings, crate::net::iface_is_up)
}

fn upstream_iface_from(settings: &Map<String, Value>, is_up: impl Fn(&str) -> bool) -> String {
    let name = match settings.get("upstreamIface") {
        Some(Value::String(s)) => s.as_str(),
        _ => "",
    };
    if name.is_empty() || name == "auto" || name == TUN_NAME {
        return String::new();
    }
    if !is_up(name) {
        return String::new();
    }
    name.to_string()
}

/// `buildRunConfig`: read `config.v3.json`, patch it for a self-managed TUN
/// and write `config.run.json`. `enableIPv6` is read from settings with Go's
/// strict bool assertion (absent or non-bool means off).
pub fn build_run_config(paths: &Paths) -> Result<PathBuf, String> {
    let ipv6 = setting_bool(&read_settings(paths), "enableIPv6");
    build_run_config_with(paths, ipv6)
}

pub fn build_run_config_with(paths: &Paths, ipv6: bool) -> Result<PathBuf, String> {
    let raw = std::fs::read(paths.config_v3())
        .map_err(|_| "no config yet: select a node first".to_string())?;
    let settings = read_settings(paths);
    let mut excluded: Vec<String> = Vec::new();
    if setting_bool(&settings, "excludeApps") {
        if let Ok(list) = std::fs::read(paths.data_path("excludelist.txt")) {
            let text = String::from_utf8_lossy(&list).replace('\r', "");
            excluded = text.split_whitespace().map(str::to_string).collect();
        }
    }
    let upstream = upstream_iface_from(&settings, crate::net::iface_is_up);
    let out = patch_config(&raw, &excluded, ipv6, &upstream)?;
    let p = paths.config_run();
    write_file_mode(&p, &out, 0o600).map_err(|e| e.to_string())?;
    Ok(p)
}

/// `patchConfig`: turn the WebUI's config (written for a TUN whose routes
/// Android sets up) into one where Xray manages the routes itself.
/// `config.v3.json` is left untouched.
pub fn patch_config(
    raw: &[u8],
    excluded: &[String],
    ipv6: bool,
    upstream_iface: &str,
) -> Result<Vec<u8>, String> {
    let mut cfg = match serde_json::from_slice::<Value>(raw) {
        Ok(Value::Object(m)) => Value::Object(m),
        Ok(Value::Null) => return Err("the config has no tun inbound".to_string()),
        Ok(_) => {
            return Err(
                "json: cannot unmarshal value into Go value of type map[string]interface {}"
                    .to_string(),
            )
        }
        Err(e) => return Err(e.to_string()),
    };
    let mut tun_tag = String::new();
    if let Some(Value::Array(inbounds)) = cfg.get_mut("inbounds") {
        for v in inbounds.iter_mut() {
            let Some(in_map) = v.as_object_mut() else {
                continue;
            };
            if in_map.get("protocol").and_then(Value::as_str) != Some("tun") {
                continue;
            }
            tun_tag = in_map
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if !matches!(in_map.get("settings"), Some(Value::Object(_))) {
                in_map.insert("settings".to_string(), Value::Object(Map::new()));
            }
            let Some(Value::Object(s)) = in_map.get_mut("settings") else {
                continue;
            };
            s.insert("name".to_string(), Value::String(TUN_NAME.to_string()));
            // Two halves instead of /0: they win over an existing default
            // route whatever its metric.
            let mut gateway = vec![Value::String("198.18.0.1/16".to_string())];
            let mut routes = vec![
                Value::String("0.0.0.0/1".to_string()),
                Value::String("128.0.0.0/1".to_string()),
            ];
            if has_ipv6() {
                // v6 addresses and routes fail on hosts with IPv6 disabled.
                // Routed into the TUN even with IPv6 off, so that it is
                // dropped there instead of leaking.
                routes.push(Value::String("::/1".to_string()));
                routes.push(Value::String("8000::/1".to_string()));
                if ipv6 {
                    // Same addresses as on Android; the global-looking one
                    // makes apps willing to use IPv6.
                    gateway.push(Value::String("fdfe:dcba:9876::1/64".to_string()));
                    gateway.push(Value::String("2001:db8:7872:6179::1/64".to_string()));
                }
            }
            s.insert("gateway".to_string(), Value::Array(gateway));
            s.insert(
                "dns".to_string(),
                Value::Array(vec![Value::String("1.1.1.1".to_string())]),
            );
            s.insert("autoSystemRoutingTable".to_string(), Value::Array(routes));
            let outbounds_iface = if upstream_iface.is_empty() {
                "auto"
            } else {
                upstream_iface
            };
            s.insert(
                "autoOutboundsInterface".to_string(),
                Value::String(outbounds_iface.to_string()),
            );
            s.insert(
                "autoSystemWfpBlockLeak".to_string(),
                Value::Array(vec![
                    Value::String("dns".to_string()),
                    Value::String("misconfigtun".to_string()),
                ]),
            );
        }
    }
    if tun_tag.is_empty() {
        return Err("the config has no tun inbound".to_string());
    }
    if !excluded.is_empty() {
        let Some(cfg_map) = cfg.as_object_mut() else {
            return Err("the config has no tun inbound".to_string());
        };
        if !matches!(cfg_map.get("routing"), Some(Value::Object(_))) {
            cfg_map.insert("routing".to_string(), Value::Object(Map::new()));
        }
        let Some(Value::Object(rt)) = cfg_map.get_mut("routing") else {
            return Err("invalid routing".to_string());
        };
        let mut rules: Vec<Value> = match rt.get("rules") {
            Some(Value::Array(a)) => a.clone(),
            _ => Vec::new(),
        };
        let rule = json!({
            "type": "field",
            "inboundTag": [tun_tag],
            "process": excluded,
            "outboundTag": "direct"
        });
        // After the DNS hijack rules, so excluded apps still resolve.
        let mut i = 0;
        while i < rules.len() {
            let Some(m) = rules[i].as_object() else {
                break;
            };
            match m.get("port") {
                None | Some(Value::Null) => break,
                Some(p) if is_port_53(p) => i += 1,
                Some(_) => break,
            }
        }
        rules.insert(i, rule);
        rt.insert("rules".to_string(), Value::Array(rules));
    }
    if !ipv6 {
        let Some(cfg_map) = cfg.as_object_mut() else {
            return Err("the config has no tun inbound".to_string());
        };
        drop_ipv6(cfg_map, &tun_tag);
    }
    Ok(go_marshal_pretty(&cfg).into_bytes())
}

/// `dropIPv6`: makes "drop all IPv6 from the TUN" the first rule, like
/// `NonRootEnv.dropIpv6`.
fn drop_ipv6(cfg: &mut Map<String, Value>, tun_tag: &str) {
    // A Professional-mode config may lack the outbound; the traffic would
    // then take the default one.
    let outs: Vec<Value> = match cfg.get("outbounds") {
        Some(Value::Array(a)) => a.clone(),
        _ => Vec::new(),
    };
    let has_drop = outs.iter().any(|v| {
        v.as_object()
            .and_then(|o| o.get("tag"))
            .and_then(Value::as_str)
            == Some("drop")
    });
    if !has_drop {
        let mut new_outs = outs;
        new_outs.push(json!({
            "tag": "drop",
            "protocol": "freedom",
            "settings": {
                "firewall": [{"action": "block", "delay": 0, "logLevel": "none"}]
            }
        }));
        cfg.insert("outbounds".to_string(), Value::Array(new_outs));
    }
    if !matches!(cfg.get("routing"), Some(Value::Object(_))) {
        cfg.insert("routing".to_string(), Value::Object(Map::new()));
    }
    let Some(Value::Object(rt)) = cfg.get_mut("routing") else {
        return;
    };
    let mut rules: Vec<Value> = match rt.get("rules") {
        Some(Value::Array(a)) => a.clone(),
        _ => Vec::new(),
    };
    let rule = json!({
        "type": "field",
        "inboundTag": [tun_tag],
        "ip": ["::/0"],
        "outboundTag": "drop"
    });
    rules.insert(0, rule);
    rt.insert("rules".to_string(), Value::Array(rules));
}

pub fn has_ipv6() -> bool {
    std::net::TcpListener::bind("[::1]:0").is_ok()
}

fn is_port_53(v: &Value) -> bool {
    match v {
        Value::String(s) => s == "53",
        Value::Number(n) => n.to_string() == "53",
        _ => false,
    }
}

/// `bindOutbounds`: make a probe engine dial through the real interface so
/// the running TUN does not capture it.
pub fn bind_outbounds(raw: &[u8], iface: &str) -> Vec<u8> {
    if iface.is_empty() {
        return raw.to_vec();
    }
    let mut cfg = match serde_json::from_slice::<Value>(raw) {
        Ok(Value::Object(m)) => m,
        Ok(Value::Null) => return b"null".to_vec(),
        _ => return raw.to_vec(),
    };
    if let Some(Value::Array(outs)) = cfg.get_mut("outbounds") {
        for v in outs.iter_mut() {
            let Some(o) = v.as_object_mut() else {
                continue;
            };
            if matches!(
                o.get("protocol").and_then(Value::as_str),
                Some("blackhole" | "loopback" | "dns")
            ) {
                continue;
            }
            if !matches!(o.get("streamSettings"), Some(Value::Object(_))) {
                o.insert("streamSettings".to_string(), Value::Object(Map::new()));
            }
            let Some(Value::Object(ss)) = o.get_mut("streamSettings") else {
                continue;
            };
            if !matches!(ss.get("sockopt"), Some(Value::Object(_))) {
                ss.insert("sockopt".to_string(), Value::Object(Map::new()));
            }
            let Some(Value::Object(so)) = ss.get_mut("sockopt") else {
                continue;
            };
            let set_interface = match so.get("dialerProxy") {
                None | Some(Value::Null) => true,
                Some(Value::String(s)) if s.is_empty() => true,
                _ => false,
            };
            if set_interface {
                so.insert("interface".to_string(), Value::String(iface.to_string()));
            }
        }
    }
    go_marshal_compact(&Value::Object(cfg)).into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::b64_std_encode;
    use tempfile::tempdir;

    #[test]
    fn patch_config_matches_go_engine_test() {
        let input = r#"{"inbounds":[{"tag":"tun-in","protocol":"tun","settings":{"mtu":1350}}],
	"routing":{"rules":[{"port":"53","outboundTag":"dns-out"},{"outboundTag":"proxy"}]}}"#;
        let out = patch_config(input.as_bytes(), &["game.exe".to_string()], true, "").unwrap();
        let c: Value = serde_json::from_slice(&out).unwrap();
        let settings = &c["inbounds"][0]["settings"];
        assert_eq!(settings["autoOutboundsInterface"], "auto");
        assert_eq!(settings["mtu"], 1350);
        assert_eq!(settings["name"], "xraytun0");
        let mut gateway = vec![json!("198.18.0.1/16")];
        let mut routes = vec![json!("0.0.0.0/1"), json!("128.0.0.0/1")];
        if has_ipv6() {
            gateway.push(json!("fdfe:dcba:9876::1/64"));
            gateway.push(json!("2001:db8:7872:6179::1/64"));
            routes.push(json!("::/1"));
            routes.push(json!("8000::/1"));
        }
        assert_eq!(settings["gateway"], Value::Array(gateway));
        assert_eq!(settings["dns"], json!(["1.1.1.1"]));
        assert_eq!(settings["autoSystemRoutingTable"], Value::Array(routes));
        assert_eq!(
            settings["autoSystemWfpBlockLeak"],
            json!(["dns", "misconfigtun"])
        );
        let rules = c["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0]["outboundTag"], "dns-out");
        assert_eq!(rules[1]["outboundTag"], "direct");
        assert_eq!(rules[1]["inboundTag"], json!(["tun-in"]));
        assert_eq!(rules[1]["process"], json!(["game.exe"]));
        assert_eq!(rules[1]["type"], "field");
        assert_eq!(rules[2]["outboundTag"], "proxy");
    }

    #[test]
    fn patch_config_ipv6_gateway_and_sorted_pretty_output() {
        let input = r#"{"inbounds":[{"tag":"t","protocol":"tun"}],"routing":{"rules":[{"port":53},{"port":"53","x":1},{"port":"54","x":2}]}}"#;
        let out = patch_config(input.as_bytes(), &["a.exe".to_string()], true, "").unwrap();
        let text = String::from_utf8(out.clone()).unwrap();
        assert!(!text.ends_with('\n'));
        assert!(text.starts_with("{\n  \"inbounds\": [\n"));
        let c: Value = serde_json::from_slice(&out).unwrap();
        let settings = &c["inbounds"][0]["settings"];
        if has_ipv6() {
            assert_eq!(
                settings["gateway"],
                json!([
                    "198.18.0.1/16",
                    "fdfe:dcba:9876::1/64",
                    "2001:db8:7872:6179::1/64"
                ])
            );
            assert_eq!(
                settings["autoSystemRoutingTable"],
                json!(["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"])
            );
        } else {
            assert_eq!(settings["gateway"], json!(["198.18.0.1/16"]));
            assert_eq!(
                settings["autoSystemRoutingTable"],
                json!(["0.0.0.0/1", "128.0.0.0/1"])
            );
        }
        let rules = c["routing"]["rules"].as_array().unwrap();
        // Both leading port-53 rules are skipped; inserted before the port 54 rule.
        assert_eq!(rules.len(), 4);
        assert_eq!(rules[2]["outboundTag"], "direct");
        assert_eq!(rules[3]["port"], "54");
    }

    #[test]
    fn patch_config_ipv6_off_on_matches_go_test() {
        let input = br#"{"inbounds":[{"tag":"tun-in","protocol":"tun"}]}"#;
        for on in [false, true] {
            let out = patch_config(input, &[], on, "").unwrap();
            let s = String::from_utf8(out).unwrap();
            let v6 = has_ipv6();
            assert_eq!(
                s.contains("2001:db8:7872:6179::1/64"),
                on && v6,
                "{on}: {s}"
            );
            assert_eq!(s.contains("fdfe:dcba:9876::1/64"), on && v6, "{on}: {s}");
            assert_eq!(s.contains(r#""outboundTag": "drop""#), !on, "{on}: {s}");
            assert_eq!(s.contains("8000::/1"), v6, "{on}: {s}");
        }
    }

    #[test]
    fn drop_ipv6_rule_and_outbound_shape() {
        let input = br#"{"inbounds":[{"tag":"tun1","protocol":"tun"}],"routing":{"rules":[{"outboundTag":"proxy"}]}}"#;
        let out = patch_config(input, &[], false, "").unwrap();
        let c: Value = serde_json::from_slice(&out).unwrap();
        let rules = c["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(
            rules[0],
            json!({
                "type": "field",
                "inboundTag": ["tun1"],
                "ip": ["::/0"],
                "outboundTag": "drop"
            })
        );
        assert_eq!(rules[1]["outboundTag"], "proxy");
        let outs = c["outbounds"].as_array().unwrap();
        assert_eq!(outs.len(), 1);
        assert_eq!(outs[0]["tag"], "drop");
        assert_eq!(outs[0]["protocol"], "freedom");
        assert_eq!(
            outs[0]["settings"]["firewall"],
            json!([{"action": "block", "delay": 0, "logLevel": "none"}])
        );

        // Existing outbounds (without drop) are kept and drop is appended;
        // an existing drop outbound is not duplicated.
        let input2 = br#"{"inbounds":[{"tag":"t","protocol":"tun"}],"outbounds":[{"tag":"proxy","protocol":"vless"}],"routing":{"rules":[{"outboundTag":"proxy"}]}}"#;
        let c2: Value =
            serde_json::from_slice(&patch_config(input2, &[], false, "").unwrap()).unwrap();
        let outs2 = c2["outbounds"].as_array().unwrap();
        assert_eq!(outs2.len(), 2);
        assert_eq!(outs2[0]["tag"], "proxy");
        assert_eq!(outs2[1]["tag"], "drop");

        let input3 = br#"{"inbounds":[{"tag":"t","protocol":"tun"}],"outbounds":[{"tag":"drop","protocol":"blackhole"}],"routing":{"rules":[]}}"#;
        let c3: Value =
            serde_json::from_slice(&patch_config(input3, &[], false, "").unwrap()).unwrap();
        let outs3 = c3["outbounds"].as_array().unwrap();
        assert_eq!(outs3.len(), 1);
        assert_eq!(outs3[0]["protocol"], "blackhole");
        assert_eq!(c3["routing"]["rules"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn patch_config_uses_upstream_interface_when_given() {
        let input = br#"{"inbounds":[{"tag":"t","protocol":"tun"}]}"#;
        let out = patch_config(input, &[], true, "eth0").unwrap();
        let c: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            c["inbounds"][0]["settings"]["autoOutboundsInterface"],
            "eth0"
        );
    }

    #[test]
    fn upstream_iface_from_settings_matches_go_rules() {
        let s = |v: Value| -> Map<String, Value> {
            match v {
                Value::Object(m) => m,
                _ => Map::new(),
            }
        };
        let up = |_: &str| true;
        assert_eq!(upstream_iface_from(&Map::new(), up), "");
        assert_eq!(upstream_iface_from(&s(json!({"upstreamIface": 5})), up), "");
        assert_eq!(
            upstream_iface_from(&s(json!({"upstreamIface": ""})), up),
            ""
        );
        assert_eq!(
            upstream_iface_from(&s(json!({"upstreamIface": "auto"})), up),
            ""
        );
        assert_eq!(
            upstream_iface_from(&s(json!({"upstreamIface": "xraytun0"})), up),
            ""
        );
        assert_eq!(
            upstream_iface_from(&s(json!({"upstreamIface": "eth0"})), |_| false),
            ""
        );
        assert_eq!(
            upstream_iface_from(&s(json!({"upstreamIface": "eth0"})), |n| n == "eth0"),
            "eth0"
        );
    }

    #[test]
    fn patch_config_preserves_existing_settings_and_only_touches_tun() {
        let input = r#"{"inbounds":[{"protocol":"socks","tag":"s","settings":{"x":1}},{"protocol":"tun","tag":"tun1","settings":{"mtu":9000}},{"protocol":"tun","tag":"tun2"}],"routing":{"rules":[{"port":"53"},{"port":"53"}]}}"#;
        let out = patch_config(input.as_bytes(), &[], true, "").unwrap();
        let c: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(c["inbounds"][0]["settings"], json!({"x": 1}));
        assert_eq!(c["inbounds"][1]["settings"]["mtu"], 9000);
        assert_eq!(
            c["inbounds"][1]["settings"]["autoOutboundsInterface"],
            "auto"
        );
        assert_eq!(c["inbounds"][2]["settings"]["name"], "xraytun0");
        // With IPv6 on and no excluded apps the routing section is left untouched.
        assert_eq!(c["routing"]["rules"].as_array().unwrap().len(), 2);
        assert!(c.get("outbounds").is_none());
        // go_marshal_pretty sorts keys like Go's json.MarshalIndent of a map.
        assert_eq!(String::from_utf8(out).unwrap(), go_marshal_pretty(&c));
    }

    #[test]
    fn patch_config_sets_interface_after_leading_port53_rules_only() {
        let input = r#"{"inbounds":[{"tag":"t","protocol":"tun"}],"routing":{"rules":[{"port":"53"},{"port":"443"},"not-a-map",{"port":"53"}]}}"#;
        let out = patch_config(input.as_bytes(), &["x".into()], true, "").unwrap();
        let c: Value = serde_json::from_slice(&out).unwrap();
        let rules = c["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 5);
        assert_eq!(rules[0]["port"], "53");
        assert_eq!(rules[1]["outboundTag"], "direct");
        assert_eq!(rules[2]["port"], "443");
        assert_eq!(rules[3], "not-a-map");
        assert_eq!(rules[4]["port"], "53");
    }

    #[test]
    fn patch_config_without_routing_creates_it() {
        let input = r#"{"inbounds":[{"tag":"t","protocol":"tun"}]}"#;
        let out = patch_config(input.as_bytes(), &["x".into()], true, "").unwrap();
        let c: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(c["routing"]["rules"][0]["outboundTag"], "direct");

        // With IPv6 off, routing is still created (for the drop rule even
        // without excluded apps).
        let out = patch_config(input.as_bytes(), &[], false, "").unwrap();
        let c: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(c["routing"]["rules"][0]["outboundTag"], "drop");
    }

    #[test]
    fn patch_config_rejects_missing_tun_and_bad_json() {
        assert_eq!(
            patch_config(br#"{"inbounds":[{"protocol":"socks"}]}"#, &[], false, "").unwrap_err(),
            "the config has no tun inbound"
        );
        assert!(patch_config(b"{not json", &[], false, "").is_err());
        assert_eq!(
            patch_config(b"null", &[], false, "").unwrap_err(),
            "the config has no tun inbound"
        );
    }

    #[test]
    fn patch_config_tag_missing_counts_as_no_tun() {
        // Go's `tunTag, _ = in["tag"].(string)` leaves tunTag empty, and the
        // later `if tunTag == ""` returns "the config has no tun inbound".
        let err =
            patch_config(br#"{"inbounds":[{"protocol":"tun"}]}"#, &[], false, "").unwrap_err();
        assert_eq!(err, "the config has no tun inbound");
    }

    #[test]
    fn is_port_53_matches_go_json_representation() {
        assert!(is_port_53(&json!("53")));
        assert!(is_port_53(&json!(53)));
        assert!(!is_port_53(&json!(53.0)));
        assert!(!is_port_53(&json!("54")));
        assert!(!is_port_53(&json!(null)));
        assert!(!is_port_53(&json!(["53"])));
        assert!(!is_port_53(&json!({"x": "53"})));
    }

    #[test]
    fn build_run_config_reads_settings_and_excludelist() {
        let dir = tempdir().unwrap();
        let paths = Paths::new(
            dir.path().join("w"),
            dir.path().join("data"),
            dir.path().join("xray-rs"),
        );
        std::fs::create_dir_all(&paths.data_dir).unwrap();
        std::fs::write(
            paths.config_v3(),
            r#"{"inbounds":[{"tag":"tun-in","protocol":"tun","settings":{}}],"routing":{"rules":[{"port":"53"},{"outboundTag":"proxy"}]}}"#,
        )
        .unwrap();
        // No settings -> no excludes, enableIPv6 defaults to off (drop rule
        // first, drop outbound appended).
        let p = build_run_config(&paths).unwrap();
        assert_eq!(p, paths.config_run());
        let c: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        let rules = c["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0]["outboundTag"], "drop");
        assert_eq!(rules[0]["ip"], json!(["::/0"]));
        assert_eq!(rules[1]["port"], "53");
        assert_eq!(rules[2]["outboundTag"], "proxy");
        assert_eq!(c["outbounds"][0]["tag"], "drop");

        // enableIPv6 is a strict bool assertion; a string "true" means off.
        let settings = json!({"excludeApps": false, "enableIPv6": "true"});
        write_file_mode(
            &paths.settings_file(),
            b64_std_encode(settings.to_string().as_bytes()).as_bytes(),
            0o600,
        )
        .unwrap();
        let p = build_run_config(&paths).unwrap();
        let c: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(c["routing"]["rules"][0]["outboundTag"], "drop");

        // excludeApps false -> excludelist ignored; enableIPv6 true -> no drop.
        let settings = json!({"excludeApps": false, "enableIPv6": true});
        write_file_mode(
            &paths.settings_file(),
            b64_std_encode(settings.to_string().as_bytes()).as_bytes(),
            0o600,
        )
        .unwrap();
        std::fs::write(
            paths.data_path("excludelist.txt"),
            "game.exe\r\nother.exe\n",
        )
        .unwrap();
        let p = build_run_config(&paths).unwrap();
        let c: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        let rules = c["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["port"], "53");
        assert_eq!(rules[1]["outboundTag"], "proxy");
        assert!(c.get("outbounds").is_none());
        if has_ipv6() {
            assert_eq!(
                c["inbounds"][0]["settings"]["gateway"],
                json!([
                    "198.18.0.1/16",
                    "fdfe:dcba:9876::1/64",
                    "2001:db8:7872:6179::1/64"
                ])
            );
        }

        // excludeApps true -> fields added after port 53 rule.
        let settings = json!({"excludeApps": true, "enableIPv6": true});
        write_file_mode(
            &paths.settings_file(),
            b64_std_encode(settings.to_string().as_bytes()).as_bytes(),
            0o600,
        )
        .unwrap();
        let p = build_run_config(&paths).unwrap();
        let c: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        let rules = c["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[1]["outboundTag"], "direct");
        assert_eq!(rules[1]["process"], json!(["game.exe", "other.exe"]));

        // A saved upstream interface that exists and is up overrides "auto".
        if let Some(iface) = crate::net::iface_names().into_iter().next() {
            let settings = json!({"enableIPv6": true, "upstreamIface": iface});
            write_file_mode(
                &paths.settings_file(),
                b64_std_encode(settings.to_string().as_bytes()).as_bytes(),
                0o600,
            )
            .unwrap();
            let p = build_run_config(&paths).unwrap();
            let c: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
            assert_eq!(
                c["inbounds"][0]["settings"]["autoOutboundsInterface"],
                iface
            );
        }

        // build_run_config_with still takes the IPv6 switch directly.
        let p = build_run_config_with(&paths, false).unwrap();
        let c: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(c["routing"]["rules"][0]["outboundTag"], "drop");
    }

    #[test]
    fn build_run_config_errors_when_config_missing() {
        let dir = tempdir().unwrap();
        let paths = Paths::new(
            dir.path().join("w"),
            dir.path().join("data"),
            dir.path().join("xray-rs"),
        );
        std::fs::create_dir_all(&paths.data_dir).unwrap();
        assert_eq!(
            build_run_config(&paths).unwrap_err(),
            "no config yet: select a node first"
        );
        assert_eq!(
            build_run_config_with(&paths, false).unwrap_err(),
            "no config yet: select a node first"
        );
    }

    #[test]
    fn read_settings_handles_bad_base64_and_invalid_json() {
        let dir = tempdir().unwrap();
        let paths = Paths::new(
            dir.path().join("w"),
            dir.path().join("data"),
            dir.path().join("xray-rs"),
        );
        std::fs::create_dir_all(&paths.data_dir).unwrap();
        assert!(read_settings(&paths).is_empty());
        write_file_mode(&paths.settings_file(), b"not base64!", 0o600).unwrap();
        assert!(read_settings(&paths).is_empty());
        let settings = json!({"excludeApps": true, "mtu": 1400});
        let encoded = b64_std_encode(settings.to_string().as_bytes());
        write_file_mode(
            &paths.settings_file(),
            format!("  {encoded}\r\n").as_bytes(),
            0o600,
        )
        .unwrap();
        let got = read_settings(&paths);
        assert_eq!(got.get("excludeApps"), Some(&Value::Bool(true)));
        assert_eq!(got.get("mtu"), Some(&json!(1400)));
    }

    #[test]
    fn bind_outbounds_ports_go_feature_test() {
        let out = bind_outbounds(
            br#"{"outbounds":[{"protocol":"vless"},{"protocol":"vless","streamSettings":{"sockopt":{"dialerProxy":"x"}}}]}"#,
            "eth9",
        );
        let text = String::from_utf8(out.clone()).unwrap();
        assert_eq!(text.matches(r#""interface":"eth9""#).count(), 1);
        let c: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            c["outbounds"][0]["streamSettings"]["sockopt"]["interface"],
            "eth9"
        );
        assert_eq!(
            c["outbounds"][1]["streamSettings"]["sockopt"]["dialerProxy"],
            "x"
        );
        assert!(c["outbounds"][1]["streamSettings"]["sockopt"]
            .get("interface")
            .is_none());
    }

    #[test]
    fn bind_outbounds_edge_cases() {
        let raw = br#"{"outbounds":[{"protocol":"blackhole"},{"protocol":"loopback"},{"protocol":"dns"},{"protocol":"trojan","streamSettings":{"sockopt":{"dialerProxy":""}}},{"protocol":"ss"}]}"#;
        let out = bind_outbounds(raw, "eth0");
        let c: Value = serde_json::from_slice(&out).unwrap();
        assert!(c["outbounds"][0].get("streamSettings").is_none());
        assert!(c["outbounds"][1].get("streamSettings").is_none());
        assert!(c["outbounds"][2].get("streamSettings").is_none());
        assert_eq!(
            c["outbounds"][3]["streamSettings"]["sockopt"]["interface"],
            "eth0"
        );
        assert_eq!(
            c["outbounds"][4]["streamSettings"]["sockopt"]["interface"],
            "eth0"
        );

        // Empty iface or invalid JSON returns the input unchanged.
        assert_eq!(bind_outbounds(raw, ""), raw.to_vec());
        assert_eq!(bind_outbounds(b"not json", "eth0"), b"not json".to_vec());
        assert_eq!(bind_outbounds(b"[]", "eth0"), b"[]".to_vec());
        assert_eq!(bind_outbounds(b"null", "eth0"), b"null".to_vec());
        // Output is compact, sorted JSON.
        assert_eq!(
            String::from_utf8(bind_outbounds(br#"{"outbounds":[],"z":1,"a":2}"#, "eth0")).unwrap(),
            r#"{"a":2,"outbounds":[],"z":1}"#
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_child_uses_sigint_before_kill() {
        use tokio::io::AsyncBufReadExt as _;
        let mut cmd = tokio::process::Command::new("sh");
        cmd.args([
            "-c",
            "trap 'exit 0' INT; echo ready; while true; do sleep 0.05; done",
        ]);
        cmd.stdout(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let mut stdout = tokio::io::BufReader::new(child.stdout.take().unwrap());
        let mut ready = String::new();
        stdout.read_line(&mut ready).await.unwrap();
        assert_eq!(ready.trim(), "ready");
        let started = tokio::time::Instant::now();
        stop_child(&mut child, Duration::from_secs(5)).await;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "SIGINT should stop a cooperative child quickly"
        );
        assert!(matches!(child.try_wait(), Ok(Some(_))));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_child_kills_after_grace_when_sigint_is_ignored() {
        use tokio::io::AsyncBufReadExt as _;
        let mut cmd = tokio::process::Command::new("sh");
        cmd.args([
            "-c",
            "trap '' INT; echo ready; while true; do sleep 0.05; done",
        ]);
        cmd.stdout(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let mut stdout = tokio::io::BufReader::new(child.stdout.take().unwrap());
        let mut ready = String::new();
        stdout.read_line(&mut ready).await.unwrap();
        assert_eq!(ready.trim(), "ready");
        let started = tokio::time::Instant::now();
        stop_child(&mut child, Duration::from_millis(150)).await;
        assert!(started.elapsed() >= Duration::from_millis(120));
        assert!(matches!(child.try_wait(), Ok(Some(_))));
    }
}
