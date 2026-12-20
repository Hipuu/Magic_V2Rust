//! Port of `RemoteEngine.java`, `RemoteRootEngine.java` and `RemoteProbes.java`:
//! what the remote API may ask of the device.
//!
//! Everything the API needs from the operating system goes through the
//! [`RemoteEngine`] trait (and [`RemoteProbes`]' [`ProbeOps`] for the probe
//! processes), so the API and HTTP layers can be tested on the host with
//! in-memory fakes and without running any process or touching the network.
//!
//! * [`RemoteEngine`] mirrors `RemoteEngine.java`; its default methods are the
//!   Java default methods (socket tcping/resolve, Xray log file handling, the
//!   "not available" fallbacks for the Android-only `HttpBridge` /
//!   `RemotePackages` bridges that are wired in by the Android layer).
//! * [`RemoteRootEngine`] mirrors `RemoteRootEngine.java`: it runs
//!   `<moddir>/bin/xhuskydg_helper proxy_control <verb>` and friends as an
//!   argument vector (never a shell), drains both pipes on their own threads
//!   with a 1 MB cap, and kills the process on timeout (exit code 124).
//! * [`RemoteProbes`] mirrors `RemoteProbes.java`: throw-away probe processes
//!   per test slot with a time limit, stale-process sweep and the `obsprobe`
//!   helper call.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

pub const OUTPUT_CAP: usize = 1 << 20;

/// `RemoteEngine.Result`: exit code, stdout and stderr (never null).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EngineResult {
    pub code: i32,
    pub out: String,
    pub err: String,
}

impl EngineResult {
    pub fn new(code: i32, out: impl Into<String>, err: impl Into<String>) -> Self {
        Self {
            code,
            out: out.into(),
            err: err.into(),
        }
    }
}

/// What the remote API may ask of the device. Two implementations in Java:
/// `RemoteRootEngine` (root daemon) and the app's own one for non-root mode;
/// both are just this trait here, with the Android-specific parts (HTTP
/// client, installed packages, icon rendering, DnsRefresh) as overridable
/// methods.
pub trait RemoteEngine: Send + Sync {
    /// `"root"` or `"nonroot"`.
    fn mode(&self) -> String;
    fn moddir(&self) -> PathBuf;
    fn datadir(&self) -> PathBuf;
    /// Runtime directory of the native service (`<stub>/run`); `None` in
    /// non-root mode.
    fn rundir(&self) -> Option<PathBuf>;

    /// One of `PROXY_VERBS`; the caller has already checked the name.
    fn proxy(&self, verb: &str) -> EngineResult;

    /// One of the fixed traffic-monitor verbs with at most two MAC/number
    /// arguments, already validated.
    fn traffic(&self, verb_with_args: &str) -> EngineResult;

    /// `ip -o addr show` style dump of the underlying network, or `""`.
    fn addr_info(&self) -> String;

    /// Xray's log as a plain file (`<files>/stubs/logs/xray.log`).
    fn xray_log_file(&self) -> PathBuf {
        let datadir = self.datadir();
        let abs = std::path::absolute(&datadir).unwrap_or(datadir);
        let parent = abs.parent().map(Path::to_path_buf).unwrap_or_default();
        parent.join("stubs").join("logs").join("xray.log")
    }

    /// Newest lines of Xray's log when it is not a file (root: the service's
    /// ring buffer); `None` = read the file.
    fn xray_log(&self, _lines: i32) -> Option<EngineResult> {
        None
    }

    fn xray_log_clear(&self) -> EngineResult {
        match fs::File::create(self.xray_log_file()) {
            Ok(_) => EngineResult::new(0, "", ""),
            Err(e) => EngineResult::new(1, "", e.to_string()),
        }
    }

    /// `"127.x.y.z:port"` of the engine's SOCKS5 test inbound.
    fn socks_loopback(&self) -> String;

    /// Called after the credentials or the listen address changed from the API.
    fn on_config_changed(&self) {}

    /// Resolves a host name to its addresses (`RemoteEngine.resolve`). The
    /// default uses the system resolver; root mode injects `DnsRefresh`'s
    /// `resolveForTcping` on Android.
    fn resolve(&self, host: &str) -> EngineResult {
        use std::net::ToSocketAddrs;
        match (host, 0u16).to_socket_addrs() {
            Ok(addrs) => {
                let mut ips: Vec<String> = Vec::new();
                for a in addrs {
                    let s = a.ip().to_string();
                    if !ips.contains(&s) {
                        ips.push(s);
                    }
                }
                EngineResult::new(0, ips.join(","), "")
            }
            Err(e) => EngineResult::new(1, "", e.to_string()),
        }
    }

    /// Times one TCP handshake to the first reachable host of `hosts`; `out`
    /// is the time in ms (>= 1), or -1 when nothing connected.
    fn tcping(&self, hosts: &str, port: i32, timeout_ms: i32) -> EngineResult {
        use std::net::{TcpStream, ToSocketAddrs};
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(0) as u64);
        for h in hosts.split(',') {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let left_ms = deadline.saturating_duration_since(now).as_millis() as u64;
            if left_ms < 1 {
                break;
            }
            let addr = match (h, port as u16).to_socket_addrs() {
                Ok(mut it) => match it.next() {
                    Some(a) => a,
                    None => continue,
                },
                Err(_) => continue,
            };
            let t0 = Instant::now();
            if TcpStream::connect_timeout(&addr, Duration::from_millis(left_ms)).is_ok() {
                let ms = ((t0.elapsed().as_nanos() / 1_000_000) as i64).max(1);
                return EngineResult::new(0, ms.to_string(), "");
            }
        }
        EngineResult::new(1, "-1", "")
    }

    /// One HTTP request made by the app's HTTP client; `options_json` has
    /// already been reduced to the allowed options by `RemoteApi`. `out` is
    /// the body, `err` the result meta JSON.
    fn http(&self, _options_json: &str) -> EngineResult {
        EngineResult::new(
            1,
            "",
            "{\"ok\":false,\"error\":\"HTTP client not available\"}",
        )
    }

    /// Downloads into `dest` with the app's HTTP client; same result shape as
    /// [`Self::http`], `out` is the file path on success.
    fn download(&self, _options_json: &str, _dest: &Path) -> EngineResult {
        EngineResult::new(
            1,
            "",
            "{\"ok\":false,\"error\":\"HTTP client not available\"}",
        )
    }

    /// JSON array of the installed apps
    /// (`{packageName, appLabel, isSystem, uid, versionName, versionCode}`).
    fn apps_json(&self) -> String {
        "[]".to_string()
    }

    /// The app's icon as PNG, or `None`.
    fn app_icon(&self, _pkg: &str) -> Option<Vec<u8>> {
        None
    }

    /// A geo database was just written: make it readable for the engine.
    fn geo_finalize(&self, f: &Path) {
        default_geo_finalize(f);
    }

    // ---- node probes (Check HTTP / Check IP): a throw-away xray per node, root mode only

    fn probe_start(&self, _slot: i32, _config_json: &str) -> EngineResult {
        EngineResult::new(501, "", "node probes need root mode")
    }

    fn probe_obs(&self, _slot: i32, _config_json: &str, _wait_ms: i32) -> EngineResult {
        EngineResult::new(501, "", "node probes need root mode")
    }

    fn probe_stop(&self, _handle: &str) {}

    fn probe_socks(&self, _addr: &str) -> bool {
        false
    }
}

/// `RemoteEngine.geoFinalize` default: readable by everyone, writable by the
/// owner.
pub fn default_geo_finalize(f: &Path) {
    #[cfg(unix)]
    if let Ok(meta) = fs::metadata(f) {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = meta.permissions();
        perms.set_mode(perms.mode() | 0o444);
        let _ = fs::set_permissions(f, perms);
    }
    #[cfg(not(unix))]
    let _ = f;
}

// ------------------------------------------------------------------ process exec

fn spawn_drain<R: Read + Send + 'static>(
    mut r: R,
    buf: Arc<Mutex<Vec<u8>>>,
    done: mpsc::Sender<()>,
) {
    std::thread::spawn(move || {
        let mut b = [0u8; 8192];
        loop {
            match r.read(&mut b) {
                Ok(0) => break,
                Ok(n) => {
                    let mut g = buf.lock().unwrap_or_else(|e| e.into_inner());
                    if g.len() < OUTPUT_CAP {
                        g.extend_from_slice(&b[..n]);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = done.send(());
    });
}

/// `RemoteRootEngine.exec`: runs argv directly (no shell), stdin closed, both
/// pipes drained on their own threads (capped at 1 MB), killed after the
/// timeout (code 124, err "timed out"). A spawn failure is code 127.
pub fn exec_process(timeout_ms: u64, argv: &[String]) -> EngineResult {
    if argv.is_empty() {
        return EngineResult::new(127, "", "empty argv");
    }
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return EngineResult::new(127, "", e.to_string()),
    };
    let out_buf = Arc::new(Mutex::new(Vec::new()));
    let err_buf = Arc::new(Mutex::new(Vec::new()));
    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    if let Some(stdout) = child.stdout.take() {
        spawn_drain(stdout, out_buf.clone(), out_tx);
    } else {
        let _ = out_tx.send(());
    }
    if let Some(stderr) = child.stderr.take() {
        spawn_drain(stderr, err_buf.clone(), err_tx);
    } else {
        let _ = err_tx.send(());
    }
    let snapshot = |buf: &Arc<Mutex<Vec<u8>>>| -> String {
        let g = buf.lock().unwrap_or_else(|e| e.into_inner());
        String::from_utf8_lossy(&g).into_owned()
    };
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let _ = out_rx.recv_timeout(Duration::from_millis(1000));
                let _ = err_rx.recv_timeout(Duration::from_millis(500));
                return EngineResult::new(
                    status.code().unwrap_or(127),
                    snapshot(&out_buf),
                    snapshot(&err_buf),
                );
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_rx.recv_timeout(Duration::from_millis(500));
                    let _ = err_rx.recv_timeout(Duration::from_millis(500));
                    return EngineResult::new(124, snapshot(&out_buf), "timed out");
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return EngineResult::new(127, "", e.to_string());
            }
        }
    }
}

// ------------------------------------------------------------------ probes

pub const PROBE_TTL_MS: u64 = 40_000;
pub const PROBE_SLOTS: i32 = 16;

/// A started probe process; `kill` is `Process.destroyForcibly`.
pub trait ProbeProcess: Send + Sync {
    fn kill(&self);
}

/// Operating-system operations of [`RemoteProbes`], injectable for tests.
pub trait ProbeOps: Send + Sync {
    fn can_execute(&self, path: &Path) -> bool;
    /// Starts a probe process: `argv[0]` is the program, `argv[1..]` its
    /// arguments; `env` is `XRAY_LOCATION_ASSET` when set. stdin/stdout/stderr
    /// are `/dev/null`.
    fn spawn(
        &self,
        argv: &[String],
        env: Option<(&'static str, String)>,
    ) -> std::io::Result<Box<dyn ProbeProcess>>;
    /// Runs the helper (`obsprobe`, `kill`) with a timeout, like
    /// `exec_process`.
    fn run(&self, argv: &[String], timeout_ms: u64) -> EngineResult;
    /// Kills processes left behind by an earlier run whose cmdline contains
    /// `needle` and `run` (`/proc` scan on Unix; no-op elsewhere).
    fn kill_stale(&self, _needle: &str) {}
}

struct ChildProcess {
    child: Mutex<Child>,
}

impl ProbeProcess for ChildProcess {
    fn kill(&self) {
        let mut c = self.child.lock().unwrap_or_else(|e| e.into_inner());
        let _ = c.kill();
        let _ = c.wait();
    }
}

/// Default [`ProbeOps`]: real processes via `std::process`.
pub struct SystemProbeOps;

impl ProbeOps for SystemProbeOps {
    fn can_execute(&self, path: &Path) -> bool {
        let Ok(meta) = fs::metadata(path) else {
            return false;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            meta.is_file() && meta.permissions().mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        {
            meta.is_file()
        }
    }

    fn spawn(
        &self,
        argv: &[String],
        env: Option<(&'static str, String)>,
    ) -> std::io::Result<Box<dyn ProbeProcess>> {
        if argv.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "empty argv",
            ));
        }
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some((k, v)) = env {
            cmd.env(k, v);
        }
        let child = cmd.spawn()?;
        Ok(Box::new(ChildProcess {
            child: Mutex::new(child),
        }))
    }

    fn run(&self, argv: &[String], timeout_ms: u64) -> EngineResult {
        exec_process(timeout_ms, argv)
    }

    fn kill_stale(&self, needle: &str) {
        #[cfg(unix)]
        {
            if let Ok(procs) = fs::read_dir("/proc") {
                for p in procs.flatten() {
                    let name = p.file_name();
                    let name = name.to_string_lossy();
                    if name.is_empty() || !name.chars().all(|c| c.is_ascii_digit()) {
                        continue;
                    }
                    let cmdline = p.path().join("cmdline");
                    if let Ok(bytes) = fs::read(&cmdline) {
                        let cmd: String = bytes.iter().map(|&b| b as char).collect();
                        if cmd.contains(needle) && cmd.contains("run") {
                            let argv =
                                vec!["kill".to_string(), "-9".to_string(), name.into_owned()];
                            let _ = exec_process(2000, &argv);
                        }
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = needle;
        }
    }
}

struct Probe {
    slot: i32,
    proc: Box<dyn ProbeProcess>,
    cfg: PathBuf,
    addr: String,
}

#[derive(Default)]
struct ProbeState {
    probes: HashMap<String, Probe>,
    swept: bool,
}

/// Self-reference slot so the reaper thread can keep a `Weak<ProbeShared>`
/// without keeping the manager alive.
struct WeakSlot(std::sync::OnceLock<Weak<ProbeShared>>);

struct ProbeShared {
    xray: PathBuf,
    helper: PathBuf,
    cfg_dir: PathBuf,
    assets: Arc<dyn Fn() -> Option<PathBuf> + Send + Sync>,
    ttl_ms: u64,
    ops: Arc<dyn ProbeOps>,
    run_as_xray_uid: AtomicBool,
    state: Mutex<ProbeState>,
    weak_slot: WeakSlot,
}

impl ProbeShared {
    fn stop(&self, handle: &str) {
        let removed = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.probes.remove(handle)
        };
        if let Some(p) = removed {
            p.proc.kill();
            let _ = fs::remove_file(&p.cfg);
        }
    }

    fn stop_all(&self) {
        let handles: Vec<String> = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.probes.keys().cloned().collect()
        };
        for h in handles {
            self.stop(&h);
        }
    }

    fn start(&self, slot: i32, config_json: &str) -> EngineResult {
        if !(0..PROBE_SLOTS).contains(&slot) {
            return EngineResult::new(400, "", "bad slot");
        }
        if !self.ops.can_execute(&self.xray) {
            return EngineResult::new(127, "", "xray not found");
        }
        // sweepStale(): once per run
        let do_sweep = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.swept {
                false
            } else {
                st.swept = true;
                true
            }
        };
        if do_sweep {
            let needle = format!("{}/", self.cfg_dir.to_string_lossy());
            self.ops.kill_stale(&needle);
            if let Ok(entries) = fs::read_dir(&self.cfg_dir) {
                for e in entries.flatten() {
                    let name = e.file_name();
                    if name.to_string_lossy().ends_with(".json") {
                        let _ = fs::remove_file(e.path());
                    }
                }
            }
        }
        // a stale probe on the same slot is replaced
        let same: Vec<String> = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.probes
                .iter()
                .filter(|(_, p)| p.slot == slot)
                .map(|(h, _)| h.clone())
                .collect()
        };
        for h in same {
            self.stop(&h);
        }
        {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.probes.len() >= PROBE_SLOTS as usize {
                return EngineResult::new(429, "", "too many probes");
            }
        }
        let cfg = self.cfg_dir.join(format!("{slot}.json"));
        let _ = fs::create_dir_all(&self.cfg_dir);
        owner_only(&self.cfg_dir, true);
        let _ = fs::remove_file(&cfg);
        let mut file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&cfg)
        {
            Ok(f) => f,
            Err(_) => return EngineResult::new(500, "", "cannot create the probe config"),
        };
        owner_only(&cfg, false);
        if let Err(e) = file.write_all(config_json.as_bytes()) {
            drop(file);
            let _ = fs::remove_file(&cfg);
            return EngineResult::new(1, "", e.to_string());
        }
        drop(file);

        // runas execs xray in place: the Process (and its pid) is still the one to kill
        let run_as = self.run_as_xray_uid.load(Ordering::SeqCst);
        let mut argv: Vec<String> = Vec::new();
        let xray = self.xray.to_string_lossy().into_owned();
        let cfg_s = cfg.to_string_lossy().into_owned();
        let helper = self.helper.to_string_lossy().into_owned();
        if run_as {
            argv.push(helper);
            argv.push("runas".to_string());
            argv.push(xray);
        } else {
            argv.push(xray);
        }
        argv.push("run".to_string());
        argv.push("-c".to_string());
        argv.push(cfg_s);
        let env =
            (self.assets)().map(|a| ("XRAY_LOCATION_ASSET", a.to_string_lossy().into_owned()));
        let proc = match self.ops.spawn(&argv, env) {
            Ok(p) => p,
            Err(e) => {
                let _ = fs::remove_file(&cfg);
                return EngineResult::new(1, "", e.to_string());
            }
        };
        let mut rnd = [0u8; 8];
        if getrandom::fill(&mut rnd).is_err() {
            proc.kill();
            let _ = fs::remove_file(&cfg);
            return EngineResult::new(1, "", "no random source");
        }
        let mut handle = String::with_capacity(16);
        for b in rnd {
            use std::fmt::Write as _;
            let _ = write!(handle, "{b:02x}");
        }
        let addr = format!("127.17.1.{}:{}", 10 + slot, 21000 + slot);
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.probes.insert(
                handle.clone(),
                Probe {
                    slot,
                    proc,
                    cfg,
                    addr: addr.clone(),
                },
            );
        }
        // the reaper: killed after TTL_MS at the latest
        if let Some(weak) = self.weak_slot.0.get().cloned() {
            let h = handle.clone();
            let ttl = self.ttl_ms;
            let _ = std::thread::Builder::new()
                .name("mv-web-probe-reaper".to_string())
                .spawn(move || {
                    std::thread::sleep(Duration::from_millis(ttl));
                    if let Some(shared) = weak.upgrade() {
                        shared.stop(&h);
                    }
                });
        }
        EngineResult::new(0, handle, addr)
    }

    fn has_socks(&self, addr: &str) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.probes.values().any(|p| p.addr == addr)
    }

    fn active(&self) -> usize {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.probes.len()
    }
}

impl Drop for ProbeShared {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn owner_only(f: &Path, dir: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if dir { 0o700 } else { 0o600 };
        let _ = fs::set_permissions(f, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (f, dir);
    }
}

/// Throw-away probe processes of the node tests (Check HTTP / Check IP). The
/// config has already been checked and rewritten by `RemoteApi`.
pub struct RemoteProbes {
    shared: Arc<ProbeShared>,
}

impl RemoteProbes {
    /// Creates the probe manager. `ttl_ms` is 40 s in production; tests use a
    /// short value to exercise the reaper.
    pub fn new(
        xray: PathBuf,
        helper: PathBuf,
        cfg_dir: PathBuf,
        assets: Arc<dyn Fn() -> Option<PathBuf> + Send + Sync>,
        ttl_ms: u64,
        ops: Arc<dyn ProbeOps>,
    ) -> Self {
        let shared = Arc::new(ProbeShared {
            xray,
            helper,
            cfg_dir,
            assets,
            ttl_ms,
            ops,
            run_as_xray_uid: AtomicBool::new(false),
            state: Mutex::new(ProbeState::default()),
            weak_slot: WeakSlot(std::sync::OnceLock::new()),
        });
        let _ = shared.weak_slot.0.set(Arc::downgrade(&shared));
        Self { shared }
    }

    pub fn with_system_ops(
        xray: PathBuf,
        helper: PathBuf,
        cfg_dir: PathBuf,
        assets: Arc<dyn Fn() -> Option<PathBuf> + Send + Sync>,
        ttl_ms: u64,
    ) -> Self {
        Self::new(
            xray,
            helper,
            cfg_dir,
            assets,
            ttl_ms,
            Arc::new(SystemProbeOps),
        )
    }

    /// Root engine only: start probe xrays through `helper runas`, so they run
    /// as xray's uid (all caps kept).
    pub fn set_run_as_xray_uid(&self, on: bool) {
        self.shared.run_as_xray_uid.store(on, Ordering::SeqCst);
    }

    pub fn start(&self, slot: i32, config_json: &str) -> EngineResult {
        self.shared.start(slot, config_json)
    }

    /// start, wait for the observatory verdict (`obsprobe`), stop.
    pub fn obs(&self, slot: i32, config_json: &str, wait_ms: i32) -> EngineResult {
        let s = self.shared.start(slot, config_json);
        if s.code != 0 {
            return s;
        }
        let helper = self.shared.helper.to_string_lossy().into_owned();
        let args = vec![
            helper,
            "obsprobe".to_string(),
            s.err.clone(),
            wait_ms.to_string(),
            "proxy".to_string(),
        ];
        let r = self.shared.ops.run(&args, wait_ms.max(0) as u64 + 5000);
        self.shared.stop(&s.out);
        r
    }

    pub fn stop(&self, handle: &str) {
        self.shared.stop(handle);
    }

    pub fn stop_all(&self) {
        self.shared.stop_all();
    }

    pub fn has_socks(&self, addr: &str) -> bool {
        self.shared.has_socks(addr)
    }

    pub fn active(&self) -> usize {
        self.shared.active()
    }
}

// ------------------------------------------------------------------ root engine

pub type RootRunner = Arc<dyn Fn(u64, &[String]) -> EngineResult + Send + Sync>;
pub type RootResolver = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// `RemoteRootEngine`: root mode engine that talks to the native service
/// through `<moddir>/bin/xhuskydg_helper proxy_control <verb>` started as an
/// argument vector (no shell).
pub struct RemoteRootEngine {
    moddir: PathBuf,
    datadir: PathBuf,
    rundir: PathBuf,
    on_config_changed: Option<Arc<dyn Fn() + Send + Sync>>,
    probes: Arc<RemoteProbes>,
    runner: RootRunner,
    resolver: Option<RootResolver>,
}

impl RemoteRootEngine {
    pub fn new(
        moddir: PathBuf,
        datadir: PathBuf,
        rundir: PathBuf,
        on_config_changed: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        let geo = datadir.join("location_assets");
        let assets = {
            let geo = geo.clone();
            let moddir = moddir.clone();
            Arc::new(move || {
                let ip = geo.join("geoip.dat");
                let site = geo.join("geosite.dat");
                let ok = fs::metadata(&ip).map(|m| m.len() > 0).unwrap_or(false)
                    && fs::metadata(&site).map(|m| m.len() > 0).unwrap_or(false);
                if ok {
                    Some(geo.clone())
                } else {
                    Some(moddir.join("bin"))
                }
            }) as Arc<dyn Fn() -> Option<PathBuf> + Send + Sync>
        };
        let probes = RemoteProbes::with_system_ops(
            moddir.join("bin").join("xray"),
            moddir.join("bin").join("xhuskydg_helper"),
            rundir.join("nodetest"),
            assets,
            PROBE_TTL_MS,
        );
        // this daemon is uid 0, which the tun rules capture: without this a
        // probe goes through the running proxy
        probes.set_run_as_xray_uid(true);
        Self {
            moddir,
            datadir,
            rundir,
            on_config_changed,
            probes: Arc::new(probes),
            runner: Arc::new(exec_process),
            resolver: None,
        }
    }

    /// Test/integration hook: replace the process runner.
    pub fn with_runner(mut self, runner: RootRunner) -> Self {
        self.runner = runner;
        self
    }

    /// Android hook: `DnsRefresh.resolveForTcping(helper, host)`.
    pub fn with_resolver(mut self, resolver: RootResolver) -> Self {
        self.resolver = Some(resolver);
        self
    }

    pub fn probes(&self) -> &Arc<RemoteProbes> {
        &self.probes
    }

    pub fn helper(&self) -> PathBuf {
        self.moddir.join("bin").join("xhuskydg_helper")
    }

    fn exec(&self, timeout_ms: u64, argv: &[String]) -> EngineResult {
        (self.runner)(timeout_ms, argv)
    }

    fn exec_args(&self, timeout_ms: u64, prefix: &[&str], tail: &[&str]) -> EngineResult {
        let argv: Vec<String> = prefix
            .iter()
            .chain(tail.iter())
            .map(|s| s.to_string())
            .collect();
        self.exec(timeout_ms, &argv)
    }
}

impl RemoteEngine for RemoteRootEngine {
    fn mode(&self) -> String {
        "root".to_string()
    }

    fn moddir(&self) -> PathBuf {
        self.moddir.clone()
    }

    fn datadir(&self) -> PathBuf {
        self.datadir.clone()
    }

    fn rundir(&self) -> Option<PathBuf> {
        Some(self.rundir.clone())
    }

    fn socks_loopback(&self) -> String {
        "127.17.1.3:808".to_string()
    }

    fn resolve(&self, host: &str) -> EngineResult {
        let ips = match &self.resolver {
            Some(f) => f(host),
            None => match RemoteEngine::resolve(self, host) {
                r if r.code == 0 => r.out,
                _ => String::new(),
            },
        };
        EngineResult::new(if ips.is_empty() { 1 } else { 0 }, ips, "")
    }

    fn tcping(&self, hosts: &str, port: i32, timeout_ms: i32) -> EngineResult {
        let resolved = match &self.resolver {
            Some(f) => f(hosts),
            None => hosts.to_string(),
        };
        if resolved.is_empty() {
            return EngineResult::new(1, "-1", format!("cannot resolve {hosts}"));
        }
        let helper = self.helper().to_string_lossy().into_owned();
        let argv = vec![
            helper,
            "tcping".to_string(),
            resolved,
            port.to_string(),
            timeout_ms.to_string(),
        ];
        let r = self.exec(timeout_ms.max(0) as u64 + 4000, &argv);
        let trimmed = r.out.trim();
        let last = trimmed.split('\n').next_back().unwrap_or("").trim();
        EngineResult::new(r.code, last, r.err)
    }

    fn geo_finalize(&self, f: &Path) {
        default_geo_finalize(f);
        // as the WebUI's own import did: owned by root and labelled like the
        // module's files, so the engine can read it
        let p = f.to_string_lossy().into_owned();
        let _ = self.exec_args(5000, &["/system/bin/chown"], &["0:0", &p]);
        let _ = self.exec_args(
            5000,
            &["/system/bin/chcon"],
            &["u:object_r:system_file:s0", &p],
        );
    }

    fn probe_start(&self, slot: i32, config_json: &str) -> EngineResult {
        self.probes.start(slot, config_json)
    }

    fn probe_obs(&self, slot: i32, config_json: &str, wait_ms: i32) -> EngineResult {
        self.probes.obs(slot, config_json, wait_ms)
    }

    fn probe_stop(&self, handle: &str) {
        self.probes.stop(handle);
    }

    fn probe_socks(&self, addr: &str) -> bool {
        self.probes.has_socks(addr)
    }

    fn proxy(&self, verb: &str) -> EngineResult {
        let helper = self.helper().to_string_lossy().into_owned();
        let argv = vec![helper, "proxy_control".to_string(), verb.to_string()];
        self.exec(60_000, &argv)
    }

    fn traffic(&self, verb_with_args: &str) -> EngineResult {
        let helper = self.helper().to_string_lossy().into_owned();
        let mut argv = vec![helper, "proxy_control".to_string()];
        argv.extend(verb_with_args.split(' ').map(|s| s.to_string()));
        self.exec(30_000, &argv)
    }

    fn xray_log(&self, lines: i32) -> Option<EngineResult> {
        let helper = self.helper().to_string_lossy().into_owned();
        let argv = vec![
            helper,
            "proxy_control".to_string(),
            "log_read".to_string(),
            lines.to_string(),
        ];
        Some(self.exec(10_000, &argv))
    }

    fn xray_log_clear(&self) -> EngineResult {
        self.proxy("log_flush")
    }

    fn addr_info(&self) -> String {
        let argv = vec![
            "/system/bin/ip".to_string(),
            "-o".to_string(),
            "addr".to_string(),
            "show".to_string(),
        ];
        let r = self.exec(5000, &argv);
        if r.code == 0 {
            r.out
        } else {
            String::new()
        }
    }

    fn on_config_changed(&self) {
        if let Some(f) = &self.on_config_changed {
            f();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    type Spawned = (Vec<String>, Option<(String, String)>);
    type Calls = Vec<(u64, Vec<String>)>;

    #[derive(Default)]
    struct FakeProc {
        killed: AtomicBool,
    }
    impl ProbeProcess for FakeProc {
        fn kill(&self) {
            self.killed.store(true, Ordering::SeqCst);
        }
    }

    struct FakeOps {
        can_exec: bool,
        spawn_fail: bool,
        spawned: Mutex<Vec<Spawned>>,
        procs: Mutex<Vec<Arc<FakeProc>>>,
        runs: Mutex<Vec<(Vec<String>, u64)>>,
        stale: Mutex<Vec<String>>,
        run_result: EngineResult,
        spawn_calls: AtomicUsize,
    }

    impl FakeOps {
        fn new(can_exec: bool) -> Self {
            Self {
                can_exec,
                spawn_fail: false,
                spawned: Mutex::new(Vec::new()),
                procs: Mutex::new(Vec::new()),
                runs: Mutex::new(Vec::new()),
                stale: Mutex::new(Vec::new()),
                run_result: EngineResult::new(0, "proxy\t1\t42\n", ""),
                spawn_calls: AtomicUsize::new(0),
            }
        }
    }

    impl ProbeOps for FakeOps {
        fn can_execute(&self, _path: &Path) -> bool {
            self.can_exec
        }

        fn spawn(
            &self,
            argv: &[String],
            env: Option<(&'static str, String)>,
        ) -> std::io::Result<Box<dyn ProbeProcess>> {
            self.spawn_calls.fetch_add(1, Ordering::SeqCst);
            if self.spawn_fail {
                return Err(std::io::Error::other("boom"));
            }
            self.spawned
                .lock()
                .unwrap()
                .push((argv.to_vec(), env.map(|(k, v)| (k.to_string(), v))));
            let p = Arc::new(FakeProc::default());
            self.procs.lock().unwrap().push(p.clone());
            Ok(Box::new(SharedProc(p)))
        }

        fn run(&self, argv: &[String], timeout_ms: u64) -> EngineResult {
            self.runs.lock().unwrap().push((argv.to_vec(), timeout_ms));
            self.run_result.clone()
        }

        fn kill_stale(&self, needle: &str) {
            self.stale.lock().unwrap().push(needle.to_string());
        }
    }

    struct SharedProc(Arc<FakeProc>);
    impl ProbeProcess for SharedProc {
        fn kill(&self) {
            self.0.kill();
        }
    }

    fn path_s(parts: &[&str]) -> String {
        let mut p = PathBuf::new();
        for x in parts {
            p.push(x);
        }
        p.to_string_lossy().into_owned()
    }

    fn v(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    fn setup(ttl_ms: u64, can_exec: bool) -> (tempfile::TempDir, Arc<FakeOps>, RemoteProbes) {
        let dir = tempfile::tempdir().unwrap();
        let ops = Arc::new(FakeOps::new(can_exec));
        let assets = Arc::new(|| Some(PathBuf::from("/tmp/assets"))) as _;
        let probes = RemoteProbes::new(
            PathBuf::from("/mod/bin/xray"),
            PathBuf::from("/mod/bin/xhuskydg_helper"),
            dir.path().join("nodetest"),
            assets,
            ttl_ms,
            ops.clone(),
        );
        (dir, ops, probes)
    }

    #[test]
    fn start_writes_private_config_spawns_and_tracks_socks() {
        let (dir, ops, probes) = setup(40_000, true);
        let st = probes.start(0, "{\"secret\":\"node-credentials\"}");
        assert_eq!(st.code, 0);
        assert_eq!(st.out.len(), 16);
        assert!(st
            .out
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(st.err, "127.17.1.10:21000");
        assert!(probes.has_socks("127.17.1.10:21000"));
        assert!(!probes.has_socks("127.17.1.11:21001"));
        assert_eq!(probes.active(), 1);

        let cfg = dir.path().join("nodetest").join("0.json");
        assert!(cfg.is_file());
        assert_eq!(
            fs::read_to_string(&cfg).unwrap(),
            "{\"secret\":\"node-credentials\"}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let fmode = fs::metadata(&cfg).unwrap().permissions().mode() & 0o777;
            let dmode = fs::metadata(dir.path().join("nodetest"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(fmode, 0o600);
            assert_eq!(dmode, 0o700);
        }

        {
            let sp = ops.spawned.lock().unwrap();
            assert_eq!(
                sp[0].0,
                vec![
                    PathBuf::from("/mod/bin/xray")
                        .to_string_lossy()
                        .into_owned(),
                    "run".into(),
                    "-c".into(),
                    cfg.to_string_lossy().into_owned()
                ]
            );
            assert_eq!(
                sp[0].1,
                Some(("XRAY_LOCATION_ASSET".into(), "/tmp/assets".into()))
            );
        }

        // same slot replaces the old probe
        let old = probes.start(0, "{\"secret\":\"two\"}");
        assert_eq!(old.code, 0);
        assert_ne!(old.out, st.out);
        assert_eq!(probes.active(), 1);
        assert!(!probes.has_socks("x"));
        assert!(ops.procs.lock().unwrap()[0].killed.load(Ordering::SeqCst));
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "{\"secret\":\"two\"}");
        {
            // sweep ran once
            let st = ops.stale.lock().unwrap();
            assert_eq!(st.len(), 1);
            assert!(st[0].ends_with("nodetest/"));
            assert!(st[0].contains("nodetest"));
        }

        // stop kills the process and removes the config
        probes.stop(&old.out);
        assert_eq!(probes.active(), 0);
        assert!(!cfg.exists());
        assert!(ops.procs.lock().unwrap()[1].killed.load(Ordering::SeqCst));
        // stopping an unknown handle is a no-op
        probes.stop("0000000000000000");
    }

    #[test]
    fn start_validation_and_failures() {
        let (dir, _ops, probes) = setup(40_000, true);
        assert_eq!(
            probes.start(99, "{}"),
            EngineResult::new(400, "", "bad slot")
        );
        assert_eq!(
            probes.start(-1, "{}"),
            EngineResult::new(400, "", "bad slot")
        );

        // stale configs of an earlier run are swept on first start
        let cfg_dir = dir.path().join("nodetest");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(cfg_dir.join("4.json"), "old").unwrap();
        fs::write(cfg_dir.join("notes.txt"), "keep").unwrap();
        let st = probes.start(5, "{}");
        assert_eq!(st.code, 0);
        assert!(!cfg_dir.join("4.json").exists());
        assert!(cfg_dir.join("notes.txt").exists());
        probes.stop_all();

        let (_d2, _o2, no_xray) = setup(40_000, false);
        assert_eq!(
            no_xray.start(0, "{}"),
            EngineResult::new(127, "", "xray not found")
        );

        let dir3 = tempfile::tempdir().unwrap();
        let mut ops3 = FakeOps::new(true);
        ops3.spawn_fail = true;
        let probes3 = RemoteProbes::new(
            PathBuf::from("/x"),
            PathBuf::from("/h"),
            dir3.path().join("nt"),
            Arc::new(|| None),
            40_000,
            Arc::new(ops3),
        );
        let r = probes3.start(0, "{}");
        assert_eq!(r.code, 1);
        assert_eq!(r.err, "boom");
        assert!(!dir3.path().join("nt").join("0.json").exists());
        assert_eq!(probes3.active(), 0);
    }

    #[test]
    fn obs_runs_helper_and_cleans_up() {
        let (dir, ops, probes) = setup(40_000, true);
        let r = probes.obs(2, "{}", 12000);
        assert_eq!(r.code, 0);
        assert!(r.out.contains("42"));
        assert_eq!(probes.active(), 0);
        assert!(!dir.path().join("nodetest").join("2.json").exists());
        {
            let runs = ops.runs.lock().unwrap();
            assert_eq!(runs.len(), 1);
            assert_eq!(
                runs[0].0,
                vec![
                    PathBuf::from("/mod/bin/xhuskydg_helper")
                        .to_string_lossy()
                        .into_owned(),
                    "obsprobe".into(),
                    "127.17.1.12:21002".into(),
                    "12000".into(),
                    "proxy".into()
                ]
            );
            assert_eq!(runs[0].1, 17000);
        }
        // start failure is returned without running the helper
        let (_d, ops2, p2) = setup(40_000, false);
        let r = p2.obs(2, "{}", 1000);
        assert_eq!(r.code, 127);
        assert!(ops2.runs.lock().unwrap().is_empty());
    }

    #[test]
    fn reaper_kills_probe_after_ttl() {
        let (dir, ops, probes) = setup(60, true);
        let st = probes.start(3, "{}");
        assert_eq!(st.code, 0);
        // wait for the reaper
        let mut gone = false;
        for _ in 0..40 {
            if probes.active() == 0 {
                gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(gone, "probe was not reaped");
        assert!(!dir.path().join("nodetest").join("3.json").exists());
        assert!(ops.procs.lock().unwrap()[0].killed.load(Ordering::SeqCst));
    }

    #[test]
    fn runas_flag_adds_helper_runas_and_engine_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let ops = Arc::new(FakeOps::new(true));
        let xray = PathBuf::from("/mod").join("bin").join("xray");
        let helper = PathBuf::from("/mod").join("bin").join("xhuskydg_helper");
        let probes = RemoteProbes::new(
            xray.clone(),
            helper.clone(),
            dir.path().join("nt"),
            Arc::new(|| None),
            40_000,
            ops.clone(),
        );
        probes.set_run_as_xray_uid(true);
        let st = probes.start(1, "{}");
        assert_eq!(st.code, 0);
        {
            let sp = ops.spawned.lock().unwrap();
            assert_eq!(
                sp[0].0[0..5].to_vec(),
                vec![
                    helper.to_string_lossy().into_owned(),
                    "runas".into(),
                    xray.to_string_lossy().into_owned(),
                    "run".into(),
                    "-c".into()
                ]
            );
        }
    }

    #[test]
    fn root_engine_builds_argument_vectors_without_a_shell() {
        let dir = tempfile::tempdir().unwrap();
        let calls: Arc<Mutex<Calls>> = Arc::new(Mutex::new(Vec::new()));
        let calls2 = calls.clone();
        let runner: RootRunner = Arc::new(move |t, argv| {
            calls2.lock().unwrap().push((t, argv.to_vec()));
            if argv.get(1).map(|s| s.as_str()) == Some("tcping") {
                EngineResult::new(0, "connecting..\n42\n", "")
            } else {
                EngineResult::new(0, "ok\n", "")
            }
        });
        let engine = RemoteRootEngine::new(
            PathBuf::from("/mod"),
            dir.path().to_path_buf(),
            PathBuf::from("/mod/run"),
            None,
        )
        .with_runner(runner)
        .with_resolver(Arc::new(|h| {
            if h == "example.com" { "1.2.3.4" } else { "" }.to_string()
        }));

        assert_eq!(engine.mode(), "root");
        assert_eq!(engine.moddir(), PathBuf::from("/mod"));
        assert_eq!(engine.datadir(), dir.path());
        assert_eq!(engine.rundir(), Some(PathBuf::from("/mod/run")));
        assert_eq!(engine.socks_loopback(), "127.17.1.3:808");

        let helper = path_s(&["/mod", "bin", "xhuskydg_helper"]);
        let r = engine.proxy("restart");
        assert_eq!(r.code, 0);
        assert_eq!(calls.lock().unwrap()[0].0, 60_000);
        assert_eq!(
            calls.lock().unwrap()[0].1,
            v(&[&helper, "proxy_control", "restart"])
        );

        let _ = engine.traffic("traffic_limit aa:bb:cc:dd:ee:ff 1000");
        {
            let c = calls.lock().unwrap();
            let last = c.last().unwrap();
            assert_eq!(last.0, 30_000);
            assert_eq!(
                last.1,
                v(&[
                    &helper,
                    "proxy_control",
                    "traffic_limit",
                    "aa:bb:cc:dd:ee:ff",
                    "1000"
                ])
            );
        }
        let lg = engine.xray_log(123).unwrap();
        assert_eq!(lg.out, "ok\n");
        {
            let c = calls.lock().unwrap();
            let last = c.last().unwrap();
            assert_eq!(last.0, 10_000);
            assert_eq!(last.1, v(&[&helper, "proxy_control", "log_read", "123"]));
        }
        let clr = engine.xray_log_clear();
        assert_eq!(clr.code, 0);
        assert_eq!(
            calls.lock().unwrap().last().unwrap().1,
            v(&[&helper, "proxy_control", "log_flush"])
        );
        let _ = engine.addr_info();
        assert_eq!(
            calls.lock().unwrap().last().unwrap().1,
            v(&["/system/bin/ip", "-o", "addr", "show"])
        );
        let res = engine.resolve("example.com");
        assert_eq!(res, EngineResult::new(0, "1.2.3.4", ""));
        let res = engine.resolve("none.test");
        assert_eq!(res, EngineResult::new(1, "", ""));
        let tp = engine.tcping("example.com", 443, 1500);
        assert_eq!(tp, EngineResult::new(0, "42", ""));
        {
            let c = calls.lock().unwrap();
            let last = c.last().unwrap();
            assert_eq!(last.0, 5500);
            assert_eq!(last.1, v(&[&helper, "tcping", "1.2.3.4", "443", "1500"]));
        }
        let tp = engine.tcping("none.test", 443, 1500);
        assert_eq!(tp, EngineResult::new(1, "-1", "cannot resolve none.test"));
        // geoFinalize runs chown + chcon, and on_config_changed fires
        let f = dir.path().join("geo.dat");
        fs::write(&f, b"x").unwrap();
        engine.geo_finalize(&f);
        {
            let c = calls.lock().unwrap();
            let n = c.len();
            assert!(c[n - 2].1[0] == "/system/bin/chown");
            assert!(c[n - 1].1[0] == "/system/bin/chcon");
        }
        let hit = Arc::new(AtomicBool::new(false));
        let hit2 = hit.clone();
        let engine = RemoteRootEngine::new(
            PathBuf::from("/mod"),
            dir.path().to_path_buf(),
            PathBuf::from("/mod/run"),
            Some(Arc::new(move || hit2.store(true, Ordering::SeqCst))),
        )
        .with_runner(Arc::new(|_, _| EngineResult::new(0, "", "")));
        engine.on_config_changed();
        assert!(hit.load(Ordering::SeqCst));
        // default probe hooks answer "node probes need root mode" only on the
        // trait default; the root engine delegates to RemoteProbes instead
        assert_eq!(engine.probe_start(99, "{}").code, 400);
        assert!(!engine.probe_socks("127.17.1.10:21000"));
    }

    #[test]
    fn trait_defaults_for_optional_platform_hooks() {
        struct Minimal(PathBuf);
        impl RemoteEngine for Minimal {
            fn mode(&self) -> String {
                "nonroot".into()
            }
            fn moddir(&self) -> PathBuf {
                self.0.clone()
            }
            fn datadir(&self) -> PathBuf {
                self.0.clone()
            }
            fn rundir(&self) -> Option<PathBuf> {
                None
            }
            fn proxy(&self, _v: &str) -> EngineResult {
                EngineResult::new(0, "", "")
            }
            fn traffic(&self, _v: &str) -> EngineResult {
                EngineResult::new(0, "", "")
            }
            fn addr_info(&self) -> String {
                String::new()
            }
            fn socks_loopback(&self) -> String {
                "127.17.1.3:808".into()
            }
        }
        let e = Minimal(PathBuf::from("/tmp/does-not-exist-mv2r"));
        assert_eq!(e.apps_json(), "[]");
        assert_eq!(e.app_icon("a.b"), None);
        assert!(!e.probe_socks("x"));
        e.probe_stop("x");
        assert_eq!(e.probe_start(0, "{}").code, 501);
        assert_eq!(e.probe_obs(0, "{}", 1000).code, 501);
        assert_eq!(e.xray_log(10), None);
        let http = e.http("{}");
        assert_eq!(http.code, 1);
        assert!(http.err.contains("HTTP client not available"));
        assert!(e
            .download("{}", Path::new("/tmp/x"))
            .err
            .contains("HTTP client not available"));
        assert!(e.xray_log_clear().code == 1); // directory does not exist
        assert!(e.xray_log_file().ends_with("stubs/logs/xray.log"));
    }
}
