//! Shared daemon runtime: host seam ([`HostOps`]), per-service mutable state
//! and owner of the monitor workers.  Ported hooks from `service.h` /
//! `common.h` (globals `g_lock`, `g_fix` equivalents) live here so all
//! routing/xray/traffic modules can be driven by host tests with fake
//! netlink, xtables, process and filesystem backends.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::netlink::NetlinkBackend;
use crate::paths::MvPaths;
use crate::service::control::Clock;
use crate::service::log::ServiceLogger;
use crate::service::proc_track::ProcTracker;
use crate::service::util;
use crate::service::worker::Worker;
use crate::service::xraylog::LogBuffer;
use crate::xtables::Kernel;

/// Control-pipe submit callback (`control_submit`).
pub type ControlSubmit = Arc<dyn Fn(&str) + Send + Sync>;

/// A spawned xray launch description (command, environment and fds).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct XrayLaunch {
    /// Resolved absolute/relative engine binary.
    pub binary: String,
    pub argv: Vec<String>,
    /// Extra environment variables appended to the inherited environment.
    pub env_extras: Vec<(String, String)>,
    /// Prefixes of inherited env vars dropped (C compares prefixes:
    /// `XRAY_LOCATION_ASSET=`, `XRAY_TUN_FD=`, `MV_DNS_SYSTEM_FD=`).
    pub env_remove_prefixes: Vec<String>,
    pub config_path: String,
    pub use_tun: bool,
    pub tun_name: String,
    pub drop: Option<(u32, u32)>,
    pub log_fd: Option<i32>,
    pub moddir: String,
    pub data_dir: String,
    pub override_active: bool,
}

/// Host seam for process/filesystem/app_process operations.
pub trait HostOps: Send + Sync {
    /// `opendir(path)` / `readdir` names (without `.`/`..`).
    fn list_dir(&self, path: &str) -> Vec<String>;
    /// `stat(path)` -> `(is_dir, uid)`.
    fn stat_uid(&self, path: &str) -> Option<(bool, u32)>;
    /// Reads a file (used for sysfs/proc files).
    fn read_file(&self, path: &str, cap: usize) -> Option<Vec<u8>>;
    fn write_file(&self, path: &str, data: &[u8]) -> bool;
    fn remove_file(&self, path: &str);
    fn readlink(&self, path: &str) -> Option<String>;
    /// `<moddir>/app.apk`, copying from `pm path` when missing.
    fn find_apk(&self, moddir: &str) -> Option<String>;
    /// One-shot app_process Java helper; returns the first stdout line.
    fn run_app_main(
        &self,
        apk: &str,
        class: &str,
        arg1: Option<&str>,
        arg2: Option<&str>,
        timeout_ms: i32,
    ) -> Option<String>;
    /// Forks/execs xray with the given launch description; returns
    /// `(pid, dns_socketpair_parent_fd)`. Logs diagnostics via `log`.
    fn spawn_xray(&self, launch: &XrayLaunch, log: &ServiceLogger) -> Result<(i32, i32), i32>;
    fn log_fd(&self) -> Option<i32>;
    fn kill(&self, pid: i32, sig: i32) -> bool;
    fn pid_gone(&self, pid: i32) -> bool;
    fn sleep_ms(&self, ms: u64);
    fn now_s(&self) -> i64;
    fn mono_ms(&self) -> i64;
    /// Writes a sysctl/proc file (`u_write`), ignoring errors.
    fn write_sysctl(&self, path: &str, value: &str);
    /// Spawns a process and waits for exit with timeout; `None` on timeout or
    /// spawn failure. `stop` cancels early.
    fn run_process(
        &self,
        argv: &[String],
        timeout_ms: u64,
        stop: Option<&Arc<crate::service::worker::StopToken>>,
    ) -> Option<i32>;
    /// Runs `app_process /system/bin --nice-name=... <cls> args...` detached.
    fn start_java(
        &self,
        apk: &str,
        argv_tail: &[String],
        log_path: Option<&str>,
        truncate_over: Option<u64>,
    ) -> i32;
    /// Non-blocking `waitpid(pid, WNOHANG)` result as webui's code
    /// conversion (`exit` or `128+signal`), `None` if still running.
    fn poll_child(&self, pid: i32) -> Option<i32>;
    /// Waits up to `ms` for the child; returns code if it exited.
    fn wait_child(&self, pid: i32, ms: u64) -> Option<i32>;
    fn kill_group(&self, pid: i32, sig: i32);

    /// Forks/execs bpf2socks (`setsid`, `oom_protect`, `setgid`, log fds).
    fn spawn_bpf(&self, argv: &[String], gid: u32, log_fd: Option<i32>) -> Result<i32, i32>;

    /// `mv_xray_verify` against the helper's expected digest.
    fn verify_xray(&self, path: &str) -> Result<String, String> {
        let path_env = std::env::var("PATH").ok();
        crate::service::xray_verify::verify_with(
            Some(path),
            crate::service::xray_verify::expected_sha256(),
            path_env.as_deref(),
        )
    }

    /// `getrandom(2)`; returns false on failure.
    fn random_bytes(&self, out: &mut [u8]) -> bool;
    /// `/proc/<pid>/cmdline` (NUL replaced with spaces) and uid reader used by
    /// `kill_sub_loop` / `network_reset`.
    fn proc_cmdline(&self, pid: i32) -> Option<Vec<u8>> {
        let b = self.read_file(&format!("/proc/{pid}/cmdline"), 512)?;
        Some(b)
    }
    fn proc_uid(&self, pid: i32) -> Option<u32> {
        let b = self.read_file(&format!("/proc/{pid}/status"), 4096)?;
        let text = String::from_utf8_lossy(&b);
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let tok = rest.split_whitespace().next()?;
                return tok.parse().ok();
            }
        }
        None
    }
    /// Runs one `app_process` helper process (`webui` / `sysdns`) and returns
    /// handles: `(pid, stdin_fd, stdout_fd)`.
    fn spawn_app_process_stdio(
        &self,
        apk: &str,
        argv_tail: &[String],
        log_path: Option<&str>,
    ) -> Result<AppProc, i32>;
    /// `poll(2)` readability with timeout for app_process pipes.
    fn fd_readable(&self, fd: i32, timeout_ms: i32) -> bool;
    fn fd_read(&self, fd: i32, buf: &mut [u8]) -> i32;
    fn fd_write(&self, fd: i32, buf: &[u8]) -> i32;
    fn fd_close(&self, fd: i32);
    fn fd_shutdown(&self, fd: i32);
    fn fd_set_nonblock(&self, fd: i32);
    /// `bpf` syscall wrapper for pinned programs used by tether.
    fn bpf_open_pin(&self, path: &str) -> i32 {
        let _ = path;
        -38
    }
    fn bpf_prog_id_is(&self, id: u32, name: &str) -> bool {
        let _ = (id, name);
        false
    }
}

/// Result of spawning `app_process` with stdin/stdout pipes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppProc {
    pub pid: i32,
    pub stdin_fd: i32,
    pub stdout_fd: i32,
}

impl HostOps for RealHost {
    fn list_dir(&self, path: &str) -> Vec<String> {
        let Ok(rd) = std::fs::read_dir(path) else {
            return Vec::new();
        };
        rd.flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect()
    }
    fn stat_uid(&self, path: &str) -> Option<(bool, u32)> {
        let md = std::fs::metadata(path).ok()?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let uid = {
            use std::os::unix::fs::MetadataExt;
            md.uid()
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let uid = 0;
        Some((md.is_dir(), uid))
    }
    fn read_file(&self, path: &str, cap: usize) -> Option<Vec<u8>> {
        util::read_file_capped(path, cap)
    }
    fn write_file(&self, path: &str, data: &[u8]) -> bool {
        util::write_file(path, data).is_ok()
    }
    fn remove_file(&self, path: &str) {
        let _ = std::fs::remove_file(path);
    }
    fn readlink(&self, path: &str) -> Option<String> {
        std::fs::read_link(path)
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }
    fn find_apk(&self, moddir: &str) -> Option<String> {
        real::find_apk(moddir, self)
    }
    fn run_app_main(
        &self,
        apk: &str,
        class: &str,
        arg1: Option<&str>,
        arg2: Option<&str>,
        timeout_ms: i32,
    ) -> Option<String> {
        real::run_app_main(apk, class, arg1, arg2, timeout_ms)
    }
    fn spawn_xray(&self, launch: &XrayLaunch, log: &ServiceLogger) -> Result<(i32, i32), i32> {
        real::spawn_xray(launch, log)
    }
    fn log_fd(&self) -> Option<i32> {
        None
    }
    fn kill(&self, pid: i32, sig: i32) -> bool {
        real::kill(pid, sig)
    }
    fn pid_gone(&self, pid: i32) -> bool {
        real::pid_gone(pid)
    }
    fn sleep_ms(&self, ms: u64) {
        util::sleep_ms(ms);
    }
    fn now_s(&self) -> i64 {
        util::now_s()
    }
    fn mono_ms(&self) -> i64 {
        util::mono_ms()
    }
    fn write_sysctl(&self, path: &str, value: &str) {
        let _ = util::write_file(path, value.as_bytes());
    }
    fn run_process(
        &self,
        argv: &[String],
        timeout_ms: u64,
        stop: Option<&Arc<crate::service::worker::StopToken>>,
    ) -> Option<i32> {
        real::run_process(argv, timeout_ms, stop)
    }
    fn start_java(
        &self,
        apk: &str,
        argv_tail: &[String],
        log_path: Option<&str>,
        truncate_over: Option<u64>,
    ) -> i32 {
        real::start_java(apk, argv_tail, log_path, truncate_over)
    }
    fn poll_child(&self, pid: i32) -> Option<i32> {
        real::poll_child(pid)
    }
    fn wait_child(&self, pid: i32, ms: u64) -> Option<i32> {
        real::wait_child(pid, ms)
    }
    fn kill_group(&self, pid: i32, sig: i32) {
        real::kill_group(pid, sig)
    }
    fn spawn_bpf(&self, argv: &[String], gid: u32, log_fd: Option<i32>) -> Result<i32, i32> {
        real::spawn_bpf(argv, gid, log_fd)
    }
    fn random_bytes(&self, out: &mut [u8]) -> bool {
        getrandom::fill(out).is_ok()
    }
    fn spawn_app_process_stdio(
        &self,
        apk: &str,
        argv_tail: &[String],
        log_path: Option<&str>,
    ) -> Result<AppProc, i32> {
        real::spawn_app_process_stdio(apk, argv_tail, log_path)
    }
    fn fd_readable(&self, fd: i32, timeout_ms: i32) -> bool {
        real::fd_readable(fd, timeout_ms)
    }
    fn fd_read(&self, fd: i32, buf: &mut [u8]) -> i32 {
        real::fd_read(fd, buf)
    }
    fn fd_write(&self, fd: i32, buf: &[u8]) -> i32 {
        real::fd_write(fd, buf)
    }
    fn fd_close(&self, fd: i32) {
        real::fd_close(fd)
    }
    fn fd_shutdown(&self, fd: i32) {
        real::fd_shutdown(fd)
    }
    fn fd_set_nonblock(&self, fd: i32) {
        real::fd_set_nonblock(fd)
    }
    fn bpf_open_pin(&self, path: &str) -> i32 {
        real::bpf_open_pin(path)
    }
    fn bpf_prog_id_is(&self, id: u32, name: &str) -> bool {
        real::bpf_prog_id_is(id, name)
    }
}

/// Real host implementation (Linux/Android syscalls; other hosts only file
/// operations and stubs).
#[derive(Default)]
pub struct RealHost;

impl RealHost {
    pub fn new() -> Self {
        Self
    }
}

/// Server state shared across modules (C file-scope globals).
#[derive(Clone, Debug, Default)]
pub struct TetherAtt {
    pub name: String,
    pub idx: u32,
    pub qdisc_ours: bool,
    pub localnet_prev: String,
    pub rpf_prev: String,
}

/// One cached connected route for tether reply routing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TetherRt {
    pub family: i32,
    pub addr: Vec<u8>,
    pub plen: i32,
    pub dev: String,
}

#[derive(Debug)]
pub struct State {
    pub web_port: i32,
    pub web_port6: i32,
    pub v6_rules: bool,
    pub allowed_uid: Option<i64>,
    pub ula_note: String,
    pub why: String,
    pub real_iface: String,
    pub real_iface_at: i64,
    pub upstream_warned: String,
    pub iphunt_attempts: i32,
    pub iphunt_next_allowed: i64,
    pub bpf_token: String,
    pub bpf_stopping: bool,
    pub webui_child: i32,
    pub webui_synced_port: i32,
    pub xray_pid: i32,
    pub tether_att: Vec<TetherAtt>,
    pub tether_rt: Vec<TetherRt>,
    pub tether_guard_on: bool,
    pub tether_started: bool,
    pub tether_env_up: bool,
    pub tether_guard_valid: bool,
    pub tether_guard_built_on: bool,
    pub tether_guard_sig: String,
    pub tether_failed: Vec<u32>,
    pub tether_pin_warned: bool,
    /// `ip -> MAC` memo for traffic_reset_mac (TM_MAX_NEIGH cap).
    pub traffic_memo: Vec<(String, [u8; 6])>,
    pub iface_retry_fast: bool,
    pub webui_child_started_at: i64,
    pub webui_next_spawn: i64,
    pub webui_backoff: i64,
    /// Active root engine (`g_active_eng`: 0 tun, 1 bpf2socks, 2 tproxy).
    pub active_eng: i32,
    /// Listener port of the active tproxy engine (`g_active_tp_port`).
    pub active_tp_port: i32,
}

impl Default for State {
    fn default() -> Self {
        Self {
            web_port: 0,
            web_port6: 0,
            v6_rules: false,
            allowed_uid: None,
            ula_note: String::new(),
            why: String::new(),
            real_iface: String::new(),
            real_iface_at: 0,
            upstream_warned: String::new(),
            iphunt_attempts: 0,
            iphunt_next_allowed: 0,
            bpf_token: String::new(),
            bpf_stopping: false,
            webui_child: 0,
            webui_synced_port: -1,
            xray_pid: 0,
            tether_att: Vec::new(),
            tether_rt: Vec::new(),
            tether_guard_on: false,
            tether_started: false,
            tether_env_up: false,
            tether_guard_valid: false,
            tether_guard_built_on: false,
            tether_guard_sig: String::new(),
            tether_failed: Vec::new(),
            tether_pin_warned: false,
            traffic_memo: Vec::new(),
            iface_retry_fast: false,
            webui_child_started_at: 0,
            webui_next_spawn: 0,
            webui_backoff: 5000,
            active_eng: 0,
            active_tp_port: 0,
        }
    }
}

/// Monitor workers owned by the daemon.
#[derive(Default)]
pub struct Workers {
    pub iface_mon: Option<Worker>,
    pub apps_mon: Option<Worker>,
    pub latency_mon: Option<Worker>,
    pub sub: Option<Worker>,
    pub webui: Option<Worker>,
    pub tether: Option<Worker>,
    pub tp_mon: Option<Worker>,
    pub radvd: Option<Worker>,
    pub sysdns: Option<Worker>,
    pub sysdns_xray_fd: Option<i32>,
    pub sysdns_app: Option<AppProc>,
    pub sysdns_last_spawn: i64,
}

/// The shared daemon object every module operates on.
pub struct Daemon {
    pub paths: MvPaths,
    pub log: Arc<ServiceLogger>,
    pub tracker: Arc<ProcTracker>,
    pub xlog: Arc<LogBuffer>,
    pub clock: Arc<dyn Clock>,
    pub net: Arc<dyn NetlinkBackend>,
    pub kernel: Arc<dyn Kernel + Send + Sync>,
    pub host: Arc<dyn HostOps>,
    pub state: Mutex<State>,
    pub workers: Mutex<Workers>,
    /// tproxy engine state (`g_tp_*` in tproxy.c).
    pub tp: Mutex<crate::service::tproxy::TproxyState>,
    /// Upstream on-link bypass state (`g_up_*` in routing.c).
    pub up: Mutex<crate::service::routing::UpstreamState>,
    /// Router Advertisement state (`g_if` / `g_bypass` in radvd.c).
    pub radvd: Mutex<crate::service::radvd::RadvdState>,
    /// Serialises network/xray changes when not driven by the control core's
    /// own lock (monitor threads).
    pub lock: Mutex<()>,
    /// Self executable path (`g_self`).
    pub self_exe: String,
    /// `control_submit`: writes one command into the control FIFO.
    pub control_submit: Mutex<Option<ControlSubmit>>,
}

impl Daemon {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        paths: MvPaths,
        log: Arc<ServiceLogger>,
        tracker: Arc<ProcTracker>,
        xlog: Arc<LogBuffer>,
        clock: Arc<dyn Clock>,
        net: Arc<dyn NetlinkBackend>,
        kernel: Arc<dyn Kernel + Send + Sync>,
        host: Arc<dyn HostOps>,
        self_exe: String,
    ) -> Arc<Self> {
        Arc::new(Self {
            paths,
            log,
            tracker,
            xlog,
            clock,
            net,
            kernel,
            host,
            state: Mutex::new(State::default()),
            workers: Mutex::new(Workers::default()),
            tp: Mutex::new(crate::service::tproxy::TproxyState::default()),
            up: Mutex::new(crate::service::routing::UpstreamState::default()),
            radvd: Mutex::new(crate::service::radvd::RadvdState::default()),
            lock: Mutex::new(()),
            self_exe,
            control_submit: Mutex::new(None),
        })
    }

    pub fn settings_true(&self, key: &str) -> bool {
        crate::service::settings::settings_is_true(&self.paths, key)
    }

    pub fn settings_query(&self, key: &str, cap: usize) -> Option<String> {
        crate::service::settings::settings_query(&self.paths, key, cap)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    pub fn settings_present(&self, key: &str) -> bool {
        crate::service::settings::settings_present(&self.paths, key)
    }

    /// `u_ov_path` restricted to the daemon's paths.
    pub fn ov_path(&self, name: &str, normal: &str) -> String {
        util::ov_path(&self.paths, name, normal)
    }

    pub fn data_path(&self, name: &str) -> String {
        self.paths.data_file(name)
    }

    pub fn run_path(&self, name: &str) -> String {
        self.paths.run_file(name)
    }

    /// `u_write` through the host (logs nothing on failure, like C).
    pub fn write_file(&self, path: &str, data: &[u8]) -> bool {
        self.host.write_file(path, data)
    }

    pub fn log_msg(&self, msg: &str) {
        self.log.log_msg(msg);
    }

    pub fn log_debug(&self, msg: &str) {
        self.log.log_debug(msg);
    }

    /// Writes a plain command into the control pipe (`control_submit`).
    pub fn submit_control(&self, cmd: &str) {
        let cb = self.control_submit.lock().unwrap().clone();
        if let Some(cb) = cb {
            cb(cmd);
        }
    }
}

// ============================================================ FakeHost

/// A Java/app_process launch recorded by [`FakeHost`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JavaLaunch {
    pub apk: String,
    pub argv_tail: Vec<String>,
    pub log_path: Option<String>,
}

/// Configurable host double for host tests.
pub struct FakeHost {
    pub state: Mutex<FakeHostState>,
}

pub struct FakeHostState {
    pub dirs: HashMap<String, Vec<String>>,
    pub stat_uids: HashMap<String, (bool, u32)>,
    pub files: HashMap<String, Vec<u8>>,
    pub links: HashMap<String, String>,
    pub apk: Option<String>,
    pub app_main: std::collections::VecDeque<(bool, String)>,
    pub app_main_calls: Vec<(String, String, Option<String>, Option<String>)>,
    pub next_pid: i32,
    pub spawn_xray_result: Option<Result<(i32, i32), i32>>,
    pub xray_launches: Vec<XrayLaunch>,
    pub killed: Vec<(i32, i32)>,
    pub gone: std::collections::HashSet<i32>,
    pub processes: std::collections::VecDeque<Option<i32>>,
    pub process_calls: Vec<Vec<String>>,
    pub java_launches: Vec<JavaLaunch>,
    pub exited: HashMap<i32, i32>,
    pub poll_counts: HashMap<i32, usize>,
    pub random: Vec<u8>,
    pub app_procs: Vec<AppProc>,
    pub app_io: HashMap<i32, std::collections::VecDeque<Vec<u8>>>, // fd -> read chunks
    pub app_writes: HashMap<i32, Vec<u8>>,
    pub sysctl: HashMap<String, String>,
    pub bpf_pins: HashMap<String, i32>,
    pub bpf_prog_names: HashMap<u32, String>,
    pub log_fds: Vec<i32>,
    pub bpf_launches: Vec<(Vec<String>, u32, Option<i32>)>,
    pub verify_xray: Option<Result<String, String>>,
}

impl Default for FakeHostState {
    fn default() -> Self {
        Self {
            dirs: HashMap::new(),
            stat_uids: HashMap::new(),
            files: HashMap::new(),
            links: HashMap::new(),
            apk: Some("/fake/app.apk".into()),
            app_main: std::collections::VecDeque::new(),
            app_main_calls: Vec::new(),
            next_pid: 4000,
            spawn_xray_result: None,
            xray_launches: Vec::new(),
            killed: Vec::new(),
            gone: std::collections::HashSet::new(),
            processes: std::collections::VecDeque::new(),
            process_calls: Vec::new(),
            java_launches: Vec::new(),
            exited: HashMap::new(),
            poll_counts: HashMap::new(),
            random: vec![0x12, 0x34, 0x56, 0x78],
            app_procs: Vec::new(),
            app_io: HashMap::new(),
            app_writes: HashMap::new(),
            sysctl: HashMap::new(),
            bpf_pins: HashMap::new(),
            bpf_prog_names: HashMap::new(),
            log_fds: Vec::new(),
            bpf_launches: Vec::new(),
            verify_xray: None,
        }
    }
}

impl FakeHost {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(FakeHostState::default()),
        }
    }
    pub fn with_state(&self, f: impl FnOnce(&mut FakeHostState)) {
        f(&mut self.state.lock().unwrap());
    }
}

impl Default for FakeHost {
    fn default() -> Self {
        Self::new()
    }
}

impl HostOps for FakeHost {
    fn list_dir(&self, path: &str) -> Vec<String> {
        let s = self.state.lock().unwrap();
        if let Some(v) = s.dirs.get(path) {
            return v.clone();
        }
        drop(s);
        let Ok(rd) = std::fs::read_dir(path) else {
            return Vec::new();
        };
        rd.flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect()
    }
    fn stat_uid(&self, path: &str) -> Option<(bool, u32)> {
        let s = self.state.lock().unwrap();
        if let Some(v) = s.stat_uids.get(path) {
            return Some(*v);
        }
        drop(s);
        let md = std::fs::metadata(path).ok()?;
        Some((md.is_dir(), 0))
    }
    fn read_file(&self, path: &str, cap: usize) -> Option<Vec<u8>> {
        let s = self.state.lock().unwrap();
        if let Some(v) = s.files.get(path) {
            return Some(v[..v.len().min(cap.saturating_sub(1))].to_vec());
        }
        drop(s);
        util::read_file_capped(path, cap)
    }
    fn write_file(&self, path: &str, data: &[u8]) -> bool {
        self.state
            .lock()
            .unwrap()
            .files
            .insert(path.to_string(), data.to_vec());
        util::write_file(path, data).is_ok()
    }
    fn remove_file(&self, path: &str) {
        self.state.lock().unwrap().files.remove(path);
        let _ = std::fs::remove_file(path);
    }
    fn readlink(&self, path: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap()
            .links
            .get(path)
            .cloned()
            .or_else(|| {
                std::fs::read_link(path)
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned())
            })
    }
    fn find_apk(&self, _moddir: &str) -> Option<String> {
        self.state.lock().unwrap().apk.clone()
    }
    fn run_app_main(
        &self,
        apk: &str,
        class: &str,
        arg1: Option<&str>,
        arg2: Option<&str>,
        _timeout_ms: i32,
    ) -> Option<String> {
        let mut s = self.state.lock().unwrap();
        s.app_main_calls.push((
            apk.to_string(),
            class.to_string(),
            arg1.map(str::to_string),
            arg2.map(str::to_string),
        ));
        match s.app_main.pop_front() {
            Some((true, out)) => Some(out),
            _ => None,
        }
    }
    fn spawn_xray(&self, launch: &XrayLaunch, log: &ServiceLogger) -> Result<(i32, i32), i32> {
        let mut s = self.state.lock().unwrap();
        s.xray_launches.push(launch.clone());
        let res = s.spawn_xray_result.unwrap_or(Ok((4100, 77)));
        if let Err(e) = res {
            log.log_msg(&format!("spawn_xray failed: {e}"));
        }
        res
    }
    fn log_fd(&self) -> Option<i32> {
        self.state.lock().unwrap().log_fds.last().copied()
    }
    fn kill(&self, pid: i32, sig: i32) -> bool {
        let mut s = self.state.lock().unwrap();
        s.killed.push((pid, sig));
        s.gone.insert(pid);
        s.exited.insert(pid, 128 + sig);
        true
    }
    fn pid_gone(&self, pid: i32) -> bool {
        self.state.lock().unwrap().gone.contains(&pid)
    }
    fn sleep_ms(&self, _ms: u64) {}
    fn now_s(&self) -> i64 {
        1_700_000_000
    }
    fn mono_ms(&self) -> i64 {
        100_000
    }
    fn write_sysctl(&self, path: &str, value: &str) {
        self.state
            .lock()
            .unwrap()
            .sysctl
            .insert(path.to_string(), value.to_string());
    }
    fn run_process(
        &self,
        argv: &[String],
        _timeout_ms: u64,
        _stop: Option<&Arc<crate::service::worker::StopToken>>,
    ) -> Option<i32> {
        let mut s = self.state.lock().unwrap();
        s.process_calls.push(argv.to_vec());
        s.processes.pop_front().unwrap_or(Some(0))
    }
    fn start_java(
        &self,
        apk: &str,
        argv_tail: &[String],
        log_path: Option<&str>,
        _truncate_over: Option<u64>,
    ) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.java_launches.push(JavaLaunch {
            apk: apk.to_string(),
            argv_tail: argv_tail.to_vec(),
            log_path: log_path.map(str::to_string),
        });
        let pid = s.next_pid;
        s.next_pid += 1;
        pid
    }
    fn poll_child(&self, pid: i32) -> Option<i32> {
        self.state.lock().unwrap().exited.get(&pid).copied()
    }
    fn wait_child(&self, pid: i32, _ms: u64) -> Option<i32> {
        self.poll_child(pid)
    }
    fn kill_group(&self, pid: i32, sig: i32) {
        self.kill(pid, sig);
        self.state.lock().unwrap().killed.push((pid, sig));
    }
    fn spawn_bpf(&self, argv: &[String], gid: u32, log_fd: Option<i32>) -> Result<i32, i32> {
        let mut s = self.state.lock().unwrap();
        s.bpf_launches.push((argv.to_vec(), gid, log_fd));
        let pid = s.next_pid;
        s.next_pid += 1;
        Ok(pid)
    }
    fn verify_xray(&self, path: &str) -> Result<String, String> {
        if let Some(r) = &self.state.lock().unwrap().verify_xray {
            return r.clone();
        }
        Ok(path.to_string())
    }
    fn random_bytes(&self, out: &mut [u8]) -> bool {
        let s = self.state.lock().unwrap();
        let mut r = s.random.clone();
        if r.is_empty() {
            return false;
        }
        while r.len() < out.len() {
            let x = r.clone();
            r.extend_from_slice(&x);
        }
        out.copy_from_slice(&r[..out.len()]);
        true
    }
    fn spawn_app_process_stdio(
        &self,
        _apk: &str,
        _argv_tail: &[String],
        _log_path: Option<&str>,
    ) -> Result<AppProc, i32> {
        let mut s = self.state.lock().unwrap();
        if let Some(p) = s.app_procs.pop() {
            return Ok(p);
        }
        Ok(AppProc {
            pid: 6000,
            stdin_fd: 60,
            stdout_fd: 61,
        })
    }
    fn fd_readable(&self, fd: i32, _timeout_ms: i32) -> bool {
        self.state
            .lock()
            .unwrap()
            .app_io
            .get(&fd)
            .map(|q| !q.is_empty())
            .unwrap_or(false)
    }
    fn fd_read(&self, fd: i32, buf: &mut [u8]) -> i32 {
        let mut s = self.state.lock().unwrap();
        let Some(q) = s.app_io.get_mut(&fd) else {
            return -1;
        };
        if q.is_empty() {
            return -1;
        }
        let mut chunk = q.pop_front().unwrap();
        if chunk.is_empty() {
            return 0;
        }
        let n = chunk.len().min(buf.len());
        buf[..n].copy_from_slice(&chunk[..n]);
        if n < chunk.len() {
            let rest = chunk.split_off(n);
            q.push_front(rest);
        }
        n as i32
    }
    fn fd_write(&self, fd: i32, buf: &[u8]) -> i32 {
        self.state
            .lock()
            .unwrap()
            .app_writes
            .entry(fd)
            .or_default()
            .extend_from_slice(buf);
        buf.len() as i32
    }
    fn fd_close(&self, _fd: i32) {}
    fn fd_shutdown(&self, _fd: i32) {}
    fn fd_set_nonblock(&self, _fd: i32) {}
}

// ============================================================ RealHost internals

#[cfg(any(target_os = "linux", target_os = "android"))]
mod real {
    use super::*;
    use crate::paths::MV_XRAY_BPF_GID;
    use std::ffi::CString;
    use std::sync::atomic::{AtomicI32, Ordering};

    pub fn kill(pid: i32, sig: i32) -> bool {
        // SAFETY: kill(2) with scalar args.
        unsafe { libc::kill(pid, sig) == 0 }
    }
    pub fn pid_gone(pid: i32) -> bool {
        // SAFETY: kill(pid, 0) checks existence.
        let rc = unsafe { libc::kill(pid, 0) };
        rc < 0 && std::io::Error::last_os_error().raw_os_error().unwrap_or(0) == libc::ESRCH
    }
    pub fn kill_group(pid: i32, sig: i32) {
        // SAFETY: kill(-pid, sig) with scalar args.
        unsafe {
            libc::kill(-pid, sig);
        }
    }

    pub fn spawn_bpf(argv: &[String], gid: u32, log_fd: Option<i32>) -> Result<i32, i32> {
        let Some(prog) = argv.first() else {
            return Err(-22);
        };
        let cprog = CString::new(prog.as_str()).map_err(|_| -22)?;
        let cargs: Vec<CString> = argv
            .iter()
            .map(|a| CString::new(a.as_str()).unwrap_or_default())
            .collect();
        let mut ptrs: Vec<*const libc::c_char> = cargs.iter().map(|c| c.as_ptr()).collect();
        ptrs.push(std::ptr::null());
        // SAFETY: fork before only async-signal-safe child calls.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe {
                libc::setsid();
                let _ = crate::service::privdrop::oom_protect(0);
                if libc::setgid(gid as libc::gid_t) != 0 {
                    libc::_exit(126);
                }
                if let Some(fd) = log_fd {
                    libc::dup2(fd, 1);
                    libc::dup2(fd, 2);
                }
                libc::execv(cprog.as_ptr(), ptrs.as_ptr());
                libc::_exit(127);
            }
        }
        if pid < 0 {
            Err(-last_errno())
        } else {
            Ok(pid)
        }
    }

    fn last_errno() -> i32 {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)
    }

    pub fn find_apk(moddir: &str, host: &RealHost) -> Option<String> {
        let dst = format!("{moddir}/app.apk");
        if copyable(&dst) {
            return Some(dst);
        }
        let out = std::process::Command::new("/system/bin/pm")
            .arg("path")
            .arg("com.huskydg.magicv2ray")
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let line = util::trim_c(line);
            let Some(rest) = line.strip_prefix("package:") else {
                continue;
            };
            if !rest.ends_with("base.apk") || !copyable(rest) {
                continue;
            }
            let _ = host;
            if copy_apk(rest, &dst) {
                return Some(dst);
            }
        }
        None
    }

    fn copyable(p: &str) -> bool {
        p.starts_with('/') && std::fs::metadata(p).map(|m| m.is_file()).unwrap_or(false) && {
            let ns = CString::new(p).ok();
            ns.map(|c| {
                // SAFETY: valid NUL-terminated path.
                unsafe { libc::access(c.as_ptr(), libc::R_OK) == 0 }
            })
            .unwrap_or(false)
        }
    }

    fn copy_apk(src: &str, dst: &str) -> bool {
        let tmp = format!("{dst}.new");
        let Ok(data) = std::fs::read(src) else {
            return false;
        };
        if util::write_file(&tmp, &data).is_err() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o444));
        }
        if std::fs::rename(&tmp, dst).is_ok() {
            true
        } else {
            let _ = std::fs::remove_file(&tmp);
            false
        }
    }

    pub fn run_app_main(
        apk: &str,
        class: &str,
        arg1: Option<&str>,
        arg2: Option<&str>,
        timeout_ms: i32,
    ) -> Option<String> {
        let mut cmd = std::process::Command::new("/system/bin/app_process");
        cmd.arg("/system/bin")
            .arg("--nice-name=mv2r_helper")
            .arg(class);
        // C argv: { class, arg1, arg2, NULL } where NULL args end the list.
        if let Some(a) = arg1 {
            cmd.arg(a);
            if let Some(b) = arg2 {
                cmd.arg(b);
            }
        }
        let mut envs: Vec<(String, String)> = vec![("CLASSPATH".into(), apk.into())];
        for (k, v) in std::env::vars() {
            if k != "CLASSPATH" {
                envs.push((k, v));
            }
        }
        cmd.env_clear().envs(envs);
        cmd.stdin(std::process::Stdio::null());
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::null());
        let mut child = cmd.spawn().ok()?;
        let mut stdout = child.stdout.take()?;
        use std::io::Read;
        let start = std::time::Instant::now();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        // Non-blocking-ish read with deadline: poll via thread is simpler but
        // cap the wait by reading small chunks after a readiness loop.
        let mut timed_out = false;
        loop {
            if start.elapsed().as_millis() as i32 >= timeout_ms {
                timed_out = true;
                break;
            }
            match stdout.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.len() >= 255 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        if timed_out {
            let _ = child.kill();
        }
        let _ = child.wait();
        let mut s = String::from_utf8_lossy(&buf).into_owned();
        if let Some(p) = s.find('\n') {
            s.truncate(p);
        }
        if timed_out {
            None
        } else {
            Some(s)
        }
    }

    pub fn run_process(
        argv: &[String],
        timeout_ms: u64,
        stop: Option<&Arc<crate::service::worker::StopToken>>,
    ) -> Option<i32> {
        let (prog, rest) = argv.split_first()?;
        let mut cmd = std::process::Command::new(prog);
        cmd.args(rest)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut child = cmd.spawn().ok()?;
        let start = std::time::Instant::now();
        loop {
            if let Ok(Some(st)) = child.try_wait() {
                return Some(st.code().unwrap_or(-1));
            }
            if let Some(tok) = stop {
                if tok.is_stopped() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
            if start.elapsed().as_millis() as u64 > timeout_ms {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    pub fn start_java(
        apk: &str,
        argv_tail: &[String],
        log_path: Option<&str>,
        truncate_over: Option<u64>,
    ) -> i32 {
        let mut cmd = std::process::Command::new("/system/bin/app_process");
        cmd.arg("/system/bin");
        cmd.args(argv_tail);
        let mut envs: Vec<(String, String)> = vec![("CLASSPATH".into(), apk.into())];
        for (k, v) in std::env::vars() {
            if k != "CLASSPATH" {
                envs.push((k, v));
            }
        }
        cmd.env_clear().envs(envs);
        cmd.stdin(std::process::Stdio::null());
        if let Some(lp) = log_path {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).append(true);
            if let Ok(md) = std::fs::metadata(lp) {
                if let Some(t) = truncate_over {
                    if md.len() > t {
                        opts.truncate(true);
                    }
                }
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            if let Ok(f) = opts.open(lp) {
                if let Ok(f2) = f.try_clone() {
                    cmd.stdout(std::process::Stdio::from(f));
                    cmd.stderr(std::process::Stdio::from(f2));
                }
            }
        } else {
            cmd.stdout(std::process::Stdio::null());
            cmd.stderr(std::process::Stdio::null());
        }
        // SAFETY: pre_exec closure only calls setsid() (async-signal-safe).
        #[cfg(unix)]
        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        match cmd.spawn() {
            Ok(child) => child.id() as i32,
            Err(_) => -1,
        }
    }

    fn wait_status_code(status: libc::c_int) -> i32 {
        if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else if libc::WIFSIGNALED(status) {
            128 + libc::WTERMSIG(status)
        } else {
            -1
        }
    }

    pub fn poll_child(pid: i32) -> Option<i32> {
        if pid <= 0 {
            return None;
        }
        let mut st: libc::c_int = 0;
        // SAFETY: waitpid WNOHANG on our child.
        let r = unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) };
        if r == pid {
            Some(wait_status_code(st))
        } else {
            None
        }
    }

    pub fn wait_child(pid: i32, ms: u64) -> Option<i32> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(ms);
        loop {
            if let Some(c) = poll_child(pid) {
                return Some(c);
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    pub fn fd_readable(fd: i32, timeout_ms: i32) -> bool {
        if fd < 0 {
            return false;
        }
        let mut p = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: valid pollfd.
        let r = unsafe { libc::poll(&mut p, 1, timeout_ms) };
        r > 0 && (p.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
    }
    pub fn fd_read(fd: i32, buf: &mut [u8]) -> i32 {
        // SAFETY: fd open, buf valid.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            -last_errno()
        } else {
            n as i32
        }
    }
    pub fn fd_write(fd: i32, buf: &[u8]) -> i32 {
        // SAFETY: fd open, buf valid.
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            -last_errno()
        } else {
            n as i32
        }
    }
    pub fn fd_close(fd: i32) {
        if fd >= 0 {
            // SAFETY: fd owned by caller contract.
            unsafe {
                libc::close(fd);
            }
        }
    }
    pub fn fd_shutdown(fd: i32) {
        if fd >= 0 {
            // SAFETY: shutdown on open socket fd.
            unsafe {
                libc::shutdown(fd, libc::SHUT_RDWR);
            }
        }
    }
    pub fn fd_set_nonblock(fd: i32) {
        if fd >= 0 {
            // SAFETY: fcntl on open fd.
            unsafe {
                let fl = libc::fcntl(fd, libc::F_GETFL);
                if fl >= 0 {
                    libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
                }
            }
        }
    }

    static NEXT_FAKE_FD: AtomicI32 = AtomicI32::new(1000);

    pub fn spawn_app_process_stdio(
        apk: &str,
        argv_tail: &[String],
        log_path: Option<&str>,
    ) -> Result<AppProc, i32> {
        let log_owned = log_path.map(str::to_string);
        let (in_r, in_w) = pipe_pair()?;
        let (out_r, out_w) = pipe_pair()?;
        let mut cmd = std::process::Command::new("/system/bin/app_process");
        cmd.arg("/system/bin");
        cmd.args(argv_tail);
        let mut envs: Vec<(String, String)> = vec![("CLASSPATH".into(), apk.into())];
        for (k, v) in std::env::vars() {
            if k != "CLASSPATH" {
                envs.push((k, v));
            }
        }
        cmd.env_clear().envs(envs);
        // SAFETY: dup2 of owned pipe fds in child is async-signal-safe.
        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.pre_exec(move || {
                libc::setsid();
                libc::dup2(in_r, 0);
                libc::dup2(out_w, 1);
                let nul = if let Some(ref lp) = log_owned {
                    let c = CString::new(lp.as_str()).unwrap_or_default();
                    let fd = libc::open(
                        c.as_ptr(),
                        libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND,
                        0o600,
                    );
                    if fd >= 0 {
                        fd
                    } else {
                        -1
                    }
                } else {
                    let c = CString::new("/dev/null").unwrap();
                    libc::open(c.as_ptr(), libc::O_WRONLY)
                };
                if nul >= 0 {
                    libc::dup2(nul, 2);
                    if nul > 2 {
                        libc::close(nul);
                    }
                }
                Ok(())
            });
        }
        match cmd.spawn() {
            Ok(child) => {
                fd_close(in_r);
                fd_close(out_w);
                Ok(AppProc {
                    pid: child.id() as i32,
                    stdin_fd: in_w,
                    stdout_fd: out_r,
                })
            }
            Err(_) => {
                fd_close(in_r);
                fd_close(in_w);
                fd_close(out_r);
                fd_close(out_w);
                Err(-last_errno())
            }
        }
    }

    fn pipe_pair() -> Result<(i32, i32), i32> {
        let mut fds = [0i32; 2];
        // SAFETY: fds valid for pipe2.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
            return Err(-last_errno());
        }
        Ok((fds[0], fds[1]))
    }

    pub fn bpf_open_pin(path: &str) -> i32 {
        #[repr(C)]
        struct BpfAttr {
            prog_id: u32,
            _pad: u32,
            pathname: u64,
            _rest: [u8; 128],
        }
        let Ok(c) = CString::new(path) else {
            return -1;
        };
        let mut attr = BpfAttr {
            prog_id: 0,
            _pad: 0,
            pathname: c.as_ptr() as u64,
            _rest: [0; 128],
        };
        // SAFETY: bpf(BPF_OBJ_GET) with valid attr.
        let r = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                7usize, // BPF_OBJ_GET
                &mut attr as *mut BpfAttr,
                std::mem::size_of::<BpfAttr>(),
            )
        };
        let _ = NEXT_FAKE_FD.load(Ordering::Relaxed);
        r as i32
    }

    pub fn bpf_prog_id_is(id: u32, name: &str) -> bool {
        // Minimal BPF_PROG_GET_FD_BY_ID + OBJ_GET_INFO_BY_FD implementation.
        #[repr(C)]
        struct Attr1 {
            prog_id: u32,
            next_id: u32,
            open_flags: u32,
            _pad: u32,
            _rest: [u8; 112],
        }
        let mut a = Attr1 {
            prog_id: id,
            next_id: 0,
            open_flags: 0,
            _pad: 0,
            _rest: [0; 112],
        };
        // SAFETY: bpf(BPF_PROG_GET_FD_BY_ID).
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                13usize, // BPF_PROG_GET_FD_BY_ID
                &mut a as *mut Attr1,
                std::mem::size_of::<Attr1>(),
            )
        };
        if fd < 0 {
            return false;
        }
        let mut info = [0u8; 256];
        // bpf_prog_info.name is at offset 8 (4-byte type + 4-byte id then 16
        // bytes name). Use a simpler layout: only need name comparison.
        #[repr(C)]
        struct Attr2 {
            bpf_fd: u32,
            info_len: u32,
            info: u64,
            _rest: [u8; 112],
        }
        let mut b2 = Attr2 {
            bpf_fd: fd as u32,
            info_len: info.len() as u32,
            info: info.as_mut_ptr() as u64,
            _rest: [0; 112],
        };
        // SAFETY: bpf(BPF_OBJ_GET_INFO_BY_FD).
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                15usize, // BPF_OBJ_GET_INFO_BY_FD
                &mut b2 as *mut Attr2,
                std::mem::size_of::<Attr2>(),
            )
        };
        fd_close(fd as i32);
        if rc != 0 {
            return false;
        }
        let end = info[12..28].iter().position(|&b| b == 0).unwrap_or(16);
        &info[12..12 + end] == name.as_bytes()
    }

    fn copy_file_atomic(src: &str, dst: &str) -> i32 {
        let Ok(data) = std::fs::read(src) else {
            return -1;
        };
        let tmp = format!("{dst}.new");
        if util::write_file(&tmp, &data).is_err() {
            return -1;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
        }
        if std::fs::rename(&tmp, dst).is_ok() {
            0
        } else {
            let _ = std::fs::remove_file(&tmp);
            -1
        }
    }

    fn path_ok_nonempty_file(path: &str) -> bool {
        std::fs::symlink_metadata(path)
            .map(|m| m.is_file() && m.len() > 0)
            .unwrap_or(false)
    }

    fn location_assets_seed(launch: &XrayLaunch, log: &ServiceLogger) {
        let dir = format!("{}/location_assets", launch.data_dir);
        let _ = util::mkdir_p(&dir, 0o755);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755));
        }
        for name in ["geoip.dat", "geosite.dat"] {
            let dst = format!("{dir}/{name}");
            let src = format!("{}/bin/{name}", launch.moddir);
            if path_ok_nonempty_file(&dst) {
                continue;
            }
            if std::fs::symlink_metadata(&dst).is_ok() {
                let _ = std::fs::remove_file(&dst);
            }
            if copy_file_atomic(&src, &dst) != 0 {
                log.log_msg(&format!(
                    "cannot copy {src} -> {dst}: {}",
                    util::strerror(last_errno())
                ));
            }
        }
    }

    pub fn spawn_xray(launch: &XrayLaunch, log: &ServiceLogger) -> Result<(i32, i32), i32> {
        let use_tun = launch.use_tun;
        let tun = if use_tun {
            match open_tun_retry(&launch.tun_name, log) {
                Some(fd) => fd,
                None => return Err(-1),
            }
        } else {
            -1
        };
        let cfgfd = match config_to_fd(&launch.config_path, log) {
            Some(fd) => fd,
            None => {
                if tun >= 0 {
                    fd_close(tun);
                }
                return Err(-1);
            }
        };
        let assetfd = location_assets_open(launch, log);
        let dns_sv = socketpair_pair().unwrap_or((-1, -1));
        if dns_sv.0 < 0 {
            log.log_msg(&format!(
                "socketpair for system dns failed: {}",
                util::strerror(last_errno())
            ));
        }
        let fakefd = fakedns_maps_fd(log); // stays open here: never close it
        let out = launch.log_fd.unwrap_or(-1);
        let mut launch_env = launch.env_extras.clone();
        launch_env.extend(crate::service::xray::xray_env_extras(
            if tun >= 0 { Some(tun) } else { None },
            if assetfd >= 0 { Some(assetfd) } else { None },
            if dns_sv.1 >= 0 { Some(dns_sv.1) } else { None },
            if fakefd >= 0 { Some(fakefd) } else { None },
        ));
        let pv = if let Some((uid, gid)) = launch.drop {
            match crate::service::privdrop::prepare(uid, gid) {
                Ok(p) => Some(p),
                Err(e) => {
                    log.log_msg(&format!(
                        "no ambient capabilities on this kernel ({}): xray keeps running as root (gid {})",
                        util::strerror(e),
                        MV_XRAY_BPF_GID
                    ));
                    None
                }
            }
        } else {
            None
        };
        let (ep_r, ep_w) = pipe_pair().inspect_err(|_| {
            fd_close(tun);
            fd_close(cfgfd);
            fd_close(assetfd);
            fd_close(dns_sv.0);
            fd_close(dns_sv.1);
        })?;
        // Build envp in parent.
        let mut envp: Vec<CString> = Vec::new();
        for (k, v) in std::env::vars() {
            let kv = format!("{k}={v}");
            if launch.env_remove_prefixes.iter().any(|p| kv.starts_with(p)) {
                continue;
            }
            if let Ok(c) = CString::new(kv) {
                envp.push(c);
            }
        }
        for (k, v) in &launch_env {
            if let Ok(c) = CString::new(format!("{k}={v}")) {
                envp.push(c);
            }
        }
        let argv_c: Vec<CString> = launch
            .argv
            .iter()
            .map(|a| CString::new(a.as_str()).unwrap_or_default())
            .collect();
        let xray_c = CString::new(launch.binary.as_str()).unwrap_or_default();
        let mut argv_ptrs: Vec<*const libc::c_char> = argv_c.iter().map(|c| c.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());
        let mut env_ptrs: Vec<*const libc::c_char> = envp.iter().map(|c| c.as_ptr()).collect();
        env_ptrs.push(std::ptr::null());
        // SAFETY: fork is safe before threads? The daemon has monitor threads;
        // child only uses async-signal-safe syscalls (setsid/fcntl/dup2/close/
        // prctl/setres*/execve/write/_exit).
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe {
                libc::setsid();
                if tun >= 0 {
                    libc::fcntl(tun, libc::F_SETFD, 0);
                }
                if assetfd >= 0 {
                    libc::fcntl(assetfd, libc::F_SETFD, 0);
                }
                if dns_sv.1 >= 0 {
                    libc::fcntl(dns_sv.1, libc::F_SETFD, 0);
                }
                if fakefd >= 0 {
                    libc::fcntl(fakefd, libc::F_SETFD, 0);
                }
                libc::dup2(cfgfd, 0);
                if out >= 0 {
                    libc::dup2(out, 1);
                    libc::dup2(out, 2);
                }
                let _ = crate::service::privdrop::oom_protect(0);
                if let Some(p) = &pv {
                    let (step, errno) = crate::service::privdrop::drop_priv(p);
                    if step != crate::service::privdrop::PrivStep::Ok {
                        let rec = [step as i32, errno];
                        let _ = libc::write(ep_w, rec.as_ptr().cast(), std::mem::size_of_val(&rec));
                        libc::_exit(126);
                    }
                } else {
                    // Changing gid while staying uid 0 keeps all root
                    // capabilities across execve(); the unique gid is what
                    // XRAY_SELF_GID / tproxy's gid guard recognise when xray
                    // cannot drop to MV_XRAY_UID.
                    libc::setresgid(MV_XRAY_BPF_GID, MV_XRAY_BPF_GID, MV_XRAY_BPF_GID);
                }
                libc::execve(xray_c.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
                let rec = [-1i32, last_errno()];
                let _ = libc::write(ep_w, rec.as_ptr().cast(), std::mem::size_of_val(&rec));
                libc::_exit(127);
            }
        }
        fd_close(ep_w);
        fd_close(tun);
        fd_close(cfgfd);
        fd_close(assetfd);
        fd_close(dns_sv.1);
        if pid < 0 {
            log.log_msg(&format!("fork failed: {}", util::strerror(last_errno())));
            fd_close(ep_r);
            fd_close(dns_sv.0);
            return Err(-1);
        }
        let mut rec = [0i32; 2];
        let mut r: isize;
        loop {
            r = unsafe { libc::read(ep_r, rec.as_mut_ptr().cast(), std::mem::size_of_val(&rec)) };
            if !(r < 0 && last_errno() == libc::EINTR) {
                break;
            }
        }
        fd_close(ep_r);
        if r as usize == std::mem::size_of_val(&rec) {
            let mut st = 0i32;
            unsafe {
                libc::waitpid(pid, &mut st, 0);
            }
            fd_close(dns_sv.0);
            if rec[0] < 0 {
                log.log_msg(&format!(
                    "cannot execute {}: {}",
                    launch.binary,
                    util::strerror(rec[1])
                ));
            } else {
                let step = match rec[0] {
                    1 => crate::service::privdrop::PrivStep::KeepCaps,
                    2 => crate::service::privdrop::PrivStep::Groups,
                    3 => crate::service::privdrop::PrivStep::SetGid,
                    4 => crate::service::privdrop::PrivStep::SetUid,
                    5 => crate::service::privdrop::PrivStep::CapSet,
                    6 => crate::service::privdrop::PrivStep::Ambient,
                    _ => crate::service::privdrop::PrivStep::Ok,
                };
                let (uid, gid) = launch.drop.unwrap_or((0, 0));
                log.log_msg(&format!(
                    "cannot drop xray to uid {uid} gid {gid}: {} failed: {}",
                    step.name(),
                    util::strerror(rec[1])
                ));
            }
            return Err(-1);
        }
        oom_check(pid, log);
        if let Some((uid, gid)) = launch.drop {
            if pv.is_some() {
                log.log_msg(&format!(
                    "xray runs as uid {uid} gid {gid} with all capabilities kept (ambient)"
                ));
            }
        }
        Ok((pid, dns_sv.0))
    }

    fn open_tun_retry(tun_name: &str, log: &ServiceLogger) -> Option<i32> {
        const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
        #[repr(C)]
        struct IfReq {
            name: [u8; 16],
            data: [u8; 24],
        }
        for attempt in 0..25 {
            let path = CString::new("/dev/net/tun").ok()?;
            // SAFETY: open(2) with valid path and flags.
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
            if fd < 0 {
                log.log_msg(&format!(
                    "cannot open /dev/net/tun: {}",
                    util::strerror(last_errno())
                ));
                return None;
            }
            let mut ifr = IfReq {
                name: [0; 16],
                data: [0; 24],
            };
            let b = tun_name.as_bytes();
            let n = b.len().min(15);
            ifr.name[..n].copy_from_slice(&b[..n]);
            // IFF_TUN | IFF_NO_PI = 0x0001 | 0x1000
            let flags: i16 = 0x1001;
            ifr.data[..2].copy_from_slice(&flags.to_ne_bytes());
            // SAFETY: ifr valid for TUNSETIFF.
            let rc = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut ifr) };
            if rc == 0 {
                return Some(fd);
            }
            let e = last_errno();
            fd_close(fd);
            if e != libc::EBUSY {
                log.log_msg(&format!(
                    "TUNSETIFF {tun_name} failed: {}",
                    util::strerror(e)
                ));
                return None;
            }
            if attempt == 0 {
                log.log_msg(&format!(
                    "TUNSETIFF {tun_name} busy, waiting for the previous owner to release it"
                ));
            }
            util::sleep_ms(200);
        }
        log.log_msg(&format!(
            "TUNSETIFF {tun_name} failed: {} (still busy after retries)",
            util::strerror(libc::EBUSY)
        ));
        None
    }

    fn config_to_fd(path: &str, log: &ServiceLogger) -> Option<i32> {
        let c = CString::new(path).ok()?;
        // SAFETY: valid path, read-only open.
        let input = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if input < 0 {
            log.log_msg(&format!(
                "cannot open config {path}: {}",
                util::strerror(last_errno())
            ));
            return None;
        }
        let mut out = memfd_config();
        if out < 0 {
            let tmp = format!("/dev/.mv_cfg.{}", std::process::id());
            if let Ok(tc) = CString::new(tmp.as_str()) {
                // SAFETY: valid path, create exclusive.
                out = unsafe {
                    libc::open(
                        tc.as_ptr(),
                        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                        0o600,
                    )
                };
                if out >= 0 {
                    // SAFETY: unlink named path; fd stays.
                    unsafe {
                        libc::unlink(tc.as_ptr());
                    }
                }
            }
        }
        if out < 0 {
            log.log_msg(&format!(
                "cannot create a config copy: {}",
                util::strerror(last_errno())
            ));
            fd_close(input);
            return None;
        }
        let mut buf = [0u8; 65536];
        loop {
            // SAFETY: input open, buf valid.
            let n = unsafe { libc::read(input, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 && last_errno() == libc::EINTR {
                continue;
            }
            if n <= 0 {
                break;
            }
            let mut off = 0usize;
            while off < n as usize {
                // SAFETY: out open, slice valid.
                let w = unsafe { libc::write(out, buf[off..].as_ptr().cast(), (n as usize) - off) };
                if w < 0 && last_errno() == libc::EINTR {
                    continue;
                }
                if w <= 0 {
                    log.log_msg(&format!(
                        "config copy failed: {}",
                        util::strerror(last_errno())
                    ));
                    fd_close(input);
                    fd_close(out);
                    return None;
                }
                off += w as usize;
            }
        }
        fd_close(input);
        // SAFETY: seek to start.
        if unsafe { libc::lseek(out, 0, libc::SEEK_SET) } < 0 {
            fd_close(out);
            return None;
        }
        Some(out)
    }

    fn memfd_create(name: &[u8]) -> i32 {
        #[cfg(target_arch = "aarch64")]
        const NR: i64 = 279;
        #[cfg(target_arch = "x86_64")]
        const NR: i64 = 319;
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            let _ = name;
            return -1;
        }
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        {
            // SAFETY: memfd_create syscall with valid NUL-terminated name.
            unsafe {
                libc::syscall(
                    NR,
                    name.as_ptr().cast::<libc::c_char>(),
                    1u32, // MFD_CLOEXEC
                ) as i32
            }
        }
    }

    fn memfd_config() -> i32 {
        memfd_create(b"xray-config\0")
    }

    /// `fakedns_maps_fd`: fakeip <-> domain map of xray's FakeDNS. Created once
    /// and never closed, so every xray (re)start inherits the same content.
    fn fakedns_maps_fd(log: &ServiceLogger) -> i32 {
        use std::sync::atomic::{AtomicI32, Ordering};
        static FD: AtomicI32 = AtomicI32::new(-1);
        let cur = FD.load(Ordering::SeqCst);
        if cur >= 0 {
            return cur;
        }
        let mut fd = memfd_create(b"fakedns-maps\0");
        if fd < 0 {
            let tmp = format!("/dev/.mv_fakedns.{}", std::process::id());
            if let Ok(c) = CString::new(tmp.as_str()) {
                // SAFETY: c is a valid NUL-terminated path; exclusive create.
                fd = unsafe {
                    libc::open(
                        c.as_ptr(),
                        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                        0o600,
                    )
                };
                if fd >= 0 {
                    // SAFETY: unlink named path; fd stays open.
                    unsafe {
                        libc::unlink(c.as_ptr());
                    }
                }
            }
        }
        if fd < 0 {
            log.log_msg(&format!(
                "cannot create the fakedns map file: {}",
                util::strerror(last_errno())
            ));
            return -1;
        }
        // SAFETY: fcntl duplicate above low fds.
        let hi = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10) };
        if hi >= 0 {
            fd_close(fd);
            fd = hi;
        }
        FD.store(fd, Ordering::SeqCst);
        fd
    }

    fn location_assets_open(launch: &XrayLaunch, log: &ServiceLogger) -> i32 {
        location_assets_seed(launch, log);
        let dir = format!("{}/location_assets", launch.data_dir);
        let c = match CString::new(dir.as_str()) {
            Ok(c) => c,
            Err(_) => return -1,
        };
        // SAFETY: valid path, O_DIRECTORY.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            log.log_msg(&format!(
                "cannot open {dir}: {} (xray uses the bundled databases)",
                util::strerror(last_errno())
            ));
            return -1;
        }
        // SAFETY: fcntl duplicate above low fds.
        let hi = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10) };
        if hi >= 0 {
            fd_close(fd);
            hi
        } else {
            fd
        }
    }

    fn socketpair_pair() -> Option<(i32, i32)> {
        let mut sv = [0i32; 2];
        // SAFETY: sv valid for socketpair.
        if unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                sv.as_mut_ptr(),
            )
        } < 0
        {
            return None;
        }
        // Duplicate child end above 9 like C.
        // SAFETY: fcntl on valid fd.
        let hi = unsafe { libc::fcntl(sv[1], libc::F_DUPFD_CLOEXEC, 10) };
        if hi >= 0 {
            fd_close(sv[1]);
            sv[1] = hi;
        }
        Some((sv[0], sv[1]))
    }

    fn oom_check(pid: i32, log: &ServiceLogger) {
        let path = format!("/proc/{pid}/oom_score_adj");
        if let Some(b) = util::read_file_capped(&path, 16) {
            if String::from_utf8_lossy(&b).trim() == "-1000" {
                log.log_msg("xray oom_score_adj = -1000 (protected from the OOM killer)");
                return;
            }
        }
        let ok = crate::service::privdrop::oom_protect(pid).is_ok();
        let val = util::read_file_capped(&path, 16)
            .map(|b| String::from_utf8_lossy(&b).trim().to_string())
            .unwrap_or_default();
        if ok && val == "-1000" {
            log.log_msg("xray oom_score_adj set to -1000 from the service");
        } else {
            log.log_msg(&format!(
                "cannot protect xray from the OOM killer (oom_score_adj={val}): {}",
                util::strerror(last_errno())
            ));
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod real {
    use super::*;
    pub fn kill(_pid: i32, _sig: i32) -> bool {
        false
    }
    pub fn pid_gone(_pid: i32) -> bool {
        true
    }
    pub fn kill_group(_pid: i32, _sig: i32) {}
    pub fn spawn_bpf(_argv: &[String], _gid: u32, _log_fd: Option<i32>) -> Result<i32, i32> {
        Err(-38)
    }
    pub fn find_apk(_moddir: &str, _host: &RealHost) -> Option<String> {
        None
    }
    pub fn run_app_main(
        _apk: &str,
        _class: &str,
        _arg1: Option<&str>,
        _arg2: Option<&str>,
        _timeout_ms: i32,
    ) -> Option<String> {
        None
    }
    pub fn run_process(
        _argv: &[String],
        _timeout_ms: u64,
        _stop: Option<&Arc<crate::service::worker::StopToken>>,
    ) -> Option<i32> {
        None
    }
    pub fn start_java(
        _apk: &str,
        _argv_tail: &[String],
        _log_path: Option<&str>,
        _truncate_over: Option<u64>,
    ) -> i32 {
        -1
    }
    pub fn poll_child(_pid: i32) -> Option<i32> {
        None
    }
    pub fn wait_child(_pid: i32, _ms: u64) -> Option<i32> {
        None
    }
    pub fn spawn_app_process_stdio(
        _apk: &str,
        _argv_tail: &[String],
        _log_path: Option<&str>,
    ) -> Result<AppProc, i32> {
        Err(-38)
    }
    pub fn fd_readable(_fd: i32, _timeout_ms: i32) -> bool {
        false
    }
    pub fn fd_read(_fd: i32, _buf: &mut [u8]) -> i32 {
        -1
    }
    pub fn fd_write(_fd: i32, _buf: &[u8]) -> i32 {
        -1
    }
    pub fn fd_close(_fd: i32) {}
    pub fn fd_shutdown(_fd: i32) {}
    pub fn fd_set_nonblock(_fd: i32) {}
    pub fn bpf_open_pin(_path: &str) -> i32 {
        -38
    }
    pub fn bpf_prog_id_is(_id: u32, _name: &str) -> bool {
        false
    }
    pub fn spawn_xray(_launch: &XrayLaunch, _log: &ServiceLogger) -> Result<(i32, i32), i32> {
        Err(-38)
    }
}

#[cfg(test)]
pub(crate) fn seed_kernel(kernel: &crate::xtables::FakeKernel) {
    use crate::xtables::wire;
    use crate::xtables::{Family, IptImage};
    for fam in [Family::V4, Family::V6] {
        for (table, valid) in [
            ("raw", 0x3u32),
            ("mangle", 0x1f),
            ("nat", 0x3),
            ("filter", 0x0e),
        ] {
            if kernel.image(fam, table).is_some() {
                continue;
            }
            let mut entries: Vec<u8> = Vec::new();
            let mut hook = [0u32; 5];
            let mut under = [0u32; 5];
            let mut num = 0u32;
            for (h, slot) in hook.iter_mut().enumerate() {
                if valid & (1 << h) != 0 {
                    *slot = entries.len() as u32;
                    under[h] = entries.len() as u32;
                    entries.extend_from_slice(&wire::make_std_entry(fam, -2));
                    num += 1;
                }
            }
            entries.extend_from_slice(&wire::make_error_entry(fam, "ERROR"));
            num += 1;
            kernel.set_image(
                fam,
                table,
                IptImage {
                    valid_hooks: valid,
                    hook_entry: hook,
                    underflow: under,
                    num_entries: num,
                    size: entries.len() as u32,
                    entries,
                    ctr_map: None,
                },
            );
        }
    }
}
