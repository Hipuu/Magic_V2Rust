//! Control pipe server core, ported from `native/jni/service/control.c`.
//!
//! Two kinds of clients write one line per command into the control FIFO:
//!
//! * plain   `"<verb>\n"` - fire and forget (boot sequencer, `service --stop`);
//! * request `"REQ <reply-fifo> <verb>\n"` - `proxy_control`: the answer goes
//!   through a FIFO the client created: `"<exit code>\n"` followed by
//!   `"o <stdout>"` / `"e <stderr>"` lines.
//!
//! `status`, `latency_heartbeat`, `log_flush` and `log_dump ...` are answered
//! synchronously by the reader thread; every other verb goes through a
//! 64-slot queue to one executor thread so jobs still run strictly in order.

use std::collections::VecDeque;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

use crate::paths::MvPaths;
use crate::service::log::ServiceLogger;
use crate::service::proc_track::ProcTracker;
use crate::service::util;
use crate::service::xraylog::LogBuffer;

/// Capacity of a job's verb buffer in C (`char verb[64]`).
pub const VERB_CAP: usize = 64;
/// Capacity of a job's reply path buffer in C (`char reply[200]`).
pub const REPLY_CAP: usize = 200;
/// Capacity of the output buffer in C (`char buf[480]`).
pub const OUT_BUF_CAP: usize = 480;
/// Job queue capacity (`QCAP`).
pub const QUEUE_CAP: usize = 64;

/// Result buffer (`out_t`): exit code + `o `/`e ` lines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Out {
    pub rc: i32,
    buf: Vec<u8>,
}

impl Out {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a line of `kind` (`b'o'` or `b'e'`) with the exact truncation
    /// rules of `out_line`: drop the line when `n + 4 >= 480`, prefix two
    /// bytes, keep at most `480 - n - 3` message bytes after the prefix
    /// (i.e. total buffer max 478 bytes), terminate with `\n`.
    pub fn line(&mut self, kind: u8, text: &[u8]) {
        let start = self.buf.len();
        if start + 4 >= OUT_BUF_CAP {
            return;
        }
        self.buf.push(kind);
        self.buf.push(b' ');
        let max_text = OUT_BUF_CAP - self.buf.len() - 3;
        let n = text.len().min(max_text);
        self.buf.extend_from_slice(&text[..n]);
        self.buf.push(b'\n');
    }

    /// `OUT(o, ...)`: a stdout line.
    pub fn out(&mut self, text: &str) {
        self.line(b'o', text.as_bytes());
    }

    /// `ERR(o, ...)`: a stderr line.
    pub fn err(&mut self, text: &str) {
        self.line(b'e', text.as_bytes());
    }

    /// Parsed output lines as `(kind, text)`.
    pub fn lines(&self) -> Vec<(u8, String)> {
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < self.buf.len() {
            let end = self.buf[pos..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|i| pos + i)
                .unwrap_or(self.buf.len());
            if end > pos + 1 {
                out.push((
                    self.buf[pos],
                    String::from_utf8_lossy(&self.buf[pos + 2..end]).into_owned(),
                ));
            }
            pos = end + 1;
        }
        out
    }

    /// Raw output buffer bytes (`o ...`/`e ...` lines).
    pub fn buf_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Wire representation sent to a reply FIFO: `"<rc>\n"` + buffer.
    pub fn wire_bytes(&self) -> Vec<u8> {
        let mut v = format!("{}\n", self.rc).into_bytes();
        v.extend_from_slice(&self.buf);
        v
    }
}

// ------------------------------------------------------------- hooks ---

/// Failure of a service hook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpsError {
    /// The module is out of scope for this port (structured not-implemented).
    NotImplemented(&'static str),
    /// Hook failed: negative errno for errno-style hooks (`traffic_*`), or a
    /// generic failure status otherwise.
    Failed(i32),
}

/// Result of a service hook.
pub type OpsResult<T = ()> = Result<T, OpsError>;

/// Extension points for the daemon modules that are not ported yet
/// (routing, iface, xray lifecycle, traffic, monitors, webui, subupdate,
/// sysdns, ...).
///
/// Every method defaults to [`OpsError::NotImplemented`] so the control
/// protocol answers out-of-scope verbs with a clear structured
/// `e <verb>: not implemented` line (exit code 1) while framing, queueing,
/// fast-path replies and status words stay identical to the C daemon.
pub trait ServiceOps: Send + Sync {
    fn real_iface_refresh(&self) -> OpsResult {
        Err(OpsError::NotImplemented("real_iface_refresh"))
    }
    fn refresh_uid_rule(&self) -> OpsResult {
        Err(OpsError::NotImplemented("refresh_uid_rule"))
    }
    fn dns_refresh_prepare(&self) -> OpsResult {
        Err(OpsError::NotImplemented("dns_refresh_prepare"))
    }
    fn start_xray(&self) -> OpsResult {
        Err(OpsError::NotImplemented("start_xray"))
    }
    fn stop_xray(&self) -> OpsResult {
        Err(OpsError::NotImplemented("stop_xray"))
    }
    fn restart_xray(&self) -> OpsResult {
        Err(OpsError::NotImplemented("restart_xray"))
    }
    fn hold_traffic(&self) -> OpsResult {
        Err(OpsError::NotImplemented("hold_traffic"))
    }
    fn release_traffic(&self) -> OpsResult {
        Err(OpsError::NotImplemented("release_traffic"))
    }
    fn webui_rules_sync(&self) -> OpsResult {
        Err(OpsError::NotImplemented("webui_rules_sync"))
    }
    fn iface_monitor_start(&self) -> OpsResult {
        Err(OpsError::NotImplemented("iface_monitor_start"))
    }
    fn iface_monitor_stop(&self) -> OpsResult {
        Err(OpsError::NotImplemented("iface_monitor_stop"))
    }
    fn apps_monitor_start(&self) -> OpsResult {
        Err(OpsError::NotImplemented("apps_monitor_start"))
    }
    fn apps_monitor_stop(&self) -> OpsResult {
        Err(OpsError::NotImplemented("apps_monitor_stop"))
    }
    fn latency_monitor_start(&self) -> OpsResult {
        Err(OpsError::NotImplemented("latency_monitor_start"))
    }
    fn latency_monitor_stop(&self) -> OpsResult {
        Err(OpsError::NotImplemented("latency_monitor_stop"))
    }
    fn traffic_poll(&self, _counting: bool) -> OpsResult {
        Err(OpsError::NotImplemented("traffic_poll"))
    }
    fn traffic_ctl_cmd(&self, _cmd: &str) -> OpsResult {
        Err(OpsError::NotImplemented("traffic_ctl_cmd"))
    }
    fn traffic_reset(&self) -> OpsResult {
        Err(OpsError::NotImplemented("traffic_reset"))
    }
    fn traffic_set(&self, _on: bool) -> OpsResult {
        Err(OpsError::NotImplemented("traffic_set"))
    }
    fn get_active_interface(&self) -> OpsResult<String> {
        Err(OpsError::NotImplemented("get_active_interface"))
    }
    fn ip_hunt_reset(&self) -> OpsResult {
        Err(OpsError::NotImplemented("ip_hunt_reset"))
    }
    fn check_ip_hunter(&self, _iface: &str) -> OpsResult {
        Err(OpsError::NotImplemented("check_ip_hunter"))
    }
    // boot / shutdown hooks
    fn sub_update_start(&self) -> OpsResult {
        Err(OpsError::NotImplemented("sub_update_start"))
    }
    fn sub_update_stop(&self) -> OpsResult {
        Err(OpsError::NotImplemented("sub_update_stop"))
    }
    fn webui_start(&self) -> OpsResult {
        Err(OpsError::NotImplemented("webui_start"))
    }
    fn webui_stop(&self) -> OpsResult {
        Err(OpsError::NotImplemented("webui_stop"))
    }
    fn ensure_exclude_app_chain(&self) -> OpsResult {
        Err(OpsError::NotImplemented("ensure_exclude_app_chain"))
    }
    fn traffic_ctl_apply(&self) -> OpsResult {
        Err(OpsError::NotImplemented("traffic_ctl_apply"))
    }
    fn traffic_autostart(&self) -> OpsResult {
        Err(OpsError::NotImplemented("traffic_autostart"))
    }
    fn traffic_ctl_remove(&self) -> OpsResult {
        Err(OpsError::NotImplemented("traffic_ctl_remove"))
    }
    fn traffic_remove(&self) -> OpsResult {
        Err(OpsError::NotImplemented("traffic_remove"))
    }
    fn remove_uid_rule(&self) -> OpsResult {
        Err(OpsError::NotImplemented("remove_uid_rule"))
    }
    fn remove_backup_rule(&self) -> OpsResult {
        Err(OpsError::NotImplemented("remove_backup_rule"))
    }
    fn print_netinfo(&self) -> OpsResult {
        Err(OpsError::NotImplemented("print_netinfo"))
    }
}

/// Default operations table: every out-of-scope hook answers not implemented.
#[derive(Default)]
pub struct StubOps;

impl ServiceOps for StubOps {}

// ---------------------------------------------------------------- core ---

/// Injectable wall clock (seconds since the epoch).
pub trait Clock: Send + Sync {
    fn now_s(&self) -> i64;
}

/// Real system clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_s(&self) -> i64 {
        util::now_s()
    }
}

/// Shared service state used by the control protocol and boot/shutdown code.
pub struct ServiceCore {
    pub paths: MvPaths,
    pub log: Arc<ServiceLogger>,
    pub tracker: Arc<ProcTracker>,
    pub xlog: Arc<LogBuffer>,
    pub ops: Arc<dyn ServiceOps>,
    pub clock: Arc<dyn Clock>,
    /// `g_lock`: serialises network/xray state changes.
    pub lock: Mutex<()>,
}

impl ServiceCore {
    pub fn new(
        paths: MvPaths,
        log: Arc<ServiceLogger>,
        tracker: Arc<ProcTracker>,
        xlog: Arc<LogBuffer>,
        ops: Arc<dyn ServiceOps>,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        Arc::new(Self {
            paths,
            log,
            tracker,
            xlog,
            ops,
            clock,
            lock: Mutex::new(()),
        })
    }

    /// `config_present`: override session config or a non-empty DATADIR config.
    pub fn config_present(&self) -> bool {
        util::ov_active(&self.paths)
            || fs::metadata(self.paths.config_file())
                .map(|m| m.len() > 0)
                .unwrap_or(false)
    }

    /// `verb_status`: one word + exit code: running 0 / stopped 1 / crashed 2.
    pub fn verb_status(&self) -> Out {
        let mut o = Out::new();
        if self.tracker.running("xray") {
            o.rc = 0;
            o.out("running");
        } else if self.tracker.crashed("xray") {
            o.rc = 2;
            o.out("crashed");
        } else {
            o.rc = 1;
            o.out("stopped");
        }
        o
    }

    fn not_impl(&self, verb: &str) -> Out {
        let mut o = Out::new();
        o.rc = 1;
        o.err(&format!("{verb}: not implemented"));
        o
    }

    /// Fast verbs answered by the reader thread (`do_fast`).
    pub fn do_fast(&self, c: &str) -> Out {
        if c == "status" {
            return self.verb_status();
        }
        if c == "log_flush" {
            self.xlog.flush();
            let mut o = Out::new();
            o.out("ok");
            return o;
        }
        if let Some(rest) = c.strip_prefix("log_dump ") {
            let Some((n, pid)) = parse_log_dump_args(rest) else {
                let mut o = Out::new();
                o.rc = 1;
                o.err("bad log_dump");
                return o;
            };
            if n > MAX_DUMP_LINES || pid <= 0 {
                let mut o = Out::new();
                o.rc = 1;
                o.err("bad log_dump");
                return o;
            }
            let path = self.paths.xlog_dump_path(pid);
            let r = self.xlog.dump_file(&path, n as usize);
            if r < 0 {
                let mut o = Out::new();
                o.rc = 1;
                o.err(&format!("log_dump: {}", util::strerror(-r)));
                return o;
            }
            return Out::new();
        }
        // latency_heartbeat: refresh the heartbeat file when it exists.
        let hb = self.paths.latency_hb_file();
        if util::exists(&hb) {
            let _ = util::write_file_fmt(&hb, format_args!("{}\n", self.clock.now_s()));
        }
        Out::new()
    }

    /// Queued verbs (`do_job`).  Out-of-scope hooks reply with
    /// exit code 1 and `e <verb>: not implemented`.
    pub fn do_job(&self, c: &str) -> Out {
        let mut o = Out::new();
        if c == "wait" {
            return o;
        }
        if c == "apply_cur_iface" || c == "reapply" {
            self.log.log_msg("re-applying uid rule");
            // real_iface_refresh is void in C; the rule refresh decides.
            let _ = self.ops.real_iface_refresh();
            {
                let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
                if matches!(
                    self.ops.refresh_uid_rule(),
                    Err(OpsError::NotImplemented(_))
                ) {
                    return self.not_impl(c);
                }
            }
            return o;
        }
        if c == "start" {
            if self.tracker.running("xray") {
                o.out("running");
                return o;
            }
            if !self.config_present() {
                o.rc = 1;
                o.err("no config");
                return o;
            }
            // dns_refresh_prepare is a void pre-step in C; only start_xray
            // being unavailable marks the verb out of scope.
            let _ = self.ops.dns_refresh_prepare();
            let started = {
                let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
                self.ops.start_xray()
            };
            if let Err(OpsError::NotImplemented(_)) = started {
                return self.not_impl("start");
            }
            if self.tracker.running("xray") {
                o.out("started");
            } else {
                o.rc = 1;
                o.err("start failed, see service.log");
            }
            return o;
        }
        if c == "stop" {
            let r = {
                let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
                self.ops.stop_xray()
            };
            match r {
                Err(OpsError::NotImplemented(_)) => return self.not_impl("stop"),
                Ok(()) | Err(OpsError::Failed(_)) => {
                    o.out("stopped");
                }
            }
            return o;
        }
        if c == "reload_config" || c == "reload" {
            let r = {
                let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
                self.ops.restart_xray()
            };
            match r {
                Ok(()) => o.out("reloaded"),
                Err(OpsError::NotImplemented(_)) => return self.not_impl(c),
                Err(OpsError::Failed(_)) => {
                    o.rc = 1;
                    o.err("reload failed, see service.log");
                }
            }
            return o;
        }
        if c == "hard_restart" || c == "restart" {
            let start_result;
            {
                let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
                // hold_traffic/stop_xray/release_traffic are void/unchecked
                // in C; start_xray's result decides the reply.
                let _ = self.ops.hold_traffic();
                let _ = self.ops.stop_xray();
                start_result = self.ops.start_xray();
                if matches!(start_result, Err(OpsError::Failed(_))) {
                    self.log.log_msg("hard_restart: start failed");
                }
                let _ = self.ops.release_traffic();
            }
            match start_result {
                Ok(()) => o.out("restarted"),
                Err(OpsError::NotImplemented(_)) => return self.not_impl(c),
                Err(OpsError::Failed(_)) => {
                    o.rc = 1;
                    o.err("restart failed, see service.log");
                }
            }
            return o;
        }
        if c == "webui_rules" {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            if self.tracker.running("xray")
                && matches!(
                    self.ops.webui_rules_sync(),
                    Err(OpsError::NotImplemented(_))
                )
            {
                return self.not_impl("webui_rules");
            }
            return o;
        }
        if c == "start_monitor" {
            if matches!(
                self.ops.iface_monitor_start(),
                Err(OpsError::NotImplemented(_))
            ) {
                return self.not_impl(c);
            }
            return o;
        }
        if c == "stop_monitor" {
            if matches!(
                self.ops.iface_monitor_stop(),
                Err(OpsError::NotImplemented(_))
            ) {
                return self.not_impl(c);
            }
            return o;
        }
        if c == "start_monitor_apps" {
            if matches!(
                self.ops.apps_monitor_start(),
                Err(OpsError::NotImplemented(_))
            ) {
                return self.not_impl(c);
            }
            return o;
        }
        if c == "stop_monitor_apps" {
            if matches!(
                self.ops.apps_monitor_stop(),
                Err(OpsError::NotImplemented(_))
            ) {
                return self.not_impl(c);
            }
            self.log.log_msg("apps monitor stopped");
            return o;
        }
        if c == "start_monitor_latency" {
            if matches!(
                self.ops.latency_monitor_start(),
                Err(OpsError::NotImplemented(_))
            ) {
                return self.not_impl(c);
            }
            return o;
        }
        if c == "stop_monitor_latency" {
            if matches!(
                self.ops.latency_monitor_stop(),
                Err(OpsError::NotImplemented(_))
            ) {
                return self.not_impl(c);
            }
            self.log.log_msg("latency monitor stopped");
            return o;
        }
        if c == "traffic_poll" || c == "traffic_readonly" {
            let counting = c == "traffic_poll";
            match self.ops.traffic_poll(counting) {
                Ok(()) => o.out("ok"),
                Err(OpsError::NotImplemented(_)) => return self.not_impl(c),
                Err(OpsError::Failed(e)) => {
                    o.rc = 1;
                    o.err(&format!("traffic: {}", util::strerror(-e)));
                }
            }
            return o;
        }
        if let Some(rest) = c.strip_prefix("traffic_") {
            if let Some(sp) = rest.find(' ') {
                let cmd = &c[8..];
                let prefix = &c[..8 + sp];
                match self.ops.traffic_ctl_cmd(cmd) {
                    Ok(()) => o.out("ok"),
                    Err(OpsError::NotImplemented(_)) => {
                        o.rc = 1;
                        o.err(&format!("{prefix}: not implemented"));
                    }
                    Err(OpsError::Failed(e)) => {
                        o.rc = 1;
                        o.err(&format!("traffic: {}", util::strerror(-e)));
                    }
                }
                return o;
            }
        }
        if c == "traffic_reset" {
            match self.ops.traffic_reset() {
                Ok(()) => o.out("ok"),
                Err(OpsError::NotImplemented(_)) => return self.not_impl(c),
                Err(OpsError::Failed(e)) => {
                    o.rc = 1;
                    o.err(&format!("traffic_reset: {}", util::strerror(-e)));
                }
            }
            return o;
        }
        if c == "traffic_stop" || c == "traffic_start" {
            let on = c == "traffic_start";
            match self.ops.traffic_set(on) {
                Ok(()) => o.out("ok"),
                Err(OpsError::NotImplemented(_)) => return self.not_impl(c),
                Err(OpsError::Failed(e)) => {
                    o.rc = 1;
                    o.err(&format!("traffic: {}", util::strerror(-e)));
                }
            }
            return o;
        }
        if c == "reset_mobile_network" {
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            match self.ops.get_active_interface() {
                Ok(iface) => {
                    if matches!(self.ops.ip_hunt_reset(), Err(OpsError::NotImplemented(_))) {
                        return self.not_impl(c);
                    }
                    if matches!(
                        self.ops.check_ip_hunter(&iface),
                        Err(OpsError::NotImplemented(_))
                    ) {
                        return self.not_impl(c);
                    }
                }
                Err(OpsError::NotImplemented(_)) => return self.not_impl(c),
                Err(OpsError::Failed(_)) => {}
            }
            return o;
        }
        o.rc = 2;
        o.err(&format!("unknown command: {c}"));
        o
    }
}

// ------------------------------------------------------ fast helpers ---

const MAX_DUMP_LINES: u64 = 100_000;

/// `is_fast`: verbs answered by the reader thread.
pub fn is_fast(verb: &str) -> bool {
    verb == "status"
        || verb == "latency_heartbeat"
        || verb == "log_flush"
        || verb.starts_with("log_dump ")
}

/// Parses `sscanf(c + 9, "%lu %d", &n, &pid) == 2` semantics for `log_dump`.
pub fn parse_log_dump_args(s: &str) -> Option<(u64, i32)> {
    let b = s.as_bytes();
    let mut i = 0;
    let skip_ws = |i: &mut usize| {
        while *i < b.len() && util::c_isspace(b[*i]) {
            *i += 1;
        }
    };
    skip_ws(&mut i);
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let ds = i;
    let mut acc: u64 = 0;
    let mut overflow = false;
    while i < b.len() && b[i].is_ascii_digit() {
        let (m, o1) = acc.overflowing_mul(10);
        let (a, o2) = m.overflowing_add((b[i] - b'0') as u64);
        overflow |= o1 || o2;
        acc = if overflow { u64::MAX } else { a };
        i += 1;
    }
    if i == ds {
        return None;
    }
    let n = if overflow {
        u64::MAX
    } else if neg {
        0u64.wrapping_sub(acc)
    } else {
        acc
    };
    skip_ws(&mut i);
    let mut neg2 = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg2 = b[i] == b'-';
        i += 1;
    }
    let ds2 = i;
    let mut acc2: i64 = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        acc2 = acc2.saturating_mul(10).saturating_add((b[i] - b'0') as i64);
        i += 1;
    }
    if i == ds2 {
        return None;
    }
    let v = if neg2 { -acc2 } else { acc2 };
    let pid = v.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
    Some((n, pid))
}

// --------------------------------------------------------- transports ---

/// Transport that delivers replies into the client's reply FIFO.
pub trait ReplyTransport: Send + Sync {
    fn send(&self, path: &str, out: &Out);
}

/// Real FIFO reply transport (`reply_send` open/fstat/write part).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct FifoReplyTransport;

#[cfg(any(target_os = "linux", target_os = "android"))]
impl ReplyTransport for FifoReplyTransport {
    fn send(&self, path: &str, out: &Out) {
        use std::ffi::CString;
        let Ok(c) = CString::new(path) else {
            return;
        };
        // SAFETY: c is a valid NUL-terminated path; flags are scalar.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_WRONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: st is a valid writable stat buffer and fd is open.
        let rc = unsafe { libc::fstat(fd, &mut st) };
        if rc != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFIFO {
            // SAFETY: fd is owned by this function.
            unsafe { libc::close(fd) };
            return;
        }
        let msg = out.wire_bytes();
        let mut off = 0usize;
        while off < msg.len() {
            // SAFETY: msg[off..] is a valid byte slice; fd is open for writing.
            let w = unsafe {
                libc::write(
                    fd,
                    msg[off..].as_ptr().cast::<libc::c_void>(),
                    msg.len() - off,
                )
            };
            if w > 0 {
                off += w as usize;
                continue;
            }
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if w < 0 && err == libc::EINTR {
                continue;
            }
            if w < 0 && err == libc::EAGAIN {
                let mut p = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: p is a valid pollfd for one descriptor.
                let pr = unsafe { libc::poll(&mut p, 1, 2000) };
                if pr <= 0 {
                    break;
                }
                continue;
            }
            break;
        }
        // SAFETY: fd is owned by this function.
        unsafe { libc::close(fd) };
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub struct FifoReplyTransport;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl ReplyTransport for FifoReplyTransport {
    fn send(&self, _path: &str, _out: &Out) {}
}

/// One queued job: verb + reply FIFO path (truncated to 199 bytes like C).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub verb: String,
    pub reply: String,
}

struct QueueState {
    jobs: VecDeque<Job>,
    quit: bool,
}

/// Control loop server: protocol parsing, fast path and queued executor.
pub struct ControlServer {
    pub core: Arc<ServiceCore>,
    reply: Arc<dyn ReplyTransport>,
    q: Mutex<QueueState>,
    cv: Condvar,
    exec: Mutex<Option<JoinHandle<()>>>,
    exec_started: AtomicBool,
}

/// Whether `path` is an acceptable reply FIFO path: inside `RUN_DIR/` and
/// without `..` (`reply_send` validation).
pub fn validate_reply_path(paths: &MvPaths, path: &str) -> bool {
    let prefix = format!("{}/", paths.run_dir());
    path.starts_with(&prefix) && !path.contains("..")
}

fn truncate_bytes_boundary(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

impl ControlServer {
    pub fn new(core: Arc<ServiceCore>, reply: Arc<dyn ReplyTransport>) -> Self {
        Self {
            core,
            reply,
            q: Mutex::new(QueueState {
                jobs: VecDeque::new(),
                quit: false,
            }),
            cv: Condvar::new(),
            exec: Mutex::new(None),
            exec_started: AtomicBool::new(false),
        }
    }

    /// Starts the single executor thread (`pthread_create(executor)`).
    pub fn start_executor(self: &Arc<Self>) -> bool {
        if self.exec_started.swap(true, Ordering::SeqCst) {
            return true;
        }
        let server = Arc::clone(self);
        let handle = std::thread::Builder::new()
            .name("control-exec".to_string())
            .spawn(move || server.executor_loop());
        match handle {
            Ok(h) => {
                *self.exec.lock().unwrap_or_else(|e| e.into_inner()) = Some(h);
                true
            }
            Err(_) => {
                self.exec_started.store(false, Ordering::SeqCst);
                false
            }
        }
    }

    fn executor_loop(self: Arc<Self>) {
        loop {
            let job = {
                let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if q.quit {
                        return;
                    }
                    if let Some(job) = q.jobs.pop_front() {
                        break job;
                    }
                    q = self.cv.wait(q).unwrap_or_else(|e| e.into_inner());
                }
            };
            let o = self.core.do_job(&job.verb);
            if o.rc == 2 {
                self.core
                    .log
                    .log_msg(&format!("unknown command: {}", job.verb));
            }
            self.core
                .log
                .log_debug(&format!("control: {} -> {}", job.verb, o.rc));
            let reply = if job.reply.is_empty() {
                None
            } else {
                Some(job.reply.as_str())
            };
            self.send_reply(reply, &o);
        }
    }

    fn send_reply(&self, reply: Option<&str>, o: &Out) {
        let Some(path) = reply else {
            return;
        };
        if path.is_empty() {
            return;
        }
        if !validate_reply_path(&self.core.paths, path) {
            self.core
                .log
                .log_msg(&format!("control: refusing reply path {path}"));
            return;
        }
        self.reply.send(path, o);
    }

    /// `enqueue`: returns false when the 64-slot queue is full.
    fn enqueue(&self, verb: &str, reply: &str) -> bool {
        let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
        if q.jobs.len() >= QUEUE_CAP {
            return false;
        }
        q.jobs.push_back(Job {
            verb: truncate_bytes_boundary(verb, VERB_CAP - 1),
            reply: truncate_bytes_boundary(reply, REPLY_CAP - 1),
        });
        self.cv.notify_one();
        true
    }

    /// `handle_line`: returns `true` when the service must stop (`stop_svc`).
    pub fn handle_line(&self, line: &str) -> bool {
        let line = util::trim_c(line);
        if line.is_empty() {
            return false;
        }
        let mut reply: Option<String> = None;
        let verb_owned: String;
        let verb: &str;
        if let Some(rest) = line.strip_prefix("REQ ") {
            let Some(sp) = rest.find(' ') else {
                self.core
                    .log
                    .log_msg(&format!("control: malformed request: {line}"));
                return false;
            };
            reply = Some(rest[..sp].to_string());
            verb_owned = rest[sp + 1..].trim_start_matches(' ').to_string();
            verb = &verb_owned;
        } else {
            verb = line;
        }
        if verb.len() >= VERB_CAP {
            let mut o = Out::new();
            o.rc = 2;
            o.err("unknown command");
            self.send_reply(reply.as_deref(), &o);
            return false;
        }
        if is_fast(verb) {
            let o = self.core.do_fast(verb);
            self.send_reply(reply.as_deref(), &o);
            return false;
        }
        if verb == "stop_svc" {
            let o = Out::new();
            self.send_reply(reply.as_deref(), &o);
            return true;
        }
        if !self.enqueue(verb, reply.as_deref().unwrap_or("")) {
            self.core
                .log
                .log_msg(&format!("control: queue full, dropping {verb}"));
            let mut o = Out::new();
            o.rc = 1;
            o.err("service busy");
            self.send_reply(reply.as_deref(), &o);
        }
        false
    }

    /// Number of jobs currently waiting in the queue.
    pub fn queued_len(&self) -> usize {
        self.q.lock().unwrap_or_else(|e| e.into_inner()).jobs.len()
    }

    /// Stops the executor (after the job it is running) and answers whatever
    /// is still queued with `rc=1` / `e service is stopping`.
    pub fn stop_executor(&self) {
        {
            let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
            q.quit = true;
            self.cv.notify_all();
        }
        let handle = self.exec.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        self.exec_started.store(false, Ordering::SeqCst);
        loop {
            let job = {
                let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
                q.jobs.pop_front()
            };
            let Some(job) = job else {
                break;
            };
            let mut o = Out::new();
            o.rc = 1;
            o.err("service is stopping");
            let reply = if job.reply.is_empty() {
                None
            } else {
                Some(job.reply.as_str())
            };
            self.send_reply(reply, &o);
        }
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        {
            let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
            q.quit = true;
            self.cv.notify_all();
        }
        let handle = self.exec.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

/// Line buffer of the reader loop (`buf[1024]`, `have`): splits on `\n`,
/// trims each line, skips empty lines and discards overlong unterminated
/// lines once 1023 bytes accumulate.
#[derive(Default)]
pub struct LineBuffer {
    buf: Vec<u8>,
}

impl LineBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds bytes as if returned by `read()` calls; returns trimmed,
    /// non-empty complete lines.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = chunk;
        while !rest.is_empty() {
            let allowed = 1024usize.saturating_sub(self.buf.len() + 1);
            if allowed == 0 {
                self.buf.clear();
                continue;
            }
            let take = allowed.min(rest.len());
            self.buf.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            let mut start = 0usize;
            while let Some(rel) = self.buf[start..].iter().position(|&b| b == b'\n') {
                let end = start + rel;
                let trimmed = util::trim_c_bytes(&self.buf[start..end]);
                if !trimmed.is_empty() {
                    out.push(String::from_utf8_lossy(trimmed).into_owned());
                }
                start = end + 1;
            }
            if start > 0 {
                self.buf.drain(..start);
            }
            if self.buf.len() >= 1023 {
                self.buf.clear();
            }
        }
        out
    }

    /// Unfinished line length.
    pub fn pending_len(&self) -> usize {
        self.buf.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::log::CaptureSink;
    use crate::service::proc_track::{ProcExitCb, ProcTracker, ProcessProbe, Reaper};
    use std::collections::HashMap;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    // ------------------------------------------------ test doubles ---

    struct FakeReaper {
        pending: Mutex<HashMap<i32, Vec<ProcExitCb>>>,
    }

    impl FakeReaper {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                pending: Mutex::new(HashMap::new()),
            })
        }
        fn exit(&self, pid: i32, status: i32) {
            let cb = {
                let mut p = self.pending.lock().unwrap();
                p.get_mut(&pid).and_then(|v| {
                    if v.is_empty() {
                        None
                    } else {
                        Some(v.remove(0))
                    }
                })
            };
            if let Some(cb) = cb {
                cb(pid, status);
            }
        }
    }

    impl Reaper for FakeReaper {
        fn spawn(&self, pid: i32, _name: String, on_exit: ProcExitCb) -> bool {
            self.pending
                .lock()
                .unwrap()
                .entry(pid)
                .or_default()
                .push(on_exit);
            true
        }
    }

    struct NoProbe;
    impl ProcessProbe for NoProbe {
        fn is_gone(&self, _pid: i32) -> bool {
            false
        }
        fn sleep_ms(&self, _ms: u64) {}
    }

    struct FixedClock(i64);
    impl Clock for FixedClock {
        fn now_s(&self) -> i64 {
            self.0
        }
    }

    struct RecordingReply {
        sent: Mutex<Vec<(String, Out)>>,
        cv: Condvar,
    }

    impl RecordingReply {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                sent: Mutex::new(Vec::new()),
                cv: Condvar::new(),
            })
        }
        fn wait_for(&self, n: usize, timeout: Duration) -> Vec<(String, Out)> {
            let deadline = Instant::now() + timeout;
            let mut sent = self.sent.lock().unwrap();
            loop {
                if sent.len() >= n {
                    return sent.clone();
                }
                let now = Instant::now();
                if now >= deadline {
                    return sent.clone();
                }
                let (guard, _) = self
                    .cv
                    .wait_timeout(sent, deadline - now)
                    .unwrap_or_else(|e| e.into_inner());
                sent = guard;
            }
        }
    }

    impl ReplyTransport for RecordingReply {
        fn send(&self, path: &str, out: &Out) {
            self.sent
                .lock()
                .unwrap()
                .push((path.to_string(), out.clone()));
            self.cv.notify_all();
        }
    }

    #[derive(Default)]
    struct RecordingOps {
        calls: Mutex<Vec<String>>,
        start_result: Mutex<Option<OpsResult>>,
        restart_result: Mutex<Option<OpsResult>>,
        stop_result: Mutex<Option<OpsResult>>,
        traffic_poll_result: Mutex<Option<OpsResult>>,
        traffic_ctl_result: Mutex<Option<OpsResult>>,
        active_iface: Mutex<Option<OpsResult<String>>>,
        tracker: Mutex<Option<Arc<ProcTracker>>>,
        block_on: Mutex<Option<(String, mpsc::Receiver<()>)>>,
        entered: Mutex<Option<mpsc::Sender<String>>>,
    }

    impl RecordingOps {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
        fn push(&self, s: &str) {
            let block = {
                let mut b = self.block_on.lock().unwrap();
                if let Some((name, _)) = b.as_ref() {
                    if name == s {
                        let pair = b.take().unwrap();
                        Some(pair)
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some((name, rx)) = block {
                if let Some(tx) = self.entered.lock().unwrap().take() {
                    let _ = tx.send(name);
                }
                let _ = rx.recv();
            }
            self.calls.lock().unwrap().push(s.to_string());
        }
    }

    impl ServiceOps for RecordingOps {
        fn real_iface_refresh(&self) -> OpsResult {
            self.push("real_iface_refresh");
            Ok(())
        }
        fn refresh_uid_rule(&self) -> OpsResult {
            self.push("refresh_uid_rule");
            Ok(())
        }
        fn dns_refresh_prepare(&self) -> OpsResult {
            self.push("dns_refresh_prepare");
            Ok(())
        }
        fn start_xray(&self) -> OpsResult {
            self.push("start_xray");
            let r = self.start_result.lock().unwrap().clone();
            match r {
                Some(res) => {
                    if res.is_ok() {
                        if let Some(t) = self.tracker.lock().unwrap().clone() {
                            t.track_pid(4242, "xray", None);
                        }
                    }
                    res
                }
                None => {
                    if let Some(t) = self.tracker.lock().unwrap().clone() {
                        t.track_pid(4242, "xray", None);
                    }
                    Ok(())
                }
            }
        }
        fn stop_xray(&self) -> OpsResult {
            self.push("stop_xray");
            let r = self.stop_result.lock().unwrap().clone();
            match r {
                Some(res) => res,
                None => {
                    if let Some(t) = self.tracker.lock().unwrap().clone() {
                        t.untrack("xray");
                    }
                    Ok(())
                }
            }
        }
        fn restart_xray(&self) -> OpsResult {
            self.push("restart_xray");
            self.restart_result
                .lock()
                .unwrap()
                .clone()
                .unwrap_or(Ok(()))
        }
        fn hold_traffic(&self) -> OpsResult {
            self.push("hold_traffic");
            Ok(())
        }
        fn release_traffic(&self) -> OpsResult {
            self.push("release_traffic");
            Ok(())
        }
        fn webui_rules_sync(&self) -> OpsResult {
            self.push("webui_rules_sync");
            Ok(())
        }
        fn iface_monitor_start(&self) -> OpsResult {
            self.push("iface_monitor_start");
            Ok(())
        }
        fn iface_monitor_stop(&self) -> OpsResult {
            self.push("iface_monitor_stop");
            Ok(())
        }
        fn apps_monitor_start(&self) -> OpsResult {
            self.push("apps_monitor_start");
            Ok(())
        }
        fn apps_monitor_stop(&self) -> OpsResult {
            self.push("apps_monitor_stop");
            Ok(())
        }
        fn latency_monitor_start(&self) -> OpsResult {
            self.push("latency_monitor_start");
            Ok(())
        }
        fn latency_monitor_stop(&self) -> OpsResult {
            self.push("latency_monitor_stop");
            Ok(())
        }
        fn traffic_poll(&self, counting: bool) -> OpsResult {
            self.push(if counting {
                "traffic_poll"
            } else {
                "traffic_readonly"
            });
            self.traffic_poll_result
                .lock()
                .unwrap()
                .clone()
                .unwrap_or(Ok(()))
        }
        fn traffic_ctl_cmd(&self, cmd: &str) -> OpsResult {
            self.push(&format!("traffic_ctl:{cmd}"));
            self.traffic_ctl_result
                .lock()
                .unwrap()
                .clone()
                .unwrap_or(Ok(()))
        }
        fn traffic_reset(&self) -> OpsResult {
            self.push("traffic_reset");
            Ok(())
        }
        fn traffic_set(&self, on: bool) -> OpsResult {
            self.push(if on { "traffic_start" } else { "traffic_stop" });
            Ok(())
        }
        fn get_active_interface(&self) -> OpsResult<String> {
            self.push("get_active_interface");
            self.active_iface
                .lock()
                .unwrap()
                .clone()
                .unwrap_or(Ok("wlan0".to_string()))
        }
        fn ip_hunt_reset(&self) -> OpsResult {
            self.push("ip_hunt_reset");
            Ok(())
        }
        fn check_ip_hunter(&self, iface: &str) -> OpsResult {
            self.push(&format!("check_ip_hunter:{iface}"));
            Ok(())
        }
        fn sub_update_start(&self) -> OpsResult {
            self.push("sub_update_start");
            Ok(())
        }
        fn sub_update_stop(&self) -> OpsResult {
            self.push("sub_update_stop");
            Ok(())
        }
        fn webui_start(&self) -> OpsResult {
            self.push("webui_start");
            Ok(())
        }
        fn webui_stop(&self) -> OpsResult {
            self.push("webui_stop");
            Ok(())
        }
        fn ensure_exclude_app_chain(&self) -> OpsResult {
            self.push("ensure_exclude_app_chain");
            Ok(())
        }
        fn traffic_ctl_apply(&self) -> OpsResult {
            self.push("traffic_ctl_apply");
            Ok(())
        }
        fn traffic_autostart(&self) -> OpsResult {
            self.push("traffic_autostart");
            Ok(())
        }
        fn traffic_ctl_remove(&self) -> OpsResult {
            self.push("traffic_ctl_remove");
            Ok(())
        }
        fn traffic_remove(&self) -> OpsResult {
            self.push("traffic_remove");
            Ok(())
        }
        fn remove_uid_rule(&self) -> OpsResult {
            self.push("remove_uid_rule");
            Ok(())
        }
        fn remove_backup_rule(&self) -> OpsResult {
            self.push("remove_backup_rule");
            Ok(())
        }
        fn print_netinfo(&self) -> OpsResult {
            self.push("print_netinfo");
            Ok(())
        }
    }

    struct Env {
        root: std::path::PathBuf,
        paths: MvPaths,
        reaper: Arc<FakeReaper>,
        tracker: Arc<ProcTracker>,
        logger: Arc<ServiceLogger>,
        log_cap: Arc<CaptureSink>,
        xlog: Arc<LogBuffer>,
        core: Arc<ServiceCore>,
    }

    impl Drop for Env {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn env_with(ops: Arc<dyn ServiceOps>, clock: i64) -> Env {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "mv2r_ctl_{}_{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let paths = MvPaths::for_test(&root.to_string_lossy());
        fs::create_dir_all(paths.run_dir()).unwrap();
        fs::create_dir_all(&paths.data_dir).unwrap();
        fs::create_dir_all(paths.override_dir()).unwrap();
        let reaper = FakeReaper::new();
        let tracker = Arc::new(ProcTracker::new(reaper.clone(), Arc::new(NoProbe)));
        let (logger, log_cap) = ServiceLogger::capture();
        let xlog = Arc::new(LogBuffer::new());
        xlog.init();
        let core = ServiceCore::new(
            paths.clone(),
            logger.clone(),
            tracker.clone(),
            xlog.clone(),
            ops,
            Arc::new(FixedClock(clock)),
        );
        Env {
            root,
            paths,
            reaper,
            tracker,
            logger,
            log_cap,
            xlog,
            core,
        }
    }

    struct Twin {
        ops: Arc<RecordingOps>,
        env: Env,
    }

    fn twin(clock: i64) -> Twin {
        let ops = Arc::new(RecordingOps::default());
        let env = env_with(ops.clone(), clock);
        *ops.tracker.lock().unwrap() = Some(env.tracker.clone());
        Twin { ops, env }
    }

    // ----------------------------------------------------- Out tests ---

    #[test]
    fn out_formats_lines_and_wire() {
        let mut o = Out::new();
        assert_eq!(o.wire_bytes(), b"0\n");
        assert!(o.lines().is_empty());
        o.out("hello");
        o.err("bad thing");
        assert_eq!(o.rc, 0);
        assert_eq!(o.wire_bytes(), b"0\no hello\ne bad thing\n");
        assert_eq!(
            o.lines(),
            vec![(b'o', "hello".to_string()), (b'e', "bad thing".to_string())]
        );
        o.rc = 2;
        assert_eq!(o.wire_bytes(), b"2\no hello\ne bad thing\n");
    }

    #[test]
    fn out_truncation_matches_c_buffer_limits() {
        let mut o = Out::new();
        o.out(&"x".repeat(1000));
        assert_eq!(o.buf_bytes().len(), 478);
        assert_eq!(o.buf_bytes()[0], b'o');
        assert_eq!(o.buf_bytes()[1], b' ');
        assert_eq!(o.buf_bytes()[477], b'\n');
        // Buffer has 478 bytes: next line is dropped (478 + 4 >= 480).
        o.out("ignored");
        assert_eq!(o.buf_bytes().len(), 478);
        assert_eq!(o.buf_bytes().iter().filter(|&&b| b == b'\n').count(), 1);

        // Near the boundary: 475 bytes already used -> 475+4<480, one line
        // with zero message bytes is appended.
        let mut o = Out::new();
        o.line(b'o', &vec![b'a'; 472]); // 2 + 472 + 1 = 475
        assert_eq!(o.buf_bytes().len(), 475);
        o.out("xyz"); // 475+4=479 < 480 -> max_text = 480-477-3 = 0
        assert_eq!(o.buf_bytes().len(), 478);
        assert_eq!(&o.buf_bytes()[475..], b"o \n");
    }

    #[test]
    fn parse_log_dump_sscanf_semantics() {
        assert_eq!(parse_log_dump_args("100 1234"), Some((100, 1234)));
        assert_eq!(parse_log_dump_args("  \t 0 7"), Some((0, 7)));
        assert_eq!(parse_log_dump_args("+5 -3"), Some((5, -3)));
        assert_eq!(parse_log_dump_args("5 7 trailing"), Some((5, 7)));
        assert_eq!(parse_log_dump_args("5"), None);
        assert_eq!(parse_log_dump_args(""), None);
        assert_eq!(parse_log_dump_args("x 1"), None);
        assert_eq!(parse_log_dump_args("5 x"), None);
        assert_eq!(parse_log_dump_args("-1 5"), Some((u64::MAX, 5)));
    }

    // ----------------------------------------------------- env tests ---

    #[test]
    fn status_precedence_running_crashed_stopped() {
        let t = twin(1000);
        let mut out = t.env.core.do_fast("status");
        assert_eq!(out.rc, 1);
        assert_eq!(out.lines(), vec![(b'o', "stopped".to_string())]);
        assert_eq!(out.wire_bytes(), b"1\no stopped\n");

        t.env.tracker.track_pid(500, "xray", None);
        out = t.env.core.do_fast("status");
        assert_eq!(out.rc, 0);
        assert_eq!(out.lines(), vec![(b'o', "running".to_string())]);

        t.env.reaper.exit(500, 139);
        out = t.env.core.do_fast("status");
        assert_eq!(out.rc, 2);
        assert_eq!(out.lines(), vec![(b'o', "crashed".to_string())]);
        assert_eq!(out.wire_bytes(), b"2\no crashed\n");

        t.env.tracker.untrack("xray");
        out = t.env.core.do_fast("status");
        assert_eq!(out.rc, 1);
        assert_eq!(out.wire_bytes(), b"1\no stopped\n");
    }

    #[test]
    fn fast_log_flush_dump_and_latency_heartbeat() {
        let t = twin(1_700_000_000);
        t.env.xlog.push_line(b"one".to_vec());
        t.env.xlog.push_line(b"two".to_vec());
        t.env.xlog.push_line(b"three".to_vec());
        // log_dump <lines> <pid>
        let mut out = t.env.core.do_fast("log_dump 2 77");
        assert_eq!(out.rc, 0);
        assert_eq!(out.wire_bytes(), b"0\n");
        let path = t.env.paths.xlog_dump_path(77);
        assert_eq!(fs::read_to_string(&path).unwrap(), "two\nthree\n");
        // log_dump 0 dumps all.
        let _ = t.env.core.do_fast("log_dump 0 78");
        assert_eq!(
            fs::read_to_string(t.env.paths.xlog_dump_path(78)).unwrap(),
            "one\ntwo\nthree\n"
        );
        // Invalid requests (do_fast is only reached for fast verbs; a bare
        // "log_dump" is not fast and goes through the queue).
        for bad in [
            "log_dump x 1",
            "log_dump 5 0",
            "log_dump 5 -2",
            "log_dump 100001 5",
        ] {
            let o = t.env.core.do_fast(bad);
            assert_eq!(o.rc, 1, "{bad}");
            assert_eq!(o.lines(), vec![(b'e', "bad log_dump".to_string())], "{bad}");
        }
        // log_flush clears and replies ok.
        out = t.env.core.do_fast("log_flush");
        assert_eq!(out.rc, 0);
        assert_eq!(out.lines(), vec![(b'o', "ok".to_string())]);
        assert!(t.env.xlog.is_empty());

        // latency_heartbeat only writes when the file exists.
        let hb = t.env.paths.latency_hb_file();
        let o = t.env.core.do_fast("latency_heartbeat");
        assert_eq!(o.rc, 0);
        assert!(o.buf_bytes().is_empty());
        assert!(!util::exists(&hb));
        fs::write(&hb, b"old").unwrap();
        let o = t.env.core.do_fast("latency_heartbeat");
        assert_eq!(o.rc, 0);
        assert!(o.buf_bytes().is_empty());
        assert_eq!(fs::read_to_string(&hb).unwrap(), "1700000000\n");
    }

    #[test]
    fn log_dump_file_error_reports_errno() {
        let t = twin(1);
        // Remove run dir so the dump path cannot be created.
        let run_dir = t.env.paths.run_dir();
        fs::remove_dir_all(&run_dir).unwrap();
        let o = t.env.core.do_fast("log_dump 5 9");
        assert_eq!(o.rc, 1);
        assert_eq!(
            o.lines(),
            vec![(b'e', "log_dump: No such file or directory".to_string())]
        );
    }

    #[test]
    fn is_fast_matches_c_rules() {
        assert!(is_fast("status"));
        assert!(is_fast("latency_heartbeat"));
        assert!(is_fast("log_flush"));
        assert!(is_fast("log_dump 10 5"));
        assert!(!is_fast("log_dump"));
        assert!(!is_fast("log_dumpX 1 2"));
        assert!(!is_fast("start"));
    }

    #[test]
    fn job_start_flow_matches_c() {
        let t = twin(1);
        // No config -> error even before calling hooks.
        let mut o = t.env.core.do_job("start");
        assert_eq!(o.rc, 1);
        assert_eq!(o.lines(), vec![(b'e', "no config".to_string())]);
        assert!(t.ops.calls().is_empty());

        // With config: dns_refresh_prepare then start_xray; tracker becomes running.
        fs::write(t.env.paths.config_file(), b"{}").unwrap();
        o = t.env.core.do_job("start");
        assert_eq!(o.rc, 0);
        assert_eq!(o.lines(), vec![(b'o', "started".to_string())]);
        assert_eq!(t.ops.calls(), vec!["dns_refresh_prepare", "start_xray"]);
        assert!(t.env.tracker.running("xray"));

        // Already running -> "running" without calling hooks again.
        let before = t.ops.calls().len();
        o = t.env.core.do_job("start");
        assert_eq!(o.rc, 0);
        assert_eq!(o.lines(), vec![(b'o', "running".to_string())]);
        assert_eq!(t.ops.calls().len(), before);

        // Crashed child is not running: start is attempted again.
        t.env.reaper.exit(4242, 1);
        assert!(t.env.tracker.crashed("xray"));
        o = t.env.core.do_job("start");
        assert_eq!(o.rc, 0);
        assert_eq!(o.lines(), vec![(b'o', "started".to_string())]);

        // Hook succeeds but nothing is tracked -> C error text.
        let t2 = twin(1);
        fs::write(t2.env.paths.config_file(), b"{}").unwrap();
        *t2.ops.start_result.lock().unwrap() = Some(Ok(()));
        // Prevent tracking in start_xray by clearing the tracker hook.
        *t2.ops.tracker.lock().unwrap() = None;
        o = t2.env.core.do_job("start");
        assert_eq!(o.rc, 1);
        assert_eq!(
            o.lines(),
            vec![(b'e', "start failed, see service.log".to_string())]
        );

        // Hook failed -> same C error text.
        *t2.ops.start_result.lock().unwrap() = Some(Err(OpsError::Failed(-1)));
        o = t2.env.core.do_job("start");
        assert_eq!(o.rc, 1);
        assert_eq!(
            o.lines(),
            vec![(b'e', "start failed, see service.log".to_string())]
        );

        // Hook not implemented -> structured not implemented.
        *t2.ops.start_result.lock().unwrap() = Some(Err(OpsError::NotImplemented("start_xray")));
        o = t2.env.core.do_job("start");
        assert_eq!(o.rc, 1);
        assert_eq!(
            o.lines(),
            vec![(b'e', "start: not implemented".to_string())]
        );

        // Override session config alone also satisfies config_present.
        let t3 = twin(1);
        fs::write(t3.env.paths.override_config_file(), b"{}").unwrap();
        o = t3.env.core.do_job("start");
        assert_eq!(o.rc, 0);
        assert_eq!(o.lines(), vec![(b'o', "started".to_string())]);
        // Empty config file does not count.
        let mut t4 = twin(1);
        fs::write(t4.env.paths.config_file(), b"").unwrap();
        o = t4.env.core.do_job("start");
        assert_eq!(o.rc, 1);
        assert_eq!(o.lines(), vec![(b'e', "no config".to_string())]);
        let _ = &mut t4;
    }

    #[test]
    fn job_stop_reload_restart_flows() {
        let t = twin(1);
        let mut o = t.env.core.do_job("stop");
        assert_eq!(o.rc, 0);
        assert_eq!(o.lines(), vec![(b'o', "stopped".to_string())]);
        assert_eq!(t.ops.calls(), vec!["stop_xray"]);

        *t.ops.stop_result.lock().unwrap() = Some(Err(OpsError::NotImplemented("stop_xray")));
        o = t.env.core.do_job("stop");
        assert_eq!(o.rc, 1);
        assert_eq!(o.lines(), vec![(b'e', "stop: not implemented".to_string())]);
        *t.ops.stop_result.lock().unwrap() = None;

        for verb in ["reload", "reload_config"] {
            let t = twin(1);
            let o = t.env.core.do_job(verb);
            assert_eq!(o.rc, 0);
            assert_eq!(o.lines(), vec![(b'o', "reloaded".to_string())]);
            assert_eq!(t.ops.calls(), vec!["restart_xray"]);
            *t.ops.restart_result.lock().unwrap() = Some(Err(OpsError::Failed(-1)));
            let o = t.env.core.do_job(verb);
            assert_eq!(o.rc, 1);
            assert_eq!(
                o.lines(),
                vec![(b'e', "reload failed, see service.log".to_string())]
            );
            *t.ops.restart_result.lock().unwrap() =
                Some(Err(OpsError::NotImplemented("restart_xray")));
            let o = t.env.core.do_job(verb);
            assert_eq!(o.rc, 1);
            assert_eq!(o.lines(), vec![(b'e', format!("{verb}: not implemented"))]);
        }

        for verb in ["restart", "hard_restart"] {
            let t = twin(1);
            let o = t.env.core.do_job(verb);
            assert_eq!(o.rc, 0);
            assert_eq!(o.lines(), vec![(b'o', "restarted".to_string())]);
            assert_eq!(
                t.ops.calls(),
                vec!["hold_traffic", "stop_xray", "start_xray", "release_traffic"]
            );
            // start_xray fails -> C logs and replies restart failed.
            *t.ops.start_result.lock().unwrap() = Some(Err(OpsError::Failed(-1)));
            let o = t.env.core.do_job(verb);
            assert_eq!(o.rc, 1);
            assert_eq!(
                o.lines(),
                vec![(b'e', "restart failed, see service.log".to_string())]
            );
            assert!(t
                .env
                .log_cap
                .text()
                .contains("[service] hard_restart: start failed\n"));
            // start_xray not implemented -> propagated.
            *t.ops.start_result.lock().unwrap() = Some(Err(OpsError::NotImplemented("start_xray")));
            let o = t.env.core.do_job(verb);
            assert_eq!(o.rc, 1);
            assert_eq!(o.lines(), vec![(b'e', format!("{verb}: not implemented"))]);
        }
    }

    #[test]
    fn job_reapply_webui_and_monitors() {
        let t = twin(1);
        let o = t.env.core.do_job("reapply");
        assert_eq!(o.rc, 0);
        assert!(o.lines().is_empty());
        assert_eq!(
            t.ops.calls(),
            vec!["real_iface_refresh", "refresh_uid_rule"]
        );
        assert!(t
            .env
            .log_cap
            .text()
            .contains("[service] re-applying uid rule\n"));
        assert_eq!(t.env.core.do_job("apply_cur_iface").rc, 0);

        let t = twin(1);
        // webui_rules without xray running does nothing.
        let o = t.env.core.do_job("webui_rules");
        assert_eq!(o.rc, 0);
        assert!(t.ops.calls().is_empty());
        t.env.tracker.track_pid(7, "xray", None);
        let o = t.env.core.do_job("webui_rules");
        assert_eq!(o.rc, 0);
        assert_eq!(t.ops.calls(), vec!["webui_rules_sync"]);

        let t = twin(1);
        for (verb, hook) in [
            ("start_monitor", "iface_monitor_start"),
            ("stop_monitor", "iface_monitor_stop"),
            ("start_monitor_apps", "apps_monitor_start"),
            ("start_monitor_latency", "latency_monitor_start"),
        ] {
            let o = t.env.core.do_job(verb);
            assert_eq!(o.rc, 0, "{verb}");
            assert!(o.lines().is_empty(), "{verb}");
            assert_eq!(t.ops.calls().last().unwrap(), hook);
        }
        let o = t.env.core.do_job("stop_monitor_apps");
        assert_eq!(o.rc, 0);
        assert_eq!(t.ops.calls().last().unwrap(), "apps_monitor_stop");
        assert!(t
            .env
            .log_cap
            .text()
            .contains("[service] apps monitor stopped\n"));
        let o = t.env.core.do_job("stop_monitor_latency");
        assert_eq!(o.rc, 0);
        assert_eq!(t.ops.calls().last().unwrap(), "latency_monitor_stop");
        assert!(t
            .env
            .log_cap
            .text()
            .contains("[service] latency monitor stopped\n"));
    }

    #[test]
    fn job_traffic_verbs_and_errno_text() {
        let t = twin(1);
        let mut o = t.env.core.do_job("traffic_poll");
        assert_eq!(o.rc, 0);
        assert_eq!(o.lines(), vec![(b'o', "ok".to_string())]);
        o = t.env.core.do_job("traffic_readonly");
        assert_eq!(o.rc, 0);
        assert_eq!(o.lines(), vec![(b'o', "ok".to_string())]);
        assert_eq!(t.ops.calls(), vec!["traffic_poll", "traffic_readonly"]);
        *t.ops.traffic_poll_result.lock().unwrap() = Some(Err(OpsError::Failed(-13)));
        o = t.env.core.do_job("traffic_poll");
        assert_eq!(o.rc, 1);
        assert_eq!(
            o.lines(),
            vec![(b'e', "traffic: Permission denied".to_string())]
        );
        *t.ops.traffic_poll_result.lock().unwrap() = Some(Err(OpsError::Failed(-2)));
        o = t.env.core.do_job("traffic_readonly");
        assert_eq!(
            o.lines(),
            vec![(b'e', "traffic: No such file or directory".to_string())]
        );

        // traffic_<ctl> <args>: only verbs with a space reach traffic_ctl_cmd.
        let t = twin(1);
        o = t.env.core.do_job("traffic_block aa:bb:cc:dd:ee:ff");
        assert_eq!(o.rc, 0);
        assert_eq!(o.lines(), vec![(b'o', "ok".to_string())]);
        assert_eq!(t.ops.calls(), vec!["traffic_ctl:block aa:bb:cc:dd:ee:ff"]);
        assert_eq!(t.env.core.do_job("traffic_limit aa:bb 1234").rc, 0);
        assert_eq!(
            t.ops.calls().last().unwrap(),
            "traffic_ctl:limit aa:bb 1234"
        );
        *t.ops.traffic_ctl_result.lock().unwrap() = Some(Err(OpsError::Failed(-22)));
        o = t.env.core.do_job("traffic_unblock aa:bb");
        assert_eq!(o.rc, 1);
        assert_eq!(
            o.lines(),
            vec![(b'e', "traffic: Invalid argument".to_string())]
        );

        let t = twin(1);
        o = t.env.core.do_job("traffic_reset");
        assert_eq!(o.rc, 0);
        assert_eq!(t.ops.calls(), vec!["traffic_reset"]);
        o = t.env.core.do_job("traffic_start");
        assert_eq!(o.rc, 0);
        o = t.env.core.do_job("traffic_stop");
        assert_eq!(o.rc, 0);
        assert_eq!(
            t.ops.calls(),
            vec!["traffic_reset", "traffic_start", "traffic_stop"]
        );
        let o = t.env.core.do_job("traffic_bogus");
        assert_eq!(o.rc, 2);
        assert_eq!(
            o.lines(),
            vec![(b'e', "unknown command: traffic_bogus".to_string())]
        );
    }

    #[test]
    fn job_reset_mobile_network_and_unknown() {
        let t = twin(1);
        let o = t.env.core.do_job("reset_mobile_network");
        assert_eq!(o.rc, 0);
        assert!(o.lines().is_empty());
        assert_eq!(
            t.ops.calls(),
            vec![
                "get_active_interface",
                "ip_hunt_reset",
                "check_ip_hunter:wlan0"
            ]
        );
        // No active interface (Failed) -> nothing, rc 0 (C checks == 0).
        let t2 = twin(1);
        *t2.ops.active_iface.lock().unwrap() = Some(Err(OpsError::Failed(-1)));
        let o = t2.env.core.do_job("reset_mobile_network");
        assert_eq!(o.rc, 0);
        assert_eq!(t2.ops.calls(), vec!["get_active_interface"]);

        let t = twin(1);
        let o = t.env.core.do_job("wait");
        assert_eq!(o.rc, 0);
        assert!(o.lines().is_empty());
        let o = t.env.core.do_job("nope");
        assert_eq!(o.rc, 2);
        assert_eq!(o.wire_bytes(), b"2\ne unknown command: nope\n");
        assert!(t.ops.calls().is_empty());
    }

    #[test]
    fn stub_ops_return_structured_not_implemented() {
        let ops: Arc<dyn ServiceOps> = Arc::new(StubOps);
        let env = env_with(ops, 1);
        fs::write(env.paths.config_file(), b"{}").unwrap();
        for (verb, expect_err) in [
            ("reapply", "reapply: not implemented"),
            ("apply_cur_iface", "apply_cur_iface: not implemented"),
            ("start", "start: not implemented"),
            ("stop", "stop: not implemented"),
            ("reload", "reload: not implemented"),
            ("restart", "restart: not implemented"),
            ("start_monitor", "start_monitor: not implemented"),
            ("stop_monitor", "stop_monitor: not implemented"),
            ("start_monitor_apps", "start_monitor_apps: not implemented"),
            ("stop_monitor_apps", "stop_monitor_apps: not implemented"),
            (
                "start_monitor_latency",
                "start_monitor_latency: not implemented",
            ),
            (
                "stop_monitor_latency",
                "stop_monitor_latency: not implemented",
            ),
            ("traffic_poll", "traffic_poll: not implemented"),
            ("traffic_readonly", "traffic_readonly: not implemented"),
            ("traffic_block aa:bb", "traffic_block: not implemented"),
            ("traffic_reset", "traffic_reset: not implemented"),
            ("traffic_start", "traffic_start: not implemented"),
            ("traffic_stop", "traffic_stop: not implemented"),
            (
                "reset_mobile_network",
                "reset_mobile_network: not implemented",
            ),
        ] {
            let o = env.core.do_job(verb);
            assert_eq!(o.rc, 1, "{verb}");
            assert_eq!(
                o.wire_bytes(),
                format!("1\ne {expect_err}\n").as_bytes(),
                "{verb}"
            );
        }
        // In-scope verbs still behave exactly like C with stubbed hooks.
        let o = env.core.do_fast("status");
        assert_eq!(o.rc, 1);
        assert_eq!(o.lines(), vec![(b'o', "stopped".to_string())]);
        let o = env.core.do_job("wait");
        assert_eq!(o.rc, 0);
        assert!(o.lines().is_empty());
        let o = env.core.do_job("webui_rules");
        assert_eq!(o.rc, 0);
        assert!(o.lines().is_empty());
    }

    #[test]
    fn handle_line_req_protocol_and_errors() {
        let t = twin(1);
        let reply = RecordingReply::new();
        let server = Arc::new(ControlServer::new(t.env.core.clone(), reply.clone()));
        let valid = t.env.paths.control_reply_path(11);

        // status through REQ answered immediately.
        assert!(!server.handle_line(&format!("REQ {valid} status")));
        let sent = reply.wait_for(1, Duration::from_millis(200));
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, valid);
        assert_eq!(sent[0].1.wire_bytes(), b"1\no stopped\n");

        // Malformed REQ without space is logged and ignored.
        assert!(!server.handle_line("REQ /only/path"));
        assert!(t
            .env
            .log_cap
            .text()
            .contains("control: malformed request: REQ /only/path\n"));
        assert_eq!(reply.wait_for(1, Duration::from_millis(50)).len(), 1);

        // Verb >= 64 bytes -> rc 2 unknown command, no queue.
        let long_verb = "v".repeat(64);
        assert!(!server.handle_line(&format!("REQ {valid} {long_verb}")));
        let sent = reply.wait_for(2, Duration::from_millis(200));
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[1].1.wire_bytes(), b"2\ne unknown command\n");
        // Empty line is ignored.
        assert!(!server.handle_line("   "));
        // Leading spaces after REQ are skipped; reply path with trailing text.
        let valid2 = t.env.paths.control_reply_path(12);
        assert!(!server.handle_line(&format!("REQ {valid2}   status")));
        let sent = reply.wait_for(3, Duration::from_millis(200));
        assert_eq!(sent[2].0, valid2);
        assert_eq!(sent[2].1.wire_bytes(), b"1\no stopped\n");

        // Empty reply path is silently ignored (reply_send checks *path).
        assert!(!server.handle_line("REQ  status"));
        assert_eq!(reply.wait_for(4, Duration::from_millis(50)).len(), 3);

        // Invalid reply paths are refused and logged, never delivered.
        server.handle_line("REQ /tmp/evil status");
        server.handle_line(&format!("REQ {}/../evil status", t.env.paths.run_dir()));
        let log = t.env.log_cap.text();
        assert!(log.contains("control: refusing reply path /tmp/evil\n"));
        assert!(log.contains("control: refusing reply path "));
        assert!(log.contains("/../evil\n"));
        assert_eq!(reply.wait_for(4, Duration::from_millis(50)).len(), 3);

        // stop_svc replies rc 0 empty and returns true.
        let stop_reply = t.env.paths.control_reply_path(13);
        assert!(server.handle_line(&format!("REQ {stop_reply} stop_svc")));
        let sent = reply.wait_for(4, Duration::from_millis(200));
        assert_eq!(sent.len(), 4);
        assert_eq!(sent[3].0, stop_reply);
        assert_eq!(sent[3].1.wire_bytes(), b"0\n");
        // Plain stop_svc stops too.
        assert!(server.handle_line("stop_svc"));
        assert!(!server.handle_line("status"));
    }

    #[test]
    fn reply_path_validation_rules() {
        let t = twin(1);
        let p = &t.env.paths;
        assert!(validate_reply_path(p, &p.control_reply_path(5)));
        assert!(validate_reply_path(p, &format!("{}/x", p.run_dir())));
        assert!(!validate_reply_path(p, "/tmp/x"));
        assert!(!validate_reply_path(p, &format!("{}/a..b", p.run_dir())));
        assert!(!validate_reply_path(
            p,
            &format!("{}/../run/x", p.run_dir())
        ));
        let prefix = p.run_dir();
        assert!(!validate_reply_path(p, &format!("{prefix}x")));
    }

    #[test]
    fn queue_runs_jobs_in_order_and_fast_path_bypasses() {
        let t = twin(1);
        fs::write(t.env.paths.config_file(), b"{}").unwrap();
        let reply = RecordingReply::new();
        let server = Arc::new(ControlServer::new(t.env.core.clone(), reply.clone()));
        assert!(server.start_executor());

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *t.ops.entered.lock().unwrap() = Some(entered_tx);
        *t.ops.block_on.lock().unwrap() = Some(("start_xray".to_string(), release_rx));

        let p1 = t.env.paths.control_reply_path(1);
        let p2 = t.env.paths.control_reply_path(2);
        let p3 = t.env.paths.control_reply_path(3);
        server.handle_line(&format!("REQ {p1} start"));
        assert_eq!(
            entered_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            "start_xray"
        );
        // While the executor is blocked in start_xray, status is answered at once.
        server.handle_line(&format!("REQ {p2} status"));
        let sent = reply.wait_for(1, Duration::from_secs(2));
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, p2);
        assert_eq!(sent[0].1.rc, 1);
        assert_eq!(sent[0].1.lines(), vec![(b'o', "stopped".to_string())]);

        // A second job is queued strictly after the first.
        server.handle_line(&format!("REQ {p3} wait"));
        assert_eq!(server.queued_len(), 1);
        // Release the blocked job.
        release_tx.send(()).unwrap();
        let sent = reply.wait_for(3, Duration::from_secs(2));
        assert_eq!(sent.len(), 3);
        assert_eq!((sent[1].0.as_str(), sent[1].1.rc), (p1.as_str(), 0));
        assert_eq!(sent[1].1.lines(), vec![(b'o', "started".to_string())]);
        assert_eq!((sent[2].0.as_str(), sent[2].1.rc), (p3.as_str(), 0));
        assert!(sent[2].1.lines().is_empty());
        assert_eq!(t.ops.calls(), vec!["dns_refresh_prepare", "start_xray"]);
        server.stop_executor();
    }

    #[test]
    fn queue_full_replies_service_busy() {
        let t = twin(1);
        fs::write(t.env.paths.config_file(), b"{}").unwrap();
        let reply = RecordingReply::new();
        let server = Arc::new(ControlServer::new(t.env.core.clone(), reply.clone()));
        assert!(server.start_executor());
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *t.ops.entered.lock().unwrap() = Some(entered_tx);
        *t.ops.block_on.lock().unwrap() = Some(("start_xray".to_string(), release_rx));
        let p1 = t.env.paths.control_reply_path(1);
        server.handle_line(&format!("REQ {p1} start"));
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        for i in 0..QUEUE_CAP {
            let p = t.env.paths.control_reply_path(100 + i as i32);
            server.handle_line(&format!("REQ {p} wait"));
        }
        assert_eq!(server.queued_len(), QUEUE_CAP);
        let overflow = t.env.paths.control_reply_path(999);
        server.handle_line(&format!("REQ {overflow} wait"));
        let sent = reply.wait_for(1, Duration::from_secs(2));
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, overflow);
        assert_eq!(sent[0].1.rc, 1);
        assert_eq!(sent[0].1.lines(), vec![(b'e', "service busy".to_string())]);
        assert!(t
            .env
            .log_cap
            .text()
            .contains("control: queue full, dropping wait\n"));
        // Debug logging is off by default: no "control: <verb> -> rc" lines.
        assert!(!t.env.log_cap.text().contains("control: start_xray ->"));

        release_tx.send(()).unwrap();
        // Overflow reply + 1 start reply + 64 queued wait replies.
        let total = 2 + QUEUE_CAP;
        let sent = reply.wait_for(total, Duration::from_secs(5));
        assert_eq!(sent.len(), total);
        assert_eq!(sent[0].0, overflow);
        assert_eq!(sent[0].1.rc, 1);
        assert_eq!(sent[1].0, p1);
        assert_eq!(sent[1].1.rc, 0);
        assert_eq!(sent[1].1.lines(), vec![(b'o', "started".to_string())]);
        for (i, entry) in sent[2..].iter().enumerate() {
            assert_eq!(entry.0, t.env.paths.control_reply_path(100 + i as i32));
            assert_eq!(entry.1.rc, 0);
            assert!(entry.1.lines().is_empty());
        }
        server.stop_executor();
    }

    #[test]
    fn stop_executor_drains_queued_jobs_with_service_stopping() {
        let t = twin(1);
        fs::write(t.env.paths.config_file(), b"{}").unwrap();
        let reply = RecordingReply::new();
        let server = Arc::new(ControlServer::new(t.env.core.clone(), reply.clone()));
        assert!(server.start_executor());
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *t.ops.entered.lock().unwrap() = Some(entered_tx);
        *t.ops.block_on.lock().unwrap() = Some(("start_xray".to_string(), release_rx));
        let p1 = t.env.paths.control_reply_path(1);
        let p2 = t.env.paths.control_reply_path(2);
        server.handle_line(&format!("REQ {p1} start"));
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        server.handle_line(&format!("REQ {p2} stop"));
        // Start stopping in another thread; it blocks joining the executor.
        let s2 = Arc::clone(&server);
        let stopper = std::thread::spawn(move || s2.stop_executor());
        std::thread::sleep(Duration::from_millis(30));
        release_tx.send(()).unwrap();
        stopper.join().unwrap();
        let sent = reply.wait_for(2, Duration::from_secs(2));
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].0, p1);
        assert_eq!(sent[0].1.rc, 0);
        assert_eq!(sent[0].1.lines(), vec![(b'o', "started".to_string())]);
        assert_eq!(sent[1].0, p2);
        assert_eq!(sent[1].1.rc, 1);
        assert_eq!(
            sent[1].1.lines(),
            vec![(b'e', "service is stopping".to_string())]
        );
        // stop_xray was never called for the drained job.
        assert!(!t.ops.calls().contains(&"stop_xray".to_string()));
    }

    #[test]
    fn executor_logs_unknown_command_and_debug_trace() {
        let t = twin(1);
        t.env.logger.set_debug(true);
        let reply = RecordingReply::new();
        let server = Arc::new(ControlServer::new(t.env.core.clone(), reply.clone()));
        assert!(server.start_executor());
        let p = t.env.paths.control_reply_path(5);
        server.handle_line(&format!("REQ {p} bogus_verb"));
        let sent = reply.wait_for(1, Duration::from_secs(2));
        assert_eq!(sent[0].1.rc, 2);
        assert_eq!(
            sent[0].1.lines(),
            vec![(b'e', "unknown command: bogus_verb".to_string())]
        );
        let log = t.env.log_cap.text();
        assert!(log.contains("[service] unknown command: bogus_verb\n"));
        assert!(log.contains("[service] control: bogus_verb -> 2\n"));
        server.stop_executor();
    }

    #[test]
    fn line_buffer_splits_trims_and_discards_overlong() {
        let mut lb = LineBuffer::new();
        assert_eq!(lb.feed(b"  status \r\n"), vec!["status".to_string()]);
        assert_eq!(lb.pending_len(), 0);
        assert_eq!(lb.feed(b"first\n\n  \nsecond"), vec!["first".to_string()]);
        assert_eq!(lb.pending_len(), 6);
        assert_eq!(
            lb.feed(b" part\nthird\n"),
            vec!["second part".to_string(), "third".to_string()]
        );
        // Multiple lines in one chunk, including leading/trailing spaces.
        assert_eq!(
            lb.feed(b" a \n b\n c \n"),
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );
        // A line of 1022 bytes plus newline is accepted.
        let mut lb = LineBuffer::new();
        let l = format!("{}\n", "x".repeat(1022));
        let got = lb.feed(l.as_bytes());
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].len(), 1022);
        // 1023 bytes without newline is discarded.
        let mut lb = LineBuffer::new();
        assert!(lb.feed(&vec![b'y'; 1023]).is_empty());
        assert_eq!(lb.pending_len(), 0);
        // Chunk larger than buffer splits reads: first 1023 bytes discarded,
        // remainder is parsed as the next read.
        let mut lb = LineBuffer::new();
        let mut data = vec![b'z'; 1025];
        data.extend_from_slice(b"ok\n");
        let got = lb.feed(&data);
        // First 1023 z's discarded; remaining "zzok\n" yields "zzok".
        assert_eq!(got, vec!["zzok".to_string()]);
    }
}
