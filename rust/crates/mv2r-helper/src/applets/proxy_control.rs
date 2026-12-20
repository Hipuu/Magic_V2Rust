//! `proxy_control` applet: FIFO control front-end, ported from
//! `native/jni/proxy_control.cpp`.
//!
//! A thin client of the service's control FIFO: it creates a private reply
//! FIFO next to the control pipe, writes `REQ <reply-fifo> <verb>` into the
//! control pipe and prints the answer (`<exit code>`, `o <stdout>`,
//! `e <stderr>` lines).  Diagnostics go to `$DATADIR/proxy_control.log`,
//! never to stdout.  `status` prints exactly one word on stdout
//! (`running` / `crashed` / `stopped`) and encodes the same in the exit code
//! (0 / 2 / 1); without a service it prints `stopped` and exits 1.

use super::Output;
use crate::paths::{DATADIR, STUB_DIR};
use crate::service::util::{self, LocalTime};

/// `kLogMax`: truncate `proxy_control.log` above this size.
pub const LOG_MAX: u64 = 256 * 1024;
/// `kStatusTimeoutMs`.
pub const STATUS_TIMEOUT_MS: i32 = 8000;
/// `kJobTimeoutMs`.
pub const JOB_TIMEOUT_MS: i32 = 150_000;

/// Verbs accepted without arguments (`kVerbs`), in usage order.
pub const VERBS: &[&str] = &[
    "start",
    "stop",
    "restart",
    "reload",
    "status",
    "reapply",
    "start_monitor",
    "stop_monitor",
    "start_monitor_latency",
    "stop_monitor_latency",
    "latency_heartbeat",
    "reset_mobile_network",
    "log_flush",
    "traffic_poll",
    "traffic_readonly",
    "traffic_reset",
    "traffic_stop",
    "traffic_start",
];

/// Verbs that take arguments (`kArgVerbs`): name + argument count.
pub const ARG_VERBS: &[(&str, usize)] = &[
    ("traffic_block", 1),
    ("traffic_unblock", 1),
    ("traffic_limit", 2),
    ("traffic_limit_all", 1),
    ("traffic_reset_mac", 1),
];

/// Paths used by the client applet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientPaths {
    pub data_dir: String,
    pub stub_dir: String,
}

impl Default for ClientPaths {
    fn default() -> Self {
        Self {
            data_dir: DATADIR.to_string(),
            stub_dir: STUB_DIR.to_string(),
        }
    }
}

impl ClientPaths {
    pub fn new(data_dir: impl Into<String>, stub_dir: impl Into<String>) -> Self {
        Self {
            data_dir: data_dir.into(),
            stub_dir: stub_dir.into(),
        }
    }

    pub fn run_dir(&self) -> String {
        format!("{}/run", self.stub_dir)
    }

    pub fn control_pipe(&self) -> String {
        format!("{}/control.pipe", self.run_dir())
    }

    pub fn reply_path(&self, pid: i32) -> String {
        format!("{}.r{}", self.control_pipe(), pid)
    }

    pub fn log_file(&self) -> String {
        format!("{}/proxy_control.log", self.data_dir)
    }

    pub fn xlog_dump_path(&self, pid: i32) -> String {
        format!("{}/xlog.{}", self.run_dir(), pid)
    }
}

/// Outcome of polling the reply FIFO.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollOutcome {
    In,
    HupOrErr,
    Timeout,
    Interrupted,
    Error,
}

/// Result of reading the reply FIFO.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplyRead {
    Data(Vec<u8>),
    Eof,
    /// EAGAIN / EINTR: the C loop just retries.
    Retry,
    Error(i32),
}

/// OS backend for the `proxy_control` client.
pub trait ProxyControlIo {
    fn pid(&mut self) -> i32;
    fn now_s(&mut self) -> i64;
    fn local_time(&mut self, secs: i64) -> LocalTime {
        util::local_time(secs)
    }
    fn file_size(&mut self, path: &str) -> Option<u64>;
    /// Opens the log file with `O_APPEND` (plus truncation when requested),
    /// mode 0600; returns whether the log fd is usable.
    fn open_log(&mut self, path: &str, truncate: bool) -> bool;
    fn log_write(&mut self, bytes: &[u8]);
    fn read_self_exe(&mut self) -> Option<String>;
    fn read_file(&mut self, path: &str) -> Option<Vec<u8>>;
    // ---- FIFO talk ----
    fn open_control_write(&mut self, path: &str) -> Result<(), i32>;
    fn unlink(&mut self, path: &str);
    fn mkfifo(&mut self, path: &str) -> Result<(), i32>;
    fn open_reply_read(&mut self, path: &str) -> Result<(), i32>;
    fn write_control(&mut self, data: &[u8]) -> Result<usize, i32>;
    fn poll_reply(&mut self, timeout_ms: i32) -> PollOutcome;
    fn read_reply(&mut self, buf: &mut [u8]) -> ReplyRead;
    fn close_talk(&mut self);
    // ---- log_read copy ----
    fn open_read(&mut self, path: &str) -> Result<(), i32>;
    fn open_out(&mut self, file: Option<&str>) -> Result<(), i32>;
    fn read_in(&mut self, buf: &mut [u8]) -> Result<usize, i32>;
    fn write_out(&mut self, data: &[u8]) -> Result<usize, i32>;
    fn close_in_out(&mut self);
}

/// `known_verb`.
pub fn known_verb(v: &str) -> bool {
    VERBS.contains(&v)
}

/// `build_arg_verb`: builds `"<verb> <arg>..."` for an argument verb; only
/// hex digits, `:` and digits may travel through the control pipe, each
/// argument 1..=17 bytes.
pub fn build_arg_verb(args: &[String]) -> Option<String> {
    let verb = args.get(1)?;
    for (name, nargs) in ARG_VERBS {
        if verb != name {
            continue;
        }
        if args.len() != 2 + *nargs {
            return None;
        }
        let mut v = (*name).to_string();
        for a in &args[2..] {
            if a.is_empty() || a.len() > 17 {
                return None;
            }
            if !a.bytes().all(|ch| ch.is_ascii_hexdigit() || ch == b':') {
                return None;
            }
            v.push(' ');
            v.push_str(a);
        }
        return Some(v);
    }
    None
}

/// `usage` text: `Usage: <prog> {<verbs>|log_read ...|traffic_* ...}\n`.
pub fn usage_text(prog: &str) -> String {
    let mut list = VERBS.join("|");
    list.push_str("|log_read <lines> [-o <file>]|traffic_block <mac>|traffic_unblock <mac>|traffic_limit <mac> <bytes>|traffic_limit_all <bytes>|traffic_reset_mac <mac>");
    format!("Usage: {prog} {{{list}}}\n")
}

/// Validates `log_read <lines> [-o <file>]` arguments.
pub fn parse_log_read_args(args: &[String]) -> Option<(u64, Option<String>)> {
    if args.len() < 3 {
        return None;
    }
    let n = util::c_strtol_full(&args[2])?;
    if !(0..=100_000).contains(&n) {
        return None;
    }
    if args.len() == 3 {
        return Some((n as u64, None));
    }
    if args.len() == 5 && args[3] == "-o" {
        return Some((n as u64, Some(args[4].clone())));
    }
    None
}

/// C `dirname()` semantics on a POSIX path string.
pub fn dirname(p: &str) -> String {
    let bytes = p.as_bytes();
    if bytes.is_empty() {
        return ".".to_string();
    }
    let mut end = bytes.len();
    while end > 1 && bytes[end - 1] == b'/' {
        end -= 1;
    }
    let s = &p[..end];
    match s.rfind('/') {
        None => ".".to_string(),
        Some(0) => "/".to_string(),
        Some(i) => {
            let mut prefix = &s[..i];
            while prefix.len() > 1 && prefix.ends_with('/') {
                prefix = &prefix[..prefix.len() - 1];
            }
            prefix.to_string()
        }
    }
}

/// `read_debug` property path: `dirname(dirname(self)) + "/module.prop"`
/// using the exact `substr(0, bindir.rfind('/'))` expression from C.
pub fn debug_prop_path(self_exe: &str) -> String {
    let bindir = dirname(self_exe);
    match bindir.rfind('/') {
        Some(i) => format!("{}/module.prop", &bindir[..i]),
        None => format!("{bindir}/module.prop"),
    }
}

/// Parses `module.prop` with `fgets(line, 256)` + `strncmp("debug=", 6)`
/// semantics: the first line starting with `debug=` decides, and only a
/// literal `1` at offset 6 means debug.
pub fn parse_debug_prop(bytes: &[u8]) -> bool {
    let mut pos = 0usize;
    while pos < bytes.len() {
        let remaining = &bytes[pos..];
        let window = &remaining[..remaining.len().min(255)];
        let take = match window.iter().position(|&b| b == b'\n') {
            Some(i) => i + 1,
            None => window.len(),
        };
        let line = &remaining[..take];
        if line.starts_with(b"debug=") {
            return line.get(6) == Some(&b'1');
        }
        pos += take;
    }
    false
}

/// Formats one `proxy_control` log line (`plog`): message truncated to 599
/// bytes (`vsnprintf(msg, 600)`), line truncated to 699 bytes.
pub fn format_plog_line(tm: &LocalTime, pid: i32, msg: &[u8]) -> Vec<u8> {
    let msg = util::until_nul(msg);
    let msg = &msg[..msg.len().min(599)];
    let mut line = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} proxy_control[{}]: ",
        tm.year, tm.mon, tm.day, tm.hour, tm.min, tm.sec, pid
    )
    .into_bytes();
    line.extend_from_slice(msg);
    line.push(b'\n');
    if line.len() > 699 {
        line.truncate(699);
    }
    line
}

/// One parsed reply line: kind byte (`o`, `e`, ...) + text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplyLine {
    pub kind: u8,
    pub text: Vec<u8>,
}

/// Parsed reply from the service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedReply {
    pub rc: i32,
    pub lines: Vec<ReplyLine>,
}

fn strtol_prefix_bytes(b: &[u8]) -> (i64, usize) {
    let mut i = 0usize;
    while i < b.len() && util::c_isspace(b[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let ds = i;
    let mut acc: u128 = 0;
    let mut overflow = false;
    while i < b.len() && b[i].is_ascii_digit() {
        acc = acc * 10 + (b[i] - b'0') as u128;
        if acc > i64::MAX as u128 + 1 {
            overflow = true;
            acc = i64::MAX as u128 + 1;
        }
        i += 1;
    }
    if i == ds {
        return (0, 0);
    }
    let v = if neg {
        if overflow || acc > i64::MAX as u128 {
            i64::MIN
        } else {
            -(acc as i64)
        }
    } else if overflow || acc > i64::MAX as u128 {
        i64::MAX
    } else {
        acc as i64
    };
    (v, i)
}

/// Parses a reply buffer: `"<exit code>\n"` followed by lines
/// `"o <stdout>"` / `"e <stderr>"` (any other kind is logged like stderr).
/// Returns `None` when there is no newline or no leading integer.
pub fn parse_reply(data: &[u8]) -> Option<ParsedReply> {
    let nl = data.iter().position(|&b| b == b'\n')?;
    let c_end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    let (code, end) = strtol_prefix_bytes(&data[..c_end]);
    if end == 0 {
        return None;
    }
    let rc = code as i32;
    let mut lines = Vec::new();
    let mut pos = nl + 1;
    while pos < data.len() {
        let e = data[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| pos + i)
            .unwrap_or(data.len());
        if e - pos >= 2 && data[pos + 1] == b' ' {
            lines.push(ReplyLine {
                kind: data[pos],
                text: data[pos + 2..e].to_vec(),
            });
        }
        pos = e + 1;
    }
    Some(ParsedReply { rc, lines })
}

struct Ctx<'a> {
    io: &'a mut dyn ProxyControlIo,
    paths: &'a ClientPaths,
    debug: bool,
    log_open: bool,
}

impl Ctx<'_> {
    fn plog(&mut self, msg: &[u8]) {
        if !self.log_open {
            return;
        }
        let secs = self.io.now_s();
        let tm = self.io.local_time(secs);
        let pid = self.io.pid();
        let line = format_plog_line(&tm, pid, msg);
        self.io.log_write(&line);
    }

    fn plog_str(&mut self, s: &str) {
        self.plog(s.as_bytes());
    }

    fn fail(&mut self, what: &str) -> i32 {
        self.plog_str(what);
        1
    }
}

fn read_debug(io: &mut dyn ProxyControlIo) -> bool {
    let Some(exe) = io.read_self_exe() else {
        return false;
    };
    let prop = debug_prop_path(&exe);
    match io.read_file(&prop) {
        Some(bytes) => parse_debug_prop(&bytes),
        None => false,
    }
}

fn talk(verb: &str, ctx: &mut Ctx<'_>, out: &mut Output) -> i32 {
    let is_status = verb == "status";
    let pipe = ctx.paths.control_pipe();
    let mut rc = 1;
    if ctx.io.open_control_write(&pipe).is_err() {
        if is_status {
            out.out("stopped\n");
            return 1;
        }
        return ctx.fail("service is not running; reboot to recover");
    }
    let pid = ctx.io.pid();
    let reply = ctx.paths.reply_path(pid);
    ctx.io.unlink(&reply);
    if let Err(e) = ctx.io.mkfifo(&reply) {
        ctx.io.close_talk();
        ctx.plog(format!("mkfifo {}: {}", reply, util::strerror(e)).as_bytes());
        return 1;
    }
    if let Err(e) = ctx.io.open_reply_read(&reply) {
        ctx.io.close_talk();
        ctx.plog(format!("open {}: {}", reply, util::strerror(e)).as_bytes());
        ctx.io.unlink(&reply);
        return 1;
    }
    let req = format!("REQ {reply} {verb}\n");
    match ctx.io.write_control(req.as_bytes()) {
        Ok(n) if n == req.len() => {
            let timeout_secs: i64 = if is_status {
                (STATUS_TIMEOUT_MS / 1000) as i64
            } else {
                (JOB_TIMEOUT_MS / 1000) as i64
            };
            let deadline = ctx.io.now_s() + timeout_secs;
            let mut data: Vec<u8> = Vec::new();
            let mut eof = false;
            while !eof {
                let left = (deadline - ctx.io.now_s()) * 1000;
                if left <= 0 {
                    ctx.plog(
                        format!("'{verb}': no answer from the service within {timeout_secs} s")
                            .as_bytes(),
                    );
                    break;
                }
                match ctx.io.poll_reply(left as i32) {
                    PollOutcome::Interrupted | PollOutcome::Timeout | PollOutcome::Error => {
                        continue
                    }
                    PollOutcome::HupOrErr => eof = true,
                    PollOutcome::In => {
                        let mut buf = [0u8; 1024];
                        match ctx.io.read_reply(&mut buf) {
                            ReplyRead::Data(chunk) => data.extend_from_slice(&chunk),
                            ReplyRead::Eof => eof = true,
                            ReplyRead::Retry => {}
                            ReplyRead::Error(_) => break,
                        }
                    }
                }
            }
            if eof {
                match parse_reply(&data) {
                    None => {
                        ctx.plog(format!("'{verb}': empty or malformed answer").as_bytes());
                    }
                    Some(parsed) => {
                        rc = parsed.rc;
                        for line in parsed.lines {
                            let text = util::until_nul(&line.text);
                            if line.kind == b'o' {
                                out.out_bytes(text);
                                out.out_bytes(b"\n");
                            } else {
                                let mut msg = Vec::new();
                                msg.extend_from_slice(verb.as_bytes());
                                msg.extend_from_slice(b": ");
                                msg.extend_from_slice(text);
                                ctx.plog(&msg);
                            }
                        }
                        if ctx.debug {
                            ctx.plog(format!("'{verb}' -> {rc}").as_bytes());
                        }
                    }
                }
            }
        }
        _ => {
            ctx.plog(format!("timed out sending '{verb}' to the service").as_bytes());
        }
    }
    ctx.io.close_talk();
    ctx.io.unlink(&reply);
    rc
}

fn log_read(args: &[String], ctx: &mut Ctx<'_>, out: &mut Output) -> i32 {
    let Some((n, out_file)) = parse_log_read_args(args) else {
        let prog = args.first().map(String::as_str).unwrap_or("proxy_control");
        out.err(&format!("Usage: {prog} log_read <lines> [-o <file>]\n"));
        return 2;
    };
    let pid = ctx.io.pid();
    let dump = ctx.paths.xlog_dump_path(pid);
    let mut rc = talk(&format!("log_dump {n} {pid}"), ctx, out);
    if rc == 0 {
        let in_res = ctx.io.open_read(&dump);
        let out_res = ctx.io.open_out(out_file.as_deref());
        let open_err = match (&in_res, &out_res) {
            (Err(_), Err(eo)) => Some(*eo),
            (Err(ei), Ok(())) => Some(*ei),
            (Ok(()), Err(eo)) => Some(*eo),
            (Ok(()), Ok(())) => None,
        };
        if let Some(e) = open_err {
            ctx.plog(format!("log_read: {}", util::strerror(e)).as_bytes());
            rc = 1;
        } else {
            let mut buf = [0u8; 16384];
            'copy: loop {
                match ctx.io.read_in(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(r) => {
                        let mut off = 0usize;
                        while off < r {
                            match ctx.io.write_out(&buf[off..r]) {
                                Ok(w) if w > 0 => off += w,
                                Err(4) => continue, // EINTR
                                _ => {
                                    rc = 1;
                                    break 'copy;
                                }
                            }
                        }
                    }
                }
            }
        }
        ctx.io.close_in_out();
    }
    ctx.io.unlink(&dump);
    rc
}

/// Runs the applet with an injected backend.
pub fn run_with(
    args: &[String],
    paths: &ClientPaths,
    io: &mut dyn ProxyControlIo,
    out: &mut Output,
) -> i32 {
    let prog = args.first().map(String::as_str).unwrap_or("proxy_control");
    let log_path = paths.log_file();
    let truncate = io
        .file_size(&log_path)
        .map(|s| s > LOG_MAX)
        .unwrap_or(false);
    let opened = io.open_log(&log_path, truncate);
    let debug = read_debug(io);
    let mut ctx = Ctx {
        io,
        paths,
        debug,
        log_open: opened,
    };
    if args.len() >= 2 && args[1] == "log_read" {
        return log_read(args, &mut ctx, out);
    }
    if args.len() >= 2 {
        if let Some(argverb) = build_arg_verb(args) {
            return talk(&argverb, &mut ctx, out);
        }
    }
    if args.len() < 2 || !known_verb(&args[1]) {
        out.err(&usage_text(prog));
        let bad = if args.len() >= 2 {
            args[1].as_str()
        } else {
            "(no verb)"
        };
        ctx.plog(format!("bad usage: {bad}").as_bytes());
        return 2;
    }
    let verb = args[1].clone();
    talk(&verb, &mut ctx, out)
}

/// Real backend using libc FIFOs/poll on Unix and std file I/O.
pub struct RealProxyControlIo {
    log: Option<std::fs::File>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    ctl_fd: i32,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    rfd: i32,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    in_fd: i32,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    out_fd: i32,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    out_owned: bool,
}

impl Default for RealProxyControlIo {
    fn default() -> Self {
        Self::new()
    }
}

impl RealProxyControlIo {
    pub fn new() -> Self {
        Self {
            log: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ctl_fd: -1,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            rfd: -1,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            in_fd: -1,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            out_fd: -1,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            out_owned: false,
        }
    }
}

impl ProxyControlIo for RealProxyControlIo {
    fn pid(&mut self) -> i32 {
        std::process::id() as i32
    }

    fn now_s(&mut self) -> i64 {
        util::now_s()
    }

    fn file_size(&mut self, path: &str) -> Option<u64> {
        std::fs::metadata(path).ok().map(|m| m.len())
    }

    fn open_log(&mut self, path: &str, truncate: bool) -> bool {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true)
            .create(true)
            .append(true)
            .truncate(truncate);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(path) {
            Ok(f) => {
                self.log = Some(f);
                true
            }
            Err(_) => false,
        }
    }

    fn log_write(&mut self, bytes: &[u8]) {
        use std::io::Write;
        if let Some(f) = self.log.as_mut() {
            let _ = f.write_all(bytes);
        }
    }

    fn read_self_exe(&mut self) -> Option<String> {
        std::fs::read_link("/proc/self/exe")
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }

    fn read_file(&mut self, path: &str) -> Option<Vec<u8>> {
        util::read_file_capped(path, 1 << 20)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn open_control_write(&mut self, path: &str) -> Result<(), i32> {
        use std::ffi::CString;
        let Ok(c) = CString::new(path) else {
            return Err(22);
        };
        // SAFETY: c is a valid NUL-terminated path; flags are scalar.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(5));
        }
        self.ctl_fd = fd;
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn open_control_write(&mut self, _path: &str) -> Result<(), i32> {
        Err(38)
    }

    fn unlink(&mut self, path: &str) {
        let _ = std::fs::remove_file(path);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn mkfifo(&mut self, path: &str) -> Result<(), i32> {
        use std::ffi::CString;
        let Ok(c) = CString::new(path) else {
            return Err(22);
        };
        // SAFETY: c is a valid NUL-terminated path.
        let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(5));
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn mkfifo(&mut self, _path: &str) -> Result<(), i32> {
        Err(38)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn open_reply_read(&mut self, path: &str) -> Result<(), i32> {
        use std::ffi::CString;
        let Ok(c) = CString::new(path) else {
            return Err(22);
        };
        // SAFETY: c is a valid NUL-terminated path; flags are scalar.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(5));
        }
        self.rfd = fd;
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn open_reply_read(&mut self, _path: &str) -> Result<(), i32> {
        Err(38)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn write_control(&mut self, data: &[u8]) -> Result<usize, i32> {
        if self.ctl_fd < 0 {
            return Err(9);
        }
        // SAFETY: ctl_fd is open and data is a valid slice.
        let n = unsafe { libc::write(self.ctl_fd, data.as_ptr().cast(), data.len()) };
        if n < 0 {
            Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(5))
        } else {
            Ok(n as usize)
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn write_control(&mut self, _data: &[u8]) -> Result<usize, i32> {
        Err(38)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn poll_reply(&mut self, timeout_ms: i32) -> PollOutcome {
        if self.rfd < 0 {
            return PollOutcome::Error;
        }
        let mut pf = libc::pollfd {
            fd: self.rfd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pf is a valid pollfd for one descriptor.
        let r = unsafe { libc::poll(&mut pf, 1, timeout_ms) };
        if r < 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if e == libc::EINTR {
                return PollOutcome::Interrupted;
            }
            return PollOutcome::Error;
        }
        if r == 0 {
            return PollOutcome::Timeout;
        }
        if pf.revents & libc::POLLIN != 0 {
            PollOutcome::In
        } else if pf.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            PollOutcome::HupOrErr
        } else {
            PollOutcome::Timeout
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn poll_reply(&mut self, _timeout_ms: i32) -> PollOutcome {
        PollOutcome::Error
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn read_reply(&mut self, buf: &mut [u8]) -> ReplyRead {
        if self.rfd < 0 {
            return ReplyRead::Error(9);
        }
        // SAFETY: rfd is open and buf is a valid writable slice.
        let n = unsafe { libc::read(self.rfd, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            return ReplyRead::Data(buf[..n as usize].to_vec());
        }
        if n == 0 {
            return ReplyRead::Eof;
        }
        let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if e == libc::EAGAIN || e == libc::EINTR {
            ReplyRead::Retry
        } else {
            ReplyRead::Error(e)
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn read_reply(&mut self, _buf: &mut [u8]) -> ReplyRead {
        ReplyRead::Error(38)
    }

    fn close_talk(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if self.rfd >= 0 {
                // SAFETY: rfd is owned here.
                unsafe { libc::close(self.rfd) };
                self.rfd = -1;
            }
            if self.ctl_fd >= 0 {
                // SAFETY: ctl_fd is owned here.
                unsafe { libc::close(self.ctl_fd) };
                self.ctl_fd = -1;
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn open_read(&mut self, path: &str) -> Result<(), i32> {
        use std::ffi::CString;
        let Ok(c) = CString::new(path) else {
            return Err(22);
        };
        // SAFETY: c is a valid NUL-terminated path.
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(5));
        }
        self.in_fd = fd;
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn open_read(&mut self, _path: &str) -> Result<(), i32> {
        Err(38)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn open_out(&mut self, file: Option<&str>) -> Result<(), i32> {
        match file {
            None => {
                self.out_fd = libc::STDOUT_FILENO;
                self.out_owned = false;
                Ok(())
            }
            Some(path) => {
                use std::ffi::CString;
                let Ok(c) = CString::new(path) else {
                    return Err(22);
                };
                // SAFETY: c is a valid NUL-terminated path.
                let fd = unsafe {
                    libc::open(
                        c.as_ptr(),
                        libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC,
                        0o600 as libc::c_uint,
                    )
                };
                if fd < 0 {
                    return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(5));
                }
                self.out_fd = fd;
                self.out_owned = true;
                Ok(())
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn open_out(&mut self, _file: Option<&str>) -> Result<(), i32> {
        Err(38)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn read_in(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        if self.in_fd < 0 {
            return Err(9);
        }
        // SAFETY: in_fd is open and buf is a valid writable slice.
        let n = unsafe { libc::read(self.in_fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(5))
        } else {
            Ok(n as usize)
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn read_in(&mut self, _buf: &mut [u8]) -> Result<usize, i32> {
        Err(38)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn write_out(&mut self, data: &[u8]) -> Result<usize, i32> {
        if self.out_fd < 0 {
            return Err(9);
        }
        // SAFETY: out_fd is open and data is a valid slice.
        let n = unsafe { libc::write(self.out_fd, data.as_ptr().cast(), data.len()) };
        if n < 0 {
            Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(5))
        } else {
            Ok(n as usize)
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn write_out(&mut self, _data: &[u8]) -> Result<usize, i32> {
        Err(38)
    }

    fn close_in_out(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if self.in_fd >= 0 {
                // SAFETY: in_fd is owned here.
                unsafe { libc::close(self.in_fd) };
                self.in_fd = -1;
            }
            if self.out_owned && self.out_fd >= 0 {
                // SAFETY: out_fd is owned here when out_owned is set.
                unsafe { libc::close(self.out_fd) };
            }
            self.out_fd = -1;
            self.out_owned = false;
        }
    }
}

/// Real `proxy_control` entry point.
pub fn run_real(args: &[String], out: &mut Output) -> i32 {
    let paths = ClientPaths::default();
    let mut io = RealProxyControlIo::new();
    run_with(args, &paths, &mut io, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, VecDeque};

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn tm() -> LocalTime {
        LocalTime {
            year: 2026,
            mon: 12,
            day: 21,
            hour: 10,
            min: 11,
            sec: 12,
        }
    }

    // ---------------------------------------------- pure functions ---

    #[test]
    fn verb_tables_and_usage_text() {
        for v in VERBS {
            assert!(known_verb(v));
        }
        assert!(!known_verb("log_read"));
        assert!(!known_verb("traffic_block"));
        assert!(!known_verb("bogus"));
        // Order matches kVerbs.
        assert_eq!(VERBS[0], "start");
        assert_eq!(VERBS[3], "reload");
        assert_eq!(VERBS[4], "status");
        assert_eq!(VERBS[VERBS.len() - 1], "traffic_start");
        let u = usage_text("proxy_control");
        assert!(u.starts_with("Usage: proxy_control {start|stop|restart|reload|status|reapply|"));
        assert!(u.ends_with(
            "|traffic_start|log_read <lines> [-o <file>]|traffic_block <mac>|traffic_unblock <mac>|traffic_limit <mac> <bytes>|traffic_limit_all <bytes>|traffic_reset_mac <mac>}\n"
        ));
        assert_eq!(u.matches("log_read <lines> [-o <file>]").count(), 1);
    }

    #[test]
    fn build_arg_verb_validation() {
        let ok = |v: &[&str]| build_arg_verb(&args(v));
        assert_eq!(
            ok(&["proxy_control", "traffic_block", "aa:bb:cc:dd:ee:ff"]),
            Some("traffic_block aa:bb:cc:dd:ee:ff".to_string())
        );
        assert_eq!(
            ok(&["proxy_control", "traffic_limit", "AA:BB", "1234"]),
            Some("traffic_limit AA:BB 1234".to_string())
        );
        assert_eq!(
            ok(&["proxy_control", "traffic_limit_all", "0"]),
            Some("traffic_limit_all 0".to_string())
        );
        assert_eq!(
            ok(&["proxy_control", "traffic_reset_mac", "001122334455"]),
            Some("traffic_reset_mac 001122334455".to_string())
        );
        // 17 chars max.
        let max17 = "a".repeat(17);
        let long18 = "a".repeat(18);
        assert!(ok(&["p", "traffic_block", &max17]).is_some());
        assert!(ok(&["p", "traffic_block", &long18]).is_none());
        // Empty, bad chars, wrong arg counts.
        assert!(ok(&["p", "traffic_block", ""]).is_none());
        assert!(ok(&["p", "traffic_block", "zz"]).is_none());
        assert!(ok(&["p", "traffic_block", "aa:bb cc"]).is_none());
        assert!(ok(&["p", "traffic_block", "aa-bb"]).is_none());
        assert!(ok(&["p", "traffic_limit", "aa"]).is_none());
        assert!(ok(&["p", "traffic_limit", "aa", "bb", "cc"]).is_none());
        assert!(ok(&["p", "start"]).is_none());
        assert!(ok(&["p", "traffic_block"]).is_none());
        assert_eq!(build_arg_verb(&args(&["p"])), None);
    }

    #[test]
    fn log_read_arg_validation() {
        assert_eq!(
            parse_log_read_args(&args(&["p", "log_read", "10"])),
            Some((10, None))
        );
        assert_eq!(
            parse_log_read_args(&args(&["p", "log_read", "0"])),
            Some((0, None))
        );
        assert_eq!(
            parse_log_read_args(&args(&["p", "log_read", "100000"])),
            Some((100000, None))
        );
        assert_eq!(
            parse_log_read_args(&args(&["p", "log_read", "5", "-o", "/tmp/x"])),
            Some((5, Some("/tmp/x".to_string())))
        );
        // Empty string quirk: strtol("") == 0 and *end == '\0'.
        assert_eq!(
            parse_log_read_args(&args(&["p", "log_read", ""])),
            Some((0, None))
        );
        for bad in [
            vec!["p", "log_read"],
            vec!["p", "log_read", "-1"],
            vec!["p", "log_read", "100001"],
            vec!["p", "log_read", "abc"],
            vec!["p", "log_read", "5x"],
            vec!["p", "log_read", "5", "-x", "/tmp/x"],
            vec!["p", "log_read", "5", "-o"],
            vec!["p", "log_read", "5", "-o", "/tmp/x", "extra"],
        ] {
            let a: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(parse_log_read_args(&a).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn debug_prop_path_and_parse() {
        assert_eq!(
            debug_prop_path("/data/adb/modules/magic_v2ray/bin/xhuskydg_helper"),
            "/data/adb/modules/magic_v2ray/module.prop"
        );
        assert_eq!(debug_prop_path("xhuskydg_helper"), "./module.prop");
        assert_eq!(debug_prop_path("/x"), "/module.prop");
        assert_eq!(debug_prop_path("/a/x"), "/module.prop");
        assert_eq!(debug_prop_path("a/x"), "a/module.prop");
        // dirname("/a/b/") = "/a"; rfind('/') = 0 -> "" + "/module.prop".
        assert_eq!(debug_prop_path("/a/b/"), "/module.prop");

        assert!(parse_debug_prop(b"debug=1\n"));
        assert!(parse_debug_prop(b"id=x\ndebug=1"));
        assert!(parse_debug_prop(b"debug=1abc\n"));
        assert!(!parse_debug_prop(b"debug=0\n"));
        assert!(!parse_debug_prop(b"debug=0\ndebug=1\n"));
        assert!(!parse_debug_prop(b"debug=\n"));
        assert!(!parse_debug_prop(b"debug="));
        assert!(!parse_debug_prop(b" debug=1\n"));
        assert!(!parse_debug_prop(b"DEBUG=1\n"));
        assert!(!parse_debug_prop(b""));
        // Line chunking of fgets(256): prefix match still decides.
        let mut data = vec![b'x'; 254];
        data.push(b'\n');
        data.extend_from_slice(b"debug=1\n");
        assert!(parse_debug_prop(&data));
        let mut long_line = vec![b'd'];
        long_line.extend_from_slice(&vec![b'x'; 300]);
        long_line[0] = b'x';
        assert!(!parse_debug_prop(&long_line));
    }

    #[test]
    fn plog_line_format_and_truncation() {
        let line = format_plog_line(&tm(), 1234, b"hello");
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "2026-12-21 10:11:12 proxy_control[1234]: hello\n"
        );
        // Message truncated to 599 bytes before formatting:
        // prefix "2026-12-21 10:11:12 proxy_control[1]: " = 38 bytes.
        let long = vec![b'x'; 1000];
        let line = format_plog_line(&tm(), 1, &long);
        assert_eq!(line.len(), 38 + 599 + 1);
        assert_eq!(line.last(), Some(&b'\n'));
        let line = format_plog_line(
            &LocalTime {
                year: 1,
                mon: 1,
                day: 1,
                hour: 0,
                min: 0,
                sec: 0,
            },
            0,
            &vec![b'y'; 1000],
        );
        assert_eq!(line.len(), 38 + 599 + 1);
        assert_eq!(line.last(), Some(&b'\n'));
        // NUL terminates the message.
        let line = format_plog_line(&tm(), 1, b"ab\0cd");
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "2026-12-21 10:11:12 proxy_control[1]: ab\n"
        );
    }

    #[test]
    fn reply_parsing_rules() {
        assert_eq!(
            parse_reply(b"0\no hello\ne bad\n"),
            Some(ParsedReply {
                rc: 0,
                lines: vec![
                    ReplyLine {
                        kind: b'o',
                        text: b"hello".to_vec()
                    },
                    ReplyLine {
                        kind: b'e',
                        text: b"bad".to_vec()
                    }
                ]
            })
        );
        // Multiple lines, empty text, no trailing newline, odd kinds.
        assert_eq!(
            parse_reply(b"2\no \nx foo\no\nbadline\no last"),
            Some(ParsedReply {
                rc: 2,
                lines: vec![
                    ReplyLine {
                        kind: b'o',
                        text: Vec::new()
                    },
                    ReplyLine {
                        kind: b'x',
                        text: b"foo".to_vec()
                    },
                    ReplyLine {
                        kind: b'o',
                        text: b"last".to_vec()
                    }
                ]
            })
        );
        // strtol semantics: leading spaces/sign, trailing junk after digits accepted.
        assert_eq!(parse_reply(b"  -3x\n").unwrap().rc, -3);
        assert_eq!(parse_reply(b"+5\n").unwrap().rc, 5);
        // Long overflow truncates to 32 bits like (int)long.
        assert_eq!(parse_reply(b"4294967297\n").unwrap().rc, 1);
        // Malformed: no newline, no digits, empty.
        assert_eq!(parse_reply(b""), None);
        assert_eq!(parse_reply(b"0"), None);
        assert_eq!(parse_reply(b"abc\n"), None);
        assert_eq!(parse_reply(b"\n"), None);
        assert_eq!(parse_reply(b"   \n"), None);
        // Leading NUL stops strtol -> malformed.
        assert_eq!(parse_reply(b"\0 1\n"), None);
        // Lines after a NUL in code still parsed (find on std::string bytes).
        let p = parse_reply(b"0\0junk\no hi\n").unwrap();
        assert_eq!(p.rc, 0);
        assert_eq!(p.lines.len(), 1);
    }

    // ------------------------------------------------ fake backend ---

    struct FakeIo {
        pid: i32,
        now: i64,
        log_sizes: HashMap<String, u64>,
        log_opened: Option<(String, bool)>,
        log_open_ok: bool,
        log_data: Vec<u8>,
        self_exe: Option<String>,
        files: HashMap<String, Vec<u8>>,
        control_open_err: Option<i32>,
        mkfifo_err: Option<i32>,
        reply_open_err: Option<i32>,
        write_result: Option<Result<usize, i32>>,
        requests: Vec<Vec<u8>>,
        poll_plan: VecDeque<PollOutcome>,
        poll_timeouts: Vec<i32>,
        replies: VecDeque<ReplyRead>,
        talk_closed: usize,
        unlinked: Vec<String>,
        // log_read
        dump_files: HashMap<String, Vec<u8>>,
        in_open_err: Option<i32>,
        out_open_err: Option<i32>,
        out_opened: Option<Option<String>>,
        out_files: HashMap<String, Vec<u8>>,
        out_stdout: Vec<u8>,
        in_chunks: VecDeque<Result<Vec<u8>, i32>>,
        write_plan: VecDeque<Result<usize, i32>>,
        copied_closed: usize,
    }

    impl FakeIo {
        fn new() -> Self {
            Self {
                pid: 4321,
                now: 1_700_000_000,
                log_sizes: HashMap::new(),
                log_opened: None,
                log_open_ok: true,
                log_data: Vec::new(),
                self_exe: Some("/data/adb/modules/magic_v2ray/bin/xhuskydg_helper".to_string()),
                files: HashMap::new(),
                control_open_err: None,
                mkfifo_err: None,
                reply_open_err: None,
                write_result: None,
                requests: Vec::new(),
                poll_plan: VecDeque::new(),
                poll_timeouts: Vec::new(),
                replies: VecDeque::new(),
                talk_closed: 0,
                unlinked: Vec::new(),
                dump_files: HashMap::new(),
                in_open_err: None,
                out_open_err: None,
                out_opened: None,
                out_files: HashMap::new(),
                out_stdout: Vec::new(),
                in_chunks: VecDeque::new(),
                write_plan: VecDeque::new(),
                copied_closed: 0,
            }
        }
        fn log_text(&self) -> String {
            String::from_utf8_lossy(&self.log_data).into_owned()
        }
        fn queue_reply_data(&mut self, data: &[u8]) {
            self.replies.push_back(ReplyRead::Data(data.to_vec()));
            self.replies.push_back(ReplyRead::Eof);
        }
    }

    impl ProxyControlIo for FakeIo {
        fn pid(&mut self) -> i32 {
            self.pid
        }
        fn now_s(&mut self) -> i64 {
            self.now
        }
        fn local_time(&mut self, secs: i64) -> LocalTime {
            let _ = secs;
            tm()
        }
        fn file_size(&mut self, path: &str) -> Option<u64> {
            self.log_sizes.get(path).copied()
        }
        fn open_log(&mut self, path: &str, truncate: bool) -> bool {
            self.log_opened = Some((path.to_string(), truncate));
            self.log_open_ok
        }
        fn log_write(&mut self, bytes: &[u8]) {
            if self.log_open_ok {
                self.log_data.extend_from_slice(bytes);
            }
        }
        fn read_self_exe(&mut self) -> Option<String> {
            self.self_exe.clone()
        }
        fn read_file(&mut self, path: &str) -> Option<Vec<u8>> {
            self.files.get(path).cloned()
        }
        fn open_control_write(&mut self, _path: &str) -> Result<(), i32> {
            match self.control_open_err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
        fn unlink(&mut self, path: &str) {
            self.unlinked.push(path.to_string());
        }
        fn mkfifo(&mut self, _path: &str) -> Result<(), i32> {
            match self.mkfifo_err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
        fn open_reply_read(&mut self, _path: &str) -> Result<(), i32> {
            match self.reply_open_err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
        fn write_control(&mut self, data: &[u8]) -> Result<usize, i32> {
            self.requests.push(data.to_vec());
            match &self.write_result {
                Some(r) => *r,
                None => Ok(data.len()),
            }
        }
        fn poll_reply(&mut self, timeout_ms: i32) -> PollOutcome {
            self.poll_timeouts.push(timeout_ms);
            match self.poll_plan.pop_front() {
                Some(PollOutcome::Timeout) => {
                    // Simulate a poll timeout consuming the remaining wait.
                    self.now += (timeout_ms as i64 / 1000).max(1);
                    PollOutcome::Timeout
                }
                Some(o) => o,
                None => PollOutcome::In,
            }
        }
        fn read_reply(&mut self, _buf: &mut [u8]) -> ReplyRead {
            self.replies.pop_front().unwrap_or(ReplyRead::Eof)
        }
        fn close_talk(&mut self) {
            self.talk_closed += 1;
        }
        fn open_read(&mut self, path: &str) -> Result<(), i32> {
            if let Some(e) = self.in_open_err {
                return Err(e);
            }
            if self.dump_files.contains_key(path) {
                Ok(())
            } else {
                Err(2)
            }
        }
        fn open_out(&mut self, file: Option<&str>) -> Result<(), i32> {
            self.out_opened = Some(file.map(str::to_string));
            match self.out_open_err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
        fn read_in(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
            match self.in_chunks.pop_front() {
                Some(Ok(chunk)) => {
                    let n = chunk.len().min(buf.len());
                    buf[..n].copy_from_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.in_chunks.push_front(Ok(chunk[n..].to_vec()));
                    }
                    Ok(n)
                }
                Some(Err(e)) => Err(e),
                None => Ok(0),
            }
        }
        fn write_out(&mut self, data: &[u8]) -> Result<usize, i32> {
            match self.write_plan.pop_front() {
                Some(Err(e)) => Err(e),
                Some(Ok(n)) => {
                    let n = n.min(data.len());
                    let dst = match self.out_opened.as_ref().and_then(|o| o.as_ref()) {
                        Some(path) => self.out_files.entry(path.clone()).or_default(),
                        None => &mut self.out_stdout,
                    };
                    dst.extend_from_slice(&data[..n]);
                    Ok(n)
                }
                None => {
                    let dst = match self.out_opened.as_ref().and_then(|o| o.as_ref()) {
                        Some(path) => self.out_files.entry(path.clone()).or_default(),
                        None => &mut self.out_stdout,
                    };
                    dst.extend_from_slice(data);
                    Ok(data.len())
                }
            }
        }
        fn close_in_out(&mut self) {
            self.copied_closed += 1;
        }
    }

    fn paths() -> ClientPaths {
        ClientPaths::new("/data/adb/magic_v2ray", "/mnt/runtime/magicv2ray")
    }

    // ------------------------------------------------ run tests ---

    #[test]
    fn usage_error_logs_bad_usage_and_opens_log() {
        let mut io = FakeIo::new();
        let mut out = Output::new();
        let p = paths();
        io.log_sizes.insert(p.log_file(), LOG_MAX + 1);
        assert_eq!(
            run_with(&args(&["proxy_control"]), &p, &mut io, &mut out),
            2
        );
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr_lossy(), usage_text("proxy_control"));
        assert_eq!(io.log_opened, Some((p.log_file(), true)));
        let log = io.log_text();
        assert!(log.contains("2026-12-21 10:11:12 proxy_control[4321]: bad usage: (no verb)\n"));

        let mut io = FakeIo::new();
        let mut out = Output::new();
        io.log_sizes.insert(p.log_file(), LOG_MAX);
        assert_eq!(
            run_with(&args(&["proxy_control", "bogus"]), &p, &mut io, &mut out),
            2
        );
        assert!(out.stderr_lossy().starts_with("Usage: proxy_control {"));
        assert_eq!(io.log_opened, Some((p.log_file(), false)));
        assert!(io
            .log_text()
            .contains("proxy_control[4321]: bad usage: bogus\n"));
        // Argument verb with wrong arity also falls through to bad usage.
        let mut io = FakeIo::new();
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "traffic_limit", "aa:bb"]),
                &p,
                &mut io,
                &mut out
            ),
            2
        );
        assert!(io.log_text().contains("bad usage: traffic_limit\n"));
    }

    #[test]
    fn status_without_service_prints_stopped_and_exits_1() {
        let mut io = FakeIo::new();
        io.control_open_err = Some(6); // ENXIO
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "status"]),
                &paths(),
                &mut io,
                &mut out
            ),
            1
        );
        assert_eq!(out.stdout_lossy(), "stopped\n");
        assert!(out.stderr.is_empty());
        // Nothing is logged for the status fast path.
        assert!(io.log_data.is_empty());
        assert_eq!(io.talk_closed, 0);
        assert!(io.unlinked.is_empty());
    }

    #[test]
    fn verb_without_service_logs_and_exits_1() {
        for open_err in [2, 6, 13] {
            let mut io = FakeIo::new();
            io.control_open_err = Some(open_err);
            let mut out = Output::new();
            assert_eq!(
                run_with(
                    &args(&["proxy_control", "start"]),
                    &paths(),
                    &mut io,
                    &mut out
                ),
                1
            );
            assert!(out.stdout.is_empty());
            assert!(out.stderr.is_empty());
            assert!(io
                .log_text()
                .contains("proxy_control[4321]: service is not running; reboot to recover\n"));
        }
    }

    #[test]
    fn request_reply_round_trip_and_logging_rules() {
        let mut io = FakeIo::new();
        let p = paths();
        // module.prop says debug=1.
        io.files.insert(
            "/data/adb/modules/magic_v2ray/module.prop".to_string(),
            b"id=magic\ndebug=1\n".to_vec(),
        );
        io.queue_reply_data(b"0\no first line\ne stderr note\nx odd kind\no second\n");
        let mut out = Output::new();
        assert_eq!(
            run_with(&args(&["proxy_control", "start"]), &p, &mut io, &mut out),
            0
        );
        assert_eq!(out.stdout_lossy(), "first line\nsecond\n");
        assert!(out.stderr.is_empty());
        let reply_path = format!("{}.r4321", p.control_pipe());
        assert_eq!(
            io.requests,
            vec![format!("REQ {reply_path} start\n").into_bytes()]
        );
        assert_eq!(io.unlinked, vec![reply_path.clone(), reply_path.clone()]);
        assert_eq!(io.talk_closed, 1);
        let log = io.log_text();
        assert!(log.contains("proxy_control[4321]: start: stderr note\n"));
        assert!(log.contains("proxy_control[4321]: start: odd kind\n"));
        assert!(log.contains("proxy_control[4321]: 'start' -> 0\n"));
        // stdout lines are not logged.
        assert!(!log.contains("first line"));

        // Debug off -> no "'verb' -> rc" line, but error lines still logged.
        let mut io = FakeIo::new();
        io.queue_reply_data(b"2\ne boom\n");
        let mut out = Output::new();
        assert_eq!(
            run_with(&args(&["proxy_control", "reload"]), &p, &mut io, &mut out),
            2
        );
        assert!(out.stdout.is_empty());
        let log = io.log_text();
        assert!(log.contains("reload: boom\n"));
        assert!(!log.contains("'reload' -> 2"));
    }

    #[test]
    fn arg_verb_is_passed_through_verbatim() {
        let mut io = FakeIo::new();
        io.queue_reply_data(b"0\no ok\n");
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "traffic_limit", "aa:bb", "4096"]),
                &paths(),
                &mut io,
                &mut out
            ),
            0
        );
        let reply_path = format!("{}.r4321", paths().control_pipe());
        assert_eq!(
            io.requests,
            vec![format!("REQ {reply_path} traffic_limit aa:bb 4096\n").into_bytes()]
        );
        assert_eq!(out.stdout_lossy(), "ok\n");
    }

    #[test]
    fn every_known_verb_round_trips() {
        for verb in VERBS {
            let mut io = FakeIo::new();
            io.queue_reply_data(b"0\n");
            let mut out = Output::new();
            assert_eq!(
                run_with(&args(&["proxy_control", verb]), &paths(), &mut io, &mut out),
                0,
                "{verb}"
            );
            let reply_path = format!("{}.r4321", paths().control_pipe());
            assert_eq!(
                io.requests,
                vec![format!("REQ {reply_path} {verb}\n").into_bytes()],
                "{verb}"
            );
        }
    }

    #[test]
    fn mkfifo_and_reply_open_failures() {
        let mut io = FakeIo::new();
        io.mkfifo_err = Some(17); // EEXIST
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "start"]),
                &paths(),
                &mut io,
                &mut out
            ),
            1
        );
        assert_eq!(io.talk_closed, 1);
        assert_eq!(io.unlinked.len(), 1); // unlink before mkfifo only
        assert!(io.log_text().contains(&format!(
            "mkfifo {}.r4321: File exists\n",
            paths().control_pipe()
        )));
        assert!(io.requests.is_empty());

        let mut io = FakeIo::new();
        io.reply_open_err = Some(13); // EACCES
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "start"]),
                &paths(),
                &mut io,
                &mut out
            ),
            1
        );
        assert_eq!(io.talk_closed, 1);
        // Unlink before mkfifo + unlink after failed open.
        assert_eq!(io.unlinked.len(), 2);
        assert!(io.log_text().contains(&format!(
            "open {}.r4321: Permission denied\n",
            paths().control_pipe()
        )));
        assert!(io.requests.is_empty());
    }

    #[test]
    fn short_write_logs_timeout_without_polling() {
        let mut io = FakeIo::new();
        io.write_result = Some(Ok(3));
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "status"]),
                &paths(),
                &mut io,
                &mut out
            ),
            1
        );
        assert!(out.stdout.is_empty());
        assert_eq!(io.talk_closed, 1);
        assert_eq!(io.unlinked.len(), 2);
        assert!(io
            .log_text()
            .contains("timed out sending 'status' to the service\n"));
        assert!(io.poll_timeouts.is_empty());
        assert!(io.replies.is_empty());
    }

    #[test]
    fn malformed_and_empty_replies() {
        for data in [b"".as_slice(), b"0".as_slice(), b"abc\n".as_slice()] {
            let mut io = FakeIo::new();
            io.queue_reply_data(data);
            let mut out = Output::new();
            assert_eq!(
                run_with(
                    &args(&["proxy_control", "start"]),
                    &paths(),
                    &mut io,
                    &mut out
                ),
                1
            );
            assert!(out.stdout.is_empty());
            assert!(io
                .log_text()
                .contains("'start': empty or malformed answer\n"));
        }
        // Reply code propagated as exit code; 'o' lines printed with NUL truncation.
        let mut io = FakeIo::new();
        io.queue_reply_data(b"7\no hi\0hidden\n");
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "start"]),
                &paths(),
                &mut io,
                &mut out
            ),
            7
        );
        assert_eq!(out.stdout_lossy(), "hi\n");
        // EAGAIN/EINTR retries continue reading; other read errors abandon silently.
        let mut io = FakeIo::new();
        io.replies = VecDeque::from(vec![
            ReplyRead::Retry,
            ReplyRead::Data(b"0\no yes\n".to_vec()),
            ReplyRead::Eof,
        ]);
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "start"]),
                &paths(),
                &mut io,
                &mut out
            ),
            0
        );
        assert_eq!(out.stdout_lossy(), "yes\n");
        let mut io = FakeIo::new();
        io.replies = VecDeque::from(vec![ReplyRead::Error(5)]);
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "start"]),
                &paths(),
                &mut io,
                &mut out
            ),
            1
        );
        assert!(out.stdout.is_empty());
        assert!(io.log_data.is_empty());
    }

    #[test]
    fn poll_timeouts_trigger_no_answer_diagnostics() {
        // status -> 8 second timeout.
        let mut io = FakeIo::new();
        io.poll_plan = VecDeque::from(vec![PollOutcome::Timeout]);
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "status"]),
                &paths(),
                &mut io,
                &mut out
            ),
            1
        );
        assert!(out.stdout.is_empty());
        assert_eq!(io.poll_timeouts, vec![8000]);
        assert!(io
            .log_text()
            .contains("'status': no answer from the service within 8 s\n"));
        assert_eq!(io.talk_closed, 1);
        assert_eq!(io.unlinked.len(), 2);
        // HUP/ERR sets EOF, then parsing empty data logs malformed answer.
        let mut io = FakeIo::new();
        io.poll_plan = VecDeque::from(vec![PollOutcome::HupOrErr]);
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "start"]),
                &paths(),
                &mut io,
                &mut out
            ),
            1
        );
        assert_eq!(io.poll_timeouts, vec![150000]);
        assert!(io
            .log_text()
            .contains("'start': empty or malformed answer\n"));
        // Interrupted poll retries and eventually reads EOF.
        let mut io = FakeIo::new();
        io.poll_plan = VecDeque::from(vec![PollOutcome::Interrupted, PollOutcome::In]);
        io.queue_reply_data(b"0\n");
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "start"]),
                &paths(),
                &mut io,
                &mut out
            ),
            0
        );
        assert_eq!(io.poll_timeouts.len(), 3);
    }

    #[test]
    fn log_open_failure_disables_logging() {
        let mut io = FakeIo::new();
        io.log_open_ok = false;
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "bogus"]),
                &paths(),
                &mut io,
                &mut out
            ),
            2
        );
        assert!(out.stderr_lossy().starts_with("Usage: proxy_control"));
        assert!(io.log_data.is_empty());
    }

    #[test]
    fn log_read_success_to_stdout_and_file() {
        let p = paths();
        let dump_path = p.xlog_dump_path(4321);
        // To stdout.
        let mut io = FakeIo::new();
        io.queue_reply_data(b"0\n");
        io.dump_files.insert(dump_path.clone(), b"a\nb\n".to_vec());
        io.in_chunks.push_back(Ok(b"a\nb\n".to_vec()));
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "log_read", "5"]),
                &p,
                &mut io,
                &mut out
            ),
            0
        );
        assert!(out.stdout.is_empty());
        assert_eq!(io.out_stdout, b"a\nb\n");
        assert_eq!(io.out_opened, Some(None));
        assert_eq!(io.copied_closed, 1);
        let reply_path = format!("{}.r4321", p.control_pipe());
        assert_eq!(
            io.requests,
            vec![format!("REQ {reply_path} log_dump 5 4321\n").into_bytes()]
        );
        assert_eq!(
            io.unlinked,
            vec![reply_path.clone(), reply_path.clone(), dump_path.clone()]
        );
        // To a file.
        let mut io = FakeIo::new();
        io.queue_reply_data(b"0\n");
        io.dump_files
            .insert(dump_path.clone(), b"line1\nline2\n".to_vec());
        io.in_chunks.push_back(Ok(b"line1\n".to_vec()));
        io.in_chunks.push_back(Ok(b"line2\n".to_vec()));
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "log_read", "0", "-o", "/tmp/out.log"]),
                &p,
                &mut io,
                &mut out
            ),
            0
        );
        assert!(out.stdout.is_empty());
        assert_eq!(io.out_opened, Some(Some("/tmp/out.log".to_string())));
        assert_eq!(
            io.out_files.get("/tmp/out.log").map(Vec::as_slice),
            Some(b"line1\nline2\n".as_slice())
        );
        let reply_path = format!("{}.r4321", p.control_pipe());
        assert_eq!(
            io.requests,
            vec![format!("REQ {reply_path} log_dump 0 4321\n").into_bytes()]
        );
    }

    #[test]
    fn log_read_invalid_usage_and_talk_failure() {
        let mut io = FakeIo::new();
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "log_read"]),
                &paths(),
                &mut io,
                &mut out
            ),
            2
        );
        assert_eq!(
            out.stderr_lossy(),
            "Usage: proxy_control log_read <lines> [-o <file>]\n"
        );
        // No "bad usage" log line for log_read usage errors.
        assert!(io.log_data.is_empty());

        // Talk fails with rc 1 -> dump not opened, still unlinked.
        let p = paths();
        let dump_path = p.xlog_dump_path(4321);
        let mut io = FakeIo::new();
        io.queue_reply_data(b"1\ne bad log_dump\n");
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "log_read", "5"]),
                &p,
                &mut io,
                &mut out
            ),
            1
        );
        assert!(io.out_opened.is_none());
        assert_eq!(io.copied_closed, 0);
        assert!(io.unlinked.contains(&dump_path));
        assert!(io.log_text().contains("log_dump 5 4321: bad log_dump\n"));
    }

    #[test]
    fn log_read_copy_errors_and_partial_writes() {
        let p = paths();
        let dump_path = p.xlog_dump_path(4321);
        // Open failure: output file is still opened/created, log gets errno, rc=1.
        let mut io = FakeIo::new();
        io.queue_reply_data(b"0\n");
        io.in_open_err = Some(2);
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "log_read", "1", "-o", "/tmp/o"]),
                &p,
                &mut io,
                &mut out
            ),
            1
        );
        assert_eq!(io.out_opened, Some(Some("/tmp/o".to_string())));
        assert!(io
            .log_text()
            .contains("log_read: No such file or directory\n"));
        assert_eq!(io.copied_closed, 1);
        assert!(io.unlinked.contains(&dump_path));
        // write_out failure sets rc=1 silently.
        let mut io = FakeIo::new();
        io.queue_reply_data(b"0\n");
        io.dump_files.insert(dump_path.clone(), b"data".to_vec());
        io.in_chunks.push_back(Ok(b"data".to_vec()));
        io.write_plan.push_back(Err(5));
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "log_read", "1"]),
                &p,
                &mut io,
                &mut out
            ),
            1
        );
        assert_eq!(io.copied_closed, 1);
        assert!(io.out_stdout.is_empty());
        assert!(io.log_data.is_empty());
        // Partial writes + EINTR retry assemble the full copy.
        let mut io = FakeIo::new();
        io.queue_reply_data(b"0\n");
        io.dump_files.insert(dump_path.clone(), b"data".to_vec());
        io.in_chunks.push_back(Ok(b"data".to_vec()));
        io.write_plan.push_back(Ok(2));
        io.write_plan.push_back(Err(4)); // EINTR: retried
        io.write_plan.push_back(Ok(2));
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "log_read", "1"]),
                &p,
                &mut io,
                &mut out
            ),
            0
        );
        assert_eq!(io.out_stdout, b"data");
        // Larger chunk than the applet buffer is served in parts.
        let mut io = FakeIo::new();
        io.queue_reply_data(b"0\n");
        io.dump_files.insert(dump_path.clone(), vec![b'z'; 20000]);
        io.in_chunks.push_back(Ok(vec![b'z'; 20000]));
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "log_read", "1"]),
                &p,
                &mut io,
                &mut out
            ),
            0
        );
        assert_eq!(io.out_stdout.len(), 20000);
        // read error ends the copy loop with rc unchanged.
        let mut io = FakeIo::new();
        io.queue_reply_data(b"0\n");
        io.dump_files.insert(dump_path.clone(), b"data".to_vec());
        io.in_chunks.push_back(Err(4));
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["proxy_control", "log_read", "1"]),
                &p,
                &mut io,
                &mut out
            ),
            0
        );
        assert!(io.out_stdout.is_empty());
    }

    #[test]
    fn debug_flag_follows_module_prop() {
        let p = paths();
        // debug=0 disables the trace line.
        let mut io = FakeIo::new();
        io.files.insert(
            "/data/adb/modules/magic_v2ray/module.prop".to_string(),
            b"debug=0\n".to_vec(),
        );
        io.queue_reply_data(b"0\n");
        let mut out = Output::new();
        assert_eq!(
            run_with(&args(&["proxy_control", "start"]), &p, &mut io, &mut out),
            0
        );
        assert!(!io.log_text().contains("'start' -> 0"));
        // Missing module.prop or missing self exe -> debug off.
        let mut io = FakeIo::new();
        io.self_exe = None;
        io.queue_reply_data(b"0\n");
        let mut out = Output::new();
        assert_eq!(
            run_with(&args(&["proxy_control", "start"]), &p, &mut io, &mut out),
            0
        );
        assert!(!io.log_text().contains("'start' -> 0"));
    }
}
