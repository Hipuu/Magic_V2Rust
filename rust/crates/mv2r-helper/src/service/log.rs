//! Service logging, ported from `native/jni/service/log.c`.
//!
//! Lines have the shape
//! `yyyy/mm/dd hh:mm:ss.uuuuuu [service] message\n` and go to
//! `DATADIR/service.log` (rotated to `service.log.1` when it exceeds 1 MiB)
//! and, when attached, into the xray log pipe (`xlog_init` write end).

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::paths::MvPaths;
use crate::service::util::{self, LocalTime};

/// `log_open` rotates `service.log` when its size exceeds 1 MiB.
pub const SERVICE_LOG_MAX: u64 = 1_048_576;

/// Formats one service log line (`log_msg`): the message is truncated to
/// 899 bytes (`vsnprintf(msg, 900, ...)`) and the final line is limited to
/// 1023 bytes (`snprintf(line, 1024, ...)`).
pub fn format_line(tm: &LocalTime, micros: i64, msg: &[u8]) -> Vec<u8> {
    let msg = &msg[..msg.len().min(899)];
    let mut line = format!(
        "{:04}/{:02}/{:02} {:02}:{:02}:{:02}.{:06} [service] ",
        tm.year, tm.mon, tm.day, tm.hour, tm.min, tm.sec, micros
    )
    .into_bytes();
    line.extend_from_slice(msg);
    line.push(b'\n');
    if line.len() >= 1024 {
        line.truncate(1023);
    }
    line
}

/// Whether `log_open` should rotate the existing log file.
pub fn should_rotate(size: u64) -> bool {
    size > SERVICE_LOG_MAX
}

/// A sink for service log lines.
pub trait LogSink: Send + Sync {
    /// Writes raw bytes; errors are ignored like the C `write()` calls.
    fn write(&self, bytes: &[u8]);
    /// File descriptor usable to give a child process stdout/stderr.
    fn raw_fd(&self) -> Option<i32> {
        None
    }
}

/// Appends to a file (`g_logfd`).
pub struct FileLogSink {
    file: Mutex<File>,
    fd: i32,
}

impl FileLogSink {
    pub fn new(file: File) -> Self {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let fd = {
            use std::os::unix::io::AsRawFd;
            file.as_raw_fd()
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let fd = -1;
        Self {
            file: Mutex::new(file),
            fd,
        }
    }
}

impl LogSink for FileLogSink {
    fn write(&self, bytes: &[u8]) {
        let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let _ = f.write_all(bytes);
    }

    fn raw_fd(&self) -> Option<i32> {
        if self.fd >= 0 {
            Some(self.fd)
        } else {
            None
        }
    }
}

/// Captures log lines in memory (host tests).
#[derive(Default)]
pub struct CaptureSink {
    buf: Mutex<Vec<u8>>,
}

impl CaptureSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn contents(&self) -> Vec<u8> {
        self.buf.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.contents()).into_owned()
    }
}

impl LogSink for CaptureSink {
    fn write(&self, bytes: &[u8]) {
        self.buf
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend_from_slice(bytes);
    }
}

/// Owned file descriptor sink (the write end of the xray log pipe).
pub struct OwnedFdSink {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fd: std::os::fd::OwnedFd,
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    _unused: (),
}

impl OwnedFdSink {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn from_owned_fd(fd: std::os::fd::OwnedFd) -> Self {
        Self { fd }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn raw(&self) -> i32 {
        use std::os::unix::io::AsRawFd;
        self.fd.as_raw_fd()
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub fn stub() -> Self {
        Self { _unused: () }
    }
}

impl LogSink for OwnedFdSink {
    fn write(&self, bytes: &[u8]) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::unix::io::AsRawFd;
            let fd = self.fd.as_raw_fd();
            let mut off = 0usize;
            while off < bytes.len() {
                // SAFETY: fd is owned by self and bytes points to a valid slice.
                let n = unsafe {
                    libc::write(
                        fd,
                        bytes[off..].as_ptr().cast::<libc::c_void>(),
                        bytes.len() - off,
                    )
                };
                if n > 0 {
                    off += n as usize;
                } else if n < 0 && util_errno() == 4 {
                    continue;
                } else {
                    break;
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = bytes;
        }
    }

    fn raw_fd(&self) -> Option<i32> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            Some(self.raw())
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            None
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn util_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Service logger (`g_logfd`, `g_pipefd`, `g_debug` in C).
pub struct ServiceLogger {
    log: Mutex<Option<Arc<dyn LogSink>>>,
    pipe: Mutex<Option<Arc<dyn LogSink>>>,
    debug: AtomicBool,
}

impl ServiceLogger {
    /// Creates a logger with no log file attached (messages go to stderr).
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            log: Mutex::new(None),
            pipe: Mutex::new(None),
            debug: AtomicBool::new(false),
        })
    }

    /// Creates a logger whose log sink is an in-memory capture buffer.
    pub fn capture() -> (Arc<Self>, Arc<CaptureSink>) {
        let log = Self::new();
        let sink = Arc::new(CaptureSink::new());
        log.set_log_sink(sink.clone());
        (log, sink)
    }

    /// Opens `service.log` with rotation, like `log_open()`.
    pub fn open(paths: &MvPaths) -> Arc<Self> {
        let logger = Self::new();
        logger.open_log(paths);
        logger
    }

    /// Performs `log_open()` on an existing logger (rotation + open).
    pub fn open_log(&self, paths: &MvPaths) {
        let path = paths.service_log();
        if let Ok(meta) = fs::metadata(&path) {
            if should_rotate(meta.len()) {
                let _ = fs::rename(&path, format!("{path}.1"));
            }
        }
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).append(true);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_CLOEXEC);
        }
        match opts.open(&path) {
            Ok(file) => self.set_log_sink(Arc::new(FileLogSink::new(file))),
            Err(_) => self.set_log_sink_opt(None),
        }
    }

    /// Replaces the file log sink (or removes it with `None`).
    pub fn set_log_sink_opt(&self, sink: Option<Arc<dyn LogSink>>) {
        *self.log.lock().unwrap_or_else(|e| e.into_inner()) = sink;
    }

    /// Attaches a file log sink.
    pub fn set_log_sink(&self, sink: Arc<dyn LogSink>) {
        self.set_log_sink_opt(Some(sink));
    }

    /// Attaches the xray log pipe write end (`log_attach_fd`).
    pub fn attach_pipe(&self, sink: Arc<dyn LogSink>) {
        *self.pipe.lock().unwrap_or_else(|e| e.into_inner()) = Some(sink);
    }

    /// `log_fd()`: pipe write end when attached, else the log file fd.
    pub fn log_fd(&self) -> Option<i32> {
        if let Some(pipe) = self.pipe.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            if let Some(fd) = pipe.raw_fd() {
                return Some(fd);
            }
        }
        self.log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|s| s.raw_fd())
    }

    /// Sets the `debug=` flag from `module.prop`.
    pub fn set_debug(&self, debug: bool) {
        self.debug.store(debug, Ordering::SeqCst);
    }

    /// Returns the debug flag.
    pub fn debug(&self) -> bool {
        self.debug.load(Ordering::SeqCst)
    }

    /// Writes an already formatted line to the log sink (or stderr) and pipe.
    pub fn write_line(&self, line: &[u8]) {
        let log = self.log.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match log {
            Some(sink) => sink.write(line),
            None => {
                let _ = std::io::stderr().write_all(line);
            }
        }
        if let Some(pipe) = self.pipe.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            pipe.write(line);
        }
    }

    /// `log_msg`: formats the current local time and writes the line.
    pub fn log_msg(&self, msg: &str) {
        let (tm, micros) = now_parts();
        let line = format_line(&tm, micros, msg.as_bytes());
        self.write_line(&line);
    }

    /// Logs a line with an explicit timestamp (tests).
    pub fn log_msg_at(&self, tm: &LocalTime, micros: i64, msg: &str) {
        let line = format_line(tm, micros, msg.as_bytes());
        self.write_line(&line);
    }

    /// `LOGD`: logs only when the `debug` flag is set.
    pub fn log_debug(&self, msg: &str) {
        if self.debug() {
            self.log_msg(msg);
        }
    }
}

/// Current local time and microseconds since the epoch.
pub fn now_parts() -> (LocalTime, i64) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: ts is a valid writable timespec for clock_gettime.
        if unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) } == 0 {
            return (util::local_time(ts.tv_sec), ts.tv_nsec / 1000);
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (
        util::utc_from_unix(now.as_secs() as i64),
        (now.subsec_micros()) as i64,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn tm() -> LocalTime {
        LocalTime {
            year: 2026,
            mon: 12,
            day: 20,
            hour: 9,
            min: 8,
            sec: 7,
        }
    }

    #[test]
    fn format_line_matches_c_layout() {
        let line = format_line(&tm(), 123456, b"hello");
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "2026/12/20 09:08:07.123456 [service] hello\n"
        );
    }

    #[test]
    fn format_line_truncates_message_and_line() {
        let msg = vec![b'x'; 2000];
        let line = format_line(&tm(), 0, &msg);
        // prefix: "2026/12/20 09:08:07.000000 [service] " = 37 bytes
        // msg capped at 899, plus newline => 937 < 1023, so full 937 bytes.
        assert_eq!(line.len(), 37 + 899 + 1);
        assert_eq!(line.last(), Some(&b'\n'));
        let shorter_prefix = LocalTime {
            year: 2026,
            mon: 12,
            day: 20,
            hour: 9,
            min: 8,
            sec: 7,
        };
        let line = format_line(&shorter_prefix, 0, &[b'y'; 899]);
        assert_eq!(line.len(), 37 + 899 + 1);
        // Line clamp at 1023 only triggers if the 899-byte message plus
        // prefix exceeds 1023; prefix max is ~40, so verify directly via a
        // huge micros value.
        let line = format_line(&tm(), 9_999_999_999, &[b'z'; 899]);
        assert!(line.len() <= 1023);
    }

    #[test]
    fn rotation_decision() {
        assert!(!should_rotate(0));
        assert!(!should_rotate(SERVICE_LOG_MAX));
        assert!(should_rotate(SERVICE_LOG_MAX + 1));
    }

    #[test]
    fn open_rotates_and_appends() {
        static N: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "mv2r_log_{}_{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let mut paths = MvPaths::for_test(&root.to_string_lossy());
        paths.data_dir = root.to_string_lossy().into_owned();
        fs::write(
            paths.service_log(),
            vec![b'a'; (SERVICE_LOG_MAX + 1) as usize],
        )
        .unwrap();
        let logger = ServiceLogger::open(&paths);
        assert!(fs::metadata(format!("{}.1", paths.service_log())).is_ok());
        assert_eq!(fs::metadata(paths.service_log()).unwrap().len(), 0);
        logger.log_msg_at(&tm(), 1, "first");
        logger.log_msg_at(&tm(), 2, "second");
        let text = fs::read_to_string(paths.service_log()).unwrap();
        assert!(text.contains("[service] first\n"));
        assert!(text.contains("2026/12/20 09:08:07.000002 [service] second\n"));
        assert_eq!(text.matches("[service]").count(), 2);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn logger_tees_into_pipe_and_capture() {
        let (logger, log_cap) = ServiceLogger::capture();
        let pipe_cap = Arc::new(CaptureSink::new());
        logger.attach_pipe(pipe_cap.clone());
        logger.log_msg_at(&tm(), 5, "tee");
        logger.log_debug("hidden");
        logger.set_debug(true);
        logger.log_debug("visible");
        let log = log_cap.text();
        assert_eq!(log.matches("[service] tee\n").count(), 1);
        assert!(!log.contains("hidden"));
        assert!(log.contains("[service] visible\n"));
        let pipe = pipe_cap.text();
        assert_eq!(pipe, log);
        // Capture sink has no raw fd; attach a fake fd sink via a custom sink.
        assert!(logger.log_fd().is_none());
    }

    struct FdSink(i32);
    impl LogSink for FdSink {
        fn write(&self, _bytes: &[u8]) {}
        fn raw_fd(&self) -> Option<i32> {
            Some(self.0)
        }
    }

    #[test]
    fn log_fd_prefers_pipe_then_file() {
        let logger = ServiceLogger::new();
        assert!(logger.log_fd().is_none());
        logger.set_log_sink(Arc::new(FdSink(7)));
        assert_eq!(logger.log_fd(), Some(7));
        logger.attach_pipe(Arc::new(FdSink(9)));
        assert_eq!(logger.log_fd(), Some(9));
    }
}
