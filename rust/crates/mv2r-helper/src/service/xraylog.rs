//! Xray output kept in RAM, ported from `native/jni/service/xraylog.c`.
//!
//! An anonymous pipe is created once (`xlog_init`), its write end is handed
//! to xray (and to `log_msg` as a tee sink), and a reader thread splits the
//! stream into lines fed into a ring buffer keeping the newest `max` lines
//! (default 1000, at most 100000, each line at most 64 KiB - longer lines
//! are split).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

#[cfg(all(any(target_os = "linux", target_os = "android"), test))]
use crate::service::log::LogSink;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use crate::service::log::OwnedFdSink;
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::service::log::OwnedFdSink;
use crate::service::util;

/// Default number of lines kept (`DEFAULT_MAX_LINES`).
pub const DEFAULT_MAX_LINES: usize = 1000;
/// Upper bound for `xlog_set_max` (`MAX_LINES_LIMIT`).
pub const MAX_LINES_LIMIT: usize = 100_000;
/// Maximum line length before splitting (`MAX_LINE_LEN`).
pub const MAX_LINE_LEN: usize = 64 * 1024;

struct RingInner {
    init: bool,
    cap: usize,
    lines: VecDeque<Vec<u8>>,
}

/// Thread-safe in-RAM log ring (`g_ring` + `g_mu`).
pub struct LogBuffer {
    inner: Mutex<RingInner>,
}

impl Default for LogBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl LogBuffer {
    /// Creates an uninitialized buffer with capacity 1000; call [`init`] or
    /// [`LogBuffer::init`] before pushing (mirrors `g_ring == NULL` returning
    /// `-ENODEV` from `xlog_set_max`).
    ///
    /// [`init`]: init
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(RingInner {
                init: false,
                cap: DEFAULT_MAX_LINES,
                lines: VecDeque::new(),
            }),
        }
    }

    /// Marks the buffer initialized (`xlog_init` allocates the ring).
    pub fn init(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !inner.init {
            inner.init = true;
            inner.lines.clear();
        }
    }

    /// Whether the buffer was initialized.
    pub fn is_initialized(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).init
    }

    /// Pushes one line (without the newline), dropping the oldest when full.
    pub fn push_line(&self, line: Vec<u8>) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !inner.init {
            return;
        }
        while inner.lines.len() >= inner.cap {
            inner.lines.pop_front();
        }
        inner.lines.push_back(line);
    }

    /// `xlog_flush`: clears every buffered line.
    pub fn flush(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.init {
            inner.lines.clear();
        }
    }

    /// `xlog_set_max`: resizes the ring keeping the newest lines.
    /// Returns 0, `-EINVAL` (0 or > 100000) or `-ENODEV` (not initialized).
    pub fn set_max(&self, n: usize) -> i32 {
        if n == 0 || n > MAX_LINES_LIMIT {
            return -22; // -EINVAL
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !inner.init {
            return -19; // -ENODEV
        }
        if n == inner.cap {
            return 0;
        }
        let keep = inner.lines.len().min(n);
        let drop_count = inner.lines.len() - keep;
        for _ in 0..drop_count {
            inner.lines.pop_front();
        }
        inner.cap = n;
        0
    }

    /// Current number of buffered lines.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lines
            .len()
    }

    /// True when no lines are buffered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Current capacity (number of lines kept).
    pub fn cap(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).cap
    }

    /// Returns the newest `n` lines (`0` = all) each terminated by `\n`.
    pub fn dump_bytes(&self, n: usize) -> Vec<u8> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cnt = inner.lines.len();
        let take = if n == 0 || n > cnt { cnt } else { n };
        let mut out = Vec::new();
        for line in inner.lines.iter().skip(cnt - take) {
            out.extend_from_slice(line);
            out.push(b'\n');
        }
        out
    }

    /// `xlog_dump`: writes the newest `n` lines (`0` = all) to `path`,
    /// replacing it.  Returns 0 or `-errno` (using Linux errno values).
    pub fn dump_file(&self, path: &str, n: usize) -> i32 {
        let data = self.dump_bytes(n);
        use std::fs::OpenOptions;
        use std::io::Write;
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        }
        let mut file = match opts.open(path) {
            Ok(f) => f,
            Err(e) => return -util::errno_of(e),
        };
        let mut off = 0usize;
        while off < data.len() {
            match file.write(&data[off..]) {
                Ok(0) => return -5, // -EIO
                Ok(w) => off += w,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return -util::errno_of(e),
            }
        }
        0
    }

    /// `xlog_save`: dumps everything, errors ignored.
    pub fn save(&self, path: &str) {
        let _ = self.dump_file(path, 0);
    }

    /// Feeds a raw chunk through the line splitter, pushing complete lines.
    pub fn feed(&self, assembler: &mut LineAssembler, bytes: &[u8]) {
        let ring = self;
        assembler.feed(bytes, |line| ring.push_line(line));
    }
}

/// Assembles lines across reads with the exact splitting rules of the
/// reader thread: `\n` terminates a line; a line that reaches
/// `MAX_LINE_LEN - 1` bytes is pushed before the next byte; a trailing
/// partial line at EOF is dropped.
pub struct LineAssembler {
    acc: Vec<u8>,
}

impl Default for LineAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl LineAssembler {
    pub fn new() -> Self {
        Self {
            acc: Vec::with_capacity(1024),
        }
    }

    /// Consumes `bytes`, invoking `push` for every completed line.
    pub fn feed<F: FnMut(Vec<u8>)>(&mut self, bytes: &[u8], mut push: F) {
        for &b in bytes {
            if b == b'\n' {
                push(std::mem::take(&mut self.acc));
            } else if self.acc.len() < MAX_LINE_LEN - 1 {
                self.acc.push(b);
            } else {
                push(std::mem::take(&mut self.acc));
                self.acc.push(b);
            }
        }
    }

    /// Current length of the unfinished line.
    pub fn pending_len(&self) -> usize {
        self.acc.len()
    }
}

/// `xlog_init`: creates the pipe, starts the reader thread and returns the
/// write end (also usable as a [`LogSink`]).  `Err(-errno)` on failure.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn init(ring: Arc<LogBuffer>) -> Result<Arc<OwnedFdSink>, i32> {
    use std::os::fd::{FromRawFd, OwnedFd};
    ring.init();
    let mut fds = [0i32; 2];
    // SAFETY: fds is a valid 2-element array for pipe2.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc < 0 {
        return Err(-util::errno_of(std::io::Error::last_os_error()));
    }
    let rfd = fds[0];
    let wfd = fds[1];
    let ring2 = ring.clone();
    let spawned = std::thread::Builder::new()
        .name("xlog".to_string())
        .spawn(move || {
            let mut assembler = LineAssembler::new();
            let mut buf = [0u8; 8192];
            loop {
                // SAFETY: buf is a valid writable buffer and rfd is open.
                let r = unsafe { libc::read(rfd, buf.as_mut_ptr().cast(), buf.len()) };
                if r < 0 {
                    if std::io::Error::last_os_error().raw_os_error().unwrap_or(0) == libc::EINTR {
                        continue;
                    }
                    break;
                }
                if r == 0 {
                    break;
                }
                ring2.feed(&mut assembler, &buf[..r as usize]);
            }
            // SAFETY: rfd is owned by this reader thread.
            unsafe { libc::close(rfd) };
        });
    if spawned.is_err() {
        // SAFETY: both descriptors are owned by this function on this path.
        unsafe {
            libc::close(rfd);
            libc::close(wfd);
        }
        return Err(-5);
    }
    // SAFETY: wfd is a fresh descriptor returned by pipe2 and now owned here.
    let owned = unsafe { OwnedFd::from_raw_fd(wfd) };
    Ok(Arc::new(OwnedFdSink::from_owned_fd(owned)))
}

/// Non-Unix hosts do not have the anonymous pipe backend; the daemon itself
/// is Unix-only, the ring buffer remains testable.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn init(_ring: Arc<LogBuffer>) -> Result<Arc<OwnedFdSink>, i32> {
    Err(-19) // -ENODEV
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn temp_path(tag: &str) -> std::path::PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mv2r_xlog_{}_{}_{}",
            tag,
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ring_keeps_newest_lines_in_order() {
        let ring = LogBuffer::new();
        ring.init();
        assert_eq!(ring.cap(), 1000);
        (0..1005).for_each(|i| ring.push_line(format!("line-{i}").into_bytes()));
        assert_eq!(ring.len(), 1000);
        let out = ring.dump_bytes(0);
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1000);
        assert_eq!(lines[0], "line-5");
        assert_eq!(lines[999], "line-1004");
    }

    #[test]
    fn dump_n_selects_newest() {
        let ring = LogBuffer::new();
        ring.init();
        for i in 0..10 {
            ring.push_line(format!("l{i}").into_bytes());
        }
        assert_eq!(
            String::from_utf8(ring.dump_bytes(3)).unwrap(),
            "l7\nl8\nl9\n"
        );
        assert_eq!(
            String::from_utf8(ring.dump_bytes(10))
                .unwrap()
                .lines()
                .count(),
            10
        );
        assert_eq!(
            String::from_utf8(ring.dump_bytes(100))
                .unwrap()
                .lines()
                .count(),
            10
        );
        assert_eq!(
            String::from_utf8(ring.dump_bytes(0))
                .unwrap()
                .lines()
                .count(),
            10
        );
        assert_eq!(ring.dump_bytes(5), b"l5\nl6\nl7\nl8\nl9\n");
    }

    #[test]
    fn empty_lines_are_preserved() {
        let ring = LogBuffer::new();
        ring.init();
        ring.push_line(Vec::new());
        ring.push_line(b"a".to_vec());
        ring.push_line(Vec::new());
        assert_eq!(ring.dump_bytes(0), b"\na\n\n");
    }

    #[test]
    fn set_max_validation_and_resize_keeps_newest() {
        let ring = LogBuffer::new();
        // Not initialized yet: set_max returns -ENODEV.
        assert_eq!(ring.set_max(10), -19);
        assert_eq!(ring.set_max(0), -22);
        assert_eq!(ring.set_max(MAX_LINES_LIMIT + 1), -22);
        ring.init();
        assert_eq!(ring.set_max(1000), 0);
        for i in 0..5 {
            ring.push_line(format!("v{i}").into_bytes());
        }
        assert_eq!(ring.set_max(3), 0);
        assert_eq!(ring.cap(), 3);
        assert_eq!(ring.len(), 3);
        assert_eq!(ring.dump_bytes(0), b"v2\nv3\nv4\n");
        // Growing keeps existing lines.
        assert_eq!(ring.set_max(10), 0);
        assert_eq!(ring.cap(), 10);
        assert_eq!(ring.dump_bytes(0), b"v2\nv3\nv4\n");
        ring.push_line(b"v5".to_vec());
        assert_eq!(ring.dump_bytes(0), b"v2\nv3\nv4\nv5\n");
        assert_eq!(ring.set_max(MAX_LINES_LIMIT), 0);
        assert_eq!(ring.set_max(0), -22);
    }

    #[test]
    fn flush_and_uninitialized_push() {
        let ring = LogBuffer::new();
        // Pushing before init is ignored (g_ring is NULL in C).
        ring.push_line(b"x".to_vec());
        assert!(ring.is_empty());
        ring.init();
        ring.push_line(b"a".to_vec());
        ring.flush();
        assert!(ring.is_empty());
        assert_eq!(ring.dump_bytes(0), b"");
        assert_eq!(ring.len(), 0);
    }

    #[test]
    fn dump_file_writes_and_truncates() {
        let dir = temp_path("dump");
        let path = dir.join("xlog.7").to_string_lossy().into_owned();
        let ring = LogBuffer::new();
        ring.init();
        // Dump of an empty ring still creates/truncates the file.
        fs::write(&path, b"old content").unwrap();
        assert_eq!(ring.dump_file(&path, 0), 0);
        assert_eq!(fs::read(&path).unwrap(), b"");
        ring.push_line(b"alpha".to_vec());
        ring.push_line(b"beta".to_vec());
        ring.push_line(b"gamma".to_vec());
        assert_eq!(ring.dump_file(&path, 2), 0);
        assert_eq!(fs::read_to_string(&path).unwrap(), "beta\ngamma\n");
        assert_eq!(ring.dump_file(&path, 0), 0);
        assert_eq!(fs::read_to_string(&path).unwrap(), "alpha\nbeta\ngamma\n");
        ring.save(&path);
        assert_eq!(fs::read_to_string(&path).unwrap(), "alpha\nbeta\ngamma\n");
        // Missing directory -> negative errno.
        let bad = dir.join("missing").join("x").to_string_lossy().into_owned();
        assert!(ring.dump_file(&bad, 0) < 0);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // Dump path must not follow a symlink (O_NOFOLLOW).
            let target = dir.join("target");
            fs::write(&target, b"keep").unwrap();
            let link = dir.join("link");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let rc = ring.dump_file(&link.to_string_lossy(), 0);
            assert!(rc < 0);
            assert_eq!(fs::read(&target).unwrap(), b"keep");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn line_assembler_splits_chunks_correctly() {
        let ring = LogBuffer::new();
        ring.init();
        let mut a = LineAssembler::new();
        ring.feed(&mut a, b"he");
        assert_eq!(ring.len(), 0);
        ring.feed(&mut a, b"llo\nwor");
        assert_eq!(ring.len(), 1);
        ring.feed(&mut a, b"ld\n\nlast");
        assert_eq!(ring.dump_bytes(0), b"hello\nworld\n\n");
        assert_eq!(a.pending_len(), 4);
        // Partial line at EOF is dropped (no push).
        drop(a);
        assert_eq!(ring.dump_bytes(0), b"hello\nworld\n\n");
    }

    #[test]
    fn line_assembler_splits_overlong_lines() {
        let ring = LogBuffer::new();
        ring.init();
        let mut a = LineAssembler::new();
        let long = vec![b'a'; MAX_LINE_LEN - 1];
        ring.feed(&mut a, &long);
        assert_eq!(ring.len(), 0);
        assert_eq!(a.pending_len(), MAX_LINE_LEN - 1);
        // Next byte overflows: previous chunk pushed, new line starts with it.
        ring.feed(&mut a, b"bc\n");
        assert_eq!(ring.len(), 2);
        assert_eq!(ring.dump_bytes(0).len(), (MAX_LINE_LEN - 1) + 1 + 3);
        let first = &ring.dump_bytes(0)[..MAX_LINE_LEN];
        assert_eq!(first[MAX_LINE_LEN - 2], b'a');
        assert_eq!(first[MAX_LINE_LEN - 1], b'\n');
        assert_eq!(
            String::from_utf8(ring.dump_bytes(0)[MAX_LINE_LEN..].to_vec()).unwrap(),
            "bc\n"
        );
    }

    #[test]
    fn line_assembler_push_on_exact_limit_with_newline() {
        let ring = LogBuffer::new();
        ring.init();
        let mut a = LineAssembler::new();
        let mut data = vec![b'z'; MAX_LINE_LEN - 1];
        data.push(b'\n');
        ring.feed(&mut a, &data);
        assert_eq!(ring.len(), 1);
        assert_eq!(ring.dump_bytes(0).len(), MAX_LINE_LEN);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn init_pipe_reader_feeds_ring_and_flush_clears() {
        let ring = Arc::new(LogBuffer::new());
        let pipe = init(ring.clone()).unwrap();
        pipe.write(b"first line\nsecond");
        std::thread::sleep(std::time::Duration::from_millis(20));
        pipe.write(b" line\n");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while ring.len() < 2 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(ring.dump_bytes(0), b"first line\nsecond line\n");
        ring.flush();
        // The write end is still open, so the reader keeps running.
        pipe.write(b"after flush\n");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while ring.len() < 1 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(ring.dump_bytes(0), b"after flush\n");
        assert!(pipe.raw_fd().is_some());
    }

    #[test]
    fn dump_file_round_trips_binary_lines() {
        let dir = temp_path("bin");
        let path = dir.join("out").to_string_lossy().into_owned();
        let ring = LogBuffer::new();
        ring.init();
        ring.push_line(vec![0xff, 0xfe, b'a']);
        assert_eq!(ring.dump_file(&path, 0), 0);
        assert_eq!(fs::read(&path).unwrap(), vec![0xff, 0xfe, b'a', b'\n']);
        let _ = fs::remove_dir_all(&dir);
    }
}
