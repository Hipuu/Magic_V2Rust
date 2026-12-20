//! Small utility helpers ported from `native/jni/service/util.c` plus the C
//! string/errno conversion quirks the daemon and applets rely on.

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::ffi::CString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::paths::MvPaths;

/// C `isspace()` in the C locale.
pub const fn c_isspace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// Trims leading/trailing ASCII whitespace (C `u_trim`).
pub fn trim_c(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && c_isspace(bytes[start]) {
        start += 1;
    }
    while end > start && c_isspace(bytes[end - 1]) {
        end -= 1;
    }
    // Trimming ASCII whitespace never splits a UTF-8 sequence.
    &s[start..end]
}

/// Trims ASCII whitespace from a byte string slice.
pub fn trim_c_bytes(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && c_isspace(bytes[start]) {
        start += 1;
    }
    while end > start && c_isspace(bytes[end - 1]) {
        end -= 1;
    }
    &bytes[start..end]
}

/// Linux/Android `strerror()` text for the errno values the helper handles.
pub fn strerror(errno: i32) -> String {
    let text = match errno {
        0 => "Success",
        1 => "Operation not permitted",
        2 => "No such file or directory",
        3 => "No such process",
        4 => "Interrupted system call",
        5 => "Input/output error",
        6 => "No such device or address",
        7 => "Argument list too long",
        8 => "Exec format error",
        9 => "Bad file descriptor",
        10 => "No child processes",
        11 => "Resource temporarily unavailable",
        12 => "Cannot allocate memory",
        13 => "Permission denied",
        14 => "Bad address",
        16 => "Device or resource busy",
        17 => "File exists",
        18 => "Invalid cross-device link",
        19 => "No such device",
        20 => "Not a directory",
        21 => "Is a directory",
        22 => "Invalid argument",
        23 => "Too many open files in system",
        24 => "Too many open files",
        25 => "Inappropriate ioctl for device",
        26 => "Text file busy",
        27 => "File too large",
        28 => "No space left on device",
        29 => "Illegal seek",
        30 => "Read-only file system",
        31 => "Too many links",
        32 => "Broken pipe",
        33 => "Numerical argument out of domain",
        34 => "Numerical result out of range",
        36 => "File name too long",
        38 => "Function not implemented",
        39 => "Directory not empty",
        40 => "Too many levels of symbolic links",
        71 => "Protocol error",
        98 => "Address already in use",
        99 => "Cannot assign requested address",
        101 => "Network is unreachable",
        104 => "Connection reset by peer",
        110 => "Connection timed out",
        111 => "Connection refused",
        113 => "No route to host",
        115 => "Operation now in progress",
        _ => return format!("Unknown error {errno}"),
    };
    text.to_string()
}

/// Returns the prefix before the first NUL byte (C string semantics).
pub fn until_nul(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&b| b == 0) {
        Some(i) => &bytes[..i],
        None => bytes,
    }
}

/// C `read(fd, buf, cap - 1)` helper (`u_read`): returns the bytes read, or
/// `None` when the file cannot be opened.  At most `cap - 1` bytes are read.
pub fn read_file_capped(path: &str, cap: usize) -> Option<Vec<u8>> {
    let mut file = File::open(path).ok()?;
    if cap == 0 {
        return Some(Vec::new());
    }
    let limit = cap - 1;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while out.len() < limit {
        let want = (limit - out.len()).min(buf.len());
        match file.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    Some(out)
}

/// C `u_write`: create/truncate `path`, write `data`, mode 0600.
pub fn write_file(path: &str, data: &[u8]) -> Result<(), i32> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_CLOEXEC);
    }
    let mut file = opts.open(path).map_err(errno_of)?;
    file.write_all(data).map_err(errno_of)
}

/// C `u_writef`.
pub fn write_file_fmt(path: &str, args: fmt::Arguments<'_>) -> Result<(), i32> {
    write_file(path, args.to_string().as_bytes())
}

/// C `u_exists` (`access(path, F_OK) == 0`).
pub fn exists(path: &str) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(c) = CString::new(path) {
            // SAFETY: c is a valid NUL-terminated path string.
            return unsafe { libc::access(c.as_ptr(), libc::F_OK) == 0 };
        }
    }
    Path::new(path).exists()
}

/// C `access(path, R_OK) == 0`.
pub fn readable(path: &str) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(c) = CString::new(path) {
            // SAFETY: c is a valid NUL-terminated path string.
            return unsafe { libc::access(c.as_ptr(), libc::R_OK) == 0 };
        }
    }
    File::open(path).is_ok()
}

/// C `u_msleep`.
pub fn sleep_ms(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

fn create_dir_mode(path: &str, mode: u32) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::DirBuilderExt;
        match fs::DirBuilder::new().mode(mode).create(path) {
            Ok(()) => true,
            Err(e) => e.kind() == std::io::ErrorKind::AlreadyExists,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = mode;
        match fs::create_dir(path) {
            Ok(()) => true,
            Err(e) => e.kind() == std::io::ErrorKind::AlreadyExists,
        }
    }
}

/// C `u_mkdir_p`: creates every `/`-separated prefix, treating `EEXIST` as
/// success on the final component as well.
pub fn mkdir_p(path: &str, mode: u32) -> Result<(), i32> {
    let bytes = path.as_bytes();
    for i in 1..bytes.len() {
        if bytes[i] == b'/' {
            let prefix = &path[..i];
            let _ = create_dir_mode(prefix, mode);
        }
    }
    if create_dir_mode(path, mode) {
        Ok(())
    } else {
        Err(-errno_of(std::io::Error::last_os_error()))
    }
}

/// C `u_clear_dir`: unlinks non-dot entries (not recursive).
pub fn clear_dir(path: &str) {
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') {
            continue;
        }
        let _ = fs::remove_file(entry.path());
    }
}

fn remove_tree(path: &Path, root_dev: Option<u64>) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    let file_type = meta.file_type();
    if file_type.is_dir() {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::unix::fs::MetadataExt;
            if let Some(dev) = root_dev {
                if meta.dev() != dev {
                    return;
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = root_dev;
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                remove_tree(&entry.path(), root_dev);
            }
        }
        let _ = fs::remove_dir(path);
    } else {
        let _ = fs::remove_file(path);
    }
}

/// C `u_rm_rf`: remove a directory tree without following symlinks or
/// crossing mount points.
pub fn rm_rf(path: &str) {
    let p = Path::new(path);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let dev = {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(p).ok().map(|m| m.dev())
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let dev = None;
    remove_tree(p, dev);
}

/// C `u_b64_decode`: forgiving base64 used by `settings.c`; skips characters
/// outside the alphabet, stops at `=`, accepts missing padding.
pub fn b64_decode(input: &[u8]) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(input.len() * 3 / 4 + 3);
    let mut acc: u32 = 0;
    let mut bits: i32 = 0;
    for &b in input {
        if b == b'=' {
            break;
        }
        if b == 0 {
            continue;
        }
        let Some(pos) = TABLE.iter().position(|&t| t == b) else {
            continue;
        };
        acc = (acc << 6) | pos as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    out
}

/// C `u_run`: run a helper binary, stdin `/dev/null`, output appended to
/// `log_path`; returns the exit code or `-1`.
pub fn u_run(argv: &[String], log_path: &str) -> i32 {
    use std::process::{Command, Stdio};
    let Some((prog, rest)) = argv.split_first() else {
        return -1;
    };
    let mut cmd = Command::new(prog);
    cmd.args(rest);
    cmd.stdin(Stdio::null());
    if let Ok(log) = OpenOptions::new().append(true).open(log_path) {
        if let Ok(log2) = log.try_clone() {
            cmd.stdout(Stdio::from(log));
            cmd.stderr(Stdio::from(log2));
        };
    }
    match cmd.status() {
        Ok(status) => status.code().unwrap_or(-1),
        Err(_) => -1,
    }
}

/// C `u_now_s`.
pub fn now_s() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

/// C `u_mono_ms`.
pub fn mono_ms() -> i64 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: ts is a valid writable timespec for clock_gettime.
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } == 0 {
            return ts.tv_sec * 1000 + ts.tv_nsec / 1_000_000;
        }
    }
    use std::sync::OnceLock;
    static BASE: OnceLock<Instant> = OnceLock::new();
    BASE.get_or_init(Instant::now).elapsed().as_millis() as i64
}

/// C `u_ov_path`: `OVERRIDE_DIR/<name>` when readable, else `normal`.
pub fn ov_path(paths: &MvPaths, name: &str, normal: &str) -> String {
    let ov = paths.override_file(name);
    if readable(&ov) {
        ov
    } else {
        normal.to_string()
    }
}

/// C `u_ov_active`: an override session config exists and is non-empty.
pub fn ov_active(paths: &MvPaths) -> bool {
    fs::metadata(paths.override_config_file())
        .map(|m| m.len() > 0)
        .unwrap_or(false)
}

/// Maps an `io::Error` to a positive Linux errno, using the portable error
/// kind first so Windows host tests see the same errno values as the device.
pub fn errno_of(e: std::io::Error) -> i32 {
    match e.kind() {
        std::io::ErrorKind::NotFound => 2,
        std::io::ErrorKind::PermissionDenied => 13,
        std::io::ErrorKind::AlreadyExists => 17,
        std::io::ErrorKind::WouldBlock => 11,
        std::io::ErrorKind::Interrupted => 4,
        std::io::ErrorKind::InvalidInput => 22,
        std::io::ErrorKind::BrokenPipe => 32,
        std::io::ErrorKind::TimedOut => 110,
        _ => e.raw_os_error().unwrap_or(5),
    }
}

/// C `strtol(s, &end, 10)` prefix parse: returns `(value, end_index)`.
///
/// `end_index == 0` means no digits were converted (C sets `endptr = s`).
/// Overflow saturates to `LONG_MIN`/`LONG_MAX` like a 64-bit `strtol`.
pub fn c_strtol_prefix(s: &str) -> (i64, usize) {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && c_isspace(b[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let digit_start = i;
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
    if i == digit_start {
        return (0, 0);
    }
    let value = if neg {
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
    (value, i)
}

/// Full-string `strtol` parse: `Some(value)` when the C code's
/// `endptr != NULL && *endptr == '\0'` check would pass (including the empty
/// string quirk: `strtol("")` yields 0 with `end == start` and `*end == 0`).
pub fn c_strtol_full(s: &str) -> Option<i64> {
    let (v, end) = c_strtol_prefix(s);
    if end == s.len() {
        Some(v)
    } else {
        None
    }
}

/// C `atoi`: `strtol` prefix cast to `int` (wraps like a 32-bit cast).
pub fn c_atoi(s: &str) -> i32 {
    c_strtol_prefix(s).0 as i32
}

/// C `atol` / `unsigned long` string parse helpers.
pub fn c_atol(s: &str) -> i64 {
    c_strtol_prefix(s).0
}

/// C `strtoul(s, NULL, 10)` prefix parse (64-bit unsigned long), including
/// the negating-minus rule and saturation.
pub fn c_strtoul(s: &str) -> u64 {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && c_isspace(b[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let digit_start = i;
    let mut acc: u128 = 0;
    let mut overflow = false;
    while i < b.len() && b[i].is_ascii_digit() {
        acc = acc * 10 + (b[i] - b'0') as u128;
        if acc > u64::MAX as u128 {
            overflow = true;
            acc = u64::MAX as u128;
        }
        i += 1;
    }
    if i == digit_start {
        return 0;
    }
    if overflow {
        return u64::MAX;
    }
    let v = acc as u64;
    if neg {
        0u64.wrapping_sub(v)
    } else {
        v
    }
}

/// A broken-down local time, used by the service and `proxy_control` log
/// formatters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalTime {
    pub year: i32,
    pub mon: u32,
    pub day: u32,
    pub hour: u32,
    pub min: u32,
    pub sec: u32,
}

/// Converts Unix seconds to local time (UTC fallback on non-Unix hosts).
pub fn local_time(secs: i64) -> LocalTime {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let t = secs as libc::time_t;
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        // SAFETY: t and tm are valid pointers for localtime_r.
        let rc = unsafe { libc::localtime_r(&t, &mut tm) };
        if !rc.is_null() {
            return LocalTime {
                year: tm.tm_year + 1900,
                mon: (tm.tm_mon + 1) as u32,
                day: tm.tm_mday as u32,
                hour: tm.tm_hour as u32,
                min: tm.tm_min as u32,
                sec: tm.tm_sec as u32,
            };
        }
    }
    utc_from_unix(secs)
}

/// UTC breakdown used on non-Unix hosts and as a fallback.
pub fn utc_from_unix(secs: i64) -> LocalTime {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = (rem / 3600) as u32;
    let min = ((rem % 3600) / 60) as u32;
    let sec = (rem % 60) as u32;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    LocalTime {
        year,
        mon: m,
        day: d,
        hour,
        min,
        sec,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let p = std::env::temp_dir().join(format!(
                "mv2r_util_{}_{}_{}",
                tag,
                std::process::id(),
                n
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> String {
            self.0.to_string_lossy().into_owned()
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn trim_matches_c_isspace() {
        assert_eq!(trim_c("  \t\r\n hello \x0b\x0c "), "hello");
        assert_eq!(trim_c(""), "");
        assert_eq!(trim_c("abc"), "abc");
        assert_eq!(trim_c_bytes(b"\r\n x \t"), b"x");
    }

    #[test]
    fn strerror_matches_linux_texts() {
        assert_eq!(strerror(2), "No such file or directory");
        assert_eq!(strerror(16), "Device or resource busy");
        assert_eq!(strerror(71), "Protocol error");
        assert_eq!(strerror(111), "Connection refused");
        assert_eq!(strerror(12345), "Unknown error 12345");
    }

    #[test]
    fn b64_decode_skips_garbage_and_stops_at_padding() {
        assert_eq!(b64_decode(b"eyJhIjoxfQ=="), b"{\"a\":1}");
        assert_eq!(b64_decode(b"eyJh\nIjoxfQ"), b"{\"a\":1}");
        assert_eq!(b64_decode(b"!!eyJh!!IjoxfQ==ignored"), b"{\"a\":1}");
        assert_eq!(b64_decode(b""), b"");
        assert_eq!(b64_decode(b"YQ"), b"a");
        assert_eq!(b64_decode(b"YQ=="), b"a");
        // No padding needed for multiple of 4.
        assert_eq!(b64_decode(b"YWJj"), b"abc");
    }

    #[test]
    fn c_strtol_prefix_and_full_semantics() {
        assert_eq!(c_strtol_prefix("  -12xyz"), (-12, 5));
        assert_eq!(c_strtol_prefix("+7"), (7, 2));
        assert_eq!(c_strtol_prefix("abc"), (0, 0));
        assert_eq!(c_strtol_prefix(""), (0, 0));
        assert_eq!(c_strtol_prefix("9999999999999999999999999"), (i64::MAX, 25));
        assert_eq!(
            c_strtol_prefix("-9999999999999999999999999"),
            (i64::MIN, 26)
        );
        assert_eq!(c_strtol_full("42"), Some(42));
        assert_eq!(c_strtol_full(" 42 "), None);
        assert_eq!(c_strtol_full(""), Some(0));
        assert_eq!(c_strtol_full("   "), None);
        assert_eq!(c_strtol_full("12x"), None);
        assert_eq!(c_strtol_full("-0"), Some(0));
        assert_eq!(c_atoi("  -5x"), -5);
        assert_eq!(c_atoi("no digits"), 0);
        assert_eq!(c_atoi("4294967296"), 0);
        assert_eq!(c_atoi("4294967295"), -1);
    }

    #[test]
    fn c_strtoul_matches_c_rules() {
        assert_eq!(c_strtoul("123"), 123);
        assert_eq!(c_strtoul("  42abc"), 42);
        assert_eq!(c_strtoul("-1"), u64::MAX);
        assert_eq!(c_strtoul("-2"), u64::MAX - 1);
        assert_eq!(c_strtoul("+5"), 5);
        assert_eq!(c_strtoul("abc"), 0);
        assert_eq!(c_strtoul("99999999999999999999999999"), u64::MAX);
        assert_eq!(c_strtoul("-99999999999999999999999999"), u64::MAX);
    }

    #[test]
    fn file_helpers_round_trip_and_cap() {
        let dir = TempDir::new("files");
        let p = format!("{}/x.txt", dir.path());
        assert!(!exists(&p));
        write_file(&p, b"hello world").unwrap();
        assert!(exists(&p));
        assert_eq!(read_file_capped(&p, 100).unwrap(), b"hello world");
        assert_eq!(read_file_capped(&p, 6).unwrap(), b"hello");
        assert_eq!(read_file_capped(&p, 1).unwrap(), b"");
        write_file(&p, b"").unwrap();
        assert_eq!(read_file_capped(&p, 100).unwrap(), b"");
        assert!(read_file_capped("/definitely/not/here", 10).is_none());
    }

    #[test]
    fn mkdir_p_clear_dir_and_rm_rf() {
        let dir = TempDir::new("dirs");
        let root = dir.path();
        let deep = format!("{root}/a/b/c");
        mkdir_p(&deep, 0o755).unwrap();
        write_file(&format!("{deep}/f1"), b"1").unwrap();
        write_file(&format!("{deep}/.hidden"), b"h").unwrap();
        write_file(&format!("{deep}/f2"), b"2").unwrap();
        clear_dir(&deep);
        assert!(!exists(&format!("{deep}/f1")));
        assert!(!exists(&format!("{deep}/f2")));
        assert!(exists(&format!("{deep}/.hidden")));
        mkdir_p(&format!("{deep}/sub"), 0o755).unwrap();
        write_file(&format!("{deep}/sub/x"), b"x").unwrap();
        rm_rf(&format!("{root}/a"));
        assert!(!exists(&format!("{root}/a")));
        // Missing path is ignored.
        rm_rf(&format!("{root}/nope"));
        // Existing regular file counts as success for mkdir_p (EEXIST quirk).
        assert!(mkdir_p(&format!("{root}/a"), 0o700).is_ok());
    }

    #[test]
    fn override_path_selection() {
        let dir = TempDir::new("ov");
        let mut paths = MvPaths::for_test(&dir.path());
        paths.stub_dir = format!("{}/stub", dir.path());
        paths.data_dir = format!("{}/data", dir.path());
        fs::create_dir_all(paths.override_dir()).unwrap();
        fs::create_dir_all(&paths.data_dir).unwrap();
        let normal = paths.settings_file();
        write_file(&normal, b"normal").unwrap();
        assert_eq!(
            ov_path(&paths, "settings.base64", &normal),
            normal,
            "no override file yet"
        );
        let ov = paths.override_file("settings.base64");
        write_file(&ov, b"ov").unwrap();
        assert_eq!(ov_path(&paths, "settings.base64", &normal), ov);
        assert!(!ov_active(&paths));
        write_file(&paths.override_config_file(), b"{}").unwrap();
        assert!(ov_active(&paths));
        write_file(&paths.override_config_file(), b"").unwrap();
        assert!(!ov_active(&paths));
    }

    #[test]
    fn utc_breakdown_matches_known_dates() {
        let t = utc_from_unix(0);
        assert_eq!(
            (t.year, t.mon, t.day, t.hour, t.min, t.sec),
            (1970, 1, 1, 0, 0, 0)
        );
        let t = utc_from_unix(1_700_000_000);
        assert_eq!(
            (t.year, t.mon, t.day, t.hour, t.min, t.sec),
            (2023, 11, 14, 22, 13, 20)
        );
        let t = utc_from_unix(951_782_400);
        assert_eq!((t.year, t.mon, t.day), (2000, 2, 29));
        let t = utc_from_unix(-1);
        assert_eq!(
            (t.year, t.mon, t.day, t.hour, t.min, t.sec),
            (1969, 12, 31, 23, 59, 59)
        );
    }

    #[test]
    fn until_nul_stops_at_first_zero() {
        assert_eq!(until_nul(b"abc\0def"), b"abc");
        assert_eq!(until_nul(b"abc"), b"abc");
    }

    #[test]
    fn local_time_has_sane_ranges() {
        let t = local_time(1_700_000_000);
        assert!(t.year >= 2023);
        assert!((1..=12).contains(&t.mon));
        assert!((1..=31).contains(&t.day));
        assert!(t.hour < 24 && t.min < 60 && t.sec < 60);
    }
}
