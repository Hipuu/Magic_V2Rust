//! # mv2r-busybox
//!
//! Rust multicall utility binary replacing the BusyBox build the original
//! module bundles as `libbusybox.so`. The original ships topjohnwu's
//! `ndk-busybox`, lets `NonRootEnv.installBusybox` symlink every name printed
//! by `busybox --list` into the module `bin/` dir, and appends that dir to
//! `PATH` for WebUI shell commands (`KsuBridge.buildScript`).
//!
//! Applet selection works like BusyBox:
//! * invoked through a symlink named after an applet (`cat`, `ls`, ...):
//!   the basename of `argv[0]` selects the applet and `argv[1..]` are its args;
//! * invoked as `busybox <applet> [args...]` (or `libbusybox.so ...`);
//! * `busybox --list` prints every applet name (native + delegated).
//!
//! Applets are either implemented natively in Rust ([`NATIVE_APPLETS`]) or
//! delegated to the platform's `/system/bin/toybox <applet>` ([`DELEGATED_APPLETS`],
//! and the fallback for unknown names). `sh`/`ash` is intentionally not
//! implemented: the shell always remains the platform shell (the WebUI runs
//! commands through the root manager's shell).

mod fs_apps;
mod hash;
mod misc_apps;
mod text_apps;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub use hash::{md5_hex, sha256_hex};

/// Native Rust applets, in the order shown by `--list`.
pub const NATIVE_APPLETS: &[&str] = &[
    // files & directories
    "cat",
    "ls",
    "rm",
    "rmdir",
    "mkdir",
    "cp",
    "mv",
    "touch",
    "chmod",
    "chown",
    "ln",
    "readlink",
    "realpath",
    "basename",
    "dirname",
    "pwd",
    "stat",
    "find",
    "cmp",
    "mktemp",
    "nproc",
    // text processing
    "echo",
    "printf",
    "grep",
    "egrep",
    "fgrep",
    "sed",
    "awk",
    "tr",
    "cut",
    "sort",
    "uniq",
    "head",
    "tail",
    "wc",
    "seq",
    "expr",
    "tee",
    // binary / data
    "base64",
    "od",
    "hexdump",
    "dd",
    "sha256sum",
    "md5sum",
    // system
    "sleep",
    "date",
    "uname",
    "id",
    "whoami",
    "env",
    "true",
    "false",
    "test",
    "[",
    "which",
    "xargs",
    "ps",
    "kill",
    "pidof",
    "pgrep",
    "pkill",
    "timeout",
    "df",
    "du",
];

/// Applets forwarded to the platform toybox (`/system/bin/toybox <applet>`).
pub const DELEGATED_APPLETS: &[&str] = &[
    "chcon",
    "restorecon",
    "getprop",
    "setprop",
    "tar",
    "unzip",
    "gzip",
    "gunzip",
    "zcat",
];

/// Every name `busybox --list` prints (native applets first, then delegated).
pub fn applet_names() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for name in NATIVE_APPLETS.iter().chain(DELEGATED_APPLETS.iter()) {
        if !out.contains(name) {
            out.push(name);
        }
    }
    out
}

/// Last path component (accepts `/` and `\`).
pub fn basename_any(path: &str) -> &str {
    match path.rfind(['/', '\\']) {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// Captured standard streams and environment of one applet run.
pub struct Ctx {
    pub cwd: PathBuf,
    pub out: Vec<u8>,
    pub err: Vec<u8>,
    stdin: StdinSource,
    stdin_cache: Option<Vec<u8>>,
    env: Option<BTreeMap<String, String>>,
    /// Real process: `flush` writes to stdout/stderr; external spawns inherit stdio.
    real: bool,
}

enum StdinSource {
    Stream,
    Bytes(Vec<u8>),
    Empty,
}

impl Ctx {
    /// Context backed by the real process (cwd, environment, stdin/stdout/stderr).
    pub fn real() -> Self {
        let env: BTreeMap<String, String> = std::env::vars().collect();
        Ctx {
            cwd: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            out: Vec::new(),
            err: Vec::new(),
            stdin: StdinSource::Stream,
            stdin_cache: None,
            env: Some(env),
            real: true,
        }
    }

    /// Host-test context with a private working directory and no stdin.
    pub fn for_test(cwd: impl Into<PathBuf>) -> Self {
        Ctx {
            cwd: cwd.into(),
            out: Vec::new(),
            err: Vec::new(),
            stdin: StdinSource::Empty,
            stdin_cache: None,
            env: Some(std::env::vars().collect()),
            real: false,
        }
    }

    /// Test context with the given stdin bytes.
    pub fn with_stdin(mut self, bytes: &[u8]) -> Self {
        self.stdin = StdinSource::Bytes(bytes.to_vec());
        self.stdin_cache = None;
        self
    }

    /// Overrides an environment variable for this context.
    pub fn set_env(&mut self, key: &str, value: &str) {
        let env = self.env.get_or_insert_with(BTreeMap::new);
        env.insert(key.to_string(), value.to_string());
    }

    /// Removes an environment variable from this context.
    pub fn unset_env(&mut self, key: &str) {
        if let Some(env) = self.env.as_mut() {
            env.remove(key);
        }
    }

    /// Environment lookup (context map, never the process-global environment).
    pub fn env_get(&self, key: &str) -> Option<String> {
        self.env.as_ref()?.get(key).cloned()
    }

    /// All environment variables (sorted by key).
    pub fn env_vars(&self) -> Vec<(String, String)> {
        match &self.env {
            Some(map) => map.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            None => Vec::new(),
        }
    }

    /// Resolves a path argument against the context working directory.
    pub fn path(&self, arg: &str) -> PathBuf {
        let p = Path::new(arg);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.cwd.join(p)
        }
    }

    /// Reads stdin on first use and caches it.
    pub fn stdin_bytes(&mut self) -> std::io::Result<Vec<u8>> {
        if let Some(cache) = &self.stdin_cache {
            return Ok(cache.clone());
        }
        let data = match &self.stdin {
            StdinSource::Empty => Vec::new(),
            StdinSource::Bytes(b) => b.clone(),
            StdinSource::Stream => {
                let mut buf = Vec::new();
                std::io::stdin().read_to_end(&mut buf)?;
                buf
            }
        };
        self.stdin_cache = Some(data.clone());
        Ok(data)
    }

    pub fn out_bytes(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
    }

    pub fn out_str(&mut self, s: &str) {
        self.out.extend_from_slice(s.as_bytes());
    }

    pub fn err_str(&mut self, s: &str) {
        self.err.extend_from_slice(s.as_bytes());
    }

    pub fn err_line(&mut self, applet: &str, msg: &str) {
        self.err_str(applet);
        self.err_str(": ");
        self.err_str(msg);
        self.err_str("\n");
    }

    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.out).into_owned()
    }

    pub fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.err).into_owned()
    }

    /// Writes buffered output to the real process streams and clears it.
    /// No-op for test contexts (buffers stay inspectable).
    pub fn flush(&mut self) {
        if !self.real {
            return;
        }
        if !self.out.is_empty() {
            let mut stdout = std::io::stdout();
            let _ = stdout.write_all(&self.out);
            let _ = stdout.flush();
            self.out.clear();
        }
        if !self.err.is_empty() {
            let mut stderr = std::io::stderr();
            let _ = stderr.write_all(&self.err);
            let _ = stderr.flush();
            self.err.clear();
        }
    }
}

/// Human-readable OS error text without Rust's `(os error N)` suffix.
pub fn err_text(err: &std::io::Error) -> String {
    match err.kind() {
        std::io::ErrorKind::NotFound => "No such file or directory".to_string(),
        std::io::ErrorKind::PermissionDenied => "Permission denied".to_string(),
        std::io::ErrorKind::AlreadyExists => "File exists".to_string(),
        std::io::ErrorKind::IsADirectory => "Is a directory".to_string(),
        std::io::ErrorKind::NotADirectory => "Not a directory".to_string(),
        std::io::ErrorKind::DirectoryNotEmpty => "Directory not empty".to_string(),
        _ => err.to_string(),
    }
}

/// Dispatches one invocation. `argv` includes `argv[0]`.
pub fn dispatch(argv: &[String], ctx: &mut Ctx) -> i32 {
    let argv0 = argv
        .first()
        .map(String::as_str)
        .unwrap_or("busybox")
        .to_string();
    let base_raw = basename_any(&argv0);
    let base = base_raw
        .strip_suffix(".exe")
        .unwrap_or(base_raw)
        .to_string();
    let (applet, args): (String, &[String]) =
        if base == "busybox" || base == "mv2r-busybox" || base == "libbusybox.so" {
            match argv.get(1) {
                None => {
                    print_usage(&argv0, ctx);
                    return 1;
                }
                Some(first) => match first.as_str() {
                    "--list" => {
                        for name in applet_names() {
                            ctx.out_str(name);
                            ctx.out_str("\n");
                        }
                        return 0;
                    }
                    "--help" | "-h" | "help" => {
                        print_usage(&argv0, ctx);
                        return 0;
                    }
                    "--version" => {
                        ctx.out_str(concat!("mv2r-busybox ", env!("CARGO_PKG_VERSION"), "\n"));
                        return 0;
                    }
                    _ => (first.clone(), &argv[2..]),
                },
            }
        } else {
            (base, &argv[1..])
        };
    run_named(&applet, args, ctx)
}

fn print_usage(argv0: &str, ctx: &mut Ctx) {
    let prog = basename_any(argv0);
    ctx.err_str(&format!(
        "BusyBox-compatible multicall utility (Magic V2Rust)\n\
         usage: {prog} <applet> [args...]\n\
         \x20      {prog} --list | --help | --version\n\
         \x20 or invoke through an applet symlink (cat, ls, grep, ...)\n"
    ));
}

/// Runs a single applet by name. Unknown or delegated names fall through to
/// the platform toybox.
pub fn run_named(applet: &str, args: &[String], ctx: &mut Ctx) -> i32 {
    if applet == "awk" {
        match text_apps::awk_run(args, ctx) {
            Ok(code) => return code,
            Err(text_apps::AwkError::Unsupported(reason)) => {
                if let Some(code) = delegate_toybox("awk", args, ctx) {
                    return code;
                }
                ctx.err_line(
                    "awk",
                    &format!("{reason} (no native support and /system/bin/toybox is unavailable)"),
                );
                return 2;
            }
            Err(text_apps::AwkError::Failed(msg)) => {
                ctx.err_line("awk", &msg);
                return 2;
            }
        }
    }
    match applet {
        // fs_apps
        "cat" => fs_apps::cat(args, ctx),
        "ls" => fs_apps::ls(args, ctx),
        "rm" => fs_apps::rm(args, ctx),
        "rmdir" => fs_apps::rmdir(args, ctx),
        "mkdir" => fs_apps::mkdir(args, ctx),
        "cp" => fs_apps::cp(args, ctx),
        "mv" => fs_apps::mv(args, ctx),
        "touch" => fs_apps::touch(args, ctx),
        "chmod" => fs_apps::chmod(args, ctx),
        "chown" => fs_apps::chown(args, ctx),
        "ln" => fs_apps::ln(args, ctx),
        "readlink" => fs_apps::readlink(args, ctx),
        "realpath" => fs_apps::realpath(args, ctx),
        "basename" => fs_apps::basename(args, ctx),
        "dirname" => fs_apps::dirname(args, ctx),
        "pwd" => fs_apps::pwd(args, ctx),
        "stat" => fs_apps::stat(args, ctx),
        "find" => fs_apps::find(args, ctx),
        "cmp" => fs_apps::cmp(args, ctx),
        "mktemp" => fs_apps::mktemp(args, ctx),
        "nproc" => fs_apps::nproc(args, ctx),
        "base64" => fs_apps::base64(args, ctx),
        "od" => fs_apps::od(args, ctx),
        "hexdump" => fs_apps::hexdump(args, ctx),
        "dd" => fs_apps::dd(args, ctx),
        "sha256sum" => fs_apps::checksum(args, ctx, true),
        "md5sum" => fs_apps::checksum(args, ctx, false),
        "head" => fs_apps::head(args, ctx),
        "tail" => fs_apps::tail(args, ctx),
        "wc" => fs_apps::wc(args, ctx),
        "tee" => fs_apps::tee(args, ctx),
        "du" => fs_apps::du(args, ctx),
        "df" => fs_apps::df(args, ctx),
        // text_apps
        "echo" => text_apps::echo(args, ctx),
        "printf" => text_apps::printf(args, ctx),
        "grep" | "egrep" | "fgrep" => text_apps::grep(applet, args, ctx),
        "sed" => text_apps::sed(args, ctx),
        "tr" => text_apps::tr(args, ctx),
        "cut" => text_apps::cut(args, ctx),
        "sort" => text_apps::sort(args, ctx),
        "uniq" => text_apps::uniq(args, ctx),
        "seq" => text_apps::seq(args, ctx),
        "expr" => text_apps::expr(args, ctx),
        // misc_apps
        "sleep" => misc_apps::sleep(args, ctx),
        "date" => misc_apps::date(args, ctx),
        "uname" => misc_apps::uname(args, ctx),
        "id" => misc_apps::id(args, ctx),
        "whoami" => misc_apps::whoami(args, ctx),
        "env" => misc_apps::env(args, ctx),
        "true" => 0,
        "false" => 1,
        "test" | "[" => misc_apps::test_cmd(applet, args, ctx),
        "which" => misc_apps::which(args, ctx),
        "xargs" => misc_apps::xargs(args, ctx),
        "ps" => misc_apps::ps(args, ctx),
        "kill" => misc_apps::kill(args, ctx),
        "pidof" => misc_apps::pidof(args, ctx),
        "pgrep" => misc_apps::pgrep(args, ctx),
        "pkill" => misc_apps::pkill(args, ctx),
        "timeout" => misc_apps::timeout(args, ctx),
        other => {
            if let Some(code) = delegate_toybox(other, args, ctx) {
                code
            } else {
                ctx.err_line(
                    other,
                    "applet not found (and no /system/bin/toybox fallback)",
                );
                127
            }
        }
    }
}

/// Executes `/system/bin/toybox <applet> args...` with inherited stdio.
/// Returns `None` when the toybox binary is not available.
fn delegate_toybox(applet: &str, args: &[String], ctx: &mut Ctx) -> Option<i32> {
    let toybox = Path::new("/system/bin/toybox");
    if !toybox.is_file() {
        return None;
    }
    ctx.flush();
    match std::process::Command::new(toybox)
        .arg(applet)
        .args(args)
        .status()
    {
        Ok(status) => Some(status.code().unwrap_or(1)),
        Err(err) => {
            ctx.err_line(applet, &format!("cannot run toybox: {}", err_text(&err)));
            Some(127)
        }
    }
}

/// Glob matcher for `find -name` (`*`, `?`, `[abc]`, `[!a-z]`, backslash escapes).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    fn matcher(pat: &[char], txt: &[char]) -> bool {
        if pat.is_empty() {
            return txt.is_empty();
        }
        match pat[0] {
            '*' => {
                let mut rest = pat;
                while rest.first() == Some(&'*') {
                    rest = &rest[1..];
                }
                for skip in 0..=txt.len() {
                    if matcher(rest, &txt[skip..]) {
                        return true;
                    }
                }
                false
            }
            '?' => !txt.is_empty() && matcher(&pat[1..], &txt[1..]),
            '\\' => {
                if pat.len() < 2 || txt.is_empty() {
                    return false;
                }
                pat[1] == txt[0] && matcher(&pat[2..], &txt[1..])
            }
            '[' => {
                let negate = pat.get(1) == Some(&'!') || pat.get(1) == Some(&'^');
                // find closing bracket
                let mut j = 1 + usize::from(negate);
                let mut close = None;
                let mut first = true;
                while j < pat.len() {
                    if pat[j] == ']' && !first {
                        close = Some(j);
                        break;
                    }
                    if pat[j] == '\\' {
                        j += 1;
                    }
                    first = false;
                    j += 1;
                }
                let Some(end) = close else {
                    return !txt.is_empty() && txt[0] == '[' && matcher(&pat[1..], &txt[1..]);
                };
                let class_chars: Vec<char> = pat[1..end].to_vec();
                let mut ranges = Vec::new();
                let mut k = usize::from(negate);
                let mut first = true;
                while k < class_chars.len() {
                    let c = class_chars[k];
                    if c == ']' && !first {
                        break;
                    }
                    first = false;
                    let (start, step) = if c == '\\' && k + 1 < class_chars.len() {
                        (class_chars[k + 1], 2)
                    } else {
                        (c, 1)
                    };
                    let k2 = k + step;
                    if k2 + 1 < class_chars.len()
                        && class_chars[k2] == '-'
                        && class_chars[k2 + 1] != ']'
                    {
                        let endc = class_chars[k2 + 1];
                        ranges.push((start, endc));
                        k = k2 + 2;
                    } else {
                        ranges.push((start, start));
                        k = k2;
                    }
                }
                if txt.is_empty() {
                    return false;
                }
                let c = txt[0];
                let mut hit = ranges.iter().any(|(a, b)| c >= *a && c <= *b);
                if negate {
                    hit = !hit;
                }
                hit && matcher(&pat[end + 1..], &txt[1..])
            }
            c => !txt.is_empty() && c == txt[0] && matcher(&pat[1..], &txt[1..]),
        }
    }

    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    matcher(&pat, &txt)
}

/// Parses a simple duration (`2`, `0.5`, `30s`, `5m`, `1h`, `1d`; bare = seconds).
pub fn parse_duration(s: &str) -> Result<f64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty duration".to_string());
    }
    let (num, mult) = match s.chars().last() {
        Some('s') | Some('S') => (&s[..s.len() - 1], 1.0),
        Some('m') | Some('M') => (&s[..s.len() - 1], 60.0),
        Some('h') | Some('H') => (&s[..s.len() - 1], 3600.0),
        Some('d') | Some('D') => (&s[..s.len() - 1], 86400.0),
        _ => (s, 1.0),
    };
    let value: f64 = num.parse().map_err(|_| format!("invalid duration '{s}'"))?;
    if !value.is_finite() || value < 0.0 {
        return Err(format!("invalid duration '{s}'"));
    }
    Ok(value * mult)
}

/// Formats bytes with binary units (`1.5K`, `2.0M`), BusyBox `-h` style.
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "K", "M", "G", "T", "P"];
    if bytes < 1024 {
        return format!("{bytes}");
    }
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < UNITS.len() {
        v /= 1024.0;
        u += 1;
    }
    if v >= 10.0 {
        format!("{v:.0}{}", UNITS[u])
    } else {
        format!("{v:.1}{}", UNITS[u])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basename_handles_both_separators() {
        assert_eq!(basename_any("/data/adb/bin/cat"), "cat");
        assert_eq!(basename_any("C:\\bin\\ls.exe"), "ls.exe");
        assert_eq!(basename_any("busybox"), "busybox");
    }

    #[test]
    fn list_is_deduplicated_and_has_required_applets() {
        let names = applet_names();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), names.len(), "duplicate applet names");
        for required in [
            "cat",
            "ls",
            "rm",
            "mkdir",
            "cp",
            "mv",
            "chmod",
            "chown",
            "ln",
            "grep",
            "sed",
            "awk",
            "cut",
            "tr",
            "sort",
            "head",
            "tail",
            "stat",
            "sha256sum",
            "base64",
            "od",
            "cmp",
            "kill",
            "which",
            "timeout",
            "sh?",
        ] {
            if required == "sh?" {
                assert!(!names.contains(&"sh"), "sh must not be advertised");
                assert!(!names.contains(&"ash"));
            } else {
                assert!(names.contains(&required), "missing applet {required}");
            }
        }
    }

    #[test]
    fn dispatch_list_and_help() {
        let mut ctx = Ctx::for_test(".");
        let argv: Vec<String> = ["busybox", "--list"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(dispatch(&argv, &mut ctx), 0);
        let out = ctx.stdout_lossy();
        assert!(out.lines().any(|l| l == "cat"));
        assert!(!out.lines().any(|l| l == "toybox"));

        let mut ctx = Ctx::for_test(".");
        let argv: Vec<String> = ["busybox"].iter().map(|s| s.to_string()).collect();
        assert_eq!(dispatch(&argv, &mut ctx), 1);
        assert!(ctx.stderr_lossy().contains("usage:"));

        let mut ctx = Ctx::for_test(".");
        let argv: Vec<String> = ["libbusybox.so", "--list"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(dispatch(&argv, &mut ctx), 0);
        assert!(ctx.stdout_lossy().contains("grep\n"));

        // Windows host runs append .exe to the binary name.
        let mut ctx = Ctx::for_test(".");
        let argv: Vec<String> = ["busybox.exe", "--list"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(dispatch(&argv, &mut ctx), 0);
        assert!(ctx.stdout_lossy().contains("cat\n"));
    }

    #[test]
    fn dispatch_by_symlink_name() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::for_test(dir.path());
        let argv: Vec<String> = ["/mod/bin/echo", "-n", "hi"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(dispatch(&argv, &mut ctx), 0);
        assert_eq!(ctx.stdout_lossy(), "hi");
    }

    #[test]
    fn unknown_applet_without_toybox_is_127() {
        let mut ctx = Ctx::for_test(".");
        let argv: Vec<String> = ["busybox", "definitely-not-an-applet"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let code = dispatch(&argv, &mut ctx);
        assert!(code == 127 || code == 1, "unexpected code {code}");
        assert!(ctx.stderr_lossy().contains("definitely-not-an-applet"));
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match("*.dat", "geoip.dat"));
        assert!(!glob_match("*.dat", "geoip.dat.new"));
        assert!(glob_match("geo?p.dat", "geoip.dat"));
        assert!(glob_match("[a-c]at", "bat"));
        assert!(!glob_match("[a-c]at", "dat"));
        assert!(glob_match("[!a-c]at", "dat"));
        assert!(glob_match("a[0-9]b", "a5b"));
        assert!(glob_match("*", ""));
        assert!(glob_match("a\\*b", "a*b"));
    }

    #[test]
    fn duration_parsing() {
        assert_eq!(parse_duration("2").unwrap(), 2.0);
        assert_eq!(parse_duration("0.5s").unwrap(), 0.5);
        assert_eq!(parse_duration("2m").unwrap(), 120.0);
        assert_eq!(parse_duration("1h").unwrap(), 3600.0);
        assert_eq!(parse_duration("1d").unwrap(), 86400.0);
        assert!(parse_duration("").is_err());
        assert!(parse_duration("-1").is_err());
        assert!(parse_duration("abc").is_err());
    }

    #[test]
    fn human_sizes() {
        assert_eq!(human_size(0), "0");
        assert_eq!(human_size(1023), "1023");
        assert_eq!(human_size(1024), "1.0K");
        assert_eq!(human_size(1536), "1.5K");
        assert_eq!(human_size(10 * 1024), "10K");
    }
}
