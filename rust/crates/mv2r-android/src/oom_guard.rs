//! Port of `OomGuard.java` (root mode only): keeps this app's process out of
//! the low-memory killer by writing `-1000` to `/proc/<pid>/oom_score_adj`,
//! so the "proxy active" notification (and the tile) survive.
//!
//! The activity manager rewrites `oom_score_adj` whenever the process changes
//! state, so the value is checked every [`PERIOD_S`] seconds and written
//! again only when it was changed back. The check reads the file directly
//! (no root shell); `su` is only used when a write is needed. After
//! [`MAX_FAILS`] consecutive failed writes the guard gives up until
//! [`OomGuard::start`] is called again (a retry after root is available).

use crate::external_nodes::java_trim;
use crate::ksu_bridge::ExecResult;

/// `OomGuard.PROTECTED`.
pub const PROTECTED: i32 = -1000;
/// `OomGuard.PERIOD_S`.
pub const PERIOD_S: u64 = 10;
/// `OomGuard.MAX_FAILS`.
pub const MAX_FAILS: i32 = 3;

/// `current()` failed with an IOException.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OomError;

/// Platform side of `OomGuard.java`.
pub trait OomHost {
    /// `RunMode.isNonRoot(ctx)`.
    fn is_non_root(&mut self) -> bool {
        false
    }
    /// `Process.myPid()`.
    fn my_pid(&mut self) -> i32 {
        0
    }
    /// First line of `/proc/<pid>/oom_score_adj` (`Ok(None)` = empty file,
    /// `Err(OomError)` = IOException). Missing files / non-numeric lines parse
    /// to [`i32::MIN`].
    fn read_oom_score_adj(&mut self, _pid: i32) -> Result<Option<String>, OomError> {
        Err(OomError)
    }
    /// `RootShell.init(app)`.
    fn root_init(&mut self) {}
    /// `RootShell.run(script, timeoutMs)`.
    fn root_run(&mut self, _script: &str, _timeout_ms: u64) -> ExecResult {
        ExecResult::default()
    }
}

/// `OomGuard.current` parsing: first line trimmed and parsed; `None`, blank
/// or non-numeric -> `i32::MIN`.
pub fn parse_oom_adj(line: Option<&str>) -> i32 {
    match line {
        None => i32::MIN,
        Some(l) => java_trim(l).parse::<i32>().unwrap_or(i32::MIN),
    }
}

/// The root command `OomGuard.tick` runs when the value is not protected:
/// `echo -1000 > /proc/<pid>/oom_score_adj` (10 s timeout).
pub fn oom_command(pid: i32) -> String {
    format!("echo {PROTECTED} > /proc/{pid}/oom_score_adj")
}

/// The fields and behaviour of `OomGuard`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OomGuard {
    running: bool,
    fails: i32,
}

impl OomGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_running(&self) -> bool {
        self.running
    }

    pub fn fails(&self) -> i32 {
        self.fails
    }

    pub fn fails_exceeded(&self) -> bool {
        self.fails >= MAX_FAILS
    }

    /// `OomGuard.start`: starts the watcher once per process; call again to
    /// retry after it gave up (no root yet). Starting is a no-op in non-root
    /// mode; calling it again in root mode resets the failure count without
    /// scheduling a second watcher.
    pub fn start(&mut self, host: &mut dyn OomHost) {
        if host.is_non_root() {
            return;
        }
        self.fails = 0;
        if self.running {
            return;
        }
        self.running = true;
    }

    fn current(host: &mut dyn OomHost, pid: i32) -> i32 {
        match host.read_oom_score_adj(pid) {
            Ok(line) => parse_oom_adj(line.as_deref()),
            Err(OomError) => i32::MIN,
        }
    }

    /// One periodic check (`OomGuard.tick`).
    pub fn tick(&mut self, host: &mut dyn OomHost) {
        if host.is_non_root() || self.fails_exceeded() {
            return;
        }
        let pid = host.my_pid();
        if Self::current(host, pid) == PROTECTED {
            self.fails = 0;
            return;
        }
        host.root_init();
        let r = host.root_run(&oom_command(pid), 10_000);
        if r.ok() && Self::current(host, pid) == PROTECTED {
            self.fails = 0;
        } else {
            self.fails += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        non_root: bool,
        pid: i32,
        reads: std::collections::VecDeque<Result<Option<String>, OomError>>,
        root_inits: usize,
        runs: Vec<(String, u64)>,
        run_ok: bool,
        pid_calls: usize,
    }

    impl OomHost for Fake {
        fn is_non_root(&mut self) -> bool {
            self.non_root
        }
        fn my_pid(&mut self) -> i32 {
            self.pid_calls += 1;
            self.pid
        }
        fn read_oom_score_adj(&mut self, _pid: i32) -> Result<Option<String>, OomError> {
            self.reads.pop_front().unwrap_or(Err(OomError))
        }
        fn root_init(&mut self) {
            self.root_inits += 1;
        }
        fn root_run(&mut self, script: &str, timeout_ms: u64) -> ExecResult {
            self.runs.push((script.to_string(), timeout_ms));
            ExecResult::new(if self.run_ok { 0 } else { 1 }, "", "")
        }
    }

    fn host_with(reads: Vec<Result<Option<String>, OomError>>) -> Fake {
        Fake {
            pid: 1234,
            reads: reads.into(),
            run_ok: true,
            ..Default::default()
        }
    }

    #[test]
    fn parse_and_command() {
        assert_eq!(parse_oom_adj(None), i32::MIN);
        assert_eq!(parse_oom_adj(Some("-1000\n")), -1000);
        assert_eq!(parse_oom_adj(Some("  -1000  ")), -1000);
        assert_eq!(parse_oom_adj(Some("0")), 0);
        assert_eq!(parse_oom_adj(Some("+5")), 5);
        assert_eq!(parse_oom_adj(Some("abc")), i32::MIN);
        assert_eq!(parse_oom_adj(Some("")), i32::MIN);
        assert_eq!(parse_oom_adj(Some("999999999999")), i32::MIN);
        assert_eq!(oom_command(1234), "echo -1000 > /proc/1234/oom_score_adj");
        assert_eq!(oom_command(-1), "echo -1000 > /proc/-1/oom_score_adj");
    }

    #[test]
    fn start_resets_fails_and_is_once_per_process() {
        let mut host = Fake {
            non_root: true,
            ..Default::default()
        };
        let mut g = OomGuard::new();
        g.start(&mut host);
        assert!(!g.is_running());
        // tick no-op in non-root mode.
        g.tick(&mut host);
        assert_eq!(host.pid_calls, 0);

        host.non_root = false;
        g.fails = 2;
        g.start(&mut host);
        assert!(g.is_running());
        assert_eq!(g.fails(), 0);
        // Second start resets fails but keeps running (no duplicate watcher).
        g.fails = 2;
        g.start(&mut host);
        assert!(g.is_running());
        assert_eq!(g.fails(), 0);
    }

    #[test]
    fn tick_already_protected_does_not_spawn_root() {
        let mut host = host_with(vec![Ok(Some("-1000\n".into()))]);
        let mut g = OomGuard::new();
        g.start(&mut host);
        g.fails = 1;
        g.tick(&mut host);
        assert_eq!(g.fails(), 0);
        assert_eq!(host.root_inits, 0);
        assert!(host.runs.is_empty());
    }

    #[test]
    fn tick_writes_when_unprotected_and_verifies() {
        let mut host = host_with(vec![
            Ok(Some("0\n".into())),
            Err(OomError),
            Ok(Some("-1000".into())),
        ]);
        let mut g = OomGuard::new();
        g.start(&mut host);
        g.tick(&mut host);
        assert_eq!(host.root_inits, 1);
        assert_eq!(
            host.runs,
            vec![("echo -1000 > /proc/1234/oom_score_adj".to_string(), 10_000)]
        );
        // 0 -> write ok, second read failed (MIN != -1000) -> one failure.
        assert_eq!(g.fails(), 1);

        // Next tick: read EOF (MIN) -> write -> read -1000 -> reset fails.
        host.reads = vec![Ok(None), Ok(Some("-1000".into()))].into();
        host.runs.clear();
        g.tick(&mut host);
        assert_eq!(g.fails(), 0);
        assert_eq!(host.runs.len(), 1);
    }

    #[test]
    fn tick_counts_failures_and_gives_up_after_three() {
        let mut host = host_with(vec![
            Ok(Some("0".into())),
            Ok(Some("0".into())),
            Ok(Some("0".into())),
            Ok(Some("0".into())),
            Ok(Some("0".into())),
            Ok(Some("0".into())),
            Ok(Some("0".into())),
            Ok(Some("0".into())),
        ]);
        let mut g = OomGuard::new();
        g.start(&mut host);
        g.tick(&mut host);
        assert_eq!(g.fails(), 1);
        g.tick(&mut host);
        assert_eq!(g.fails(), 2);
        assert!(!g.fails_exceeded());
        g.tick(&mut host);
        assert_eq!(g.fails(), 3);
        assert!(g.fails_exceeded());
        assert_eq!(host.runs.len(), 3);

        // Giving up: no more reads, root_init calls or commands.
        let reads_before = host.reads.len();
        g.tick(&mut host);
        assert_eq!(host.runs.len(), 3);
        assert_eq!(host.reads.len(), reads_before);
        assert_eq!(host.root_inits, 3);

        // start() retries: fails reset, next tick runs again.
        g.start(&mut host);
        assert_eq!(g.fails(), 0);
        g.tick(&mut host);
        assert_eq!(g.fails(), 1);
        assert_eq!(host.runs.len(), 4);
        assert_eq!(host.root_inits, 4);
    }

    #[test]
    fn tick_failed_command_counts_even_if_file_reads_protected() {
        let mut host = host_with(vec![Ok(Some("5".into())), Ok(Some("-1000".into()))]);
        host.run_ok = false;
        let mut g = OomGuard::new();
        g.tick(&mut host);
        assert_eq!(g.fails(), 1);
        // r.ok() is required even if the read afterwards looks protected.
        assert_eq!(host.runs.len(), 1);
    }
}
