//! Liveness tracking of child processes, ported from
//! `native/jni/service/proc_track.c`.
//!
//! Every tracked child gets a reaper that `waitpid()`s it, so a child that
//! dies (killed by us, by the OOM killer or by a crash) never stays a zombie
//! and its state is exact:
//!
//! * `running` - tracked and not yet reaped;
//! * `crashed` - tracked, reaped, but never untracked;
//! * `stopped` - untracked (a deliberate stop).
//!
//! Host tests inject [`FakeReaper`] and [`FakeProbe`]; on device
//! [`RealReaper`] uses `waitpid` and [`RealProbe`] uses `kill(pid, 0)`.

use std::sync::{Arc, Mutex};

use crate::service::util;

/// Maximum number of tracked slots (`MAXTRACK`).
pub const MAXTRACK: usize = 8;
/// Slot/argument name length including the NUL terminator in C (`char[32]`).
pub const NAME_CAP: usize = 32;

/// Callback invoked once the reaped child exits (`proc_exit_cb`).
pub type ProcExitCb = Box<dyn FnOnce(i32, i32) + Send>;

/// Spawns a reaper for a child process.
pub trait Reaper: Send + Sync {
    /// Starts reaping `pid`; when it exits, calls
    /// `on_exit(pid, raw_wait_status)` (`status = -1` when waitpid failed,
    /// e.g. ECHILD).  Returns `false` when the reaper cannot be started.
    fn spawn(&self, pid: i32, name: String, on_exit: ProcExitCb) -> bool;
}

/// Process liveness probe used for untracked pids.
pub trait ProcessProbe: Send + Sync {
    /// True when `kill(pid, 0) < 0 && errno == ESRCH`.
    fn is_gone(&self, pid: i32) -> bool;
    fn sleep_ms(&self, ms: u64);
}

/// Truncates a name like `snprintf(dst, 32, "%s", name)` (byte prefix).
pub fn truncate_name(name: &str) -> String {
    let bytes = name.as_bytes();
    if bytes.len() < NAME_CAP {
        return name.to_string();
    }
    String::from_utf8_lossy(&bytes[..NAME_CAP - 1]).into_owned()
}

#[derive(Clone, Debug, Default)]
struct Slot {
    used: bool,
    exited: bool,
    name: String,
    pid: i32,
}

#[derive(Default)]
struct State {
    slots: Vec<Slot>,
}

impl State {
    fn find_name(&mut self, name: &str) -> Option<&mut Slot> {
        self.slots.iter_mut().find(|s| s.used && s.name == name)
    }

    fn find_pid(&mut self, pid: i32) -> Option<&mut Slot> {
        self.slots.iter_mut().find(|s| s.used && s.pid == pid)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod real {
    use super::*;

    /// Real reaper backed by a detached `waitpid()` thread.
    pub struct RealReaper;

    impl Reaper for RealReaper {
        fn spawn(&self, pid: i32, _name: String, on_exit: ProcExitCb) -> bool {
            let builder = std::thread::Builder::new().name(format!("reap-{pid}"));
            let handle = builder.spawn(move || {
                let mut status: libc::c_int = 0;
                let r = loop {
                    // SAFETY: status is a valid writable int for waitpid.
                    let r = unsafe { libc::waitpid(pid, &mut status, 0) };
                    if r < 0
                        && std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
                            == libc::EINTR
                    {
                        continue;
                    }
                    break r;
                };
                let st = if r < 0 { -1 } else { status };
                on_exit(pid, st);
            });
            handle.is_ok()
        }
    }

    /// Real process probe using `kill(pid, 0)`.
    pub struct RealProbe;

    impl ProcessProbe for RealProbe {
        fn is_gone(&self, pid: i32) -> bool {
            // SAFETY: kill(pid, 0) only checks existence, no signal delivered.
            let r = unsafe { libc::kill(pid, 0) };
            r < 0 && std::io::Error::last_os_error().raw_os_error().unwrap_or(0) == libc::ESRCH
        }

        fn sleep_ms(&self, ms: u64) {
            util::sleep_ms(ms);
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod real {
    use super::*;

    /// Non-Unix hosts cannot reap arbitrary pids; tracking fails cleanly.
    pub struct RealReaper;

    impl Reaper for RealReaper {
        fn spawn(&self, _pid: i32, _name: String, _on_exit: ProcExitCb) -> bool {
            false
        }
    }

    /// Non-Unix probe: cannot signal-check pids, report as not gone.
    pub struct RealProbe;

    impl ProcessProbe for RealProbe {
        fn is_gone(&self, _pid: i32) -> bool {
            false
        }

        fn sleep_ms(&self, ms: u64) {
            util::sleep_ms(ms);
        }
    }
}

pub use real::{RealProbe, RealReaper};

/// Tracker state shared by the reaper callbacks (`g_slot` + `g_pt`).
pub struct ProcTracker {
    state: Arc<Mutex<State>>,
    reaper: Arc<dyn Reaper>,
    probe: Arc<dyn ProcessProbe>,
}

impl ProcTracker {
    /// Creates a tracker with injected reaper and process probe.
    pub fn new(reaper: Arc<dyn Reaper>, probe: Arc<dyn ProcessProbe>) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                slots: (0..MAXTRACK).map(|_| Slot::default()).collect(),
            })),
            reaper,
            probe,
        }
    }

    /// Default tracker using `waitpid` reapers and `kill(pid, 0)` probes.
    pub fn with_real() -> Self {
        Self::new(Arc::new(RealReaper), Arc::new(RealProbe))
    }

    /// `proc_track_pid`: remembers `pid` under `name` and starts reaping it.
    /// Re-tracking a name replaces the previous slot.  Returns 0 or -1.
    pub fn track_pid(&self, pid: i32, name: &str, cb: Option<ProcExitCb>) -> i32 {
        if pid <= 1 {
            return -1;
        }
        let stored_name = truncate_name(name);
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let idx = state
                .slots
                .iter()
                .position(|s| s.used && s.name == name)
                .or_else(|| state.slots.iter().position(|s| !s.used));
            let Some(idx) = idx else {
                return -1;
            };
            state.slots[idx] = Slot {
                used: true,
                exited: false,
                name: stored_name.clone(),
                pid,
            };
        }
        let state2 = self.state.clone();
        let name2 = stored_name.clone();
        let on_exit: ProcExitCb = Box::new(move |pid, status| {
            {
                let mut st = state2.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(slot) = st.find_pid(pid) {
                    if slot.name == name2 {
                        slot.exited = true;
                    }
                }
            }
            if let Some(cb) = cb {
                cb(pid, status);
            }
        });
        if !self.reaper.spawn(pid, stored_name, on_exit) {
            // No reaper: the child cannot be waited for, so do not pretend.
            self.untrack(name);
            return -1;
        }
        0
    }

    /// `proc_untrack`: forget `name` (a deliberate stop).
    pub fn untrack(&self, name: &str) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = state.find_name(name) {
            *slot = Slot::default();
        }
    }

    /// `proc_running`: tracked and not yet reaped.
    pub fn running(&self, name: &str) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.find_name(name).map(|s| !s.exited).unwrap_or(false)
    }

    /// `proc_crashed`: tracked, reaped, but never untracked.
    pub fn crashed(&self, name: &str) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.find_name(name).map(|s| s.exited).unwrap_or(false)
    }

    /// `proc_pid`: tracked pid, 0 when not tracked.
    pub fn pid(&self, name: &str) -> i32 {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.find_name(name).map(|s| s.pid).unwrap_or(0)
    }

    /// `proc_wait_gone`: true once `pid` no longer exists (or the tracked
    /// child was reaped).  Polls every 10 ms up to `ms`.
    pub fn wait_gone(&self, pid: i32, ms: u64) -> bool {
        if pid <= 1 {
            return true;
        }
        let mut t: u64 = 0;
        loop {
            let (tracked, gone) = {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                match state.find_pid(pid) {
                    Some(s) => (true, s.exited),
                    None => (false, false),
                }
            };
            if if tracked {
                gone
            } else {
                self.probe.is_gone(pid)
            } {
                return true;
            }
            if t >= ms {
                return false;
            }
            self.probe.sleep_ms(10);
            t += 10;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct FakeReaper {
        pending: Mutex<HashMap<i32, Vec<ProcExitCb>>>,
        fail: Mutex<bool>,
        spawned: AtomicUsize,
    }

    impl FakeReaper {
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
            if *self.fail.lock().unwrap() {
                return false;
            }
            self.spawned.fetch_add(1, Ordering::SeqCst);
            self.pending
                .lock()
                .unwrap()
                .entry(pid)
                .or_default()
                .push(on_exit);
            true
        }
    }

    #[derive(Default)]
    struct FakeProbe {
        gone: Mutex<HashSet<i32>>,
        slept: Mutex<Vec<u64>>,
        gone_after: Mutex<HashMap<i32, usize>>,
        checks: AtomicUsize,
    }

    impl FakeProbe {
        fn set_gone(&self, pid: i32) {
            self.gone.lock().unwrap().insert(pid);
        }
    }

    impl ProcessProbe for FakeProbe {
        fn is_gone(&self, pid: i32) -> bool {
            let n = self.checks.fetch_add(1, Ordering::SeqCst);
            let after = self.gone_after.lock().unwrap();
            if let Some(&k) = after.get(&pid) {
                if n + 1 >= k {
                    return true;
                }
            }
            self.gone.lock().unwrap().contains(&pid)
        }

        fn sleep_ms(&self, ms: u64) {
            self.slept.lock().unwrap().push(ms);
        }
    }

    fn setup() -> (Arc<FakeReaper>, Arc<FakeProbe>, ProcTracker) {
        let reaper = Arc::new(FakeReaper::default());
        let probe = Arc::new(FakeProbe::default());
        let tracker = ProcTracker::new(reaper.clone(), probe.clone());
        (reaper, probe, tracker)
    }

    #[test]
    fn track_running_then_crash_and_callback() {
        let (reaper, _probe, tracker) = setup();
        let called = Arc::new(Mutex::new(Vec::new()));
        let called2 = called.clone();
        assert_eq!(
            tracker.track_pid(
                123,
                "xray",
                Some(Box::new(move |pid, st| {
                    called2.lock().unwrap().push((pid, st));
                }))
            ),
            0
        );
        assert!(tracker.running("xray"));
        assert!(!tracker.crashed("xray"));
        assert_eq!(tracker.pid("xray"), 123);
        assert_eq!(called.lock().unwrap().len(), 0);
        reaper.exit(123, 9 << 8);
        assert!(!tracker.running("xray"));
        assert!(tracker.crashed("xray"));
        assert_eq!(tracker.pid("xray"), 123);
        assert_eq!(*called.lock().unwrap(), vec![(123, 9 << 8)]);
        // Reaping again does nothing.
        reaper.exit(123, 0);
        assert_eq!(called.lock().unwrap().len(), 1);
    }

    #[test]
    fn untrack_clears_slot_and_never_reports_crash() {
        let (reaper, _probe, tracker) = setup();
        tracker.track_pid(200, "xray", None);
        assert!(tracker.running("xray"));
        tracker.untrack("xray");
        assert!(!tracker.running("xray"));
        assert!(!tracker.crashed("xray"));
        assert_eq!(tracker.pid("xray"), 0);
        // A late reaper callback for an untracked entry no longer matches.
        reaper.exit(200, 0);
        assert!(!tracker.crashed("xray"));
    }

    #[test]
    fn retracking_name_replaces_slot_and_old_exit_is_ignored() {
        let (reaper, _probe, tracker) = setup();
        tracker.track_pid(300, "xray", None);
        tracker.track_pid(301, "xray", None);
        assert!(tracker.running("xray"));
        assert_eq!(tracker.pid("xray"), 301);
        // Old pid 300 reaper cannot find its slot anymore.
        reaper.exit(300, 1);
        assert!(tracker.running("xray"));
        assert!(!tracker.crashed("xray"));
        // New pid exits while still tracked.
        reaper.exit(301, 1);
        assert!(tracker.crashed("xray"));
    }

    #[test]
    fn invalid_pids_and_untracked_queries() {
        let (_reaper, _probe, tracker) = setup();
        assert_eq!(tracker.track_pid(0, "x", None), -1);
        assert_eq!(tracker.track_pid(1, "x", None), -1);
        assert_eq!(tracker.track_pid(-5, "x", None), -1);
        assert!(!tracker.running("nope"));
        assert!(!tracker.crashed("nope"));
        assert_eq!(tracker.pid("nope"), 0);
        tracker.untrack("nope");
    }

    #[test]
    fn max_slots_and_name_reuse() {
        let (_reaper, _probe, tracker) = setup();
        for i in 0..MAXTRACK {
            assert_eq!(
                tracker.track_pid(1000 + i as i32, &format!("p{i}"), None),
                0
            );
        }
        assert_eq!(tracker.track_pid(2000, "overflow", None), -1);
        // Replacing an existing name works even when all slots are used.
        assert_eq!(tracker.track_pid(2001, "p3", None), 0);
        assert_eq!(tracker.pid("p3"), 2001);
        tracker.untrack("p3");
        assert_eq!(tracker.track_pid(2002, "new", None), 0);
    }

    #[test]
    fn reaper_spawn_failure_untracks() {
        let reaper = Arc::new(FakeReaper::default());
        *reaper.fail.lock().unwrap() = true;
        let probe = Arc::new(FakeProbe::default());
        let tracker = ProcTracker::new(reaper, probe);
        assert_eq!(tracker.track_pid(555, "xray", None), -1);
        assert!(!tracker.running("xray"));
        assert!(!tracker.crashed("xray"));
        assert_eq!(tracker.pid("xray"), 0);
    }

    #[test]
    fn long_names_truncate_like_c_snprintf() {
        let reaper = Arc::new(FakeReaper::default());
        let probe = Arc::new(FakeProbe::default());
        let tracker = ProcTracker::new(reaper, probe);
        let long = "n".repeat(40);
        // Slot stored truncated; find_name(full) does not match (C strcmp quirk).
        assert_eq!(tracker.track_pid(777, &long, None), 0);
        assert!(!tracker.running(&long));
        // The truncated name matches the stored slot via find_name on exact
        // stored value only when it is used as a lookup key.
        let truncated = truncate_name(&long);
        assert_eq!(truncated.len(), 31);
        assert_eq!(tracker.pid(&truncated), 777);
        assert!(tracker.running(&truncated));
    }

    #[test]
    fn wait_gone_tracked_waits_for_reaper() {
        let (reaper, probe, tracker) = setup();
        tracker.track_pid(400, "xray", None);
        assert!(!tracker.wait_gone(400, 30));
        assert!(!probe.slept.lock().unwrap().is_empty());
        assert_eq!(*probe.slept.lock().unwrap(), vec![10, 10, 10]);
        reaper.exit(400, 0);
        assert!(tracker.wait_gone(400, 0));
    }

    #[test]
    fn wait_gone_untracked_uses_kill_probe() {
        let (_reaper, probe, tracker) = setup();
        assert!(tracker.wait_gone(1, 100));
        assert!(tracker.wait_gone(0, 100));
        // Alive forever until ms expires.
        assert!(!tracker.wait_gone(999, 25));
        // Marked gone -> returns true immediately.
        probe.set_gone(999);
        assert!(tracker.wait_gone(999, 25));
        // Becomes gone after N checks.
        probe.gone_after.lock().unwrap().insert(888, 3);
        assert!(tracker.wait_gone(888, 100));
    }

    #[test]
    fn wait_gone_for_unknown_pid_reports_gone_when_esrch() {
        let reaper = Arc::new(FakeReaper::default());
        let probe = Arc::new(FakeProbe::default());
        probe.set_gone(4321);
        let tracker = ProcTracker::new(reaper, probe);
        assert!(tracker.wait_gone(4321, 0));
    }

    #[test]
    fn real_reaper_on_host_reaps_no_child_fails_cleanly() {
        // With a real tracker and a pid that is not our child, waitpid fails
        // with ECHILD and the reaper invokes the callback with status -1.
        let tracker = ProcTracker::with_real();
        let (tx, rx) = std::sync::mpsc::channel();
        // Use a high pid unlikely to exist; waitpid returns ECHILD immediately.
        let pid = 2_000_000_000;
        if tracker.track_pid(
            pid,
            "fake",
            Some(Box::new(move |p, st| {
                let _ = tx.send((p, st));
            })),
        ) == 0
        {
            let (p, st) = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
            assert_eq!(p, pid);
            assert_eq!(st, -1);
            assert!(tracker.crashed("fake"));
        }
    }
}
