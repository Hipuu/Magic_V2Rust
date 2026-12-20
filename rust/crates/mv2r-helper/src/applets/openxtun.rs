//! `openxtun` applet, ported from `native/jni/openxtun.cpp`.
//!
//! `openxtun [--uid N] [--gid N] <tun_name> <xray_cmd> [args...]`
//!
//! Verifies the xray binary checksum, removes a stale interface, opens
//! `/dev/net/tun` and attaches to `<tun_name>` with `TUNSETIFF`
//! (`IFF_TUN | IFF_NO_PI`, retrying on `EBUSY`), publishes the fd as
//! `XRAY_TUN_FD`, optionally drops to `uid:gid` while keeping every Linux
//! capability (ambient caps), then `execv()`s the verified xray path.

use super::Output;
use crate::service::privdrop::PrivStep;
use crate::service::util;

/// `IFF_TUN`: tun device without a link-layer header.
pub const IFF_TUN: i32 = 0x0001;
/// `IFF_NO_PI`: no packet information header.
pub const IFF_NO_PI: i32 = 0x1000;
/// `EBUSY`.
pub const EBUSY: i32 = 16;

/// Result of a successful tun open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunOpen {
    pub fd: i32,
    pub ifr_name: String,
}

/// Why one `open_tun` attempt failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TunAttemptError {
    /// `open("/dev/net/tun")` failed (no retry).
    Open(i32),
    /// `ioctl(TUNSETIFF)` failed; `EBUSY` retries.
    Ioctl(i32),
}

/// OS backend for openxtun.
pub trait OpenTunBackend {
    /// `mv_xray_verify`: `Ok(resolved_path)` or `Err(reason)`.
    fn verify(&mut self, cmd: &str) -> Result<String, String>;
    fn if_nametoindex(&mut self, name: &str) -> u32;
    /// `fork` + `execlp("ip", "ip", "link", "delete", name)` with stderr to
    /// `/dev/null`, then wait.
    fn run_ip_link_delete(&mut self, name: &str);
    fn sleep_ms(&mut self, ms: u64);
    fn open_tun_attempt(&mut self, name: &str) -> Result<TunOpen, TunAttemptError>;
    fn close_fd(&mut self, fd: i32);
    fn setenv(&mut self, key: &str, value: &str) -> Result<(), i32>;
    fn oom_protect(&mut self) -> Result<(), i32>;
    fn priv_prepare(&mut self, uid: u32, gid: u32) -> Result<(), i32>;
    fn priv_drop(&mut self) -> Result<(), (PrivStep, i32)>;
    /// `execv(path, argv)`; returns errno on failure.
    fn execv(&mut self, path: &str, args: &[String]) -> i32;
    fn strerror(&mut self, errno: i32) -> String {
        util::strerror(errno)
    }
}

fn ensure_iface_closed(name: &str, backend: &mut dyn OpenTunBackend, out: &mut Output) {
    if backend.if_nametoindex(name) == 0 {
        return;
    }
    out.err(&format!("[opentun] Interface {name} exists, deleting it\n"));
    backend.run_ip_link_delete(name);
    for _ in 0..50 {
        if backend.if_nametoindex(name) == 0 {
            break;
        }
        backend.sleep_ms(100);
    }
    if backend.if_nametoindex(name) != 0 {
        out.err(&format!(
            "[opentun] Warning: {name} still exists after delete\n"
        ));
    }
}

fn open_tun(name: &str, backend: &mut dyn OpenTunBackend, out: &mut Output) -> Option<TunOpen> {
    for attempt in 0..10 {
        match backend.open_tun_attempt(name) {
            Ok(t) => return Some(t),
            Err(TunAttemptError::Open(e)) => {
                out.err(&format!(
                    "Failed to open /dev/net/tun: {}\n",
                    backend.strerror(e)
                ));
                return None;
            }
            Err(TunAttemptError::Ioctl(e)) => {
                if e != EBUSY {
                    out.err(&format!(
                        "ioctl(TUNSETIFF) failed: {}\n",
                        backend.strerror(e)
                    ));
                    return None;
                }
                out.err(&format!(
                    "[opentun] TUNSETIFF busy, retrying ({}/10)\n",
                    attempt + 1
                ));
                ensure_iface_closed(name, backend, out);
                backend.sleep_ms(200);
            }
        }
    }
    out.err(&format!(
        "ioctl(TUNSETIFF) failed: {}\n",
        backend.strerror(EBUSY)
    ));
    None
}

/// Runs the applet with an injected backend.
pub fn run_with(args: &[String], backend: &mut dyn OpenTunBackend, out: &mut Output) -> i32 {
    let prog = args.first().map(String::as_str).unwrap_or("openxtun");
    let mut uid: i64 = -1;
    let mut gid: i64 = -1;
    let mut i = 1usize;
    while i < args.len() && args[i].starts_with("--") {
        let a = args[i].clone();
        if (a == "--uid" || a == "--gid") && i + 1 < args.len() {
            let val = &args[i + 1];
            match util::c_strtol_full(val) {
                Some(v) if (0..=2_147_483_647).contains(&v) => {
                    if a == "--uid" {
                        uid = v;
                    } else {
                        gid = v;
                    }
                    i += 2;
                }
                _ => {
                    out.err(&format!("[opentun] invalid value for {a}: {val}\n"));
                    return 1;
                }
            }
        } else {
            out.err(&format!("[opentun] unknown option: {a}\n"));
            return 1;
        }
    }
    if args.len() - i < 2 {
        out.err(&format!(
            "Usage: {prog} [--uid N] [--gid N] <tun_name> <xray_cmd> [args...]\n"
        ));
        return 1;
    }
    if uid >= 0 && gid < 0 {
        gid = 0;
    }
    let tun_name = args[i].clone();
    let cmd: Vec<String> = args[i + 1..].to_vec();

    let xray_path = match backend.verify(&cmd[0]) {
        Ok(p) => p,
        Err(why) => {
            out.err(&format!("[opentun] {why}\n"));
            return 1;
        }
    };

    ensure_iface_closed(&tun_name, backend, out);
    let Some(tun) = open_tun(&tun_name, backend, out) else {
        return 1;
    };

    out.out(&format!(
        "[opentun] Successfully opened /dev/net/tun with FD: {} (Interface: {})\n",
        tun.fd, tun.ifr_name
    ));

    let fd_str = tun.fd.to_string();
    if let Err(e) = backend.setenv("XRAY_TUN_FD", &fd_str) {
        out.err(&format!(
            "Failed to setenv XRAY_TUN_FD: {}\n",
            backend.strerror(e)
        ));
        backend.close_fd(tun.fd);
        return 1;
    }

    if let Err(e) = backend.oom_protect() {
        out.err(&format!(
            "[opentun] cannot set oom_score_adj -1000: {}\n",
            backend.strerror(e)
        ));
    }

    if uid >= 0 {
        if let Err(e) = backend.priv_prepare(uid as u32, gid as u32) {
            out.err(&format!(
                "[opentun] ambient capabilities are not supported by this kernel: {}\n",
                backend.strerror(e)
            ));
            backend.close_fd(tun.fd);
            return 1;
        }
        if let Err((step, e)) = backend.priv_drop() {
            out.err(&format!(
                "[opentun] {} failed: {}\n",
                step.name(),
                backend.strerror(e)
            ));
            backend.close_fd(tun.fd);
            return 1;
        }
        out.out(&format!(
            "[opentun] Running as uid {uid} gid {gid} with all capabilities kept\n"
        ));
    }

    let errno = backend.execv(&xray_path, &cmd);
    out.err(&format!("execv failed: {}\n", backend.strerror(errno)));
    backend.close_fd(tun.fd);
    1
}

/// Real backend for Linux/Android (`/dev/net/tun`, `TUNSETIFF`, libc execv).
#[derive(Default)]
pub struct RealBackend {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    prepared: Option<crate::service::privdrop::MvPriv>,
}

impl OpenTunBackend for RealBackend {
    fn verify(&mut self, cmd: &str) -> Result<String, String> {
        crate::service::xray_verify::mv_xray_verify(Some(cmd))
    }

    fn if_nametoindex(&mut self, name: &str) -> u32 {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            match std::ffi::CString::new(name) {
                // SAFETY: c is a valid NUL-terminated interface name.
                Ok(c) => unsafe { libc::if_nametoindex(c.as_ptr()) as u32 },
                Err(_) => 0,
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = name;
            0
        }
    }

    fn run_ip_link_delete(&mut self, name: &str) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::process::{Command, Stdio};
            // Equivalent to forking `ip link delete <name>` with stderr to
            // /dev/null and waiting for it.
            let _ = Command::new("ip")
                .arg("link")
                .arg("delete")
                .arg(name)
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = name;
        }
    }

    fn sleep_ms(&mut self, ms: u64) {
        util::sleep_ms(ms);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn open_tun_attempt(&mut self, name: &str) -> Result<TunOpen, TunAttemptError> {
        // `TUNSETIFF = _IOW('T', 202, int)`.
        const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
        const IFNAMSIZ: usize = 16;
        // SAFETY: open with a constant path string.
        let fd = unsafe {
            libc::open(
                crate::paths::TUN_DEVICE_PATH
                    .as_ptr()
                    .cast::<libc::c_char>(),
                libc::O_RDWR,
            )
        };
        if fd < 0 {
            return Err(TunAttemptError::Open(
                std::io::Error::last_os_error().raw_os_error().unwrap_or(5),
            ));
        }
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        let nb = name.as_bytes();
        let n = nb.len().min(IFNAMSIZ - 1);
        for (i, &b) in nb[..n].iter().enumerate() {
            ifr.ifr_name[i] = b as libc::c_char;
        }
        ifr.ifr_ifru.ifru_flags = (IFF_TUN | IFF_NO_PI) as libc::c_short;
        // SAFETY: fd is open and ifr is a valid ifreq for TUNSETIFF.
        let rc = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut ifr) };
        if rc != 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(5);
            // SAFETY: fd is owned here.
            unsafe { libc::close(fd) };
            return Err(TunAttemptError::Ioctl(e));
        }
        let mut name_bytes = Vec::new();
        for &c in ifr.ifr_name.iter() {
            if c == 0 {
                break;
            }
            name_bytes.push(c.to_ne_bytes()[0]);
        }
        Ok(TunOpen {
            fd,
            ifr_name: String::from_utf8_lossy(&name_bytes).into_owned(),
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn open_tun_attempt(&mut self, _name: &str) -> Result<TunOpen, TunAttemptError> {
        Err(TunAttemptError::Open(38))
    }

    fn close_fd(&mut self, fd: i32) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: fd is owned by the caller of close_fd.
            unsafe { libc::close(fd) };
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = fd;
        }
    }

    fn setenv(&mut self, key: &str, value: &str) -> Result<(), i32> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::ffi::CString;
            let (Ok(k), Ok(v)) = (CString::new(key), CString::new(value)) else {
                return Err(22);
            };
            // SAFETY: k and v are valid NUL-terminated strings.
            let rc = unsafe { libc::setenv(k.as_ptr(), v.as_ptr(), 1) };
            if rc != 0 {
                Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(5))
            } else {
                Ok(())
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (key, value);
            Err(38)
        }
    }

    fn oom_protect(&mut self) -> Result<(), i32> {
        crate::service::privdrop::oom_protect(0)
    }

    fn priv_prepare(&mut self, uid: u32, gid: u32) -> Result<(), i32> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            match crate::service::privdrop::prepare(uid, gid) {
                Ok(pv) => {
                    self.prepared = Some(pv);
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (uid, gid);
            Err(38)
        }
    }

    fn priv_drop(&mut self) -> Result<(), (PrivStep, i32)> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let Some(pv) = self.prepared.take() else {
                return Err((PrivStep::KeepCaps, 22));
            };
            let (step, errno) = crate::service::privdrop::drop_priv(&pv);
            if step == PrivStep::Ok {
                Ok(())
            } else {
                Err((step, errno))
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            Err((PrivStep::KeepCaps, 38))
        }
    }

    fn execv(&mut self, path: &str, args: &[String]) -> i32 {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::ffi::CString;
            let Ok(file) = CString::new(path) else {
                return 22;
            };
            let mut c_args = Vec::with_capacity(args.len());
            for a in args {
                match CString::new(a.as_str()) {
                    Ok(c) => c_args.push(c),
                    Err(_) => return 22,
                }
            }
            let mut ptrs: Vec<*const libc::c_char> = c_args.iter().map(|c| c.as_ptr()).collect();
            ptrs.push(std::ptr::null());
            // SAFETY: file is a NUL-terminated path and ptrs is a valid NULL
            // terminated argv array for execv.
            unsafe {
                libc::execv(file.as_ptr(), ptrs.as_ptr());
            }
            std::io::Error::last_os_error().raw_os_error().unwrap_or(2)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (path, args);
            38
        }
    }
}

/// Real `openxtun` entry point.
pub fn run_real(args: &[String], out: &mut Output) -> i32 {
    let mut backend = RealBackend::default();
    run_with(args, &mut backend, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        verify_res: Result<String, String>,
        verify_calls: Vec<String>,
        ifindex_plan: std::collections::VecDeque<u32>,
        ifindex_calls: Vec<String>,
        deletes: Vec<String>,
        sleeps: Vec<u64>,
        tun_plan: std::collections::VecDeque<Result<TunOpen, TunAttemptError>>,
        tun_calls: Vec<String>,
        closed: Vec<i32>,
        envs: Vec<(String, String)>,
        env_err: Option<i32>,
        oom_err: Option<i32>,
        prepare_err: Option<i32>,
        prepare_calls: Vec<(u32, u32)>,
        drop_err: Option<(PrivStep, i32)>,
        drop_calls: usize,
        exec_errno: i32,
        exec: Option<(String, Vec<String>)>,
        events: Vec<String>,
    }

    impl Default for Fake {
        fn default() -> Self {
            Self {
                verify_res: Ok("/verified/xray".to_string()),
                verify_calls: Vec::new(),
                ifindex_plan: std::collections::VecDeque::new(),
                ifindex_calls: Vec::new(),
                deletes: Vec::new(),
                sleeps: Vec::new(),
                tun_plan: std::collections::VecDeque::new(),
                tun_calls: Vec::new(),
                closed: Vec::new(),
                envs: Vec::new(),
                env_err: None,
                oom_err: None,
                prepare_err: None,
                prepare_calls: Vec::new(),
                drop_err: None,
                drop_calls: 0,
                exec_errno: 2,
                exec: None,
                events: Vec::new(),
            }
        }
    }

    impl OpenTunBackend for Fake {
        fn verify(&mut self, cmd: &str) -> Result<String, String> {
            self.verify_calls.push(cmd.to_string());
            self.events.push("verify".to_string());
            self.verify_res.clone()
        }
        fn if_nametoindex(&mut self, name: &str) -> u32 {
            self.ifindex_calls.push(name.to_string());
            self.ifindex_plan.pop_front().unwrap_or(0)
        }
        fn run_ip_link_delete(&mut self, name: &str) {
            self.deletes.push(name.to_string());
            self.events.push("delete".to_string());
        }
        fn sleep_ms(&mut self, ms: u64) {
            self.sleeps.push(ms);
        }
        fn open_tun_attempt(&mut self, name: &str) -> Result<TunOpen, TunAttemptError> {
            self.tun_calls.push(name.to_string());
            self.events.push("open_tun".to_string());
            self.tun_plan.pop_front().unwrap_or(Ok(TunOpen {
                fd: 9,
                ifr_name: name.to_string(),
            }))
        }
        fn close_fd(&mut self, fd: i32) {
            self.closed.push(fd);
        }
        fn setenv(&mut self, key: &str, value: &str) -> Result<(), i32> {
            self.envs.push((key.to_string(), value.to_string()));
            match self.env_err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
        fn oom_protect(&mut self) -> Result<(), i32> {
            match self.oom_err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
        fn priv_prepare(&mut self, uid: u32, gid: u32) -> Result<(), i32> {
            self.prepare_calls.push((uid, gid));
            self.events.push("prepare".to_string());
            match self.prepare_err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
        fn priv_drop(&mut self) -> Result<(), (PrivStep, i32)> {
            self.drop_calls += 1;
            self.events.push("drop".to_string());
            match &self.drop_err {
                Some(e) => Err(*e),
                None => Ok(()),
            }
        }
        fn execv(&mut self, path: &str, args: &[String]) -> i32 {
            self.events.push("exec".to_string());
            self.exec = Some((path.to_string(), args.to_vec()));
            self.exec_errno
        }
    }

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn run(v: &[&str], f: &mut Fake) -> (i32, Output) {
        let a = args(v);
        let mut out = Output::new();
        let rc = run_with(&a, f, &mut out);
        (rc, out)
    }

    #[test]
    fn usage_and_option_errors() {
        let mut f = Fake::default();
        let (rc, out) = run(&["openxtun"], &mut f);
        assert_eq!(rc, 1);
        assert_eq!(
            out.stderr_lossy(),
            "Usage: openxtun [--uid N] [--gid N] <tun_name> <xray_cmd> [args...]\n"
        );
        let (rc, out) = run(&["openxtun", "tun0"], &mut f);
        assert_eq!(rc, 1);
        assert!(out.stderr_lossy().starts_with("Usage: openxtun "));

        for (opt, msg) in [
            ("--foo", "[opentun] unknown option: --foo\n"),
            ("--", "[opentun] unknown option: --\n"),
            ("--uid", "[opentun] unknown option: --uid\n"),
            ("--gid", "[opentun] unknown option: --gid\n"),
        ] {
            let mut f = Fake::default();
            let (rc, out) = run(&["openxtun", opt], &mut f);
            assert_eq!(rc, 1, "{opt}");
            assert_eq!(out.stderr_lossy(), msg);
            assert!(f.verify_calls.is_empty());
        }
        // -x is not a "--" option: it becomes the tun_name and only one
        // positional argument remains -> usage.
        let mut f = Fake::default();
        let (rc, out) = run(&["openxtun", "-x"], &mut f);
        assert_eq!(rc, 1);
        assert!(out.stderr_lossy().starts_with("Usage: openxtun "));

        for (opt, val) in [
            ("--uid", "abc"),
            ("--uid", "-1"),
            ("--uid", "2147483648"),
            ("--uid", "1x"),
            ("--uid", "  "),
            ("--gid", "99999999999999999999"),
            ("--gid", "-5"),
        ] {
            let mut f = Fake::default();
            let (rc, out) = run(&["openxtun", opt, val, "tun0", "xray"], &mut f);
            assert_eq!(rc, 1, "{opt} {val}");
            assert_eq!(
                out.stderr_lossy(),
                format!("[opentun] invalid value for {opt}: {val}\n")
            );
            assert!(f.verify_calls.is_empty());
        }
        // Empty numeric value parses as 0 in C (strtol("") => 0, *end == 0).
        let mut f = Fake::default();
        let (_rc, _out) = run(&["openxtun", "--uid", "", "tun0", "xray"], &mut f);
        assert_eq!(f.prepare_calls, vec![(0, 0)]);
    }

    #[test]
    fn verify_failure_stops_before_touching_tun() {
        let mut f = Fake {
            verify_res: Err("refusing to run /x: sha256 bad".to_string()),
            ..Default::default()
        };
        let (rc, out) = run(&["openxtun", "tun0", "xray", "run", "-c", "cfg"], &mut f);
        assert_eq!(rc, 1);
        assert_eq!(
            out.stderr_lossy(),
            "[opentun] refusing to run /x: sha256 bad\n"
        );
        assert!(out.stdout.is_empty());
        assert_eq!(f.verify_calls, vec!["xray"]);
        assert!(f.ifindex_calls.is_empty());
        assert!(f.tun_calls.is_empty());
        assert!(f.exec.is_none());
    }

    #[test]
    fn success_path_prints_lines_sets_env_and_execs() {
        let mut f = Fake::default();
        let (rc, out) = run(
            &[
                "openxtun",
                "xraytun0",
                "xray",
                "run",
                "-c",
                "/data/config.v3.json",
            ],
            &mut f,
        );
        assert_eq!(rc, 1); // execv fails (returns errno 2) in fake
        let stdout = out.stdout_lossy();
        assert_eq!(
            stdout,
            "[opentun] Successfully opened /dev/net/tun with FD: 9 (Interface: xraytun0)\n"
        );
        assert_eq!(
            out.stderr_lossy(),
            "execv failed: No such file or directory\n"
        );
        assert_eq!(f.envs, vec![("XRAY_TUN_FD".to_string(), "9".to_string())]);
        assert_eq!(f.closed, vec![9]);
        assert_eq!(
            f.exec,
            Some((
                "/verified/xray".to_string(),
                vec![
                    "xray".to_string(),
                    "run".to_string(),
                    "-c".to_string(),
                    "/data/config.v3.json".to_string()
                ]
            ))
        );
        // No drop requested: prepare/drop never called.
        assert!(f.prepare_calls.is_empty());
        assert_eq!(f.drop_calls, 0);
        assert_eq!(f.verify_calls, vec!["xray"]);
    }

    #[test]
    fn iface_cleanup_deletes_and_waits_with_warning() {
        // Present initially, gone on the third loop check (after 2 sleeps).
        let mut f = Fake {
            ifindex_plan: std::collections::VecDeque::from(vec![5, 5, 5, 0, 0]),
            ..Default::default()
        };
        let mut out = Output::new();
        ensure_iface_closed("xraytun0", &mut f, &mut out);
        assert_eq!(
            out.stderr_lossy(),
            "[opentun] Interface xraytun0 exists, deleting it\n"
        );
        assert_eq!(f.deletes, vec!["xraytun0"]);
        assert_eq!(f.sleeps, vec![100, 100]);
        // Never disappears: 50 loops + final check all nonzero -> warning.
        let mut f = Fake::default();
        for _ in 0..52 {
            f.ifindex_plan.push_back(1);
        }
        let mut out = Output::new();
        ensure_iface_closed("tun0", &mut f, &mut out);
        assert_eq!(
            out.stderr_lossy(),
            "[opentun] Interface tun0 exists, deleting it\n[opentun] Warning: tun0 still exists after delete\n"
        );
        assert_eq!(f.deletes, vec!["tun0"]);
        assert_eq!(f.sleeps.len(), 50);
        assert!(f.sleeps.iter().all(|&s| s == 100));
        // Absent interface: nothing printed, no delete.
        let mut f = Fake::default();
        let mut out = Output::new();
        ensure_iface_closed("tun0", &mut f, &mut out);
        assert!(out.stderr.is_empty());
        assert!(f.deletes.is_empty());
        assert!(f.sleeps.is_empty());
    }

    #[test]
    fn busy_retry_runs_iface_cleanup_for_requested_tun_name() {
        let mut f = Fake::default();
        // ensure_iface_closed on initial check (before open): absent.
        // Then retry 1: ensure_iface_closed initial check present, delete,
        // loop check gone, final check gone.
        f.ifindex_plan = std::collections::VecDeque::from(vec![0, 3, 0, 0]);
        f.tun_plan.push_back(Err(TunAttemptError::Ioctl(EBUSY)));
        f.tun_plan.push_back(Ok(TunOpen {
            fd: 3,
            ifr_name: "xraytun0".to_string(),
        }));
        let (rc, out) = run(&["openxtun", "xraytun0", "xray"], &mut f);
        assert_eq!(rc, 1);
        let stderr = out.stderr_lossy();
        assert!(stderr.contains("[opentun] Interface xraytun0 exists, deleting it\n"));
        assert!(stderr.contains("[opentun] TUNSETIFF busy, retrying (1/10)\n"));
        assert!(!stderr.contains("still exists"));
        assert_eq!(f.deletes, vec!["xraytun0"]);
        assert_eq!(f.sleeps, vec![200]);
    }

    #[test]
    fn busy_tun_retries_ten_times_then_fails() {
        let mut f = Fake::default();
        for _ in 0..10 {
            f.tun_plan.push_back(Err(TunAttemptError::Ioctl(EBUSY)));
        }
        let (rc, out) = run(&["openxtun", "--uid", "9999", "tun0", "xray"], &mut f);
        assert_eq!(rc, 1);
        assert!(out.stdout.is_empty());
        let stderr = out.stderr_lossy();
        for n in 1..=10 {
            assert!(stderr.contains(&format!("TUNSETIFF busy, retrying ({n}/10)\n")));
        }
        assert!(stderr.ends_with("ioctl(TUNSETIFF) failed: Device or resource busy\n"));
        assert_eq!(f.tun_calls.len(), 10);
        assert_eq!(f.sleeps.iter().filter(|&&s| s == 200).count(), 10);
        assert!(f.exec.is_none());
        assert!(f.prepare_calls.is_empty());
    }

    #[test]
    fn open_and_ioctl_errors() {
        let mut f = Fake::default();
        f.tun_plan.push_back(Err(TunAttemptError::Open(2)));
        let (rc, out) = run(&["openxtun", "tun0", "xray"], &mut f);
        assert_eq!(rc, 1);
        assert_eq!(
            out.stderr_lossy(),
            "Failed to open /dev/net/tun: No such file or directory\n"
        );
        assert_eq!(f.tun_calls.len(), 1);
        assert!(f.sleeps.is_empty());

        let mut f = Fake::default();
        f.tun_plan.push_back(Err(TunAttemptError::Ioctl(22)));
        let (rc, out) = run(&["openxtun", "tun0", "xray"], &mut f);
        assert_eq!(rc, 1);
        assert_eq!(
            out.stderr_lossy(),
            "ioctl(TUNSETIFF) failed: Invalid argument\n"
        );
        assert_eq!(f.tun_calls.len(), 1);
        assert!(f.sleeps.is_empty());
    }

    #[test]
    fn busy_retry_then_success_on_second_attempt() {
        let mut f = Fake::default();
        f.tun_plan.push_back(Err(TunAttemptError::Ioctl(EBUSY)));
        f.tun_plan.push_back(Ok(TunOpen {
            fd: 12,
            ifr_name: "tun9".to_string(),
        }));
        let (rc, out) = run(&["openxtun", "tun9", "xray"], &mut f);
        assert_eq!(rc, 1); // exec failed
        let stdout = out.stdout_lossy();
        assert_eq!(
            stdout,
            "[opentun] Successfully opened /dev/net/tun with FD: 12 (Interface: tun9)\n"
        );
        assert!(out
            .stderr_lossy()
            .contains("[opentun] TUNSETIFF busy, retrying (1/10)\n"));
        assert_eq!(f.sleeps, vec![200]);
        assert_eq!(f.envs, vec![("XRAY_TUN_FD".to_string(), "12".to_string())]);
        assert_eq!(f.tun_calls, vec!["tun9", "tun9"]);
    }

    #[test]
    fn setenv_failure_closes_and_exits() {
        let mut f = Fake {
            env_err: Some(22),
            ..Default::default()
        };
        let (rc, out) = run(&["openxtun", "tun0", "xray"], &mut f);
        assert_eq!(rc, 1);
        assert_eq!(
            out.stderr_lossy(),
            "Failed to setenv XRAY_TUN_FD: Invalid argument\n"
        );
        assert_eq!(f.closed, vec![9]);
        assert!(f.exec.is_none());
        assert!(out.stdout_lossy().contains("Successfully opened"));
    }

    #[test]
    fn oom_protect_failure_is_only_a_warning() {
        let mut f = Fake {
            oom_err: Some(13),
            ..Default::default()
        };
        let (rc, out) = run(&["openxtun", "tun0", "xray"], &mut f);
        assert_eq!(rc, 1);
        let stderr = out.stderr_lossy();
        assert!(stderr.starts_with("[opentun] cannot set oom_score_adj -1000: Permission denied\n"));
        // Execution still proceeded to execv (which fails in the fake).
        assert!(f.exec.is_some());
        assert!(stderr.contains("execv failed:"));
    }

    #[test]
    fn uid_gid_defaults_and_drop_messages() {
        // --uid only defaults gid to 0.
        let mut f = Fake::default();
        let (_rc, out) = run(&["openxtun", "--uid", "9999", "tun0", "xray"], &mut f);
        assert_eq!(f.prepare_calls, vec![(9999, 0)]);
        assert_eq!(f.drop_calls, 1);
        assert!(out
            .stdout_lossy()
            .contains("[opentun] Running as uid 9999 gid 0 with all capabilities kept\n"));
        // Explicit gid.
        let mut f = Fake::default();
        run(
            &["openxtun", "--uid", "123", "--gid", "456", "tun0", "xray"],
            &mut f,
        );
        assert_eq!(f.prepare_calls, vec![(123, 456)]);
        // --gid without --uid: no drop at all.
        let mut f = Fake::default();
        let (_rc, out) = run(&["openxtun", "--gid", "456", "tun0", "xray"], &mut f);
        assert!(f.prepare_calls.is_empty());
        assert_eq!(f.drop_calls, 0);
        assert!(!out.stdout_lossy().contains("Running as uid"));
        // Prepare failure.
        let mut f = Fake {
            prepare_err: Some(38),
            ..Default::default()
        };
        let (rc, out) = run(&["openxtun", "--uid", "9999", "tun0", "xray"], &mut f);
        assert_eq!(rc, 1);
        assert_eq!(
            out.stderr_lossy(),
            "[opentun] ambient capabilities are not supported by this kernel: Function not implemented\n"
        );
        assert_eq!(f.closed, vec![9]);
        assert!(f.exec.is_none());
        // Drop failure.
        let mut f = Fake {
            drop_err: Some((PrivStep::SetUid, 13)),
            ..Default::default()
        };
        let (rc, out) = run(&["openxtun", "--uid", "9999", "tun0", "xray"], &mut f);
        assert_eq!(rc, 1);
        assert_eq!(
            out.stderr_lossy(),
            "[opentun] setresuid failed: Permission denied\n"
        );
        assert_eq!(f.closed, vec![9]);
        assert!(f.exec.is_none());
        // All privilege step names.
        for (step, name) in [
            (PrivStep::KeepCaps, "prctl(PR_SET_KEEPCAPS)"),
            (PrivStep::Groups, "setgroups"),
            (PrivStep::SetGid, "setresgid"),
            (PrivStep::SetUid, "setresuid"),
            (PrivStep::CapSet, "capset"),
            (PrivStep::Ambient, "prctl(PR_CAP_AMBIENT_RAISE)"),
        ] {
            let mut f = Fake {
                drop_err: Some((step, 1)),
                ..Default::default()
            };
            let (rc, out) = run(&["openxtun", "--uid", "9999", "tun0", "xray"], &mut f);
            assert_eq!(rc, 1);
            assert_eq!(
                out.stderr_lossy(),
                format!("[opentun] {name} failed: Operation not permitted\n")
            );
        }
    }

    #[test]
    fn exec_failure_reports_errno_and_closes_fd() {
        let mut f = Fake {
            exec_errno: 13,
            ..Default::default()
        };
        let (rc, out) = run(&["openxtun", "tun0", "xray", "run"], &mut f);
        assert_eq!(rc, 1);
        assert_eq!(out.stderr_lossy(), "execv failed: Permission denied\n");
        assert_eq!(f.closed, vec![9]);
        assert_eq!(f.exec.as_ref().unwrap().0, "/verified/xray");
    }

    #[test]
    fn event_order_matches_c() {
        let mut f = Fake::default();
        f.ifindex_plan = std::collections::VecDeque::from(vec![0, 0]); // ensure closed initial + no loop? Each ensure checks initial
        let (_rc, _out) = run(&["openxtun", "--uid", "9999", "tun0", "xray"], &mut f);
        assert_eq!(
            f.events,
            vec!["verify", "open_tun", "prepare", "drop", "exec"]
        );
    }
}
