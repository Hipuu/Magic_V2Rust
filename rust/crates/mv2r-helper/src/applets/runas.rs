//! `runas` applet, ported from `run_runas` in `native/jni/main.cpp`.
//!
//! `runas [--uid N] <cmd> [args...]`: execs `<cmd>` as `MV_XRAY_UID` (default
//! 9999, gid 0) keeping every capability (ambient caps), so probes reach the
//! real network instead of being looped into the proxy.  Not root / no
//! ambient caps: the command runs as it is.

use super::Output;
use crate::paths::{MV_XRAY_GID, MV_XRAY_UID};
use crate::service::privdrop::PrivStep;
use crate::service::util;

/// OS backend for `runas`.
pub trait RunAsBackend {
    fn euid(&mut self) -> u32;
    fn priv_prepare(&mut self, uid: u32, gid: u32) -> Result<(), i32>;
    fn priv_drop(&mut self) -> Result<(), (PrivStep, i32)>;
    /// `execvp(cmd, argv)`; returns errno on failure (never returns on success
    /// on real platforms).
    fn execvp(&mut self, cmd: &str, args: &[String]) -> i32;
    fn strerror(&mut self, errno: i32) -> String {
        util::strerror(errno)
    }
}

/// Runs the applet with an injected backend.
pub fn run_with(args: &[String], backend: &mut dyn RunAsBackend, out: &mut Output) -> i32 {
    let prog = args.first().map(String::as_str).unwrap_or("runas");
    let mut i = 1usize;
    let mut uid: u32 = MV_XRAY_UID;
    if i + 1 < args.len() && args[i] == "--uid" {
        // C: uid = (uid_t)strtoul(argv[i + 1], nullptr, 10);
        uid = util::c_strtoul(&args[i + 1]) as u32;
        i += 2;
    }
    if i >= args.len() {
        out.err(&format!("Usage: {prog} runas [--uid N] <cmd> [args...]\n"));
        return 2;
    }
    if backend.euid() == 0 && backend.priv_prepare(uid, MV_XRAY_GID).is_ok() {
        if let Err((step, errno)) = backend.priv_drop() {
            out.err(&format!(
                "runas: {}: {}\n",
                step.name(),
                backend.strerror(errno)
            ));
            return 126;
        }
    }
    let cmd = args[i].clone();
    let errno = backend.execvp(&cmd, &args[i..]);
    out.err(&format!(
        "runas: cannot execute {}: {}\n",
        cmd,
        backend.strerror(errno)
    ));
    127
}

/// Real backend (Linux/Android syscalls; unsupported on non-Unix hosts).
#[derive(Default)]
pub struct RealBackend {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    prepared: Option<crate::service::privdrop::MvPriv>,
}

impl RunAsBackend for RealBackend {
    fn euid(&mut self) -> u32 {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: geteuid() has no arguments and no failure mode.
            unsafe { libc::geteuid() as u32 }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            1000
        }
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

    fn execvp(&mut self, cmd: &str, args: &[String]) -> i32 {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::ffi::CString;
            let Ok(file) = CString::new(cmd) else {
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
            // SAFETY: file is a valid NUL-terminated path and ptrs is a
            // NULL-terminated argv array valid for the call.
            unsafe {
                libc::execvp(file.as_ptr(), ptrs.as_ptr());
            }
            std::io::Error::last_os_error().raw_os_error().unwrap_or(2)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (cmd, args);
            38
        }
    }
}

/// Real `runas` entry point.
pub fn run_real(args: &[String], out: &mut Output) -> i32 {
    let mut backend = RealBackend::default();
    run_with(args, &mut backend, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        euid: u32,
        prepare_result: Result<(), i32>,
        drop_result: Result<(), (PrivStep, i32)>,
        exec_errno: i32,
        calls: Vec<String>,
        prepared: Vec<(u32, u32)>,
        exec: Option<(String, Vec<String>)>,
    }

    impl Default for Fake {
        fn default() -> Self {
            Self {
                euid: 0,
                prepare_result: Ok(()),
                drop_result: Ok(()),
                exec_errno: 2,
                calls: Vec::new(),
                prepared: Vec::new(),
                exec: None,
            }
        }
    }

    impl RunAsBackend for Fake {
        fn euid(&mut self) -> u32 {
            self.euid
        }
        fn priv_prepare(&mut self, uid: u32, gid: u32) -> Result<(), i32> {
            self.calls.push(format!("prepare:{uid}:{gid}"));
            self.prepared.push((uid, gid));
            self.prepare_result
        }
        fn priv_drop(&mut self) -> Result<(), (PrivStep, i32)> {
            self.calls.push("drop".to_string());
            self.drop_result
        }
        fn execvp(&mut self, cmd: &str, args: &[String]) -> i32 {
            self.calls.push(format!("execvp:{cmd}"));
            self.exec = Some((cmd.to_string(), args.to_vec()));
            self.exec_errno
        }
    }

    fn run(args: &[&str], fake: &mut Fake) -> (i32, Output) {
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut out = Output::new();
        let rc = run_with(&a, fake, &mut out);
        (rc, out)
    }

    #[test]
    fn default_uid_and_gid() {
        let mut f = Fake::default();
        f.exec_errno = 2;
        let (rc, out) = run(&["runas", "xray", "run", "-c", "/x.json"], &mut f);
        assert_eq!(rc, 127);
        assert_eq!(f.prepared, vec![(MV_XRAY_UID, MV_XRAY_GID)]);
        assert_eq!(f.calls, vec!["prepare:9999:0", "drop", "execvp:xray"]);
        assert_eq!(
            f.exec,
            Some((
                "xray".to_string(),
                vec![
                    "xray".to_string(),
                    "run".to_string(),
                    "-c".to_string(),
                    "/x.json".to_string()
                ]
            ))
        );
        assert_eq!(
            out.stderr,
            b"runas: cannot execute xray: No such file or directory\n"
        );
        assert!(out.stdout.is_empty());
    }

    #[test]
    fn usage_without_command_has_doubled_runas() {
        let mut f = Fake::default();
        let (rc, out) = run(&["runas"], &mut f);
        assert_eq!(rc, 2);
        assert_eq!(
            out.stderr,
            b"Usage: runas runas [--uid N] <cmd> [args...]\n"
        );
        assert!(f.calls.is_empty());
    }

    #[test]
    fn custom_uid_strtoul_quirks() {
        for (arg, uid) in [
            ("123", 123u32),
            ("0", 0),
            (" 42", 42),
            ("+7", 7),
            ("12abc", 12),
            ("abc", 0),
            ("-1", u32::MAX),
            ("-2", u32::MAX - 1),
            ("4294967296", 0),
            ("4294967297", 1),
            ("99999999999999999999999999", u32::MAX),
        ] {
            let mut f = Fake::default();
            let (_rc, _out) = run(&["runas", "--uid", arg, "true"], &mut f);
            assert_eq!(f.prepared, vec![(uid, 0)], "arg {arg}");
        }
    }

    #[test]
    fn uid_without_value_becomes_command() {
        let mut f = Fake::default();
        let (rc, out) = run(&["runas", "--uid"], &mut f);
        assert_eq!(rc, 127);
        assert_eq!(f.exec.as_ref().unwrap().0, "--uid");
        assert_eq!(f.prepared, vec![(MV_XRAY_UID, 0)]);
        assert!(out.stderr_lossy().contains("cannot execute --uid:"));
    }

    #[test]
    fn non_root_skips_drop() {
        let mut f = Fake::default();
        f.euid = 2000;
        let (rc, _out) = run(&["runas", "--uid", "8888", "id"], &mut f);
        assert_eq!(rc, 127);
        assert!(f.prepared.is_empty());
        assert_eq!(f.calls, vec!["execvp:id"]);
    }

    #[test]
    fn prepare_failure_continues_as_root() {
        let mut f = Fake::default();
        f.prepare_result = Err(38);
        let (rc, _out) = run(&["runas", "cmd"], &mut f);
        assert_eq!(rc, 127);
        assert_eq!(f.calls, vec!["prepare:9999:0", "execvp:cmd"]);
    }

    #[test]
    fn drop_failure_reports_step_and_exit_126() {
        let mut f = Fake::default();
        f.drop_result = Err((PrivStep::SetGid, 13));
        let (rc, out) = run(&["runas", "--uid", "9999", "cmd"], &mut f);
        assert_eq!(rc, 126);
        assert_eq!(out.stderr, b"runas: setresgid: Permission denied\n");
        assert!(!f.calls.iter().any(|c| c.starts_with("execvp")));

        for (step, text) in [
            (PrivStep::KeepCaps, "prctl(PR_SET_KEEPCAPS)"),
            (PrivStep::Groups, "setgroups"),
            (PrivStep::SetGid, "setresgid"),
            (PrivStep::SetUid, "setresuid"),
            (PrivStep::CapSet, "capset"),
            (PrivStep::Ambient, "prctl(PR_CAP_AMBIENT_RAISE)"),
        ] {
            let mut f = Fake::default();
            f.drop_result = Err((step, 1));
            let (rc, out) = run(&["runas", "cmd"], &mut f);
            assert_eq!(rc, 126);
            assert_eq!(
                out.stderr_lossy(),
                format!("runas: {text}: Operation not permitted\n")
            );
        }
    }

    #[test]
    fn exec_failure_exit_127_with_errno_text() {
        let mut f = Fake::default();
        f.euid = 1000;
        f.exec_errno = 13;
        let (rc, out) = run(&["runas", "/bin/nope"], &mut f);
        assert_eq!(rc, 127);
        assert_eq!(
            out.stderr,
            b"runas: cannot execute /bin/nope: Permission denied\n"
        );
    }
}
