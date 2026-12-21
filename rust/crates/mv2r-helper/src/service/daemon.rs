//! Service entry point, boot sequencer and stop logic, ported from
//! `native/jni/service/service_main.c` (and the bookkeeping parts of
//! `control.c`).
//!
//! The orchestration is split from the OS through [`DaemonEnv`], so the
//! argument parser, boot sequence, shutdown order, `service --stop` and the
//! xtables probe are host-testable on Windows with fake environments.  The
//! real Linux/Android implementation lives in [`RealEnv`].

use std::sync::Arc;

use crate::applets::Output;
use crate::paths::{self, MvPaths, MV_XTABLES_LOCK, RT_TABLES_PATH};
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use crate::service::control::StubOps;
use crate::service::control::{ControlServer, LineBuffer, ServiceCore, ServiceOps, SystemClock};
use crate::service::log::ServiceLogger;
use crate::service::proc_track::ProcTracker;
use crate::service::util;
use crate::service::xraylog::{self, LogBuffer};
use crate::xtables::Family;

/// `service` applet options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceOptions {
    pub fg: bool,
    pub probe: bool,
    pub netinfo: bool,
    pub stop: bool,
    pub moddir: String,
}

/// `usage()` from `service_main.c` (printed to stderr by the caller).
pub fn service_usage(prog: &str, out: &mut Output) {
    out.err(&format!(
        "usage: xhuskydg_helper {prog} [-m MODDIR] [-f] [-p] [--netinfo] [--stop]\n"
    ));
    out.err("  -m  module dir (default: parent of the dir holding this binary)\n");
    out.err("  -f  stay in foreground\n");
    out.err("  --stop  stop the running service (xray, monitors, routing rules, mounts)\n");
    out.err("  -p  probe xtables access and print diagnostics, then exit\n");
    out.err("  --netinfo  print the interface xray's uid routes to, with its IPv4/IPv6 addresses, then exit\n");
}

/// Parses `service` applet arguments (`run_service` loop in `service_main.c`).
/// Returns `None` on an unknown argument or a dangling `-m` (caller prints
/// the usage and exits 2).
pub fn parse_service_args(args: &[String], default_moddir: &str) -> Option<ServiceOptions> {
    let mut opts = ServiceOptions {
        fg: false,
        probe: false,
        netinfo: false,
        stop: false,
        moddir: default_moddir.to_string(),
    };
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-m" if i + 1 < args.len() => {
                opts.moddir = args[i + 1].clone();
                i += 2;
            }
            "-f" => {
                opts.fg = true;
                i += 1;
            }
            "-p" => {
                opts.probe = true;
                i += 1;
            }
            "--netinfo" => {
                opts.netinfo = true;
                i += 1;
            }
            "--stop" => {
                opts.stop = true;
                i += 1;
            }
            _ => return None,
        }
    }
    Some(opts)
}

/// `prop_debug` from a module.prop byte buffer: `strtok("\n")` + `u_trim`,
/// first `debug=` line decides and only `1` means debug.
pub fn prop_debug_from_bytes(bytes: &[u8]) -> bool {
    for line in bytes.split(|&b| b == b'\n') {
        let t = util::trim_c_bytes(line);
        if t.starts_with(b"debug=") {
            return t.get(6) == Some(&b'1');
        }
    }
    false
}

/// `prop_debug`: reads `<moddir>/module.prop`.
pub fn prop_debug_with(paths: &MvPaths, env: &mut dyn DaemonEnv) -> bool {
    let path = format!("{}/module.prop", paths.moddir);
    match env.read_file(&path, 4096) {
        Some(b) => prop_debug_from_bytes(&b),
        None => false,
    }
}

// ------------------------------------------------------------ probe ---

/// Hooks for `service -p` (`run_probe`).
pub trait ProbeHooks {
    fn uid(&mut self) -> u32;
    fn euid(&mut self) -> u32;
    fn read_file(&mut self, path: &str, cap: usize) -> Option<Vec<u8>>;
    fn begin_table(&mut self, family: Family, table: &str) -> Result<(), i32>;
    fn diagnose(&mut self, family: Family, table: &str) -> String;
    fn exists(&mut self, path: &str) -> bool;
}

/// `run_probe`: prints uid/euid, SELinux context, CapEff, every xtables table
/// probe (with `ipt_diagnose` on EPROTO) and the xtables lock state.
pub fn run_probe_with(hooks: &mut dyn ProbeHooks, out: &mut Output) {
    let uid = hooks.uid();
    let euid = hooks.euid();
    out.out(&format!("uid={uid} euid={euid}\n"));
    if let Some(b) = hooks.read_file("/proc/self/attr/current", 4095) {
        if !b.is_empty() {
            let t = util::trim_c_bytes(&b);
            out.out_bytes(b"selinux=");
            out.out_bytes(t);
            out.out_bytes(b"\n");
        }
    }
    if let Some(b) = hooks.read_file("/proc/self/status", 4095) {
        if !b.is_empty() {
            if let Some(pos) = find_subslice(&b, b"CapEff:") {
                let rest = &b[pos..];
                let end = rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len());
                out.out_bytes(&rest[..end]);
                out.out_bytes(b"\n");
            }
        }
    }
    let tables = ["raw", "mangle", "nat", "filter"];
    for f in 0..2 {
        let family = if f == 0 { Family::V4 } else { Family::V6 };
        let label = if f == 0 { "iptables " } else { "ip6tables" };
        for table in tables {
            match hooks.begin_table(family, table) {
                Ok(()) => out.out(&format!("{label} {table:<6} ok\n")),
                Err(e) => {
                    out.out(&format!("{label} {table:<6} FAIL: {}\n", util::strerror(e)));
                    if e == crate::xtables::errno::EPROTO {
                        let d = hooks.diagnose(family, table);
                        out.out(&format!("    -> {d}\n"));
                    }
                }
            }
        }
    }
    out.out(&format!(
        "xtables lock {}: {}\n",
        MV_XTABLES_LOCK,
        if hooks.exists(MV_XTABLES_LOCK) {
            "present"
        } else {
            "absent"
        }
    ));
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Real probe hooks: process identity, procfs and the xtables engine.
pub struct RealProbeHooks;

impl ProbeHooks for RealProbeHooks {
    fn uid(&mut self) -> u32 {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: getuid() has no arguments or failure mode.
            unsafe { libc::getuid() as u32 }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            1000
        }
    }

    fn euid(&mut self) -> u32 {
        real_euid()
    }

    fn read_file(&mut self, path: &str, cap: usize) -> Option<Vec<u8>> {
        util::read_file_capped(path, cap)
    }

    fn begin_table(&mut self, family: Family, table: &str) -> Result<(), i32> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            match crate::xtables::IptTx::begin(&crate::xtables::LinuxKernel::new(), family, table) {
                Ok(tx) => {
                    tx.abort();
                    Ok(())
                }
                // IptTx::begin uses negative errno; run_probe/strerror use
                // positive C errno values like the C ipt_tx_begin return.
                Err(e) => Err(if e < 0 { -e } else { e }),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (family, table);
            Err(38)
        }
    }

    fn diagnose(&mut self, family: Family, table: &str) -> String {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            crate::xtables::diagnose(&crate::xtables::LinuxKernel::new(), family, table).1
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (family, table);
            "not supported on this platform".to_string()
        }
    }

    fn exists(&mut self, path: &str) -> bool {
        util::exists(path)
    }
}

// ------------------------------------------------------- daemon env ---

/// Result of writing into a service control pipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopPipeWrite {
    Written,
    ShortWrite(i32),
}

/// Filesystem/process seam for the daemon (`RealEnv` on device, fake in
/// host tests).  `read_file(path, cap)` reads at most `cap - 1` bytes like
/// C `u_read`.
pub trait DaemonEnv {
    fn euid(&mut self) -> u32;
    fn getpid(&mut self) -> i32;
    fn exists(&mut self, path: &str) -> bool;
    fn file_len(&mut self, path: &str) -> Option<u64>;
    fn read_file(&mut self, path: &str, cap: usize) -> Option<Vec<u8>>;
    fn write_file(&mut self, path: &str, data: &[u8]) -> bool;
    fn mkdir_p(&mut self, path: &str, mode: u32) -> bool;
    fn chmod(&mut self, path: &str, mode: u32);
    fn clear_dir(&mut self, path: &str);
    fn rm_rf(&mut self, path: &str);
    fn unlink(&mut self, path: &str);
    /// `open(path, O_WRONLY|O_NONBLOCK|O_CLOEXEC) >= 0` (then close).
    fn open_pipe_probe(&mut self, path: &str) -> bool;
    /// `open(pipe, O_WRONLY|O_NONBLOCK|O_CLOEXEC)` then write `data` and close.
    /// `Err(errno)` = open failed; `Ok(ShortWrite(errno))` = write failed/short.
    fn write_stop_pipe(&mut self, path: &str, data: &[u8]) -> Result<StopPipeWrite, i32>;
    fn umount_tree(&mut self, dir: &str, out: &mut Output);
    fn mknod_tun(&mut self) -> bool;
    fn kill(&mut self, pid: i32, sig: i32) -> bool;
    fn pid_gone(&mut self, pid: i32) -> bool;
    fn sleep_ms(&mut self, ms: u64);
    fn boot_completed(&mut self) -> bool;
}

/// Real daemon environment (Linux/Android syscalls; Unix build host works
/// for the filesystem parts).
#[derive(Default)]
pub struct RealEnv;

impl RealEnv {
    pub fn new() -> Self {
        Self
    }
}

/// Real effective uid.
pub fn real_euid() -> u32 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: geteuid() has no arguments or failure mode.
        unsafe { libc::geteuid() as u32 }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        1000
    }
}

impl DaemonEnv for RealEnv {
    fn euid(&mut self) -> u32 {
        real_euid()
    }

    fn getpid(&mut self) -> i32 {
        std::process::id() as i32
    }

    fn exists(&mut self, path: &str) -> bool {
        util::exists(path)
    }

    fn file_len(&mut self, path: &str) -> Option<u64> {
        std::fs::metadata(path).ok().map(|m| m.len())
    }

    fn read_file(&mut self, path: &str, cap: usize) -> Option<Vec<u8>> {
        util::read_file_capped(path, cap)
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> bool {
        util::write_file(path, data).is_ok()
    }

    fn mkdir_p(&mut self, path: &str, mode: u32) -> bool {
        util::mkdir_p(path, mode).is_ok()
    }

    fn chmod(&mut self, path: &str, mode: u32) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::ffi::CString;
            if let Ok(c) = CString::new(path) {
                // SAFETY: c is a valid NUL-terminated path.
                unsafe {
                    libc::chmod(c.as_ptr(), mode as libc::mode_t);
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (path, mode);
        }
    }

    fn clear_dir(&mut self, path: &str) {
        util::clear_dir(path);
    }

    fn rm_rf(&mut self, path: &str) {
        util::rm_rf(path);
    }

    fn unlink(&mut self, path: &str) {
        let _ = std::fs::remove_file(path);
    }

    fn open_pipe_probe(&mut self, path: &str) -> bool {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::ffi::CString;
            let Ok(c) = CString::new(path) else {
                return false;
            };
            // SAFETY: c is a valid NUL-terminated path; flags are scalar.
            let fd = unsafe {
                libc::open(
                    c.as_ptr(),
                    libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd >= 0 {
                // SAFETY: fd is owned here.
                unsafe { libc::close(fd) };
                true
            } else {
                false
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = path;
            false
        }
    }

    fn write_stop_pipe(&mut self, path: &str, data: &[u8]) -> Result<StopPipeWrite, i32> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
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
            // SAFETY: fd is open and data is a valid slice.
            let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(5);
            // SAFETY: fd is owned here.
            unsafe { libc::close(fd) };
            if n != data.len() as isize {
                return Ok(StopPipeWrite::ShortWrite(err));
            }
            Ok(StopPipeWrite::Written)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (path, data);
            Err(38)
        }
    }

    fn umount_tree(&mut self, dir: &str, out: &mut Output) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let buf =
                util::read_file_capped("/proc/self/mountinfo", (1 << 18) - 1).unwrap_or_default();
            let targets = parse_umount_targets(&buf, dir);
            for target in targets.iter().rev() {
                use std::ffi::CString;
                let Ok(c) = CString::new(target.as_str()) else {
                    continue;
                };
                // SAFETY: c is a valid NUL-terminated path.
                let rc = unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) };
                if rc != 0 {
                    let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    if e != libc::EINVAL && e != libc::ENOENT {
                        out.err(&format!("umount {target}: {}\n", util::strerror(e)));
                    }
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (dir, out);
        }
    }

    fn mknod_tun(&mut self) -> bool {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let _ = util::mkdir_p("/dev/net", 0o755);
            use std::ffi::CString;
            if let Ok(c) = CString::new(crate::paths::TUN_DEVICE_PATH) {
                // Linux dev_t encoding for major 10, minor 200: makedev(10,200).
                let dev = (((10u32) << 8) | 200) as libc::dev_t;
                // SAFETY: c is a valid path; mknod creates a char device node.
                unsafe {
                    libc::mknod(c.as_ptr(), libc::S_IFCHR | 0o600, dev as libc::dev_t);
                }
                self.chmod(crate::paths::TUN_DEVICE_PATH, 0o600);
            }
            true
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            false
        }
    }

    fn kill(&mut self, pid: i32, sig: i32) -> bool {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: kill(2) with scalar arguments.
            unsafe { libc::kill(pid, sig) == 0 }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (pid, sig);
            false
        }
    }

    fn pid_gone(&mut self, pid: i32) -> bool {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: kill(pid, 0) only checks existence.
            let rc = unsafe { libc::kill(pid, 0) };
            rc < 0 && std::io::Error::last_os_error().raw_os_error().unwrap_or(0) == libc::ESRCH
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = pid;
            true
        }
    }

    fn sleep_ms(&mut self, ms: u64) {
        util::sleep_ms(ms);
    }

    fn boot_completed(&mut self) -> bool {
        #[cfg(target_os = "android")]
        {
            extern "C" {
                fn __system_property_get(
                    name: *const libc::c_char,
                    value: *mut libc::c_char,
                ) -> libc::c_int;
            }
            let name = b"sys.boot_completed\0";
            let mut value = [0 as libc::c_char; 92];
            // SAFETY: name is NUL-terminated; value is a 92-byte buffer.
            unsafe {
                __system_property_get(name.as_ptr().cast::<libc::c_char>(), value.as_mut_ptr());
            }
            value[0] == b'1' as libc::c_char
        }
        #[cfg(not(target_os = "android"))]
        {
            true
        }
    }
}

// --------------------------------------------------- mountinfo parser ---

/// Parses `/proc/self/mountinfo` for `umount_tree`: returns the mount points
/// at or below `dir` (decoded `\040` style escapes, max 255 bytes each) plus
/// the legacy `/proc/sys/net/ipv4/ip_forward` stub, in file order, capped at
/// 256 entries.
pub fn parse_umount_targets(mountinfo: &[u8], dir: &str) -> Vec<String> {
    let mut mp: Vec<String> = Vec::new();
    for line in mountinfo.split(|&b| b == b'\n') {
        if mp.len() >= 256 {
            break;
        }
        if line.is_empty() {
            continue;
        }
        let mut idx = 0usize;
        let mut ok = true;
        for _ in 0..4 {
            match line[idx..].iter().position(|&b| b == b' ') {
                Some(pos) => idx += pos + 1,
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        let end = line[idx..]
            .iter()
            .position(|&b| b == b' ')
            .map(|p| idx + p)
            .unwrap_or(line.len());
        let raw = &line[idx..end];
        let mut path: Vec<u8> = Vec::new();
        let mut q = 0usize;
        while q < raw.len() && path.len() < 255 {
            if raw[q] == b'\\'
                && q + 3 < raw.len()
                && (b'0'..=b'3').contains(&raw[q + 1])
                && raw[q + 2] != 0
                && raw[q + 3] != 0
            {
                let c = ((raw[q + 1] - b'0') << 6)
                    | (raw[q + 2].wrapping_sub(b'0') << 3)
                    | raw[q + 3].wrapping_sub(b'0');
                path.push(c);
                q += 4;
            } else {
                path.push(raw[q]);
                q += 1;
            }
        }
        let path_str = String::from_utf8_lossy(&path).into_owned();
        let db = dir.as_bytes();
        let matches_dir = path.len() >= db.len()
            && &path[..db.len()] == db
            && (path.len() == db.len() || path[db.len()] == b'/');
        if matches_dir || path_str == "/proc/sys/net/ipv4/ip_forward" {
            mp.push(path_str);
        }
    }
    mp
}

// --------------------------------------------------- stub dir helpers ---

/// `clean_legacy_stub_dir`: keep the legacy directory when an old service is
/// still alive there (its control pipe has a reader); otherwise unmount and
/// remove it.
pub fn clean_legacy_stub_dir(paths: &MvPaths, env: &mut dyn DaemonEnv, out: &mut Output) {
    let pipe = format!("{}/run/control.pipe", paths.legacy_stub_dir);
    if env.open_pipe_probe(&pipe) {
        return;
    }
    env.umount_tree(&paths.legacy_stub_dir, out);
    env.rm_rf(&paths.legacy_stub_dir);
}

/// `prepare_stub_dir`: every service start begins from an empty runtime dir.
pub fn prepare_stub_dir(paths: &MvPaths, env: &mut dyn DaemonEnv, out: &mut Output) {
    clean_legacy_stub_dir(paths, env, out);
    env.rm_rf(&paths.stub_dir);
    env.mkdir_p(&paths.stub_dir, 0o755);
    let run = paths.run_dir();
    let logs = paths.log_dir();
    env.mkdir_p(&run, 0o700);
    env.mkdir_p(&logs, 0o700);
    env.chmod(&run, 0o700);
    env.chmod(&logs, 0o700);
}

/// `cleanup_stub_dirs`: final cleanup of both runtime locations.
pub fn cleanup_stub_dirs(paths: &MvPaths, env: &mut dyn DaemonEnv, out: &mut Output) {
    clean_legacy_stub_dir(paths, env, out);
    env.rm_rf(&paths.stub_dir);
}

/// `kill_sub_loop`: kills a subscription updater shell of an older version
/// (a `service.sh` process recorded in `.sub_loop.pid`) and removes the pid
/// file.
pub fn kill_sub_loop(core: &ServiceCore, env: &mut dyn DaemonEnv) {
    let pidf = core.paths.sub_loop_pid_file();
    if let Some(b) = env.read_file(&pidf, 31) {
        if !b.is_empty() {
            let p = util::c_atoi(&String::from_utf8_lossy(&b));
            if p > 1 {
                let cmdpath = format!("/proc/{p}/cmdline");
                if let Some(mut cmd) = env.read_file(&cmdpath, 511) {
                    if !cmd.is_empty() {
                        for c in cmd.iter_mut() {
                            if *c == 0 {
                                *c = b' ';
                            }
                        }
                        if find_subslice(&cmd, b"service.sh").is_some() {
                            env.kill(p, 9); // SIGKILL
                            core.log
                                .log_msg(&format!("stop_svc: killed subscription loop pid {p}"));
                        }
                    }
                }
            }
        }
    }
    env.unlink(&pidf);
}

// --------------------------------------------------------- stop logic ---

/// `stop_one`: writes `stop_svc` into `<dir>/run/control.pipe` and waits for
/// the service to exit.  Returns 0 stopped / not running here, 1 failed;
/// `was_running` records whether a service was found.
pub fn stop_one_with(
    dir: &str,
    legacy: bool,
    env: &mut dyn DaemonEnv,
    out: &mut Output,
    was_running: &mut bool,
) -> i32 {
    let pipe = format!("{dir}/run/control.pipe");
    let pidf = format!("{dir}/run/control_loop.pid");
    let mut svc: i32 = 0;
    if let Some(b) = env.read_file(&pidf, 31) {
        if !b.is_empty() {
            svc = util::c_atoi(&String::from_utf8_lossy(&b));
        }
    }
    if svc == env.getpid() {
        svc = 0;
    }
    match env.write_stop_pipe(&pipe, b"stop_svc\n") {
        Err(e) => {
            if e == 2 || e == 6 {
                // ENOENT / ENXIO
                if e == 6 {
                    // stale leftovers of a dead service
                    if legacy {
                        env.umount_tree(dir, out);
                        env.rm_rf(dir);
                    } else {
                        env.rm_rf(dir);
                    }
                }
                return 0;
            }
            out.err(&format!("open {pipe}: {}\n", util::strerror(e)));
            return 1;
        }
        Ok(res) => {
            *was_running = true;
            if let StopPipeWrite::ShortWrite(e) = res {
                out.err(&format!("write {pipe}: {}\n", util::strerror(e)));
                return 1;
            }
        }
    }
    if svc > 1 {
        for _ in 0..300 {
            if env.pid_gone(svc) {
                out.out(&format!("service stopped ({dir})\n"));
                return 0;
            }
            env.sleep_ms(100);
        }
        out.err(&format!("service pid {svc} did not exit, killing it\n"));
        env.kill(svc, 9); // SIGKILL
        for _ in 0..50 {
            if env.pid_gone(svc) {
                break;
            }
            env.sleep_ms(100);
        }
        if legacy {
            env.umount_tree(dir, out);
        }
        env.rm_rf(dir);
        return 1;
    }
    env.sleep_ms(2000);
    out.out(&format!("stop requested ({dir})\n"));
    0
}

/// `service --stop`: stops the service at the current and the legacy
/// location; prints `service is not running` when neither was found.
pub fn service_stop_request_with(
    paths: &MvPaths,
    env: &mut dyn DaemonEnv,
    out: &mut Output,
) -> i32 {
    let mut running = false;
    let rc1 = stop_one_with(&paths.stub_dir, false, env, out, &mut running);
    let rc2 = stop_one_with(&paths.legacy_stub_dir, true, env, out, &mut running);
    if !running {
        out.out("service is not running\n");
    }
    rc1 | rc2
}

// -------------------------------------------------- boot / shutdown ---

/// `boot_thread`: the boot sequencer.  Out-of-scope hooks are called on
/// [`ServiceOps`] (stub = no-op/not implemented); `submit` writes plain
/// lines into the control FIFO (`control_submit`).
pub fn boot_sequence_with(
    core: &ServiceCore,
    env: &mut dyn DaemonEnv,
    submit: &mut dyn FnMut(&str),
) {
    let mut waited: u32 = 0;
    while !env.exists(RT_TABLES_PATH) && waited < 300 {
        env.sleep_ms(1000);
        waited += 1;
    }
    if !env.exists(RT_TABLES_PATH) {
        core.log.log_msg(&format!(
            "rt_tables never appeared after {waited}s; continuing anyway"
        ));
    }
    kill_sub_loop(core, env);
    let _ = core.ops.sub_update_start();
    let _ = core.ops.ensure_exclude_app_chain();
    let _ = core.ops.traffic_ctl_apply();
    let _ = core.ops.traffic_autostart();
    let _ = core.ops.release_traffic();
    submit("start_monitor");
    if !env.boot_completed() {
        let mut w: u32 = 0;
        while !env.boot_completed() && w < 600 {
            env.sleep_ms(1000);
            w += 1;
        }
        env.sleep_ms(5000);
    }
    if !env.exists("/dev/net/tun") {
        env.mknod_tun();
    }
    let cfg = core.paths.config_file();
    let enabled = core.paths.enabled_flag();
    if env.file_len(&cfg).map(|n| n > 0).unwrap_or(false) && env.exists(&enabled) {
        core.log.log_msg("restoring previous session");
        submit("start");
        submit("wait");
    }
    core.log.log_msg("boot sequence complete");
}

/// `service_shutdown` (`stop_svc`): tears everything down in the C order.
pub fn service_shutdown_with(core: &ServiceCore, env: &mut dyn DaemonEnv, out: &mut Output) {
    core.log.log_msg(&format!(
        "stop_svc: shutting down (moddir={})",
        core.paths.moddir
    ));
    let was_enabled = env.exists(&core.paths.enabled_flag());

    let _ = core.ops.sub_update_stop();
    let _ = core.ops.webui_stop();
    let _ = core.ops.iface_monitor_stop();
    let _ = core.ops.latency_monitor_stop();
    let _ = core.ops.apps_monitor_stop();

    {
        let _g = core.lock.lock().unwrap_or_else(|e| e.into_inner());
        let _ = core.ops.stop_xray();
        let _ = core.ops.remove_uid_rule();
        let _ = core.ops.remove_backup_rule();
        let _ = core.ops.release_traffic();
        let _ = core.ops.traffic_ctl_remove();
        let _ = core.ops.traffic_remove();
    }

    if was_enabled {
        env.write_file(&core.paths.enabled_flag(), b"");
    }
    core.tracker.untrack("xray");
    kill_sub_loop(core, env);

    core.log.log_msg("stop_svc: bye");
    cleanup_stub_dirs(&core.paths, env, out);
}

// --------------------------------------------------- control FIFO I/O ---

/// Real control FIFO handle (`g_fifo` opened `O_RDWR`).
pub struct ControlFifo {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fd: i32,
}

impl ControlFifo {
    /// Returns a `control_submit` closure writing into this FIFO fd.
    pub fn submitter(&self) -> Arc<dyn Fn(&str) + Send + Sync> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let fd = self.fd;
            Arc::new(move |cmd: &str| {
                let line = format!("{cmd}\n");
                // SAFETY: fd is the open control FIFO; line is valid.
                let _ = unsafe { libc::write(fd, line.as_ptr().cast(), line.len()) };
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            Arc::new(|_cmd: &str| {})
        }
    }

    /// `control_submit`: writes `"<cmd>\n"` into the FIFO.  The C buffer is
    /// 128 bytes (`snprintf(b, sizeof b, "%s\n", cmd)`), callers pass short
    /// commands.
    pub fn submit(&self, cmd: &str) -> bool {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let line = format!("{cmd}\n");
            // SAFETY: fd is open; line is a valid slice.
            let n = unsafe { libc::write(self.fd, line.as_ptr().cast(), line.len()) };
            n == line.len() as isize
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = cmd;
            false
        }
    }

    /// Blocking `read()` of the FIFO (opened O_RDWR so EOF never happens).
    fn read(&self, buf: &mut [u8]) -> Result<usize, i32> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: fd is open and buf is a valid writable slice.
            let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(5))
            } else {
                Ok(n as usize)
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = buf;
            Err(38)
        }
    }
}

/// `control_run_prepare` real part: creates the FIFO, opens it `O_RDWR`,
/// starts the executor, writes `control_loop.pid`.
pub fn control_prepare_real(
    core: &Arc<ServiceCore>,
    server: &mut Option<Arc<ControlServer>>,
) -> Result<ControlFifo, i32> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::ffi::CString;
        let pipe = core.paths.pipe_file();
        let Ok(c) = CString::new(pipe.as_str()) else {
            return Err(-1);
        };
        // SAFETY: c is a valid NUL-terminated path.
        unsafe {
            libc::unlink(c.as_ptr());
        }
        // SAFETY: c is a valid path; mode is scalar.
        let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
        if rc < 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if e != libc::EEXIST {
                core.log
                    .log_msg(&format!("mkfifo {pipe}: {}", util::strerror(e)));
                return Err(-1);
            }
        }
        // SAFETY: c is a valid path.
        unsafe {
            libc::chmod(c.as_ptr(), 0o600);
        }
        // SAFETY: c is a valid path; flags are scalar.
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(-1);
        }
        let srv = Arc::new(ControlServer::new(
            core.clone(),
            Arc::new(crate::service::control::FifoReplyTransport),
        ));
        if !srv.start_executor() {
            core.log.log_msg("control: cannot start executor");
            // SAFETY: fd is owned here on the error path.
            unsafe { libc::close(fd) };
            return Err(-1);
        }
        *server = Some(srv);
        let _ = util::write_file_fmt(
            &core.paths.control_loop_pid_file(),
            format_args!("{}\n", std::process::id() as i32),
        );
        Ok(ControlFifo { fd })
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (core, server);
        Err(-1)
    }
}

/// Control loop (`control_run`): reads lines from the FIFO, dispatches them
/// and on `stop_svc` stops the executor, shuts the service down and returns
/// 0.  Any read error returns -1.
pub fn control_run_real(
    server: &Arc<ControlServer>,
    core: &Arc<ServiceCore>,
    fifo: &ControlFifo,
    env: &mut dyn DaemonEnv,
    out: &mut Output,
) -> i32 {
    let mut lb = LineBuffer::new();
    let mut buf = [0u8; 1024];
    loop {
        match fifo.read(&mut buf) {
            Err(4) => continue, // EINTR
            Err(_) => return -1,
            Ok(0) => continue,
            Ok(n) => {
                for line in lb.feed(&buf[..n]) {
                    if server.handle_line(&line) {
                        server.stop_executor();
                        service_shutdown_with(core, env, out);
                        return 0;
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------- real entry ---

fn read_self_exe() -> String {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(p) = std::fs::read_link("/proc/self/exe") {
            return p.to_string_lossy().into_owned();
        }
    }
    std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Real `service` applet entry point (`run_service` in `service_main.c`).
pub fn run_service_real(args: &[String], out: &mut Output) -> i32 {
    let prog = args.first().map(String::as_str).unwrap_or("service");
    let self_exe = read_self_exe();
    let default_moddir = paths::moddir(&self_exe);
    let Some(opts) = parse_service_args(args, &default_moddir) else {
        service_usage(prog, out);
        return 2;
    };
    // External-app session cleanup (was the first lines of module/service.sh):
    // put the user's config back and drop the session's exclude list before
    // the daemon starts.
    let _ = crate::applets::module::restore_external_session(std::path::Path::new(
        crate::paths::DATADIR,
    ));
    let mut env = RealEnv::new();
    if opts.probe {
        run_probe_with(&mut RealProbeHooks, out);
        return 0;
    }
    let paths = MvPaths {
        moddir: opts.moddir.clone(),
        ..MvPaths::default()
    };
    if opts.stop {
        if real_euid() != 0 {
            out.err("must run as root\n");
            return 1;
        }
        return service_stop_request_with(&paths, &mut env, out);
    }
    if opts.netinfo {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::ffi::CString;
            if let Ok(c) = CString::new("/dev/null") {
                // SAFETY: c is a valid path; flags are scalar.
                let nul = unsafe { libc::open(c.as_ptr(), libc::O_WRONLY) };
                if nul >= 0 {
                    // SAFETY: dup2 duplicates onto stderr; fd values are valid.
                    unsafe {
                        libc::dup2(nul, 2);
                        libc::close(nul);
                    }
                }
            }
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let npaths = MvPaths {
                moddir: opts.moddir.clone(),
                ..MvPaths::default()
            };
            let (log, _sink) = ServiceLogger::capture();
            let daemon = crate::service::runtime::Daemon::new(
                npaths.clone(),
                log,
                Arc::new(ProcTracker::with_real()),
                Arc::new(LogBuffer::new()),
                Arc::new(SystemClock),
                Arc::new(crate::netlink::RealNetlink::new()),
                Arc::new(crate::xtables::LinuxKernel::new()),
                Arc::new(crate::service::runtime::RealHost::new()),
                self_exe.clone(),
            );
            let ops: Arc<dyn ServiceOps> = Arc::new(crate::service::real_ops::RealOps::new(daemon));
            let _ = ops.print_netinfo();
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let ops: Arc<dyn ServiceOps> = Arc::new(StubOps);
            let _ = ops.print_netinfo();
        }
        return 0;
    }
    if real_euid() != 0 {
        out.err("must run as root\n");
        return 1;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if !opts.fg {
        // SAFETY: fork(2) has no arguments; in the child we become a session
        // leader and detach stdio, the parent returns 0.
        let p = unsafe { libc::fork() };
        if p < 0 {
            return 1;
        }
        if p > 0 {
            return 0;
        }
        // SAFETY: setsid(2) has no arguments.
        unsafe {
            libc::setsid();
        }
        use std::ffi::CString;
        if let Ok(c) = CString::new("/dev/null") {
            // SAFETY: c is a valid path; dup2/close on owned fd.
            unsafe {
                let nul = libc::open(c.as_ptr(), libc::O_RDWR);
                if nul >= 0 {
                    libc::dup2(nul, 0);
                    libc::dup2(nul, 1);
                    libc::dup2(nul, 2);
                    if nul > 2 {
                        libc::close(nul);
                    }
                }
            }
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: signal(2) with scalar arguments; ignore SIGPIPE.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        }
    }

    let _ = env.mkdir_p(&paths.data_dir, 0o700);
    prepare_stub_dir(&paths, &mut env, out);
    env.clear_dir(&paths.override_dir());

    let ring = Arc::new(LogBuffer::new());
    let pipe = xraylog::init(ring.clone()).ok();
    let debug = prop_debug_with(&paths, &mut env);
    let logger = ServiceLogger::new();
    logger.open_log(&paths);
    if let Some(p) = &pipe {
        logger.attach_pipe(p.clone());
    }
    logger.set_debug(debug);
    logger.log_msg(&format!(
        "=== magic_v2ray service starting (debug={}, moddir={}) ===",
        if debug { 1 } else { 0 },
        paths.moddir
    ));

    #[cfg(any(target_os = "linux", target_os = "android"))]
    let (net, kernel, host): (
        Arc<dyn crate::netlink::NetlinkBackend>,
        Arc<dyn crate::xtables::Kernel + Send + Sync>,
        Arc<dyn crate::service::runtime::HostOps>,
    ) = (
        Arc::new(crate::netlink::RealNetlink::new()),
        Arc::new(crate::xtables::LinuxKernel::new()),
        Arc::new(crate::service::runtime::RealHost::new()),
    );
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let (net, kernel, host): (
        Arc<dyn crate::netlink::NetlinkBackend>,
        Arc<dyn crate::xtables::Kernel + Send + Sync>,
        Arc<dyn crate::service::runtime::HostOps>,
    ) = (
        Arc::new(crate::netlink::FakeNetlink::new()),
        Arc::new(crate::xtables::FakeKernel::new()),
        Arc::new(crate::service::runtime::FakeHost::new()),
    );
    let tracker = Arc::new(ProcTracker::with_real());
    let daemon = crate::service::runtime::Daemon::new(
        paths.clone(),
        logger.clone(),
        tracker.clone(),
        ring.clone(),
        Arc::new(SystemClock),
        net,
        kernel,
        host,
        self_exe.clone(),
    );
    let ops: Arc<dyn ServiceOps> = Arc::new(crate::service::real_ops::RealOps::new(daemon.clone()));
    let core = ServiceCore::new(
        paths.clone(),
        logger.clone(),
        tracker,
        ring,
        ops.clone(),
        Arc::new(SystemClock),
    );
    let mut server: Option<Arc<ControlServer>> = None;
    let fifo = match control_prepare_real(&core, &mut server) {
        Ok(f) => f,
        Err(_) => return 1,
    };
    let server = server.expect("server set on success");
    *daemon.control_submit.lock().unwrap() = Some(fifo.submitter());
    let _ = ops.webui_start();

    // Boot thread: submits into the FIFO, so the FIFO was created first.
    {
        let core_b = core.clone();
        let fifo_b = Arc::new(fifo);
        let fifo_boot = fifo_b.clone();
        let _ = std::thread::Builder::new()
            .name("boot".to_string())
            .spawn(move || {
                let mut env = RealEnv::new();
                let mut submit = |cmd: &str| {
                    let _ = fifo_boot.submit(cmd);
                };
                boot_sequence_with(&core_b, &mut env, &mut submit);
            });
        let rc = control_run_real(&server, &core, &fifo_b, &mut env, out);
        if rc == 0 {
            0
        } else {
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::control::{OpsError, OpsResult};
    use crate::service::log::CaptureSink;
    use crate::service::proc_track::{ProcExitCb, ProcTracker, ProcessProbe, Reaper};
    use std::collections::{HashMap, VecDeque};
    use std::fs;

    // ------------------------------------------------ test doubles ---

    struct FakeReaper {
        pending: std::sync::Mutex<HashMap<i32, Vec<ProcExitCb>>>,
    }
    impl FakeReaper {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                pending: std::sync::Mutex::new(HashMap::new()),
            })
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

    #[derive(Default)]
    struct FakeOps {
        calls: std::sync::Mutex<Vec<String>>,
    }
    impl FakeOps {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
        fn push(&self, s: &str) {
            self.calls.lock().unwrap().push(s.to_string());
        }
    }
    impl ServiceOps for FakeOps {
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
        fn release_traffic(&self) -> OpsResult {
            self.push("release_traffic");
            Ok(())
        }
        fn stop_xray(&self) -> OpsResult {
            self.push("stop_xray");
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
        fn iface_monitor_stop(&self) -> OpsResult {
            self.push("iface_monitor_stop");
            Ok(())
        }
        fn latency_monitor_stop(&self) -> OpsResult {
            self.push("latency_monitor_stop");
            Ok(())
        }
        fn apps_monitor_stop(&self) -> OpsResult {
            self.push("apps_monitor_stop");
            Ok(())
        }
        fn dns_refresh_prepare(&self) -> OpsResult {
            Err(OpsError::NotImplemented("dns_refresh_prepare"))
        }
    }

    struct FakeEnv {
        euid: u32,
        pid: i32,
        files: HashMap<String, Vec<u8>>,
        exists: HashMap<String, bool>,
        len: HashMap<String, u64>,
        dirs: Vec<(String, u32)>,
        chmods: Vec<(String, u32)>,
        cleared: Vec<String>,
        removed: Vec<String>,
        unlinked: Vec<String>,
        probes: HashMap<String, bool>,
        stop_pipe: HashMap<String, Result<StopPipeWrite, i32>>,
        umounted: Vec<String>,
        killed: Vec<(i32, i32)>,
        gone: HashMap<i32, VecDeque<bool>>,
        gone_default: bool,
        sleeps: Vec<u64>,
        boot_completed_plan: VecDeque<bool>,
        boot_completed_default: bool,
        written: Vec<(String, Vec<u8>)>,
        events: Vec<String>,
    }

    impl Default for FakeEnv {
        fn default() -> Self {
            Self {
                euid: 0,
                pid: 100,
                files: HashMap::new(),
                exists: HashMap::new(),
                len: HashMap::new(),
                dirs: Vec::new(),
                chmods: Vec::new(),
                cleared: Vec::new(),
                removed: Vec::new(),
                unlinked: Vec::new(),
                probes: HashMap::new(),
                stop_pipe: HashMap::new(),
                umounted: Vec::new(),
                killed: Vec::new(),
                gone: HashMap::new(),
                gone_default: false,
                sleeps: Vec::new(),
                boot_completed_plan: VecDeque::new(),
                boot_completed_default: true,
                written: Vec::new(),
                events: Vec::new(),
            }
        }
    }

    impl FakeEnv {
        fn set_file(&mut self, path: &str, data: &[u8]) {
            self.files.insert(path.to_string(), data.to_vec());
            self.exists.insert(path.to_string(), true);
            self.len.insert(path.to_string(), data.len() as u64);
        }
    }

    impl DaemonEnv for FakeEnv {
        fn euid(&mut self) -> u32 {
            self.euid
        }
        fn getpid(&mut self) -> i32 {
            self.pid
        }
        fn exists(&mut self, path: &str) -> bool {
            match self.exists.get(path) {
                Some(v) => *v,
                None => self.files.contains_key(path),
            }
        }
        fn file_len(&mut self, path: &str) -> Option<u64> {
            self.len
                .get(path)
                .copied()
                .or_else(|| self.files.get(path).map(|v| v.len() as u64))
        }
        fn read_file(&mut self, path: &str, cap: usize) -> Option<Vec<u8>> {
            let mut b = self.files.get(path)?.clone();
            b.truncate(cap.saturating_sub(1));
            Some(b)
        }
        fn write_file(&mut self, path: &str, data: &[u8]) -> bool {
            self.written.push((path.to_string(), data.to_vec()));
            self.set_file(path, data);
            self.events.push(format!("write:{path}"));
            true
        }
        fn mkdir_p(&mut self, path: &str, mode: u32) -> bool {
            self.dirs.push((path.to_string(), mode));
            self.events.push(format!("mkdir:{path}"));
            true
        }
        fn chmod(&mut self, path: &str, mode: u32) {
            self.chmods.push((path.to_string(), mode));
            self.events.push(format!("chmod:{path}"));
        }
        fn clear_dir(&mut self, path: &str) {
            self.cleared.push(path.to_string());
            self.events.push(format!("clear:{path}"));
        }
        fn rm_rf(&mut self, path: &str) {
            self.removed.push(path.to_string());
            self.events.push(format!("rm_rf:{path}"));
        }
        fn unlink(&mut self, path: &str) {
            self.unlinked.push(path.to_string());
            self.events.push(format!("unlink:{path}"));
        }
        fn open_pipe_probe(&mut self, path: &str) -> bool {
            self.probes.get(path).copied().unwrap_or(false)
        }
        fn write_stop_pipe(&mut self, path: &str, data: &[u8]) -> Result<StopPipeWrite, i32> {
            self.events.push(format!("stop_pipe:{path}"));
            match self.stop_pipe.get(path).cloned() {
                Some(r) => r,
                None => {
                    let _ = data;
                    Ok(StopPipeWrite::Written)
                }
            }
        }
        fn umount_tree(&mut self, dir: &str, _out: &mut Output) {
            self.umounted.push(dir.to_string());
            self.events.push(format!("umount:{dir}"));
        }
        fn mknod_tun(&mut self) -> bool {
            self.events.push("mknod_tun".to_string());
            true
        }
        fn kill(&mut self, pid: i32, sig: i32) -> bool {
            self.killed.push((pid, sig));
            self.events.push(format!("kill:{pid}:{sig}"));
            true
        }
        fn pid_gone(&mut self, pid: i32) -> bool {
            if let Some(q) = self.gone.get_mut(&pid) {
                q.pop_front().unwrap_or(self.gone_default)
            } else {
                self.gone_default
            }
        }
        fn sleep_ms(&mut self, ms: u64) {
            self.sleeps.push(ms);
        }
        fn boot_completed(&mut self) -> bool {
            self.boot_completed_plan
                .pop_front()
                .unwrap_or(self.boot_completed_default)
        }
    }

    struct TestCore {
        core: Arc<ServiceCore>,
        ops: Arc<FakeOps>,
        log: Arc<CaptureSink>,
        paths: MvPaths,
        tracker: Arc<ProcTracker>,
        root: std::path::PathBuf,
    }
    impl Drop for TestCore {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    fn test_core(tag: &str) -> TestCore {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "mv2r_daemon_{}_{}_{}",
            tag,
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let paths = MvPaths::for_test(&root.to_string_lossy());
        let ops = Arc::new(FakeOps::default());
        let (logger, log) = ServiceLogger::capture();
        let tracker = Arc::new(ProcTracker::new(FakeReaper::new(), Arc::new(NoProbe)));
        let xlog = Arc::new(LogBuffer::new());
        xlog.init();
        let core = ServiceCore::new(
            paths.clone(),
            logger,
            tracker.clone(),
            xlog,
            ops.clone(),
            Arc::new(SystemClock),
        );
        TestCore {
            core,
            ops,
            log,
            paths,
            tracker,
            root,
        }
    }

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    // ------------------------------------------------- args / usage ---

    #[test]
    fn parse_service_args_table() {
        let d = parse_service_args(&args(&["service"]), "/mod").unwrap();
        assert_eq!(
            d,
            ServiceOptions {
                fg: false,
                probe: false,
                netinfo: false,
                stop: false,
                moddir: "/mod".to_string()
            }
        );
        let d = parse_service_args(
            &args(&["service", "-m", "/a", "-f", "-p", "--netinfo", "--stop"]),
            "/mod",
        )
        .unwrap();
        assert_eq!(d.moddir, "/a");
        assert!(d.fg && d.probe && d.netinfo && d.stop);
        // Last -m wins.
        let d = parse_service_args(&args(&["service", "-m", "/a", "-m", "/b"]), "/mod").unwrap();
        assert_eq!(d.moddir, "/b");
        // -m consumes the next token even if it looks like a flag.
        let d = parse_service_args(&args(&["service", "-m", "-f"]), "/mod").unwrap();
        assert_eq!(d.moddir, "-f");
        assert!(!d.fg);
        for bad in [
            vec!["service", "-m"],
            vec!["service", "-x"],
            vec!["service", "--"],
            vec!["service", "junk"],
            vec!["service", "-f", "-m"],
        ] {
            let a: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(parse_service_args(&a, "/mod").is_none(), "{bad:?}");
        }
    }

    #[test]
    fn service_usage_text_matches_c() {
        let mut out = Output::new();
        service_usage("service", &mut out);
        assert!(out.stdout.is_empty());
        assert_eq!(
            out.stderr_lossy(),
            "usage: xhuskydg_helper service [-m MODDIR] [-f] [-p] [--netinfo] [--stop]\n  -m  module dir (default: parent of the dir holding this binary)\n  -f  stay in foreground\n  --stop  stop the running service (xray, monitors, routing rules, mounts)\n  -p  probe xtables access and print diagnostics, then exit\n  --netinfo  print the interface xray's uid routes to, with its IPv4/IPv6 addresses, then exit\n"
        );
    }

    #[test]
    fn module_prop_debug_parsing() {
        assert!(prop_debug_from_bytes(b"debug=1\n"));
        assert!(prop_debug_from_bytes(b"id=magic\ndebug=1\nname=x\n"));
        assert!(!prop_debug_from_bytes(b"debug=0\n"));
        assert!(!prop_debug_from_bytes(b"debug=0\ndebug=1\n"));
        // u_trim strips leading/trailing whitespace before the check.
        assert!(prop_debug_from_bytes(b"\n\n  debug=1  \n"));
        assert!(!prop_debug_from_bytes(b"xdebug=1\n"));
    }

    #[test]
    fn prop_debug_with_reads_module_prop() {
        let t = test_core("prop");
        let mut env = FakeEnv::default();
        assert!(!prop_debug_with(&t.paths, &mut env));
        env.set_file(
            &format!("{}/module.prop", t.paths.moddir),
            b"id=magic\ndebug=1\n",
        );
        assert!(prop_debug_with(&t.paths, &mut env));
    }

    // ------------------------------------------------------ probe ---

    struct FakeProbe {
        uid: u32,
        euid: u32,
        files: HashMap<String, Vec<u8>>,
        tables: HashMap<(Family, String), Result<(), i32>>,
        diags: HashMap<(Family, String), String>,
        exists: HashMap<String, bool>,
    }
    impl ProbeHooks for FakeProbe {
        fn uid(&mut self) -> u32 {
            self.uid
        }
        fn euid(&mut self) -> u32 {
            self.euid
        }
        fn read_file(&mut self, path: &str, cap: usize) -> Option<Vec<u8>> {
            let mut b = self.files.get(path)?.clone();
            b.truncate(cap.saturating_sub(1));
            Some(b)
        }
        fn begin_table(&mut self, family: Family, table: &str) -> Result<(), i32> {
            self.tables
                .get(&(family, table.to_string()))
                .cloned()
                .unwrap_or(Ok(()))
        }
        fn diagnose(&mut self, family: Family, table: &str) -> String {
            self.diags
                .get(&(family, table.to_string()))
                .cloned()
                .unwrap_or_default()
        }
        fn exists(&mut self, path: &str) -> bool {
            self.exists.get(path).copied().unwrap_or(false)
        }
    }

    #[test]
    fn probe_output_all_ok() {
        let mut p = FakeProbe {
            uid: 0,
            euid: 0,
            files: HashMap::new(),
            tables: HashMap::new(),
            diags: HashMap::new(),
            exists: HashMap::new(),
        };
        p.files.insert(
            "/proc/self/attr/current".to_string(),
            b"u:r:su:s0\n".to_vec(),
        );
        p.files.insert(
            "/proc/self/status".to_string(),
            b"Name:\tx\nCapEff:\t000001ffffffffff\nCapPrm:\tx\n".to_vec(),
        );
        let mut out = Output::new();
        run_probe_with(&mut p, &mut out);
        let s = out.stdout_lossy();
        let expected = "uid=0 euid=0\nselinux=u:r:su:s0\nCapEff:\t000001ffffffffff\niptables  raw    ok\niptables  mangle ok\niptables  nat    ok\niptables  filter ok\nip6tables raw    ok\nip6tables mangle ok\nip6tables nat    ok\nip6tables filter ok\nxtables lock /system/etc/xtables.lock: absent\n";
        assert_eq!(s, expected);
        assert!(out.stderr.is_empty());
    }

    #[test]
    fn probe_failures_and_eproto_diagnostics() {
        let mut p = FakeProbe {
            uid: 1000,
            euid: 1000,
            files: HashMap::new(),
            tables: HashMap::new(),
            diags: HashMap::new(),
            exists: HashMap::new(),
        };
        p.tables.insert((Family::V4, "mangle".to_string()), Err(1));
        p.tables.insert((Family::V4, "nat".to_string()), Err(71));
        p.diags
            .insert((Family::V4, "nat".to_string()), "entry #3 bad".to_string());
        p.tables.insert((Family::V6, "filter".to_string()), Err(71));
        p.diags
            .insert((Family::V6, "filter".to_string()), "v6 diag".to_string());
        p.exists.insert(MV_XTABLES_LOCK.to_string(), true);
        let mut out = Output::new();
        run_probe_with(&mut p, &mut out);
        let s = out.stdout_lossy();
        assert!(s.starts_with("uid=1000 euid=1000\n"));
        assert!(!s.contains("selinux="));
        assert!(!s.contains("CapEff"));
        assert!(s.contains("iptables  mangle FAIL: Operation not permitted\n"));
        assert!(s.contains("iptables  nat    FAIL: Protocol error\n    -> entry #3 bad\n"));
        assert!(s.contains("ip6tables filter FAIL: Protocol error\n    -> v6 diag\n"));
        assert!(s.ends_with("xtables lock /system/etc/xtables.lock: present\n"));
        // Non-EPROTO failures do not call diagnose.
        assert_eq!(s.matches("->").count(), 2);
    }

    // ------------------------------------------------- mountinfo ---

    #[test]
    fn mountinfo_parser_filters_and_decodes() {
        let mi = b"1 0 0:1 / / rw - rootfs rootfs rw\n\
2 1 0:2 / /dev/sysctl_stubs rw - tmpfs tmpfs rw\n\
3 1 0:3 / /dev/sysctl_stubs/run/foo\\040bar rw - tmpfs tmpfs rw\n\
4 1 0:4 / /dev/sysctl_stubsx rw - tmpfs tmpfs rw\n\
5 1 0:5 / /proc/sys/net/ipv4/ip_forward rw - proc proc rw\n\
6 1 0:6 / /other rw - tmpfs tmpfs rw\n";
        let targets = parse_umount_targets(mi, "/dev/sysctl_stubs");
        assert_eq!(
            targets,
            vec![
                "/dev/sysctl_stubs".to_string(),
                "/dev/sysctl_stubs/run/foo bar".to_string(),
                "/proc/sys/net/ipv4/ip_forward".to_string()
            ]
        );
        // Non-matching sibling with common prefix is excluded (path[sl] != '/').
        assert_eq!(parse_umount_targets(mi, "/dev/sysctl").len(), 1); // only ip_forward
                                                                      // Lines with fewer than 5 fields are skipped; empty lines skipped.
        let short = b"\n1 2 3\n1 2 3 4\n1 2 3 4 /x\n";
        assert_eq!(parse_umount_targets(short, "/x"), vec!["/x".to_string()]);
        // Octal escapes including \134 (backslash) and \011.
        let esc = b"1 2 3 4 /a/b\\134c\\011d\n";
        assert_eq!(
            parse_umount_targets(esc, "/a"),
            vec!["/a/b\\c\td".to_string()]
        );
        // Cap of 256 entries.
        let mut many = Vec::new();
        for i in 0..300 {
            many.extend_from_slice(format!("{i} 0 0:1 / /t/{i} rw - x y rw\n").as_bytes());
        }
        assert_eq!(parse_umount_targets(&many, "/t").len(), 256);
    }

    // ------------------------------------------------- stop logic ---

    fn stop_paths(root: &str) -> MvPaths {
        MvPaths::for_test(root)
    }

    #[test]
    fn stop_one_open_errors_and_stale_cleanup() {
        let dir = "/mnt/runtime/magicv2ray";
        // ENOENT: nothing running, no cleanup.
        let mut env = FakeEnv::default();
        env.stop_pipe
            .insert(format!("{dir}/run/control.pipe"), Err(2));
        let mut out = Output::new();
        let mut running = false;
        assert_eq!(
            stop_one_with(dir, false, &mut env, &mut out, &mut running),
            0
        );
        assert!(!running);
        assert!(env.removed.is_empty());
        assert!(out.stdout.is_empty() && out.stderr.is_empty());

        // ENXIO: stale leftovers -> rm_rf (current).
        let mut env = FakeEnv::default();
        env.stop_pipe
            .insert(format!("{dir}/run/control.pipe"), Err(6));
        let mut out = Output::new();
        let mut running = false;
        assert_eq!(
            stop_one_with(dir, false, &mut env, &mut out, &mut running),
            0
        );
        assert!(!running);
        assert_eq!(env.removed, vec![dir.to_string()]);
        assert!(env.umounted.is_empty());

        // ENXIO legacy: umount then rm_rf.
        let mut env = FakeEnv::default();
        env.stop_pipe
            .insert(format!("{dir}/run/control.pipe"), Err(6));
        let mut out = Output::new();
        let mut running = false;
        assert_eq!(
            stop_one_with(dir, true, &mut env, &mut out, &mut running),
            0
        );
        assert_eq!(env.umounted, vec![dir.to_string()]);
        assert_eq!(env.removed, vec![dir.to_string()]);

        // Other open error -> stderr + rc 1.
        let mut env = FakeEnv::default();
        env.stop_pipe
            .insert(format!("{dir}/run/control.pipe"), Err(13));
        let mut out = Output::new();
        let mut running = false;
        assert_eq!(
            stop_one_with(dir, false, &mut env, &mut out, &mut running),
            1
        );
        assert!(!running);
        assert_eq!(
            out.stderr_lossy(),
            format!("open {dir}/run/control.pipe: Permission denied\n")
        );

        // Short write -> was_running true, stderr, rc 1.
        let mut env = FakeEnv::default();
        env.stop_pipe.insert(
            format!("{dir}/run/control.pipe"),
            Ok(StopPipeWrite::ShortWrite(32)),
        );
        let mut out = Output::new();
        let mut running = false;
        assert_eq!(
            stop_one_with(dir, false, &mut env, &mut out, &mut running),
            1
        );
        assert!(running);
        assert_eq!(
            out.stderr_lossy(),
            format!("write {dir}/run/control.pipe: Broken pipe\n")
        );
    }

    #[test]
    fn stop_one_with_pid_and_best_effort() {
        let dir = "/run_dir";
        // No pid file -> best effort sleep(2s) + message.
        let mut env = FakeEnv::default();
        let mut out = Output::new();
        let mut running = false;
        assert_eq!(
            stop_one_with(dir, false, &mut env, &mut out, &mut running),
            0
        );
        assert!(running);
        assert_eq!(env.sleeps, vec![2000]);
        assert_eq!(out.stdout_lossy(), "stop requested (/run_dir)\n");
        assert_eq!(env.events, vec!["stop_pipe:/run_dir/run/control.pipe"]);

        // Pid == own pid is ignored -> best effort branch.
        let mut env = FakeEnv::default();
        env.pid = 100;
        env.set_file("/run_dir/run/control_loop.pid", b"100\n");
        let mut out = Output::new();
        let mut running = false;
        assert_eq!(
            stop_one_with(dir, false, &mut env, &mut out, &mut running),
            0
        );
        assert_eq!(out.stdout_lossy(), "stop requested (/run_dir)\n");

        // pid exits after 2 polls -> waits 2*100ms, prints "service stopped".
        let mut env = FakeEnv::default();
        env.set_file("/run_dir/run/control_loop.pid", b"77\n");
        env.gone
            .insert(77, VecDeque::from(vec![false, false, true]));
        let mut out = Output::new();
        let mut running = false;
        assert_eq!(
            stop_one_with(dir, false, &mut env, &mut out, &mut running),
            0
        );
        assert!(running);
        assert_eq!(env.sleeps, vec![100, 100]);
        assert_eq!(out.stdout_lossy(), "service stopped (/run_dir)\n");

        // pid never exits -> 300 polls, kill, 50 waits, cleanup, rc 1.
        let mut env = FakeEnv::default();
        env.set_file("/run_dir/run/control_loop.pid", b"88\n");
        env.gone_default = false;
        let mut out = Output::new();
        let mut running = false;
        assert_eq!(
            stop_one_with(dir, true, &mut env, &mut out, &mut running),
            1
        );
        assert_eq!(env.sleeps.len(), 300 + 50);
        assert_eq!(env.killed, vec![(88, 9)]);
        assert_eq!(
            out.stderr_lossy(),
            "service pid 88 did not exit, killing it\n"
        );
        assert_eq!(env.umounted, vec![dir.to_string()]);
        assert_eq!(env.removed, vec![dir.to_string()]);
        assert_eq!(out.stdout, b"");
    }

    #[test]
    fn stop_request_covers_current_and_legacy() {
        let root = std::env::temp_dir().join(format!("mv2r_stopreq_{}", std::process::id()));
        let paths = stop_paths(&root.to_string_lossy());
        // Neither pipe open -> prints "service is not running".
        let mut env = FakeEnv::default();
        env.stop_pipe.insert(paths.pipe_file(), Err(2));
        env.stop_pipe.insert(
            format!("{}/run/control.pipe", paths.legacy_stub_dir),
            Err(2),
        );
        let mut out = Output::new();
        assert_eq!(service_stop_request_with(&paths, &mut env, &mut out), 0);
        assert_eq!(out.stdout_lossy(), "service is not running\n");
        // Current running (no pid) -> sleep 2s; legacy ENOENT -> no extra message.
        let mut env = FakeEnv::default();
        env.stop_pipe
            .insert(paths.pipe_file(), Ok(StopPipeWrite::Written));
        env.stop_pipe.insert(
            format!("{}/run/control.pipe", paths.legacy_stub_dir),
            Err(2),
        );
        let mut out = Output::new();
        assert_eq!(service_stop_request_with(&paths, &mut env, &mut out), 0);
        assert_eq!(
            out.stdout_lossy(),
            format!("stop requested ({})\n", paths.stub_dir)
        );
        // One fails, one succeeds -> rc 1, running true.
        let mut env = FakeEnv::default();
        env.stop_pipe.insert(paths.pipe_file(), Err(13));
        env.stop_pipe.insert(
            format!("{}/run/control.pipe", paths.legacy_stub_dir),
            Ok(StopPipeWrite::Written),
        );
        let mut out = Output::new();
        assert_eq!(service_stop_request_with(&paths, &mut env, &mut out), 1);
        assert!(out.stdout_lossy().contains("stop requested"));
        let _ = fs::remove_dir_all(&root);
    }

    // ---------------------------------------------- stub dir prep ---

    #[test]
    fn prepare_and_cleanup_stub_dirs() {
        let paths = MvPaths::for_test("/root");
        // Legacy alive: probe succeeds -> legacy untouched.
        let mut env = FakeEnv::default();
        env.probes
            .insert(format!("{}/run/control.pipe", paths.legacy_stub_dir), true);
        let mut out = Output::new();
        prepare_stub_dir(&paths, &mut env, &mut out);
        assert!(env.umounted.is_empty());
        assert_eq!(env.removed, vec![paths.stub_dir.clone()]);
        assert_eq!(
            env.dirs,
            vec![
                (paths.stub_dir.clone(), 0o755),
                (paths.run_dir(), 0o700),
                (paths.log_dir(), 0o700)
            ]
        );
        assert_eq!(
            env.chmods,
            vec![(paths.run_dir(), 0o700), (paths.log_dir(), 0o700)]
        );
        assert_eq!(
            env.events,
            vec![
                "rm_rf:/root/stub".to_string(),
                "mkdir:/root/stub".to_string(),
                "mkdir:/root/stub/run".to_string(),
                "mkdir:/root/stub/logs".to_string(),
                "chmod:/root/stub/run".to_string(),
                "chmod:/root/stub/logs".to_string()
            ]
        );

        // Legacy dead: unmount + rm legacy, then stub prep.
        let mut env = FakeEnv::default();
        let mut out = Output::new();
        prepare_stub_dir(&paths, &mut env, &mut out);
        assert_eq!(env.umounted, vec![paths.legacy_stub_dir.clone()]);
        assert_eq!(
            env.removed,
            vec![paths.legacy_stub_dir.clone(), paths.stub_dir.clone()]
        );
        // cleanup removes both unless legacy alive.
        let mut env = FakeEnv::default();
        cleanup_stub_dirs(&paths, &mut env, &mut out);
        assert_eq!(env.umounted.len(), 1);
        assert_eq!(env.removed.len(), 2);
        let mut env = FakeEnv::default();
        env.probes
            .insert(format!("{}/run/control.pipe", paths.legacy_stub_dir), true);
        cleanup_stub_dirs(&paths, &mut env, &mut out);
        assert!(env.umounted.is_empty());
        assert_eq!(env.removed, vec![paths.stub_dir.clone()]);
    }

    // ------------------------------------------------ sub loop ---

    #[test]
    fn kill_sub_loop_kills_only_service_sh() {
        let t = test_core("subloop");
        let pidf = t.paths.sub_loop_pid_file();
        let mut env = FakeEnv::default();
        env.set_file(&pidf, b"123\n");
        env.set_file("/proc/123/cmdline", b"sh\0service.sh\0");
        kill_sub_loop(&t.core, &mut env);
        assert_eq!(env.killed, vec![(123, 9)]);
        assert_eq!(env.unlinked, vec![pidf.clone()]);
        assert!(t
            .log
            .text()
            .contains("[service] stop_svc: killed subscription loop pid 123\n"));

        // cmdline without service.sh -> no kill.
        let mut env = FakeEnv::default();
        env.set_file(&pidf, b"123");
        env.set_file("/proc/123/cmdline", b"sh\0other.sh\0");
        kill_sub_loop(&t.core, &mut env);
        assert!(env.killed.is_empty());
        assert_eq!(env.unlinked, vec![pidf.clone()]);

        // pid <= 1 -> no cmdline read, still unlink.
        let mut env = FakeEnv::default();
        env.set_file(&pidf, b"1\n");
        kill_sub_loop(&t.core, &mut env);
        assert!(env.killed.is_empty());
        assert_eq!(env.unlinked, vec![pidf.clone()]);

        // Missing pid file -> just unlink.
        let mut env = FakeEnv::default();
        kill_sub_loop(&t.core, &mut env);
        assert_eq!(env.unlinked, vec![pidf]);
    }

    // ------------------------------------------------ boot flow ---

    #[test]
    fn boot_sequence_full_flow() {
        let t = test_core("boot");
        let mut env = FakeEnv::default();
        env.exists.insert(RT_TABLES_PATH.to_string(), true);
        env.boot_completed_default = true;
        env.exists.insert("/dev/net/tun".to_string(), true);
        env.set_file(&t.paths.config_file(), b"{}");
        env.set_file(&t.paths.enabled_flag(), b"");
        let mut submits = Vec::new();
        let mut submit = |cmd: &str| submits.push(cmd.to_string());
        boot_sequence_with(&t.core, &mut env, &mut submit);
        assert_eq!(
            t.ops.calls(),
            vec![
                "sub_update_start",
                "ensure_exclude_app_chain",
                "traffic_ctl_apply",
                "traffic_autostart",
                "release_traffic"
            ]
        );
        assert_eq!(submits, vec!["start_monitor", "start", "wait"]);
        assert!(t
            .log
            .text()
            .contains("[service] restoring previous session\n"));
        assert!(t.log.text().ends_with("[service] boot sequence complete\n"));
        assert!(env.unlinked.contains(&t.paths.sub_loop_pid_file()));
        assert!(env.sleeps.is_empty());
    }

    #[test]
    fn boot_sequence_waits_mknods_and_skips_restore_when_disabled() {
        let t = test_core("boot2");
        let mut env = FakeEnv::default();
        env.exists.insert(RT_TABLES_PATH.to_string(), true);
        // boot_completed false twice, then true: 1s sleep + 5s settle.
        env.boot_completed_plan = VecDeque::from(vec![false, false, true]);
        env.boot_completed_default = true;
        // /dev/net/tun absent -> mknod; config present but enabled flag absent.
        env.set_file(&t.paths.config_file(), b"{}");
        env.exists.insert(t.paths.enabled_flag(), false);
        let mut submits = Vec::new();
        let mut submit = |cmd: &str| submits.push(cmd.to_string());
        boot_sequence_with(&t.core, &mut env, &mut submit);
        assert_eq!(submits, vec!["start_monitor"]);
        assert!(env.events.contains(&"mknod_tun".to_string()));
        assert_eq!(env.sleeps, vec![1000, 5000]);
        assert!(!t.log.text().contains("restoring previous session"));

        // Empty config does not restore even if enabled exists.
        let t = test_core("boot3");
        let mut env = FakeEnv::default();
        env.exists.insert(RT_TABLES_PATH.to_string(), true);
        env.exists.insert("/dev/net/tun".to_string(), true);
        env.set_file(&t.paths.config_file(), b"");
        env.set_file(&t.paths.enabled_flag(), b"");
        let mut submits = Vec::new();
        let mut submit = |cmd: &str| submits.push(cmd.to_string());
        boot_sequence_with(&t.core, &mut env, &mut submit);
        assert_eq!(submits, vec!["start_monitor"]);
    }

    #[test]
    fn boot_sequence_waits_for_rt_tables_with_warning() {
        let t = test_core("boot4");
        let mut env = FakeEnv::default();
        env.exists.insert("/dev/net/tun".to_string(), true);
        let mut submits = Vec::new();
        let mut submit = |cmd: &str| submits.push(cmd.to_string());
        boot_sequence_with(&t.core, &mut env, &mut submit);
        // 300 sleeps polling rt_tables.
        assert_eq!(env.sleeps.iter().filter(|&&s| s == 1000).count(), 300);
        assert!(t
            .log
            .text()
            .contains("[service] rt_tables never appeared after 300s; continuing anyway\n"));
        // Wait, boot_completed in FakeEnv default true, so no more sleeps.
        assert_eq!(submits, vec!["start_monitor"]);
    }

    // ----------------------------------------------- shutdown ---

    #[test]
    fn shutdown_tears_down_in_order_and_preserves_enabled_flag() {
        let t = test_core("shutdown");
        t.tracker.track_pid(555, "xray", None);
        t.core.log.log_msg("pre");
        let mut env = FakeEnv::default();
        env.set_file(&t.paths.enabled_flag(), b"");
        let mut out = Output::new();
        service_shutdown_with(&t.core, &mut env, &mut out);
        assert_eq!(
            t.ops.calls(),
            vec![
                "sub_update_stop",
                "webui_stop",
                "iface_monitor_stop",
                "latency_monitor_stop",
                "apps_monitor_stop",
                "stop_xray",
                "remove_uid_rule",
                "remove_backup_rule",
                "release_traffic",
                "traffic_ctl_remove",
                "traffic_remove"
            ]
        );
        assert_eq!(t.tracker.pid("xray"), 0);
        assert_eq!(env.written, vec![(t.paths.enabled_flag(), Vec::new())]);
        assert_eq!(
            env.removed,
            vec![t.paths.legacy_stub_dir.clone(), t.paths.stub_dir.clone()]
        );
        let log = t.log.text();
        assert!(log.contains(&format!(
            "[service] stop_svc: shutting down (moddir={})\n",
            t.paths.moddir
        )));
        assert!(log.ends_with("[service] stop_svc: bye\n"));
        assert!(env.unlinked.contains(&t.paths.sub_loop_pid_file()));

        // Not enabled: no enabled flag rewrite.
        let t2 = test_core("shutdown2");
        let mut env = FakeEnv::default();
        let mut out = Output::new();
        service_shutdown_with(&t2.core, &mut env, &mut out);
        assert!(env.written.is_empty());
    }

    #[test]
    fn bootstrap_paths_real_fs_smoke() {
        // Exercise the real filesystem helpers through RealEnv on a scratch dir.
        let t = test_core("realenv");
        let root = t.root.to_string_lossy().into_owned();
        let mut env = RealEnv::new();
        let p = MvPaths::for_test(&root);
        env.mkdir_p(&p.data_dir, 0o700);
        assert!(env.exists(&p.data_dir));
        env.write_file(&p.config_file(), b"{}");
        assert_eq!(env.file_len(&p.config_file()), Some(2));
        env.write_file(&t.paths.config_file(), b"{\"a\":1}");
        assert_eq!(
            env.read_file(&t.paths.config_file(), 100).unwrap(),
            b"{\"a\":1}"
        );
        env.clear_dir(&p.data_dir);
        assert!(!env.exists(&p.config_file()));
        env.rm_rf(&p.data_dir);
        assert!(!env.exists(&p.data_dir));
    }
}
