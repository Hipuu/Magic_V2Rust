//! `vpnrun` applet, ported from `native/jni/vpnrun.cpp`.
//!
//! Non-root mode glue: `vpnrun <abstract-socket-name> <program> [args...]`
//! connects to the app's abstract Unix socket, receives the tun fd (and an
//! optional DNS fd) over `SCM_RIGHTS`, publishes them as `XRAY_TUN_FD` and
//! `MV_DNS_SYSTEM_FD`, clears `FD_CLOEXEC` and `execv()`s the verified
//! program.

use super::Output;
use crate::service::util;

/// `sizeof(sockaddr_un.sun_path)` on Linux/Android.
pub const SUN_PATH_LEN: usize = 108;
/// `SOL_SOCKET` value on Linux/Android.
pub const SOL_SOCKET: i32 = 1;
/// `SCM_RIGHTS` value on Linux/Android.
pub const SCM_RIGHTS: i32 = 1;
/// `CMSG_ALIGN(sizeof(struct cmsghdr))` on 64-bit Linux/Android.
pub const CMSG_LEN0_64: usize = 16;
/// `CMSG_LEN(sizeof(int))` on 64-bit Linux/Android.
pub const CMSG_LEN_INT_64: usize = 20;

/// One received control message (`cmsghdr` + integer fds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScmRights {
    pub level: i32,
    pub ctype: i32,
    pub cmsg_len: usize,
    pub fds: Vec<i32>,
}

/// One `recvmsg` result: the single payload byte + control messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VpnMsg {
    pub byte: u8,
    pub messages: Vec<ScmRights>,
}

/// Extracts the tun fd and optional DNS fd from received control messages,
/// reproducing the C loop exactly: first `SOL_SOCKET`/`SCM_RIGHTS` message
/// with `cmsg_len >= CMSG_LEN(sizeof(int))` decides; up to two fds are read.
pub fn extract_tun_fds_with(
    messages: &[ScmRights],
    cmsg_len0: usize,
) -> (Option<i32>, Option<i32>) {
    let cmsg_len_int = cmsg_len0 + 4;
    for m in messages {
        if m.level == SOL_SOCKET && m.ctype == SCM_RIGHTS && m.cmsg_len >= cmsg_len_int {
            let nbytes = m.cmsg_len - cmsg_len0;
            let mut nfds = nbytes / 4;
            if nfds > 2 {
                nfds = 2;
            }
            let mut fds = [-1i32; 2];
            if nfds >= 1 {
                fds[0] = m.fds.first().copied().unwrap_or(-1);
            }
            if nfds >= 2 {
                fds[1] = m.fds.get(1).copied().unwrap_or(-1);
            }
            return (
                if fds[0] >= 0 { Some(fds[0]) } else { None },
                if fds[1] >= 0 { Some(fds[1]) } else { None },
            );
        }
    }
    (None, None)
}

/// Default 64-bit extraction.
pub fn extract_tun_fds(messages: &[ScmRights]) -> (Option<i32>, Option<i32>) {
    extract_tun_fds_with(messages, CMSG_LEN0_64)
}

/// OS backend for vpnrun.
pub trait VpnRunBackend {
    fn verify(&mut self, cmd: &str) -> Result<String, String>;
    fn open_socket(&mut self) -> Result<(), i32>;
    /// One connect attempt to the abstract socket; returns errno on failure.
    fn connect_once(&mut self, name: &str) -> Result<(), i32>;
    fn sleep_ms(&mut self, ms: u64);
    fn recv_fds(&mut self) -> Result<VpnMsg, i32>;
    fn close_socket(&mut self);
    /// `fcntl(fd, F_GETFD)` + `F_SETFD` clearing `FD_CLOEXEC`; returns the
    /// original `F_GETFD` result (ignored by the caller like C).
    fn clear_cloexec(&mut self, fd: i32) -> i32;
    fn setenv(&mut self, key: &str, value: &str);
    fn unsetenv(&mut self, key: &str);
    /// `execv(program, args)` (args[0] is the child's argv[0]); returns errno.
    fn execv(&mut self, program: &str, args: &[String]) -> i32;
    /// `CMSG_ALIGN(sizeof(struct cmsghdr))` of the platform.
    fn cmsg_align(&mut self) -> usize {
        CMSG_LEN0_64
    }
    fn strerror(&mut self, errno: i32) -> String {
        util::strerror(errno)
    }
}

const ECONNREFUSED: i32 = 111;
const ENOENT: i32 = 2;
const EINTR: i32 = 4;

/// Runs the applet with an injected backend.
pub fn run_with(args: &[String], backend: &mut dyn VpnRunBackend, out: &mut Output) -> i32 {
    if args.len() < 3 {
        out.err("usage: vpnrun <abstract-socket-name> <program> [args...]\n");
        return 2;
    }
    let program = match backend.verify(&args[2]) {
        Ok(p) => p,
        Err(why) => {
            out.err(&format!("vpnrun: {why}\n"));
            return 126;
        }
    };
    let name = &args[1];
    let nl = name.len();
    if nl == 0 || nl + 1 > SUN_PATH_LEN {
        out.err("vpnrun: bad socket name\n");
        return 2;
    }
    if let Err(e) = backend.open_socket() {
        out.err(&format!("vpnrun: socket: {}\n", backend.strerror(e)));
        return 1;
    }
    let mut tries: u32 = 0;
    loop {
        match backend.connect_once(name) {
            Ok(()) => break,
            Err(e) => {
                tries += 1;
                if tries > 50 || (e != ECONNREFUSED && e != ENOENT && e != EINTR) {
                    out.err(&format!("vpnrun: connect: {}\n", backend.strerror(e)));
                    return 1;
                }
                backend.sleep_ms(100);
            }
        }
    }
    let msg = match backend.recv_fds() {
        Ok(m) => m,
        Err(e) => {
            out.err(&format!("vpnrun: recvmsg: {}\n", backend.strerror(e)));
            return 1;
        }
    };
    let align = backend.cmsg_align();
    let (fd, dns_fd) = extract_tun_fds_with(&msg.messages, align);
    let Some(fd) = fd else {
        out.err("vpnrun: no tun fd received\n");
        return 1;
    };
    backend.close_socket();

    let _ = backend.clear_cloexec(fd);
    backend.setenv("XRAY_TUN_FD", &fd.to_string());
    match dns_fd {
        Some(dns_fd) => {
            let _ = backend.clear_cloexec(dns_fd);
            backend.setenv("MV_DNS_SYSTEM_FD", &dns_fd.to_string());
        }
        None => backend.unsetenv("MV_DNS_SYSTEM_FD"),
    }
    // C: execv(program, argv + 2) -> argv[0] is the original program token.
    let errno = backend.execv(&program, &args[2..]);
    out.err(&format!("vpnrun: exec: {}\n", backend.strerror(errno)));
    127
}

/// Real backend using Unix domain sockets + `recvmsg`/`SCM_RIGHTS`.
#[derive(Default)]
pub struct RealBackend {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    sock: i32,
}

impl RealBackend {
    pub fn new() -> Self {
        Self {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            sock: -1,
        }
    }
}

impl VpnRunBackend for RealBackend {
    fn verify(&mut self, cmd: &str) -> Result<String, String> {
        crate::service::xray_verify::mv_xray_verify(Some(cmd))
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn open_socket(&mut self) -> Result<(), i32> {
        // SAFETY: socket(2) with scalar arguments.
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(5));
        }
        self.sock = fd;
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn open_socket(&mut self) -> Result<(), i32> {
        Err(38)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn connect_once(&mut self, name: &str) -> Result<(), i32> {
        if self.sock < 0 {
            return Err(9);
        }
        let nb = name.as_bytes();
        if nb.is_empty() || nb.len() + 1 > SUN_PATH_LEN {
            return Err(22);
        }
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (i, &b) in nb.iter().enumerate() {
            addr.sun_path[i + 1] = b as libc::c_char;
        }
        let alen = std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + nb.len();
        // SAFETY: addr holds an abstract-namespace sockaddr_un of length alen.
        let rc = unsafe {
            libc::connect(
                self.sock,
                &addr as *const libc::sockaddr_un as *const libc::sockaddr,
                alen as libc::socklen_t,
            )
        };
        if rc < 0 {
            Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(5))
        } else {
            Ok(())
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn connect_once(&mut self, _name: &str) -> Result<(), i32> {
        Err(38)
    }

    fn sleep_ms(&mut self, ms: u64) {
        util::sleep_ms(ms);
    }

    fn cmsg_align(&mut self) -> usize {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let sz = std::mem::size_of::<libc::cmsghdr>();
            let align = std::mem::size_of::<usize>();
            (sz + align - 1) & !(align - 1)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            CMSG_LEN0_64
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn recv_fds(&mut self) -> Result<VpnMsg, i32> {
        use std::mem::size_of;
        if self.sock < 0 {
            return Err(9);
        }
        #[repr(C, align(16))]
        struct AlignedCtl([u8; 64]);
        let mut byte: u8 = 0;
        let mut iov = libc::iovec {
            iov_base: (&mut byte as *mut u8).cast::<libc::c_void>(),
            iov_len: 1,
        };
        let mut ctl = AlignedCtl([0u8; 64]);
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctl.0.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = ctl.0.len() as _;
        let r = loop {
            // SAFETY: msg/iov/ctl are valid for recvmsg; fd is open.
            let r = unsafe { libc::recvmsg(self.sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
            if r < 0 && std::io::Error::last_os_error().raw_os_error().unwrap_or(0) == libc::EINTR {
                continue;
            }
            break r;
        };
        if r < 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(5));
        }
        let align = self.cmsg_align();
        let mut messages = Vec::new();
        // SAFETY: msg was filled by recvmsg; CMSG_* macros walk its control
        // buffer within msg_controllen.
        let mut c = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        while !c.is_null() {
            // SAFETY: c points inside msg.msg_control and is properly aligned.
            let (level, ctype, clen) = unsafe {
                (
                    (*c).cmsg_level as i32,
                    (*c).cmsg_type as i32,
                    (*c).cmsg_len as usize,
                )
            };
            let mut fds = Vec::new();
            if level == SOL_SOCKET
                && ctype == SCM_RIGHTS
                && clen >= align + size_of::<libc::c_int>()
            {
                let nfds = (clen - align) / size_of::<libc::c_int>();
                // SAFETY: CMSG_DATA points at nfds ints of payload in c.
                let data = unsafe { libc::CMSG_DATA(c) } as *const libc::c_int;
                for i in 0..nfds {
                    // SAFETY: kernel-provided payload has nfds ints.
                    fds.push(unsafe { *data.add(i) } as i32);
                }
            }
            messages.push(ScmRights {
                level,
                ctype,
                cmsg_len: clen,
                fds,
            });
            // SAFETY: c is a valid cmsghdr inside msg.msg_control.
            c = unsafe { libc::CMSG_NXTHDR(&msg, c) };
        }
        Ok(VpnMsg { byte, messages })
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn recv_fds(&mut self) -> Result<VpnMsg, i32> {
        Err(38)
    }

    fn close_socket(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if self.sock >= 0 {
                // SAFETY: sock is owned by this backend.
                unsafe { libc::close(self.sock) };
                self.sock = -1;
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn clear_cloexec(&mut self, fd: i32) -> i32 {
        // SAFETY: fcntl with scalar arguments on a caller-provided fd.
        let fl = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if fl >= 0 {
            // SAFETY: fcntl F_SETFD sets the descriptor flags.
            unsafe {
                libc::fcntl(fd, libc::F_SETFD, fl & !libc::FD_CLOEXEC);
            }
        }
        fl
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn clear_cloexec(&mut self, _fd: i32) -> i32 {
        -1
    }

    fn setenv(&mut self, key: &str, value: &str) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::ffi::CString;
            if let (Ok(k), Ok(v)) = (CString::new(key), CString::new(value)) {
                // SAFETY: k/v are valid NUL-terminated strings.
                unsafe {
                    libc::setenv(k.as_ptr(), v.as_ptr(), 1);
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (key, value);
        }
    }

    fn unsetenv(&mut self, key: &str) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::ffi::CString;
            if let Ok(k) = CString::new(key) {
                // SAFETY: k is a valid NUL-terminated string.
                unsafe {
                    libc::unsetenv(k.as_ptr());
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = key;
        }
    }

    fn execv(&mut self, program: &str, args: &[String]) -> i32 {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::ffi::CString;
            let Ok(file) = CString::new(program) else {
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
            // terminated argv array.
            unsafe {
                libc::execv(file.as_ptr(), ptrs.as_ptr());
            }
            std::io::Error::last_os_error().raw_os_error().unwrap_or(2)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (program, args);
            38
        }
    }
}

impl Drop for RealBackend {
    fn drop(&mut self) {
        self.close_socket();
    }
}

/// Real `vpnrun` entry point.
pub fn run_real(args: &[String], out: &mut Output) -> i32 {
    let mut backend = RealBackend::new();
    run_with(args, &mut backend, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        verify_res: Result<String, String>,
        open_err: Option<i32>,
        connect_plan: std::collections::VecDeque<Result<(), i32>>,
        recv_res: Option<Result<VpnMsg, i32>>,
        cmsg_align: usize,
        exec_errno: i32,
        events: Vec<String>,
        connects: Vec<String>,
        sleeps: Vec<u64>,
        cloexec: Vec<i32>,
        envs: Vec<(String, String)>,
        unsets: Vec<String>,
        exec: Option<(String, Vec<String>)>,
        closed: usize,
    }

    impl Default for Fake {
        fn default() -> Self {
            Self {
                verify_res: Ok("/verified/xray".to_string()),
                open_err: None,
                connect_plan: std::collections::VecDeque::new(),
                recv_res: None,
                cmsg_align: CMSG_LEN0_64,
                exec_errno: 2,
                events: Vec::new(),
                connects: Vec::new(),
                sleeps: Vec::new(),
                cloexec: Vec::new(),
                envs: Vec::new(),
                unsets: Vec::new(),
                exec: None,
                closed: 0,
            }
        }
    }

    impl VpnRunBackend for Fake {
        fn verify(&mut self, cmd: &str) -> Result<String, String> {
            self.events.push(format!("verify:{cmd}"));
            self.verify_res.clone()
        }
        fn open_socket(&mut self) -> Result<(), i32> {
            self.events.push("socket".to_string());
            match self.open_err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
        fn connect_once(&mut self, name: &str) -> Result<(), i32> {
            self.connects.push(name.to_string());
            self.events.push("connect".to_string());
            self.connect_plan.pop_front().unwrap_or(Ok(()))
        }
        fn sleep_ms(&mut self, ms: u64) {
            self.sleeps.push(ms);
            self.events.push(format!("sleep:{ms}"));
        }
        fn recv_fds(&mut self) -> Result<VpnMsg, i32> {
            self.events.push("recvmsg".to_string());
            self.recv_res.clone().unwrap_or(Ok(VpnMsg {
                byte: 0,
                messages: vec![ScmRights {
                    level: SOL_SOCKET,
                    ctype: SCM_RIGHTS,
                    cmsg_len: 20,
                    fds: vec![7],
                }],
            }))
        }
        fn close_socket(&mut self) {
            self.closed += 1;
            self.events.push("close".to_string());
        }
        fn clear_cloexec(&mut self, fd: i32) -> i32 {
            self.cloexec.push(fd);
            self.events.push(format!("cloexec:{fd}"));
            0
        }
        fn setenv(&mut self, key: &str, value: &str) {
            self.envs.push((key.to_string(), value.to_string()));
            self.events.push(format!("setenv:{key}={value}"));
        }
        fn unsetenv(&mut self, key: &str) {
            self.unsets.push(key.to_string());
            self.events.push(format!("unsetenv:{key}"));
        }
        fn execv(&mut self, program: &str, args: &[String]) -> i32 {
            self.events.push("exec".to_string());
            self.exec = Some((program.to_string(), args.to_vec()));
            self.exec_errno
        }
        fn cmsg_align(&mut self) -> usize {
            self.cmsg_align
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

    fn rights(level: i32, ctype: i32, cmsg_len: usize, fds: &[i32]) -> ScmRights {
        ScmRights {
            level,
            ctype,
            cmsg_len,
            fds: fds.to_vec(),
        }
    }

    #[test]
    fn usage_error_exit_2() {
        let mut f = Fake::default();
        let (rc, out) = run(&["vpnrun"], &mut f);
        assert_eq!(rc, 2);
        assert_eq!(
            out.stderr_lossy(),
            "usage: vpnrun <abstract-socket-name> <program> [args...]\n"
        );
        let mut f = Fake::default();
        let (rc, out) = run(&["vpnrun", "sock"], &mut f);
        assert_eq!(rc, 2);
        assert!(out.stderr_lossy().starts_with("usage: vpnrun "));
        assert!(f.events.is_empty());
    }

    #[test]
    fn verify_runs_before_socket_name_check_and_exit_126() {
        let mut f = Fake {
            verify_res: Err("refusing to run /x: sha256 bad".to_string()),
            ..Default::default()
        };
        // Bad socket name (empty) + failing verify: verify message wins.
        let (rc, out) = run(&["vpnrun", "", "badprog"], &mut f);
        assert_eq!(rc, 126);
        assert_eq!(
            out.stderr_lossy(),
            "vpnrun: refusing to run /x: sha256 bad\n"
        );
        assert_eq!(f.events, vec!["verify:badprog"]);

        // Verify ok + empty name -> bad socket name.
        let mut f = Fake::default();
        let (rc, out) = run(&["vpnrun", "", "xray"], &mut f);
        assert_eq!(rc, 2);
        assert_eq!(out.stderr_lossy(), "vpnrun: bad socket name\n");
        assert_eq!(f.events, vec!["verify:xray"]);

        // 107 chars is the max: nl + 1 = 108 <= 108.
        let ok_name = "a".repeat(107);
        let mut f = Fake::default();
        f.connect_plan = std::collections::VecDeque::new();
        let (_rc, out) = run(&["vpnrun", ok_name.as_str(), "xray"], &mut f);
        assert_ne!(out.stderr_lossy(), "vpnrun: bad socket name\n");
        assert_eq!(f.connects, vec![ok_name]);
        // 108 chars -> nl + 1 = 109 > 108 -> bad socket name.
        let bad_name = "a".repeat(108);
        let mut f = Fake::default();
        let (rc, out) = run(&["vpnrun", bad_name.as_str(), "xray"], &mut f);
        assert_eq!(rc, 2);
        assert_eq!(out.stderr_lossy(), "vpnrun: bad socket name\n");
        assert!(f.events.iter().all(|e| e.starts_with("verify")));
    }

    #[test]
    fn success_single_fd_flow_and_exec_argv() {
        let mut f = Fake::default();
        let (rc, out) = run(
            &["vpnrun", "magic_vpn", "xray", "run", "-c", "/cfg.json"],
            &mut f,
        );
        assert_eq!(rc, 127);
        assert_eq!(
            out.stderr_lossy(),
            "vpnrun: exec: No such file or directory\n"
        );
        assert!(out.stdout.is_empty());
        assert_eq!(
            f.exec,
            Some((
                "/verified/xray".to_string(),
                vec![
                    "xray".to_string(),
                    "run".to_string(),
                    "-c".to_string(),
                    "/cfg.json".to_string()
                ]
            ))
        );
        assert_eq!(f.connects, vec!["magic_vpn"]);
        assert_eq!(f.cloexec, vec![7]);
        assert_eq!(f.envs, vec![("XRAY_TUN_FD".to_string(), "7".to_string())]);
        assert_eq!(f.unsets, vec!["MV_DNS_SYSTEM_FD"]);
        assert_eq!(f.closed, 1);
        assert_eq!(
            f.events,
            vec![
                "verify:xray",
                "socket",
                "connect",
                "recvmsg",
                "close",
                "cloexec:7",
                "setenv:XRAY_TUN_FD=7",
                "unsetenv:MV_DNS_SYSTEM_FD",
                "exec"
            ]
        );
    }

    #[test]
    fn success_two_fds_sets_dns_env_and_clamps_extra() {
        let mut f = Fake::default();
        f.recv_res = Some(Ok(VpnMsg {
            byte: 0,
            messages: vec![rights(SOL_SOCKET, SCM_RIGHTS, 20 + 8, &[8, 9, 10])],
        }));
        let (rc, _out) = run(&["vpnrun", "s", "xray"], &mut f);
        assert_eq!(rc, 127);
        assert_eq!(f.cloexec, vec![8, 9]);
        assert_eq!(
            f.envs,
            vec![
                ("XRAY_TUN_FD".to_string(), "8".to_string()),
                ("MV_DNS_SYSTEM_FD".to_string(), "9".to_string())
            ]
        );
        assert!(f.unsets.is_empty());
    }

    #[test]
    fn extract_fd_rules() {
        // Empty -> nothing.
        assert_eq!(extract_tun_fds(&[]), (None, None));
        // Wrong level/type skipped, first valid cmsg decides.
        let msgs = vec![
            rights(6, 1, 20, &[1]),
            rights(SOL_SOCKET, 2, 20, &[2]),
            rights(SOL_SOCKET, SCM_RIGHTS, 16, &[3]), // len < CMSG_LEN(int)
            rights(SOL_SOCKET, SCM_RIGHTS, 20, &[4]),
            rights(SOL_SOCKET, SCM_RIGHTS, 24, &[5, 6]),
        ];
        assert_eq!(extract_tun_fds(&msgs), (Some(4), None));
        // cmsg_len 24 -> two fds; 21..23 -> floor((len-16)/4)=1 fd.
        assert_eq!(
            extract_tun_fds(&[rights(SOL_SOCKET, SCM_RIGHTS, 23, &[7, 8])]),
            (Some(7), None)
        );
        assert_eq!(
            extract_tun_fds(&[rights(SOL_SOCKET, SCM_RIGHTS, 24, &[7, 8])]),
            (Some(7), Some(8))
        );
        assert_eq!(
            extract_tun_fds(&[rights(SOL_SOCKET, SCM_RIGHTS, 40, &[7, 8, 9, 10])]),
            (Some(7), Some(8))
        );
        // Fewer fds supplied than cmsg_len claims -> missing entries stay -1.
        assert_eq!(
            extract_tun_fds(&[rights(SOL_SOCKET, SCM_RIGHTS, 24, &[7])]),
            (Some(7), None)
        );
        assert_eq!(
            extract_tun_fds(&[rights(SOL_SOCKET, SCM_RIGHTS, 24, &[])]),
            (None, None)
        );
        // Negative fd is treated as "not received".
        assert_eq!(
            extract_tun_fds(&[rights(SOL_SOCKET, SCM_RIGHTS, 24, &[-1, 8])]),
            (None, Some(8))
        );
        // 32-bit layout: cmsg_align = 12, CMSG_LEN(4) = 16.
        let msgs32 = [rights(SOL_SOCKET, SCM_RIGHTS, 16, &[11])];
        assert_eq!(extract_tun_fds_with(&msgs32, 12), (Some(11), None));
        assert_eq!(extract_tun_fds_with(&msgs32, 16), (None, None));
    }

    #[test]
    fn socket_and_connect_errors() {
        let mut f = Fake {
            open_err: Some(13),
            ..Default::default()
        };
        let (rc, out) = run(&["vpnrun", "s", "xray"], &mut f);
        assert_eq!(rc, 1);
        assert_eq!(out.stderr_lossy(), "vpnrun: socket: Permission denied\n");
        assert_eq!(f.events, vec!["verify:xray", "socket"]);

        // Non-retryable connect errno fails immediately.
        let mut f = Fake::default();
        f.connect_plan.push_back(Err(13));
        let (rc, out) = run(&["vpnrun", "s", "xray"], &mut f);
        assert_eq!(rc, 1);
        assert_eq!(out.stderr_lossy(), "vpnrun: connect: Permission denied\n");
        assert!(f.sleeps.is_empty());
        assert_eq!(f.closed, 0);
    }

    #[test]
    fn connect_retries_on_expected_errnos_up_to_50() {
        let mut f = Fake::default();
        f.connect_plan = std::collections::VecDeque::from(vec![
            Err(ECONNREFUSED),
            Err(ENOENT),
            Err(EINTR),
            Ok(()),
        ]);
        let (rc, _out) = run(&["vpnrun", "s", "xray"], &mut f);
        assert_eq!(rc, 127);
        assert_eq!(f.connects.len(), 4);
        assert_eq!(f.sleeps, vec![100, 100, 100]);

        // 51 consecutive failures: 50 retries then the 51st fails.
        let mut f = Fake::default();
        for _ in 0..51 {
            f.connect_plan.push_back(Err(ECONNREFUSED));
        }
        let (rc, out) = run(&["vpnrun", "s", "xray"], &mut f);
        assert_eq!(rc, 1);
        assert_eq!(out.stderr_lossy(), "vpnrun: connect: Connection refused\n");
        assert_eq!(f.connects.len(), 51);
        assert_eq!(f.sleeps.len(), 50);
    }

    #[test]
    fn recvmsg_and_missing_fd_errors() {
        let mut f = Fake::default();
        f.recv_res = Some(Err(5));
        let (rc, out) = run(&["vpnrun", "s", "xray"], &mut f);
        assert_eq!(rc, 1);
        assert_eq!(out.stderr_lossy(), "vpnrun: recvmsg: Input/output error\n");
        assert_eq!(f.closed, 0);
        assert!(f.exec.is_none());

        let mut f = Fake::default();
        f.recv_res = Some(Ok(VpnMsg {
            byte: 0,
            messages: vec![],
        }));
        let (rc, out) = run(&["vpnrun", "s", "xray"], &mut f);
        assert_eq!(rc, 1);
        assert_eq!(out.stderr_lossy(), "vpnrun: no tun fd received\n");
        assert_eq!(f.closed, 0);
        assert!(f.exec.is_none());
        assert!(f.envs.is_empty());
    }

    #[test]
    fn platform_cmsg_align_is_used() {
        let mut f = Fake::default();
        f.cmsg_align = 12;
        f.recv_res = Some(Ok(VpnMsg {
            byte: 0,
            messages: vec![rights(SOL_SOCKET, SCM_RIGHTS, 16, &[21])],
        }));
        let (rc, _out) = run(&["vpnrun", "s", "xray"], &mut f);
        assert_eq!(rc, 127);
        assert_eq!(f.envs[0], ("XRAY_TUN_FD".to_string(), "21".to_string()));
    }

    #[test]
    fn exec_failure_exit_127() {
        let mut f = Fake {
            exec_errno: 13,
            ..Default::default()
        };
        let (rc, out) = run(&["vpnrun", "s", "/x/y"], &mut f);
        assert_eq!(rc, 127);
        assert_eq!(out.stderr_lossy(), "vpnrun: exec: Permission denied\n");
    }
}
