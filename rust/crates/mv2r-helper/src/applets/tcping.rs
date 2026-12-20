//! `tcping` applet, ported from `native/jni/tcping.cpp`.
//!
//! Times a bare TCP handshake to `host[,host...]:port`.  IP literals only:
//! anything that is not an IP literal is ignored, addresses are tried in
//! order within one timeout, and the result is printed as a single line:
//! connect time in milliseconds (>= 1) or `-1` on failure.
//!
//! Exit: 0 connected, 1 failed (`-1` printed), 2 usage error.
//! Root runs drop to `MV_XRAY_UID` before connecting (bypassed by tun rules).

use super::Output;
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::paths::{AID_INET, MV_XRAY_UID};
use crate::service::util;

/// Default connect timeout (`kDefaultTimeoutMs`).
pub const DEFAULT_TIMEOUT_MS: i64 = 1000;
/// Timeout cap in C.
pub const MAX_TIMEOUT_MS: i64 = 60_000;

/// Address family of a parsed IP literal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrFamily {
    V4,
    V6,
}

/// Parsed sockaddr-like address plus port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcAddr {
    pub family: AddrFamily,
    /// 4 bytes for IPv4, 16 for IPv6 (network byte order).
    pub bytes: Vec<u8>,
    pub scope_id: u32,
    pub port: u16,
}

/// OS backend for tcping.
pub trait TcpingBackend {
    fn euid(&mut self) -> u32;
    fn drop_to_xray_uid(&mut self);
    fn if_nametoindex(&mut self, name: &str) -> u32;
    fn now_us(&mut self) -> i64;
    /// One non-blocking connect with an absolute deadline in microseconds;
    /// returns the elapsed microseconds or `None` on failure.
    fn connect_once(&mut self, addr: &TcAddr, deadline_us: i64) -> Option<i64>;
}

/// Strict `inet_pton(AF_INET)` parser: four decimal octets 0-255.
pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = [0u8; 4];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || part.len() > 3 {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let v: u32 = part.parse().ok()?;
        if v > 255 {
            return None;
        }
        out[i] = v as u8;
    }
    Some(out)
}

/// `inet_pton(AF_INET6)` parser (via the standard library; no zone id).
pub fn parse_ipv6(s: &str) -> Option<[u8; 16]> {
    s.parse::<std::net::Ipv6Addr>().ok().map(|a| a.octets())
}

/// Parses `"1.2.3.4"`, `"2001:db8::1"` or `"fe80::1%wlan0"` into an address.
pub fn parse_ip(host: &str, port: u16, backend: &mut dyn TcpingBackend) -> Option<TcAddr> {
    if let Some(v4) = parse_ipv4(host) {
        return Some(TcAddr {
            family: AddrFamily::V4,
            bytes: v4.to_vec(),
            scope_id: 0,
            port,
        });
    }
    let (addr_part, scope_id) = match host.find('%') {
        Some(pct) => {
            let scope = backend.if_nametoindex(&host[pct + 1..]);
            (&host[..pct], scope)
        }
        None => (host, 0),
    };
    let v6 = parse_ipv6(addr_part)?;
    Some(TcAddr {
        family: AddrFamily::V6,
        bytes: v6.to_vec(),
        scope_id,
        port,
    })
}

/// Parses the timeout argument with the C fallback rules.
pub fn parse_timeout(s: Option<&str>) -> i64 {
    match s {
        None => DEFAULT_TIMEOUT_MS,
        Some(v) => match util::c_strtol_full(v) {
            Some(n) if n >= 1 => n.min(MAX_TIMEOUT_MS),
            _ => DEFAULT_TIMEOUT_MS,
        },
    }
}

/// Runs the applet with an injected backend.
pub fn run_with(args: &[String], backend: &mut dyn TcpingBackend, out: &mut Output) -> i32 {
    let prog = args.first().map(String::as_str).unwrap_or("tcping");
    if args.len() < 3 {
        out.err(&format!("Usage: {prog} <ip[,ip...]> <port> [timeout_ms]\n"));
        return 2;
    }
    let Some(port) = util::c_strtol_full(&args[2]) else {
        out.err("bad port\n");
        return 2;
    };
    if !(1..=65535).contains(&port) {
        out.err("bad port\n");
        return 2;
    }
    let timeout_ms = parse_timeout(args.get(3).map(String::as_str));

    let mut addrs: Vec<TcAddr> = Vec::new();
    for raw in args[1].split(',') {
        let mut host = raw;
        if host.len() > 2 && host.starts_with('[') && host.ends_with(']') {
            host = &host[1..host.len() - 1];
        }
        if host.is_empty() {
            continue;
        }
        if let Some(a) = parse_ip(host, port as u16, backend) {
            addrs.push(a);
        }
    }

    if backend.euid() == 0 {
        backend.drop_to_xray_uid();
    }

    let deadline = backend.now_us() + timeout_ms * 1000;
    let mut best: i64 = -1;
    for a in &addrs {
        if best >= 0 || backend.now_us() >= deadline {
            break;
        }
        best = backend.connect_once(a, deadline).unwrap_or(-1);
    }
    if best < 0 {
        out.out("-1\n");
        return 1;
    }
    let mut ms = (best + 999) / 1000;
    if ms < 1 {
        ms = 1;
    }
    out.out(&format!("{ms}\n"));
    0
}

/// Real backend using libc sockets on Unix and std sockets elsewhere.
#[derive(Default)]
pub struct RealBackend;

impl TcpingBackend for RealBackend {
    fn euid(&mut self) -> u32 {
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

    fn drop_to_xray_uid(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let inet: libc::gid_t = AID_INET as libc::gid_t;
            // SAFETY: &inet is a valid single gid_t; errors are ignored like C.
            unsafe {
                libc::setgroups(1, &inet);
                libc::setresuid(
                    MV_XRAY_UID as libc::uid_t,
                    MV_XRAY_UID as libc::uid_t,
                    MV_XRAY_UID as libc::uid_t,
                );
            }
        }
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

    fn now_us(&mut self) -> i64 {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: ts is a valid writable timespec for clock_gettime.
            if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } == 0 {
                return ts.tv_sec * 1_000_000 + ts.tv_nsec / 1000;
            }
        }
        util::mono_ms() * 1000
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn connect_once(&mut self, addr: &TcAddr, deadline_us: i64) -> Option<i64> {
        use std::mem::size_of;
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let (family, len) = match addr.family {
            AddrFamily::V4 => {
                let sa = &mut storage as *mut _ as *mut libc::sockaddr_in;
                // SAFETY: storage is large enough for sockaddr_in and zeroed.
                unsafe {
                    (*sa).sin_family = libc::AF_INET as libc::sa_family_t;
                    (*sa).sin_port = addr.port.to_be();
                    let b = [addr.bytes[0], addr.bytes[1], addr.bytes[2], addr.bytes[3]];
                    (*sa).sin_addr = libc::in_addr {
                        s_addr: u32::from_ne_bytes(b),
                    };
                }
                (libc::AF_INET, size_of::<libc::sockaddr_in>())
            }
            AddrFamily::V6 => {
                let sa = &mut storage as *mut _ as *mut libc::sockaddr_in6;
                // SAFETY: storage is large enough for sockaddr_in6 and zeroed.
                unsafe {
                    (*sa).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                    (*sa).sin6_port = addr.port.to_be();
                    let mut b = [0u8; 16];
                    b.copy_from_slice(&addr.bytes[..16]);
                    (*sa).sin6_addr = libc::in6_addr { s6_addr: b };
                    (*sa).sin6_scope_id = addr.scope_id;
                }
                (libc::AF_INET6, size_of::<libc::sockaddr_in6>())
            }
        };
        // SAFETY: socket(2) with scalar arguments.
        let fd = unsafe { libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return None;
        }
        // SAFETY: fd is open; fcntl with scalar flags.
        let fl = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
        if fl < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) } < 0 {
            // SAFETY: fd is owned here.
            unsafe { libc::close(fd) };
            return None;
        }
        let start = self.now_us();
        // SAFETY: storage holds a sockaddr of length len; connect only reads it.
        let r = unsafe {
            libc::connect(
                fd,
                &storage as *const libc::sockaddr_storage as *const libc::sockaddr,
                len as libc::socklen_t,
            )
        };
        if r < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err != libc::EINPROGRESS && err != libc::EINTR {
                // SAFETY: fd is owned here.
                unsafe { libc::close(fd) };
                return None;
            }
            loop {
                let left_ms = (deadline_us - self.now_us() + 999) / 1000;
                if left_ms <= 0 {
                    // SAFETY: fd is owned here.
                    unsafe { libc::close(fd) };
                    return None;
                }
                let mut pf = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: pf is a valid pollfd for one descriptor.
                let pr = unsafe { libc::poll(&mut pf, 1, left_ms as libc::c_int) };
                if pr < 0
                    && std::io::Error::last_os_error().raw_os_error().unwrap_or(0) == libc::EINTR
                {
                    continue;
                }
                if pr <= 0 {
                    // SAFETY: fd is owned here.
                    unsafe { libc::close(fd) };
                    return None;
                }
                break;
            }
            let mut err: libc::c_int = 0;
            let mut elen = size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: err/elen are valid buffers for SO_ERROR.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    &mut err as *mut libc::c_int as *mut libc::c_void,
                    &mut elen,
                )
            };
            if rc < 0 || err != 0 {
                // SAFETY: fd is owned here.
                unsafe { libc::close(fd) };
                return None;
            }
        }
        let elapsed = self.now_us() - start;
        // SAFETY: fd is owned here.
        unsafe { libc::close(fd) };
        Some(elapsed)
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn connect_once(&mut self, addr: &TcAddr, deadline_us: i64) -> Option<i64> {
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream};
        use std::time::Duration;
        let sa: SocketAddr = match addr.family {
            AddrFamily::V4 => SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(addr.bytes[0], addr.bytes[1], addr.bytes[2], addr.bytes[3]),
                addr.port,
            )),
            AddrFamily::V6 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&addr.bytes[..16]);
                SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(b),
                    addr.port,
                    0,
                    addr.scope_id,
                ))
            }
        };
        let left_us = deadline_us - self.now_us();
        if left_us <= 0 {
            return None;
        }
        let start = self.now_us();
        match TcpStream::connect_timeout(&sa, Duration::from_micros(left_us as u64)) {
            Ok(_) => Some(self.now_us() - start),
            Err(_) => None,
        }
    }
}

/// Real `tcping` entry point.
pub fn run_real(args: &[String], out: &mut Output) -> i32 {
    let mut backend = RealBackend;
    run_with(args, &mut backend, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        euid: u32,
        now: i64,
        scope_names: Vec<String>,
        scope_index: u32,
        dropped: bool,
        results: Vec<Option<i64>>,
        connects: Vec<(TcAddr, i64)>,
        now_calls: usize,
        advance_per_call: i64,
    }

    impl TcpingBackend for Fake {
        fn euid(&mut self) -> u32 {
            self.euid
        }
        fn drop_to_xray_uid(&mut self) {
            self.dropped = true;
        }
        fn if_nametoindex(&mut self, name: &str) -> u32 {
            self.scope_names.push(name.to_string());
            self.scope_index
        }
        fn now_us(&mut self) -> i64 {
            self.now_calls += 1;
            let v = self.now;
            self.now += self.advance_per_call;
            v
        }
        fn connect_once(&mut self, addr: &TcAddr, deadline_us: i64) -> Option<i64> {
            self.connects.push((addr.clone(), deadline_us));
            if self.results.is_empty() {
                None
            } else {
                self.results.remove(0)
            }
        }
    }

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn usage_and_port_errors() {
        let mut f = Fake::default();
        let mut out = Output::new();
        assert_eq!(run_with(&args(&["tcping", "1.2.3.4"]), &mut f, &mut out), 2);
        assert_eq!(
            out.stderr_lossy(),
            "Usage: tcping <ip[,ip...]> <port> [timeout_ms]\n"
        );
        for bad in ["", "0", "65536", "-1", "80x", "abc", "655360"] {
            let mut f = Fake::default();
            let mut out = Output::new();
            assert_eq!(
                run_with(&args(&["tcping", "1.2.3.4", bad]), &mut f, &mut out),
                2,
                "port {bad}"
            );
            assert_eq!(out.stderr_lossy(), "bad port\n");
            assert!(out.stdout.is_empty());
        }
        // Leading whitespace and plus are accepted by strtol.
        let mut f = Fake::default();
        f.results = vec![Some(1500)];
        let mut out = Output::new();
        assert_eq!(
            run_with(&args(&["tcping", "1.2.3.4", " +80 "]), &mut f, &mut out),
            2,
            "trailing whitespace must be rejected"
        );
        let mut out = Output::new();
        let mut f = Fake::default();
        f.results = vec![Some(1500)];
        assert_eq!(
            run_with(&args(&["tcping", "1.2.3.4", " +80"]), &mut f, &mut out),
            0
        );
        assert_eq!(f.connects[0].0.port, 80);
        assert_eq!(out.stdout_lossy(), "2\n");
    }

    #[test]
    fn timeout_parsing_matches_c() {
        assert_eq!(parse_timeout(None), 1000);
        assert_eq!(parse_timeout(Some("250")), 250);
        assert_eq!(parse_timeout(Some("1")), 1);
        assert_eq!(parse_timeout(Some("60000")), 60000);
        assert_eq!(parse_timeout(Some("60001")), 60000);
        assert_eq!(parse_timeout(Some("99999999999999999999")), 60000);
        assert_eq!(parse_timeout(Some("0")), 1000);
        assert_eq!(parse_timeout(Some("-5")), 1000);
        assert_eq!(parse_timeout(Some("abc")), 1000);
        assert_eq!(parse_timeout(Some("")), 1000);
        assert_eq!(parse_timeout(Some("10x")), 1000);
        assert_eq!(parse_timeout(Some(" 300")), 300);

        let mut f = Fake::default();
        f.now = 5000;
        f.results = vec![Some(100)];
        let mut out = Output::new();
        assert_eq!(
            run_with(&args(&["tcping", "1.2.3.4", "80", "250"]), &mut f, &mut out),
            0
        );
        assert_eq!(f.connects[0].1, 5000 + 250_000);
    }

    #[test]
    fn ip_parsing_literals_and_scopes() {
        assert_eq!(parse_ipv4("1.2.3.4"), Some([1, 2, 3, 4]));
        assert_eq!(parse_ipv4("255.255.255.255"), Some([255; 4]));
        assert_eq!(parse_ipv4("0.0.0.0"), Some([0; 4]));
        assert_eq!(parse_ipv4("1.2.3"), None);
        assert_eq!(parse_ipv4("1.2.3.4.5"), None);
        assert_eq!(parse_ipv4("256.1.1.1"), None);
        assert_eq!(parse_ipv4("1.2.3.04"), None);
        assert_eq!(parse_ipv4("1.2.3.-1"), None);
        assert_eq!(parse_ipv4("a.b.c.d"), None);
        assert_eq!(
            parse_ipv6("::1"),
            Some([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
        assert_eq!(parse_ipv6("2001:db8::1").unwrap()[0], 0x20);
        assert_eq!(parse_ipv6("example.com"), None);

        let mut f = Fake::default();
        f.scope_index = 7;
        let a = parse_ip("fe80::1%wlan0", 443, &mut f).unwrap();
        assert_eq!(a.family, AddrFamily::V6);
        assert_eq!(a.scope_id, 7);
        assert_eq!(a.port, 443);
        assert_eq!(f.scope_names, vec!["wlan0"]);
        assert_eq!(a.bytes.len(), 16);

        // IPv4 takes precedence (no scope lookup).
        let mut f = Fake::default();
        let a = parse_ip("10.0.0.1", 80, &mut f).unwrap();
        assert_eq!(a.family, AddrFamily::V4);
        assert_eq!(a.bytes, vec![10, 0, 0, 1]);
        assert!(f.scope_names.is_empty());
        // Invalid name containing percent is not an IP.
        assert!(parse_ip("notanip%eth0", 80, &mut f).is_none());
    }

    #[test]
    fn host_list_order_brackets_and_ignored_garbage() {
        let mut f = Fake::default();
        f.results = vec![Some(1500)];
        let mut out = Output::new();
        let rc = run_with(
            &args(&[
                "tcping",
                "1.2.3.4, [2001:db8::1], garbage, ,5.6.7.8,[::1]",
                "443",
                "900",
            ]),
            &mut f,
            &mut out,
        );
        assert_eq!(rc, 0);
        assert_eq!(f.connects.len(), 1);
        assert_eq!(f.connects[0].0.bytes, vec![1, 2, 3, 4]);
        assert_eq!(f.connects[0].0.port, 443);

        let mut f = Fake::default();
        f.results = vec![None, Some(1000)];
        let mut out = Output::new();
        let rc = run_with(
            &args(&["tcping", "[2001:db8::1],5.6.7.8", "80", "1000"]),
            &mut f,
            &mut out,
        );
        assert_eq!(rc, 0);
        assert_eq!(f.connects.len(), 2);
        assert_eq!(f.connects[0].0.family, AddrFamily::V6);
        assert_eq!(f.connects[1].0.bytes, vec![5, 6, 7, 8]);
        assert_eq!(out.stdout_lossy(), "1\n");
    }

    #[test]
    fn failure_no_addresses_and_deadline() {
        let mut f = Fake::default();
        let mut out = Output::new();
        assert_eq!(
            run_with(&args(&["tcping", "not-an-ip", "80"]), &mut f, &mut out),
            1
        );
        assert_eq!(out.stdout_lossy(), "-1\n");
        assert!(f.connects.is_empty());

        // First connect fails, second succeeds.
        let mut f = Fake::default();
        f.results = vec![None, Some(2500)];
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["tcping", "1.1.1.1,2.2.2.2", "80"]),
                &mut f,
                &mut out
            ),
            0
        );
        assert_eq!(out.stdout_lossy(), "3\n");

        // All fail.
        let mut f = Fake::default();
        f.results = vec![None, None];
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["tcping", "1.1.1.1,2.2.2.2", "80"]),
                &mut f,
                &mut out
            ),
            1
        );
        assert_eq!(out.stdout_lossy(), "-1\n");

        // Deadline already reached after first failure: second address not tried.
        let mut f = Fake::default();
        f.now = 0;
        f.advance_per_call = 2_000_000; // each now_us jumps 2s
        f.results = vec![None, Some(5)];
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["tcping", "1.1.1.1,2.2.2.2", "80", "4000"]),
                &mut f,
                &mut out
            ),
            1
        );
        assert_eq!(f.connects.len(), 1);
        assert_eq!(out.stdout_lossy(), "-1\n");
    }

    #[test]
    fn rounding_and_minimum_one_ms() {
        for (us, expected) in [
            (0, "1\n"),
            (1, "1\n"),
            (999, "1\n"),
            (1000, "1\n"),
            (1001, "2\n"),
            (1500, "2\n"),
            (2999, "3\n"),
        ] {
            let mut f = Fake::default();
            f.results = vec![Some(us)];
            let mut out = Output::new();
            assert_eq!(
                run_with(&args(&["tcping", "1.2.3.4", "80"]), &mut f, &mut out),
                0
            );
            assert_eq!(out.stdout_lossy(), expected, "us={us}");
        }
        // Failure result from backend is -1 too.
        let mut f = Fake::default();
        f.results = vec![None];
        let mut out = Output::new();
        assert_eq!(
            run_with(&args(&["tcping", "1.2.3.4", "80"]), &mut f, &mut out),
            1
        );
    }

    #[test]
    fn root_drops_uid_before_connecting() {
        let mut f = Fake::default();
        f.euid = 0;
        f.results = vec![Some(1000)];
        let mut out = Output::new();
        run_with(&args(&["tcping", "1.2.3.4", "80"]), &mut f, &mut out);
        assert!(f.dropped);
        let mut f = Fake::default();
        f.euid = 10123;
        f.results = vec![Some(1000)];
        let mut out = Output::new();
        run_with(&args(&["tcping", "1.2.3.4", "80"]), &mut f, &mut out);
        assert!(!f.dropped);
    }

    #[test]
    fn real_loopback_connect_and_closed_port() {
        // Running as root would permanently drop this test process to uid
        // 9999 before connecting; skip the real backend there (fake tests
        // cover the root-drop branch).
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: geteuid() has no arguments or failure mode.
            if unsafe { libc::geteuid() } == 0 {
                return;
            }
        }
        let listener = match std::net::TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(_) => return,
        };
        let port = listener.local_addr().unwrap().port().to_string();
        let mut out = Output::new();
        let rc = run_real(&args(&["tcping", "127.0.0.1", &port, "1000"]), &mut out);
        assert_eq!(rc, 0, "stderr={}", out.stderr_lossy());
        let ms: i64 = out.stdout_lossy().trim().parse().unwrap();
        assert!(ms >= 1);
        drop(listener);
        let mut out = Output::new();
        let rc = run_real(&args(&["tcping", "127.0.0.1", &port, "200"]), &mut out);
        assert_eq!(rc, 1);
        assert_eq!(out.stdout_lossy(), "-1\n");
    }
}
