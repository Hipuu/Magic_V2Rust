//! `get_randport` applet, ported from `native/jni/randport.cpp`.
//!
//! Prints a loopback endpoint `A:B` that nothing has bound, e.g.
//! `127.17.33.252:12345`:
//!
//! * A: random address in `127.16.0.0/12` (last octet never 0 or 255);
//! * B: random port in 1024-65535.
//!
//! "Free" is decided by really binding A:B once as TCP and once as UDP
//! without `SO_REUSEADDR`.  Exit: 0 ok, 1 no free endpoint / no random
//! source, 2 usage error.

use super::Output;

/// Maximum attempts (`kMaxTries`).
pub const MAX_TRIES: usize = 64;

/// Socket type probed for endpoint availability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SockKind {
    Stream,
    Dgram,
}

/// Platform backend: entropy + real bind probe.
pub trait RandPortBackend {
    /// Fills `buf` with random bytes; false when no random source works.
    fn random_bytes(&mut self, buf: &mut [u8]) -> bool;
    /// True when `A:B` can currently be bound as `kind`.
    fn endpoint_free(&mut self, addr_host: u32, port: u16, kind: SockKind) -> bool;
}

/// Runs the applet with an injected backend.
pub fn run_with(args: &[String], backend: &mut dyn RandPortBackend, out: &mut Output) -> i32 {
    if args.len() > 1 {
        let prog = args.first().map(String::as_str).unwrap_or("get_randport");
        out.err(&format!("usage: {prog}\n"));
        return 2;
    }
    for _ in 0..MAX_TRIES {
        let mut r = [0u8; 5];
        if !backend.random_bytes(&mut r) {
            out.err("get_randport: no random source\n");
            return 1;
        }
        let o2 = 16u32 + (r[0] as u32 % 16);
        let o3 = r[1] as u32;
        let o4 = 1u32 + (r[2] as u32 % 254);
        let port = 1024u32 + ((((r[3] as u32) << 8) | r[4] as u32) % 64512);
        let addr = (127u32 << 24) | (o2 << 16) | (o3 << 8) | o4;
        if !backend.endpoint_free(addr, port as u16, SockKind::Stream) {
            continue;
        }
        if !backend.endpoint_free(addr, port as u16, SockKind::Dgram) {
            continue;
        }
        out.out(&format!("127.{o2}.{o3}.{o4}:{port}\n"));
        return 0;
    }
    out.err(&format!(
        "get_randport: no free endpoint after {MAX_TRIES} tries\n"
    ));
    1
}

/// Real backend: OS entropy via `getrandom` and a real `bind()` probe.
#[derive(Default)]
pub struct RealBackend;

impl RandPortBackend for RealBackend {
    fn random_bytes(&mut self, buf: &mut [u8]) -> bool {
        if getrandom::fill(buf).is_ok() {
            return true;
        }
        // getrandom() unavailable (very old kernel / seccomp): fall back to
        // /dev/urandom like the C applet.
        use std::io::Read;
        let Ok(mut f) = std::fs::File::open("/dev/urandom") else {
            return false;
        };
        let mut got = 0usize;
        while got < buf.len() {
            match f.read(&mut buf[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        got == buf.len()
    }

    fn endpoint_free(&mut self, addr_host: u32, port: u16, kind: SockKind) -> bool {
        real_endpoint_free(addr_host, port, kind)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn real_endpoint_free(addr_host: u32, port: u16, kind: SockKind) -> bool {
    let sock_type = match kind {
        SockKind::Stream => libc::SOCK_STREAM,
        SockKind::Dgram => libc::SOCK_DGRAM,
    };
    // SAFETY: socket(2) with scalar arguments only.
    let fd = unsafe { libc::socket(libc::AF_INET, sock_type | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return false;
    }
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    // Network byte order in memory: C htonl(addr_host_order).
    sa.sin_addr = libc::in_addr {
        s_addr: addr_host.to_be(),
    };
    sa.sin_port = port.to_be();
    // SAFETY: sa is a valid sockaddr_in for the size passed to bind.
    let ok = unsafe {
        libc::bind(
            fd,
            &sa as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) == 0
    };
    // SAFETY: fd is owned by this function.
    unsafe { libc::close(fd) };
    ok
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn real_endpoint_free(addr_host: u32, port: u16, kind: SockKind) -> bool {
    use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket};
    let addr = SocketAddrV4::new(Ipv4Addr::from(addr_host), port);
    match kind {
        SockKind::Stream => TcpListener::bind(addr).is_ok(),
        SockKind::Dgram => UdpSocket::bind(addr).is_ok(),
    }
}

/// Real `run_get_randport` entry point.
pub fn run_real(args: &[String], out: &mut Output) -> i32 {
    let mut backend = RealBackend;
    run_with(args, &mut backend, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    struct FakeBackend {
        bytes: Vec<[u8; 5]>,
        taken: HashSet<(u32, u16, bool)>,
        calls: Vec<(u32, u16, SockKind)>,
        random_calls: usize,
    }

    impl FakeBackend {
        fn new(bytes: Vec<[u8; 5]>) -> Self {
            Self {
                bytes,
                taken: HashSet::new(),
                calls: Vec::new(),
                random_calls: 0,
            }
        }
    }

    impl RandPortBackend for FakeBackend {
        fn random_bytes(&mut self, buf: &mut [u8]) -> bool {
            if self.random_calls >= self.bytes.len() {
                return false;
            }
            buf.copy_from_slice(&self.bytes[self.random_calls]);
            self.random_calls += 1;
            true
        }

        fn endpoint_free(&mut self, addr_host: u32, port: u16, kind: SockKind) -> bool {
            self.calls.push((addr_host, port, kind));
            !self
                .taken
                .contains(&(addr_host, port, kind == SockKind::Dgram))
        }
    }

    fn addr(a: u32, b: u32, c: u32, d: u32) -> u32 {
        (a << 24) | (b << 16) | (c << 8) | d
    }

    #[test]
    fn candidate_math_matches_c() {
        // r = [0,0,0,0,0] -> o2=16, o3=0, o4=1, port=1024.
        let mut fake = FakeBackend::new(vec![[0, 0, 0, 0, 0]]);
        let mut out = Output::new();
        assert_eq!(run_with(&["get_randport".into()], &mut fake, &mut out), 0);
        assert_eq!(out.stdout, b"127.16.0.1:1024\n");
        assert!(out.stderr.is_empty());
        assert_eq!(
            fake.calls,
            vec![
                (addr(127, 16, 0, 1), 1024, SockKind::Stream),
                (addr(127, 16, 0, 1), 1024, SockKind::Dgram)
            ]
        );

        // Max values: r = [15, 255, 253, 0xfb, 0xff].
        // o2=31, o3=255, o4=1+253%254=254.
        // port raw = 0xfbff = 64511; 64511 % 64512 = 64511 -> 65535.
        let mut fake = FakeBackend::new(vec![[15, 255, 253, 0xfb, 0xff]]);
        let mut out = Output::new();
        assert_eq!(run_with(&["get_randport".into()], &mut fake, &mut out), 0);
        assert_eq!(out.stdout, b"127.31.255.254:65535\n");

        // Raw 0xfc00 (64512) wraps modulo 64512 to port 1024.
        let mut fake = FakeBackend::new(vec![[0, 0, 0, 0xfc, 0x00]]);
        let mut out = Output::new();
        assert_eq!(run_with(&["get_randport".into()], &mut fake, &mut out), 0);
        assert_eq!(out.stdout, b"127.16.0.1:1024\n");
    }

    #[test]
    fn usage_error_exits_2() {
        let mut fake = FakeBackend::new(vec![]);
        let mut out = Output::new();
        assert_eq!(
            run_with(&["get_randport".into(), "junk".into()], &mut fake, &mut out),
            2
        );
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"usage: get_randport\n");
        assert_eq!(fake.random_calls, 0);
    }

    #[test]
    fn no_random_source_exits_1() {
        let mut fake = FakeBackend::new(vec![]);
        let mut out = Output::new();
        assert_eq!(run_with(&["get_randport".into()], &mut fake, &mut out), 1);
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"get_randport: no random source\n");
    }

    #[test]
    fn retries_until_free_and_distinguishes_tcp_udp() {
        // First candidate: TCP free, UDP taken; second candidate: both free.
        let mut fake = FakeBackend::new(vec![[0, 0, 0, 0, 0], [1, 2, 3, 0, 1]]);
        fake.taken.insert((addr(127, 16, 0, 1), 1024, true));
        let mut out = Output::new();
        assert_eq!(run_with(&["get_randport".into()], &mut fake, &mut out), 0);
        // second: o2=17, o3=2, o4=4, port = 1024 + 1 = 1025.
        assert_eq!(out.stdout, b"127.17.2.4:1025\n");
        assert_eq!(fake.calls.len(), 4);
        assert_eq!(fake.calls[2].2, SockKind::Stream);
        assert_eq!(fake.calls[3].2, SockKind::Dgram);
    }

    #[test]
    fn gives_up_after_64_tries() {
        let bytes: Vec<[u8; 5]> = (0..MAX_TRIES).map(|i| [0, 0, 0, 0, i as u8]).collect();
        let mut fake = FakeBackend::new(bytes);
        // Mark every candidate's stream bind as taken.
        for i in 0..MAX_TRIES as u32 {
            let port = 1024 + (i % 64512);
            fake.taken.insert((addr(127, 16, 0, 1), port as u16, false));
        }
        let mut out = Output::new();
        assert_eq!(run_with(&["get_randport".into()], &mut fake, &mut out), 1);
        assert!(out.stdout.is_empty());
        assert_eq!(
            out.stderr,
            b"get_randport: no free endpoint after 64 tries\n"
        );
        assert_eq!(fake.random_calls, MAX_TRIES);
    }

    // -------- ported test_randport.cpp real-socket scenario --------

    fn bind_to_tcp(addr_host: u32, port: u16) -> Option<std::net::TcpListener> {
        use std::net::{Ipv4Addr, SocketAddrV4};
        std::net::TcpListener::bind(SocketAddrV4::new(Ipv4Addr::from(addr_host), port)).ok()
    }

    fn bind_to_udp(addr_host: u32, port: u16) -> Option<std::net::UdpSocket> {
        use std::net::{Ipv4Addr, SocketAddrV4};
        std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::from(addr_host), port)).ok()
    }

    fn scratch_port() -> u16 {
        let l = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        l.local_addr().unwrap().port()
    }

    #[test]
    fn real_endpoint_free_scenario() {
        let a = addr(127, 17, 33, 252);
        let b = addr(127, 17, 33, 253);
        let p = scratch_port();
        assert!(real_endpoint_free(a, p, SockKind::Stream));
        assert!(real_endpoint_free(a, p, SockKind::Dgram));

        // Exact TCP bind blocks TCP, not UDP, and not another address.
        let t = match bind_to_tcp(a, p) {
            Some(l) => l,
            None => return, // environment without loopback bind support
        };
        assert!(!real_endpoint_free(a, p, SockKind::Stream));
        assert!(real_endpoint_free(a, p, SockKind::Dgram));
        assert!(real_endpoint_free(b, p, SockKind::Stream));
        drop(t);

        // Exact UDP bind blocks UDP only.
        let u = match bind_to_udp(a, p) {
            Some(s) => s,
            None => return,
        };
        assert!(!real_endpoint_free(a, p, SockKind::Dgram));
        drop(u);

        // Wildcard TCP bind blocks every 127.x on that port.  On Windows the
        // std-socket fallback cannot reproduce the exact wildcard conflict
        // (the product target is Linux/Android where the libc probe does).
        if cfg!(any(target_os = "linux", target_os = "android")) {
            let w = match std::net::TcpListener::bind(("0.0.0.0", p)) {
                Ok(l) => l,
                Err(_) => return,
            };
            assert!(!real_endpoint_free(a, p, SockKind::Stream));
            drop(w);
        }

        // Free again once closed.
        assert!(real_endpoint_free(a, p, SockKind::Stream));
    }

    #[test]
    fn real_applet_prints_300_valid_endpoints() {
        for _ in 0..300 {
            let mut out = Output::new();
            let rc = run_real(&["get_randport".into()], &mut out);
            assert_eq!(rc, 0, "stderr: {}", out.stderr_lossy());
            let s = out.stdout_lossy();
            assert!(s.ends_with('\n'));
            let line = s.trim_end_matches('\n');
            let (ip, port) = line.split_once(':').expect("ip:port");
            assert!(ip.starts_with("127."));
            let octets: Vec<u32> = ip.split('.').map(|x| x.parse::<u32>().unwrap()).collect();
            assert_eq!(octets.len(), 4);
            assert_eq!(octets[0], 127);
            assert!((16..=31).contains(&octets[1]));
            assert!(octets[2] <= 255);
            assert!((1..=254).contains(&octets[3]));
            let port: u32 = port.parse().unwrap();
            assert!((1024..=65535).contains(&port));
            assert_eq!(s.matches('\n').count(), 1);
        }
    }

    #[test]
    fn real_applet_usage_error() {
        let mut out = Output::new();
        assert_eq!(run_real(&["get_randport".into(), "x".into()], &mut out), 2);
        assert_eq!(out.stderr_lossy(), "usage: get_randport\n");
    }
}
