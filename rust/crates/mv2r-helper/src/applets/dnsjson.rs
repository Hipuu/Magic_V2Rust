//! `dnsjson` applet, ported from `native/jni/dnsjson.cpp`.
//!
//! `dnsjson <domain> [dns_server_ip]` resolves A and AAAA records and prints
//! a deterministic JSON object:
//!
//! ```json
//! {
//!   "error": false,
//!   "ipv4": ["1.2.3.4"],
//!   "ipv6": []
//! }
//! ```
//!
//! `argv[2]` forms: `8.8.8.8` explicit server (manual UDP, as `MV_XRAY_UID`
//! when root); `?8.8.8.8` / `?` / absent: system resolver with a 1 s deadline
//! first, then manual UDP against the fallback (default 8.8.8.8).

use super::Output;
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::paths::{AID_INET, MV_XRAY_UID};
#[cfg(all(any(target_os = "linux", target_os = "android"), test))]
use crate::service::util;

/// System resolver deadline (`SYSTEM_RESOLVER_TIMEOUT_MS`).
pub const SYSTEM_RESOLVER_TIMEOUT_MS: i32 = 1000;
/// Default manual fallback server.
pub const DEFAULT_FALLBACK_DNS: &str = "8.8.8.8";
/// Manual UDP socket timeout in ms (C `{2, 0}` timeval).
pub const MANUAL_DNS_TIMEOUT_MS: u64 = 2000;

/// Platform backend for DNS queries and the system resolver.
pub trait DnsBackend {
    fn is_root(&mut self) -> bool;
    /// Best-effort drop to xray's uid (`setgroups(1, AID_INET)` + setresuid).
    fn drop_to_xray_uid(&mut self);
    /// Sends a raw DNS UDP query to `server_ip:53` and returns the response
    /// bytes (at most 512), or `None` on send/receive failure/timeout.
    fn query(&mut self, server_ip: &str, packet: &[u8], timeout_ms: u64) -> Option<Vec<u8>>;
    /// System resolver with a deadline and best-effort local DNS proxy.
    /// Returns true on success; resolver diagnostics are appended to `err`.
    fn resolve_system(
        &mut self,
        hostname: &str,
        timeout_ms: i32,
        proxy_upstream_ip: &str,
        out4: &mut Vec<String>,
        out6: &mut Vec<String>,
        err: &mut Vec<u8>,
    ) -> bool;
}

/// Converts `"example.com"` into DNS wire labels `\x07example\x03com\x00`.
pub fn format_domain(domain: &str, buf: &mut Vec<u8>) {
    let bytes = domain.as_bytes();
    let mut start = 0usize;
    let mut end = bytes.iter().position(|&b| b == b'.');
    while let Some(e) = end {
        buf.push((e - start) as u8);
        buf.extend_from_slice(&bytes[start..e]);
        start = e + 1;
        end = bytes[start..]
            .iter()
            .position(|&b| b == b'.')
            .map(|i| start + i);
    }
    buf.push((bytes.len() - start) as u8);
    buf.extend_from_slice(&bytes[start..]);
    buf.push(0);
}

/// Builds a recursive DNS query packet (ID 0x4321, RD=1, one question).
pub fn build_query(domain: &str, qtype: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(12 + domain.len() + 6);
    // DNSHeader: id=0x4321, flags=0x0100, qdcount=1, ancount=nscount=arcount=0.
    packet.extend_from_slice(&[
        0x43, 0x21, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    format_domain(domain, &mut packet);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // IN
    packet
}

/// Formats IPv6 bytes like `inet_ntop(AF_INET6)` (RFC 5952 plus the
/// IPv4-mapped dotted-quad form).
pub fn format_ipv6(addr: &[u8; 16]) -> String {
    let mut words = [0u16; 8];
    for i in 0..8 {
        words[i] = u16::from_be_bytes([addr[2 * i], addr[2 * i + 1]]);
    }
    // Longest run of zero words (length >= 2; earliest wins ties).
    let mut best_base: i32 = -1;
    let mut best_len: usize = 0;
    let mut cur_base: i32 = -1;
    let mut cur_len = 0usize;
    for (i, &w) in words.iter().enumerate() {
        if w == 0 {
            if cur_base == -1 {
                cur_base = i as i32;
                cur_len = 1;
            } else {
                cur_len += 1;
            }
        } else if cur_base != -1 {
            if cur_len >= 2 && (best_base == -1 || cur_len > best_len) {
                best_base = cur_base;
                best_len = cur_len;
            }
            cur_base = -1;
        }
    }
    if cur_base != -1 && cur_len >= 2 && (best_base == -1 || cur_len > best_len) {
        best_base = cur_base;
        best_len = cur_len;
    }
    // IPv4-mapped / BSD inet_ntop long-zero-prefix special cases.
    if best_base == 0
        && (best_len == 6
            || (best_len == 7 && words[7] != 0x0001)
            || (best_len == 5 && words[5] == 0xffff))
    {
        let mut out = String::from("::");
        if best_len == 5 {
            out.push_str("ffff:");
        }
        out.push_str(&format!(
            "{}.{}.{}.{}",
            words[6] >> 8,
            words[6] & 0xff,
            words[7] >> 8,
            words[7] & 0xff
        ));
        return out;
    }
    let mut out = String::new();
    let mut just_double = false;
    let mut i = 0usize;
    while i < 8 {
        if best_base >= 0 && i == best_base as usize {
            out.push_str("::");
            just_double = true;
            i += best_len;
            continue;
        }
        if !out.is_empty() && !just_double {
            out.push(':');
        }
        out.push_str(&format!("{:x}", words[i]));
        just_double = false;
        i += 1;
    }
    out
}

/// Parses a DNS response packet, appending IPv4/IPv6 answers to `out_ips`.
/// Returns false on an unusable packet (len <= header or non-zero RCODE).
pub fn parse_response(response: &[u8], out_ips: &mut Vec<String>) -> bool {
    if response.len() <= 12 {
        return false;
    }
    let res_flags = u16::from_be_bytes([response[2], response[3]]);
    if res_flags & 0x000f != 0 {
        return false;
    }
    let ancount = u16::from_be_bytes([response[6], response[7]]) as usize;
    if ancount == 0 {
        return true;
    }
    let len = response.len();
    let mut idx = 12usize;
    while idx < len && response[idx] != 0 {
        if response[idx] & 0xc0 == 0xc0 {
            idx += 2;
            break;
        }
        idx += response[idx] as usize + 1;
    }
    if idx < len && response[idx] == 0 {
        idx += 1;
    }
    idx = idx.saturating_add(4); // QTYPE + QCLASS
    for _ in 0..ancount {
        if idx >= len {
            break;
        }
        // Skip NAME.
        if response[idx] & 0xc0 == 0xc0 {
            idx += 2;
        } else {
            while idx < len && response[idx] != 0 {
                idx += response[idx] as usize + 1;
            }
            idx += 1;
        }
        if idx + 10 > len {
            break;
        }
        let rtype = u16::from_be_bytes([response[idx], response[idx + 1]]);
        let rdlength = u16::from_be_bytes([response[idx + 8], response[idx + 9]]) as usize;
        idx += 10;
        if idx + rdlength > len {
            break;
        }
        if rtype == 1 && rdlength == 4 {
            out_ips.push(format!(
                "{}.{}.{}.{}",
                response[idx],
                response[idx + 1],
                response[idx + 2],
                response[idx + 3]
            ));
        } else if rtype == 28 && rdlength == 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(&response[idx..idx + 16]);
            out_ips.push(format_ipv6(&b));
        }
        idx += rdlength;
    }
    true
}

/// `perform_dns_query`: query one record type (`qtype` 1 = A, 28 = AAAA).
pub fn perform_dns_query(
    domain: &str,
    server_ip: &str,
    qtype: u16,
    out_ips: &mut Vec<String>,
    backend: &mut dyn DnsBackend,
) -> bool {
    let packet = build_query(domain, qtype);
    let Some(response) = backend.query(server_ip, &packet, MANUAL_DNS_TIMEOUT_MS) else {
        return false;
    };
    parse_response(&response, out_ips)
}

/// Renders the JSON document printed to stdout.
pub fn format_json(error: bool, ipv4: &[String], ipv6: &[String]) -> Vec<u8> {
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str(&format!("  \"error\": {},\n", error));
    s.push_str("  \"ipv4\": [");
    for (i, ip) in ipv4.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        s.push('"');
        s.push_str(ip);
        s.push('"');
    }
    s.push_str("],\n");
    s.push_str("  \"ipv6\": [");
    for (i, ip) in ipv6.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        s.push('"');
        s.push_str(ip);
        s.push('"');
    }
    s.push_str("]\n}\n");
    s.into_bytes()
}

/// Runs the applet with an injected backend.
pub fn run_with(args: &[String], backend: &mut dyn DnsBackend, out: &mut Output) -> i32 {
    if args.len() < 2 {
        out.out_bytes(&format_json(true, &[], &[]));
        return 1;
    }
    let domain = args[1].clone();
    let mut ipv4_list: Vec<String> = Vec::new();
    let mut ipv6_list: Vec<String> = Vec::new();
    let has_error;
    let has_fallback_arg = args.len() >= 3 && args[2].starts_with('?');
    let has_explicit_server = args.len() >= 3 && !args[2].starts_with('?');
    if has_explicit_server {
        let dns_server = args[2].clone();
        if backend.is_root() {
            backend.drop_to_xray_uid();
        }
        let ok_v4 = perform_dns_query(&domain, &dns_server, 1, &mut ipv4_list, backend);
        let ok_v6 = perform_dns_query(&domain, &dns_server, 28, &mut ipv6_list, backend);
        has_error = !ok_v4 && !ok_v6;
    } else {
        let mut fallback_server = DEFAULT_FALLBACK_DNS.to_string();
        if has_fallback_arg && args[2].len() > 1 {
            fallback_server = args[2][1..].to_string();
        }
        let mut err = Vec::new();
        let ok = backend.resolve_system(
            &domain,
            SYSTEM_RESOLVER_TIMEOUT_MS,
            &fallback_server,
            &mut ipv4_list,
            &mut ipv6_list,
            &mut err,
        );
        out.err_bytes(&err);
        if !ok {
            ipv4_list.clear();
            ipv6_list.clear();
            let ok_v4 = perform_dns_query(&domain, &fallback_server, 1, &mut ipv4_list, backend);
            let ok_v6 = perform_dns_query(&domain, &fallback_server, 28, &mut ipv6_list, backend);
            has_error = !ok_v4 && !ok_v6;
        } else {
            has_error = false;
        }
    }
    out.out_bytes(&format_json(has_error, &ipv4_list, &ipv6_list));
    if has_error {
        1
    } else {
        0
    }
}

/// Real backend: libc UDP sockets + `getaddrinfo()` on Unix, std resolver on
/// other hosts (manual UDP returns no response there).
#[derive(Default)]
pub struct RealBackend;

impl DnsBackend for RealBackend {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn is_root(&mut self) -> bool {
        // SAFETY: geteuid() has no arguments or failure mode.
        unsafe { libc::geteuid() == 0 }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn is_root(&mut self) -> bool {
        false
    }

    fn drop_to_xray_uid(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let inet: libc::gid_t = AID_INET as libc::gid_t;
            // SAFETY: &inet is a valid single gid_t; errors ignored like C.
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

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn query(&mut self, server_ip: &str, packet: &[u8], timeout_ms: u64) -> Option<Vec<u8>> {
        use std::mem::size_of;
        let is_v6 = server_ip.contains(':');
        let family = if is_v6 { libc::AF_INET6 } else { libc::AF_INET };
        // SAFETY: socket(2) with scalar arguments.
        let sock = unsafe { libc::socket(family, libc::SOCK_DGRAM, libc::IPPROTO_UDP) };
        if sock < 0 {
            return None;
        }
        let tv = libc::timeval {
            tv_sec: (timeout_ms / 1000) as libc::time_t,
            tv_usec: ((timeout_ms % 1000) * 1000) as libc::suseconds_t,
        };
        // SAFETY: tv is a valid timeval for SO_RCVTIMEO; errors ignored like C.
        unsafe {
            libc::setsockopt(
                sock,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let send_len = if is_v6 {
            let sa = &mut storage as *mut _ as *mut libc::sockaddr_in6;
            // SAFETY: storage is zeroed and large enough for sockaddr_in6.
            unsafe {
                (*sa).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                (*sa).sin6_port = 53u16.to_be();
                if let Some(v6) = crate::applets::tcping::parse_ipv6(server_ip) {
                    (*sa).sin6_addr = libc::in6_addr { s6_addr: v6 };
                }
            }
            size_of::<libc::sockaddr_in6>()
        } else {
            let sa = &mut storage as *mut _ as *mut libc::sockaddr_in;
            // SAFETY: storage is zeroed and large enough for sockaddr_in.
            unsafe {
                (*sa).sin_family = libc::AF_INET as libc::sa_family_t;
                (*sa).sin_port = 53u16.to_be();
                if let Some(v4) = crate::applets::tcping::parse_ipv4(server_ip) {
                    (*sa).sin_addr = libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4),
                    };
                }
            }
            size_of::<libc::sockaddr_in>()
        };
        // SAFETY: storage holds a sockaddr of send_len bytes; packet is valid.
        let sent = unsafe {
            libc::sendto(
                sock,
                packet.as_ptr().cast::<libc::c_void>(),
                packet.len(),
                0,
                &storage as *const libc::sockaddr_storage as *const libc::sockaddr,
                send_len as libc::socklen_t,
            )
        };
        if sent < 0 {
            // SAFETY: sock is owned by this function.
            unsafe { libc::close(sock) };
            return None;
        }
        let mut buf = [0u8; 512];
        // SAFETY: buf is a valid writable 512-byte buffer for recvfrom.
        let n = unsafe {
            libc::recvfrom(
                sock,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        // SAFETY: sock is owned by this function.
        unsafe { libc::close(sock) };
        if n < 0 {
            None
        } else {
            Some(buf[..n as usize].to_vec())
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn query(&mut self, _server_ip: &str, _packet: &[u8], _timeout_ms: u64) -> Option<Vec<u8>> {
        None
    }

    fn resolve_system(
        &mut self,
        hostname: &str,
        timeout_ms: i32,
        proxy_upstream_ip: &str,
        out4: &mut Vec<String>,
        out6: &mut Vec<String>,
        err: &mut Vec<u8>,
    ) -> bool {
        let timeout = timeout_ms.max(0) as u64;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = proxy_upstream_ip;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let proxy = LocalDnsProxy::start(proxy_upstream_ip);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let result = {
            let (tx, rx) = std::sync::mpsc::channel();
            let host = hostname.to_string();
            let _ = std::thread::Builder::new()
                .name("dnsjson-res".to_string())
                .spawn(move || {
                    let r = getaddrinfo_blocking(&host);
                    let _ = tx.send(r);
                });
            match rx.recv_timeout(std::time::Duration::from_millis(timeout)) {
                Ok(r) => Some(r),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => None,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    Some(Err("getaddrinfo worker stopped".to_string()))
                }
            }
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(mut p) = proxy {
            p.stop();
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let result = {
            let (tx, rx) = std::sync::mpsc::channel();
            let host = hostname.to_string();
            let _ = std::thread::Builder::new()
                .name("dnsjson-res".to_string())
                .spawn(move || {
                    use std::net::ToSocketAddrs;
                    let r = match (host.as_str(), 0u16).to_socket_addrs() {
                        Ok(addrs) => {
                            let mut v4 = Vec::new();
                            let mut v6 = Vec::new();
                            for a in addrs {
                                match a {
                                    std::net::SocketAddr::V4(v) => v4.push(v.ip().to_string()),
                                    std::net::SocketAddr::V6(v) => {
                                        v6.push(format_ipv6(&v.ip().octets()))
                                    }
                                }
                            }
                            Ok((v4, v6))
                        }
                        Err(e) => Err(e.to_string()),
                    };
                    let _ = tx.send(r);
                });
            match rx.recv_timeout(std::time::Duration::from_millis(timeout)) {
                Ok(r) => Some(r),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => None,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    Some(Err("getaddrinfo worker stopped".to_string()))
                }
            }
        };
        match result {
            None => {
                err.extend_from_slice(
                    format!("getaddrinfo timed out after {timeout_ms}ms\n").as_bytes(),
                );
                false
            }
            Some(Err(msg)) => {
                err.extend_from_slice(format!("getaddrinfo error: {msg}\n").as_bytes());
                false
            }
            Some(Ok((v4, v6))) => {
                *out4 = v4;
                *out6 = v6;
                true
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn getaddrinfo_blocking(hostname: &str) -> Result<(Vec<String>, Vec<String>), String> {
    use std::ffi::CStr;
    let Ok(host) = std::ffi::CString::new(hostname) else {
        return Err("invalid hostname".to_string());
    };
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_family = libc::AF_UNSPEC;
    hints.ai_socktype = libc::SOCK_STREAM;
    let mut res: *mut libc::addrinfo = std::ptr::null_mut();
    // SAFETY: host is a valid C string, hints is initialized, res is a valid
    // out pointer; getaddrinfo allocates the result list freed below.
    let status = unsafe { libc::getaddrinfo(host.as_ptr(), std::ptr::null(), &hints, &mut res) };
    if status != 0 {
        // SAFETY: gai_strerror returns a static NUL-terminated string.
        let msg = unsafe { CStr::from_ptr(libc::gai_strerror(status)) }
            .to_string_lossy()
            .into_owned();
        return Err(msg);
    }
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut p = res;
    while !p.is_null() {
        // SAFETY: p points to a valid addrinfo node from getaddrinfo.
        let ai = unsafe { &*p };
        if ai.ai_family == libc::AF_INET && !ai.ai_addr.is_null() {
            // SAFETY: ai_addr points to a sockaddr_in for AF_INET.
            let sin = unsafe { &*(ai.ai_addr as *const libc::sockaddr_in) };
            let b = sin.sin_addr.s_addr.to_ne_bytes();
            v4.push(format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]));
        } else if ai.ai_family == libc::AF_INET6 && !ai.ai_addr.is_null() {
            // SAFETY: ai_addr points to a sockaddr_in6 for AF_INET6.
            let sin6 = unsafe { &*(ai.ai_addr as *const libc::sockaddr_in6) };
            v6.push(format_ipv6(&sin6.sin6_addr.s6_addr));
        }
        p = ai.ai_next;
    }
    if !res.is_null() {
        // SAFETY: res is the list allocated by getaddrinfo above.
        unsafe { libc::freeaddrinfo(res) };
    }
    Ok((v4, v6))
}

/// Best-effort local DNS proxy binding `0.0.0.0:53` to catch resolver
/// queries that land on 0.0.0.0 and forward them to a real upstream server
/// (workaround for the WSA resolver bug described in `dnsjson.cpp`).
#[cfg(any(target_os = "linux", target_os = "android"))]
struct LocalDnsProxy {
    sock: i32,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl LocalDnsProxy {
    fn start(upstream_ip: &str) -> Option<Self> {
        use std::mem::size_of;
        // SAFETY: socket(2) with scalar arguments.
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_UDP) };
        if sock < 0 {
            return None;
        }
        let one: libc::c_int = 1;
        // SAFETY: &one is a valid int for SO_REUSEADDR; errors ignored.
        unsafe {
            libc::setsockopt(
                sock,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                &one as *const libc::c_int as *const libc::c_void,
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_addr = libc::in_addr { s_addr: 0 }; // INADDR_ANY
        addr.sin_port = 53u16.to_be();
        // SAFETY: addr is a valid sockaddr_in for bind.
        let rc = unsafe {
            libc::bind(
                sock,
                &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            // SAFETY: sock is owned here.
            unsafe { libc::close(sock) };
            return None;
        }
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 200_000,
        };
        // SAFETY: tv is a valid timeval for SO_RCVTIMEO; errors ignored.
        unsafe {
            libc::setsockopt(
                sock,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop2 = stop.clone();
        let upstream = upstream_ip.to_string();
        let spawned = std::thread::Builder::new()
            .name("dnsjson-proxy".to_string())
            .spawn(move || {
                use std::sync::atomic::Ordering;
                let mut buf = [0u8; 512];
                while !stop2.load(Ordering::SeqCst) {
                    let mut client: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                    let mut client_len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
                    // SAFETY: buf/client/client_len are valid recvfrom arguments.
                    let n = unsafe {
                        libc::recvfrom(
                            sock,
                            buf.as_mut_ptr().cast::<libc::c_void>(),
                            buf.len(),
                            0,
                            &mut client as *mut libc::sockaddr_in as *mut libc::sockaddr,
                            &mut client_len,
                        )
                    };
                    if n <= 0 {
                        continue;
                    }
                    // SAFETY: socket(2) with scalar arguments.
                    let up =
                        unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_UDP) };
                    if up < 0 {
                        continue;
                    }
                    let utv = libc::timeval {
                        tv_sec: 1,
                        tv_usec: 0,
                    };
                    // SAFETY: utv is a valid timeval for SO_RCVTIMEO.
                    unsafe {
                        libc::setsockopt(
                            up,
                            libc::SOL_SOCKET,
                            libc::SO_RCVTIMEO,
                            &utv as *const libc::timeval as *const libc::c_void,
                            size_of::<libc::timeval>() as libc::socklen_t,
                        );
                    }
                    let mut up_addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                    up_addr.sin_family = libc::AF_INET as libc::sa_family_t;
                    up_addr.sin_port = 53u16.to_be();
                    if let Some(v4) = crate::applets::tcping::parse_ipv4(&upstream) {
                        up_addr.sin_addr = libc::in_addr {
                            s_addr: u32::from_ne_bytes(v4),
                        };
                    }
                    // SAFETY: buf[..n] is valid, up_addr is a valid sockaddr_in.
                    let sent = unsafe {
                        libc::sendto(
                            up,
                            buf.as_ptr().cast::<libc::c_void>(),
                            n as usize,
                            0,
                            &up_addr as *const libc::sockaddr_in as *const libc::sockaddr,
                            size_of::<libc::sockaddr_in>() as libc::socklen_t,
                        )
                    };
                    if sent >= 0 {
                        let mut resp = [0u8; 512];
                        // SAFETY: resp is a valid 512-byte buffer.
                        let rn = unsafe {
                            libc::recvfrom(
                                up,
                                resp.as_mut_ptr().cast::<libc::c_void>(),
                                resp.len(),
                                0,
                                std::ptr::null_mut(),
                                std::ptr::null_mut(),
                            )
                        };
                        if rn > 0 {
                            // SAFETY: resp[..rn] is valid; client/client_len from recvfrom.
                            unsafe {
                                libc::sendto(
                                    sock,
                                    resp.as_ptr().cast::<libc::c_void>(),
                                    rn as usize,
                                    0,
                                    &client as *const libc::sockaddr_in as *const libc::sockaddr,
                                    client_len,
                                );
                            }
                        }
                    }
                    // SAFETY: up is owned by this iteration.
                    unsafe { libc::close(up) };
                }
            });
        let thread = match spawned {
            Ok(t) => t,
            Err(_) => {
                // SAFETY: sock is owned here on the spawn-failure path.
                unsafe { libc::close(sock) };
                return None;
            }
        };
        Some(LocalDnsProxy {
            sock,
            stop,
            thread: Some(thread),
        })
    }

    fn stop(&mut self) {
        use std::sync::atomic::Ordering;
        if let Some(t) = self.thread.take() {
            self.stop.store(true, Ordering::SeqCst);
            let _ = t.join();
        }
        if self.sock >= 0 {
            // SAFETY: sock is owned by this proxy.
            unsafe { libc::close(self.sock) };
            self.sock = -1;
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Drop for LocalDnsProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Real `dnsjson` entry point.
pub fn run_real(args: &[String], out: &mut Output) -> i32 {
    let mut backend = RealBackend;
    run_with(args, &mut backend, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::applets::tcping::parse_ipv6;

    // ------------------------------------------------- DNS wire tests ---

    fn build_response(
        id: u16,
        flags: u16,
        question: &[u8],
        answers: &[u8],
        ancount: u16,
    ) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&id.to_be_bytes());
        r.extend_from_slice(&flags.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        r.extend_from_slice(&ancount.to_be_bytes());
        r.extend_from_slice(&0u16.to_be_bytes());
        r.extend_from_slice(&0u16.to_be_bytes());
        r.extend_from_slice(question);
        r.extend_from_slice(answers);
        r
    }

    fn question(domain: &str, qtype: u16) -> Vec<u8> {
        let mut q = Vec::new();
        format_domain(domain, &mut q);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    fn answer(ptr: u16, rtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut a = Vec::new();
        a.extend_from_slice(&(0xc000u16 | ptr).to_be_bytes());
        a.extend_from_slice(&rtype.to_be_bytes());
        a.extend_from_slice(&1u16.to_be_bytes());
        a.extend_from_slice(&60u32.to_be_bytes());
        a.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        a.extend_from_slice(rdata);
        a
    }

    #[test]
    fn format_domain_matches_c() {
        let mut b = Vec::new();
        format_domain("example.com", &mut b);
        assert_eq!(b, b"\x07example\x03com\x00");
        b.clear();
        format_domain("", &mut b);
        assert_eq!(b, vec![0, 0]);
        b.clear();
        format_domain("a.b", &mut b);
        assert_eq!(b, b"\x01a\x01b\x00");
        b.clear();
        format_domain("example.com.", &mut b);
        assert_eq!(b, b"\x07example\x03com\x00\x00");
        b.clear();
        format_domain("com", &mut b);
        assert_eq!(b, b"\x03com\x00");
    }

    #[test]
    fn build_query_bytes_exact() {
        let q = build_query("example.com", 1);
        let mut expected = vec![
            0x43, 0x21, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        expected.extend_from_slice(b"\x07example\x03com\x00");
        expected.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        assert_eq!(q, expected);
        let q6 = build_query("example.com", 28);
        assert_eq!(&q6[q6.len() - 4..], &[0x00, 0x1c, 0x00, 0x01]);
    }

    #[test]
    fn parse_response_extracts_a_and_aaaa() {
        let q = question("example.com", 1);
        let mut answers = answer(12, 1, &[93, 184, 216, 34]);
        answers.extend_from_slice(&answer(12, 1, &[1, 2, 3, 4]));
        answers.extend_from_slice(&answer(
            12,
            28,
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ));
        // CNAME (type 5) is skipped.
        answers.extend_from_slice(&answer(12, 5, b"\x03cdn\x00"));
        let resp = build_response(0x4321, 0x8180, &q, &answers, 4);
        let mut ips = Vec::new();
        assert!(parse_response(&resp, &mut ips));
        assert_eq!(
            ips,
            vec![
                "93.184.216.34".to_string(),
                "1.2.3.4".to_string(),
                "2001:db8::1".to_string()
            ]
        );
    }

    #[test]
    fn parse_response_edge_cases() {
        let q = question("example.com", 1);
        let mut ips = Vec::new();
        // Too short (<= 12 bytes).
        assert!(!parse_response(&[0u8; 12], &mut ips));
        assert!(!parse_response(&[], &mut ips));
        // RCODE non-zero -> false.
        let bad = build_response(0x4321, 0x8183, &q, &[], 0);
        assert!(!parse_response(&bad, &mut ips));
        // Zero answers -> true, nothing added.
        let empty = build_response(0x4321, 0x8180, &q, &[], 0);
        assert!(parse_response(&empty, &mut ips));
        assert!(ips.is_empty());
        // Truncated answer (rdlength runs past buffer) stops parsing,
        // returns true with answers parsed so far.
        let mut answers = answer(12, 1, &[8, 8, 8, 8]);
        let mut trunc = answer(12, 1, &[9, 9, 9, 9]);
        trunc.truncate(trunc.len() - 2);
        answers.extend_from_slice(&trunc);
        let resp = build_response(0x4321, 0x8180, &q, &answers, 2);
        let mut ips = Vec::new();
        assert!(parse_response(&resp, &mut ips));
        assert_eq!(ips, vec!["8.8.8.8".to_string()]);
        // Answer with an uncompressed name.
        let mut raw_name = Vec::new();
        format_domain("example.com", &mut raw_name);
        raw_name.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 5, 6, 7, 8]);
        let q2 = question("example.com", 1);
        let r = build_response(0x4321, 0x8180, &q2, &raw_name, 1);
        let mut ips = Vec::new();
        assert!(parse_response(&r, &mut ips));
        assert_eq!(ips, vec!["5.6.7.8".to_string()]);
        // IPv6 answer through a compressed answer name.
        let q3 = question("x", 28);
        let ans_aaaa = answer(
            12,
            28,
            &[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        );
        let r6 = build_response(0x4321, 0x8180, &q3, &ans_aaaa, 1);
        let mut ips = Vec::new();
        assert!(parse_response(&r6, &mut ips));
        assert_eq!(ips, vec!["fe80::1".to_string()]);
    }

    #[test]
    fn ipv6_formatting_matches_inet_ntop() {
        let f = |s: &str| format_ipv6(&parse_ipv6(s).unwrap());
        assert_eq!(f("::"), "::");
        assert_eq!(f("::1"), "::1");
        assert_eq!(f("1::"), "1::");
        assert_eq!(f("2001:db8::1"), "2001:db8::1");
        assert_eq!(f("2001:db8:0:0:1:0:0:1"), "2001:db8::1:0:0:1");
        assert_eq!(f("1:0:2:3:4:5:6:7"), "1:0:2:3:4:5:6:7");
        assert_eq!(f("1:0:0:2:0:0:0:3"), "1:0:0:2::3");
        assert_eq!(f("fe80::1:2"), "fe80::1:2");
        assert_eq!(f("::ffff:1.2.3.4"), "::ffff:1.2.3.4");
        assert_eq!(
            f("2001:db8:85a3:0:0:8a2e:370:7334"),
            "2001:db8:85a3::8a2e:370:7334"
        );
        // Tie on zero-run length: first run wins.
        assert_eq!(f("1:0:0:2:0:0:3:4"), "1::2:0:0:3:4");
    }

    #[test]
    fn json_format_matches_c_output() {
        assert_eq!(
            String::from_utf8(format_json(true, &[], &[])).unwrap(),
            "{\n  \"error\": true,\n  \"ipv4\": [],\n  \"ipv6\": []\n}\n"
        );
        assert_eq!(
            String::from_utf8(format_json(
                false,
                &["1.2.3.4".into(), "5.6.7.8".into()],
                &["2001:db8::1".into()]
            ))
            .unwrap(),
            "{\n  \"error\": false,\n  \"ipv4\": [\"1.2.3.4\", \"5.6.7.8\"],\n  \"ipv6\": [\"2001:db8::1\"]\n}\n"
        );
    }

    // ------------------------------------------------ fake backend ---

    #[derive(Default)]
    struct FakeDns {
        root: bool,
        dropped: bool,
        queries: Vec<(String, Vec<u8>, u64)>,
        responses: Vec<Option<Vec<u8>>>,
        resolve_ok: bool,
        resolve_v4: Vec<String>,
        resolve_v6: Vec<String>,
        resolve_err: Vec<u8>,
        resolve_calls: Vec<(String, i32, String)>,
    }

    impl DnsBackend for FakeDns {
        fn is_root(&mut self) -> bool {
            self.root
        }
        fn drop_to_xray_uid(&mut self) {
            self.dropped = true;
        }
        fn query(&mut self, server_ip: &str, packet: &[u8], timeout_ms: u64) -> Option<Vec<u8>> {
            self.queries
                .push((server_ip.to_string(), packet.to_vec(), timeout_ms));
            if self.responses.is_empty() {
                None
            } else {
                self.responses.remove(0)
            }
        }
        fn resolve_system(
            &mut self,
            hostname: &str,
            timeout_ms: i32,
            proxy_upstream_ip: &str,
            out4: &mut Vec<String>,
            out6: &mut Vec<String>,
            err: &mut Vec<u8>,
        ) -> bool {
            self.resolve_calls.push((
                hostname.to_string(),
                timeout_ms,
                proxy_upstream_ip.to_string(),
            ));
            err.extend_from_slice(&self.resolve_err);
            if self.resolve_ok {
                out4.extend(self.resolve_v4.clone());
                out6.extend(self.resolve_v6.clone());
            }
            self.resolve_ok
        }
    }

    fn resp_a(domain: &str, ip: [u8; 4]) -> Vec<u8> {
        let q = question(domain, 1);
        let a = answer(12, 1, &ip);
        build_response(0x4321, 0x8180, &q, &a, 1)
    }

    fn resp_aaaa(domain: &str, ip: [u8; 16]) -> Vec<u8> {
        let q = question(domain, 28);
        let a = answer(12, 28, &ip);
        build_response(0x4321, 0x8180, &q, &a, 1)
    }

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn missing_domain_prints_error_json_exit_1() {
        let mut f = FakeDns::default();
        let mut out = Output::new();
        assert_eq!(run_with(&args(&["dnsjson"]), &mut f, &mut out), 1);
        assert_eq!(
            out.stdout_lossy(),
            "{\n  \"error\": true,\n  \"ipv4\": [],\n  \"ipv6\": []\n}\n"
        );
        assert!(out.stderr.is_empty());
        assert!(f.queries.is_empty() && f.resolve_calls.is_empty());
    }

    #[test]
    fn explicit_server_queries_a_then_aaaa_and_drops_when_root() {
        let mut f = FakeDns {
            root: true,
            responses: vec![
                Some(resp_a("example.com", [93, 184, 216, 34])),
                Some(resp_aaaa(
                    "example.com",
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                )),
            ],
            ..Default::default()
        };
        let mut out = Output::new();
        let rc = run_with(
            &args(&["dnsjson", "example.com", "9.9.9.9"]),
            &mut f,
            &mut out,
        );
        assert_eq!(rc, 0);
        assert!(f.dropped);
        assert_eq!(f.queries.len(), 2);
        assert_eq!(f.queries[0].0, "9.9.9.9");
        assert_eq!(f.queries[1].0, "9.9.9.9");
        assert_eq!(f.queries[0].2, 2000);
        // First query is A (qtype at end of packet), second AAAA.
        let p0 = &f.queries[0].1;
        let p1 = &f.queries[1].1;
        assert_eq!(&p0[p0.len() - 4..], &[0, 1, 0, 1]);
        assert_eq!(&p1[p1.len() - 4..], &[0, 28, 0, 1]);
        assert_eq!(
            out.stdout_lossy(),
            "{\n  \"error\": false,\n  \"ipv4\": [\"93.184.216.34\"],\n  \"ipv6\": [\"2001:db8::1\"]\n}\n"
        );
        assert!(out.stderr.is_empty());
        assert!(f.resolve_calls.is_empty());

        // Non-root does not drop.
        let mut f2 = FakeDns {
            responses: vec![Some(resp_a("a.b", [1, 2, 3, 4])), None],
            ..Default::default()
        };
        let mut out = Output::new();
        assert_eq!(
            run_with(&args(&["dnsjson", "a.b", "1.1.1.1"]), &mut f2, &mut out),
            0
        );
        assert!(!f2.dropped);
        // One family empty but the other answered -> error false.
        assert_eq!(
            out.stdout_lossy(),
            "{\n  \"error\": false,\n  \"ipv4\": [\"1.2.3.4\"],\n  \"ipv6\": []\n}\n"
        );
    }

    #[test]
    fn explicit_server_all_queries_fail_is_error_exit_1() {
        let mut f = FakeDns::default();
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["dnsjson", "example.com", "8.8.8.8"]),
                &mut f,
                &mut out
            ),
            1
        );
        assert_eq!(f.queries.len(), 2);
        assert_eq!(
            out.stdout_lossy(),
            "{\n  \"error\": true,\n  \"ipv4\": [],\n  \"ipv6\": []\n}\n"
        );
        // Malformed/short response counts as failure too.
        let mut f = FakeDns {
            responses: vec![Some(vec![0; 5]), Some(vec![0; 12])],
            ..Default::default()
        };
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["dnsjson", "example.com", "8.8.8.8"]),
                &mut f,
                &mut out
            ),
            1
        );
        assert!(out.stdout_lossy().contains("\"error\": true"));
    }

    #[test]
    fn fallback_argument_forms_and_system_resolver_precedence() {
        // Absent arg -> system resolver first with 8.8.8.8 fallback.
        let mut f = FakeDns {
            resolve_ok: true,
            resolve_v4: vec!["10.0.0.1".into()],
            resolve_v6: vec!["::1".into()],
            ..Default::default()
        };
        let mut out = Output::new();
        assert_eq!(
            run_with(&args(&["dnsjson", "example.com"]), &mut f, &mut out),
            0
        );
        assert_eq!(
            f.resolve_calls,
            vec![("example.com".to_string(), 1000, "8.8.8.8".to_string())]
        );
        assert!(f.queries.is_empty());
        assert_eq!(
            out.stdout_lossy(),
            "{\n  \"error\": false,\n  \"ipv4\": [\"10.0.0.1\"],\n  \"ipv6\": [\"::1\"]\n}\n"
        );

        // "?1.1.1.1" -> fallback 1.1.1.1.
        let mut f = FakeDns {
            resolve_ok: true,
            ..Default::default()
        };
        let mut out = Output::new();
        assert_eq!(
            run_with(&args(&["dnsjson", "x", "?1.1.1.1"]), &mut f, &mut out),
            0
        );
        assert_eq!(f.resolve_calls[0].2, "1.1.1.1");

        // "?" -> default 8.8.8.8.
        let mut f = FakeDns {
            resolve_ok: true,
            ..Default::default()
        };
        let mut out = Output::new();
        assert_eq!(run_with(&args(&["dnsjson", "x", "?"]), &mut f, &mut out), 0);
        assert_eq!(f.resolve_calls[0].2, "8.8.8.8");

        // Resolver succeeds with empty lists: error stays false, no manual query.
        let mut f = FakeDns {
            resolve_ok: true,
            ..Default::default()
        };
        let mut out = Output::new();
        assert_eq!(run_with(&args(&["dnsjson", "x"]), &mut f, &mut out), 0);
        assert!(f.queries.is_empty());
        assert!(out.stdout_lossy().contains("\"error\": false"));

        // Resolver failure -> clears partial lists, writes its diagnostics to
        // stderr, then queries fallback server manually for A and AAAA.
        let mut f = FakeDns {
            resolve_ok: false,
            resolve_err: b"getaddrinfo timed out after 1000ms\n".to_vec(),
            responses: vec![Some(resp_a("x", [4, 3, 2, 1])), None],
            ..Default::default()
        };
        let mut out = Output::new();
        assert_eq!(
            run_with(&args(&["dnsjson", "x", "?9.9.9.9"]), &mut f, &mut out),
            0
        );
        assert_eq!(f.resolve_calls[0].2, "9.9.9.9");
        assert_eq!(out.stderr_lossy(), "getaddrinfo timed out after 1000ms\n");
        assert_eq!(f.queries.len(), 2);
        assert_eq!(f.queries[0].0, "9.9.9.9");
        assert_eq!(f.queries[1].0, "9.9.9.9");
        assert_eq!(
            out.stdout_lossy(),
            "{\n  \"error\": false,\n  \"ipv4\": [\"4.3.2.1\"],\n  \"ipv6\": []\n}\n"
        );

        // Resolver failure + manual failure -> error true exit 1.
        let mut f = FakeDns::default();
        let mut out = Output::new();
        assert_eq!(run_with(&args(&["dnsjson", "x"]), &mut f, &mut out), 1);
        assert_eq!(f.queries.len(), 2);
        assert!(out.stdout_lossy().contains("\"error\": true"));
        assert_eq!(out.stdout_lossy().matches("\"ipv4\": []").count(), 1);
        // Resolver timeout clears any stale lists: FakeDns only fills on success,
        // so verify with a partial response on manual path after failure.
        let mut f = FakeDns {
            resolve_ok: false,
            responses: vec![
                None,
                Some(resp_aaaa(
                    "x",
                    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                )),
            ],
            ..Default::default()
        };
        let mut out = Output::new();
        assert_eq!(run_with(&args(&["dnsjson", "x"]), &mut f, &mut out), 0);
        assert_eq!(
            out.stdout_lossy(),
            "{\n  \"error\": false,\n  \"ipv4\": [],\n  \"ipv6\": [\"::1\"]\n}\n"
        );
    }

    #[test]
    fn fallback_branch_does_not_drop_uid_even_as_root() {
        let mut f = FakeDns {
            root: true,
            resolve_ok: true,
            ..Default::default()
        };
        let mut out = Output::new();
        assert_eq!(run_with(&args(&["dnsjson", "x"]), &mut f, &mut out), 0);
        assert!(!f.dropped);
    }

    #[test]
    fn transport_is_one_way_through_perform_dns_query() {
        // Direct test of perform_dns_query with fake backend: query failure
        // returns false, malformed response returns false, empty answer true.
        struct Probe(Vec<Option<Vec<u8>>>);
        impl DnsBackend for Probe {
            fn is_root(&mut self) -> bool {
                false
            }
            fn drop_to_xray_uid(&mut self) {}
            fn query(&mut self, _s: &str, _p: &[u8], _t: u64) -> Option<Vec<u8>> {
                self.0.remove(0)
            }
            fn resolve_system(
                &mut self,
                _h: &str,
                _t: i32,
                _p: &str,
                _o4: &mut Vec<String>,
                _o6: &mut Vec<String>,
                _e: &mut Vec<u8>,
            ) -> bool {
                false
            }
        }
        let mut ips = Vec::new();
        let mut p = Probe(vec![None]);
        assert!(!perform_dns_query("a", "1.1.1.1", 1, &mut ips, &mut p));
        let q = question("a", 1);
        let empty = build_response(0x4321, 0x8180, &q, &[], 0);
        let mut p = Probe(vec![Some(empty)]);
        assert!(perform_dns_query("a", "1.1.1.1", 1, &mut ips, &mut p));
        assert!(ips.is_empty());
    }
}
