//! Port of `LatencyProbe.java`: the non-root twin of the root service's
//! latency monitor, probing gstatic.com through xray's loopback SOCKS5
//! inbound (the "Network Latency" tab).
//!
//! Measured like v2rayNG's `measureDelay`: one keep-alive connection through
//! the proxy is reused and a sample is the time from sending
//! `GET /generate_204` to the first response byte on the already-open
//! connection. When the connection has to be (re)opened a warm-up request is
//! sent first and discarded. Only loopback SOCKS addresses are accepted;
//! failures return `-1`.
//!
//! The Java class uses `java.net.Socket`; the port uses `std::net::TcpStream`
//! with the same 3 s connect/read timeouts, TCP_NODELAY and byte-level
//! protocol handling. It works on the host (tests drive it against a local
//! mock SOCKS5 server) and on Android. Calls are serialized by `&mut self`.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Target host of the probe request.
pub const HOST: &str = "gstatic.com";
/// `LatencyProbe.TIMEOUT_MS` (connect, read and write timeout).
pub const TIMEOUT_MS: u64 = 3000;
/// HTTP status line / host used by [`REQUEST`].
pub const REQUEST: &[u8] =
    b"GET /generate_204 HTTP/1.1\r\nHost: gstatic.com\r\nConnection: keep-alive\r\n\r\n";
/// Maximum response-head size before `header too long`.
pub const MAX_HEADER_CHARS: usize = 8192;
/// Maximum response body consumed (`content-length` limit).
pub const MAX_BODY_BYTES: u64 = 65536;

/// `LatencyProbe.REQ`.
pub fn request_bytes() -> &'static [u8] {
    REQUEST
}

/// SOCKS5 greeting: version 5, one method, "no authentication".
pub fn socks_greeting() -> [u8; 3] {
    [5, 1, 0]
}

/// SOCKS5 CONNECT request with a domain-name destination (ATYP 3), as Java
/// builds it: `05 01 00 03 <len> <host> <port hi> <port lo>`.
pub fn socks_connect_request(host: &str, port: u16) -> Vec<u8> {
    let h = host.as_bytes();
    let mut req = Vec::with_capacity(7 + h.len());
    req.extend_from_slice(&[5, 1, 0, 3, h.len() as u8]);
    req.extend_from_slice(h);
    req.extend_from_slice(&port.to_be_bytes());
    req
}

/// Number of extra reply bytes after the 4-byte SOCKS5 CONNECT reply header
/// for ATYP `atyp` (1 = IPv4 -> 6, 4 = IPv6 -> 18, other -> 0). ATYP 3
/// (domain) needs one length byte first, see [`socks_domain_extra_len`].
pub fn socks_reply_extra_len(atyp: u8) -> usize {
    match atyp {
        1 => 6,
        4 => 18,
        _ => 0,
    }
}

/// For ATYP 3: `(length byte & 0xff) + 2`.
pub fn socks_domain_extra_len(len_byte: u8) -> usize {
    usize::from(len_byte) + 2
}

/// Parsed HTTP response head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseMeta {
    pub status: i32,
    pub content_length: u64,
    /// `connection: ... close` or any `transfer-encoding:` header: the Java
    /// code closes the keep-alive socket after this response.
    pub closing: bool,
}

/// `LatencyProbe.requestOnce` header handling: `HTTP/1.` prefix, status
/// 204/200, `content-length` (0..=65536), `connection: close` /
/// `transfer-encoding` -> closing. Error strings mirror the Java
/// `IOException` messages; the caller turns every error into `-1`.
pub fn parse_response_head(head: &str) -> Result<ResponseMeta, String> {
    if !head.starts_with("HTTP/1.") {
        return Err("not http".to_string());
    }
    let bytes = head.as_bytes();
    if bytes.len() < 12 {
        // Java: head.substring(9, 12) throws StringIndexOutOfBoundsException, caught as RuntimeException.
        return Err("not http".to_string());
    }
    let status: i32 = std::str::from_utf8(&bytes[9..12])
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "not http".to_string())?;
    if status != 204 && status != 200 {
        return Err(format!("status {status}"));
    }
    let mut clen: i64 = 0;
    let mut closing = false;
    for line in head.split("\r\n") {
        let l = line.to_ascii_lowercase();
        if let Some(rest) = l.strip_prefix("content-length:") {
            clen = rest.trim().parse::<i64>().map_err(|_| "body".to_string())?;
        } else if (l.starts_with("connection:") && l.contains("close"))
            || l.starts_with("transfer-encoding:")
        {
            closing = true;
        }
    }
    if !(0..=MAX_BODY_BYTES as i64).contains(&clen) {
        return Err("body".to_string());
    }
    Ok(ResponseMeta {
        status,
        content_length: clen as u64,
        closing,
    })
}

/// The keep-alive probe connection (`LatencyProbe.sock` / `sockKey`).
#[derive(Debug, Default)]
pub struct LatencyProbe {
    sock: Option<TcpStream>,
    sock_key: String,
}

impl LatencyProbe {
    pub fn new() -> Self {
        Self::default()
    }

    /// `LatencyProbe.reset`: drop the cached connection.
    pub fn reset(&mut self) {
        self.close();
    }

    /// Whether a keep-alive connection is currently cached.
    pub fn is_open(&self) -> bool {
        self.sock.is_some()
    }

    fn close(&mut self) {
        if let Some(s) = self.sock.take() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }

    /// `LatencyProbe.probe`: milliseconds to the first byte on a warm
    /// connection, or `-1`. Only loopback SOCKS addresses.
    pub fn probe(&mut self, socks_host: &str, socks_port: i32) -> i64 {
        let key = format!("{socks_host}:{socks_port}");
        let addr = match resolve_first(socks_host) {
            Some(a) => a,
            None => {
                self.close();
                return -1;
            }
        };
        if !addr.is_loopback() || !(1..=65535).contains(&socks_port) {
            return -1;
        }
        let proxy = SocketAddr::new(addr, socks_port as u16);
        if self.sock.is_some() && key == self.sock_key {
            let r = self.request_once();
            if r >= 0 {
                return r;
            }
            // stale (idle timeout, node switch...): reopen below
        }
        if self.open(proxy).is_err() {
            self.close();
            return -1;
        }
        self.sock_key = key;
        if self.request_once() < 0 || self.sock.is_none() {
            self.close();
            return -1;
        }
        self.request_once()
    }

    fn open(&mut self, proxy: SocketAddr) -> std::io::Result<()> {
        self.close();
        let timeout = Duration::from_millis(TIMEOUT_MS);
        let mut s = TcpStream::connect_timeout(&proxy, timeout)?;
        let setup = (|| -> std::io::Result<()> {
            s.set_nodelay(true)?;
            s.set_read_timeout(Some(timeout))?;
            s.set_write_timeout(Some(timeout))?;
            s.write_all(&socks_greeting())?;
            let mut b2 = [0u8; 2];
            read_n(&mut s, &mut b2)?;
            if b2[0] != 5 || b2[1] != 0 {
                return Err(std::io::Error::new(ErrorKind::InvalidData, "socks auth"));
            }
            s.write_all(&socks_connect_request(HOST, 80))?;
            let mut rep = [0u8; 4];
            read_n(&mut s, &mut rep)?;
            if rep[1] != 0 {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    format!("socks connect {}", rep[1]),
                ));
            }
            match rep[3] {
                1 | 4 => {
                    let rest = socks_reply_extra_len(rep[3]);
                    let mut skip = vec![0u8; rest];
                    read_n(&mut s, &mut skip)?;
                }
                3 => {
                    let mut len = [0u8; 1];
                    read_n(&mut s, &mut len)?;
                    let mut skip = vec![0u8; socks_domain_extra_len(len[0])];
                    read_n(&mut s, &mut skip)?;
                }
                _ => {}
            }
            Ok(())
        })();
        if let Err(e) = setup {
            let _ = s.shutdown(std::net::Shutdown::Both);
            return Err(e);
        }
        self.sock = Some(s);
        Ok(())
    }

    /// One request on the open connection: ms to the first byte, or -1
    /// (connection dropped and closed).
    fn request_once(&mut self) -> i64 {
        let Some(mut s) = self.sock.take() else {
            return -1;
        };
        match request_inner(&mut s) {
            Ok((ttfb, closing)) => {
                if !closing {
                    self.sock = Some(s);
                }
                ttfb
            }
            Err(_) => {
                let _ = s.shutdown(std::net::Shutdown::Both);
                -1
            }
        }
    }
}

fn resolve_first(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    (host, 0u16)
        .to_socket_addrs()
        .ok()
        .and_then(|mut it| it.next())
        .map(|a| a.ip())
}

fn read_n(s: &mut TcpStream, buf: &mut [u8]) -> std::io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        match s.read(&mut buf[off..]) {
            Ok(0) => return Err(std::io::Error::new(ErrorKind::UnexpectedEof, "eof")),
            Ok(r) => off += r,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn request_inner(s: &mut TcpStream) -> std::io::Result<(i64, bool)> {
    let t0 = Instant::now();
    s.write_all(REQUEST)?;
    let mut first = [0u8; 1];
    if s.read(&mut first)? == 0 {
        return Err(std::io::Error::new(ErrorKind::UnexpectedEof, "eof"));
    }
    let elapsed_ms = t0.elapsed().as_millis() as i64;
    let ttfb = elapsed_ms.max(1);
    // headers
    let mut hdr: Vec<u8> = vec![first[0]];
    while !hdr.ends_with(b"\r\n\r\n") {
        if hdr.len() > MAX_HEADER_CHARS {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "header too long",
            ));
        }
        let mut c = [0u8; 1];
        if s.read(&mut c)? == 0 {
            return Err(std::io::Error::new(ErrorKind::UnexpectedEof, "eof"));
        }
        hdr.push(c[0]);
    }
    let head = String::from_utf8_lossy(&hdr);
    let meta =
        parse_response_head(&head).map_err(|m| std::io::Error::new(ErrorKind::InvalidData, m))?;
    if meta.content_length > 0 {
        let mut body = vec![0u8; meta.content_length as usize];
        read_n(s, &mut body)?;
    }
    Ok((ttfb, meta.closing))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn protocol_helpers_match_latency_probe() {
        assert_eq!(socks_greeting(), [5, 1, 0]);
        assert_eq!(
            socks_connect_request("gstatic.com", 80),
            vec![
                5, 1, 0, 3, 11, b'g', b's', b't', b'a', b't', b'i', b'c', b'.', b'c', b'o', b'm',
                0, 80
            ]
        );
        assert_eq!(socks_reply_extra_len(1), 6);
        assert_eq!(socks_reply_extra_len(4), 18);
        assert_eq!(socks_reply_extra_len(3), 0);
        assert_eq!(socks_reply_extra_len(9), 0);
        assert_eq!(socks_domain_extra_len(5), 7);
        assert_eq!(
            request_bytes(),
            b"GET /generate_204 HTTP/1.1\r\nHost: gstatic.com\r\nConnection: keep-alive\r\n\r\n"
        );
    }

    #[test]
    fn response_head_parsing_rules() {
        let m = parse_response_head("HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        assert_eq!(
            m,
            ResponseMeta {
                status: 204,
                content_length: 0,
                closing: false
            }
        );
        let m = parse_response_head(
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: Keep-Alive\r\n\r\n",
        )
        .unwrap();
        assert_eq!(m.status, 200);
        assert_eq!(m.content_length, 5);
        assert!(!m.closing);

        let m = parse_response_head("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n").unwrap();
        assert!(m.closing);
        let m =
            parse_response_head("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
        assert!(m.closing);
        let m = parse_response_head("HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n").unwrap();
        assert_eq!(m.content_length, 65536);

        assert_eq!(
            parse_response_head("HTTP/2 200\r\n\r\n").unwrap_err(),
            "not http"
        );
        assert_eq!(parse_response_head("garbage").unwrap_err(), "not http");
        assert_eq!(
            parse_response_head("HTTP/1.1 500 Oops\r\n\r\n").unwrap_err(),
            "status 500"
        );
        assert_eq!(
            parse_response_head("HTTP/1.1 302 Found\r\n\r\n").unwrap_err(),
            "status 302"
        );
        assert_eq!(
            parse_response_head("HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n").unwrap_err(),
            "body"
        );
        assert_eq!(
            parse_response_head("HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n").unwrap_err(),
            "body"
        );
        assert_eq!(
            parse_response_head("HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n").unwrap_err(),
            "body"
        );
    }

    /// Minimal SOCKS5 + HTTP server for the tests. `responses` are served in
    /// order per HTTP request; the connection is closed after a response
    /// flagged `close_conn`.
    struct MockSocks {
        port: u16,
        http_requests: Arc<AtomicUsize>,
        connections: Arc<AtomicUsize>,
    }

    fn spawn_mock(responses: Vec<(String, bool)>) -> MockSocks {
        spawn_mock_with(responses, None)
    }

    fn spawn_mock_with(responses: Vec<(String, bool)>, close_after: Option<usize>) -> MockSocks {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let http_requests = Arc::new(AtomicUsize::new(0));
        let connections = Arc::new(AtomicUsize::new(0));
        let reqs = Arc::clone(&http_requests);
        let conns = Arc::clone(&connections);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                conns.fetch_add(1, Ordering::SeqCst);
                let reqs = Arc::clone(&reqs);
                let responses = responses.clone();
                thread::spawn(move || {
                    let mut served_here = 0usize;
                    let mut b = [0u8; 2];
                    if read_n(&mut s, &mut b).is_err() || b != [5, 1] {
                        return;
                    }
                    let _ = s.write_all(&[5, 0]);
                    let mut hdr = [0u8; 4];
                    if read_n(&mut s, &mut hdr).is_err() {
                        return;
                    }
                    let mut host_len = [0u8; 1];
                    if read_n(&mut s, &mut host_len).is_err() {
                        return;
                    }
                    let mut skip = vec![0u8; usize::from(host_len[0]) + 2];
                    if read_n(&mut s, &mut skip).is_err() {
                        return;
                    }
                    let _ = s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                    loop {
                        // read HTTP request head
                        let mut buf = Vec::new();
                        let mut c = [0u8; 1];
                        loop {
                            match s.read(&mut c) {
                                Ok(0) | Err(_) => return,
                                Ok(_) => buf.push(c[0]),
                            }
                            if buf.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                        let n = reqs.fetch_add(1, Ordering::SeqCst);
                        served_here += 1;
                        let (resp, close_conn) = responses
                            .get(n)
                            .cloned()
                            .unwrap_or_else(|| (responses.last().unwrap().0.clone(), false));
                        if s.write_all(resp.as_bytes()).is_err() {
                            return;
                        }
                        if close_conn || close_after == Some(served_here) {
                            let _ = s.shutdown(std::net::Shutdown::Both);
                            return;
                        }
                    }
                });
            }
        });
        MockSocks {
            port,
            http_requests,
            connections,
        }
    }

    #[test]
    fn probe_warms_up_then_reuses_the_keep_alive_connection() {
        let mock = spawn_mock(vec![("HTTP/1.1 204 No Content\r\n\r\n".into(), false)]);
        let mut p = LatencyProbe::new();
        let r = p.probe("127.0.0.1", i32::from(mock.port));
        assert!(r >= 1, "probe result {r}");
        assert!(p.is_open());
        // Warm-up + measured request on one connection.
        assert_eq!(mock.connections.load(Ordering::SeqCst), 1);
        assert_eq!(mock.http_requests.load(Ordering::SeqCst), 2);

        // Warm probe reuses the connection: only one more request, no new connection.
        let r2 = p.probe("127.0.0.1", i32::from(mock.port));
        assert!(r2 >= 1, "probe result {r2}");
        assert_eq!(mock.connections.load(Ordering::SeqCst), 1);
        assert_eq!(mock.http_requests.load(Ordering::SeqCst), 3);

        // A different key (port) is a different endpoint and is rejected when not loopback.
        assert_eq!(p.probe("10.0.0.1", 8080), -1);
        p.reset();
        assert!(!p.is_open());
    }

    #[test]
    fn probe_consumes_body_and_reconnects_after_connection_close() {
        let mock = spawn_mock(vec![
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".into(),
                true,
            ),
            ("HTTP/1.1 204 No Content\r\n\r\n".into(), false),
        ]);
        let mut p = LatencyProbe::new();
        // Warm-up gets "Connection: close": requestOnce closes the socket, so
        // "sock == null" fails this probe (Java behaviour).
        assert_eq!(p.probe("127.0.0.1", i32::from(mock.port)), -1);
        assert!(!p.is_open());
        // Next probe reopens: warm-up and measured both get the keep-alive 204.
        assert!(p.probe("127.0.0.1", i32::from(mock.port)) >= 1);
        assert!(p.is_open());
        assert_eq!(mock.connections.load(Ordering::SeqCst), 2);
        assert_eq!(mock.http_requests.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn probe_reopens_a_stale_connection() {
        // Each connection serves exactly two requests (warm-up + measured),
        // then closes while the client still caches the socket.
        let mock = spawn_mock_with(
            vec![("HTTP/1.1 204 No Content\r\n\r\n".into(), false)],
            Some(2),
        );
        let mut p = LatencyProbe::new();
        assert!(p.probe("127.0.0.1", i32::from(mock.port)) >= 1);
        assert!(p.is_open());
        // Reusing the stale socket fails requestOnce; probe reopens, warms up
        // and measures on the fresh connection.
        let r = p.probe("127.0.0.1", i32::from(mock.port));
        assert!(r >= 1, "probe result {r}");
        assert_eq!(mock.connections.load(Ordering::SeqCst), 2);
        // conn1: 2 requests; conn2: failed attempt on stale conn is not served
        // by the mock on conn1, then warm-up + measured = 2 more.
        assert_eq!(mock.http_requests.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn probe_rejects_bad_endpoints_and_failed_socks() {
        let mut p = LatencyProbe::new();
        assert_eq!(p.probe("127.0.0.1", 0), -1);
        assert_eq!(p.probe("127.0.0.1", 70000), -1);
        assert_eq!(p.probe("192.168.1.1", 8080), -1);
        assert_eq!(p.probe("::1", 1), -1); // nothing listening on [::1]:1
        assert!(!p.is_open());

        // SOCKS server replying 500 -> -1.
        let mock = spawn_mock(vec![("HTTP/1.1 500 Oops\r\n\r\n".into(), true)]);
        assert_eq!(p.probe("127.0.0.1", i32::from(mock.port)), -1);
        assert!(!p.is_open());
    }
}
