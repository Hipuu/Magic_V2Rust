//! `obsprobe` applet, ported from `native/jni/obsprobe.cpp`.
//!
//! Reads xray's `ObservatoryService.GetOutboundStatus` over plain-text
//! HTTP/2 (h2c, prior knowledge) without a gRPC library.  Connects to the
//! xray `api.listen` address (retrying until xray is up), polls
//! `GetOutboundStatus` until every requested tag has a probe result or the
//! timeout hits, then prints one line per reported outbound:
//!
//! ```text
//! <tag>\t<alive: 0|1>\t<delay_ms>
//! ```
//!
//! Exit: 0 every wanted tag reported, 2 timeout with a partial result,
//! 1 usage error / could not talk to xray at all (nothing printed).

use super::Output;
use crate::service::util;

/// gRPC method path (also the HTTP/2 `:path`).
pub const PATH: &str = "/xray.core.app.observatory.command.ObservatoryService/GetOutboundStatus";
/// Refuse absurd frames instead of allocating them (`kMaxFrame`).
pub const MAX_FRAME: usize = 1 << 20;
/// Our receive window (`kWindow`).
pub const WINDOW: u32 = 1 << 20;

/// Parsed `ipv4:port` target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObsAddr {
    pub ip: [u8; 4],
    pub port: u16,
}

/// Parses `<ipv4>:<port>` with the C checks (`atoi` port, `inet_pton` IPv4).
pub fn parse_addr(s: &str) -> Option<ObsAddr> {
    let colon = s.rfind(':')?;
    let port = util::c_atoi(&s[colon + 1..]);
    if !(1..=65535).contains(&port) {
        return None;
    }
    let ip = crate::applets::tcping::parse_ipv4(&s[..colon])?;
    Some(ObsAddr {
        ip,
        port: port as u16,
    })
}

// ------------------------------------------------------- HTTP/2 wire ---

/// Appends a 9-byte HTTP/2 frame header + payload.
pub fn put_frame(o: &mut Vec<u8>, typ: u8, flags: u8, sid: u32, pl: &[u8]) {
    let n = pl.len();
    o.push((n >> 16) as u8);
    o.push((n >> 8) as u8);
    o.push(n as u8);
    o.push(typ);
    o.push(flags);
    o.push(((sid >> 24) & 0x7f) as u8);
    o.push((sid >> 16) as u8);
    o.push((sid >> 8) as u8);
    o.push(sid as u8);
    o.extend_from_slice(pl);
}

/// Appends a big-endian u32.
pub fn put_u32(o: &mut Vec<u8>, v: u32) {
    o.push((v >> 24) as u8);
    o.push((v >> 16) as u8);
    o.push((v >> 8) as u8);
    o.push(v as u8);
}

/// HPACK "literal header field without indexing": `name_idx != 0` uses the
/// static table (4-bit prefix), otherwise a literal name.  Values/names are
/// raw (< 127 bytes, single-octet lengths) without Huffman coding, exactly
/// like the C helper.
pub fn hpack_lit(o: &mut Vec<u8>, name_idx: u8, name: &str, value: &str) {
    if name_idx != 0 {
        o.push(name_idx);
    } else {
        o.push(0x00);
        o.push(name.len() as u8);
        o.extend_from_slice(name.as_bytes());
    }
    o.push(value.len() as u8);
    o.extend_from_slice(value.as_bytes());
}

/// Connection preface + SETTINGS(INITIAL_WINDOW_SIZE) + WINDOW_UPDATE.
pub fn build_preface() -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    let mut st = Vec::new();
    st.push(0x00);
    st.push(0x04);
    put_u32(&mut st, WINDOW);
    put_frame(&mut o, 0x4, 0, 0, &st);
    let mut wu = Vec::new();
    put_u32(&mut wu, WINDOW);
    put_frame(&mut o, 0x8, 0, 0, &wu);
    o
}

/// One unary `GetOutboundStatus` request on stream `sid`.
pub fn build_status_request(sid: u32, authority: &str) -> Vec<u8> {
    let mut hdr = Vec::new();
    hdr.push(0x83); // :method POST
    hdr.push(0x86); // :scheme http
    hpack_lit(&mut hdr, 0x04, "", PATH);
    hpack_lit(&mut hdr, 0x01, "", authority);
    hpack_lit(&mut hdr, 0, "content-type", "application/grpc");
    hpack_lit(&mut hdr, 0, "te", "trailers");
    let mut req = Vec::new();
    put_frame(&mut req, 0x1, 0x4, sid, &hdr); // HEADERS | END_HEADERS
    let empty_msg = [0u8; 5];
    put_frame(&mut req, 0x0, 0x1, sid, &empty_msg); // DATA | END_STREAM
    req
}

// -------------------------------------------------------- protobuf ---

/// One reported outbound status (`OutboundStatus`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub tag: Vec<u8>,
    pub alive: bool,
    pub delay: i64,
    pub last_try: i64,
}

fn rd_varint(p: &mut &[u8], v: &mut u64) -> bool {
    *v = 0;
    let mut shift = 0u32;
    while shift < 64 && !p.is_empty() {
        let b = p[0];
        *p = &p[1..];
        *v |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return true;
        }
        shift += 7;
    }
    false
}

fn pb_walk<F: FnMut(u32, u32, u64, &[u8])>(mut p: &[u8], mut f: F) -> bool {
    while !p.is_empty() {
        let mut key = 0u64;
        if !rd_varint(&mut p, &mut key) {
            return false;
        }
        let field = (key >> 3) as u32;
        let wt = (key & 7) as u32;
        let mut v = 0u64;
        let mut bytes: &[u8] = &[];
        if wt == 0 {
            if !rd_varint(&mut p, &mut v) {
                return false;
            }
        } else if wt == 2 {
            let mut l = 0u64;
            if !rd_varint(&mut p, &mut l) || l > p.len() as u64 {
                return false;
            }
            let (b, rest) = p.split_at(l as usize);
            bytes = b;
            p = rest;
        } else if wt == 1 {
            if p.len() < 8 {
                return false;
            }
            p = &p[8..];
        } else if wt == 5 {
            if p.len() < 4 {
                return false;
            }
            p = &p[4..];
        } else {
            return false;
        }
        f(field, wt, v, bytes);
    }
    true
}

/// Parses one `OutboundStatus` protobuf message.
pub fn parse_status(p: &[u8]) -> Option<Status> {
    let mut s = Status::default();
    let ok = pb_walk(p, |f, wt, v, b| {
        if f == 1 && wt == 0 {
            s.alive = v != 0;
        } else if f == 2 && wt == 0 {
            s.delay = v as i64;
        } else if f == 4 && wt == 2 {
            s.tag = b.to_vec();
        } else if f == 6 && wt == 0 {
            s.last_try = v as i64;
        }
    });
    if ok {
        Some(s)
    } else {
        None
    }
}

/// Parses a gRPC response body (`1 byte flag + 4 byte BE length + protobuf`)
/// into observatory statuses.  Clears `out` first.
pub fn parse_response(body: &[u8], out: &mut Vec<Status>) -> bool {
    out.clear();
    if body.len() < 5 || body[0] != 0 {
        return false;
    }
    let mlen = ((body[1] as usize) << 24)
        | ((body[2] as usize) << 16)
        | ((body[3] as usize) << 8)
        | body[4] as usize;
    if mlen > body.len() - 5 {
        return false;
    }
    pb_walk(&body[5..5 + mlen], |f, wt, _, b| {
        if f != 1 || wt != 2 {
            return;
        }
        pb_walk(b, |f2, wt2, _, b2| {
            if f2 != 1 || wt2 != 2 {
                return;
            }
            if let Some(s) = parse_status(b2) {
                out.push(s);
            }
        });
    })
}

// ------------------------------------------------------------- I/O ---

/// Socket/clock seam for obsprobe.
pub trait ObsIo {
    fn now_ms(&mut self) -> i64;
    fn sleep_ms(&mut self, ms: u64);
    /// Blocking connect to `addr`, sets `TCP_NODELAY`, leaves the socket
    /// open on success; closes it and returns false on failure.
    fn connect(&mut self, addr: &ObsAddr) -> bool;
    fn send_all(&mut self, bytes: &[u8]) -> bool;
    /// Reads exactly `buf.len()` bytes before `deadline_ms` (monotonic ms).
    fn recv_exact(&mut self, buf: &mut [u8], deadline_ms: i64) -> bool;
    fn close(&mut self);
}

/// `open_conn`: retry connect + send connection preface until `deadline`.
fn open_conn(io: &mut dyn ObsIo, addr: &ObsAddr, deadline: i64) -> bool {
    while io.now_ms() < deadline {
        if io.connect(addr) {
            let preface = build_preface();
            if io.send_all(&preface) {
                return true;
            }
            io.close();
        }
        io.sleep_ms(100);
    }
    false
}

/// `call_status`: one unary call on stream `sid`; `None` on protocol/IO
/// failure, `Some(statuses)` on success (empty for trailers-only answers).
fn call_status(
    io: &mut dyn ObsIo,
    sid: u32,
    authority: &str,
    deadline: i64,
) -> Option<Vec<Status>> {
    let req = build_status_request(sid, authority);
    if !io.send_all(&req) {
        return None;
    }
    let mut body: Vec<u8> = Vec::new();
    let mut end_stream = false;
    let mut headers_open = false;
    while !(end_stream && !headers_open) {
        let mut fh = [0u8; 9];
        if !io.recv_exact(&mut fh, deadline) {
            return None;
        }
        let len = ((fh[0] as usize) << 16) | ((fh[1] as usize) << 8) | fh[2] as usize;
        let typ = fh[3];
        let flags = fh[4];
        let fsid = (((fh[5] as u32) & 0x7f) << 24)
            | ((fh[6] as u32) << 16)
            | ((fh[7] as u32) << 8)
            | fh[8] as u32;
        if len > MAX_FRAME {
            return None;
        }
        let mut pl = vec![0u8; len];
        if len > 0 && !io.recv_exact(&mut pl, deadline) {
            return None;
        }
        let mut reply: Vec<u8> = Vec::new();
        match typ {
            0x4 => {
                // SETTINGS: acknowledge unless already an ACK.
                if flags & 0x1 == 0 {
                    put_frame(&mut reply, 0x4, 0x1, 0, &[]);
                }
            }
            0x6 => {
                // PING: echo 8-byte payload as ACK when not already ACK.
                if flags & 0x1 == 0 && len == 8 {
                    put_frame(&mut reply, 0x6, 0x1, 0, &pl[..8]);
                }
            }
            0x7 => return None, // GOAWAY
            0x3 => {
                // RST_STREAM
                if fsid == sid {
                    return None;
                }
            }
            0x0 => {
                // DATA
                if len > 0 {
                    let mut w = Vec::new();
                    put_u32(&mut w, len as u32);
                    put_frame(&mut reply, 0x8, 0, 0, &w);
                }
                if fsid == sid {
                    let mut off = 0usize;
                    let mut end = len;
                    if flags & 0x8 != 0 {
                        // PADDED
                        if len == 0 || pl[0] as usize >= len {
                            return None;
                        }
                        off = 1;
                        end = len - pl[0] as usize;
                    }
                    if end > off {
                        body.extend_from_slice(&pl[off..end]);
                    }
                    if flags & 0x1 != 0 {
                        end_stream = true;
                    }
                }
            }
            0x1 | 0x9 => {
                // HEADERS / CONTINUATION: payload not needed.
                if fsid == sid {
                    if typ == 0x1 && flags & 0x1 != 0 {
                        end_stream = true;
                    }
                    headers_open = flags & 0x4 == 0;
                }
            }
            _ => {}
        }
        if !reply.is_empty() && !io.send_all(&reply) {
            return None;
        }
    }
    if body.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    if parse_response(&body, &mut out) {
        Some(out)
    } else {
        None
    }
}

/// Runs the applet with an injected I/O backend.
pub fn run_with(args: &[String], io: &mut dyn ObsIo, out: &mut Output) -> i32 {
    if args.len() < 4 {
        out.err("Usage: obsprobe <ipv4:port> <timeout_ms> <tag> [<tag>...]\n");
        return 1;
    }
    let addr = match parse_addr(&args[1]) {
        Some(a) => a,
        None => {
            out.err(&format!(
                "obsprobe: bad address '{}' (want ipv4:port)\n",
                args[1]
            ));
            return 1;
        }
    };
    let mut timeout = util::c_atol(&args[2]);
    if timeout < 500 {
        timeout = 500;
    }
    let want: Vec<String> = args[3..].to_vec();
    let authority = args[1].clone();
    let deadline = io.now_ms().saturating_add(timeout);
    let mut fd_open = false;
    let mut sid: u32 = 1;
    let mut last: Vec<Status> = Vec::new();
    let mut got_any = false;
    let mut complete = false;
    while io.now_ms() < deadline && !complete {
        if !fd_open {
            if !open_conn(io, &addr, deadline) {
                break;
            }
            fd_open = true;
            sid = 1;
        }
        match call_status(io, sid, &authority, deadline) {
            None => {
                io.close();
                fd_open = false;
                io.sleep_ms(100);
                continue;
            }
            Some(cur) => {
                sid = sid.wrapping_add(2);
                got_any = true;
                last = cur;
                complete = true;
                for t in &want {
                    let seen = last.iter().any(|s| s.tag == t.as_bytes() && s.last_try > 0);
                    if !seen {
                        complete = false;
                        break;
                    }
                }
                if !complete {
                    io.sleep_ms(150);
                }
            }
        }
    }
    if fd_open {
        io.close();
    }
    if !got_any {
        return 1;
    }
    for s in &last {
        if s.last_try > 0 {
            let tag = util::until_nul(&s.tag);
            out.out_bytes(tag);
            out.out_bytes(format!("\t{}\t{}\n", if s.alive { 1 } else { 0 }, s.delay).as_bytes());
        }
    }
    if complete {
        0
    } else {
        2
    }
}

/// Real socket backend (libc on Unix; unsupported connect elsewhere).
#[derive(Default)]
pub struct RealObsIo {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fd: i32,
}

impl RealObsIo {
    pub fn new() -> Self {
        Self {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            fd: -1,
        }
    }
}

impl Drop for RealObsIo {
    fn drop(&mut self) {
        self.close();
    }
}

impl ObsIo for RealObsIo {
    fn now_ms(&mut self) -> i64 {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: ts is a valid writable timespec for clock_gettime.
            if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } == 0 {
                return ts.tv_sec * 1000 + ts.tv_nsec / 1_000_000;
            }
        }
        util::mono_ms()
    }

    fn sleep_ms(&mut self, ms: u64) {
        util::sleep_ms(ms);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn connect(&mut self, addr: &ObsAddr) -> bool {
        use std::mem::size_of;
        // SAFETY: socket(2) with scalar arguments.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return false;
        }
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = addr.port.to_be();
        sa.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(addr.ip),
        };
        // SAFETY: sa is a valid sockaddr_in for connect.
        let rc = unsafe {
            libc::connect(
                fd,
                &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            // SAFETY: fd is owned here.
            unsafe { libc::close(fd) };
            return false;
        }
        let one: libc::c_int = 1;
        // SAFETY: &one is a valid int for TCP_NODELAY; errors ignored.
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_NODELAY,
                &one as *const libc::c_int as *const libc::c_void,
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        self.fd = fd;
        true
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn connect(&mut self, _addr: &ObsAddr) -> bool {
        false
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn send_all(&mut self, bytes: &[u8]) -> bool {
        if self.fd < 0 {
            return false;
        }
        let mut off = 0usize;
        while off < bytes.len() {
            // SAFETY: fd is open and bytes[off..] is a valid slice.
            let n = unsafe {
                libc::send(
                    self.fd,
                    bytes[off..].as_ptr().cast::<libc::c_void>(),
                    bytes.len() - off,
                    libc::MSG_NOSIGNAL,
                )
            };
            if n < 0 && std::io::Error::last_os_error().raw_os_error().unwrap_or(0) == libc::EINTR {
                continue;
            }
            if n <= 0 {
                return false;
            }
            off += n as usize;
        }
        true
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn send_all(&mut self, _bytes: &[u8]) -> bool {
        false
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn recv_exact(&mut self, buf: &mut [u8], deadline_ms: i64) -> bool {
        if self.fd < 0 {
            return false;
        }
        let mut filled = 0usize;
        while filled < buf.len() {
            let left = deadline_ms - self.now_ms();
            if left <= 0 {
                return false;
            }
            let mut pf = libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: pf is a valid pollfd for one descriptor.
            let r = unsafe { libc::poll(&mut pf, 1, left as libc::c_int) };
            if r < 0 {
                if std::io::Error::last_os_error().raw_os_error().unwrap_or(0) == libc::EINTR {
                    continue;
                }
                return false;
            }
            if r == 0 {
                return false;
            }
            // SAFETY: fd is open and buf[filled..] is a valid writable slice.
            let k = unsafe {
                libc::recv(
                    self.fd,
                    buf[filled..].as_mut_ptr().cast::<libc::c_void>(),
                    buf.len() - filled,
                    0,
                )
            };
            if k < 0 && std::io::Error::last_os_error().raw_os_error().unwrap_or(0) == libc::EINTR {
                continue;
            }
            if k <= 0 {
                return false;
            }
            filled += k as usize;
        }
        true
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn recv_exact(&mut self, _buf: &mut [u8], _deadline_ms: i64) -> bool {
        false
    }

    fn close(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if self.fd >= 0 {
                // SAFETY: fd is owned by this backend.
                unsafe { libc::close(self.fd) };
                self.fd = -1;
            }
        }
    }
}

/// Real `obsprobe` entry point.
pub fn run_real(args: &[String], out: &mut Output) -> i32 {
    let mut io = RealObsIo::new();
    run_with(args, &mut io, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    // -------------------------------------------------- wire helpers ---

    fn grpc_body(pb: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8];
        b.extend_from_slice(&(pb.len() as u32).to_be_bytes());
        b.extend_from_slice(pb);
        b
    }

    fn varint(v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        let mut v = v;
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                break;
            }
            out.push(b | 0x80);
        }
        out
    }

    fn pb_varint_field(field: u32, v: u64) -> Vec<u8> {
        let mut o = varint((field as u64) << 3);
        o.extend_from_slice(&varint(v));
        o
    }

    fn pb_bytes_field(field: u32, b: &[u8]) -> Vec<u8> {
        let mut o = varint(((field as u64) << 3) | 2);
        o.extend_from_slice(&varint(b.len() as u64));
        o.extend_from_slice(b);
        o
    }

    fn pb_status(
        tag: &str,
        alive: Option<bool>,
        delay: Option<u64>,
        last_try: Option<u64>,
    ) -> Vec<u8> {
        let mut o = Vec::new();
        if let Some(a) = alive {
            o.extend_from_slice(&pb_varint_field(1, a as u64));
        }
        if let Some(d) = delay {
            o.extend_from_slice(&pb_varint_field(2, d));
        }
        o.extend_from_slice(&pb_bytes_field(4, tag.as_bytes()));
        if let Some(t) = last_try {
            o.extend_from_slice(&pb_varint_field(6, t));
        }
        o
    }

    fn response_body(statuses: &[Vec<u8>]) -> Vec<u8> {
        let mut obs = Vec::new();
        for s in statuses {
            obs.extend_from_slice(&pb_bytes_field(1, s));
        }
        let resp = pb_bytes_field(1, &obs);
        grpc_body(&resp)
    }

    fn frame(typ: u8, flags: u8, sid: u32, pl: &[u8]) -> Vec<u8> {
        let mut o = Vec::new();
        put_frame(&mut o, typ, flags, sid, pl);
        o
    }

    fn response_frames(sid: u32, body: &[u8]) -> Vec<u8> {
        let mut o = Vec::new();
        o.extend_from_slice(&frame(0x1, 0x4, sid, &[])); // HEADERS END_HEADERS
        o.extend_from_slice(&frame(0x0, 0x1, sid, body)); // DATA END_STREAM
        o
    }

    struct FakeIo {
        now: i64,
        open: bool,
        incoming: VecDeque<u8>,
        connect_results: VecDeque<bool>,
        send_failures: VecDeque<bool>,
        sends: Vec<Vec<u8>>,
        connect_attempts: Vec<ObsAddr>,
        sleeps: Vec<u64>,
        closes: usize,
    }

    impl FakeIo {
        fn new() -> Self {
            Self {
                now: 0,
                open: false,
                incoming: VecDeque::new(),
                connect_results: VecDeque::new(),
                send_failures: VecDeque::new(),
                sends: Vec::new(),
                connect_attempts: Vec::new(),
                sleeps: Vec::new(),
                closes: 0,
            }
        }
        fn feed(&mut self, bytes: &[u8]) {
            self.incoming.extend(bytes.iter().copied());
        }
        fn sent_flat(&self) -> Vec<u8> {
            self.sends.iter().flatten().copied().collect()
        }
    }

    impl ObsIo for FakeIo {
        fn now_ms(&mut self) -> i64 {
            self.now
        }
        fn sleep_ms(&mut self, ms: u64) {
            self.sleeps.push(ms);
            self.now += ms as i64;
        }
        fn connect(&mut self, addr: &ObsAddr) -> bool {
            self.connect_attempts.push(addr.clone());
            let ok = self.connect_results.pop_front().unwrap_or(true);
            self.open = ok;
            ok
        }
        fn send_all(&mut self, bytes: &[u8]) -> bool {
            if !self.open {
                return false;
            }
            let fail = self.send_failures.pop_front().unwrap_or(false);
            if fail {
                return false;
            }
            self.sends.push(bytes.to_vec());
            true
        }
        fn recv_exact(&mut self, buf: &mut [u8], deadline_ms: i64) -> bool {
            if self.incoming.len() < buf.len() {
                self.now = deadline_ms;
                return false;
            }
            for slot in buf.iter_mut() {
                *slot = self.incoming.pop_front().unwrap();
            }
            true
        }
        fn close(&mut self) {
            if self.open {
                self.closes += 1;
            }
            self.open = false;
        }
    }

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    // -------------------------------------------------- pure tests ---

    #[test]
    fn frame_and_hpack_encoding_matches_c() {
        let mut o = Vec::new();
        put_frame(&mut o, 0x1, 0x4, 0x0102_0304, &[0xaa, 0xbb]);
        assert_eq!(
            o,
            vec![0, 0, 2, 0x1, 0x4, 0x01, 0x02, 0x03, 0x04, 0xaa, 0xbb]
        );
        // Stream id top bit is masked off, type/flags preserved.
        o.clear();
        put_frame(&mut o, 0x0, 0xff, 0xffff_ffff, &[]);
        assert_eq!(o, vec![0, 0, 0, 0x0, 0xff, 0x7f, 0xff, 0xff, 0xff]);
        // put_u32 big endian.
        o.clear();
        put_u32(&mut o, 0x0010_0000);
        assert_eq!(o, vec![0x00, 0x10, 0x00, 0x00]);
        // hpack_lit indexed name.
        o.clear();
        hpack_lit(&mut o, 0x04, "", "/p");
        assert_eq!(o, vec![0x04, 0x02, b'/', b'p']);
        // hpack_lit literal name.
        o.clear();
        hpack_lit(&mut o, 0, "te", "trailers");
        assert_eq!(
            o,
            vec![0x00, 0x02, b't', b'e', 0x08, b't', b'r', b'a', b'i', b'l', b'e', b'r', b's']
        );
    }

    #[test]
    fn connection_preface_and_request_bytes() {
        let p = build_preface();
        let expected = {
            let mut e = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
            // SETTINGS len 6, type 4, flags 0, sid 0, id 4, window 1<<20
            e.extend_from_slice(&[
                0, 0, 6, 0x4, 0, 0, 0, 0, 0, 0x00, 0x04, 0x00, 0x10, 0x00, 0x00,
            ]);
            // WINDOW_UPDATE len 4, type 8, flags 0, sid 0, increment 1<<20
            e.extend_from_slice(&[0, 0, 4, 0x8, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x00]);
            e
        };
        assert_eq!(p, expected);

        let req = build_status_request(1, "127.0.0.1:10085");
        // First frame: HEADERS type 1 flags 4 sid 1.
        assert_eq!(&req[..9], &[0, 0, req[2], 0x1, 0x4, 0, 0, 0, 1]);
        let hdr_len = req[2] as usize;
        let hdr = &req[9..9 + hdr_len];
        assert_eq!(hdr[0], 0x83);
        assert_eq!(hdr[1], 0x86);
        // :path literal with indexed name 4
        assert_eq!(hdr[2], 0x04);
        assert_eq!(hdr[3] as usize, PATH.len());
        assert_eq!(&hdr[4..4 + PATH.len()], PATH.as_bytes());
        // :authority literal with indexed name 1 follows
        let off = 4 + PATH.len();
        assert_eq!(hdr[off], 0x01);
        assert_eq!(hdr[off + 1] as usize, "127.0.0.1:10085".len());
        assert_eq!(
            &hdr[off + 2..off + 2 + "127.0.0.1:10085".len()],
            b"127.0.0.1:10085"
        );
        // Second frame: DATA empty gRPC message with END_STREAM on sid 1.
        let data = &req[9 + hdr_len..];
        assert_eq!(data, &[0, 0, 5, 0x0, 0x1, 0, 0, 0, 1, 0, 0, 0, 0, 0]);
        // Distinct stream id appears in both frame headers.
        let req3 = build_status_request(3, "1.2.3.4:5");
        assert_eq!(&req3[..9][5..9], &[0, 0, 0, 3]);
        assert_eq!(&req3[req3.len() - 14..req3.len() - 9], &[0, 0, 5, 0x0, 0x1]);
        assert_eq!(&req3[req3.len() - 9..req3.len() - 5], &[0, 0, 0, 3]);
    }

    #[test]
    fn parse_addr_rules() {
        assert_eq!(
            parse_addr("127.0.0.1:10085"),
            Some(ObsAddr {
                ip: [127, 0, 0, 1],
                port: 10085
            })
        );
        // atoi prefix semantics: trailing junk accepted, leading zeros in port fine.
        assert_eq!(parse_addr("1.2.3.4:80abc").unwrap().port, 80);
        assert_eq!(parse_addr("1.2.3.4: 81").unwrap().port, 81);
        assert!(parse_addr("1.2.3.4").is_none());
        assert!(parse_addr("1.2.3.4:").is_none());
        assert!(parse_addr("1.2.3.4:0").is_none());
        assert!(parse_addr("1.2.3.4:65536").is_none());
        assert!(parse_addr("1.2.3.4:abc").is_none());
        assert!(parse_addr("1.2.3:80").is_none());
        assert!(parse_addr("::1:80").is_none());
        assert!(parse_addr("127.0.0.1:80:90").is_none());
    }

    #[test]
    fn protobuf_status_and_response_parsing() {
        let s = parse_status(&pb_status("proxy", Some(true), Some(42), Some(1234))).unwrap();
        assert_eq!(
            s,
            Status {
                tag: b"proxy".to_vec(),
                alive: true,
                delay: 42,
                last_try: 1234
            }
        );
        // Dead outbound: proto3 omits alive, delay and last_try; multi-byte varint delay.
        let mut pb = pb_status("dead", None, Some(300), None);
        pb.extend_from_slice(&pb_varint_field(3, 9)); // unknown varint field skipped
        pb.extend_from_slice(&[0x2d, 1, 2, 3, 4]); // field 5 wire type 5 (4 bytes)
        pb.extend_from_slice(&varint((7 << 3) | 1)); // field 7 wire type 1 (8 bytes)
        pb.extend_from_slice(&[0u8; 8]);
        let s = parse_status(&pb).unwrap();
        assert_eq!(s.tag, b"dead");
        assert!(!s.alive);
        assert_eq!(s.delay, 300);
        assert_eq!(s.last_try, 0);

        // Negative delay from a 10-byte varint (two's complement i64).
        let mut neg = pb_status("x", Some(true), None, Some(1));
        neg.extend_from_slice(&pb_varint_field(2, u64::MAX));
        assert_eq!(parse_status(&neg).unwrap().delay, -1);

        // Invalid wire type 3 -> parse fails.
        let bad = [0x1b, 0x00]; // field 3, wire type 3
        assert!(parse_status(&bad).is_none());
        // Truncated varint.
        assert!(parse_status(&[0x08, 0x80]).is_none());
        assert!(parse_status(&[0x80]).is_none());
        // Truncated length-delimited field.
        assert!(parse_status(&[0x22, 0x05, 1, 2]).is_none());

        let mut out = Vec::new();
        let body = response_body(&[
            pb_status("proxy", Some(true), Some(42), Some(1234)),
            pb_status("direct", None, None, Some(99)),
            // Report without last_try (0) still parsed into list.
            pb_status("fresh", Some(true), Some(7), None),
        ]);
        assert!(parse_response(&body, &mut out));
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].tag, b"proxy");
        assert!(out[1].tag == b"direct" && !out[1].alive && out[1].last_try == 99);
        assert_eq!(out[2].tag, b"fresh");

        // Malformed wrappers.
        assert!(!parse_response(&[], &mut out));
        assert!(out.is_empty());
        assert!(!parse_response(&[1, 0, 0, 0, 0], &mut out)); // compressed flag != 0
        assert!(!parse_response(&[0, 0, 0, 0], &mut out)); // < 5 bytes
        assert!(!parse_response(&[0, 0, 0, 0, 5, 1, 2], &mut out)); // mlen > available
                                                                    // Empty protobuf message is valid and yields no statuses.
        assert!(parse_response(&grpc_body(&[]), &mut out));
        assert!(out.is_empty());
        // Extra bytes after the gRPC message are ignored.
        let mut extra = response_body(&[pb_status("a", Some(true), Some(1), Some(2))]);
        extra.extend_from_slice(&[0xff, 0xff]);
        assert!(parse_response(&extra, &mut out));
        assert_eq!(out.len(), 1);
        // Protobuf response with invalid outer field wire type -> false.
        let bad_outer = grpc_body(&[0x1b]);
        assert!(!parse_response(&bad_outer, &mut out));
        // Inside ObservationResult, non-field-1 entries are ignored.
        let mut obs = pb_bytes_field(1, &pb_status("a", Some(true), Some(1), Some(2)));
        obs.extend_from_slice(&pb_bytes_field(2, b"junk"));
        obs.extend_from_slice(&pb_varint_field(3, 5));
        let resp = pb_bytes_field(1, &obs);
        assert!(!resp.is_empty());
        assert!(parse_response(&grpc_body(&resp), &mut out));
        assert_eq!(out.len(), 1);
        // Invalid OutboundStatus inside the list is dropped but outer parse succeeds.
        let mut obs2 = pb_bytes_field(1, &[0x1b]);
        obs2.extend_from_slice(&pb_bytes_field(
            1,
            &pb_status("ok", Some(true), Some(2), Some(3)),
        ));
        let resp2 = pb_bytes_field(1, &obs2);
        assert!(parse_response(&grpc_body(&resp2), &mut out));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].tag, b"ok");
    }

    // -------------------------------------------------- flow tests ---

    #[test]
    fn usage_and_bad_address() {
        let mut io = FakeIo::new();
        let mut out = Output::new();
        assert_eq!(
            run_with(&args(&["obsprobe", "1.2.3.4:5", "500"]), &mut io, &mut out),
            1
        );
        assert_eq!(
            out.stderr_lossy(),
            "Usage: obsprobe <ipv4:port> <timeout_ms> <tag> [<tag>...]\n"
        );
        let mut io = FakeIo::new();
        let mut out = Output::new();
        assert_eq!(
            run_with(
                &args(&["obsprobe", "not-an-addr", "500", "proxy"]),
                &mut io,
                &mut out
            ),
            1
        );
        assert_eq!(
            out.stderr_lossy(),
            "obsprobe: bad address 'not-an-addr' (want ipv4:port)\n"
        );
        assert!(io.connect_attempts.is_empty());
    }

    #[test]
    fn successful_poll_prints_lines_and_replies_to_control_frames() {
        let mut io = FakeIo::new();
        let body = response_body(&[
            pb_status("proxy", Some(true), Some(42), Some(100)),
            pb_status("direct", None, Some(300), Some(50)),
            pb_status("fresh", Some(true), Some(7), None), // last_try == 0 -> not printed
        ]);
        io.feed(&frame(0x4, 0x0, 0, &[0, 4, 0, 16, 0, 0])); // SETTINGS -> ack
        io.feed(&frame(0x6, 0x0, 0, b"12345678")); // PING -> echo ack
        io.feed(&response_frames(1, &body));
        let mut out = Output::new();
        let rc = run_with(
            &args(&["obsprobe", "127.0.0.1:10085", "1000", "proxy", "direct"]),
            &mut io,
            &mut out,
        );
        assert_eq!(rc, 0, "stderr={}", out.stderr_lossy());
        assert_eq!(out.stdout_lossy(), "proxy\t1\t42\ndirect\t0\t300\n");
        assert!(out.stderr.is_empty());
        assert_eq!(io.connect_attempts.len(), 1);
        assert_eq!(io.connect_attempts[0].port, 10085);
        assert!(io.sleeps.is_empty());
        assert_eq!(io.closes, 1);
        // Sends: preface, request, SETTINGS ack, PING ack, WINDOW_UPDATE.
        assert_eq!(io.sends.len(), 5);
        assert_eq!(io.sends[0], build_preface());
        assert_eq!(io.sends[1], build_status_request(1, "127.0.0.1:10085"));
        assert_eq!(io.sends[2], frame(0x4, 0x1, 0, &[]));
        assert_eq!(io.sends[3], frame(0x6, 0x1, 0, b"12345678"));
        let mut w = Vec::new();
        put_u32(&mut w, body.len() as u32);
        assert_eq!(io.sends[4], frame(0x8, 0, 0, &w));
    }

    #[test]
    fn control_frame_ack_rules_and_ignored_streams() {
        let mut io = FakeIo::new();
        let body = response_body(&[pb_status("proxy", Some(true), Some(1), Some(2))]);
        // SETTINGS ACK (not answered), PING ACK (not answered), SETTINGS plain,
        // PING len 4 (not answered), PING len 8 (answered), PING plain ack,
        // RST_STREAM on other sid (ignored), DATA on other sid (window update
        // only, not part of body), HEADERS other sid ignored, DATA with
        // PADDED|END_STREAM on our sid containing the grpc body.
        io.feed(&frame(0x4, 0x1, 0, &[]));
        io.feed(&frame(0x6, 0x1, 0, b"abcdefgh"));
        io.feed(&frame(0x4, 0x0, 0, &[]));
        io.feed(&frame(0x6, 0x0, 0, b"1234"));
        io.feed(&frame(0x6, 0x0, 0, b"abcdefgh"));
        io.feed(&frame(0x3, 0x0, 7, &[0, 0, 0, 8])); // RST_STREAM other sid
        io.feed(&frame(0x0, 0x0, 7, b"other")); // DATA other sid
        io.feed(&frame(0x1, 0x4, 7, &[])); // HEADERS other sid
        let mut padded = Vec::new();
        padded.push(3u8); // pad length
        padded.extend_from_slice(&body);
        padded.extend_from_slice(&[0, 0, 0]);
        io.feed(&frame(0x0, 0x8 | 0x1, 1, &padded));
        let mut out = Output::new();
        let rc = run_with(
            &args(&["obsprobe", "1.2.3.4:5", "1000", "proxy"]),
            &mut io,
            &mut out,
        );
        assert_eq!(rc, 0);
        assert_eq!(out.stdout_lossy(), "proxy\t1\t1\n");
        // Check the replies between request and the end.
        let flat = io.sent_flat();
        let req = build_status_request(1, "1.2.3.4:5");
        let pos = flat
            .windows(req.len())
            .position(|w| w == req.as_slice())
            .unwrap();
        let tail = &flat[pos + req.len()..];
        let mut expected = Vec::new();
        expected.extend_from_slice(&frame(0x4, 0x1, 0, &[])); // SETTINGS ack
        expected.extend_from_slice(&frame(0x6, 0x1, 0, b"abcdefgh")); // PING ack
        let mut w1 = Vec::new();
        put_u32(&mut w1, 5);
        expected.extend_from_slice(&frame(0x8, 0, 0, &w1)); // window update for "other"
        let mut w2 = Vec::new();
        put_u32(&mut w2, padded.len() as u32);
        expected.extend_from_slice(&frame(0x8, 0, 0, &w2)); // window update for our DATA
        assert_eq!(tail, expected.as_slice());
    }

    #[test]
    fn polls_again_with_next_stream_id_until_all_tags_seen() {
        let mut io = FakeIo::new();
        // First response only has tag "a"; second has "a" and "b".
        io.feed(&response_frames(
            1,
            &response_body(&[pb_status("a", Some(true), Some(10), Some(1))]),
        ));
        io.feed(&response_frames(
            3,
            &response_body(&[
                pb_status("a", Some(true), Some(11), Some(2)),
                pb_status("b", Some(false), Some(0), Some(3)),
            ]),
        ));
        let mut out = Output::new();
        let rc = run_with(
            &args(&["obsprobe", "127.0.0.1:10085", "1000", "a", "b"]),
            &mut io,
            &mut out,
        );
        assert_eq!(rc, 0);
        assert_eq!(out.stdout_lossy(), "a\t1\t11\nb\t0\t0\n");
        assert_eq!(io.sleeps, vec![150]);
        // Sent: preface, request(sid 1), WINDOW_UPDATE, request(sid 3),
        // WINDOW_UPDATE for the second DATA frame.
        assert_eq!(io.sends.len(), 5);
        assert_eq!(io.sends[0], build_preface());
        assert_eq!(io.sends[1], build_status_request(1, "127.0.0.1:10085"));
        assert_eq!(io.sends[3], build_status_request(3, "127.0.0.1:10085"));
        assert_eq!(io.sends[2][3], 0x8);
        assert_eq!(io.sends[4][3], 0x8);
        assert_eq!(io.closes, 1);
    }

    #[test]
    fn timeout_with_partial_result_exits_2() {
        let mut io = FakeIo::new();
        io.feed(&response_frames(
            1,
            &response_body(&[
                pb_status("a", Some(true), Some(5), Some(1)),
                pb_status("zero", Some(true), Some(6), None), // last_try 0: not printed
            ]),
        ));
        let mut out = Output::new();
        let rc = run_with(
            &args(&["obsprobe", "1.2.3.4:5", "100", "a", "missing"]),
            &mut io,
            &mut out,
        );
        assert_eq!(rc, 2);
        assert_eq!(out.stdout_lossy(), "a\t1\t5\n");
        // timeout clamped to 500ms: after first reply sleeps 150, then a
        // second poll fails at the deadline (recv_exact advances to deadline),
        // closes, sleeps 100, loop exits.
        assert_eq!(io.sleeps, vec![150, 100]);
        assert_eq!(io.closes, 1);
    }

    #[test]
    fn min_timeout_is_500ms_and_no_connection_exits_1() {
        let mut io = FakeIo::new();
        io.connect_results = VecDeque::from(vec![false, false, false, false, false, false]);
        let mut out = Output::new();
        let rc = run_with(
            &args(&["obsprobe", "1.2.3.4:5", "10", "a"]),
            &mut io,
            &mut out,
        );
        assert_eq!(rc, 1);
        assert!(out.stdout.is_empty());
        // 500ms deadline, each failed attempt sleeps 100ms: 5 attempts/sleeps.
        assert_eq!(io.connect_attempts.len(), 5);
        assert_eq!(io.sleeps, vec![100, 100, 100, 100, 100]);
        assert!(io.sends.is_empty());
    }

    #[test]
    fn retries_connection_then_succeeds() {
        let mut io = FakeIo::new();
        io.connect_results = VecDeque::from(vec![false, true]);
        io.feed(&response_frames(
            1,
            &response_body(&[pb_status("proxy", Some(true), Some(42), Some(1))]),
        ));
        let mut out = Output::new();
        let rc = run_with(
            &args(&["obsprobe", "1.2.3.4:5", "1000", "proxy"]),
            &mut io,
            &mut out,
        );
        assert_eq!(rc, 0);
        assert_eq!(io.connect_attempts.len(), 2);
        assert_eq!(io.sleeps, vec![100]);
        assert_eq!(out.stdout_lossy(), "proxy\t1\t42\n");
    }

    #[test]
    fn failed_preface_send_reconnects() {
        let mut io = FakeIo::new();
        io.send_failures = VecDeque::from(vec![true]); // preface send fails on first connection
        io.feed(&response_frames(
            1,
            &response_body(&[pb_status("proxy", Some(true), Some(8), Some(1))]),
        ));
        let mut out = Output::new();
        let rc = run_with(
            &args(&["obsprobe", "1.2.3.4:5", "1000", "proxy"]),
            &mut io,
            &mut out,
        );
        assert_eq!(rc, 0);
        assert_eq!(io.connect_attempts.len(), 2);
        assert_eq!(io.sleeps, vec![100]);
        // First send failed (not logged): second attempt sent preface, then
        // the request and the DATA window update.
        assert_eq!(io.sends.len(), 3);
        assert_eq!(io.sends[0], build_preface());
        assert_eq!(io.sends[1], build_status_request(1, "1.2.3.4:5"));
        assert_eq!(out.stdout_lossy(), "proxy\t1\t8\n");
    }

    #[test]
    fn trailers_only_answer_counts_as_response_then_times_out() {
        let mut io = FakeIo::new();
        // Header-only response with END_STREAM|END_HEADERS, body empty.
        io.feed(&frame(0x1, 0x5, 1, &[]));
        let mut out = Output::new();
        let rc = run_with(
            &args(&["obsprobe", "1.2.3.4:5", "500", "proxy"]),
            &mut io,
            &mut out,
        );
        // got_any = true (empty status list), complete = false -> 2, nothing printed.
        assert_eq!(rc, 2);
        assert!(out.stdout.is_empty());
        // Then another poll attempt at deadline fails; closes twice.
        assert_eq!(io.sleeps, vec![150, 100]);
    }

    #[test]
    fn goaway_rst_and_bad_frames_fail_the_call() {
        for bad in [
            frame(0x7, 0, 0, &[0, 0, 0, 0, 0, 0, 0, 0]), // GOAWAY
            frame(0x3, 0, 1, &[0, 0, 0, 0]),             // RST_STREAM on sid 1
            {
                // Oversized frame header (length 0x100001 > MAX_FRAME).
                vec![0x10, 0x00, 0x01, 0x0, 0x0, 0, 0, 0, 1]
            },
            // PADDED DATA where pad length >= len.
            frame(0x0, 0x8 | 0x1, 1, &[5, 1, 2]),
            // DATA with invalid gRPC body (compressed flag 1).
            frame(0x0, 0x1, 1, &[1, 0, 0, 0, 0]),
        ] {
            let mut io = FakeIo::new();
            io.feed(&bad);
            let mut out = Output::new();
            let rc = run_with(
                &args(&["obsprobe", "1.2.3.4:5", "500", "proxy"]),
                &mut io,
                &mut out,
            );
            assert_eq!(rc, 1);
            assert!(out.stdout.is_empty());
            assert!(io.closes >= 1);
            assert!(io.sleeps.contains(&100));
        }
    }

    #[test]
    fn stream_ids_wrap_like_c_uint32() {
        // Not reachable in practice, but exercise sid += 2 wrapping via many
        // polls is overkill; verify arithmetic helper expectation instead.
        let sid: u32 = u32::MAX - 1;
        assert_eq!(sid.wrapping_add(2), 0);
    }

    #[test]
    fn output_tag_stops_at_nul_and_negative_delay_formats() {
        let mut io = FakeIo::new();
        let mut st = Vec::new();
        st.extend_from_slice(&pb_varint_field(1, 1));
        st.extend_from_slice(&pb_varint_field(2, (-7i64) as u64));
        st.extend_from_slice(&pb_bytes_field(4, b"a\0hidden"));
        st.extend_from_slice(&pb_varint_field(6, 1));
        // The tag with an embedded NUL matches the wanted "a" only by full
        // bytes; request want "a" won't match, so use the full raw tag bytes
        // as the wanted string is impossible from argv - instead check the
        // parser keeps the bytes and that the printed line truncates at NUL.
        let parsed = parse_status(&st).unwrap();
        assert_eq!(parsed.tag, b"a\0hidden".to_vec());
        io.feed(&response_frames(1, &response_body(&[st.clone()])));
        let mut out = Output::new();
        let rc = run_with(
            &args(&["obsprobe", "1.2.3.4:5", "100", "a"]),
            &mut io,
            &mut out,
        );
        // Not complete (tag bytes differ) -> timeout exit 2 with partial line.
        assert_eq!(rc, 2);
        assert_eq!(out.stdout_lossy(), "a\t1\t-7\n");
        assert!(!out.stdout_lossy().contains("hidden"));

        // With matching raw tag bytes (no NUL) it is complete.
        let mut io = FakeIo::new();
        let mut st2 = Vec::new();
        st2.extend_from_slice(&pb_varint_field(1, 1));
        st2.extend_from_slice(&pb_varint_field(2, (-7i64) as u64));
        st2.extend_from_slice(&pb_bytes_field(4, b"a"));
        st2.extend_from_slice(&pb_varint_field(6, 1));
        io.feed(&response_frames(1, &response_body(&[st2])));
        let mut out = Output::new();
        let rc = run_with(
            &args(&["obsprobe", "1.2.3.4:5", "500", "a"]),
            &mut io,
            &mut out,
        );
        assert_eq!(rc, 0);
        assert_eq!(out.stdout_lossy(), "a\t1\t-7\n");
    }
}
