//! Latency monitor, ported from `native/jni/service/latency.c`.
//! Probes `GET /generate_204` through the SOCKS5 inbound with a reused
//! keep-alive connection.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::paths::{LATENCY_HB_TIMEOUT, LATENCY_INTERVAL, TUN_ADDR, TUN_PORT};
use crate::service::runtime::Daemon;
use crate::service::util;
use crate::service::worker::Worker;

pub const HOST: &str = "gstatic.com";
pub const IO_TIMEOUT_S: u64 = 3;

/// `"GET /generate_204 ..."` request bytes.
pub fn request_bytes() -> &'static [u8] {
    b"GET /generate_204 HTTP/1.1\r\nHost: gstatic.com\r\nConnection: keep-alive\r\n\r\n"
}

/// SOCKS5 CONNECT greeting + request for `HOST:80`.
pub fn socks_connect_request() -> Vec<u8> {
    let mut buf = vec![5, 1, 0, 3, HOST.len() as u8];
    buf.extend_from_slice(HOST.as_bytes());
    buf.push(0);
    buf.push(80);
    buf
}

/// Parsed HTTP response headers (`read_response` checks).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpHead {
    pub status: i32,
    pub content_length: i64,
    pub closing: bool,
}

/// Parses the headers up to `\r\n\r\n`; `None` when unusable.
pub fn analyze_response(head: &str) -> Option<HttpHead> {
    let end = head.find("\r\n\r\n")?;
    if !head.starts_with("HTTP/1.") {
        return None;
    }
    let status = if head.len() > 9 {
        util::c_atoi(&head[9..])
    } else {
        0
    };
    if status != 204 && status != 200 {
        return None;
    }
    let mut clen = 0i64;
    let mut closing = false;
    let hdr = &head[..end];
    let mut pos = match hdr.find("\r\n") {
        Some(p) => p,
        None => {
            return Some(HttpHead {
                status,
                content_length: 0,
                closing,
            })
        }
    };
    while pos < hdr.len() {
        let start = pos + 2;
        if start >= hdr.len() {
            break;
        }
        let next = hdr[start..].find("\r\n").map(|p| start + p);
        let line_end = next.unwrap_or(hdr.len());
        let line = &hdr[start..line_end];
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("content-length:") {
            clen = util::c_atol(line[15..].trim());
        } else if (lower.starts_with("connection:") && lower[11..].contains("close"))
            || lower.starts_with("transfer-encoding:")
        {
            closing = true;
        }
        match next {
            Some(n) => pos = n,
            None => break,
        }
    }
    if !(0..=65536).contains(&clen) {
        return None;
    }
    Some(HttpHead {
        status,
        content_length: clen,
        closing,
    })
}

struct Probe {
    stream: Option<TcpStream>,
}

impl Probe {
    fn new() -> Self {
        Self { stream: None }
    }

    fn close(&mut self) {
        self.stream = None;
    }

    fn conn_open(&mut self) -> bool {
        self.close();
        let addr = format!("{TUN_ADDR}:{TUN_PORT}");
        let Ok(mut s) = TcpStream::connect(&addr) else {
            return false;
        };
        let _ = s.set_read_timeout(Some(Duration::from_secs(IO_TIMEOUT_S)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(IO_TIMEOUT_S)));
        let _ = s.set_nodelay(true);
        let mut buf = [0u8; 2];
        if s.write_all(&[5, 1, 0]).is_err() || s.read_exact(&mut buf).is_err() || buf != [5, 0] {
            return false;
        }
        let req = socks_connect_request();
        let mut rep = [0u8; 4];
        if s.write_all(&req).is_err() || s.read_exact(&mut rep).is_err() || rep[1] != 0 {
            return false;
        }
        let rest = match rep[3] {
            1 => 6,
            4 => 18,
            3 => {
                let mut l = [0u8; 1];
                if s.read_exact(&mut l).is_err() {
                    return false;
                }
                l[0] as usize + 2
            }
            _ => 0,
        };
        if rest > 0 {
            let mut tmp = vec![0u8; rest];
            if s.read_exact(&mut tmp).is_err() {
                return false;
            }
        }
        self.stream = Some(s);
        true
    }

    fn request_once(&mut self) -> f64 {
        let Some(s) = self.stream.as_mut() else {
            return -1.0;
        };
        let req = request_bytes();
        let t0 = Instant::now();
        if s.write_all(req).is_err() {
            self.close();
            return -1.0;
        }
        let mut buf: Vec<u8> = Vec::new();
        let mut tmp = [0u8; 1024];
        let mut ttfb = -1.0f64;
        loop {
            let n = match s.read(&mut tmp) {
                Ok(0) | Err(_) => {
                    self.close();
                    return ttfb;
                }
                Ok(n) => n,
            };
            if ttfb < 0.0 {
                ttfb = t0.elapsed().as_secs_f64();
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            if buf.len() >= 4095 {
                self.close();
                return -1.0;
            }
        }
        let head = String::from_utf8_lossy(&buf).into_owned();
        let Some(h) = analyze_response(&head) else {
            self.close();
            return -1.0;
        };
        let hdr_end = head.find("\r\n\r\n").map(|p| p + 4).unwrap_or(buf.len());
        let mut have = (buf.len() - hdr_end) as i64;
        let mut sink = [0u8; 1024];
        while have < h.content_length {
            let want = ((h.content_length - have) as usize).min(sink.len());
            match s.read(&mut sink[..want]) {
                Ok(0) | Err(_) => {
                    self.close();
                    return ttfb;
                }
                Ok(n) => have += n as i64,
            }
        }
        if h.closing {
            self.close();
        }
        ttfb
    }

    fn probe(&mut self) -> f64 {
        if self.stream.is_some() {
            let r = self.request_once();
            if r >= 0.0 {
                return r;
            }
        }
        if !self.conn_open() {
            return -1.0;
        }
        if self.request_once() < 0.0 || self.stream.is_none() {
            self.close();
            return -1.0;
        }
        self.request_once()
    }
}

impl Daemon {
    fn latency_monitor_main(self: Arc<Self>, stop: Arc<crate::service::worker::StopToken>) {
        let tr = self.paths.time_res_file();
        let hb = self.paths.latency_hb_file();
        self.host.write_file(&tr, b"");
        self.host
            .write_file(&hb, format!("{}\n", self.host.now_s()).as_bytes());
        if let Some(ifn) = self.get_active_interface() {
            if let Some(t) = self.net.addr_show(&ifn) {
                self.host
                    .write_file(&self.paths.addr_info_file(), t.as_bytes());
            }
        }
        let mut probe = Probe::new();
        while util::exists(&tr) {
            let hb_at = self
                .host
                .read_file(&hb, 32)
                .map(|b| util::c_atol(&String::from_utf8_lossy(&b)))
                .unwrap_or(0);
            let age = self.host.now_s() - hb_at;
            if age > LATENCY_HB_TIMEOUT as i64 {
                self.log_msg(&format!(
                    "latency monitor: no UI heartbeat for {age}s, stopping"
                ));
                break;
            }
            let r = probe.probe();
            let v = if r < 0.0 { 0.0 } else { r };
            self.host.write_file(&tr, format!("{v:.6}").as_bytes());
            if stop.wait((LATENCY_INTERVAL * 1000) as u64) {
                break;
            }
        }
        probe.close();
        self.host.remove_file(&tr);
        self.host.remove_file(&hb);
        self.log_msg("latency monitor exiting");
    }

    /// `latency_monitor_start`.
    pub fn latency_monitor_start(self: &Arc<Self>) {
        self.latency_monitor_stop();
        let mut w = Worker::new();
        let me = self.clone();
        if w.start("monitor_network_latency", move |stop| {
            me.latency_monitor_main(stop);
        }) {
            self.log_msg("latency monitor running");
            self.workers.lock().unwrap().latency_mon = Some(w);
        }
    }

    /// `latency_monitor_stop`.
    pub fn latency_monitor_stop(&self) {
        if let Some(mut w) = self.workers.lock().unwrap().latency_mon.take() {
            w.stop();
        }
        self.host.remove_file(&self.paths.time_res_file());
        self.host.remove_file(&self.paths.latency_hb_file());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_head_analysis_matches_c() {
        let h = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(
            analyze_response(h),
            Some(HttpHead {
                status: 204,
                content_length: 0,
                closing: false
            })
        );
        let h = "HTTP/1.1 200 OK\r\ncontent-length: 5\r\nConnection: close\r\n\r\nhello";
        assert_eq!(
            analyze_response(h),
            Some(HttpHead {
                status: 200,
                content_length: 5,
                closing: true
            })
        );
        let h = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(
            analyze_response(h),
            Some(HttpHead {
                status: 200,
                content_length: 0,
                closing: true
            })
        );
        assert!(analyze_response("HTTP/1.1 404 Not Found\r\n\r\n").is_none());
        assert!(analyze_response("HTTP/1.0 200 OK\r\n\r\n").is_some());
        assert!(analyze_response("HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n").is_none());
        assert!(analyze_response("garbage").is_none());
    }

    #[test]
    fn socks_and_http_requests_match_contract() {
        assert_eq!(
            request_bytes(),
            b"GET /generate_204 HTTP/1.1\r\nHost: gstatic.com\r\nConnection: keep-alive\r\n\r\n"
        );
        let s = socks_connect_request();
        assert_eq!(&s[..5], &[5, 1, 0, 3, 11]);
        assert_eq!(&s[5..16], b"gstatic.com");
        assert_eq!(&s[16..], &[0, 80]);
    }
}
