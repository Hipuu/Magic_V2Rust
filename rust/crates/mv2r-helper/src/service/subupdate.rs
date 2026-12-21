//! Subscription auto-update worker, ported from `native/jni/service/subupdate.c`.
//! Downloads `autocheck_sublist.txt` entries hourly via the `curl` applet
//! (direct, then through SOCKS5) and leaves `pending_sublist.txt` for the UI.

use std::sync::Arc;

use crate::paths::{TUN_ADDR, TUN_PORT};
use crate::service::runtime::Daemon;
use crate::service::util;
use crate::service::worker::Worker;

pub const SUB_LIST_NAME: &str = "autocheck_sublist.txt";
pub const SUB_CACHE_NAME: &str = "sublist_cache";
pub const SUB_PENDING_NAME: &str = "pending_sublist.txt";
pub const SUB_TMP_NAME: &str = ".sublist.tmp";
pub const SUB_INTERVAL_S: u64 = 3600;
pub const SUB_FIRST_DELAY_S: u64 = 90;
pub const SUB_UA: &str = "v2rayNG/2.2.3";
pub const SUB_MAX_BODY: usize = 16 << 20;
pub const SUB_CURL_TIMEOUT: u64 = 40;

// ------------------------------------------------------------------ md5
const K5: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];
const R5: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

struct Md5 {
    s: [u32; 4],
    len: u64,
    buf: [u8; 64],
    n: usize,
}

impl Md5 {
    fn new() -> Self {
        Self {
            s: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            len: 0,
            buf: [0; 64],
            n: 0,
        }
    }
    fn block(&mut self, p: &[u8]) {
        let mut w = [0u32; 16];
        for i in 0..16 {
            w[i] = u32::from_le_bytes([p[i * 4], p[i * 4 + 1], p[i * 4 + 2], p[i * 4 + 3]]);
        }
        let (mut a, mut b, mut cc, mut d) = (self.s[0], self.s[1], self.s[2], self.s[3]);
        for i in 0..64 {
            let (f, g) = if i < 16 {
                ((b & cc) | (!b & d), i)
            } else if i < 32 {
                ((d & b) | (!d & cc), (5 * i + 1) & 15)
            } else if i < 48 {
                (b ^ cc ^ d, (3 * i + 5) & 15)
            } else {
                (cc ^ (b | !d), (7 * i) & 15)
            };
            let t = d;
            d = cc;
            cc = b;
            let x = a.wrapping_add(f).wrapping_add(K5[i]).wrapping_add(w[g]);
            b = b.wrapping_add(x.rotate_left(R5[i]));
            a = t;
        }
        self.s[0] = self.s[0].wrapping_add(a);
        self.s[1] = self.s[1].wrapping_add(b);
        self.s[2] = self.s[2].wrapping_add(cc);
        self.s[3] = self.s[3].wrapping_add(d);
    }
    fn update(&mut self, mut p: &[u8]) {
        self.len += p.len() as u64;
        while !p.is_empty() {
            let k = (64 - self.n).min(p.len());
            self.buf[self.n..self.n + k].copy_from_slice(&p[..k]);
            self.n += k;
            p = &p[k..];
            if self.n == 64 {
                let b = self.buf;
                self.block(&b);
                self.n = 0;
            }
        }
    }
    fn hex(mut self) -> String {
        let bits = self.len * 8;
        self.update(&[0x80]);
        while self.n != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_le_bytes());
        let mut out = String::with_capacity(32);
        for w in &self.s {
            for j in 0..4 {
                out.push_str(&format!("{:02x}", (w >> (8 * j)) & 0xff));
            }
        }
        out
    }
}

/// `md5_hex`: lowercase RFC-1321 hex digest.
pub fn md5_hex(data: &[u8]) -> String {
    let mut c = Md5::new();
    c.update(data);
    c.hex()
}

fn b64_encode(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i + 2 < input.len() {
        let v = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | input[i + 2] as u32;
        out.push(T[(v >> 18) as usize & 63] as char);
        out.push(T[(v >> 12) as usize & 63] as char);
        out.push(T[(v >> 6) as usize & 63] as char);
        out.push(T[v as usize & 63] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let v = (input[i] as u32) << 16;
        out.push(T[(v >> 18) as usize & 63] as char);
        out.push(T[(v >> 12) as usize & 63] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let v = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(T[(v >> 18) as usize & 63] as char);
        out.push(T[(v >> 12) as usize & 63] as char);
        out.push(T[(v >> 6) as usize & 63] as char);
        out.push('=');
    }
    out
}

fn is_uri_line(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len()
        && (b[i].is_ascii_alphanumeric() || b[i] == b'+' || b[i] == b'.' || b[i] == b'-')
    {
        i += 1;
    }
    (2..=16).contains(&i) && i + 2 < b.len() && b[i] == b':' && b[i + 1] == b'/' && b[i + 2] == b'/'
}

/// `sub_nodes`: the node URIs of a subscription body, one per line, each
/// terminated by `\n` (plain list or base64 standard/url-safe, padded or not).
pub fn sub_nodes(body: &[u8]) -> Vec<u8> {
    let mut plain = false;
    for i in 0..body.len().min(512) {
        if i + 2 < body.len() && body[i] == b':' && body[i + 1] == b'/' && body[i + 2] == b'/' {
            plain = true;
            break;
        }
    }
    let text: Vec<u8> = if plain {
        body.iter().copied().filter(|&b| b != b'\r').collect()
    } else {
        let clean: Vec<u8> = body
            .iter()
            .copied()
            .filter(|&b| b != b'\r' && b != b'\n' && b != b'\t' && b != b' ')
            .map(|b| {
                if b == b'_' {
                    b'/'
                } else if b == b'-' {
                    b'+'
                } else {
                    b
                }
            })
            .collect();
        util::b64_decode(&clean)
            .into_iter()
            .filter(|&b| b != b'\r')
            .collect()
    };
    let mut res = Vec::new();
    let mut i = 0;
    while i < text.len() {
        let mut e = i;
        while e < text.len() && text[e] != b'\n' {
            e += 1;
        }
        if let Ok(line) = std::str::from_utf8(&text[i..e]) {
            if is_uri_line(line) {
                res.extend_from_slice(&text[i..e]);
                res.push(b'\n');
            }
        }
        i = e + 1;
    }
    res
}

fn slurp(path: &str, cap: usize) -> Option<Vec<u8>> {
    let md = std::fs::metadata(path).ok()?;
    if md.len() == 0 || md.len() as usize > cap {
        return None;
    }
    std::fs::read(path).ok()
}

fn write_file_mode(path: &str, data: &[u8]) -> std::io::Result<()> {
    util::write_file(path, data).map_err(std::io::Error::from_raw_os_error)
}

/// Exact argv used for one `curl` applet run by the subscription updater
/// (`subupdate.c` `curl_once`). Kept as a free function so the applet
/// integration tests exercise the daemon's real command line.
pub fn sub_curl_argv(
    self_exe: &str,
    url: &str,
    outfile: &str,
    via_socks: bool,
    capath: Option<&str>,
) -> Vec<String> {
    let mut a = vec![self_exe.to_string(), "curl".to_string()];
    if via_socks {
        a.push("--socks5-hostname".into());
        a.push(format!("{TUN_ADDR}:{TUN_PORT}"));
    } else {
        a.push("--doh-url".into());
        a.push("https://1.1.1.1/dns-query".into());
    }
    if let Some(ca) = capath {
        a.push("--capath".into());
        a.push(ca.to_string());
    }
    for x in [
        "-sSL",
        "-f",
        "--max-redirs",
        "3",
        "--max-time",
        "40",
        "--max-filesize",
        "16777216",
        "-A",
        SUB_UA,
        "--proto",
        "=http,https",
        "--proto-redir",
        "=http,https",
        "-o",
    ] {
        a.push(x.to_string());
    }
    a.push(outfile.to_string());
    a.push("--".into());
    a.push(url.to_string());
    a
}

impl Daemon {
    fn sub_paths(&self) -> (String, String, String, String) {
        (
            self.data_path(SUB_LIST_NAME),
            self.data_path(SUB_CACHE_NAME),
            self.data_path(SUB_PENDING_NAME),
            self.data_path(SUB_TMP_NAME),
        )
    }

    fn capath() -> Option<&'static str> {
        [
            "/apex/com.android.conscrypt/cacerts",
            "/system/etc/security/cacerts",
        ]
        .into_iter()
        .find(|d| std::path::Path::new(d).exists())
    }

    fn curl_argv(&self, url: &str, outfile: &str, via_socks: bool) -> Vec<String> {
        sub_curl_argv(&self.self_exe, url, outfile, via_socks, Self::capath())
    }

    fn curl_once(
        &self,
        url: &str,
        outfile: &str,
        via_socks: bool,
        stop: &Arc<crate::service::worker::StopToken>,
    ) -> bool {
        let _ = std::fs::remove_file(outfile);
        let argv = self.curl_argv(url, outfile, via_socks);
        let code = self
            .host
            .run_process(&argv, (SUB_CURL_TIMEOUT + 15) * 1000, Some(stop));
        if code != Some(0) {
            let _ = std::fs::remove_file(outfile);
            return false;
        }
        match std::fs::metadata(outfile) {
            Ok(m) if m.len() > 0 => true,
            _ => {
                let _ = std::fs::remove_file(outfile);
                false
            }
        }
    }

    fn sub_download(
        &self,
        url: &str,
        outfile: &str,
        stop: &Arc<crate::service::worker::StopToken>,
    ) -> bool {
        for via in 0..2 {
            if self.curl_once(url, outfile, via == 1, stop) {
                return true;
            }
            if stop.is_stopped() {
                return false;
            }
        }
        false
    }

    fn publish_pending(&self) {
        let (_, cache, pending, tmp) = self.sub_paths();
        let mut out: Vec<u8> = Vec::new();
        let mut any = false;
        let mut names: Vec<String> = self.host.list_dir(&cache);
        names.sort();
        for name in names {
            if name.len() < 7 || !name.ends_with(".dirty") {
                continue;
            }
            any = true;
            let base = &name[..name.len() - 6];
            let p = format!("{cache}/{base}.line");
            if let Some(line) = slurp(&p, SUB_MAX_BODY * 2) {
                out.extend_from_slice(&line);
            }
        }
        if any {
            let tmpf = format!("{tmp}.pending");
            if write_file_mode(&tmpf, &out).is_ok() {
                let _ = std::fs::rename(&tmpf, &pending);
            } else {
                self.log_msg(&format!("sublist: cannot write {pending}"));
            }
        }
    }

    fn clear_dirty(&self) {
        let (_, cache, _, _) = self.sub_paths();
        for name in self.host.list_dir(&cache) {
            if name.len() > 6 && name.ends_with(".dirty") {
                let _ = std::fs::remove_file(format!("{cache}/{name}"));
            }
        }
    }

    /// `sub_update_all`: one update round (host testable).
    pub fn sub_update_all(&self, stop: &Arc<crate::service::worker::StopToken>) {
        let (list_path, cache, pending, tmp) = self.sub_paths();
        let Some(list) = slurp(&list_path, 1 << 20) else {
            return;
        };
        let _ = util::mkdir_p(&cache, 0o700);
        if !util::exists(&pending) {
            self.clear_dirty();
        }
        let mut n = 0;
        let mut fail = 0;
        let list_text = String::from_utf8_lossy(&list).into_owned();
        for raw in list_text.split('\n') {
            if stop.is_stopped() {
                break;
            }
            let entry = raw.trim_end_matches('\r');
            if entry.is_empty() || entry.starts_with('#') {
                continue;
            }
            let Some(hash_pos) = entry.rfind('#') else {
                continue;
            };
            let key = md5_hex(entry.as_bytes());
            let url = &entry[..hash_pos];
            let cat = &entry[hash_pos + 1..];
            if !url.starts_with("http") || cat.is_empty() || cat.contains(':') {
                continue;
            }
            n += 1;
            let body_path = format!("{tmp}.body");
            if !self.sub_download(url, &body_path, stop) {
                fail += 1;
                self.log_msg(&format!("sublist: download failed for '{cat}'"));
                continue;
            }
            let body = slurp(&body_path, SUB_MAX_BODY);
            let _ = std::fs::remove_file(&body_path);
            let uris = body.map(|b| sub_nodes(&b)).unwrap_or_default();
            if uris.is_empty() {
                fail += 1;
                self.log_msg(&format!("sublist: no node found in '{cat}'"));
                continue;
            }
            let sum = md5_hex(&uris);
            let sum_path = format!("{cache}/{key}.sum");
            let old = util::read_file_capped(&sum_path, 64).unwrap_or_default();
            if old == sum.as_bytes() {
                continue;
            }
            let b64 = b64_encode(&uris);
            let line = format!("{cat}:{b64}\n");
            let line_path = format!("{cache}/{key}.line");
            if write_file_mode(&line_path, line.as_bytes()).is_ok() {
                let _ = write_file_mode(&sum_path, sum.as_bytes());
                let _ = write_file_mode(&format!("{cache}/{key}.dirty"), b"");
            } else {
                fail += 1;
            }
        }
        if stop.is_stopped() {
            return;
        }
        self.publish_pending();
        self.log_msg(&format!("sublist: {n} url(s), {fail} failed"));
    }

    fn sub_loop(self: Arc<Self>, stop: Arc<crate::service::worker::StopToken>) {
        if stop.wait(SUB_FIRST_DELAY_S * 1000) {
            return;
        }
        loop {
            self.sub_update_all(&stop);
            if stop.wait(SUB_INTERVAL_S * 1000) {
                return;
            }
        }
    }

    /// `sub_update_start`.
    pub fn sub_update_start(self: &Arc<Self>) {
        let mut w = Worker::new();
        let me = self.clone();
        if w.start("sub-update", move |stop| {
            me.sub_loop(stop);
        }) {
            self.workers.lock().unwrap().sub = Some(w);
        }
    }

    /// `sub_update_stop`.
    pub fn sub_update_stop(&self) {
        if let Some(mut w) = self.workers.lock().unwrap().sub.take() {
            w.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_and_base64_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"The quick brown fox jumps over the lazy dog"),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
        assert_eq!(b64_encode(b""), "");
        assert_eq!(b64_encode(b"f"), "Zg==");
        assert_eq!(b64_encode(b"fo"), "Zm8=");
        assert_eq!(b64_encode(b"foo"), "Zm9v");
        assert_eq!(b64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn sub_nodes_plain_and_base64_with_uri_filter() {
        let plain = b"vless://a@b:443#n1\r\njunk line\ntrojan://x@y:443\n";
        let out = sub_nodes(plain);
        assert_eq!(out, b"vless://a@b:443#n1\ntrojan://x@y:443\n");
        let raw = "vless://a@b:443\nss://x\nnot uri\n";
        let filtered = b"vless://a@b:443\nss://x\n";
        let enc = b64_encode(raw.as_bytes());
        assert_eq!(sub_nodes(enc.as_bytes()), filtered);
        // url-safe without padding
        let safe = enc.replace('+', "-").replace('/', "_").replace('=', "");
        assert_eq!(sub_nodes(safe.as_bytes()), filtered);
        assert_eq!(sub_nodes(b"aGVsbG8="), b"");
        assert_eq!(sub_nodes(b""), b"");
    }

    #[test]
    fn update_round_reports_failed_downloads() {
        let root = std::env::temp_dir().join(format!("mv2r_sub_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let net = Arc::new(crate::netlink::FakeNetlink::new());
        let kernel = Arc::new(crate::xtables::FakeKernel::new());
        let host = Arc::new(crate::service::runtime::FakeHost::new());
        let (d, sink) =
            crate::service::iface::tests::test_daemon_with(&r, net, kernel, host.clone());
        let data = &d.paths.data_dir;
        std::fs::write(
            format!("{data}/autocheck_sublist.txt"),
            "https://example.com/sub#Main\nhttps://example.com/bad#Bad:Cat\n",
        )
        .unwrap();
        host.with_state(|s| {
            s.processes.push_back(Some(1));
            s.processes.push_back(Some(1));
        });
        let mut worker = Worker::new();
        let d2 = d.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        worker.start("t", move |stop| {
            let _ = tx.send(stop);
        });
        let stop = rx.recv().unwrap();
        d2.sub_update_all(&stop);
        worker.stop();
        let logs = sink.text();
        assert!(logs.contains("sublist: download failed for 'Main'"));
        assert!(logs.contains("sublist: 1 url(s), 1 failed"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
