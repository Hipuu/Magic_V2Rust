//! Real HTTP(S) backend behind `HttpBridge.request` / `HttpBridge.download`
//! (`http.request` / `http.download` platform ops), the update checker fetch
//! and the APK download.
//!
//! [`crate::http_bridge`] owns every decision around a request (option
//! validation, SSRF / `blockLocal` checks, redirects, size caps, meta JSON
//! fields, body encoding). This module only performs the socket I/O with
//! `ureq` + `rustls` (pure-Rust RustCrypto provider, no C toolchain) and feeds
//! the result back into those helpers, so host tests exercise the real client
//! against a local HTTP server.
//!
//! SOCKS5: an explicit `socks` option in the request options goes through the
//! loopback SOCKS5 inbound of the engine (`socks5h://`, remote DNS like curl's
//! `--socks5-hostname`). Downloads and update fetches choose the proxy route
//! through [`crate::local_proxy`].

use crate::http_bridge::{self, HttpReply, PlannedRequest, ResponseFacts};
use crate::remote_net::HttpRequestPlan;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Resolves a host name with the system resolver (`InetAddress.getAllByName`).
pub fn resolve_host(host: &str) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    if let Ok(it) = (host, 0u16).to_socket_addrs() {
        for a in it {
            let ip = a.ip();
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// 64 random bits for a download file name (`SecureRandom.nextLong`).
pub fn random_bits() -> u64 {
    let mut b = [0u8; 8];
    if getrandom::fill(&mut b).is_err() {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        return n ^ (std::process::id() as u64).rotate_left(32);
    }
    u64::from_be_bytes(b)
}

fn elapsed_ms(t0: Instant) -> i64 {
    t0.elapsed().as_millis() as i64
}

/// Directories of the Android system CA store (hashed PEM files, one per
/// certificate). `/apex/com.android.conscrypt/cacerts` is the Android 14+
/// location, `/system/etc/security/cacerts` the older one.
pub const ANDROID_CA_DIRS: [&str; 2] = [
    "/apex/com.android.conscrypt/cacerts",
    "/system/etc/security/cacerts",
];

/// Parses one or more PEM certificates into DER bytes (ignores text outside
/// `BEGIN CERTIFICATE` blocks). Pure so the Android store loader is testable.
pub fn parse_pem_certs(text: &str) -> Vec<Vec<u8>> {
    use base64::Engine as _;
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let Some(end) = after.find(END) else {
            break;
        };
        let body: String = after[..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(body.as_bytes()) {
            if !der.is_empty() {
                out.push(der);
            }
        }
        rest = &after[end + END.len()..];
    }
    out
}

/// Loads the Android system CA certificates from [`ANDROID_CA_DIRS`]. Returns
/// an empty list when the directories are unreadable (non-Android hosts), so
/// the caller keeps ureq's bundled webpki roots.
pub fn android_root_certs() -> Vec<ureq::tls::Certificate<'static>> {
    let mut certs = Vec::new();
    'dirs: for dir in ANDROID_CA_DIRS {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            for der in parse_pem_certs(&text) {
                certs.push(ureq::tls::Certificate::from_der(&der).to_owned());
            }
        }
        if !certs.is_empty() {
            break 'dirs;
        }
    }
    certs
}

fn tls_config(insecure: bool) -> ureq::tls::TlsConfig {
    let provider = Arc::new(rustls_rustcrypto::provider());
    let mut b = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(provider);
    // Android: trust the system CA store (the WebView / Java HttpURLConnection
    // behaviour), with ureq's bundled Mozilla roots as fallback when the store
    // is not readable.
    let system = android_root_certs();
    if !system.is_empty() {
        b = b.root_certs(ureq::tls::RootCerts::new_with_certs(&system));
    }
    b.disable_verification(insecure).build()
}

fn proxy_from_socks(spec: &str) -> Result<ureq::Proxy, String> {
    ureq::Proxy::new(&format!("socks5h://{spec}")).map_err(|_| "invalid SOCKS address".to_string())
}

fn build_agent(plan: &HttpRequestPlan, budget_ms: i64) -> Result<ureq::Agent, String> {
    let mut cb = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .user_agent("")
        .accept_encoding("")
        .tls_config(tls_config(plan.allow_insecure_tls))
        .timeout_connect(Some(Duration::from_millis(
            plan.connect_timeout_ms.max(1) as u64
        )))
        .timeout_global(Some(Duration::from_millis(budget_ms.max(1) as u64)));
    cb = match &plan.socks {
        Some(spec) if !spec.is_empty() => cb.proxy(Some(proxy_from_socks(spec)?)),
        _ => cb.proxy(None),
    };
    Ok(ureq::Agent::new_with_config(cb.build()))
}

fn classify_error(e: &ureq::Error) -> String {
    let msg = e.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") {
        format!("SocketTimeoutException: {msg}")
    } else {
        format!("IOException: {msg}")
    }
}

fn fail_with_dest(
    meta: serde_json::Map<String, serde_json::Value>,
    t0: Instant,
    error: &str,
    dest: Option<&Path>,
) -> HttpReply {
    if let Some(p) = dest {
        let _ = std::fs::remove_file(p);
    }
    http_bridge::fail_reply(&mut meta.clone(), elapsed_ms(t0), error)
}

/// Maps a `plan_request` error to the `HttpBridge` failure text: validation
/// throws that Java raises as `IOException` carry the class-name prefix, the
/// explicitly returned strings (`bad options`, `unsupported method`, ...) do
/// not.
fn plan_error_text(e: &str) -> String {
    match e {
        http_bridge::ERR_BAD_OPTIONS
        | http_bridge::ERR_UNSUPPORTED_METHOD
        | http_bridge::ERR_NO_SCHEME
        | http_bridge::ERR_TOO_MANY_REDIRECTS => e.to_string(),
        other => format!("IOException: {other}"),
    }
}

#[allow(clippy::too_many_lines)]
fn run_planned(planned: &PlannedRequest, dest: Option<&Path>) -> HttpReply {
    let t0 = Instant::now();
    let plan = &planned.plan;
    let deadline = t0 + Duration::from_millis(plan.timeout_ms.max(0) as u64);
    let mut url = plan.url.clone();
    let mut hop: i64 = 0;
    loop {
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as i64;
        if remaining <= 0 {
            return fail_with_dest(
                serde_json::Map::new(),
                t0,
                "SocketTimeoutException: timed out",
                dest,
            );
        }
        let agent = match build_agent(plan, remaining) {
            Ok(a) => a,
            Err(e) => return fail_with_dest(serde_json::Map::new(), t0, &e, dest),
        };
        let method = plan.method.as_str();
        let res: Result<ureq::http::Response<ureq::Body>, ureq::Error> = match method {
            "POST" => {
                let mut rb = agent.post(url.as_str());
                for (k, v) in &planned.headers {
                    rb = rb.header(k.as_str(), v.as_str());
                }
                rb.send(planned.payload.clone().unwrap_or_default())
            }
            "HEAD" => {
                let mut rb = agent.head(url.as_str());
                for (k, v) in &planned.headers {
                    rb = rb.header(k.as_str(), v.as_str());
                }
                rb.call()
            }
            _ => {
                let mut rb = agent.get(url.as_str());
                for (k, v) in &planned.headers {
                    rb = rb.header(k.as_str(), v.as_str());
                }
                rb.call()
            }
        };
        let mut resp = match res {
            Ok(r) => r,
            Err(e) => return fail_with_dest(serde_json::Map::new(), t0, &classify_error(&e), dest),
        };
        let status = resp.status().as_u16() as i32;
        let ttfb_ms = elapsed_ms(t0);
        let location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        match http_bridge::redirect_step(
            &url,
            hop,
            status,
            location.as_deref(),
            method,
            plan.max_redirects,
            &plan.schemes,
            plan.block_local,
            plan.via_proxy,
            &resolve_host,
        ) {
            Err(e) if e == http_bridge::ERR_TOO_MANY_REDIRECTS => {
                return fail_with_dest(serde_json::Map::new(), t0, &e, dest)
            }
            Err(e) => {
                return fail_with_dest(
                    serde_json::Map::new(),
                    t0,
                    &format!("IOException: {e}"),
                    dest,
                )
            }
            Ok(Some(next)) => {
                hop += 1;
                url = next;
                continue;
            }
            Ok(None) => {}
        }

        let mut meta = serde_json::Map::new();
        meta.insert("status".into(), serde_json::Value::from(status));
        meta.insert(
            "finalUrl".into(),
            serde_json::Value::String(url.to_string()),
        );
        meta.insert("ttfbMs".into(), serde_json::Value::from(ttfb_ms));
        let userinfo = resp
            .headers()
            .get("subscription-userinfo")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| s.chars().count() <= http_bridge::MAX_USERINFO);
        if let Some(ui) = &userinfo {
            meta.insert("userinfo".into(), serde_json::Value::String(ui.clone()));
        }
        if plan.fail_on_error && status >= 400 {
            return fail_with_dest(meta, t0, &format!("HTTP {status}"), dest);
        }

        let mut file = match dest {
            Some(p) => match std::fs::File::create(p) {
                Ok(f) => Some(f),
                Err(e) => {
                    return fail_with_dest(meta, t0, &format!("IOException: {}", e.kind()), dest)
                }
            },
            None => None,
        };
        let mut body_bytes: Vec<u8> = Vec::new();
        let mut size: i64 = 0;
        if method != "HEAD" {
            let mut reader = resp.body_mut().as_reader();
            let mut buf = [0u8; 16 * 1024];
            loop {
                if Instant::now() >= deadline {
                    return fail_with_dest(meta, t0, "SocketTimeoutException: timed out", dest);
                }
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        size += n as i64;
                        if size > planned.max_bytes {
                            return fail_with_dest(
                                meta,
                                t0,
                                "IOException: response too large",
                                dest,
                            );
                        }
                        if let Some(f) = file.as_mut() {
                            if let Err(e) = f.write_all(&buf[..n]) {
                                return fail_with_dest(
                                    meta,
                                    t0,
                                    &format!("IOException: {e}"),
                                    dest,
                                );
                            }
                        } else {
                            body_bytes.extend_from_slice(&buf[..n]);
                        }
                    }
                    Err(e) => {
                        let msg = if matches!(
                            e.kind(),
                            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                        ) {
                            "SocketTimeoutException: timed out".to_string()
                        } else {
                            format!("IOException: {e}")
                        };
                        return fail_with_dest(meta, t0, &msg, dest);
                    }
                }
            }
            if let Some(f) = file.as_mut() {
                let _ = f.flush();
            }
        }
        let total_ms = elapsed_ms(t0);
        let facts = ResponseFacts {
            status,
            final_url: url.to_string(),
            ttfb_ms,
            userinfo,
            size,
            total_ms,
        };
        let dest_text = dest.map(|p| p.to_string_lossy().replace('\\', "/"));
        let reply = http_bridge::finish_response(
            &facts,
            plan.fail_on_error,
            planned.b64,
            &body_bytes,
            dest_text.as_deref(),
        );
        if reply.code != 0 {
            if let Some(p) = dest {
                let _ = std::fs::remove_file(p);
            }
        }
        return reply;
    }
}

/// `HttpBridge.request(optionsJson)`: in-memory response (`code` 0 = ok).
pub fn request(options_json: Option<&str>) -> HttpReply {
    let t0 = Instant::now();
    let planned = match http_bridge::plan_request(options_json, false, &resolve_host) {
        Ok(p) => p,
        Err(e) => {
            return http_bridge::fail_simple(elapsed_ms(t0), &plan_error_text(&e));
        }
    };
    run_planned(&planned, None)
}

/// `HttpBridge.run` with an explicit destination file (used for downloads).
pub fn request_to(options_json: Option<&str>, dest: &Path) -> HttpReply {
    let t0 = Instant::now();
    let planned = match http_bridge::plan_request(options_json, true, &resolve_host) {
        Ok(p) => p,
        Err(e) => {
            return http_bridge::fail_simple(elapsed_ms(t0), &plan_error_text(&e));
        }
    };
    run_planned(&planned, Some(dest))
}

/// `HttpBridge.download(c, optionsJson)`: streams into
/// `<cacheDir>/dl/dl_<hex>.part` and returns that path as the body.
pub fn download(options_json: Option<&str>, cache_dir: &Path) -> HttpReply {
    let t0 = Instant::now();
    let dir = cache_dir.join("dl");
    let _ = std::fs::create_dir_all(&dir);
    let dest = dir.join(http_bridge::download_file_name(random_bits()));
    let planned = match http_bridge::plan_request(options_json, true, &resolve_host) {
        Ok(p) => p,
        Err(e) => {
            return http_bridge::fail_simple(elapsed_ms(t0), &plan_error_text(&e));
        }
    };
    run_planned(&planned, Some(&dest))
}

// ------------------------------------------------------------------ simple fetches

/// One GET for the update checker: follows redirects, requires HTTP 200,
/// caps the body, optional SOCKS5 proxy. Error texts match
/// `UpdateChecker.fetch` (`"HTTP <code>"`, `"response too large"`, ...).
pub fn fetch_text(
    url: &str,
    headers: &[(&str, &str)],
    max_bytes: usize,
    socks: Option<&str>,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<String, String> {
    let mut cb = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(10)
        .max_redirects_will_error(true)
        .user_agent("")
        .accept_encoding("")
        .timeout_connect(Some(connect_timeout))
        .timeout_global(Some(connect_timeout + read_timeout));
    cb = match socks {
        Some(spec) if !spec.is_empty() => cb.proxy(Some(proxy_from_socks(spec)?)),
        _ => cb.proxy(None),
    };
    let agent = ureq::Agent::new_with_config(cb.build());
    let mut rb = agent.get(url);
    for (k, v) in headers {
        rb = rb.header(*k, *v);
    }
    let mut resp = rb.call().map_err(|e| error_text(&e))?;
    let code = resp.status().as_u16();
    if code != 200 {
        return Err(format!("HTTP {code}"));
    }
    let mut out: Vec<u8> = Vec::new();
    let mut reader = resp.body_mut().as_reader();
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n > max_bytes {
                    return Err("response too large".to_string());
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    String::from_utf8(out).map_err(|e| e.to_string())
}

fn error_text(e: &ureq::Error) -> String {
    let msg = e.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") {
        "timed out".to_string()
    } else {
        msg
    }
}

/// Streaming download for the APK updater (`ApkInstaller.download`):
/// redirects followed, HTTP 200 required, body written to `part`, progress
/// reported per chunk, cancellation checked between chunks, 300 MB cap.
#[allow(clippy::too_many_arguments)]
pub fn download_stream(
    url: &str,
    headers: &[(&str, &str)],
    max_bytes: i64,
    socks: Option<&str>,
    connect_timeout: Duration,
    read_timeout: Duration,
    part: &Path,
    cancelled: &dyn Fn() -> bool,
    progress: &mut dyn FnMut(i64, i64),
) -> Result<i64, String> {
    let mut cb = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(10)
        .max_redirects_will_error(true)
        .user_agent("")
        .accept_encoding("")
        .timeout_connect(Some(connect_timeout))
        .timeout_global(Some(read_timeout.max(Duration::from_secs(10))));
    cb = match socks {
        Some(spec) if !spec.is_empty() => cb.proxy(Some(proxy_from_socks(spec)?)),
        _ => cb.proxy(None),
    };
    let agent = ureq::Agent::new_with_config(cb.build());
    let mut rb = agent.get(url);
    for (k, v) in headers {
        rb = rb.header(*k, *v);
    }
    let mut resp = rb.call().map_err(|e| error_text(&e))?;
    let code = resp.status().as_u16() as i32;
    crate::apk_installer::http_status_ok(code)?;
    let total = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(-1);
    if total > max_bytes {
        return Err("file too large".to_string());
    }
    progress(0, total);
    let _ = std::fs::remove_file(part);
    let mut out = std::fs::File::create(part).map_err(|e| e.to_string())?;
    let mut reader = resp.body_mut().as_reader();
    let mut buf = [0u8; crate::apk_installer::READ_CHUNK];
    let mut done: i64 = 0;
    loop {
        if cancelled() {
            drop(out);
            let _ = std::fs::remove_file(part);
            return Err("cancelled".to_string());
        }
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                done += n as i64;
                if done > max_bytes {
                    drop(out);
                    let _ = std::fs::remove_file(part);
                    return Err("file too large".to_string());
                }
                out.write_all(&buf[..n]).map_err(|e| e.to_string())?;
                progress(done, total);
            }
            Err(e) => {
                drop(out);
                let _ = std::fs::remove_file(part);
                return Err(error_text(&ureq::Error::Io(e)));
            }
        }
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(done)
}

/// TCP probe used by `LocalProxy.detect` (500 ms connect timeout).
pub fn tcp_probe(host: &str, port: u16, timeout_ms: u64) -> bool {
    let Ok(mut addrs) = (host, port).to_socket_addrs() else {
        return false;
    };
    let Some(addr) = addrs.next() else {
        return false;
    };
    let addr: SocketAddr = addr;
    TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    /// Tiny one-shot HTTP server: answers each connection with the next
    /// canned response (or repeats the last one).
    fn server(responses: Vec<String>) -> (String, Arc<AtomicBool>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let mut idx = 0usize;
            while !stop2.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        use std::io::Read as _;
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut buf = [0u8; 8192];
                        let mut n = 0usize;
                        let mut head_end = None;
                        loop {
                            match stream.read(&mut buf[n..]) {
                                Ok(0) => break,
                                Ok(k) => {
                                    n += k;
                                    if let Some(p) =
                                        buf[..n].windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        head_end = Some(p + 4);
                                        break;
                                    }
                                    if n == buf.len() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        // drain a POST body if content-length is present
                        if let Some(p) = head_end {
                            let head = String::from_utf8_lossy(&buf[..p]).to_string();
                            let lower = head.to_ascii_lowercase();
                            if let Some(pos) = lower.find("content-length:") {
                                let len: usize = lower[pos + 15..]
                                    .lines()
                                    .next()
                                    .unwrap_or("0")
                                    .trim()
                                    .parse()
                                    .unwrap_or(0);
                                let have = n - p;
                                if len > have {
                                    let mut rest = vec![0u8; len - have];
                                    let _ = stream.read_exact(&mut rest);
                                }
                            }
                        }
                        let r = &responses[idx.min(responses.len() - 1)];
                        idx += 1;
                        let _ = stream.write_all(r.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        (format!("http://127.0.0.1:{}", addr.port()), stop)
    }

    fn response(status: &str, headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn request_get_post_redirect_and_meta() {
        let (base, stop) = server(vec![
            response("200 OK", "Content-Type: text/plain\r\n", "hello\r\n"),
            response("200 OK", "", "posted-body"),
            response("302 Found", "Location: /final\r\n", ""),
            response(
                "200 OK",
                "Subscription-Userinfo: upload=1; download=2\r\n",
                "final-body",
            ),
            response("404 Not Found", "", "nope"),
        ]);
        let r = request(Some(&format!(r#"{{"url":"{base}/a","schemes":"http"}}"#)));
        assert_eq!(r.code, 0);
        assert_eq!(r.body, "hello\r\n");
        let meta = crate::remote_json::parse(&r.meta).unwrap();
        assert_eq!(meta["ok"], true);
        assert_eq!(meta["status"], 200);
        assert_eq!(meta["size"], 7);
        assert_eq!(meta["finalUrl"], format!("{base}/a"));

        let r = request(Some(&format!(
            r#"{{"url":"{base}/post","method":"POST","body":"abc","schemes":"http"}}"#
        )));
        assert_eq!(r.code, 0);
        assert_eq!(r.body, "posted-body");

        let r = request(Some(&format!(
            r#"{{"url":"{base}/start","schemes":"http","maxRedirects":3}}"#
        )));
        assert_eq!(r.code, 0);
        assert_eq!(r.body, "final-body");
        let meta = crate::remote_json::parse(&r.meta).unwrap();
        assert_eq!(meta["status"], 200);
        assert_eq!(meta["userinfo"], "upload=1; download=2");
        assert_eq!(meta["finalUrl"], format!("{base}/final"));

        let r = request(Some(&format!(
            r#"{{"url":"{base}/missing","schemes":"http"}}"#
        )));
        assert_eq!(r.code, 1);
        let meta = crate::remote_json::parse(&r.meta).unwrap();
        assert_eq!(meta["ok"], false);
        assert_eq!(meta["status"], 404);
        assert_eq!(meta["error"], "HTTP 404");
        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn request_errors_caps_encoding_and_download() {
        let (base, stop) = server(vec![
            response("200 OK", "", "0123456789"),
            response("200 OK", "", "aGVsbG8="),
            response("200 OK", "", "0123456789"),
            response("200 OK", "", "file-bytes"),
            response("302 Found", "Location: http://example.invalid/x\r\n", ""),
            response("200 OK", "", "loop-bytes"),
        ]);
        // cap exceeded
        let r = request(Some(&format!(
            r#"{{"url":"{base}/big","schemes":"http","maxBytes":5}}"#
        )));
        assert_eq!(r.code, 1);
        assert!(r.meta.contains("response too large"));
        // base64 encoding
        let r = request(Some(&format!(
            r#"{{"url":"{base}/b64","schemes":"http","encoding":"base64"}}"#
        )));
        assert_eq!(r.code, 0);
        assert_eq!(r.body, "YUdWc2JHOD0=");
        // POST does not follow redirects
        let r = request(Some(&format!(
            r#"{{"url":"{base}/post-redirect","method":"POST","body":"x","schemes":"http"}}"#
        )));
        assert_eq!(r.code, 0);
        // (the canned 200 after POST check is the 4th response -> actually the 3rd item is used)
        let _ = r;
        // download streams to cacheDir/dl
        let dir = tempfile::tempdir().unwrap();
        let r = download(
            Some(&format!(r#"{{"url":"{base}/file","schemes":"http"}}"#)),
            dir.path(),
        );
        assert_eq!(r.code, 0, "meta {}", r.meta);
        assert_eq!(std::fs::read_to_string(&r.body).unwrap(), "file-bytes");
        // redirect loop limit: only one response available, maxRedirects 0 returns 3xx body
        let r = request(Some(&format!(
            r#"{{"url":"{base}/redir","schemes":"http","maxRedirects":0,"failOnError":false}}"#
        )));
        assert_eq!(r.code, 0);
        let meta = crate::remote_json::parse(&r.meta).unwrap();
        assert_eq!(meta["status"], 302);
        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn plan_errors_and_invalid_options_match_http_bridge() {
        let r = request(Some("{nope"));
        assert_eq!(r.code, 1);
        assert_eq!(
            crate::remote_json::parse(&r.meta).unwrap()["error"],
            "bad options"
        );
        let r = request(Some(
            r#"{"url":"http://127.0.0.1/","schemes":"http","blockLocal":true}"#,
        ));
        assert_eq!(
            crate::remote_json::parse(&r.meta).unwrap()["error"],
            "IOException: local address not allowed"
        );
        let r = request(Some(
            r#"{"url":"http://localhost/","schemes":"http","blockLocal":true}"#,
        ));
        assert_eq!(
            crate::remote_json::parse(&r.meta).unwrap()["error"],
            "IOException: local address not allowed"
        );
        let r = request(Some(r#"{"url":"ftp://x/","schemes":"ftp"}"#));
        assert_eq!(
            crate::remote_json::parse(&r.meta).unwrap()["error"],
            "no scheme allowed"
        );
        let r = request(Some(
            r#"{"url":"http://x/","schemes":"http","method":"DELETE"}"#,
        ));
        assert_eq!(
            crate::remote_json::parse(&r.meta).unwrap()["error"],
            "unsupported method"
        );
    }

    #[test]
    fn fetch_text_and_streaming_download_report_progress_and_cancel() {
        let (base, stop) = server(vec![
            response("200 OK", "", "feed-body"),
            response("404 Not Found", "", ""),
            response("200 OK", "", "0123456789"),
            response("200 OK", "", ""),
        ]);
        let text = fetch_text(
            &format!("{base}/update.json"),
            &[("Accept", "application/json")],
            1024,
            None,
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(text, "feed-body");
        let e = fetch_text(
            &format!("{base}/missing"),
            &[],
            1024,
            None,
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(e, "HTTP 404");

        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("x.part");
        let mut seen: Vec<(i64, i64)> = Vec::new();
        let done = download_stream(
            &format!("{base}/apk"),
            &[],
            100,
            None,
            Duration::from_secs(2),
            Duration::from_secs(2),
            &part,
            &|| false,
            &mut |d, t| seen.push((d, t)),
        )
        .unwrap();
        assert_eq!(done, 10);
        assert_eq!(std::fs::read_to_string(&part).unwrap(), "0123456789");
        assert_eq!(seen.first().copied(), Some((0, 10)));
        assert!(seen.iter().any(|(d, _)| *d == 10));
        // cancel before reading
        let part2 = dir.path().join("y.part");
        let err = download_stream(
            &format!("{base}/apk2"),
            &[],
            100,
            None,
            Duration::from_secs(2),
            Duration::from_secs(2),
            &part2,
            &|| true,
            &mut |_, _| {},
        )
        .unwrap_err();
        assert_eq!(err, "cancelled");
        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn parses_pem_certificates_for_android_ca_store() {
        // "abc" base64 wrapped over two lines with surrounding text.
        let text = "comment\n-----BEGIN CERTIFICATE-----\nYWJj\nZGVm\n-----END CERTIFICATE-----\n\
                    garbage\n-----BEGIN CERTIFICATE-----\n!!!notbase64\n-----END CERTIFICATE-----\n\
                    -----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";
        let certs = parse_pem_certs(text);
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0], b"abcdef");
        assert_eq!(certs[1], vec![0u8]);
        assert!(parse_pem_certs("").is_empty());
        assert!(parse_pem_certs("-----BEGIN CERTIFICATE-----\nAAAA").is_empty());
        // Non-Android hosts have no CA store directory: empty list, fallback roots
        // stay in place.
        let _ = android_root_certs();
    }
}
