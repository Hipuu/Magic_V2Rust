//! Integration tests for the `curl` applet against loopback HTTP, HTTPS,
//! DoH and fake SOCKS5 servers. No external network is used.

use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use base64::Engine as _;
use mv2r_helper::applets::{dispatch, Output};
use mv2r_helper::paths::{TUN_ADDR, TUN_PORT};
use mv2r_helper::service::subupdate::{sub_curl_argv, SUB_UA};

// ----------------------------------------------------------------- helpers

fn run_curl(args: &[&str]) -> (i32, Output) {
    let mut argv = vec!["xhuskydg_helper".to_string(), "curl".to_string()];
    argv.extend(args.iter().map(|s| s.to_string()));
    let mut out = Output::new();
    let rc = dispatch(&argv, &mut out);
    (rc, out)
}

fn run_argv(argv: &[String]) -> (i32, Output) {
    let mut out = Output::new();
    let rc = dispatch(argv, &mut out);
    (rc, out)
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_path(tag: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("mv2r_curl_{}_{}_{}", std::process::id(), tag, n))
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

// ------------------------------------------------------------ HTTP server

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RecordedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Clone, Debug)]
struct TestResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    body_delay: Option<Duration>,
}

impl TestResponse {
    fn text(status: u16, body: &str) -> Self {
        Self::bytes(status, body.as_bytes().to_vec())
    }

    fn bytes(status: u16, body: Vec<u8>) -> Self {
        let reason = match status {
            200 => "OK",
            301 => "Moved Permanently",
            302 => "Found",
            303 => "See Other",
            307 => "Temporary Redirect",
            404 => "Not Found",
            500 => "Internal Server Error",
            _ => "Status",
        };
        Self {
            status,
            reason,
            headers: Vec::new(),
            body,
            body_delay: None,
        }
    }

    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    fn body_delay(mut self, ms: u64) -> Self {
        self.body_delay = Some(Duration::from_millis(ms));
        self
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn read_http_request(stream: &mut TcpStream) -> Option<RecordedRequest> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if find_bytes(&buf, b"\r\n\r\n").is_some() {
                    break;
                }
                if buf.len() > 1 << 20 {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
    let header_end = find_bytes(&buf, b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&buf[..header_end - 4]).into_owned();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    let content_length = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    body.truncate(content_length);
    Some(RecordedRequest {
        method,
        target,
        headers,
        body,
    })
}

fn serve_http_conn(
    mut stream: TcpStream,
    handler: &(dyn Fn(&RecordedRequest) -> TestResponse + Send + Sync),
    recorder: &Mutex<Vec<RecordedRequest>>,
) {
    let Some(req) = read_http_request(&mut stream) else {
        return;
    };
    recorder.lock().unwrap().push(req.clone());
    let resp = handler(&req);
    let is_head = req.method == "HEAD";
    let mut out = format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason).into_bytes();
    let mut has_cl = false;
    let mut has_conn = false;
    for (name, value) in &resp.headers {
        if name.eq_ignore_ascii_case("content-length") {
            has_cl = true;
        }
        if name.eq_ignore_ascii_case("connection") {
            has_conn = true;
        }
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if !has_cl {
        out.extend_from_slice(format!("Content-Length: {}\r\n", resp.body.len()).as_bytes());
    }
    if !has_conn {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    let _ = stream.write_all(&out);
    let _ = stream.flush();
    if !is_head {
        if let Some(delay) = resp.body_delay {
            thread::sleep(delay);
        }
        let _ = stream.write_all(&resp.body);
        let _ = stream.flush();
    }
    let _ = stream.shutdown(Shutdown::Both);
}

struct HttpServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl HttpServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&RecordedRequest) -> TestResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(handler);
        let st = stop.clone();
        let reqs = requests.clone();
        let handle = thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                        let h = handler.clone();
                        let r = reqs.clone();
                        thread::spawn(move || serve_http_conn(stream, &*h, &r));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
            requests,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

const GZIP_BODY: &[u8] = &[
    31, 139, 8, 0, 0, 0, 0, 0, 2, 10, 203, 72, 205, 201, 201, 87, 72, 206, 207, 45, 40, 74, 45, 46,
    78, 77, 81, 40, 207, 47, 202, 73, 225, 2, 0, 192, 1, 85, 147, 23, 0, 0, 0,
];

fn default_handler(req: &RecordedRequest) -> TestResponse {
    let path = req.target.split('?').next().unwrap_or("");
    match path {
        "/hello" => TestResponse::text(200, "hello").header("Content-Type", "text/plain"),
        "/final" => TestResponse::text(200, "landed"),
        "/echo" => {
            let body = format!(
                "method={}\nua={}\nx-test={}\nauth={}\naccept-encoding={}\nbody={}\n",
                req.method,
                req.header("user-agent").unwrap_or(""),
                req.header("x-test").unwrap_or(""),
                req.header("authorization").unwrap_or(""),
                req.header("accept-encoding").unwrap_or(""),
                String::from_utf8_lossy(&req.body)
            );
            TestResponse::text(200, &body)
        }
        "/redirect" => TestResponse::text(302, "").header("Location", "/final"),
        "/r1" => TestResponse::text(302, "").header("Location", "/r2"),
        "/r2" => TestResponse::text(302, "").header("Location", "/r3"),
        "/r3" => TestResponse::text(302, "").header("Location", "/r4"),
        "/r4" => TestResponse::text(302, "").header("Location", "/final"),
        "/loop" => TestResponse::text(302, "").header("Location", "/loop"),
        "/notfound" => TestResponse::text(404, "missing"),
        "/server-error" => TestResponse::text(500, "boom"),
        "/slow" => {
            thread::sleep(Duration::from_millis(900));
            TestResponse::text(200, "late")
        }
        "/slow-body" => TestResponse::text(200, "hello").body_delay(900),
        "/big" => TestResponse::text(200, &"x".repeat(1000)),
        "/gzip" => TestResponse::bytes(200, GZIP_BODY.to_vec())
            .header("Content-Encoding", "gzip")
            .header("Content-Type", "text/plain"),
        "/head" => TestResponse::text(200, "hello").header("X-Head-Test", "yes"),
        "/post" => TestResponse::text(
            200,
            &format!("{}:{}", req.method, String::from_utf8_lossy(&req.body)),
        ),
        "/auth" => TestResponse::text(200, req.header("authorization").unwrap_or("none")),
        _ => TestResponse::text(404, "no route"),
    }
}

// ------------------------------------------------------------ fake SOCKS5

#[derive(Clone, Debug)]
struct SocksTarget {
    atyp: u8,
    host: String,
    port: u16,
}

struct FakeSocks {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    targets: Arc<Mutex<Vec<SocksTarget>>>,
}

impl FakeSocks {
    fn start<F>(bind: &str, override_addr: Option<SocketAddr>, resolve: F) -> Self
    where
        F: Fn(&str, u16) -> Option<SocketAddr> + Send + Sync + 'static,
    {
        let listener = TcpListener::bind(bind).unwrap_or_else(|e| panic!("bind {bind}: {e}"));
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let targets = Arc::new(Mutex::new(Vec::new()));
        let st = stop.clone();
        let tg = targets.clone();
        let resolve = Arc::new(resolve);
        let handle = thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                        let tg = tg.clone();
                        let resolve = resolve.clone();
                        thread::spawn(move || {
                            let _ = serve_socks_conn(stream, override_addr, &*resolve, &tg);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
            targets,
        }
    }

    fn targets(&self) -> Vec<SocksTarget> {
        self.targets.lock().unwrap().clone()
    }
}

impl Drop for FakeSocks {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn serve_socks_conn(
    mut client: TcpStream,
    override_addr: Option<SocketAddr>,
    resolve: &(dyn Fn(&str, u16) -> Option<SocketAddr> + Send + Sync),
    targets: &Mutex<Vec<SocksTarget>>,
) -> std::io::Result<()> {
    let mut greeting = [0u8; 2];
    client.read_exact(&mut greeting)?;
    if greeting[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    client.read_exact(&mut methods)?;
    // No-auth chosen (0x00). Clients that offer only no-auth succeed.
    client.write_all(&[5, 0])?;
    let mut req = [0u8; 4];
    client.read_exact(&mut req)?;
    if req[0] != 5 || req[1] != 1 {
        return Ok(());
    }
    let atyp = req[3];
    let host = match atyp {
        1 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip)?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len)?;
            let mut name = vec![0u8; len[0] as usize];
            client.read_exact(&mut name)?;
            String::from_utf8_lossy(&name).into_owned()
        }
        4 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip)?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        _ => return Ok(()),
    };
    let mut port_bytes = [0u8; 2];
    client.read_exact(&mut port_bytes)?;
    let port = u16::from_be_bytes(port_bytes);
    targets.lock().unwrap().push(SocksTarget {
        atyp,
        host: host.clone(),
        port,
    });
    let target = match override_addr {
        Some(addr) => Some(addr),
        None if atyp == 1 || atyp == 4 => host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, port)),
        None => resolve(&host, port),
    };
    let Some(target) = target else {
        client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0])?;
        return Ok(());
    };
    let server = match TcpStream::connect(target) {
        Ok(s) => s,
        Err(_) => {
            client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])?;
            return Ok(());
        }
    };
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = server.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = server.set_write_timeout(Some(Duration::from_secs(10)));
    client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])?;
    let mut c_read = client.try_clone()?;
    let mut s_write = server.try_clone()?;
    let upstream = thread::spawn(move || {
        let _ = std::io::copy(&mut c_read, &mut s_write);
        let _ = s_write.shutdown(Shutdown::Write);
    });
    let mut s_read = server.try_clone()?;
    let mut c_write = client.try_clone()?;
    let _ = std::io::copy(&mut s_read, &mut c_write);
    let _ = c_write.shutdown(Shutdown::Write);
    drop(upstream);
    Ok(())
}

// ------------------------------------------------------------- TLS server

fn pem_first_der(pem: &[u8], begin: &str, end: &str) -> Vec<u8> {
    let text = String::from_utf8_lossy(pem);
    let start = text.find(begin).unwrap() + begin.len();
    let rest = &text[start..];
    let stop = rest.find(end).unwrap();
    let b64: String = rest[..stop]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .unwrap()
}

fn tls_server_config(
    cert_pem: &[u8],
    key_pem: &[u8],
    tls12_only: bool,
) -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let cert_der = pem_first_der(
        cert_pem,
        "-----BEGIN CERTIFICATE-----",
        "-----END CERTIFICATE-----",
    );
    let key_der = pem_first_der(
        key_pem,
        "-----BEGIN PRIVATE KEY-----",
        "-----END PRIVATE KEY-----",
    );
    let provider = Arc::new(rustls_rustcrypto::provider());
    let versions: &[&'static rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
        )
        .unwrap();
    Arc::new(config)
}

struct TlsServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TlsServer {
    fn start(cert_pem: &[u8], key_pem: &[u8], tls12_only: bool) -> Self {
        let config = tls_server_config(cert_pem, key_pem, tls12_only);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let st = stop.clone();
        let handle = thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                        let cfg = config.clone();
                        thread::spawn(move || {
                            let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                                return;
                            };
                            let mut tls = rustls::StreamOwned::new(conn, stream);
                            let mut buf = [0u8; 4096];
                            let mut total = Vec::new();
                            loop {
                                match tls.read(&mut buf) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        total.extend_from_slice(&buf[..n]);
                                        if find_bytes(&total, b"\r\n\r\n").is_some() {
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            if !total.is_empty() {
                                let _ = tls.write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecure",
                                );
                                let _ = tls.flush();
                                tls.conn.send_close_notify();
                                let _ = tls.flush();
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for TlsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ------------------------------------------------------------------ tests

#[test]
fn basic_get_output_file_and_headers() {
    let server = HttpServer::start(default_handler);

    let (rc, out) = run_curl(&["-s", &server.url("/hello")]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "hello");
    assert!(out.stderr.is_empty());

    // Default UA starts with curl/.
    let last = server.requests().pop().unwrap();
    assert!(last.header("user-agent").unwrap().starts_with("curl/"));

    // -A, -H and attached short option values.
    let (rc, out) = run_curl(&[
        "-sS",
        "-Acustom-agent",
        "-H",
        "X-Test: abc",
        &server.url("/echo"),
    ]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    let body = out.stdout_lossy();
    assert!(body.contains("ua=custom-agent\n"), "{body}");
    assert!(body.contains("x-test=abc\n"), "{body}");

    // Removing the default User-Agent.
    let (rc, out) = run_curl(&["-s", "-H", "User-Agent:", &server.url("/echo")]);
    assert_eq!(rc, 0);
    assert!(out.stdout_lossy().contains("ua=\n"));

    // -o file: nothing on stdout, body in the file.
    let file = temp_path("out.bin");
    let (rc, out) = run_curl(&["-s", "-o", file.to_str().unwrap(), &server.url("/hello")]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert!(out.stdout.is_empty());
    assert_eq!(std::fs::read(&file).unwrap(), b"hello");
    let _ = std::fs::remove_file(&file);

    // -o - is stdout.
    let (rc, out) = run_curl(&["-s", "-o", "-", &server.url("/hello")]);
    assert_eq!(rc, 0);
    assert_eq!(out.stdout_lossy(), "hello");

    // Multiple URLs run sequentially.
    let (rc, out) = run_curl(&["-s", &server.url("/hello"), &server.url("/final")]);
    assert_eq!(rc, 0);
    assert_eq!(out.stdout_lossy(), "hellolanded");
}

#[test]
fn redirects_and_max_redirs() {
    let server = HttpServer::start(default_handler);

    // Without -L a redirect is returned as-is.
    let (rc, out) = run_curl(&["-s", &server.url("/redirect")]);
    assert_eq!(rc, 0);
    assert!(out.stdout.is_empty());
    assert_eq!(server.requests().len(), 1);

    let (rc, out) = run_curl(&["-sL", &server.url("/redirect")]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "landed");

    // Four redirects: limit 2 and limit 0 fail with curl exit 47.
    for limit in ["2", "0"] {
        let (rc, out) = run_curl(&["-sL", "--max-redirs", limit, &server.url("/r1")]);
        assert_eq!(rc, 47, "limit {limit}: {}", out.stderr_lossy());
        assert!(out.stdout.is_empty());
    }
    let (rc, out) = run_curl(&[
        "-sL",
        "--max-redirs",
        "4",
        "--proto-redir",
        "=http,https",
        &server.url("/r1"),
    ]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "landed");

    // --max-redirs 0 with -L and no redirect is still fine.
    let (rc, out) = run_curl(&["-sL", "--max-redirs", "0", &server.url("/hello")]);
    assert_eq!(rc, 0);
    assert_eq!(out.stdout_lossy(), "hello");
}

#[test]
fn fail_and_http_errors() {
    let server = HttpServer::start(default_handler);

    // Without -f a 404 is a successful transfer with body.
    let (rc, out) = run_curl(&["-s", &server.url("/notfound")]);
    assert_eq!(rc, 0);
    assert_eq!(out.stdout_lossy(), "missing");

    let file = temp_path("fail404.bin");
    let (rc, out) = run_curl(&[
        "-s",
        "-f",
        "-o",
        file.to_str().unwrap(),
        &server.url("/notfound"),
    ]);
    assert_eq!(rc, 22);
    assert!(out.stdout.is_empty());
    assert!(out.stderr.is_empty(), "-s hides errors");
    assert!(!file.exists(), "-f must not create an output file");
    assert_eq!(std::fs::read(&file).unwrap_or_default(), b"", "sanity");

    let (rc, out) = run_curl(&["-sS", "-f", &server.url("/server-error")]);
    assert_eq!(rc, 22);
    assert!(out.stdout.is_empty());
    let err = out.stderr_lossy();
    assert!(err.contains("curl: (22)"), "{err}");
    assert!(err.contains("500"), "{err}");

    // --fail-with-body keeps the body but still exits 22.
    let (rc, out) = run_curl(&["-s", "--fail-with-body", &server.url("/notfound")]);
    assert_eq!(rc, 22);
    assert_eq!(out.stdout_lossy(), "missing");
}

#[test]
fn timeouts_headers_and_body() {
    let server = HttpServer::start(default_handler);

    let start = Instant::now();
    let (rc, out) = run_curl(&["-s", "-m", "0.2", &server.url("/slow")]);
    assert_eq!(rc, 28, "{}", out.stderr_lossy());
    assert!(out.stdout.is_empty());
    assert!(out.stderr.is_empty());
    assert!(start.elapsed() < Duration::from_secs(2));

    let (rc, out) = run_curl(&["-sS", "--max-time", "0.2", &server.url("/slow")]);
    assert_eq!(rc, 28);
    assert!(
        out.stderr_lossy().contains("curl: (28)"),
        "{}",
        out.stderr_lossy()
    );

    // Attached short value -m0.2.
    let (rc, _out) = run_curl(&["-s", "-m0.2", &server.url("/slow")]);
    assert_eq!(rc, 28);

    // Timeout while reading the body (headers already arrived).
    let (rc, out) = run_curl(&["-sS", "-m", "0.25", &server.url("/slow-body")]);
    assert_eq!(rc, 28, "{}", out.stderr_lossy());
    assert!(out.stderr_lossy().contains("curl: (28)"));

    // Write-out is printed even on timeout.
    let (rc, out) = run_curl(&[
        "-s",
        "-m",
        "0.2",
        "-w",
        "code=%{http_code} size=%{size_download} exit=%{exitcode}\\n",
        &server.url("/slow"),
    ]);
    assert_eq!(rc, 28);
    assert_eq!(out.stdout_lossy(), "code=000 size=0 exit=28\n");

    // --connect-timeout also bounds the TLS handshake (the plain TCP server
    // accepts and never speaks TLS, so only the connect/handshake budget ends it).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let _hold = thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            thread::sleep(Duration::from_millis(900));
            drop(stream);
        }
    });
    let start = Instant::now();
    let (rc, out) = run_curl(&[
        "-sS",
        "-k",
        "--connect-timeout",
        "0.2",
        &format!("https://{addr}/"),
    ]);
    assert_eq!(rc, 28, "{}", out.stderr_lossy());
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn max_filesize() {
    let server = HttpServer::start(default_handler);
    let file = temp_path("big.bin");
    let (rc, out) = run_curl(&[
        "-sS",
        "-o",
        file.to_str().unwrap(),
        "--max-filesize",
        "100",
        &server.url("/big"),
    ]);
    assert_eq!(rc, 63, "{}", out.stderr_lossy());
    assert!(out.stderr_lossy().contains("curl: (63)"));
    assert!(
        !file.exists(),
        "content-length precheck aborts before writing"
    );

    let (rc, out) = run_curl(&[
        "-s",
        "-o",
        file.to_str().unwrap(),
        "--max-filesize",
        "2000",
        &server.url("/big"),
    ]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(std::fs::read(&file).unwrap().len(), 1000);
    let _ = std::fs::remove_file(&file);
}

#[test]
fn write_out_variables() {
    let server = HttpServer::start(default_handler);
    let file = temp_path("w.bin");
    let (rc, out) = run_curl(&[
        "-s",
        "-o",
        file.to_str().unwrap(),
        "-w",
        "code=%{http_code} size=%{size_download} type=%{content_type} time=%{time_total} url=%{url_effective} redirects=%{num_redirects}\\n",
        &server.url("/hello"),
    ]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(std::fs::read(&file).unwrap(), b"hello");
    let text = out.stdout_lossy();
    assert!(
        text.starts_with("code=200 size=5 type=text/plain time="),
        "{text}"
    );
    assert!(
        text.ends_with(&format!(" url={} redirects=0\n", server.url("/hello"))),
        "{text}"
    );
    let _ = std::fs::remove_file(&file);

    // After a redirect the effective URL and count follow the final response.
    // With both body and -w on stdout the body comes first.
    let (rc, out) = run_curl(&[
        "-sL",
        "-w",
        "%{http_code} %{size_download} %{num_redirects} %{url_effective}%%\\n",
        &server.url("/redirect"),
    ]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(
        out.stdout_lossy(),
        format!("landed200 6 1 {}%\n", server.url("/final"))
    );

    // 404 without -f reports its real code and size; -w is appended after
    // the body when both go to stdout.
    let (rc, out) = run_curl(&[
        "-s",
        "-w",
        "%{http_code} %{size_download}\\n",
        &server.url("/notfound"),
    ]);
    assert_eq!(rc, 0);
    assert_eq!(out.stdout_lossy(), "missing404 7\n");
}

#[test]
fn head_request_dumps_headers() {
    let server = HttpServer::start(default_handler);
    let (rc, out) = run_curl(&["-s", "-I", &server.url("/head")]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    let text = out.stdout_lossy();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
    assert!(
        text.to_ascii_lowercase().contains("x-head-test: yes"),
        "{text}"
    );
    assert!(text.ends_with("\r\n\r\n"), "{text}");
    assert!(
        !text.contains("hello"),
        "HEAD must not print a body: {text}"
    );
    assert_eq!(server.requests().last().unwrap().method, "HEAD");

    let file = temp_path("head.txt");
    let (rc, out) = run_curl(&[
        "-s",
        "--head",
        "-o",
        file.to_str().unwrap(),
        &server.url("/head"),
    ]);
    assert_eq!(rc, 0);
    assert!(out.stdout.is_empty());
    let saved = std::fs::read_to_string(&file).unwrap();
    assert!(saved.starts_with("HTTP/1.1 200 OK\r\n"));
    let _ = std::fs::remove_file(&file);
}

#[test]
fn post_put_data_and_basic_auth() {
    let server = HttpServer::start(default_handler);

    let (rc, out) = run_curl(&["-s", "-d", "a=1&b=2", &server.url("/post")]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "POST:a=1&b=2");
    let req = server.requests().pop().unwrap();
    assert_eq!(
        req.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );

    // Multiple -d values join with '&'.
    let (rc, out) = run_curl(&["-s", "-d", "a=1", "-d", "b=2", &server.url("/post")]);
    assert_eq!(rc, 0);
    assert_eq!(out.stdout_lossy(), "POST:a=1&b=2");

    // -d @file strips CR/LF, --data-binary keeps them.
    let data_file = temp_path("data.txt");
    std::fs::write(&data_file, b"line1\r\nline2\n").unwrap();
    let arg = format!("@{}", data_file.display());
    let (rc, out) = run_curl(&["-s", "-d", &arg, &server.url("/post")]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "POST:line1line2");
    let (rc, out) = run_curl(&["-s", "--data-binary", &arg, &server.url("/post")]);
    assert_eq!(rc, 0);
    assert_eq!(out.stdout.as_slice(), b"POST:line1\r\nline2\n".as_slice());
    let _ = std::fs::remove_file(&data_file);

    // --data-urlencode and -X.
    let (rc, out) = run_curl(&["-s", "-X", "PUT", "-d", "x", &server.url("/post")]);
    assert_eq!(rc, 0);
    assert_eq!(out.stdout_lossy(), "PUT:x");
    let (rc, out) = run_curl(&["-s", "--data-urlencode", "q=a b&c", &server.url("/post")]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "POST:q=a%20b%26c");

    // Basic auth via -u and URL userinfo.
    let (rc, out) = run_curl(&["-s", "-u", "alice:secret", &server.url("/auth")]);
    assert_eq!(rc, 0);
    assert_eq!(out.stdout_lossy(), "Basic YWxpY2U6c2VjcmV0");
    let userinfo_url = format!("http://bob:pw@127.0.0.1:{}/auth", server.addr.port());
    let (rc, out) = run_curl(&["-s", &userinfo_url]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "Basic Ym9iOnB3");
    assert_eq!(server.requests().last().unwrap().target, "/auth");
}

#[test]
fn compressed_gzip() {
    let server = HttpServer::start(default_handler);

    let (rc, out) = run_curl(&["-s", "--compressed", &server.url("/gzip")]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "hello compressed world\n");
    let ae = server
        .requests()
        .pop()
        .unwrap()
        .header("accept-encoding")
        .unwrap_or("")
        .to_string();
    assert!(ae.contains("gzip"), "Accept-Encoding: {ae}");

    let (rc, out) = run_curl(&["-s", &server.url("/hello")]);
    assert_eq!(rc, 0);
    assert_eq!(out.stdout_lossy(), "hello");
    let ae = server
        .requests()
        .pop()
        .unwrap()
        .header("accept-encoding")
        .map(str::to_string);
    assert_eq!(ae, None, "no Accept-Encoding without --compressed");
}

#[test]
fn option_errors_and_unsupported_flags() {
    let server = HttpServer::start(default_handler);

    let cases: &[(&[&str], &str, &str)] = &[
        (
            &["--bogus-option"],
            "curl: option --bogus-option: is unknown",
            "curl: try 'curl --help'",
        ),
        (
            &["-Z"],
            "curl: option -Z: is unknown",
            "curl: try 'curl --help'",
        ),
        (
            &["--max-time", "abc", "http://127.0.0.1:1"],
            "curl: option --max-time: expected a proper numerical parameter",
            "try 'curl --help'",
        ),
        (
            &["--max-time"],
            "curl: option --max-time: requires parameter",
            "try 'curl --help'",
        ),
        (
            &["-o"],
            "curl: option -o: requires parameter",
            "try 'curl --help'",
        ),
        (
            &["--retry", "3"],
            "curl: option --retry: is unknown",
            "try 'curl --help'",
        ),
        (
            &["--interface", "lo"],
            "curl: option --interface: is unknown",
            "try 'curl --help'",
        ),
        (
            &["-T", "file"],
            "curl: option -T: is unknown",
            "try 'curl --help'",
        ),
        (
            &["--proto", "=ftp", "http://127.0.0.1:1"],
            "unsupported protocol \"ftp\"",
            "try 'curl --help'",
        ),
        (
            &["--proxy", "ftp://127.0.0.1:1", "http://127.0.0.1:1"],
            "unsupported proxy scheme",
            "try 'curl --help'",
        ),
    ];
    for (args, needle, needle2) in cases {
        let (rc, out) = run_curl(args);
        assert_eq!(rc, 2, "{args:?}: {}", out.stderr_lossy());
        assert!(out.stdout.is_empty(), "{args:?}");
        let err = out.stderr_lossy();
        assert!(err.contains(needle), "{args:?}: {err}");
        assert!(err.contains(needle2), "{args:?}: {err}");
    }

    // Unsupported URL scheme -> exit 1, protocol error.
    let (rc, out) = run_curl(&["-s", "-S", "ftp://127.0.0.1/"]);
    assert_eq!(rc, 1);
    assert!(
        out.stderr_lossy()
            .contains("curl: (1) Protocol \"ftp\" not supported"),
        "{}",
        out.stderr_lossy()
    );

    // Proto restriction -> exit 1.
    let (rc, out) = run_curl(&["-sS", "--proto", "=https", &server.url("/hello")]);
    assert_eq!(rc, 1);
    assert!(
        out.stderr_lossy().contains("Protocol \"http\" is disabled"),
        "{}",
        out.stderr_lossy()
    );

    // Malformed URL -> exit 3.
    for bad in ["http://", "http://exa mple.test/"] {
        let (rc, out) = run_curl(&["-sS", bad]);
        assert_eq!(rc, 3, "{bad}: {}", out.stderr_lossy());
        assert!(
            out.stderr_lossy().contains("curl: (3)"),
            "{}",
            out.stderr_lossy()
        );
    }

    // --proto =http,https is accepted and works.
    let (rc, out) = run_curl(&["-s", "--proto", "=http,https", &server.url("/hello")]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());

    // A malformed -H warns and is skipped, like curl.
    let (rc, out) = run_curl(&["-sS", "-H", "NoColonHere", &server.url("/hello")]);
    assert_eq!(rc, 0);
    assert_eq!(out.stdout_lossy(), "hello");
    assert!(
        out.stderr_lossy().contains("Warning:"),
        "{}",
        out.stderr_lossy()
    );

    // Output file in a missing directory -> exit 23.
    let missing = temp_path("missing_dir").join("out.bin");
    let (rc, out) = run_curl(&[
        "-sS",
        "-o",
        missing.to_str().unwrap(),
        &server.url("/hello"),
    ]);
    assert_eq!(rc, 23, "{}", out.stderr_lossy());
    assert!(out.stderr_lossy().contains("curl: (23)"));
}

#[test]
fn version_help_and_compat_flags() {
    let server = HttpServer::start(default_handler);
    let (rc, out) = run_curl(&["--version"]);
    assert_eq!(rc, 0);
    assert!(out.stdout_lossy().starts_with("curl "));
    assert!(out.stderr.is_empty());

    let (rc, out) = run_curl(&["--help"]);
    assert_eq!(rc, 0);
    assert!(out.stdout_lossy().contains("Usage: curl"));
    assert!(out.stdout_lossy().contains("--socks5-hostname"));

    // -q and --no-progress-meter are accepted.
    let (rc, out) = run_curl(&["-q", "--no-progress-meter", "-s", &server.url("/hello")]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "hello");

    // No URL -> exit 2.
    let (rc, out) = run_curl(&["-s"]);
    assert_eq!(rc, 2);
    assert!(out.stderr_lossy().contains("no URL specified"));
}

#[test]
fn socks5h_and_socks5_proxies() {
    let http = HttpServer::start(default_handler);
    let http_addr = http.addr;
    let proxy = FakeSocks::start("127.0.0.1:0", Some(http_addr), move |_host, _port| {
        Some(http_addr)
    });
    let proxy_addr = proxy.addr;

    // --socks5-hostname sends the host name to the proxy (remote DNS).
    let url = format!("http://sub.test:{}/hello", http_addr.port());
    let (rc, out) = run_curl(&["-s", "--socks5-hostname", &proxy_addr.to_string(), &url]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "hello");
    let targets = proxy.targets();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].atyp, 3);
    assert_eq!(targets[0].host, "sub.test");
    assert_eq!(targets[0].port, http_addr.port());
    let expected_host = format!("sub.test:{}", http_addr.port());
    assert_eq!(
        http.requests().last().unwrap().header("host"),
        Some(expected_host.as_str())
    );

    // -x socks5h:// behaves the same.
    let (rc, out) = run_curl(&["-s", "-x", &format!("socks5h://{proxy_addr}"), &url]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "hello");

    // --socks5 resolves locally and sends an IP literal (ATYP 1 or 4).
    let local_url = format!("http://localhost:{}/hello", http_addr.port());
    let (rc, out) = run_curl(&["-s", "--socks5", &proxy_addr.to_string(), &local_url]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "hello");
    let targets = proxy.targets();
    let last = targets.last().unwrap();
    assert!(last.atyp == 1 || last.atyp == 4, "atyp={}", last.atyp);
    assert!(last.host.parse::<IpAddr>().is_ok(), "host={}", last.host);
    assert_eq!(last.port, http_addr.port());

    // Unreachable proxy fails with a proxy/connect error, not success.
    let (rc, out) = run_curl(&["-sS", "--socks5-hostname", "127.0.0.1:1", &url]);
    assert!(rc == 7 || rc == 97, "rc={rc}: {}", out.stderr_lossy());
    assert!(out.stdout.is_empty());
}

fn parse_dns_qname(q: &[u8]) -> Option<(String, u16)> {
    if q.len() < 12 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    loop {
        let len = *q.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        let label = std::str::from_utf8(q.get(pos..pos + len)?).ok()?;
        labels.push(label.to_string());
        pos += len;
    }
    let qtype = u16::from_be_bytes([*q.get(pos)?, *q.get(pos + 1)?]);
    Some((labels.join("."), qtype))
}

fn dns_answer(query: &[u8], ip: Option<[u8; 4]>) -> Vec<u8> {
    let mut resp = query.to_vec();
    resp[2] = 0x81;
    resp[3] = 0x80;
    if let Some(ip) = ip {
        resp[6] = 0x00;
        resp[7] = 0x01;
        resp.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
        ]);
        resp.extend_from_slice(&ip);
    }
    resp
}

#[test]
fn doh_resolution_initial_and_redirect() {
    // Target server with a redirect to another DoH-resolved host.
    let target = HttpServer::start(move |req: &RecordedRequest| match req.target.as_str() {
        path if path.starts_with("/doh-redir") => {
            let port = req
                .header("host")
                .and_then(|h| h.rsplit_once(':'))
                .and_then(|(_, p)| p.parse::<u16>().ok())
                .unwrap_or(80);
            TestResponse::text(302, "")
                .header("Location", &format!("http://other.test:{port}/final"))
        }
        other => default_handler(&RecordedRequest {
            target: other.to_string(),
            ..req.clone()
        }),
    });
    let target_port = target.addr.port();

    let doh_names = Arc::new(Mutex::new(Vec::<String>::new()));
    let names = doh_names.clone();
    let doh = HttpServer::start(move |req: &RecordedRequest| {
        if req.method != "POST" || req.target != "/dns-query" {
            return TestResponse::text(404, "no");
        }
        let Some((name, qtype)) = parse_dns_qname(&req.body) else {
            return TestResponse::text(400, "bad dns");
        };
        names.lock().unwrap().push(name.clone());
        if name == "nx.test" {
            let mut resp = req.body.clone();
            resp[2] = 0x81;
            resp[3] = 0x83; // NXDOMAIN
            return TestResponse::bytes(200, resp)
                .header("Content-Type", "application/dns-message");
        }
        let answer = if qtype == 1 {
            Some([127, 0, 0, 1])
        } else {
            None
        };
        TestResponse::bytes(200, dns_answer(&req.body, answer))
            .header("Content-Type", "application/dns-message")
    });
    let doh_url = doh.url("/dns-query");

    let (rc, out) = run_curl(&[
        "-s",
        "--doh-url",
        &doh_url,
        &format!("http://sub.test:{target_port}/hello"),
    ]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "hello");
    let host = target
        .requests()
        .last()
        .unwrap()
        .header("host")
        .unwrap()
        .to_string();
    assert!(host.starts_with("sub.test:"), "host={host}");
    let queried = doh_names.lock().unwrap().clone();
    assert!(queried.iter().any(|n| n == "sub.test"), "{queried:?}");
    assert!(queried.iter().any(|n| n == "sub.test") && queried.len() >= 2);

    // Redirect to another domain is resolved through DoH too.
    let (rc, out) = run_curl(&[
        "-sL",
        "--doh-url",
        &doh_url,
        &format!("http://sub.test:{target_port}/doh-redir"),
    ]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "landed");
    let queried = doh_names.lock().unwrap().clone();
    assert!(queried.iter().any(|n| n == "other.test"), "{queried:?}");

    // NXDOMAIN -> could not resolve host (exit 6).
    let (rc, out) = run_curl(&[
        "-sS",
        "--doh-url",
        &doh_url,
        &format!("http://nx.test:{target_port}/hello"),
    ]);
    assert_eq!(rc, 6, "{}", out.stderr_lossy());
    assert!(
        out.stderr_lossy().contains("Could not resolve host"),
        "{}",
        out.stderr_lossy()
    );
}

#[test]
fn tls_verification_cacert_capath_and_insecure() {
    let rsa_cert = std::fs::read(fixture("curl_test_rsa_cert.pem")).unwrap();
    let rsa_key = std::fs::read(fixture("curl_test_rsa_key.pem")).unwrap();
    let ecdsa_cert = std::fs::read(fixture("curl_test_ecdsa_cert.pem")).unwrap();
    let ecdsa_key = std::fs::read(fixture("curl_test_ecdsa_key.pem")).unwrap();
    let rsa_ca = std::fs::read(fixture("curl_test_rsa_ca_cert.pem")).unwrap();
    assert!(!std::fs::read(fixture("curl_test_ecdsa_ca_cert.pem"))
        .unwrap()
        .is_empty());
    let ca_file = fixture("curl_test_rsa_ca_cert.pem");

    let server = TlsServer::start(&rsa_cert, &rsa_key, false);
    let url = format!("https://127.0.0.1:{}/", server.addr.port());

    // Verification is on by default: no --cacert means untrusted cert (exit 60).
    let (rc, out) = run_curl(&["-sS", &url]);
    assert_eq!(rc, 60, "{}", out.stderr_lossy());
    assert!(out.stdout.is_empty());
    assert!(
        out.stderr_lossy().contains("curl: (60)"),
        "{}",
        out.stderr_lossy()
    );
    assert!(
        out.stderr_lossy()
            .to_ascii_lowercase()
            .contains("certificate"),
        "{}",
        out.stderr_lossy()
    );

    // Explicit CA file trusts it.
    let (rc, out) = run_curl(&["-s", "--cacert", ca_file.to_str().unwrap(), &url]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "secure");

    // --capath directory works too (any filename, PEM content is parsed).
    let ca_dir = temp_path("ca_dir");
    std::fs::create_dir_all(&ca_dir).unwrap();
    std::fs::write(ca_dir.join("abcd1234.0"), &rsa_ca).unwrap();
    let (rc, out) = run_curl(&["-s", "--capath", ca_dir.to_str().unwrap(), &url]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "secure");
    let _ = std::fs::remove_dir_all(&ca_dir);

    // -k / --insecure explicitly disables verification.
    let (rc, out) = run_curl(&["-s", "-k", &url]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "secure");
    let (rc, out) = run_curl(&["-s", "--insecure", &url]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());

    // Missing CA file -> exit 77.
    let (rc, out) = run_curl(&["-sS", "--cacert", "Z:\\definitely\\missing\\ca.pem", &url]);
    assert_eq!(rc, 77, "{}", out.stderr_lossy());
    assert!(out.stderr_lossy().contains("curl: (77)"));

    // ECDSA certificate + TLS 1.3 (trusted through the ECDSA CA).
    let ecdsa_ca_file = fixture("curl_test_ecdsa_ca_cert.pem");
    let ecdsa_server = TlsServer::start(&ecdsa_cert, &ecdsa_key, false);
    let ecdsa_url = format!("https://127.0.0.1:{}/", ecdsa_server.addr.port());
    let (rc, out) = run_curl(&[
        "-s",
        "--cacert",
        ecdsa_ca_file.to_str().unwrap(),
        &ecdsa_url,
    ]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "secure");
    // The ECDSA leaf is not signed by the RSA CA -> verification fails.
    let (rc, out) = run_curl(&["-sS", "--cacert", ca_file.to_str().unwrap(), &ecdsa_url]);
    assert_eq!(rc, 60, "{}", out.stderr_lossy());

    // RSA certificate on a TLS 1.2-only server (verifies the TLS 1.2 path).
    let tls12_server = TlsServer::start(&rsa_cert, &rsa_key, true);
    let tls12_url = format!("https://127.0.0.1:{}/", tls12_server.addr.port());
    let (rc, out) = run_curl(&["-s", "--cacert", ca_file.to_str().unwrap(), &tls12_url]);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(out.stdout_lossy(), "secure");
}

#[test]
fn subupdate_direct_argv_integration() {
    let server = HttpServer::start(default_handler);

    // Plain HTTP subscription fetch through the exact subupdate command line
    // (includes --doh-url; the loopback IP bypasses DoH without network use).
    let outfile = temp_path("sub_direct.body");
    let url = server.url("/hello");
    let argv = sub_curl_argv(
        "xhuskydg_helper",
        &url,
        outfile.to_str().unwrap(),
        false,
        None,
    );
    assert!(argv.contains(&"--doh-url".to_string()));
    assert!(argv.contains(&"https://1.1.1.1/dns-query".to_string()));
    assert!(argv.contains(&"--".to_string()));
    assert_eq!(argv.last().unwrap(), &url);
    let (rc, out) = run_argv(&argv);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert!(out.stdout.is_empty());
    assert!(out.stderr.is_empty());
    assert_eq!(std::fs::read(&outfile).unwrap(), b"hello");
    let req = server.requests().pop().unwrap();
    assert_eq!(req.method, "GET");
    assert_eq!(req.header("user-agent"), Some(SUB_UA));
    let _ = std::fs::remove_file(&outfile);

    // -f failure: exit 22 and no output file (subupdate removes it anyway).
    let fail_file = temp_path("sub_fail.body");
    let _ = std::fs::remove_file(&fail_file);
    let argv = sub_curl_argv(
        "xhuskydg_helper",
        &server.url("/notfound"),
        fail_file.to_str().unwrap(),
        false,
        None,
    );
    let (rc, out) = run_argv(&argv);
    assert_eq!(rc, 22);
    assert!(out.stdout.is_empty());
    // The daemon passes -sSL, and -S reports the failure on stderr (its own
    // stderr goes to /dev/null in subupdate.c).
    assert!(
        out.stderr_lossy().contains("curl: (22)"),
        "{:?}",
        out.stderr_lossy()
    );
    assert!(!fail_file.exists());

    // --max-redirs 3: 4 redirects fail, 1 redirect succeeds.
    let redir_file = temp_path("sub_redir.body");
    let argv = sub_curl_argv(
        "xhuskydg_helper",
        &server.url("/r1"),
        redir_file.to_str().unwrap(),
        false,
        None,
    );
    let (rc, _out) = run_argv(&argv);
    assert_eq!(rc, 47);
    assert!(!redir_file.exists());

    let argv = sub_curl_argv(
        "xhuskydg_helper",
        &server.url("/redirect"),
        redir_file.to_str().unwrap(),
        false,
        None,
    );
    let (rc, out) = run_argv(&argv);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(std::fs::read(&redir_file).unwrap(), b"landed");
    let _ = std::fs::remove_file(&redir_file);

    // Exact direct argv with --capath against a local HTTPS server.
    let rsa_cert = std::fs::read(fixture("curl_test_rsa_cert.pem")).unwrap();
    let rsa_key = std::fs::read(fixture("curl_test_rsa_key.pem")).unwrap();
    let rsa_ca = std::fs::read(fixture("curl_test_rsa_ca_cert.pem")).unwrap();
    let tls = TlsServer::start(&rsa_cert, &rsa_key, false);
    let ca_dir = temp_path("sub_ca");
    std::fs::create_dir_all(&ca_dir).unwrap();
    std::fs::write(ca_dir.join("test-ca.0"), &rsa_ca).unwrap();
    let https_file = temp_path("sub_https.body");
    let https_url = format!("https://127.0.0.1:{}/", tls.addr.port());
    let argv = sub_curl_argv(
        "xhuskydg_helper",
        &https_url,
        https_file.to_str().unwrap(),
        false,
        Some(ca_dir.to_str().unwrap()),
    );
    let (rc, out) = run_argv(&argv);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert_eq!(std::fs::read(&https_file).unwrap(), b"secure");
    let _ = std::fs::remove_file(&https_file);
    let _ = std::fs::remove_dir_all(&ca_dir);
}

#[test]
fn subupdate_socks_argv_integration() {
    let http = HttpServer::start(default_handler);
    let http_addr = http.addr;
    let tun = format!("{TUN_ADDR}:{TUN_PORT}");
    let proxy = FakeSocks::start(&tun, Some(http_addr), move |_host, _port| Some(http_addr));
    assert_eq!(
        proxy.addr,
        format!("{TUN_ADDR}:{TUN_PORT}").parse().unwrap()
    );

    // Exact subupdate argv for the SOCKS5 fallback: --socks5-hostname
    // 127.17.1.3:808 ... -o <file> -- <url>.
    let outfile = temp_path("sub_socks.body");
    let url = format!("http://sub.test:{}/hello", http_addr.port());
    let argv = sub_curl_argv(
        "xhuskydg_helper",
        &url,
        outfile.to_str().unwrap(),
        true,
        None,
    );
    assert!(argv.contains(&"--socks5-hostname".to_string()));
    assert!(argv.contains(&format!("{TUN_ADDR}:{TUN_PORT}")));
    let (rc, out) = run_argv(&argv);
    assert_eq!(rc, 0, "{}", out.stderr_lossy());
    assert!(out.stdout.is_empty());
    assert!(out.stderr.is_empty(), "stderr={:?}", out.stderr_lossy());
    assert_eq!(std::fs::read(&outfile).unwrap(), b"hello");
    let targets = proxy.targets();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].atyp, 3, "socks5h must send the domain name");
    assert_eq!(targets[0].host, "sub.test");
    assert_eq!(targets[0].port, http_addr.port());
    let req = http.requests().pop().unwrap();
    assert_eq!(req.header("user-agent"), Some(SUB_UA));
    let _ = std::fs::remove_file(&outfile);

    // Same exact argv against a 404: -f turns it into exit 22, no file.
    let fail_file = temp_path("sub_socks_fail.body");
    let url = format!("http://sub.test:{}/notfound", http_addr.port());
    let argv = sub_curl_argv(
        "xhuskydg_helper",
        &url,
        fail_file.to_str().unwrap(),
        true,
        None,
    );
    let (rc, out) = run_argv(&argv);
    assert_eq!(rc, 22);
    assert!(out.stdout.is_empty());
    assert!(
        out.stderr_lossy().contains("curl: (22)"),
        "{:?}",
        out.stderr_lossy()
    );
    assert!(!fail_file.exists());
}
