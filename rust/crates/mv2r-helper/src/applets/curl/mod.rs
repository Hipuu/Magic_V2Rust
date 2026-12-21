//! `curl` applet: the HTTP(S)/SOCKS5 client Magic V2Ray used to take from
//! the bundled curl tool.
//!
//! The daemon's subscription updater (`service/subupdate.rs`, ported from
//! `native/jni/service/subupdate.c`) invokes the applet as
//! `xhuskydg_helper curl --socks5-hostname 127.17.1.3:808 ...` or
//! `xhuskydg_helper curl --doh-url https://1.1.1.1/dns-query ...`, with
//! `-sSL -f --max-redirs 3 --max-time 40 --max-filesize 16777216 -A v2rayNG/2.2.3
//! --proto =http,https --proto-redir =http,https -o <file> -- <url>`, plus
//! `--capath /apex/com.android.conscrypt/cacerts` on Android.  The module
//! installer's `curl` symlink reaches the same code through `argv[0]` dispatch.
//!
//! Supported curl behaviour:
//!
//! * HTTP and HTTPS via `ureq` + `rustls` with a pure-Rust RustCrypto crypto
//!   provider (no ring/OpenSSL/C cross-compilation, builds on Windows and
//!   `aarch64-linux-android` alike). Certificate and host name verification
//!   is on by default (`RootCerts::WebPki`); `-k/--insecure` is the only way
//!   to disable it, and `--cacert`/`--capath` replace the trust anchors with
//!   explicit PEM files (as Android's `subupdate` does with the system CA
//!   directory).
//! * `--socks5`, `--socks5-hostname` (proxy-side DNS) and `-x/--proxy` with
//!   `socks5://` (local DNS), `socks5h://` (remote DNS), `http://` and
//!   `https://` CONNECT proxies.
//! * `-L/--location`, `--max-redirs`, `--proto`, `--proto-redir`, `-f/--fail`,
//!   `--fail-with-body`, `-m/--max-time`, `--connect-timeout`,
//!   `--max-filesize`, `--doh-url` (RFC 8484 POST), `-A/--user-agent`,
//!   `-H/--header` (including `Name:` removal), `-o/--output` (streamed to
//!   disk), `-w/--write-out`, `-I/--head`, `--compressed` (gzip/brotli),
//!   `-d/--data`, `--data-raw`, `--data-binary`, `--data-urlencode`,
//!   `-X/--request`, `-u/--user` and URL userinfo (Basic auth), `-s`, `-S`,
//!   `-k`, `-q`, `--no-progress-meter`, `--version`, `--help`.
//! * Curl's exit codes for the errors the callers can see: 2 bad option,
//!   3 malformed URL, 6 DNS, 7 connect, 18 partial file, 22 `-f` HTTP error,
//!   23 write error, 26 local data file error, 28 timeout, 35/60 TLS,
//!   47 redirect limit, 63 max filesize, 77 CA file error, 97 SOCKS proxy handshake.
//!
//! Intentionally unsupported (each fails with a clear option error and exit
//! code 2): FTP and other non-HTTP schemes, HTTP/2/3, `-T` uploads, cookie
//! jar/cookie flags, client certificates, HTTP-proxy auth beyond URL userinfo,
//! `--retry`, `--interface`, `-D/--dump-header`, `-i/--include`, and other
//! curl options not listed above. A progress meter is not drawn (scripts use
//! `-s` anyway).

mod doh;
mod options;
mod writeout;

use std::fs::File;
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Instant;

use base64::Engine as _;
use options::{parse_args, Options};
use writeout::{expand_write_out, TransferStats};

use super::Output;

/// Default User-Agent sent when `-A`/`--user-agent` is not given.
pub const DEFAULT_USER_AGENT: &str = options::DEFAULT_USER_AGENT;
const VERSION: &str = "8.5.0";

/// Entry point used by the multi-call dispatcher (`args[0] == "curl"`).
pub fn run_real(args: &[String], out: &mut Output) -> i32 {
    let opts = match parse_args(args) {
        Ok(o) => o,
        Err(e) => {
            out.err_line(&e.message);
            if e.show_help {
                out.err_line("curl: try 'curl --help' for more information");
            }
            return e.code;
        }
    };
    if opts.version {
        out.out_line(&format!(
            "curl {VERSION} (mv2r-helper; rustls) {}",
            std::env::consts::ARCH
        ));
        out.out_line("Protocols: http https");
        out.out_line("Features: brotli gzip");
        return 0;
    }
    if opts.help {
        print_help(out);
        return 0;
    }
    let show_err = !opts.silent || opts.show_error;
    if show_err {
        for w in &opts.warnings {
            out.err_line(w);
        }
    }
    if opts.urls.is_empty() {
        out.err_line("curl: no URL specified");
        out.err_line("curl: try 'curl --help' for more information");
        return 2;
    }
    let roots = match load_roots(&opts) {
        Ok(r) => r,
        Err(msg) => {
            if show_err {
                out.err_line(&format!("curl: (77) {msg}"));
            }
            return 77;
        }
    };
    let provider = Arc::new(rustls_rustcrypto::provider());
    let tls = build_tls(&opts, &roots, &provider);
    let mut code = 0;
    for (idx, url) in opts.urls.iter().enumerate() {
        let out_spec = opts.outputs.get(idx).map(String::as_str);
        let rc = run_one(&opts, url, out_spec, &tls, out, show_err);
        if rc != 0 {
            code = rc;
        }
    }
    code
}

fn print_help(out: &mut Output) {
    out.out_line("Usage: curl [options...] <url>");
    out.out_line(&format!(
        "curl {VERSION} (mv2r-helper; HTTP/HTTPS via rustls, SOCKS5)"
    ));
    out.out_line("Options:");
    for line in [
        "  -s, --silent              silent mode (no error messages without -S)",
        "  -S, --show-error          show errors even with -s",
        "  -f, --fail                fail on HTTP status >= 400 (exit 22)",
        "      --fail-with-body      like --fail but keep the response body",
        "  -L, --location            follow redirects",
        "      --max-redirs <n>      maximum redirects to follow (default 50, -1 unlimited)",
        "  -m, --max-time <sec>      whole-transfer timeout",
        "      --connect-timeout <s> connection timeout",
        "      --max-filesize <n>    abort downloads larger than n bytes",
        "      --proto <list>        allowed protocols (=http,https; =https)",
        "      --proto-redir <list>  protocols allowed in redirects",
        "  -A, --user-agent <ua>     User-Agent header (empty removes it)",
        "  -H, --header <h>          extra header; 'Name:' removes a default header",
        "  -o, --output <file>       write body to file (streamed; '-' is stdout)",
        "  -w, --write-out <fmt>     print variables after the transfer (@file reads fmt)",
        "  -I, --head                HEAD request, print response headers",
        "      --compressed          request and decode gzip/brotli content",
        "  -d, --data <data>         POST body (@file strips CR/LF; joins with &)",
        "      --data-raw/--data-binary/--data-urlencode <data>",
        "  -X, --request <method>    custom HTTP method",
        "  -u, --user <user:pass>    Basic authentication",
        "  -x, --proxy <url>         socks5://, socks5h://, http:// or https:// proxy",
        "      --socks5 <host:port>  SOCKS5 proxy (local DNS)",
        "      --socks5-hostname <h> SOCKS5 proxy (DNS resolved by the proxy)",
        "      --cacert <file>       CA certificate bundle (PEM)",
        "      --capath <dir>        directory of PEM CA certificates",
        "      --doh-url <url>       resolve host names with DNS-over-HTTPS (RFC 8484)",
        "  -k, --insecure            skip TLS certificate and host name verification",
        "  -q, --disable             accepted for compatibility (no curlrc is read)",
        "      --no-progress-meter   accepted for compatibility (no meter is drawn)",
        "  -V, --version             print version and exit",
        "  -h, --help                print this help and exit",
    ] {
        out.out_line(line);
    }
}

fn build_tls(
    opts: &Options,
    roots: &Option<Arc<Vec<ureq::tls::Certificate<'static>>>>,
    provider: &Arc<rustls::crypto::CryptoProvider>,
) -> ureq::tls::TlsConfig {
    let mut builder = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(provider.clone())
        .disable_verification(opts.insecure);
    if let Some(certs) = roots {
        builder = builder.root_certs(ureq::tls::RootCerts::Specific(certs.clone()));
    }
    builder.build()
}

fn load_roots(opts: &Options) -> Result<Option<Arc<Vec<ureq::tls::Certificate<'static>>>>, String> {
    if opts.cacert.is_none() && opts.capath.is_none() {
        return Ok(None);
    }
    let mut certs = Vec::new();
    if let Some(path) = &opts.cacert {
        let data = std::fs::read(path)
            .map_err(|e| format!("error setting certificate file: {path}: {e}"))?;
        let ders = pem_cert_ders(&data);
        if ders.is_empty() {
            return Err(format!(
                "error setting certificate file: {path}: no certificate found"
            ));
        }
        for der in ders {
            certs.push(ureq::tls::Certificate::from_der(&der).to_owned());
        }
    }
    if let Some(dir) = &opts.capath {
        let entries = std::fs::read_dir(dir)
            .map_err(|e| format!("error setting certificate directory: {dir}: {e}"))?;
        let mut files: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        files.sort();
        let mut count = 0usize;
        for file in files {
            if !file.is_file() {
                continue;
            }
            let Ok(data) = std::fs::read(&file) else {
                continue;
            };
            for der in pem_cert_ders(&data) {
                certs.push(ureq::tls::Certificate::from_der(&der).to_owned());
                count += 1;
            }
        }
        if count == 0 {
            return Err(format!(
                "error setting certificate directory: {dir}: no certificate found"
            ));
        }
    }
    if certs.is_empty() {
        return Err("error setting certificate verify locations".into());
    }
    Ok(Some(Arc::new(certs)))
}

/// Extracts all `-----BEGIN CERTIFICATE-----` DER blobs from a PEM buffer.
fn pem_cert_ders(data: &[u8]) -> Vec<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let text = String::from_utf8_lossy(data);
    let mut out = Vec::new();
    let mut rest: &str = &text;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let Some(end) = after.find(END) else {
            break;
        };
        let b64: String = after[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()) {
            if !der.is_empty() {
                out.push(der);
            }
        }
        rest = &after[end + END.len()..];
    }
    out
}

fn build_doh_agent(opts: &Options, tls: &ureq::tls::TlsConfig) -> Result<ureq::Agent, ureq::Error> {
    let mut cb = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .user_agent(DEFAULT_USER_AGENT)
        .accept_encoding("")
        .tls_config(tls.clone())
        .timeout_global(opts.max_time)
        .timeout_connect(opts.connect_timeout)
        .max_redirects(0)
        .max_redirects_will_error(false);
    cb = match &opts.proxy {
        Some(p) => cb.proxy(Some(ureq::Proxy::new(p)?)),
        None => cb.proxy(None),
    };
    Ok(ureq::Agent::new_with_config(cb.build()))
}

fn build_target_agent(
    opts: &Options,
    tls: &ureq::tls::TlsConfig,
    https_only: bool,
    doh_url: Option<&str>,
) -> Result<ureq::Agent, ureq::Error> {
    let remove_ua = opts
        .headers
        .iter()
        .any(|h| h.value.is_none() && h.name == "user-agent");
    let remove_accept = opts
        .headers
        .iter()
        .any(|h| h.value.is_none() && h.name == "accept");
    let remove_ae = opts
        .headers
        .iter()
        .any(|h| h.value.is_none() && h.name == "accept-encoding");
    let ua = if remove_ua && opts.user_agent.is_none() {
        String::new()
    } else {
        opts.user_agent
            .clone()
            .unwrap_or_else(|| DEFAULT_USER_AGENT.to_string())
    };
    let accept_encoding = if remove_ae {
        ""
    } else if opts.compressed {
        "gzip, br"
    } else {
        ""
    };
    let (max_redirects, redirects_error) = if !opts.location {
        (0u32, false)
    } else if opts.max_redirs < 0 {
        (u32::MAX, true)
    } else {
        (opts.max_redirs.min(u32::MAX as i64) as u32, true)
    };
    let mut cb = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .allow_non_standard_methods(true)
        .user_agent(ua)
        .accept(if remove_accept { "" } else { "*/*" })
        .accept_encoding(accept_encoding)
        .tls_config(tls.clone())
        .timeout_global(opts.max_time)
        .timeout_connect(opts.connect_timeout)
        .https_only(https_only)
        .max_redirects(max_redirects)
        .max_redirects_will_error(redirects_error && max_redirects > 0)
        .save_redirect_history(opts.location);
    cb = match &opts.proxy {
        Some(p) => cb.proxy(Some(ureq::Proxy::new(p)?)),
        None => cb.proxy(None),
    };
    let config = cb.build();
    Ok(match doh_url {
        Some(url) => {
            let doh_agent = build_doh_agent(opts, tls)?;
            let resolver = doh::DohResolver::new(url.to_string(), doh_agent);
            ureq::Agent::with_parts(
                config,
                ureq::unversioned::transport::DefaultConnector::new(),
                resolver,
            )
        }
        None => ureq::Agent::new_with_config(config),
    })
}

struct PreparedUrl {
    url: String,
    scheme: String,
    host: String,
    auth_header: Option<String>,
}

fn prepare_url(raw: &str, opts: &Options) -> Result<PreparedUrl, (i32, String)> {
    if raw.is_empty() {
        return Err((3, "URL rejected: Malformed input to a URL function".into()));
    }
    let with_scheme = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("http://{raw}")
    };
    let scheme = with_scheme
        .split_once("://")
        .map(|(s, _)| s.to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(scheme.as_str(), "http" | "https") {
        return Err((1, format!("Protocol \"{scheme}\" not supported")));
    }
    if !opts.proto.allows(&scheme) {
        return Err((1, format!("Protocol \"{scheme}\" is disabled")));
    }
    let rest = &with_scheme[scheme.len() + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let tail = &rest[authority_end..];
    let (hostport, userinfo) = match authority.rfind('@') {
        Some(at) => (&authority[at + 1..], Some(&authority[..at])),
        None => (authority, None),
    };
    if hostport.is_empty() {
        return Err((3, "URL rejected: Malformed input to a URL function".into()));
    }
    let url = format!("{scheme}://{hostport}{tail}");
    let uri: ureq::http::Uri = url.parse().map_err(|e| (3, format!("URL rejected: {e}")))?;
    let host = uri
        .host()
        .ok_or_else(|| (3, "URL rejected: missing host".to_string()))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let auth_header = if let Some(user) = &opts.user {
        let creds = if user.contains(':') {
            user.as_bytes().to_vec()
        } else {
            format!("{user}:").into_bytes()
        };
        Some(basic_header(&creds))
    } else if let Some(info) = userinfo {
        if info.is_empty() {
            None
        } else {
            let mut decoded = percent_decode(info.as_bytes());
            if !decoded.contains(&b':') {
                decoded.push(b':');
            }
            Some(basic_header(&decoded))
        }
    } else {
        None
    };
    Ok(PreparedUrl {
        url,
        scheme,
        host,
        auth_header,
    })
}

fn basic_header(creds: &[u8]) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(creds)
    )
}

fn percent_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%' && i + 2 < input.len() {
            if let (Some(hi), Some(lo)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

enum Sink<'a> {
    Stdout(&'a mut Output),
    File(File),
}

impl Sink<'_> {
    fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Sink::Stdout(out) => {
                out.out_bytes(data);
                Ok(())
            }
            Sink::File(file) => file.write_all(data),
        }
    }

    fn finish(mut self) -> std::io::Result<()> {
        match &mut self {
            Sink::Stdout(_) => Ok(()),
            Sink::File(file) => file.flush(),
        }
    }
}

fn open_sink<'a>(out: &'a mut Output, spec: Option<&str>) -> std::io::Result<Sink<'a>> {
    match spec {
        None | Some("-") => Ok(Sink::Stdout(out)),
        Some(path) => Ok(Sink::File(File::create(path)?)),
    }
}

fn write_output_bytes(
    out_spec: Option<&str>,
    out: &mut Output,
    bytes: &[u8],
) -> std::io::Result<()> {
    let mut sink = open_sink(out, out_spec)?;
    sink.write_all(bytes)?;
    sink.finish()
}

fn http_version_str(version: ureq::http::Version) -> &'static str {
    match version {
        ureq::http::Version::HTTP_10 => "1.0",
        ureq::http::Version::HTTP_11 => "1.1",
        ureq::http::Version::HTTP_2 => "2",
        ureq::http::Version::HTTP_3 => "3",
        _ => "1.1",
    }
}

fn header_dump(response: &ureq::http::Response<ureq::Body>) -> Vec<u8> {
    let status = response.status();
    let version = match response.version() {
        ureq::http::Version::HTTP_10 => "HTTP/1.0",
        ureq::http::Version::HTTP_11 => "HTTP/1.1",
        ureq::http::Version::HTTP_2 => "HTTP/2",
        ureq::http::Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/1.1",
    };
    let mut text = match status.canonical_reason() {
        Some(reason) => format!("{version} {} {reason}\r\n", status.as_u16()),
        None => format!("{version} {}\r\n", status.as_u16()),
    };
    for (name, value) in response.headers() {
        text.push_str(name.as_str());
        text.push_str(": ");
        text.push_str(&String::from_utf8_lossy(value.as_bytes()));
        text.push_str("\r\n");
    }
    text.push_str("\r\n");
    text.into_bytes()
}

fn is_redirect_status(code: u16) -> bool {
    matches!(code, 301 | 302 | 303 | 307 | 308)
}

fn looks_like_dns_error(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    [
        "no such host",
        "failed to lookup address",
        "name or service not known",
        "nodename nor servname",
        "temporary failure in name resolution",
        "no address associated with hostname",
        "getaddrinfo",
        "non-recoverable failure in name resolution",
    ]
    .iter()
    .any(|needle| m.contains(needle))
}

fn looks_like_tls_error(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    [
        "invalid peer certificate",
        "invalid certificate",
        "certificate error",
        "unknownissuer",
        "unknown issuer",
        "notvalidforname",
        "not valid for name",
        "certificate expired",
        "certificate revoked",
        "certificateunknown",
        "bad certificate",
        "ca used as end entity",
        "handshake failure",
        "no peer certificate",
    ]
    .iter()
    .any(|needle| m.contains(needle))
}

fn is_socks_handshake_error(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    [
        "general socks server failure",
        "connection not allowed by ruleset",
        "network unreachable",
        "host unreachable",
        "connection refused",
        "ttl expired",
        "command not supported",
        "address kind not supported",
        "no acceptable auth methods",
        "unknown auth method",
        "invalid response version",
        "invalid response code",
        "invalid reserved byte",
        "unsupported address type",
        "request rejected",
        "invalid username",
        "invalid password",
        "password authentication failed",
    ]
    .iter()
    .any(|needle| m.contains(needle))
}

fn proxy_resolves_target(opts: &Options) -> bool {
    matches!(
        opts.proxy.as_deref(),
        Some(p)
            if p.starts_with("socks5h://") || p.starts_with("http://") || p.starts_with("https://")
    )
}

fn map_ureq_error(err: &ureq::Error, opts: &Options, host: &str) -> (i32, String) {
    match err {
        ureq::Error::StatusCode(code) => (
            22,
            format!("The requested URL returned error: {code}"),
        ),
        ureq::Error::Timeout(_) => (28, "Operation timed out".into()),
        ureq::Error::HostNotFound => {
            if proxy_resolves_target(opts) {
                (5, "Could not resolve proxy".into())
            } else {
                (6, format!("Could not resolve host: {host}"))
            }
        }
        ureq::Error::TooManyRedirects => {
            if opts.max_redirs < 0 {
                (47, "Maximum redirects followed".into())
            } else {
                (
                    47,
                    format!("Maximum ({}) redirects followed", opts.max_redirs),
                )
            }
        }
        ureq::Error::RedirectFailed => (
            3,
            "URL rejected: malformed redirect location".into(),
        ),
        ureq::Error::RequireHttpsOnly(_) => (1, "Protocol \"http\" is disabled".into()),
        ureq::Error::BadUri(msg) => (3, format!("URL rejected: {msg}")),
        ureq::Error::Http(e) => (3, format!("URL rejected: {e}")),
        ureq::Error::Protocol(e) => (56, format!("Failure when receiving data from the peer: {e}")),
        ureq::Error::Decompress(encoding, e) => (
            61,
            format!("Unrecognized or bad HTTP Content or Transfer-Encoding: {encoding} decompression failed: {e}"),
        ),
        ureq::Error::BodyExceedsLimit(_) => (63, "Maximum file size exceeded".into()),
        ureq::Error::BodyStalled => (28, "Body data reading stalled".into()),
        ureq::Error::LargeResponseHeader(_, _) => {
            (56, "Response header is too large".into())
        }
        ureq::Error::InvalidProxyUrl => (5, "Could not resolve proxy".into()),
        ureq::Error::ConnectProxyFailed(msg) => {
            (56, format!("CONNECT tunnel failed: {msg}"))
        }
        ureq::Error::Rustls(e) => {
            if matches!(e, rustls::Error::InvalidCertificate(_)) {
                (60, format!("SSL certificate problem: {e}"))
            } else {
                (35, format!("TLS connect error: {e}"))
            }
        }
        ureq::Error::Tls(msg) => (35, format!("TLS connect error: {msg}")),
        ureq::Error::Pem(e) => (35, format!("TLS error: {e}")),
        ureq::Error::TlsRequired => (35, "TLS required".into()),
        ureq::Error::Io(e) => {
            let msg = e.to_string();
            let proxy_is_socks = opts
                .proxy
                .as_deref()
                .map(|p| p.starts_with("socks5://") || p.starts_with("socks5h://"))
                .unwrap_or(false);
            if looks_like_tls_error(&msg) {
                (60, format!("SSL certificate problem: {msg}"))
            } else if proxy_is_socks && is_socks_handshake_error(&msg) {
                (97, format!("SOCKS5 proxy handshake failed: {msg}"))
            } else if looks_like_dns_error(&msg) {
                if proxy_resolves_target(opts) {
                    (5, "Could not resolve proxy".into())
                } else {
                    (6, format!("Could not resolve host: {host}"))
                }
            } else if matches!(
                e.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) {
                (28, "Operation timed out".into())
            } else if opts.proxy.is_some()
                && matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::NotConnected
                        | std::io::ErrorKind::AddrNotAvailable
                )
            {
                (7, "Failed to connect to proxy".into())
            } else {
                (
                    7,
                    format!("Failed to connect to {host}: {msg}"),
                )
            }
        }
        ureq::Error::Other(e) => (56, format!("{e}")),
        other => (56, format!("{other}")),
    }
}

fn map_read_error(err: &std::io::Error) -> (i32, String) {
    if let Some(inner) = err.get_ref().and_then(|r| r.downcast_ref::<ureq::Error>()) {
        return match inner {
            ureq::Error::Timeout(_) => (28, "Operation timed out".into()),
            ureq::Error::Decompress(enc, _) => (
                61,
                format!("Unrecognized or bad HTTP Content or Transfer-Encoding ({enc})"),
            ),
            ureq::Error::BodyStalled => (28, "Body data reading stalled".into()),
            other => (
                56,
                format!("Failure when receiving data from the peer: {other}"),
            ),
        };
    }
    match err.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
            (28, "Operation timed out".into())
        }
        std::io::ErrorKind::UnexpectedEof => (
            18,
            "transfer closed with outstanding read data remaining".into(),
        ),
        _ => (
            56,
            format!("Failure when receiving data from the peer: {err}"),
        ),
    }
}

fn finish(
    out: &mut Output,
    opts: &Options,
    mut stats: TransferStats,
    started: Instant,
    code: i32,
    err: Option<String>,
    show_err: bool,
) -> i32 {
    stats.exit_code = code;
    stats.time_total = started.elapsed().as_secs_f64();
    if let Some(msg) = &err {
        stats.error_msg = msg.clone();
        if show_err {
            out.err_line(&format!("curl: ({code}) {msg}"));
        }
    }
    if let Some(fmt) = &opts.write_out {
        let mut warnings = Vec::new();
        let text = expand_write_out(fmt, &stats, &mut warnings);
        for w in warnings {
            out.err_line(&w);
        }
        if !text.is_empty() {
            out.out(&text);
        }
    }
    code
}

fn run_one(
    opts: &Options,
    url: &str,
    out_spec: Option<&str>,
    tls: &ureq::tls::TlsConfig,
    out: &mut Output,
    show_err: bool,
) -> i32 {
    let started = Instant::now();
    let stats = TransferStats {
        url_effective: url.to_string(),
        ..TransferStats::default()
    };
    let prep = match prepare_url(url, opts) {
        Ok(p) => p,
        Err((code, msg)) => return finish(out, opts, stats, started, code, Some(msg), show_err),
    };
    let mut stats = stats;
    stats.url_effective = prep.url.clone();
    stats.scheme = prep.scheme.clone();
    let https_only = !opts.proto.http
        || (!opts.proto_redir.http && opts.proto_redir.https && prep.scheme == "https")
        || (!opts.proto_redir.http && !opts.proto_redir.https);
    let agent = match build_target_agent(opts, tls, https_only, opts.doh_url.as_deref()) {
        Ok(a) => a,
        Err(e) => {
            let (code, msg) = map_ureq_error(&e, opts, &prep.host);
            return finish(out, opts, stats, started, code, Some(msg), show_err);
        }
    };
    let method_str = if let Some(method) = &opts.method {
        method.as_str()
    } else if opts.head {
        "HEAD"
    } else if !opts.data.is_empty() {
        "POST"
    } else {
        "GET"
    };
    let Ok(method) = ureq::http::Method::from_bytes(method_str.as_bytes()) else {
        return finish(
            out,
            opts,
            stats,
            started,
            2,
            Some(format!("invalid HTTP method: {method_str}")),
            show_err,
        );
    };
    let uri: ureq::http::Uri = match prep.url.parse() {
        Ok(u) => u,
        Err(e) => {
            return finish(
                out,
                opts,
                stats,
                started,
                3,
                Some(format!("URL rejected: {e}")),
                show_err,
            )
        }
    };
    let mut rb = ureq::http::Request::builder().method(method).uri(uri);
    if let Some(auth) = &prep.auth_header {
        rb = rb.header("authorization", auth.as_str());
    }
    let has_ct = opts
        .headers
        .iter()
        .any(|h| h.name == "content-type" && h.value.is_some());
    let has_data = !opts.data.is_empty();
    if has_data && !has_ct && !opts.head {
        rb = rb.header("content-type", "application/x-www-form-urlencoded");
    }
    for h in &opts.headers {
        if let Some(v) = &h.value {
            rb = rb.header(h.name.as_str(), v.as_str());
        }
    }
    let body: Vec<u8> = if has_data {
        let mut b = Vec::new();
        for (i, part) in opts.data.iter().enumerate() {
            if i > 0 {
                b.push(b'&');
            }
            b.extend_from_slice(part);
        }
        b
    } else {
        Vec::new()
    };
    if has_data {
        stats.size_upload = body.len() as u64;
    }
    let result = if has_data {
        match rb.body(body) {
            Ok(req) => agent.run(req),
            Err(e) => {
                return finish(
                    out,
                    opts,
                    stats,
                    started,
                    3,
                    Some(format!("URL rejected: {e}")),
                    show_err,
                )
            }
        }
    } else {
        match rb.body(()) {
            Ok(req) => agent.run(req),
            Err(e) => {
                return finish(
                    out,
                    opts,
                    stats,
                    started,
                    3,
                    Some(format!("URL rejected: {e}")),
                    show_err,
                )
            }
        }
    };
    let response = match result {
        Ok(r) => r,
        Err(e) => {
            let (code, msg) = map_ureq_error(&e, opts, &prep.host);
            return finish(out, opts, stats, started, code, Some(msg), show_err);
        }
    };
    use ureq::ResponseExt;
    stats.time_starttransfer = started.elapsed().as_secs_f64();
    let status = response.status();
    let status_code = status.as_u16();
    stats.status = Some(status_code);
    stats.http_version = http_version_str(response.version()).to_string();
    stats.content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    stats.headers = response
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    stats.url_effective = response.get_uri().to_string();
    stats.scheme = response
        .get_uri()
        .scheme_str()
        .unwrap_or(&prep.scheme)
        .to_string();
    stats.num_redirects = response
        .get_redirect_history()
        .map(|h| h.len().saturating_sub(1) as u32)
        .unwrap_or(0);
    let head_dump = header_dump(&response);
    stats.size_header = head_dump.len() as u64;

    // `ureq` treats `--max-redirs 0` as "do not follow", but curl with `-L`
    // reports a redirect as exceeding the limit instead.
    if opts.location
        && opts.max_redirs == 0
        && is_redirect_status(status_code)
        && response.headers().contains_key("location")
    {
        return finish(
            out,
            opts,
            stats,
            started,
            47,
            Some("Maximum (0) redirects followed".into()),
            show_err,
        );
    }

    let http_error = status_code >= 400;
    if opts.fail && http_error {
        return finish(
            out,
            opts,
            stats,
            started,
            22,
            Some(format!("The requested URL returned error: {status_code}")),
            show_err,
        );
    }
    let fail_after_body = opts.fail_with_body && http_error;

    if opts.head {
        if let Err(e) = write_output_bytes(out_spec, out, &head_dump) {
            let _ = e;
            return finish(
                out,
                opts,
                stats,
                started,
                23,
                Some("Failure writing output to destination".into()),
                show_err,
            );
        }
        if fail_after_body {
            return finish(
                out,
                opts,
                stats,
                started,
                22,
                Some(format!("The requested URL returned error: {status_code}")),
                show_err,
            );
        }
        return finish(out, opts, stats, started, 0, None, show_err);
    }

    if let Some(max) = opts.max_filesize {
        if let Some(len) = response.body().content_length() {
            if len > max {
                return finish(
                    out,
                    opts,
                    stats,
                    started,
                    63,
                    Some("Maximum file size exceeded".into()),
                    show_err,
                );
            }
        }
    }

    let mut reader = response.into_body().into_reader();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    let mut read_error: Option<(i32, String)> = None;
    let mut limit_error: Option<(i32, String)> = None;
    let write_result: std::io::Result<()> = (|| {
        let mut sink = open_sink(out, out_spec)?;
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    read_error = Some(map_read_error(&e));
                    break;
                }
            };
            if let Some(max) = opts.max_filesize {
                if size + n as u64 > max {
                    limit_error = Some((63, "Maximum file size exceeded".into()));
                    break;
                }
            }
            sink.write_all(&buf[..n])?;
            size += n as u64;
        }
        sink.finish()?;
        Ok(())
    })();
    stats.size_download = size;
    if let Some((code, msg)) = read_error {
        return finish(out, opts, stats, started, code, Some(msg), show_err);
    }
    if write_result.is_err() {
        return finish(
            out,
            opts,
            stats,
            started,
            23,
            Some("Failure writing output to destination".into()),
            show_err,
        );
    }
    if let Some((code, msg)) = limit_error {
        return finish(out, opts, stats, started, code, Some(msg), show_err);
    }
    if fail_after_body {
        return finish(
            out,
            opts,
            stats,
            started,
            22,
            Some(format!("The requested URL returned error: {status_code}")),
            show_err,
        );
    }
    finish(out, opts, stats, started, 0, None, show_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_and_percent_helpers() {
        // Invalid base64 inside a PEM block is ignored.
        let bad = b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
        assert!(pem_cert_ders(bad).is_empty());
        let b64 = base64::engine::general_purpose::STANDARD.encode(b"der-bytes");
        let pem = format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n");
        assert_eq!(pem_cert_ders(pem.as_bytes()), vec![b"der-bytes".to_vec()]);
        assert_eq!(percent_decode(b"us%65r%3Apa%20ss"), b"user:pa ss");
        assert_eq!(percent_decode(b"bad%zz"), b"bad%zz");
    }

    #[test]
    fn basic_auth_and_header_removal_detection() {
        assert_eq!(basic_header(b"user:pass"), "Basic dXNlcjpwYXNz");
        let opts = parse_args(&[
            "curl".into(),
            "-H".into(),
            "User-Agent:".into(),
            "-H".into(),
            "X-Test: 1".into(),
        ])
        .unwrap();
        assert!(opts
            .headers
            .iter()
            .any(|h| h.name == "user-agent" && h.value.is_none()));
        assert!(opts
            .headers
            .iter()
            .any(|h| h.name == "x-test" && h.value.as_deref() == Some("1")));
    }

    #[test]
    fn write_out_and_error_helpers() {
        let mut warnings = Vec::new();
        let stats = TransferStats {
            status: Some(200),
            size_download: 12,
            time_total: 0.5,
            ..TransferStats::default()
        };
        let s = expand_write_out(
            "code=%{http_code} size=%{size_download} %{bogus}\\n",
            &stats,
            &mut warnings,
        );
        assert_eq!(s, "code=200 size=12 \n");
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0], "curl: unknown --write-out variable: 'bogus'");
        assert_eq!(
            map_read_error(&std::io::Error::from(std::io::ErrorKind::TimedOut)).0,
            28
        );
        assert_eq!(
            map_read_error(&std::io::Error::from(std::io::ErrorKind::UnexpectedEof)).0,
            18
        );
        assert!(looks_like_dns_error(
            "No such host is known. (os error 11001)"
        ));
        assert!(looks_like_dns_error("failed to lookup address information"));
        assert!(!looks_like_dns_error("connection refused"));
    }
}
