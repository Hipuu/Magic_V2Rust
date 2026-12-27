//! Magic V2Ray for PC (Rust): on Windows runs the WebUI in a native WebView2
//! window with a tray icon (no UI port opened); otherwise, or on Windows with
//! `-no-browser` / `-port`, serves the Android WebUI in remote mode behind the
//! browser guard on 127.0.0.1 and runs `xray-rs` with its own TUN.

use axum::Router;
use mv2r_desktop::auth;
use mv2r_desktop::cli::{self, CliAction, Options};
use mv2r_desktop::engine::{start_by_user, Engine};
use mv2r_desktop::geo::seed_geo;
use mv2r_desktop::net::{is_loopback, open_browser, parse_ip, physical_iface};
use mv2r_desktop::paths::{rand_hex, validate_webroot, Paths};
use mv2r_desktop::server::{guarded_router, set_password_mode, AppState};
use mv2r_desktop::subupdate::sub_loop;
use mv2r_desktop::ui::{self, NativeOptions, RunMode};
use mv2r_desktop::util::{create_dir_all_mode, ensure_tls_provider};
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let prog = args.first().map(String::as_str).unwrap_or("mv2r-desktop");
    let defaults = cli::Defaults::from_env();
    let opts = match cli::parse(&args[1..], &defaults, prog) {
        Ok(o) => o,
        Err(CliAction::Help(text)) => {
            eprint!("{text}");
            std::process::exit(0);
        }
        Err(CliAction::Version(text)) => {
            println!("{text}");
            return;
        }
        Err(CliAction::Error(text)) => {
            eprint!("{text}");
            std::process::exit(2);
        }
    };
    if opts.version {
        println!("{}", cli::version_line());
        return;
    }
    // `-set-password <user>`: create the data dir like main() does, read the
    // password from stdin, write auth.json and exit (nothing printed on success).
    if !opts.set_password.is_empty() {
        let result = (|| -> Result<(), String> {
            create_dir_all_mode(&opts.data_dir.join("location_assets"), 0o700)
                .map_err(|e| e.to_string())?;
            auth::set_password(&opts.data_dir, &opts.set_password)
        })();
        if let Err(e) = result {
            eprintln!("{e}");
            std::process::exit(1);
        }
        return;
    }
    let mode = ui::select_mode(&opts, cfg!(windows));
    if let Err(e) = run(opts, mode) {
        ui::report_fatal(&e, mode);
        std::process::exit(1);
    }
}

/// `app_other.go` run() checks that don't need the webroot or runtime: load
/// `auth.json`, validate `-listen`/`-cert`/`-key` and require a password for
/// non-loopback listeners.
fn check_loopback_options(paths: &Paths, opts: &Options) -> Result<Option<auth::Account>, String> {
    let account = auth::load_account(&paths.data_dir)?;
    let ip = parse_ip(&opts.listen).ok_or_else(|| "-listen must be an IP address".to_string())?;
    if opts.cert.is_empty() != opts.key.is_empty() {
        return Err("-cert and -key go together".to_string());
    }
    if !is_loopback(ip) && account.is_none() {
        return Err(format!(
            "refusing to listen on {} without -set-password",
            opts.listen
        ));
    }
    Ok(account)
}

fn run(opts: Options, mode: RunMode) -> Result<(), String> {
    let paths = Paths::new(
        opts.webroot.clone(),
        opts.data_dir.clone(),
        opts.xray_bin.clone(),
    );
    let account = match mode {
        RunMode::Loopback => check_loopback_options(&paths, &opts)?,
        RunMode::Native => None,
    };
    // Fail with actionable guidance (MessageBox in the native Windows UI,
    // stderr elsewhere) before opening a WebView that would show a blank page
    // or a 500 error because the webroot or its WASM bundle is missing.
    validate_webroot(&paths.webroot)?;
    let geo_dir = paths.geo_dir();
    create_dir_all_mode(&geo_dir, 0o700).map_err(|e| e.to_string())?;
    let csrf = rand_hex()?;
    let token = rand_hex()?;
    seed_geo(&paths);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    match mode {
        RunMode::Loopback => rt.block_on(async_main(paths, csrf, token, opts, account)),
        RunMode::Native => {
            // Windows default: native WebView2 window + tray icon
            // (`app_windows.go` / `tray_windows.go`). The runtime keeps running
            // on its worker threads while the event loop owns the main thread.
            let native = NativeOptions {
                paths,
                csrf,
                token,
                opts,
                runtime: rt.handle().clone(),
            };
            ui::run_native(native)
        }
    }
}

async fn async_main(
    paths: Paths,
    csrf: String,
    token: String,
    opts: Options,
    account: Option<auth::Account>,
) -> Result<(), String> {
    let engine = Engine::new(paths.clone());
    let state = Arc::new(AppState::new(paths.clone(), engine, csrf));
    let host_port = opts.host_port();
    let tls = !opts.cert.is_empty() && !opts.key.is_empty();

    let ring = state.engine.ring();
    tokio::spawn(sub_loop(
        paths.data_dir.clone(),
        ring,
        Duration::from_secs(90),
        Duration::from_secs(3600),
    ));

    let listener = tokio::net::TcpListener::bind(&host_port)
        .await
        .map_err(|e| format!("listen tcp {host_port}: {e}"))?;

    let app = if let Some(account) = account {
        set_password_mode(true);
        let app = auth::password_guard(state.clone(), account);
        if paths.marker().exists() {
            let auto_state = state.clone();
            tokio::spawn(async move {
                // The network may not be ready right after boot.
                for _ in 0..10 {
                    if auto_state.engine.start().await.is_ok() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    if !auto_state.paths.marker().exists() {
                        return;
                    }
                }
            });
        }
        println!("Magic V2Ray panel on {host_port}");
        let _ = std::io::stdout().flush();
        app
    } else {
        let url = format!("http://{host_port}/?token={token}");
        println!("Magic V2Ray PC: {url} (TUN needs root)");
        let _ = std::io::stdout().flush();

        // Same behaviour as Go's -tray start: reconnect when the user had not
        // stopped the proxy and the network is ready. In the browser-hosted
        // (non-Windows / headless) mode there is no tray menu, so -tray only
        // suppresses the automatic browser launch.
        if opts.tray && paths.marker().exists() {
            let state = state.clone();
            tokio::spawn(async move {
                for _ in 0..12 {
                    if !physical_iface().is_empty() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                if let Err(e) = start_by_user(&state.engine, &state.paths).await {
                    eprintln!("{e}");
                }
            });
        }
        if !opts.no_browser && !opts.tray {
            open_browser(&url);
        }
        guarded_router(state.clone(), host_port.clone(), token)
    };

    let tls_acceptor = if tls {
        Some(build_tls_acceptor(&opts.cert, &opts.key)?)
    } else {
        None
    };

    let server = serve_http(listener, app, tls_acceptor);
    tokio::select! {
        res = server => {
            state.engine.stop().await;
            res
        }
        _ = shutdown_signal() => {
            // core.stop(): keep the autoconnect marker for the next -tray start.
            state.engine.stop().await;
            Ok(())
        }
    }
}

/// Plain HTTP or TLS HTTP/1.1+HTTP/2 server with a 10 s header read timeout
/// (Go's `http.Server{ReadHeaderTimeout: 10 * time.Second}`).
async fn serve_http(
    listener: tokio::net::TcpListener,
    app: Router,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> Result<(), String> {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e.to_string()),
        };
        let app = app.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            serve_connection(stream, peer, app, tls).await;
        });
    }
}

async fn serve_connection(
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    app: Router,
    tls: Option<tokio_rustls::TlsAcceptor>,
) {
    match tls {
        Some(acceptor) => {
            // Go sets the ReadHeaderTimeout deadline before the TLS handshake.
            let accepted = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream));
            if let Ok(Ok(tls_stream)) = accepted.await {
                serve_io(tls_stream, peer, app, true).await;
            }
        }
        None => serve_io(stream, peer, app, false).await,
    }
}

async fn serve_io<I>(io: I, peer: SocketAddr, app: Router, is_tls: bool)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service =
        hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
            use tower::ServiceExt;
            let app = app.clone();
            req.extensions_mut().insert(auth::PeerAddr(peer));
            if is_tls {
                req.extensions_mut().insert(auth::TlsConn);
            }
            async move {
                let res = app
                    .oneshot(req.map(axum::body::Body::new))
                    .await
                    .unwrap_or_else(|never| match never {});
                Ok::<_, std::convert::Infallible>(res)
            }
        });
    let mut builder =
        hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
    if !is_tls {
        // Go's plain HTTP server does not speak h2c; ServeTLS enables HTTP/2.
        builder = builder.http1_only();
    }
    builder
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Some(Duration::from_secs(10)));
    let _ = builder
        .serve_connection(hyper_util::rt::TokioIo::new(io), service)
        .await;
}

#[allow(deprecated)] // ring provider is flagged as lacking post-quantum support
fn build_tls_acceptor(
    cert_file: &str,
    key_file: &str,
) -> Result<tokio_rustls::TlsAcceptor, String> {
    use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    };
    ensure_tls_provider();
    let cert_pem = std::fs::read(cert_file).map_err(|e| format!("open {cert_file}: {e}"))?;
    let key_pem = std::fs::read(key_file).map_err(|e| format!("open {key_file}: {e}"))?;
    let certs: Vec<CertificateDer<'static>> = pem_blocks(&cert_pem, &["CERTIFICATE"])
        .into_iter()
        .map(|(_, der)| CertificateDer::from(der))
        .collect();
    if certs.is_empty() {
        return Err("tls: failed to find any PEM data in certificate input".to_string());
    }
    let mut keys = pem_blocks(
        &key_pem,
        &["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"],
    );
    let Some((label, der)) = keys.drain(..).next() else {
        return Err("tls: failed to find any PEM data in key input".to_string());
    };
    let key = match label.as_str() {
        "PRIVATE KEY" => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)),
        "RSA PRIVATE KEY" => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)),
        _ => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der)),
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// Extracts `(label, DER)` blocks for the wanted labels from a PEM file.
fn pem_blocks(data: &[u8], labels: &[&str]) -> Vec<(String, Vec<u8>)> {
    use base64::Engine as _;
    let text = String::from_utf8_lossy(data);
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("-----BEGIN ") else {
            continue;
        };
        let Some(label) = rest.strip_suffix("-----") else {
            continue;
        };
        let end_marker = format!("-----END {label}-----");
        let mut b64 = String::new();
        for l in lines.by_ref() {
            let l = l.trim();
            if l == end_marker {
                break;
            }
            b64.push_str(l);
        }
        if labels.contains(&label) {
            if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()) {
                out.push((label.to_string(), der));
            }
        }
    }
    out
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).ok();
        match term.as_mut() {
            Some(t) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = t.recv() => {}
                }
            }
            None => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
