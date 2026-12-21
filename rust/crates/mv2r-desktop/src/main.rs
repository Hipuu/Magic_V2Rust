//! Magic V2Ray for PC (Rust): on Windows runs the WebUI in a native WebView2
//! window with a tray icon (no UI port opened); otherwise, or on Windows with
//! `-no-browser` / `-port`, serves the Android WebUI in remote mode behind the
//! browser guard on 127.0.0.1 and runs `xray-rs` with its own TUN.

use mv2r_desktop::cli::{self, CliAction, Options};
use mv2r_desktop::engine::{start_by_user, Engine};
use mv2r_desktop::geo::seed_geo;
use mv2r_desktop::net::{open_browser, physical_iface};
use mv2r_desktop::paths::{rand_hex, validate_webroot, Paths};
use mv2r_desktop::server::{guarded_router, AppState};
use mv2r_desktop::subupdate::sub_loop;
use mv2r_desktop::ui::{self, NativeOptions, RunMode};
use mv2r_desktop::util::create_dir_all_mode;
use std::io::Write;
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
    let mode = ui::select_mode(&opts, cfg!(windows));
    if let Err(e) = run(opts, mode) {
        ui::report_fatal(&e, mode);
        std::process::exit(1);
    }
}

fn run(opts: Options, mode: RunMode) -> Result<(), String> {
    let paths = Paths::new(
        opts.webroot.clone(),
        opts.data_dir.clone(),
        opts.xray_bin.clone(),
    );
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
        RunMode::Loopback => rt.block_on(async_main(paths, csrf, token, opts)),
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
) -> Result<(), String> {
    let engine = Engine::new(paths.clone());
    let state = Arc::new(AppState::new(paths.clone(), engine, csrf));
    let host_port = opts.host_port();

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
    let url = format!("http://{host_port}/?token={token}");
    println!("Magic V2Ray PC: {url}");
    println!("TUN needs root.");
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

    let app = guarded_router(state.clone(), host_port, token);
    let server = async move { axum::serve(listener, app).await.map_err(|e| e.to_string()) };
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
