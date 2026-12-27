//! Native Windows UI (port of `app_windows.go` / `tray_windows.go`):
//! WebView2 window served entirely in-process, tray icon with menu,
//! single-instance mutex, "Start with Windows" scheduled task and MessageBox
//! dialogs. The pure decision/state logic lives in cross-platform submodules so
//! it can be unit-tested without opening any window; `windows` contains the
//! real Win32/WebView2/tray implementation, `other` is the non-Windows stub
//! (those platforms keep the loopback browser mode of `app_other.go`).

use crate::cli::Options;
use crate::paths::Paths;

pub mod autostart;
pub mod dialogs;
pub mod single_instance;
pub mod tray;
pub mod webview;
pub mod webview2;

#[cfg(not(windows))]
pub mod other;
#[cfg(windows)]
pub mod windows;

#[cfg(not(windows))]
pub use other::run_native;
#[cfg(windows)]
pub use windows::run_native;

pub const APP_TITLE: &str = "Magic V2Ray";
pub const APP_SCHEME: &str = "magicv2ray";
/// Custom-protocol URL loaded by the WebView on Windows. With
/// `with_https_scheme(true)`, wry maps `magicv2ray://invalid/...` to
/// `https://magicv2ray.invalid/...` on WebView2 and reroutes it in-process, so
/// no UI TCP port is opened and the page origin is exactly Go's fake origin
/// `https://magicv2ray.invalid/` (`.invalid` can never resolve on a network).
pub const APP_URL: &str = "magicv2ray://invalid/index.html";
pub const MUTEX_NAME: &str = "Local\\MagicV2RayPC";
pub const WEBVIEW2_DOWNLOAD_URL: &str = "https://developer.microsoft.com/microsoft-edge/webview2/";
pub const WEBVIEW2_REQUIRED_MESSAGE: &str =
    "Microsoft Edge WebView2 Runtime is required. The download page will open.";

/// Which UI host the desktop binary should start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    /// Windows default: native WebView2 window + tray icon; no UI TCP port.
    Native,
    /// Loopback HTTP server on 127.0.0.1 with the browser guard, optionally
    /// opening the system browser. Non-Windows default; on Windows selected by
    /// `-no-browser` or an explicit `-port` (headless escape hatch).
    Loopback,
}

/// Windows mode selection. `-tray` keeps the native window host (it only
/// changes startup: hidden in the tray plus autoconnect). `-no-browser` and an
/// explicit `-port` select the loopback server. Other platforms always use the
/// loopback host, like Go's `app_other.go`.
pub fn select_mode(opts: &Options, is_windows: bool) -> RunMode {
    if !is_windows {
        return RunMode::Loopback;
    }
    if opts.no_browser
        || opts.port_explicit
        || opts.listen != "127.0.0.1"
        || !opts.cert.is_empty()
        || !opts.key.is_empty()
    {
        return RunMode::Loopback;
    }
    RunMode::Native
}

/// Where fatal startup errors are reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatalChannel {
    /// MessageBox (native Windows UI, like Go's `fatal`).
    MessageBox,
    /// stderr (headless/loopback mode, and non-Windows).
    Stderr,
}

pub fn fatal_channel(mode: RunMode, is_windows: bool) -> FatalChannel {
    if is_windows && mode == RunMode::Native {
        FatalChannel::MessageBox
    } else {
        FatalChannel::Stderr
    }
}

/// Report a fatal error (`fatal` in app_windows.go / app_other.go):
/// MessageBox when running the native Windows UI, stderr otherwise.
pub fn report_fatal(msg: &str, mode: RunMode) {
    match fatal_channel(mode, cfg!(windows)) {
        FatalChannel::MessageBox => dialogs::message_box(msg),
        FatalChannel::Stderr => eprintln!("{msg}"),
    }
}

/// Settings needed by the native Windows host, assembled by `main`.
pub struct NativeOptions {
    pub paths: Paths,
    pub csrf: String,
    pub token: String,
    pub opts: Options,
    pub runtime: tokio::runtime::Handle,
}

#[cfg(windows)]
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{self, Defaults};
    use std::path::PathBuf;

    fn defaults() -> Defaults {
        Defaults {
            webroot: PathBuf::from("/w"),
            data_dir: PathBuf::from("/d"),
            xray_bin: PathBuf::from("/x"),
            port: 8970,
        }
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn parsed(list: &[&str]) -> Options {
        cli::parse(&args(list), &defaults(), "prog").unwrap()
    }

    #[test]
    fn windows_default_is_native_window() {
        assert_eq!(select_mode(&parsed(&[]), true), RunMode::Native);
    }

    #[test]
    fn tray_flag_keeps_native_window_mode() {
        let o = parsed(&["-tray"]);
        assert!(o.tray);
        assert_eq!(select_mode(&o, true), RunMode::Native);
        // Startup semantics of -tray are decided by tray::startup_plan.
        let hidden = tray::startup_plan(o.tray, false);
        assert!(!hidden.show_window);
        assert!(!hidden.autoconnect);
        let hidden_marker = tray::startup_plan(o.tray, true);
        assert!(!hidden_marker.show_window);
        assert!(hidden_marker.autoconnect);
    }

    #[test]
    fn no_browser_and_explicit_port_are_the_windows_loopback_escape_hatch() {
        let o = parsed(&["-no-browser"]);
        assert_eq!(select_mode(&o, true), RunMode::Loopback);

        let o = parsed(&["-port", "9001"]);
        assert!(o.port_explicit);
        assert_eq!(select_mode(&o, true), RunMode::Loopback);

        let o = parsed(&["-port", "9001", "-no-browser"]);
        assert_eq!(select_mode(&o, true), RunMode::Loopback);

        // -port + -tray on Windows still selects loopback (tray only affects
        // the hidden start and autoconnect behaviour there).
        let o = parsed(&["-port=9001", "-tray"]);
        assert_eq!(select_mode(&o, true), RunMode::Loopback);

        // Server-mode flags also select the loopback HTTP server on Windows.
        let o = parsed(&["-listen", "0.0.0.0"]);
        assert_eq!(select_mode(&o, true), RunMode::Loopback);
        let o = parsed(&["-cert", "c.pem", "-key", "k.pem"]);
        assert_eq!(select_mode(&o, true), RunMode::Loopback);
    }

    #[test]
    fn non_windows_always_uses_loopback() {
        assert_eq!(select_mode(&parsed(&[]), false), RunMode::Loopback);
        assert_eq!(select_mode(&parsed(&["-tray"]), false), RunMode::Loopback);
        assert_eq!(
            select_mode(&parsed(&["-no-browser"]), false),
            RunMode::Loopback
        );
        assert_eq!(
            select_mode(&parsed(&["-port", "8970"]), false),
            RunMode::Loopback
        );
    }

    #[test]
    fn webview_origin_matches_go_magicv2ray_invalid() {
        // wry's WebView2 https workaround turns `<scheme>://<host>/...` into
        // `https://<scheme>.<host>/...`; assert that equals Go's appOrigin.
        assert_eq!(APP_SCHEME, "magicv2ray");
        assert_eq!(APP_URL, "magicv2ray://invalid/index.html");
        let after_scheme = APP_URL.split_once("://").unwrap().1;
        let (authority, _) = after_scheme.split_once('/').unwrap();
        let origin = format!("https://{}.{}", APP_SCHEME, authority);
        assert_eq!(origin, "https://magicv2ray.invalid");
    }

    #[test]
    fn fatal_channel_uses_message_box_only_for_native_windows_ui() {
        assert_eq!(
            fatal_channel(RunMode::Native, true),
            FatalChannel::MessageBox
        );
        assert_eq!(fatal_channel(RunMode::Loopback, true), FatalChannel::Stderr);
        assert_eq!(fatal_channel(RunMode::Native, false), FatalChannel::Stderr);
        assert_eq!(
            fatal_channel(RunMode::Loopback, false),
            FatalChannel::Stderr
        );
    }
}
