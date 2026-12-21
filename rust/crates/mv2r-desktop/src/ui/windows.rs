//! Windows-native UI host (port of `app_windows.go` and `tray_windows.go`):
//! a tao window with a wry/WebView2 child answering `magicv2ray://invalid/*`
//! in-process (origin `https://magicv2ray.invalid/` on WebView2, like Go)
//! through the same router as the loopback server (no UI TCP port is opened),
//! plus a tray icon whose left click reopens the window and whose right click
//! shows a fresh menu built from the current engine/autostart state.

use super::{
    autostart, dialogs, single_instance, tray, webview, webview2, NativeOptions, APP_SCHEME,
    APP_TITLE, APP_URL, WEBVIEW2_DOWNLOAD_URL, WEBVIEW2_REQUIRED_MESSAGE,
};
use crate::engine::{start_by_user, stop_by_user, Engine, State};
use crate::net::{open_browser, physical_iface};
use crate::server::AppState;
use crate::subupdate::sub_loop;
use std::sync::Arc;
use std::time::Duration;
use tao::dpi::PhysicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::platform::windows::WindowExtWindows;
use tao::window::{Window, WindowBuilder};
use tray_icon::menu::{CheckMenuItem, ContextMenu, Menu, MenuEvent, MenuItem};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use wry::{
    PermissionKind, PermissionResponse, WebContext, WebView, WebViewBuilder,
    WebViewBuilderExtWindows,
};

// Go's CreateWindowExW(..., 1100, 800, ...) uses physical pixels, not DPI
// scaled logical pixels, so the window has the same size at every scale.
const WINDOW_WIDTH: u32 = 1100;
const WINDOW_HEIGHT: u32 = 800;
const APP_ICON: &[u8] = include_bytes!("../../assets/app.ico");
const TRAY_ICON_SIZE: u32 = 32;
const WINDOW_ICON_SIZE: u32 = 64;

/// Events delivered to the tao event loop from other threads/callbacks.
enum UserEvent {
    Tray(TrayIconEvent),
    ShowError(String),
}

/// Go `showMainWindow`: ShowWindow(SW_SHOW), ShowWindow(SW_RESTORE),
/// SetForegroundWindow. Called straight on Win32 (like Go) so show/hide stays
/// correct even when another process showed the window through the
/// single-instance signal while tao still considered it hidden.
fn show_window_raw(window: &Window) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };

    let hwnd = window.hwnd() as _;
    // SAFETY: `hwnd` is the live top-level window handle of this UI thread.
    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        ShowWindow(hwnd, SW_RESTORE); // Go passes 9 (SW_RESTORE)
        SetForegroundWindow(hwnd);
    }
}

/// Go `WM_CLOSE`: ShowWindow(hwnd, SW_HIDE), keeping the app in the tray.
fn hide_window_raw(window: &Window) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE};

    let hwnd = window.hwnd() as _;
    // SAFETY: `hwnd` is the live top-level window handle of this UI thread.
    unsafe {
        ShowWindow(hwnd, SW_HIDE);
    }
}

/// Everything owned by the UI thread for the lifetime of the event loop.
struct Ui {
    window: Window,
    state: Arc<AppState>,
    runtime: tokio::runtime::Handle,
    proxy: EventLoopProxy<UserEvent>,
    tray: Option<TrayIcon>,
    tray_state: tray::TrayState,
    // Keep the WebView, its context and the single-instance mutex handle alive
    // for as long as the event loop runs.
    _webview: WebView,
    _web_context: WebContext,
    _instance: single_instance::Win32Backend,
}

impl Ui {
    /// Runs tray/window commands. Returns true when the event loop must exit.
    fn execute(&mut self, commands: &[tray::TrayCommand]) -> bool {
        for cmd in commands {
            match cmd {
                tray::TrayCommand::ShowWindow => show_window_raw(&self.window),
                tray::TrayCommand::HideWindow => hide_window_raw(&self.window),
                tray::TrayCommand::StartEngine => {
                    let state = self.state.clone();
                    let proxy = self.proxy.clone();
                    self.runtime.spawn(async move {
                        if let Err(e) = start_by_user(&state.engine, &state.paths).await {
                            let _ = proxy.send_event(UserEvent::ShowError(e));
                        }
                    });
                }
                tray::TrayCommand::StopEngine => {
                    let state = self.state.clone();
                    self.runtime.spawn(async move {
                        stop_by_user(&state.engine, &state.paths).await;
                    });
                }
                tray::TrayCommand::SetAutostart { on } => {
                    let on = *on;
                    let proxy = self.proxy.clone();
                    // Go runs setAutostart in a goroutine; the blocking
                    // schtasks/powershell calls stay off the UI thread.
                    self.runtime.spawn_blocking(move || {
                        if let Err(e) = autostart::set_autostart(on) {
                            let _ = proxy.send_event(UserEvent::ShowError(
                                autostart::startup_task_error(&e),
                            ));
                        }
                    });
                }
                tray::TrayCommand::Exit => {
                    // Go: core.stop(); tray(2); DestroyWindow(hwnd). core.stop()
                    // keeps the autoconnect marker for the next -tray start.
                    self.runtime.block_on(self.state.engine.stop());
                    self.tray.take();
                    return true;
                }
            }
        }
        false
    }

    /// Right click on the tray icon (`WM_RBUTTONUP` -> `trayMenu`).
    fn open_tray_menu(&mut self) -> bool {
        // Go queries core.status() and autostartOn() every time the menu opens.
        self.tray_state
            .set_running(self.state.engine.status() == State::Running);
        self.tray_state.set_autostart(autostart::is_on());
        let menu = self.tray_state.menu();
        let Some(selected) = show_tray_menu(&self.window, &menu) else {
            return false;
        };
        let commands = self.tray_state.select(&menu, selected);
        self.execute(&commands)
    }

    /// Returns true when the event loop must exit.
    fn handle_event(&mut self, event: Event<'_, UserEvent>) -> bool {
        match event {
            // Go WM_CLOSE: ShowWindow(hwnd, SW_HIDE) — keep running in the tray.
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                let commands = self.tray_state.on_close_requested();
                self.execute(&commands)
            }
            Event::UserEvent(UserEvent::Tray(TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            })) => {
                let commands = self.tray_state.on_left_click();
                self.execute(&commands)
            }
            Event::UserEvent(UserEvent::Tray(TrayIconEvent::Click {
                button: MouseButton::Right,
                button_state: MouseButtonState::Up,
                ..
            })) => self.open_tray_menu(),
            Event::UserEvent(UserEvent::ShowError(msg)) => {
                dialogs::message_box(&msg);
                false
            }
            _ => false,
        }
    }
}

/// Native Windows entry point. Mirrors `run()` in `app_windows.go`.
pub fn run_native(options: NativeOptions) -> Result<(), String> {
    let NativeOptions {
        paths,
        csrf,
        opts,
        runtime,
        ..
    } = options;

    // 1. Single instance: if another copy owns the mutex and its window
    //    exists, focus it and exit 0.
    let mut instance = single_instance::Win32Backend::new();
    if single_instance::acquire_or_signal(&mut instance)
        == single_instance::InstanceDecision::SignaledExisting
    {
        return Ok(());
    }

    // 2. WebView2 Runtime must be installed; otherwise point the user at the
    //    download page and exit 0.
    if !webview2::runtime_installed() {
        dialogs::message_box(WEBVIEW2_REQUIRED_MESSAGE);
        open_browser(WEBVIEW2_DOWNLOAD_URL);
        return Ok(());
    }

    // Same setup as the loopback path: engine supervisor + subscription loop.
    let state = Arc::new(AppState::new(
        paths.clone(),
        Engine::new(paths.clone()),
        csrf.clone(),
    ));
    let ring = state.engine.ring();
    runtime.spawn(sub_loop(
        paths.data_dir.clone(),
        ring,
        Duration::from_secs(90),
        Duration::from_secs(3600),
    ));

    let mut loop_builder = EventLoopBuilder::<UserEvent>::with_user_event();
    let event_loop = loop_builder.build();
    let proxy = event_loop.create_proxy();

    let window_icon = {
        let (rgba, w, h) = icon_rgba(WINDOW_ICON_SIZE)?;
        tao::window::Icon::from_rgba(rgba, w, h).map_err(|e| e.to_string())?
    };
    let window = match WindowBuilder::new()
        .with_title(APP_TITLE)
        .with_inner_size(PhysicalSize::new(WINDOW_WIDTH, WINDOW_HEIGHT))
        .with_visible(false)
        .with_window_icon(Some(window_icon))
        .build(&event_loop)
    {
        Ok(w) => w,
        Err(_) => {
            // Go: messageBox("Cannot create the window."); return.
            dialogs::message_box("Cannot create the window.");
            return Ok(());
        }
    };

    // 3. Tray icon. Clicks are forwarded to the event loop; the menu is built
    //    on demand in `open_tray_menu` (Go builds it in trayMenu()).
    let tray_proxy = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |event| {
        let _ = tray_proxy.send_event(UserEvent::Tray(event));
    }));
    let (rgba, w, h) = icon_rgba(TRAY_ICON_SIZE)?;
    let tray_image = tray_icon::Icon::from_rgba(rgba, w, h).map_err(|e| e.to_string())?;
    let tray_icon = TrayIconBuilder::new()
        .with_tooltip(APP_TITLE)
        .with_icon(tray_image)
        .with_menu_on_left_click(false)
        .with_menu_on_right_click(false)
        .build()
        .map_err(|e| format!("Cannot create the tray icon: {e}"))?;

    // 4. WebView2 child: serves magicv2ray://invalid/* in-process (origin
    //    https://magicv2ray.invalid/, no TCP port), with the same static files,
    //    REST API and clipboard-read permission as Go's serve().
    let mut web_context = WebContext::new(Some(paths.data_dir.join("webview2")));
    let proto_state = state.clone();
    let proto_csrf = csrf.clone();
    let proto_runtime = runtime.clone();
    let webview = WebViewBuilder::new_with_web_context(&mut web_context)
        .with_https_scheme(true)
        .with_asynchronous_custom_protocol(
            APP_SCHEME.to_string(),
            move |_webview_id, request, responder| {
                let state = proto_state.clone();
                let csrf = proto_csrf.clone();
                proto_runtime.spawn(async move {
                    let response = serve_wry_request(&state, &csrf, request).await;
                    responder.respond(response);
                });
            },
        )
        .with_permission_handler(|kind| match kind {
            PermissionKind::ClipboardRead => PermissionResponse::Allow,
            _ => PermissionResponse::Default,
        })
        .with_url(APP_URL)
        .build(&window)
        .map_err(|e| format!("Cannot create the WebView2 view: {e}"))?;

    // 4b. WM_ENDSESSION: tao's own window procedure exits the process directly
    //     inside WM_ENDSESSION, so subclass the window to stop the engine
    //     first (Go's wndProc: `if w != 0 { core.stop() }`).
    install_end_session_hook(&window, state.clone(), runtime.clone());

    // 5. Startup: normal start shows the window; -tray stays hidden and
    //    reconnects only when the autoconnect marker is present.
    let plan = tray::startup_plan(opts.tray, paths.marker().exists());
    if plan.show_window {
        show_window_raw(&window);
    }
    if plan.autoconnect {
        let auto_state = state.clone();
        let auto_proxy = proxy.clone();
        runtime.spawn(async move {
            // The network may not be ready right after logon (Go waits up to
            // 12 * 5 s for physicalIface()).
            for _ in 0..12 {
                let iface = tokio::task::spawn_blocking(physical_iface)
                    .await
                    .unwrap_or_default();
                if !iface.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            if let Err(e) = start_by_user(&auto_state.engine, &auto_state.paths).await {
                let _ = auto_proxy.send_event(UserEvent::ShowError(e));
            }
        });
    }

    let mut ui = Ui {
        window,
        state,
        runtime,
        proxy,
        tray: Some(tray_icon),
        tray_state: tray::TrayState::new(opts.tray),
        _webview: webview,
        _web_context: web_context,
        _instance: instance,
    };

    // tao's `run` never returns: it exits the process with the ControlFlow
    // code after LoopDestroyed, so the Exit command performs the cleanup
    // (engine stop + tray removal) before setting ControlFlow::Exit.
    event_loop.run(move |event, _elwt, control_flow| {
        *control_flow = ControlFlow::Wait;
        if ui.handle_event(event) {
            *control_flow = ControlFlow::ExitWithCode(0);
        }
    });
}

/// State for the `WM_ENDSESSION` window-procedure hook (one window per
/// process, so a single static slot is enough; the callback itself cannot
/// capture Rust values).
#[cfg(windows)]
struct EndSessionHook {
    state: Arc<AppState>,
    runtime: tokio::runtime::Handle,
    prev_wndproc: windows_sys::Win32::UI::WindowsAndMessaging::WNDPROC,
}

#[cfg(windows)]
static END_SESSION_HOOK: std::sync::Mutex<Option<EndSessionHook>> = std::sync::Mutex::new(None);

/// Go's `case wmEndSession: if w != 0 { core.stop() }`.
pub(crate) fn endsession_stops_engine(wparam: usize) -> bool {
    wparam != 0
}

#[cfg(windows)]
unsafe extern "system" fn end_session_wndproc(
    hwnd: windows_sys::Win32::Foundation::HWND,
    msg: u32,
    wparam: windows_sys::Win32::Foundation::WPARAM,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::LRESULT {
    use windows_sys::Win32::UI::WindowsAndMessaging::{DefWindowProcW, WM_ENDSESSION};

    if msg == WM_ENDSESSION && endsession_stops_engine(wparam) {
        let target = END_SESSION_HOOK
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|h| (h.state.clone(), h.runtime.clone())));
        if let Some((state, runtime)) = target {
            // Runs on the UI thread, like Go's core.stop() inside wndProc:
            // block until the engine has stopped so routes/DNS are cleaned up
            // before tao's procedure calls ExitProcess.
            runtime.block_on(state.engine.stop());
        }
    }
    let prev = END_SESSION_HOOK
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().and_then(|h| h.prev_wndproc));
    match prev {
        Some(proc) => proc(hwnd, msg, wparam, lparam),
        None => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Subclasses the tao window procedure to intercept `WM_ENDSESSION`.
#[cfg(windows)]
fn install_end_session_hook(
    window: &Window,
    state: Arc<AppState>,
    runtime: tokio::runtime::Handle,
) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetWindowLongPtrW, SetWindowLongPtrW, GWLP_WNDPROC, WNDPROC,
    };

    let hwnd = window.hwnd() as _;
    // SAFETY: `hwnd` is the live top-level window handle of this UI thread.
    let prev_raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_WNDPROC) };
    if prev_raw == 0 {
        return;
    }
    // SAFETY: the value came from GWLP_WNDPROC of a live window, so it is a
    // valid window procedure pointer.
    let prev: WNDPROC = unsafe { std::mem::transmute::<isize, WNDPROC>(prev_raw) };
    let new_proc: WNDPROC = Some(end_session_wndproc);
    if let (Ok(mut guard), Some(new_proc)) = (END_SESSION_HOOK.lock(), new_proc) {
        *guard = Some(EndSessionHook {
            state,
            runtime,
            prev_wndproc: prev,
        });
        // SAFETY: `hwnd` is live, `new_proc` is our extern "system" function
        // with the WNDPROC signature and lives for the rest of the process.
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_WNDPROC, new_proc as *const () as isize);
        }
    }
}

/// Builds a fresh context menu (Go's `trayMenu`) and returns the chosen item.
fn show_tray_menu(window: &Window, menu: &tray::TrayMenu) -> Option<tray::TrayMenuId> {
    // Drop any stale selection events before tracking the new popup.
    while MenuEvent::receiver().try_recv().is_ok() {}

    let item = |id: tray::TrayMenuId| menu.item(id);
    let open = item(tray::TrayMenuId::Open)?;
    let toggle = item(tray::TrayMenuId::ToggleProxy)?;
    let auto = item(tray::TrayMenuId::Autostart)?;
    let exit = item(tray::TrayMenuId::Exit)?;

    let open_item = MenuItem::with_id(open.id.raw().to_string(), open.label, true, None);
    let toggle_item = MenuItem::with_id(toggle.id.raw().to_string(), toggle.label, true, None);
    let auto_item = CheckMenuItem::with_id(
        auto.id.raw().to_string(),
        auto.label,
        true,
        auto.checked,
        None,
    );
    let exit_item = MenuItem::with_id(exit.id.raw().to_string(), exit.label, true, None);

    let muda_menu = Menu::new();
    muda_menu
        .append_items(&[&open_item, &toggle_item, &auto_item, &exit_item])
        .ok()?;

    // SAFETY: `hwnd` is the live window handle created on this UI thread;
    // muda's popup blocks until an item is chosen or the menu is dismissed.
    let selected = unsafe { muda_menu.show_context_menu_for_hwnd(window.hwnd(), None) };
    if !selected {
        return None;
    }
    let event = MenuEvent::receiver().try_recv().ok()?;
    event
        .id
        .0
        .parse::<u32>()
        .ok()
        .and_then(tray::TrayMenuId::from_raw)
}

/// Adapts a wry custom-protocol request to the in-process bridge. Like Go's
/// `serve`, only `Content-Type` and `X-MV-CSRF` are forwarded from the
/// WebView2 request.
async fn serve_wry_request(
    state: &Arc<AppState>,
    csrf: &str,
    req: wry::http::Request<Vec<u8>>,
) -> wry::http::Response<Vec<u8>> {
    let (parts, body) = req.into_parts();
    let mut builder = axum::http::Request::builder()
        .method(parts.method.as_str())
        .uri(parts.uri.to_string());
    for name in ["content-type", "x-mv-csrf"] {
        if let Some(value) = parts.headers.get(name).and_then(|v| v.to_str().ok()) {
            builder = builder.header(name, value);
        }
    }
    let request = builder.body(body).unwrap_or_else(|_| {
        axum::http::Request::builder()
            .method("GET")
            .uri("/")
            .body(Vec::new())
            .expect("static request")
    });
    let response = webview::serve_request(state, csrf, request).await;

    let (parts, body) = response.into_parts();
    let mut builder = wry::http::Response::builder().status(parts.status.as_u16());
    for (name, value) in parts.headers.iter() {
        builder = builder.header(name.as_str(), value.as_bytes());
    }
    builder.body(body).unwrap_or_else(|_| {
        wry::http::Response::builder()
            .status(500)
            .body(Vec::new())
            .expect("static response")
    })
}

/// Decodes an icon entry from the embedded `app.ico` (copied from the Go PC
/// edition) into RGBA pixels for tao/tray-icon.
fn icon_rgba(size: u32) -> Result<(Vec<u8>, u32, u32), String> {
    let dir = ico::IconDir::read(std::io::Cursor::new(APP_ICON)).map_err(|e| e.to_string())?;
    let entries = dir.entries();
    if entries.is_empty() {
        return Err("app.ico has no entries".to_string());
    }
    // ICO stores 256 as 0.
    let entry_size = |e: &ico::IconDirEntry| {
        let w = e.width();
        if w == 0 {
            256
        } else {
            w
        }
    };
    let entry = entries
        .iter()
        .find(|e| entry_size(e) == size)
        .or_else(|| {
            entries
                .iter()
                .filter(|e| entry_size(e) >= size)
                .min_by_key(|e| entry_size(e))
        })
        .or_else(|| entries.iter().max_by_key(|e| entry_size(e)))
        .ok_or_else(|| "app.ico has no entries".to_string())?;
    let image = entry.decode().map_err(|e| e.to_string())?;
    Ok((image.rgba_data().to_vec(), image.width(), image.height()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endsession_wparam_matches_go() {
        // WM_ENDSESSION wParam FALSE (shutdown canceled) does not stop the
        // engine; TRUE stops it before tao exits.
        assert!(!endsession_stops_engine(0));
        assert!(endsession_stops_engine(1));
        assert_eq!(WINDOW_WIDTH, 1100);
        assert_eq!(WINDOW_HEIGHT, 800);
    }

    #[test]
    fn embedded_icon_decodes_to_requested_sizes() {
        let (rgba, w, h) = icon_rgba(32).unwrap();
        assert_eq!((w, h), (32, 32));
        assert_eq!(rgba.len(), 32 * 32 * 4);
        let (rgba, w, h) = icon_rgba(64).unwrap();
        assert_eq!((w, h), (64, 64));
        assert_eq!(rgba.len(), 64 * 64 * 4);
        // Sizes not present in the .ico fall back to the nearest larger entry.
        let (_, w, h) = icon_rgba(33).unwrap();
        assert!(w >= 33 && h >= 33);
        // The icon is decodable by both tray-icon and tao helpers.
        let (rgba, w, h) = icon_rgba(32).unwrap();
        assert!(tray_icon::Icon::from_rgba(rgba.clone(), w, h).is_ok());
        assert!(tao::window::Icon::from_rgba(rgba, w, h).is_ok());
    }

    struct BridgeState {
        _dir: tempfile::TempDir,
        state: Arc<AppState>,
    }

    fn bridge_state() -> BridgeState {
        let dir = tempfile::tempdir().unwrap();
        let webroot = dir.path().join("webroot");
        let data = dir.path().join("data");
        std::fs::create_dir_all(&webroot).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(
            webroot.join("index.html"),
            "<html>\n<script type=\"module\" src=\"loader.js\"></script>\n</html>\n",
        )
        .unwrap();
        let paths = crate::paths::Paths::new(&webroot, &data, dir.path().join("xray-rs"));
        let state = Arc::new(AppState::new(paths.clone(), Engine::new(paths), "csrf-wry"));
        BridgeState { _dir: dir, state }
    }

    #[tokio::test]
    async fn wry_bridge_serves_index_and_enforces_csrf_like_go_serve() {
        let env = bridge_state();
        let req = wry::http::Request::builder()
            .method("GET")
            .uri("magicv2ray://invalid/index.html")
            .body(Vec::new())
            .unwrap();
        let res = serve_wry_request(&env.state, "csrf-wry", req).await;
        assert_eq!(res.status().as_u16(), 200);
        assert_eq!(res.headers().get("cache-control").unwrap(), "no-store");
        assert_eq!(
            res.headers().get("content-type").unwrap(),
            "text/html; charset=utf-8"
        );
        let body = String::from_utf8(res.into_body()).unwrap();
        assert!(body.contains("loader.js"));
        assert!(!body.contains("remote-shim.js"));

        // Non-GET without X-MV-CSRF -> 403, empty body, no content type.
        let req = wry::http::Request::builder()
            .method("POST")
            .uri("magicv2ray://invalid/api/proxy/stop")
            .header("Content-Type", "application/json")
            .body(b"{}".to_vec())
            .unwrap();
        let res = serve_wry_request(&env.state, "csrf-wry", req).await;
        assert_eq!(res.status().as_u16(), 403);
        assert_eq!(res.headers().get("cache-control").unwrap(), "no-store");
        assert!(res.headers().get("content-type").is_none());
        assert!(res.into_body().is_empty());

        // With the forwarded CSRF header the API handler runs.
        let req = wry::http::Request::builder()
            .method("POST")
            .uri("magicv2ray://invalid/api/proxy/stop")
            .header("Content-Type", "application/json")
            .header("X-MV-CSRF", "csrf-wry")
            .body(b"{}".to_vec())
            .unwrap();
        let res = serve_wry_request(&env.state, "csrf-wry", req).await;
        assert_eq!(res.status().as_u16(), 200);
        assert_eq!(
            res.headers().get("content-type").unwrap(),
            "application/json"
        );
        let body = String::from_utf8(res.into_body()).unwrap();
        assert!(body.contains("\"ok\":true"), "{body}");
    }
}
