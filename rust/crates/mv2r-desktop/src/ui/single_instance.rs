//! Single-instance behaviour (`run()` in `app_windows.go`): a named mutex
//! `Local\MagicV2RayPC`; when another instance already holds it and its main
//! window exists, that window is shown/restored/foregrounded and this process
//! exits. The detection logic takes an injectable backend so it can be tested
//! without touching real windows or mutexes.

use crate::ui::{APP_TITLE, MUTEX_NAME};

/// Window handle wrapper used by the injectable backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WindowHandle(pub isize);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MutexOutcome {
    pub already_existed: bool,
}

/// ShowWindow commands used by Go (`ShowWindow(other, 5)`, `ShowWindow(other, 9)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShowCommand {
    /// SW_SHOW
    Show,
    /// SW_RESTORE
    Restore,
}

impl ShowCommand {
    pub fn raw(self) -> i32 {
        match self {
            ShowCommand::Show => 5,
            ShowCommand::Restore => 9,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstanceDecision {
    /// No other visible instance was found: continue starting normally.
    Primary,
    /// Another instance's window was shown and focused: exit successfully.
    SignaledExisting,
}

/// Injectable OS layer for the single-instance check.
pub trait SingleInstanceBackend {
    fn create_mutex(&mut self, name: &str) -> Result<MutexOutcome, String>;
    fn find_window(&mut self, title: &str) -> Option<WindowHandle>;
    fn show_window(&mut self, hwnd: WindowHandle, cmd: ShowCommand);
    fn set_foreground(&mut self, hwnd: WindowHandle);
}

/// Port of the check at the top of Go's `run()`:
///
/// ```text
/// CreateMutexW(0, 0, "Local\MagicV2RayPC") -> ERROR_ALREADY_EXISTS?
///   FindWindowW(title, title) != 0?
///     ShowWindow(other, 5); ShowWindow(other, 9); SetForegroundWindow(other); return
/// ```
///
/// Like Go, if the mutex already exists but no window is found (or the mutex
/// call fails for another reason), the process continues as primary.
pub fn acquire_or_signal<B: SingleInstanceBackend + ?Sized>(backend: &mut B) -> InstanceDecision {
    let already_exists = match backend.create_mutex(MUTEX_NAME) {
        Ok(outcome) => outcome.already_existed,
        Err(_) => false,
    };
    if already_exists {
        if let Some(other) = backend.find_window(APP_TITLE) {
            backend.show_window(other, ShowCommand::Show);
            backend.show_window(other, ShowCommand::Restore);
            backend.set_foreground(other);
            return InstanceDecision::SignaledExisting;
        }
    }
    InstanceDecision::Primary
}

/// Real Win32 backend. Keeps the mutex handle alive for as long as the value
/// lives (the caller stores it for the lifetime of the UI loop).
#[cfg(windows)]
pub struct Win32Backend {
    mutex: Option<windows_sys::Win32::Foundation::HANDLE>,
}

#[cfg(windows)]
impl Win32Backend {
    pub fn new() -> Self {
        Self { mutex: None }
    }
}

#[cfg(windows)]
impl Default for Win32Backend {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(windows)]
impl SingleInstanceBackend for Win32Backend {
    fn create_mutex(&mut self, name: &str) -> Result<MutexOutcome, String> {
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
        use windows_sys::Win32::System::Threading::CreateMutexW;

        let wname = crate::ui::wide(name);
        // SAFETY: `wname` is a NUL-terminated UTF-16 string valid for the call.
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wname.as_ptr()) };
        // GetLastError must be read immediately after CreateMutexW.
        let last = unsafe { GetLastError() };
        if handle.is_null() {
            return Err(format!("CreateMutexW failed: {last}"));
        }
        let already_existed = last == ERROR_ALREADY_EXISTS;
        self.mutex = Some(handle);
        Ok(MutexOutcome { already_existed })
    }

    fn find_window(&mut self, title: &str) -> Option<WindowHandle> {
        use windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW;

        let wtitle = crate::ui::wide(title);
        // Go searches FindWindowW(class="Magic V2Ray", title="Magic V2Ray")
        // because its window class is named after the title. Tao's window
        // class is tao's own, so search by title only, which also finds Go's
        // window and any hidden-in-tray Magic V2Ray window.
        // SAFETY: `wtitle` is a NUL-terminated UTF-16 string.
        let hwnd = unsafe { FindWindowW(std::ptr::null(), wtitle.as_ptr()) };
        if hwnd.is_null() {
            None
        } else {
            Some(WindowHandle(hwnd as isize))
        }
    }

    fn show_window(&mut self, hwnd: WindowHandle, cmd: ShowCommand) {
        use windows_sys::Win32::UI::WindowsAndMessaging::ShowWindow;

        // SAFETY: callers pass a handle returned by `find_window`.
        unsafe {
            ShowWindow(hwnd.0 as _, cmd.raw());
        }
    }

    fn set_foreground(&mut self, hwnd: WindowHandle) {
        use windows_sys::Win32::UI::WindowsAndMessaging::SetForegroundWindow;

        // SAFETY: callers pass a handle returned by `find_window`.
        unsafe {
            SetForegroundWindow(hwnd.0 as _);
        }
    }
}

#[cfg(windows)]
impl Drop for Win32Backend {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;

        if let Some(handle) = self.mutex.take() {
            // SAFETY: `handle` came from CreateMutexW and is closed once.
            unsafe {
                CloseHandle(handle);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct FakeBackend {
        mutex_error: bool,
        already_exists: bool,
        window: Option<WindowHandle>,
        log: Vec<String>,
    }

    impl SingleInstanceBackend for FakeBackend {
        fn create_mutex(&mut self, name: &str) -> Result<MutexOutcome, String> {
            self.log.push(format!("CreateMutex({name})"));
            if self.mutex_error {
                Err("access denied".to_string())
            } else {
                Ok(MutexOutcome {
                    already_existed: self.already_exists,
                })
            }
        }

        fn find_window(&mut self, title: &str) -> Option<WindowHandle> {
            self.log.push(format!("FindWindow({title})"));
            self.window
        }

        fn show_window(&mut self, hwnd: WindowHandle, cmd: ShowCommand) {
            self.log
                .push(format!("ShowWindow({},{})", hwnd.0, cmd.raw()));
        }

        fn set_foreground(&mut self, hwnd: WindowHandle) {
            self.log.push(format!("SetForegroundWindow({})", hwnd.0));
        }
    }

    #[test]
    fn fresh_mutex_is_primary_and_does_not_search_windows() {
        let mut b = FakeBackend::default();
        assert_eq!(acquire_or_signal(&mut b), InstanceDecision::Primary);
        assert_eq!(b.log, vec!["CreateMutex(Local\\MagicV2RayPC)"]);
    }

    #[test]
    fn existing_instance_window_is_shown_restored_and_focused() {
        let mut b = FakeBackend {
            already_exists: true,
            window: Some(WindowHandle(42)),
            ..Default::default()
        };
        assert_eq!(
            acquire_or_signal(&mut b),
            InstanceDecision::SignaledExisting
        );
        assert_eq!(
            b.log,
            vec![
                "CreateMutex(Local\\MagicV2RayPC)",
                "FindWindow(Magic V2Ray)",
                "ShowWindow(42,5)",
                "ShowWindow(42,9)",
                "SetForegroundWindow(42)",
            ]
        );
    }

    #[test]
    fn show_command_values_match_go_show_window_constants() {
        assert_eq!(ShowCommand::Show.raw(), 5); // SW_SHOW
        assert_eq!(ShowCommand::Restore.raw(), 9); // SW_RESTORE (Go passes 9)
    }

    #[test]
    fn existing_mutex_without_window_continues_as_primary() {
        let mut b = FakeBackend {
            already_exists: true,
            window: None,
            ..Default::default()
        };
        assert_eq!(acquire_or_signal(&mut b), InstanceDecision::Primary);
        assert_eq!(
            b.log,
            vec![
                "CreateMutex(Local\\MagicV2RayPC)",
                "FindWindow(Magic V2Ray)"
            ]
        );
    }

    #[test]
    fn mutex_creation_error_is_treated_as_primary_like_go() {
        let mut b = FakeBackend {
            mutex_error: true,
            already_exists: true,
            window: Some(WindowHandle(7)),
            ..Default::default()
        };
        assert_eq!(acquire_or_signal(&mut b), InstanceDecision::Primary);
        assert_eq!(b.log, vec!["CreateMutex(Local\\MagicV2RayPC)"]);
    }
}
