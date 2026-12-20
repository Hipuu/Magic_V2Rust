//! Windows MessageBox dialogs (`messageBox` in `app_windows.go`).

pub const MESSAGE_BOX_CAPTION: &str = "Magic V2Ray";

/// Go: `MessageBoxW(0, text, "Magic V2Ray", 0x10)` (MB_ICONERROR | MB_OK,
/// no owner window). Non-Windows falls back to stderr.
pub fn message_box(text: &str) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
        let body = crate::ui::wide(text);
        let caption = crate::ui::wide(MESSAGE_BOX_CAPTION);
        // SAFETY: both strings are NUL-terminated UTF-16 buffers that outlive
        // the call; a null owner window is what Go's messageBox passes.
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                body.as_ptr(),
                caption.as_ptr(),
                MB_ICONERROR | MB_OK,
            );
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("{text}");
    }
}
