//! Non-Windows stub for the native UI host. Go's `app_other.go` serves the
//! WebUI on loopback with the system browser, which `main` keeps doing;
//! `run_native` is never selected by `select_mode` off Windows.

use super::NativeOptions;

pub fn run_native(_options: NativeOptions) -> Result<(), String> {
    Err("the native window is only available on Windows".to_string())
}
