//! Microsoft Edge WebView2 Runtime detection, a port of the check Go performs
//! through `webviewloader.GetAvailableCoreWebView2BrowserVersionString("")`
//! (`findInstalledClientDll` in go-webview2): look at the EdgeUpdate
//! ClientState keys for the stable/beta/dev/canary channels (HKLM then HKCU,
//! 32-bit registry view), read the `EBWebView` folder, require version
//! >= 86.0.616.0 and the matching architecture's embedded browser DLL.

use std::path::{Path, PathBuf};

/// Channel UUIDs in go-webview2 probe order: stable, beta, dev, canary.
pub const WEBVIEW2_GUIDS: [&str; 4] = [
    "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
    "{2CD8A007-E189-409D-A2C8-9AF4EF3C72AA}",
    "{0D50BFEC-CD6A-4F9A-964C-C7416E3ACB10}",
    "{65C35B14-6C1D-4122-AC46-7148CC9D6497}",
];

/// kMinimumCompatibleVersion = "86.0.616.0".
pub const MIN_VERSION: [u32; 4] = [86, 0, 616, 0];

#[cfg(windows)]
const CLIENT_STATE_KEY: &str = "Software\\Microsoft\\EdgeUpdate\\ClientState\\";

/// Go's `parseVersion` (without the optional channel suffix): split on '.',
/// at most four components, each parsed as a signed 32-bit int; missing
/// trailing components are 0.
pub fn parse_version(s: &str) -> Option<[u32; 4]> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    let mut out = [0u32; 4];
    for (i, part) in parts.iter().enumerate() {
        let v: i32 = part.parse().ok()?;
        if v < 0 {
            return None;
        }
        out[i] = v as u32;
    }
    Some(out)
}

/// Version strings may carry a channel suffix ("120.0.2210.91 beta"); Go
/// strips everything after the first space before parsing.
pub fn parse_browser_version(s: &str) -> Option<[u32; 4]> {
    let v = match s.find(' ') {
        Some(i) if i > 0 => &s[..i],
        _ => s,
    };
    parse_version(v)
}

/// True when the version string parses and is >= 86.0.616.0.
pub fn supported_version_string(s: &str) -> bool {
    parse_browser_version(s).is_some_and(|v| v >= MIN_VERSION)
}

/// The `EBWebView` registry value points at the installed version directory
/// (e.g. `C:\Program Files (x86)\Microsoft\EdgeWebView\Application\159.0.4402.72`);
/// the version is its basename.
pub fn version_from_folder(folder: &str) -> Option<[u32; 4]> {
    // Registry paths are Windows paths; handle both separators regardless of
    // the host platform so this pure helper is testable everywhere.
    let trimmed = folder.trim_end_matches(['\\', '/']);
    let base = trimmed.rsplit(['\\', '/']).next().unwrap_or("");
    if base.is_empty() {
        return None;
    }
    parse_browser_version(base)
}

pub fn arch_dir() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        "x64"
    }
    #[cfg(target_arch = "aarch64")]
    {
        "arm64"
    }
    #[cfg(target_arch = "x86")]
    {
        "x86"
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")))]
    {
        "x64"
    }
}

/// `<folder>\EBWebView\<arch>\EmbeddedBrowserWebView.dll`.
pub fn client_dll_path(folder: &Path) -> PathBuf {
    folder
        .join("EBWebView")
        .join(arch_dir())
        .join("EmbeddedBrowserWebView.dll")
}

/// Go's check for one registry `EBWebView` value: non-empty folder, supported
/// version derived from the basename, and the embedded browser DLL present.
pub fn folder_has_runtime(folder: &str) -> bool {
    if folder.is_empty() {
        return false;
    }
    let Some(version) = version_from_folder(folder) else {
        return false;
    };
    if version < MIN_VERSION {
        return false;
    }
    client_dll_path(Path::new(folder)).is_file()
}

/// Is a supported WebView2 Runtime installed? (Go:
/// `GetAvailableCoreWebView2BrowserVersionString("")` returning no error.)
#[cfg(windows)]
pub fn runtime_installed() -> bool {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    for guid in WEBVIEW2_GUIDS {
        let subkey = format!("{CLIENT_STATE_KEY}{guid}");
        for root in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
            if let Some(folder) = read_registry_string(root, &subkey, "EBWebView") {
                if folder_has_runtime(&folder) {
                    return true;
                }
            }
        }
    }
    false
}

/// Reads a REG_SZ value with the WOW64_32KEY view (go-webview2 opens
/// `registry.READ | registry.WOW64_32KEY`). Missing keys/values return None.
#[cfg(windows)]
fn read_registry_string(
    root: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
    value_name: &str,
) -> Option<String> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_READ, KEY_WOW64_32KEY, REG_SZ,
    };

    let subkey_w = crate::ui::wide(subkey);
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: `subkey_w` is a valid NUL-terminated UTF-16 string, `key` is a
    // valid out pointer, and the key is closed before returning.
    let status = unsafe {
        RegOpenKeyExW(
            root,
            subkey_w.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_32KEY,
            &mut key,
        )
    };
    if status != 0 || key.is_null() {
        return None;
    }

    let value_w = crate::ui::wide(value_name);
    let mut ty: u32 = 0;
    let mut size: u32 = 0;
    // SAFETY: queries the value type/size with a null data pointer as allowed.
    let status = unsafe {
        RegQueryValueExW(
            key,
            value_w.as_ptr(),
            std::ptr::null(),
            &mut ty,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    let mut out = None;
    if status == 0 && ty == REG_SZ && size >= 2 {
        let mut buf = vec![0u16; (size as usize).div_ceil(2) + 1];
        let mut byte_len = (buf.len() * 2) as u32;
        // SAFETY: `buf` has room for `byte_len` bytes.
        let status = unsafe {
            RegQueryValueExW(
                key,
                value_w.as_ptr(),
                std::ptr::null(),
                &mut ty,
                buf.as_mut_ptr().cast::<u8>(),
                &mut byte_len,
            )
        };
        if status == 0 && ty == REG_SZ {
            let chars = (byte_len as usize / 2).min(buf.len());
            let slice = &buf[..chars];
            let end = slice.iter().position(|&c| c == 0).unwrap_or(chars);
            out = Some(String::from_utf16_lossy(&slice[..end]));
        }
    }
    // SAFETY: `key` was opened successfully above.
    unsafe {
        RegCloseKey(key);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_version_matches_go_parse_version() {
        assert_eq!(parse_version("86.0.616.0"), Some([86, 0, 616, 0]));
        assert_eq!(parse_version("159.0.4402.72"), Some([159, 0, 4402, 72]));
        assert_eq!(parse_version("86.0.616"), Some([86, 0, 616, 0]));
        assert_eq!(parse_version("86"), Some([86, 0, 0, 0]));
        assert_eq!(parse_version("1.2.3.4.5"), None);
        assert_eq!(parse_version(""), None);
        assert_eq!(parse_version("86."), None);
        assert_eq!(parse_version("abc"), None);
        assert_eq!(parse_version("1.2.x"), None);
        assert_eq!(parse_version("-1.0.0.0"), None);
        assert_eq!(
            parse_browser_version("120.0.2210.91 beta"),
            Some([120, 0, 2210, 91])
        );
        assert_eq!(parse_browser_version(" beta"), None);
    }

    #[test]
    fn supported_version_requires_minimum_86_0_616_0() {
        assert!(supported_version_string("86.0.616.0"));
        assert!(supported_version_string("159.0.4402.72"));
        assert!(supported_version_string("87.0.0.0"));
        assert!(!supported_version_string("86.0.615.999"));
        assert!(!supported_version_string("85.9.9.9"));
        assert!(!supported_version_string("0.0.0.0"));
        assert!(!supported_version_string(""));
        assert!(!supported_version_string("not-a-version"));
    }

    #[test]
    fn registry_folder_maps_to_version_and_dll_path() {
        let folder = r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\159.0.4402.72";
        assert_eq!(version_from_folder(folder), Some([159, 0, 4402, 72]));
        assert_eq!(
            version_from_folder(
                r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\86.0.615.1"
            ),
            Some([86, 0, 615, 1])
        );
        assert_eq!(version_from_folder(r"C:\temp\not-a-version"), None);
        assert_eq!(version_from_folder(""), None);

        let dll = client_dll_path(Path::new(folder));
        assert_eq!(
            dll,
            PathBuf::from(folder)
                .join("EBWebView")
                .join(arch_dir())
                .join("EmbeddedBrowserWebView.dll")
        );
        #[cfg(all(target_arch = "x86_64", windows))]
        assert!(dll.ends_with(r"EBWebView\x64\EmbeddedBrowserWebView.dll"));

        assert!(!folder_has_runtime(""));
        assert!(!folder_has_runtime(r"C:\definitely\missing\159.0.0.0"));
    }

    #[test]
    fn channel_order_and_minimum_match_go_webview2() {
        assert_eq!(WEBVIEW2_GUIDS.len(), 4);
        assert_eq!(WEBVIEW2_GUIDS[0], "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}");
        assert_eq!(MIN_VERSION, [86, 0, 616, 0]);
    }

    #[cfg(windows)]
    #[test]
    fn runtime_installed_does_not_panic() {
        let _ = runtime_installed();
    }
}
