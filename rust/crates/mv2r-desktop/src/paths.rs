//! Filesystem locations and small random/hex helpers shared by the desktop
//! edition. Defaults follow the Go code (`os.Executable`, `os.UserConfigDir`)
//! with the ADR-002 change that the default engine binary is `xray-rs`.

use std::path::{Path, PathBuf};

/// Runtime paths of the PC edition.
#[derive(Debug, Clone)]
pub struct Paths {
    /// WebUI directory (`--webroot`, default `<exe dir>/webroot`).
    pub webroot: PathBuf,
    /// User data directory (`--data`, default `<user config dir>/magic_v2ray`).
    pub data_dir: PathBuf,
    /// Engine binary (`--xray`, default `<exe dir>/xray-rs[.exe]`).
    pub xray_bin: PathBuf,
}

impl Paths {
    pub fn new(
        webroot: impl Into<PathBuf>,
        data_dir: impl Into<PathBuf>,
        xray_bin: impl Into<PathBuf>,
    ) -> Self {
        Self {
            webroot: webroot.into(),
            data_dir: data_dir.into(),
            xray_bin: xray_bin.into(),
        }
    }

    pub fn geo_dir(&self) -> PathBuf {
        self.data_dir.join("location_assets")
    }

    /// Directory next to the engine binary from which `geoip.dat` / `geosite.dat`
    /// are seeded and with which `/api/geo` compares local copies.
    pub fn geo_source_dir(&self) -> PathBuf {
        match self.xray_bin.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        }
    }

    pub fn data_path(&self, name: &str) -> PathBuf {
        self.data_dir.join(name)
    }

    pub fn geo_stage_dir(&self) -> PathBuf {
        self.data_dir.join("geo_stage")
    }

    pub fn marker(&self) -> PathBuf {
        self.data_dir.join("autoconnect")
    }

    pub fn config_v3(&self) -> PathBuf {
        self.data_dir.join("config.v3.json")
    }

    pub fn config_run(&self) -> PathBuf {
        self.data_dir.join("config.run.json")
    }

    pub fn settings_file(&self) -> PathBuf {
        self.data_dir.join("settings.base64")
    }
}

/// Go's `os.Executable()` directory (`.` when it cannot be determined), used
/// for the default `--webroot` and `--xray` values.
pub fn default_base_dir() -> PathBuf {
    match std::env::current_exe() {
        Ok(exe) => exe
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(".")),
        Err(_) => PathBuf::from("."),
    }
}

/// The platform engine binary name: `xray-rs.exe` on Windows, `xray-rs`
/// elsewhere, per ADR-002.
pub fn default_xray_name() -> &'static str {
    if cfg!(windows) {
        "xray-rs.exe"
    } else {
        "xray-rs"
    }
}

/// Mirrors Go's `os.UserConfigDir()` on the current platform. Returns `None`
/// when the environment variables it relies on are not set; callers then use
/// `magic_v2ray` relative to the current directory, exactly like the Go code
/// which ignored the error and joined an empty string.
pub fn user_config_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("AppData")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join("Library/Application Support"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(xdg));
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join(".config"))
    }
    #[cfg(not(any(windows, unix)))]
    {
        None
    }
}

pub fn default_webroot() -> PathBuf {
    default_base_dir().join("webroot")
}

pub fn default_data_dir() -> PathBuf {
    match user_config_dir() {
        Some(dir) => dir.join("magic_v2ray"),
        None => PathBuf::from("magic_v2ray"),
    }
}

pub fn default_xray_bin() -> PathBuf {
    default_base_dir().join(default_xray_name())
}

/// Files the WebUI needs to boot after the WASM cut-over: `index.html` loads
/// `loader.js` as a module, which imports the JS glue and the WebAssembly
/// bundle from `pkg/`.
pub const REQUIRED_WEBUI_FILES: &[&str] = &[
    "index.html",
    "loader.js",
    "pkg/mv2r-webui.js",
    "pkg/mv2r-webui_bg.wasm",
];

/// Checks that `webroot` contains the files needed to load the WebUI. Missing
/// files return a user-facing message with instructions (shown in a MessageBox
/// by the native Windows UI and on stderr otherwise) instead of letting the
/// WebView open a blank/500 window.
pub fn validate_webroot(webroot: &Path) -> Result<(), String> {
    if !webroot.is_dir() {
        return Err(format!(
            "WebUI directory not found: {}\n\n\
             Run `cargo run -p xtask -- desktop` to build the portable PC package, \
             or pass `-webroot <dir>` pointing at a complete webroot (index.html, \
             loader.js and pkg/mv2r-webui.js + pkg/mv2r-webui_bg.wasm).",
            webroot.display()
        ));
    }
    let missing: Vec<&str> = REQUIRED_WEBUI_FILES
        .iter()
        .copied()
        .filter(|rel| !webroot.join(rel).is_file())
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!(
        "WebUI is incomplete in {}:\n  missing: {}\n\n\
         Run `cargo run -p xtask -- webui` to stage the WASM bundle into the webroot, \
         or `cargo run -p xtask -- desktop` to build the portable PC package, \
         or pass `-webroot <dir>` pointing at a complete webroot.",
        webroot.display(),
        missing.join(", ")
    ))
}

/// `randHex()`: 24 random bytes as 48 lowercase hex characters.
pub fn rand_hex() -> Result<String, String> {
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
    let mut out = String::with_capacity(48);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rand_hex_is_48_lowercase_hex_chars() {
        let a = rand_hex().unwrap();
        let b = rand_hex().unwrap();
        assert_eq!(a.len(), 48);
        assert!(a
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
        assert_ne!(a, b);
    }

    #[test]
    fn default_xray_name_matches_adr_002() {
        if cfg!(windows) {
            assert_eq!(default_xray_name(), "xray-rs.exe");
        } else {
            assert_eq!(default_xray_name(), "xray-rs");
        }
    }

    #[test]
    fn paths_helpers_join_under_data_dir() {
        let p = Paths::new("/w", "/d", "/bin/xray-rs");
        assert_eq!(p.geo_dir(), PathBuf::from("/d/location_assets"));
        assert_eq!(p.geo_source_dir(), PathBuf::from("/bin"));
        assert_eq!(p.marker(), PathBuf::from("/d/autoconnect"));
        assert_eq!(p.config_v3(), PathBuf::from("/d/config.v3.json"));
        assert_eq!(p.config_run(), PathBuf::from("/d/config.run.json"));
    }

    #[test]
    fn default_webroot_and_engine_are_next_to_the_executable() {
        let base = default_base_dir();
        assert_eq!(default_webroot(), base.join("webroot"));
        assert_eq!(default_xray_bin(), base.join(default_xray_name()));
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                assert_eq!(base, parent);
                assert_eq!(default_webroot(), parent.join("webroot"));
                assert_eq!(default_xray_bin(), parent.join(default_xray_name()));
            }
        }
    }

    #[test]
    fn validate_webroot_reports_missing_dir_and_pkg_with_guidance() {
        let dir = tempfile::tempdir().unwrap();
        let missing_dir = dir.path().join("nope");
        let err = validate_webroot(&missing_dir).unwrap_err();
        assert!(err.contains("WebUI directory not found"), "{err}");
        assert!(err.contains("nope"), "{err}");
        assert!(err.contains("xtask"), "{err}");

        // Empty directory: all boot files are reported, including the WASM pkg.
        let webroot = dir.path().join("webroot");
        std::fs::create_dir_all(&webroot).unwrap();
        let err = validate_webroot(&webroot).unwrap_err();
        assert!(err.contains("WebUI is incomplete"), "{err}");
        for rel in REQUIRED_WEBUI_FILES {
            assert!(err.contains(rel), "missing {rel:?} in {err}");
        }
        assert!(err.contains("xtask -- webui"), "{err}");

        // Page files present but pkg/ missing (the pre-cut-over layout).
        std::fs::write(webroot.join("index.html"), "<html></html>").unwrap();
        std::fs::write(webroot.join("loader.js"), "import './pkg/mv2r-webui.js';").unwrap();
        let err = validate_webroot(&webroot).unwrap_err();
        assert!(err.contains("pkg/mv2r-webui.js"), "{err}");
        assert!(err.contains("pkg/mv2r-webui_bg.wasm"), "{err}");
        assert!(!err.contains("index.html"), "{err}");

        // Complete boot layout passes.
        std::fs::create_dir_all(webroot.join("pkg")).unwrap();
        std::fs::write(webroot.join("pkg").join("mv2r-webui.js"), "js").unwrap();
        std::fs::write(webroot.join("pkg").join("mv2r-webui_bg.wasm"), b"\0asm").unwrap();
        assert!(validate_webroot(&webroot).is_ok());
    }
}
