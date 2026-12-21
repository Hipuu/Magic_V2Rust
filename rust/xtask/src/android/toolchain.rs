//! Android toolchain discovery and build-plan helpers for `xtask android`.
//!
//! Nothing here edits global user configuration: SDK / NDK / JDK locations
//! are discovered from the environment, `local.properties`, the standard SDK
//! locations, and the Rust toolchain flags are passed on the `cargo` command
//! line (`--config` + per-invocation environment variables).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// `minSdk` of the app (also the NDK API level used for clang wrappers).
pub const MIN_SDK: u32 = 26;
/// `targetSdk` of the app.
pub const TARGET_SDK: u32 = 37;

/// Supported Android ABIs (64-bit only; both have a Rust std target installed
/// or installable with `rustup target add`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Abi {
    Arm64V8a,
    X86_64,
}

impl Abi {
    pub const ALL: [Abi; 2] = [Abi::Arm64V8a, Abi::X86_64];

    /// Android ABI directory name (`lib/<abi>/`).
    pub fn android_name(self) -> &'static str {
        match self {
            Abi::Arm64V8a => "arm64-v8a",
            Abi::X86_64 => "x86_64",
        }
    }

    /// Rust target triple.
    pub fn rust_target(self) -> &'static str {
        match self {
            Abi::Arm64V8a => "aarch64-linux-android",
            Abi::X86_64 => "x86_64-linux-android",
        }
    }

    /// Prefix of the NDK clang wrapper (`<prefix><api>-clang`).
    pub fn clang_prefix(self) -> &'static str {
        match self {
            Abi::Arm64V8a => "aarch64-linux-android",
            Abi::X86_64 => "x86_64-linux-android",
        }
    }

    /// Uppercase cargo target env key (`AARCH64_LINUX_ANDROID`).
    pub fn env_key(self) -> String {
        self.rust_target().replace('-', "_").to_ascii_uppercase()
    }

    /// `e_machine` value of a 64-bit ELF header for this ABI.
    pub fn elf_machine(self) -> u16 {
        match self {
            Abi::Arm64V8a => 183, // EM_AARCH64
            Abi::X86_64 => 62,    // EM_X86_64
        }
    }

    /// Parses `arm64-v8a`, `x86_64`, or `all`.
    pub fn parse_selector(value: &str) -> Result<Vec<Abi>, String> {
        match value.trim() {
            "all" => Ok(Abi::ALL.to_vec()),
            "arm64-v8a" => Ok(vec![Abi::Arm64V8a]),
            "x86_64" => Ok(vec![Abi::X86_64]),
            other => Err(format!(
                "unknown ABI `{other}` (expected arm64-v8a, x86_64, or all)"
            )),
        }
    }
}

/// Located Android SDK tools needed for the APK pipeline.
#[derive(Clone, Debug)]
pub struct SdkLayout {
    pub root: PathBuf,
    pub platform: String,
    pub android_jar: PathBuf,
    pub build_tools_version: String,
    pub aapt2: PathBuf,
    pub aidl: PathBuf,
    pub d8: PathBuf,
    pub zipalign: PathBuf,
    pub apksigner: PathBuf,
    pub javac: PathBuf,
    pub keytool: PathBuf,
    pub sdkmanager: Option<PathBuf>,
}

/// NDK LLVM toolchain layout.
#[derive(Clone, Debug)]
pub struct NdkLayout {
    pub root: PathBuf,
    pub host_tag: String,
    pub bin_dir: PathBuf,
}

/// Per-ABI native build plan: cargo `--config` arguments plus cc-rs style
/// environment variables pointing at the NDK LLVM tools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativePlan {
    pub abi: Abi,
    pub linker: PathBuf,
    pub cc: PathBuf,
    pub cxx: PathBuf,
    pub ar: PathBuf,
    pub ranlib: PathBuf,
    pub env: Vec<(String, String)>,
    pub cargo_config_args: Vec<String>,
    pub rustflags: Vec<String>,
}

/// App version read from `module/module.prop` (or Cargo.toml fallback).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionInfo {
    pub name: String,
    pub code: u32,
    pub source: String,
}

/// Finds a tool called `stem` in `dir`, trying the platform executable
/// extensions (`.exe`, `.bat`, `.cmd` on Windows; none elsewhere).
pub fn find_tool_in_dir(dir: &Path, stem: &str) -> Option<PathBuf> {
    let exts: &[&str] = if cfg!(windows) {
        &["exe", "bat", "cmd", ""]
    } else {
        &[""]
    };
    for ext in exts {
        let name = if ext.is_empty() {
            stem.to_string()
        } else {
            format!("{stem}.{ext}")
        };
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn find_on_path(stem: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    for dir in env::split_paths(&path) {
        if let Some(found) = find_tool_in_dir(&dir, stem) {
            return Some(found);
        }
    }
    None
}

fn home_dir() -> Option<PathBuf> {
    env::var_os("USERPROFILE")
        .or_else(|| env::var_os("HOME"))
        .map(PathBuf::from)
}

/// Extracts digit runs from a version-like string: `android-37.0` -> [37, 0].
fn version_key(name: &str) -> Vec<u32> {
    let mut parts = Vec::new();
    let mut current = String::new();
    for ch in name.chars() {
        if ch.is_ascii_digit() {
            current.push(ch);
        } else if !current.is_empty() {
            parts.push(current.parse::<u32>().unwrap_or(0));
            current.clear();
        }
    }
    if !current.is_empty() {
        parts.push(current.parse::<u32>().unwrap_or(0));
    }
    parts
}

fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let ka = version_key(a);
    let kb = version_key(b);
    let len = ka.len().max(kb.len());
    for i in 0..len {
        let va = ka.get(i).copied().unwrap_or(0);
        let vb = kb.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            std::cmp::Ordering::Equal => {}
            other => return other,
        }
    }
    a.cmp(b)
}

/// Picks the highest versioned subdirectory of `dir` for which `accept`
/// returns true.
fn pick_highest_dir(dir: &Path, accept: impl Fn(&Path) -> bool) -> Option<(String, PathBuf)> {
    let mut entries: Vec<(String, PathBuf)> = fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let path = e.path();
            accept(&path).then_some((name, path))
        })
        .collect();
    entries.sort_by(|a, b| compare_versions(&a.0, &b.0));
    entries.pop()
}

/// Candidate SDK roots, in priority order.
pub fn sdk_candidates(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for key in ["ANDROID_HOME", "ANDROID_SDK_ROOT", "ANDROID_SDK"] {
        if let Some(value) = env::var_os(key) {
            if !value.is_empty() {
                out.push(PathBuf::from(value));
            }
        }
    }
    // local.properties: sdk.dir=C\:\\... or sdk.dir=/path
    if let Ok(text) = fs::read_to_string(root.join("local.properties")) {
        for line in text.lines() {
            if let Some(value) = line.trim().strip_prefix("sdk.dir=") {
                let value = value.trim().replace("\\:", ":").replace("\\\\", "\\");
                if !value.is_empty() {
                    out.push(PathBuf::from(value));
                }
            }
        }
    }
    if cfg!(windows) {
        out.push(PathBuf::from(r"C:\android-toolchain\android-sdk"));
    }
    if let Some(home) = home_dir() {
        out.push(home.join("Android").join("Sdk"));
        out.push(home.join("Library").join("Android").join("sdk"));
    }
    out.push(root.join(".toolchain").join("android-sdk"));
    out
}

/// Finds and validates the Android SDK.
pub fn discover_sdk(root: &Path) -> Result<SdkLayout, String> {
    let candidates = sdk_candidates(root);
    let mut tried = Vec::new();
    for sdk_root in &candidates {
        if !sdk_root.is_dir() {
            continue;
        }
        tried.push(sdk_root.display().to_string());
        let platforms_dir = sdk_root.join("platforms");
        let build_tools_dir = sdk_root.join("build-tools");
        let Some((platform, platform_path)) = pick_highest_dir(&platforms_dir, |p| {
            p.join("android.jar").is_file()
                && p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("android-"))
        }) else {
            continue;
        };
        let required = ["aapt2", "aidl", "d8", "zipalign", "apksigner"];
        let Some((bt_version, bt_path)) = pick_highest_dir(&build_tools_dir, |p| {
            required.iter().all(|t| find_tool_in_dir(p, t).is_some())
        }) else {
            continue;
        };
        let tool = |stem: &str| -> Result<PathBuf, String> {
            find_tool_in_dir(&bt_path, stem)
                .ok_or_else(|| format!("{stem} missing in {}", bt_path.display()))
        };
        let (javac, keytool) = find_jdk_tools();
        let sdkmanager = find_tool_in_dir(
            &sdk_root.join("cmdline-tools").join("latest").join("bin"),
            "sdkmanager",
        );
        return Ok(SdkLayout {
            root: sdk_root.clone(),
            platform: platform.clone(),
            android_jar: platform_path.join("android.jar"),
            build_tools_version: bt_version,
            aapt2: tool("aapt2")?,
            aidl: tool("aidl")?,
            d8: tool("d8")?,
            zipalign: tool("zipalign")?,
            apksigner: tool("apksigner")?,
            javac: javac.ok_or_else(|| {
                "javac not found: install a JDK 17+ and put its bin/ on PATH or set JAVA_HOME"
                    .to_string()
            })?,
            keytool: keytool.ok_or_else(|| {
                "keytool not found: install a JDK 17+ and put its bin/ on PATH or set JAVA_HOME"
                    .to_string()
            })?,
            sdkmanager,
        });
    }
    let hint = candidates
        .first()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| r"C:\android-toolchain\android-sdk".to_string());
    Err(format!(
        "Android SDK with platforms/android-*/android.jar and build-tools (aapt2, aidl, d8, zipalign, apksigner) not found.\n\
         Checked: {}\n\
         Set ANDROID_HOME (e.g. `{hint}`) and install the missing packages with sdkmanager, e.g.\n  \
         sdkmanager \"platforms;android-37.0\" \"build-tools;37.0.0\"",
        if tried.is_empty() {
            "no existing candidate directories".to_string()
        } else {
            tried.join(", ")
        }
    ))
}

fn find_jdk_tools() -> (Option<PathBuf>, Option<PathBuf>) {
    let mut javac = None;
    let mut keytool = None;
    if let Some(java_home) = env::var_os("JAVA_HOME") {
        let bin = PathBuf::from(java_home).join("bin");
        javac = find_tool_in_dir(&bin, "javac");
        keytool = find_tool_in_dir(&bin, "keytool");
    }
    if javac.is_none() {
        javac = find_on_path("javac");
    }
    if keytool.is_none() {
        keytool = find_on_path("keytool");
    }
    (javac, keytool)
}

/// Finds an installed NDK: `ANDROID_NDK_HOME`, `ANDROID_NDK_ROOT`,
/// `ANDROID_NDK_LATEST_HOME`, then the newest `<sdk>/ndk/<version>`.
pub fn discover_ndk(sdk_root: &Path) -> Option<PathBuf> {
    for key in [
        "ANDROID_NDK_HOME",
        "ANDROID_NDK_ROOT",
        "ANDROID_NDK_LATEST_HOME",
    ] {
        if let Some(value) = env::var_os(key) {
            if !value.is_empty() {
                let path = PathBuf::from(value);
                if has_ndk_toolchain(&path) {
                    return Some(path);
                }
            }
        }
    }
    let ndk_dir = sdk_root.join("ndk");
    pick_highest_dir(&ndk_dir, has_ndk_toolchain).map(|(_, p)| p)
}

fn has_ndk_toolchain(path: &Path) -> bool {
    let prebuilt = path.join("toolchains").join("llvm").join("prebuilt");
    fs::read_dir(prebuilt)
        .map(|mut it| it.any(|e| e.is_ok_and(|e| e.path().is_dir())))
        .unwrap_or(false)
}

/// Resolves the NDK's host prebuilt directory (`windows-x86_64`,
/// `linux-x86_64`, `darwin-x86_64`, ...).
pub fn ndk_layout(ndk: &Path) -> Result<NdkLayout, String> {
    let prebuilt = ndk.join("toolchains").join("llvm").join("prebuilt");
    let entries: Vec<(String, PathBuf)> = fs::read_dir(&prebuilt)
        .map_err(|e| {
            format!(
                "Android NDK at {} is incomplete ({}): {e}",
                ndk.display(),
                prebuilt.display()
            )
        })?
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .collect();
    let want_prefix = if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    };
    let chosen = entries
        .iter()
        .find(|(name, _)| name.starts_with(want_prefix))
        .or_else(|| entries.first())
        .ok_or_else(|| {
            format!(
                "Android NDK at {} has no prebuilt LLVM toolchain in {}",
                ndk.display(),
                prebuilt.display()
            )
        })?;
    let bin_dir = chosen.1.join("bin");
    if !bin_dir.is_dir() {
        return Err(format!(
            "Android NDK at {} has no LLVM bin directory {}",
            ndk.display(),
            bin_dir.display()
        ));
    }
    Ok(NdkLayout {
        root: ndk.to_path_buf(),
        host_tag: chosen.0.clone(),
        bin_dir,
    })
}

/// Looks up an NDK host tool, trying `.cmd`, `.exe` and no extension on
/// Windows (`aarch64-linux-android26-clang.cmd`, `llvm-ar.exe`).
fn ndk_tool(bin_dir: &Path, stem: &str) -> Option<PathBuf> {
    let exts: &[&str] = if cfg!(windows) {
        &["cmd", "exe", ""]
    } else {
        &[""]
    };
    for ext in exts {
        let name = if ext.is_empty() {
            stem.to_string()
        } else {
            format!("{stem}.{ext}")
        };
        let candidate = bin_dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn toml_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Builds the per-ABI native link/compile plan for the NDK.
pub fn native_plan(ndk: &NdkLayout, abi: Abi, api: u32) -> Result<NativePlan, String> {
    let triple = abi.rust_target();
    let prefix = format!("{}{api}", abi.clang_prefix());
    let cc = ndk_tool(&ndk.bin_dir, &format!("{prefix}-clang")).ok_or_else(|| {
        format!(
            "missing NDK clang wrapper {prefix}-clang in {}",
            ndk.bin_dir.display()
        )
    })?;
    let cxx = ndk_tool(&ndk.bin_dir, &format!("{prefix}-clang++")).ok_or_else(|| {
        format!(
            "missing NDK clang++ wrapper {prefix}-clang++ in {}",
            ndk.bin_dir.display()
        )
    })?;
    let ar = find_tool_in_dir(&ndk.bin_dir, "llvm-ar")
        .ok_or_else(|| format!("missing llvm-ar in {}", ndk.bin_dir.display()))?;
    let ranlib = find_tool_in_dir(&ndk.bin_dir, "llvm-ranlib")
        .ok_or_else(|| format!("missing llvm-ranlib in {}", ndk.bin_dir.display()))?;

    let mut env = Vec::new();
    let dash_triple = triple.replace('-', "_");
    let cc_value = cc.display().to_string();
    for key in [format!("CC_{dash_triple}"), format!("CC_{triple}")] {
        env.push((key, cc_value.clone()));
    }
    let cxx_value = cxx.display().to_string();
    for key in [format!("CXX_{dash_triple}"), format!("CXX_{triple}")] {
        env.push((key, cxx_value.clone()));
    }
    let ar_value = ar.display().to_string();
    for key in [format!("AR_{dash_triple}"), format!("AR_{triple}")] {
        env.push((key, ar_value.clone()));
    }
    let ranlib_value = ranlib.display().to_string();
    for key in [format!("RANLIB_{dash_triple}"), format!("RANLIB_{triple}")] {
        env.push((key, ranlib_value.clone()));
    }

    let linker = cc.clone();
    // 16 KB page alignment for Android 15+ devices.
    let rustflags = vec![
        "-C".to_string(),
        "link-arg=-Wl,-z,max-page-size=16384".to_string(),
    ];
    let cargo_config_args = vec![
        "--config".to_string(),
        format!(
            "target.{triple}.linker=\"{}\"",
            toml_escape(&linker.display().to_string())
        ),
        "--config".to_string(),
        format!(
            "target.{triple}.rustflags=[{}]",
            rustflags
                .iter()
                .map(|f| format!("\"{}\"", toml_escape(f)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    ];

    Ok(NativePlan {
        abi,
        linker,
        cc,
        cxx,
        ar,
        ranlib,
        env,
        cargo_config_args,
        rustflags,
    })
}

/// Parses `version=` and `versionCode=` from a Magisk `module.prop`.
pub fn parse_module_prop(text: &str) -> Result<(String, u32), String> {
    let mut version = None;
    let mut code = None;
    for raw in text.lines() {
        let line = raw.trim().trim_start_matches('\u{feff}');
        if let Some(value) = line.strip_prefix("version=") {
            let value = value.split(" & ").next().unwrap_or("").trim();
            if !value.is_empty() {
                version = Some(value.to_string());
            }
        } else if let Some(value) = line.strip_prefix("versionCode=") {
            let value = value.trim();
            code = value.parse::<u32>().ok();
        }
    }
    match (version, code) {
        (Some(name), Some(code)) => Ok((name, code)),
        _ => Err("module.prop has no valid version= / versionCode=".to_string()),
    }
}

/// Fallback numeric versionCode derived from `major.minor.patch`
/// (`7.1.6` -> 70106).
pub fn version_code_from_semver(version: &str) -> u32 {
    let numbers: Vec<u32> = version_key(version);
    let major = numbers.first().copied().unwrap_or(0);
    let minor = numbers.get(1).copied().unwrap_or(0);
    let patch = numbers.get(2).copied().unwrap_or(0);
    major
        .saturating_mul(10_000)
        .saturating_add(minor.saturating_mul(100))
        .saturating_add(patch)
}

fn workspace_toml_version(root: &Path) -> Option<String> {
    let text = fs::read_to_string(root.join("Cargo.toml")).ok()?;
    let mut in_workspace_package = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_workspace_package = line == "[workspace.package]";
            continue;
        }
        if in_workspace_package {
            if let Some(value) = line.strip_prefix("version") {
                if let Some(rest) = value.trim_start().strip_prefix('=') {
                    let v = rest.trim().trim_matches('"');
                    if !v.is_empty() {
                        return Some(v.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Version name/code for the APK: prefers `module/module.prop`, falls back to
/// the workspace Cargo.toml version with a derived numeric code.
pub fn version_info(root: &Path) -> Result<VersionInfo, String> {
    let prop_path = root.join("module").join("module.prop");
    if let Ok(text) = fs::read_to_string(&prop_path) {
        if let Ok((name, code)) = parse_module_prop(&text) {
            return Ok(VersionInfo {
                name,
                code,
                source: "module/module.prop".to_string(),
            });
        }
    }
    let Some(version) = workspace_toml_version(root) else {
        return Err(format!(
            "cannot determine app version: neither {} nor workspace Cargo.toml has one",
            prop_path.display()
        ));
    };
    Ok(VersionInfo {
        code: version_code_from_semver(&version),
        name: version,
        source: "Cargo.toml fallback".to_string(),
    })
}

/// Minimal 64-bit ELF shared-object placeholder used with `--skip-native` so
/// APK assembly can be exercised without an NDK. It has the right ELF class,
/// byte order, OS ABI and machine type but no code: it is NOT loadable on a
/// device (`System.loadLibrary` will fail).
pub fn placeholder_so(abi: Abi) -> Vec<u8> {
    let mut h = vec![0u8; 64];
    h[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    h[4] = 2; // EI_CLASS = ELFCLASS64
    h[5] = 1; // EI_DATA = ELFDATA2LSB
    h[6] = 1; // EI_VERSION = EV_CURRENT
    h[7] = 0; // EI_OSABI = ELFOSABI_NONE (Android also accepts 3, SYSV is fine)
    h[16..18].copy_from_slice(&3u16.to_le_bytes()); // e_type = ET_DYN
    h[18..20].copy_from_slice(&abi.elf_machine().to_le_bytes());
    h[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    h[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    h[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    h[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_mapping() {
        assert_eq!(Abi::Arm64V8a.android_name(), "arm64-v8a");
        assert_eq!(Abi::Arm64V8a.rust_target(), "aarch64-linux-android");
        assert_eq!(Abi::Arm64V8a.clang_prefix(), "aarch64-linux-android");
        assert_eq!(Abi::Arm64V8a.env_key(), "AARCH64_LINUX_ANDROID");
        assert_eq!(Abi::Arm64V8a.elf_machine(), 183);

        assert_eq!(Abi::X86_64.android_name(), "x86_64");
        assert_eq!(Abi::X86_64.rust_target(), "x86_64-linux-android");
        assert_eq!(Abi::X86_64.clang_prefix(), "x86_64-linux-android");
        assert_eq!(Abi::X86_64.env_key(), "X86_64_LINUX_ANDROID");
        assert_eq!(Abi::X86_64.elf_machine(), 62);

        assert_eq!(
            Abi::parse_selector("arm64-v8a").unwrap(),
            vec![Abi::Arm64V8a]
        );
        assert_eq!(Abi::parse_selector("x86_64").unwrap(), vec![Abi::X86_64]);
        assert_eq!(Abi::parse_selector("all").unwrap(), Abi::ALL.to_vec());
        assert!(Abi::parse_selector("armeabi-v7a").is_err());
        assert!(Abi::parse_selector("riscv64").is_err());
    }

    #[test]
    fn placeholder_elf_headers() {
        for abi in Abi::ALL {
            let so = placeholder_so(abi);
            assert_eq!(so.len(), 64);
            assert_eq!(&so[0..4], b"\x7fELF");
            assert_eq!(so[4], 2, "ELFCLASS64");
            assert_eq!(so[5], 1, "little endian");
            assert_eq!(u16::from_le_bytes([so[16], so[17]]), 3, "ET_DYN");
            assert_eq!(
                u16::from_le_bytes([so[18], so[19]]),
                abi.elf_machine(),
                "machine"
            );
            assert_eq!(u16::from_le_bytes([so[52], so[53]]), 64, "ehsize");
        }
        assert_ne!(placeholder_so(Abi::Arm64V8a), placeholder_so(Abi::X86_64));
    }

    #[test]
    fn module_prop_version_parsing() {
        let prop = "id=magic_v2ray\r\nname=Magic V2Ray\r\nversion=v7.1.6\r\nversionCode=251\r\nauthor=x\r\n";
        assert_eq!(
            parse_module_prop(prop).unwrap(),
            ("v7.1.6".to_string(), 251)
        );
        let combined = "version=v7.2 & fix\nversionCode=300\n";
        assert_eq!(
            parse_module_prop(combined).unwrap(),
            ("v7.2".to_string(), 300)
        );
        assert!(parse_module_prop("id=x\nversion=v1\n").is_err());
        assert!(parse_module_prop("versionCode=notanumber\nversion=v1\n").is_err());
    }

    #[test]
    fn semver_fallback_version_code() {
        assert_eq!(version_code_from_semver("7.1.6"), 70106);
        assert_eq!(version_code_from_semver("v7.1.6"), 70106);
        assert_eq!(version_code_from_semver("1.2"), 10200);
        assert_eq!(version_code_from_semver("12"), 120000);
    }

    #[test]
    fn version_info_reads_module_prop_or_fallback() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("module")).unwrap();
        fs::write(
            dir.path().join("module").join("module.prop"),
            "version=v9.9.9\nversionCode=999\n",
        )
        .unwrap();
        let v = version_info(dir.path()).unwrap();
        assert_eq!(v.name, "v9.9.9");
        assert_eq!(v.code, 999);
        assert_eq!(v.source, "module/module.prop");

        let dir2 = tempfile::tempdir().unwrap();
        fs::write(
            dir2.path().join("Cargo.toml"),
            "[workspace.package]\nversion = \"7.1.6\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let v2 = version_info(dir2.path()).unwrap();
        assert_eq!(v2.name, "7.1.6");
        assert_eq!(v2.code, 70106);
        assert_eq!(v2.source, "Cargo.toml fallback");
    }

    #[test]
    fn version_sorting() {
        assert_eq!(
            compare_versions("android-37.0", "android-36"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_versions("37.0.0", "35.0.0"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_versions("27.3.13750724", "27.2.12479018"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_versions("36.0.0", "36.0.0"),
            std::cmp::Ordering::Equal
        );
    }

    fn fake_ndk(dir: &Path) -> NdkLayout {
        let bin = dir.join("toolchains/llvm/prebuilt/test-host/bin");
        fs::create_dir_all(&bin).unwrap();
        let ext = if cfg!(windows) { ".cmd" } else { "" };
        let exe = if cfg!(windows) { ".exe" } else { "" };
        for name in [
            format!("aarch64-linux-android26-clang{ext}"),
            format!("aarch64-linux-android26-clang++{ext}"),
            format!("x86_64-linux-android26-clang{ext}"),
            format!("x86_64-linux-android26-clang++{ext}"),
            format!("llvm-ar{exe}"),
            format!("llvm-ranlib{exe}"),
        ] {
            fs::write(bin.join(name), "").unwrap();
        }
        ndk_layout(dir).unwrap()
    }

    #[test]
    fn native_plan_points_at_ndk_clang() {
        let dir = tempfile::tempdir().unwrap();
        let ndk = fake_ndk(dir.path());
        let plan = native_plan(&ndk, Abi::Arm64V8a, MIN_SDK).unwrap();
        assert!(
            plan.linker
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("aarch64-linux-android26-clang"),
            "{}",
            plan.linker.display()
        );
        assert!(plan.env.iter().any(|(k, v)| {
            k == "CC_aarch64_linux_android" && v == &plan.cc.display().to_string()
        }));
        assert!(plan
            .env
            .iter()
            .any(|(k, v)| k == "AR_aarch64_linux_android" && v == &plan.ar.display().to_string()));
        assert!(
            plan.env
                .iter()
                .any(|(k, v)| k == "CXX_aarch64-linux-android"
                    && v == &plan.cxx.display().to_string())
        );
        let joined = plan.cargo_config_args.join(" ");
        assert!(joined.contains("target.aarch64-linux-android.linker="));
        assert!(joined.contains("max-page-size=16384"));
        assert!(plan
            .rustflags
            .iter()
            .any(|f| f.contains("max-page-size=16384")));

        let plan86 = native_plan(&ndk, Abi::X86_64, MIN_SDK).unwrap();
        assert!(plan86
            .linker
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("x86_64-linux-android26-clang"));
        assert!(plan86
            .cargo_config_args
            .join(" ")
            .contains("target.x86_64-linux-android.linker="));
    }

    #[test]
    fn missing_clang_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("toolchains/llvm/prebuilt/test-host/bin");
        fs::create_dir_all(&bin).unwrap();
        let ndk = ndk_layout(dir.path()).unwrap();
        let err = native_plan(&ndk, Abi::Arm64V8a, MIN_SDK).unwrap_err();
        assert!(err.contains("aarch64-linux-android26-clang"), "{err}");
    }
}
