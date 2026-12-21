//! `cargo xtask native`: build the Rust Android payload binaries.
//!
//! Components:
//!   * `helper`    -> `mv2r-helper`'s `xhuskydg_helper` binary (module `bin/xhuskydg_helper`)
//!   * `bpf2socks` -> the Rust `bpf2socks` fork's userspace binary (module `bin/bpf2socks`)
//!   * `xray`      -> `core/xray-rs`'s `xray-cli` engine binary (module `bin/xray`)
//!   * `busybox`   -> `mv2r-busybox`'s `busybox` multicall utility (module
//!     `bin/busybox`, APK native-lib alias `libbusybox.so`)
//!
//! Every binary is cross-compiled for Android with the NDK LLVM toolchain
//! (clang linker + cc-rs style `CC_*` / `AR_*` env vars + 16 KB page-size link
//! flags), stripped with NDK `llvm-strip`, and copied into
//! `rust/prebuilt/<abi>/` under both the module executable name and the
//! `lib<name>.so` name used inside APKs.

use std::env;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Android `minSdk` / NDK clang wrapper API level (matches `xtask android`).
pub const MIN_SDK: u32 = 26;
/// Android 15+ requires 16 KB ELF LOAD alignment.
pub const PAGE_SIZE: u32 = 16384;

pub const NATIVE_USAGE: &str = "\
usage: cargo xtask native [options]

Builds the Rust Android payload binaries into rust/prebuilt/<abi>/:
  xhuskydg_helper (+ libxhuskydg_helper.so)  from the mv2r-helper workspace
  bpf2socks       (+ libbpf2socks.so)        from the sibling bpf2socks checkout
  xray-rust       (+ libxray.so)             from core/xray-rs (xray-cli)
  busybox         (+ libbusybox.so)          from the mv2r-busybox workspace crate

options:
  --release           build with cargo profile release (default)
  --debug             build with cargo profile dev (faster, bigger)
  --abi <name>        arm64-v8a, x86_64, or all (default: all)
  --only <component>  only build helper, bpf2socks, xray, or busybox
  -h, --help          show this help

environment:
  ANDROID_NDK_HOME / ANDROID_NDK_ROOT / ANDROID_NDK_LATEST_HOME
                      Android NDK (fallback: newest <sdk>/ndk/*)
  ANDROID_HOME / ANDROID_SDK_ROOT
                      Android SDK (default: C:\\android-toolchain\\android-sdk on Windows)
  BPF2SOCKS_DIR       bpf2socks checkout (default: sibling of the Magic_V2Rust checkout)
  CARGO               cargo executable used for the child builds
";

/// Supported Android ABIs (64-bit only).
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

    /// Lowercase cc-rs env key (`aarch64_linux_android`).
    pub fn cc_key(self) -> String {
        self.rust_target().replace('-', "_")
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

/// Payload binary produced by `xtask native`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Component {
    Helper,
    Bpf2Socks,
    Xray,
    Busybox,
}

impl Component {
    /// Default build order: the engine first, then helper (it embeds the
    /// engine's SHA-256), then bpf2socks and busybox.
    pub const ALL: [Component; 4] = [
        Component::Xray,
        Component::Helper,
        Component::Bpf2Socks,
        Component::Busybox,
    ];

    pub fn parse(value: &str) -> Result<Component, String> {
        match value.trim() {
            "helper" => Ok(Component::Helper),
            "bpf2socks" => Ok(Component::Bpf2Socks),
            "xray" => Ok(Component::Xray),
            "busybox" => Ok(Component::Busybox),
            other => Err(format!(
                "unknown component `{other}` (expected helper, bpf2socks, xray, or busybox)"
            )),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Component::Helper => "helper",
            Component::Bpf2Socks => "bpf2socks",
            Component::Xray => "xray",
            Component::Busybox => "busybox",
        }
    }

    /// Module payload executable name (`bin/<name>` after extraction).
    pub fn exec_name(self) -> &'static str {
        match self {
            Component::Helper => "xhuskydg_helper",
            Component::Bpf2Socks => "bpf2socks",
            Component::Xray => "xray-rust",
            Component::Busybox => "busybox",
        }
    }

    /// APK native-library payload name (`lib/<abi>/<name>`).
    pub fn lib_name(self) -> &'static str {
        match self {
            Component::Helper => "libxhuskydg_helper.so",
            Component::Bpf2Socks => "libbpf2socks.so",
            Component::Xray => "libxray.so",
            Component::Busybox => "libbusybox.so",
        }
    }
}

/// Parsed `xtask native` options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeOptions {
    pub release: bool,
    pub abis: Vec<Abi>,
    pub only: Option<Component>,
}

impl Default for NativeOptions {
    fn default() -> Self {
        NativeOptions {
            release: true,
            abis: Abi::ALL.to_vec(),
            only: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedNative {
    Help,
    Run(NativeOptions),
}

/// Parses `xtask native` arguments.
pub fn parse_native_args(args: &[String]) -> Result<ParsedNative, String> {
    let mut opts = NativeOptions::default();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-h" | "--help" => return Ok(ParsedNative::Help),
            "--release" => opts.release = true,
            "--debug" => opts.release = false,
            "--abi" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "native: `--abi` needs a value".to_string())?;
                opts.abis = Abi::parse_selector(value)?;
            }
            "--only" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "native: `--only` needs a value".to_string())?;
                opts.only = Some(Component::parse(value)?);
            }
            other if other.starts_with("--abi=") => {
                opts.abis = Abi::parse_selector(&other["--abi=".len()..])?;
            }
            other if other.starts_with("--only=") => {
                opts.only = Some(Component::parse(&other["--only=".len()..])?);
            }
            other => {
                return Err(format!(
                    "native: unknown option `{other}`\n\n{NATIVE_USAGE}"
                ))
            }
        }
        i += 1;
    }
    Ok(ParsedNative::Run(opts))
}

/// Located Android NDK LLVM toolchain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NdkLayout {
    pub root: PathBuf,
    pub host_tag: String,
    pub bin_dir: PathBuf,
}

/// Per-ABI native build plan for one component build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolchainPlan {
    pub abi: Abi,
    pub linker: PathBuf,
    pub cc: PathBuf,
    pub cxx: PathBuf,
    pub ar: PathBuf,
    pub ranlib: PathBuf,
    pub strip: PathBuf,
    /// Environment variables applied to the cargo command.
    pub env: Vec<(String, String)>,
    /// Extra `-C`/link-arg flags (also encoded in `CARGO_TARGET_*_RUSTFLAGS`).
    pub rustflags: Vec<String>,
}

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

fn has_ndk_toolchain(path: &Path) -> bool {
    let prebuilt = path.join("toolchains").join("llvm").join("prebuilt");
    fs::read_dir(prebuilt)
        .map(|mut it| it.any(|e| e.is_ok_and(|e| e.path().is_dir())))
        .unwrap_or(false)
}

fn home_dir() -> Option<PathBuf> {
    env::var_os("USERPROFILE")
        .or_else(|| env::var_os("HOME"))
        .map(PathBuf::from)
}

/// Candidate Android SDK roots, in priority order.
pub fn sdk_candidates(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for key in ["ANDROID_HOME", "ANDROID_SDK_ROOT", "ANDROID_SDK"] {
        if let Some(value) = env::var_os(key) {
            if !value.is_empty() {
                out.push(PathBuf::from(value));
            }
        }
    }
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

/// Finds the Android SDK root directory (first existing candidate).
pub fn discover_sdk_root(root: &Path) -> Option<PathBuf> {
    sdk_candidates(root).into_iter().find(|p| p.is_dir())
}

/// Finds an installed NDK: env overrides, then the newest `<sdk>/ndk/<ver>`.
pub fn discover_ndk(sdk_root: Option<&Path>) -> Option<PathBuf> {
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
    let sdk_root = sdk_root?;
    let ndk_dir = sdk_root.join("ndk");
    pick_highest_dir(&ndk_dir, has_ndk_toolchain).map(|(_, p)| p)
}

/// Resolves the NDK's host prebuilt directory (`windows-x86_64`, `linux-x86_64`, ...).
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

/// Looks up an NDK host tool, trying `.cmd`, `.exe` and no extension on Windows.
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

/// Builds the per-ABI NDK toolchain/link/compile plan.
pub fn native_plan(ndk: &NdkLayout, abi: Abi, api: u32) -> Result<ToolchainPlan, String> {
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
    let ar = ndk_tool(&ndk.bin_dir, "llvm-ar")
        .ok_or_else(|| format!("missing llvm-ar in {}", ndk.bin_dir.display()))?;
    let ranlib = ndk_tool(&ndk.bin_dir, "llvm-ranlib")
        .ok_or_else(|| format!("missing llvm-ranlib in {}", ndk.bin_dir.display()))?;
    let strip = ndk_tool(&ndk.bin_dir, "llvm-strip")
        .ok_or_else(|| format!("missing llvm-strip in {}", ndk.bin_dir.display()))?;

    let linker = cc.clone();
    // 16 KB page alignment for Android 15+ devices.
    let rustflags = vec![
        "-C".to_string(),
        format!("link-arg=-Wl,-z,max-page-size={PAGE_SIZE}"),
        "-C".to_string(),
        format!("link-arg=-Wl,-z,common-page-size={PAGE_SIZE}"),
    ];
    let rustflags_value = rustflags.join(" ");

    let dash_triple = abi.cc_key();
    let mut env: Vec<(String, String)> = Vec::new();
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
    env.push((
        format!("CARGO_TARGET_{}_LINKER", abi.env_key()),
        linker.display().to_string(),
    ));
    env.push((
        format!("CARGO_TARGET_{}_RUSTFLAGS", abi.env_key()),
        rustflags_value,
    ));
    env.push((
        "ANDROID_NDK_HOME".to_string(),
        ndk.root.display().to_string(),
    ));
    env.push((
        "ANDROID_NDK_ROOT".to_string(),
        ndk.root.display().to_string(),
    ));
    env.push(("ANDROID_ABI".to_string(), abi.android_name().to_string()));
    env.push(("ANDROID_PLATFORM".to_string(), format!("android-{api}")));
    let cmake_toolchain = ndk
        .root
        .join("build")
        .join("cmake")
        .join("android.toolchain.cmake");
    if cmake_toolchain.is_file() {
        env.push((
            "CMAKE_TOOLCHAIN_FILE".to_string(),
            cmake_toolchain.display().to_string(),
        ));
    }

    Ok(ToolchainPlan {
        abi,
        linker,
        cc,
        cxx,
        ar,
        ranlib,
        strip,
        env,
        rustflags,
    })
}

fn apply_plan(command: &mut Command, plan: &ToolchainPlan) {
    for (key, value) in &plan.env {
        command.env(key, value);
    }
    // `cargo run` leaks the outer toolchain override; drop it so a nested
    // workspace's rust-toolchain.toml (core/xray-rs pins 1.96.0) is honored.
    command.env_remove("RUSTUP_TOOLCHAIN");
}

/// Picks the `cargo` to run child builds with. Prefer the `cargo` on PATH (the
/// rustup proxy, which honors each nested workspace's `rust-toolchain.toml`)
/// over `$CARGO`, which under `cargo run` points straight at the outer
/// toolchain's binary and would bypass `core/xray-rs`'s pinned toolchain.
fn cargo_exe() -> OsString {
    let names: &[&str] = if cfg!(windows) {
        &["cargo.exe", "cargo"]
    } else {
        &["cargo"]
    };
    if let Some(path) = env::var_os("PATH") {
        for dir in env::split_paths(&path) {
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return candidate.into_os_string();
                }
            }
        }
    }
    env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"))
}

fn profile_dir(release: bool) -> &'static str {
    if release {
        "release"
    } else {
        "debug"
    }
}

/// Cargo target directory for a workspace, honoring `CARGO_TARGET_DIR`.
fn target_dir(workspace: &Path) -> PathBuf {
    match env::var_os("CARGO_TARGET_DIR") {
        Some(value) if !value.is_empty() => {
            let path = PathBuf::from(value);
            if path.is_absolute() {
                path
            } else {
                workspace.join(path)
            }
        }
        _ => workspace.join("target"),
    }
}

fn run(mut command: Command, what: &str) -> Result<(), String> {
    println!("xtask: {what}");
    let status = command
        .status()
        .map_err(|e| format!("failed to start {what}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{what} failed with {status}"))
    }
}

/// Locates the sibling `bpf2socks` Rust checkout.
pub fn locate_bpf2socks(root: &Path) -> Result<PathBuf, String> {
    if let Some(dir) = env::var_os("BPF2SOCKS_DIR") {
        let path = PathBuf::from(dir);
        if path.join("Cargo.toml").is_file() {
            return Ok(path);
        }
        return Err(format!(
            "BPF2SOCKS_DIR points to {} which has no Cargo.toml",
            path.display()
        ));
    }
    let mut candidates = Vec::new();
    if let Some(magic_root) = root.parent() {
        if let Some(parent) = magic_root.parent() {
            candidates.push(parent.join("bpf2socks"));
        }
        candidates.push(magic_root.join("bpf2socks"));
    }
    for candidate in &candidates {
        if candidate.join("Cargo.toml").is_file() {
            return Ok(candidate.clone());
        }
    }
    Err(format!(
        "bpf2socks checkout not found (looked in {}); set BPF2SOCKS_DIR",
        candidates
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

/// Locates the `core/xray-rs` submodule workspace.
pub fn locate_xray_rs(root: &Path) -> Result<PathBuf, String> {
    let path = root
        .parent()
        .map(|p| p.join("core").join("xray-rs"))
        .unwrap_or_else(|| root.join("core").join("xray-rs"));
    if path.join("Cargo.toml").is_file() {
        Ok(path)
    } else {
        Err(format!(
            "xray-rs submodule not found at {} (run `git submodule update --init core/xray-rs`)",
            path.display()
        ))
    }
}

/// Reads the built `xray-rust` payload for `abi` and returns the
/// `MV_XRAY_SHA256=<hex>` env pair the helper compiles in for its integrity check.
/// Returns `None` when no ELF engine binary has been staged for that ABI yet.
pub fn xray_digest_env(prebuilt_root: &Path, abi: Abi) -> Option<(String, String)> {
    let path = prebuilt_root
        .join(abi.android_name())
        .join(Component::Xray.exec_name());
    let data = fs::read(path).ok()?;
    if data.len() < 4 || &data[..4] != b"\x7fELF" {
        return None;
    }
    Some(("MV_XRAY_SHA256".to_string(), sha256_hex(&data)))
}

/// Builds one component for one ABI and returns the unstripped cargo artifact.
/// `extra_env` supplies build-time variables (e.g. `MV_XRAY_SHA256` for helper).
pub fn build_component(
    component: Component,
    abi: Abi,
    release: bool,
    plan: &ToolchainPlan,
    root: &Path,
    extra_env: &[(String, String)],
) -> Result<PathBuf, String> {
    let cargo = cargo_exe();
    match component {
        Component::Helper => {
            let mut cmd = Command::new(&cargo);
            cmd.current_dir(root).args([
                "build",
                "-p",
                "mv2r-helper",
                "--bin",
                "xhuskydg_helper",
                "--target",
                abi.rust_target(),
            ]);
            if release {
                cmd.arg("--release");
            }
            apply_plan(&mut cmd, plan);
            cmd.envs(extra_env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
            run(cmd, &format!("build helper ({})", abi.android_name()))?;
            let artifact = target_dir(root)
                .join(abi.rust_target())
                .join(profile_dir(release))
                .join(component.exec_name());
            require_artifact(&artifact)
        }
        Component::Bpf2Socks => {
            let bpf_root = locate_bpf2socks(root)?;
            let mut cmd = Command::new(&cargo);
            cmd.current_dir(&bpf_root).args([
                "build",
                "--package",
                "bpf2socks",
                "--bin",
                "bpf2socks",
                "--target",
                abi.rust_target(),
            ]);
            if release {
                cmd.arg("--release");
            }
            apply_plan(&mut cmd, plan);
            run(cmd, &format!("build bpf2socks ({})", abi.android_name()))?;
            let artifact = target_dir(&bpf_root)
                .join(abi.rust_target())
                .join(profile_dir(release))
                .join(component.exec_name());
            require_artifact(&artifact)
        }
        Component::Xray => {
            let xray_root = locate_xray_rs(root)?;
            let mut cmd = Command::new(&cargo);
            cmd.current_dir(&xray_root).args([
                "build",
                "-p",
                "xray-cli",
                "--target",
                abi.rust_target(),
            ]);
            if release {
                cmd.arg("--release");
            }
            apply_plan(&mut cmd, plan);
            let what = format!("build xray-rust ({})", abi.android_name());
            if let Err(err) = run(cmd, &what) {
                return Err(format!(
                    "{err}\n\
                     hint: core/xray-rs pins its Rust toolchain via rust-toolchain.toml; install it and its Android targets with:\n  \
                     rustup toolchain install 1.96.0\n  \
                     rustup target add aarch64-linux-android x86_64-linux-android --toolchain 1.96.0"
                ));
            }
            let artifact = target_dir(&xray_root)
                .join(abi.rust_target())
                .join(profile_dir(release))
                .join("xray-rust");
            require_artifact(&artifact)
        }
        Component::Busybox => {
            let mut cmd = Command::new(&cargo);
            cmd.current_dir(root).args([
                "build",
                "-p",
                "mv2r-busybox",
                "--bin",
                "busybox",
                "--target",
                abi.rust_target(),
            ]);
            if release {
                cmd.arg("--release");
            }
            apply_plan(&mut cmd, plan);
            run(cmd, &format!("build busybox ({})", abi.android_name()))?;
            let artifact = target_dir(root)
                .join(abi.rust_target())
                .join(profile_dir(release))
                .join(component.exec_name());
            require_artifact(&artifact)
        }
    }
}

fn require_artifact(path: &Path) -> Result<PathBuf, String> {
    if path.is_file() {
        Ok(path.to_path_buf())
    } else {
        Err(format!(
            "expected build artifact not found: {}",
            path.display()
        ))
    }
}

/// Copies `artifact` into `prebuilt/<abi>/<exec_name>`, strips it with the NDK
/// `llvm-strip`, and records its size/hash. Returns the destination path.
pub fn install_artifact(
    plan: &ToolchainPlan,
    artifact: &Path,
    prebuilt_root: &Path,
    component: Component,
) -> Result<PathBuf, String> {
    let abi_dir = prebuilt_root.join(plan.abi.android_name());
    fs::create_dir_all(&abi_dir)
        .map_err(|e| format!("cannot create {}: {e}", abi_dir.display()))?;
    let dest = abi_dir.join(component.exec_name());
    fs::copy(artifact, &dest)
        .map_err(|e| format!("copy {} -> {}: {e}", artifact.display(), dest.display()))?;
    let mut strip = Command::new(&plan.strip);
    strip.arg("--strip-all").arg(&dest);
    let status = strip
        .status()
        .map_err(|e| format!("failed to run {}: {e}", plan.strip.display()))?;
    if !status.success() {
        return Err(format!(
            "{} --strip-all {} failed with {status}",
            plan.strip.display(),
            dest.display()
        ));
    }
    // APK-native-library alias (`lib/<abi>/lib<name>.so`).
    let lib_dest = abi_dir.join(component.lib_name());
    fs::copy(&dest, &lib_dest)
        .map_err(|e| format!("copy {} -> {}: {e}", dest.display(), lib_dest.display()))?;
    Ok(dest)
}

/// Prints path, size and SHA-256 of a produced binary.
pub fn report_binary(abi: Abi, component: Component, path: &Path) -> Result<(), String> {
    let data = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    println!(
        "xtask: prebuilt {} {} -> {} ({} bytes, sha256 {})",
        abi.android_name(),
        component.name(),
        path.display(),
        data.len(),
        sha256_hex(&data)
    );
    Ok(())
}

/// SHA-256 hex digest (self-contained so xtask needs no extra dependency).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let b = &chunk[i * 4..i * 4 + 4];
            *word = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        let _ = write!(out, "{word:08x}");
    }
    out
}

fn resolve_root() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot locate workspace root from xtask manifest dir".to_string())
}

/// Entry point for `cargo xtask native`.
pub fn cmd_native(args: &[String]) -> Result<(), String> {
    let opts = match parse_native_args(args)? {
        ParsedNative::Help => {
            print!("{NATIVE_USAGE}");
            return Ok(());
        }
        ParsedNative::Run(opts) => opts,
    };

    let root = resolve_root()?;
    let sdk_root = discover_sdk_root(&root);
    let ndk_root = discover_ndk(sdk_root.as_deref()).ok_or_else(|| {
        "Android NDK not found. Set ANDROID_NDK_HOME / ANDROID_NDK_ROOT or install an NDK under <sdk>/ndk."
            .to_string()
    })?;
    let ndk = ndk_layout(&ndk_root)?;
    let prebuilt_root = root.join("prebuilt");
    // Build the engine before the helper: the helper compiles the SHA-256 of
    // the staged `xray-rust` binary into its integrity check (MV_XRAY_SHA256).
    let components: Vec<Component> = match opts.only {
        Some(component) => vec![component],
        None => Component::ALL.to_vec(),
    };
    let profile = profile_dir(opts.release);

    for abi in &opts.abis {
        let plan = native_plan(&ndk, *abi, MIN_SDK)?;
        for component in &components {
            println!(
                "xtask: native {} {} ({profile}, NDK {})",
                abi.android_name(),
                component.name(),
                ndk.root
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            );
            let extra_env: Vec<(String, String)> = if *component == Component::Helper {
                match xray_digest_env(&prebuilt_root, *abi) {
                    Some(pair) => {
                        println!(
                            "xtask: helper embeds MV_XRAY_SHA256={} (staged xray-rust, {})",
                            pair.1,
                            abi.android_name()
                        );
                        vec![pair]
                    }
                    None => {
                        eprintln!(
                            "xtask: warning: no staged xray-rust for {}; building helper without MV_XRAY_SHA256 \
                             (xray integrity verification will refuse to run until the helper is rebuilt after `--only xray`)",
                            abi.android_name()
                        );
                        Vec::new()
                    }
                }
            } else {
                Vec::new()
            };
            let artifact =
                build_component(*component, *abi, opts.release, &plan, &root, &extra_env)?;
            let dest = install_artifact(&plan, &artifact, &prebuilt_root, *component)?;
            report_binary(*abi, *component, &dest)?;
            let alias = dest
                .parent()
                .map(|p| p.join(component.lib_name()))
                .unwrap_or_else(|| PathBuf::from(component.lib_name()));
            if alias.is_file() {
                println!(
                    "xtask: alias {} -> {}",
                    component.lib_name(),
                    alias.display()
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
            format!("llvm-strip{exe}"),
        ] {
            fs::write(bin.join(name), "").unwrap();
        }
        ndk_layout(dir).unwrap()
    }

    #[test]
    fn abi_mapping() {
        assert_eq!(Abi::Arm64V8a.android_name(), "arm64-v8a");
        assert_eq!(Abi::Arm64V8a.rust_target(), "aarch64-linux-android");
        assert_eq!(Abi::Arm64V8a.clang_prefix(), "aarch64-linux-android");
        assert_eq!(Abi::Arm64V8a.env_key(), "AARCH64_LINUX_ANDROID");
        assert_eq!(Abi::Arm64V8a.cc_key(), "aarch64_linux_android");
        assert_eq!(Abi::X86_64.android_name(), "x86_64");
        assert_eq!(Abi::X86_64.rust_target(), "x86_64-linux-android");
        assert_eq!(Abi::X86_64.clang_prefix(), "x86_64-linux-android");
        assert_eq!(Abi::X86_64.env_key(), "X86_64_LINUX_ANDROID");
        assert_eq!(Abi::X86_64.cc_key(), "x86_64_linux_android");
        assert_eq!(
            Abi::parse_selector("arm64-v8a").unwrap(),
            vec![Abi::Arm64V8a]
        );
        assert_eq!(Abi::parse_selector("x86_64").unwrap(), vec![Abi::X86_64]);
        assert_eq!(Abi::parse_selector("all").unwrap(), Abi::ALL.to_vec());
        assert!(Abi::parse_selector("armeabi-v7a").is_err());
    }

    #[test]
    fn component_mapping() {
        assert_eq!(Component::parse("helper").unwrap(), Component::Helper);
        assert_eq!(Component::parse("bpf2socks").unwrap(), Component::Bpf2Socks);
        assert_eq!(Component::parse("xray").unwrap(), Component::Xray);
        assert_eq!(Component::parse("busybox").unwrap(), Component::Busybox);
        assert!(Component::parse("webui").is_err());
        assert_eq!(Component::Helper.exec_name(), "xhuskydg_helper");
        assert_eq!(Component::Helper.lib_name(), "libxhuskydg_helper.so");
        assert_eq!(Component::Bpf2Socks.exec_name(), "bpf2socks");
        assert_eq!(Component::Bpf2Socks.lib_name(), "libbpf2socks.so");
        assert_eq!(Component::Xray.exec_name(), "xray-rust");
        assert_eq!(Component::Xray.lib_name(), "libxray.so");
        assert_eq!(Component::Busybox.exec_name(), "busybox");
        assert_eq!(Component::Busybox.lib_name(), "libbusybox.so");
    }

    #[test]
    fn parse_args_defaults_and_overrides() {
        assert_eq!(
            parse_native_args(&[]).unwrap(),
            ParsedNative::Run(NativeOptions::default())
        );
        assert_eq!(
            parse_native_args(&["--debug".to_string()]).unwrap(),
            ParsedNative::Run(NativeOptions {
                release: false,
                abis: Abi::ALL.to_vec(),
                only: None,
            })
        );
        let parsed = parse_native_args(&[
            "--release".to_string(),
            "--abi".to_string(),
            "x86_64".to_string(),
            "--only=helper".to_string(),
        ])
        .unwrap();
        assert_eq!(
            parsed,
            ParsedNative::Run(NativeOptions {
                release: true,
                abis: vec![Abi::X86_64],
                only: Some(Component::Helper),
            })
        );
        assert_eq!(
            parse_native_args(&["--help".to_string()]).unwrap(),
            ParsedNative::Help
        );
        assert!(parse_native_args(&["--abi".to_string()]).is_err());
        assert!(parse_native_args(&["--only".to_string()]).is_err());
        assert!(parse_native_args(&["--bogus".to_string()]).is_err());
    }

    #[test]
    fn native_plan_sets_ndk_env_and_page_flags() {
        let dir = tempfile::tempdir().unwrap();
        let ndk = fake_ndk(dir.path());
        let plan = native_plan(&ndk, Abi::Arm64V8a, MIN_SDK).unwrap();
        assert!(plan
            .linker
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("aarch64-linux-android26-clang"));
        let find = |key: &str| {
            plan.env
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(
            find("CC_aarch64_linux_android").unwrap(),
            plan.cc.display().to_string()
        );
        assert_eq!(
            find("CXX_aarch64-linux-android").unwrap(),
            plan.cxx.display().to_string()
        );
        assert_eq!(
            find("AR_aarch64_linux_android").unwrap(),
            plan.ar.display().to_string()
        );
        assert_eq!(
            find("RANLIB_aarch64_linux_android").unwrap(),
            plan.ranlib.display().to_string()
        );
        assert_eq!(
            find("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER").unwrap(),
            plan.linker.display().to_string()
        );
        let flags = find("CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS").unwrap();
        assert!(flags.contains("max-page-size=16384"), "{flags}");
        assert!(flags.contains("common-page-size=16384"), "{flags}");
        assert_eq!(find("ANDROID_ABI").unwrap(), "arm64-v8a");
        assert_eq!(find("ANDROID_PLATFORM").unwrap(), "android-26");
        assert_eq!(
            find("ANDROID_NDK_HOME").unwrap(),
            ndk.root.display().to_string()
        );
        let plan86 = native_plan(&ndk, Abi::X86_64, MIN_SDK).unwrap();
        assert!(plan86
            .linker
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("x86_64-linux-android26-clang"));
        assert!(plan86
            .env
            .iter()
            .any(|(k, _)| k == "CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER"));
        assert_eq!(
            plan86
                .env
                .iter()
                .find(|(k, _)| k == "ANDROID_ABI")
                .unwrap()
                .1,
            "x86_64"
        );
    }

    #[test]
    fn missing_ndk_clang_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("toolchains/llvm/prebuilt/test-host/bin");
        fs::create_dir_all(&bin).unwrap();
        let ndk = ndk_layout(dir.path()).unwrap();
        let err = native_plan(&ndk, Abi::Arm64V8a, MIN_SDK).unwrap_err();
        assert!(err.contains("aarch64-linux-android26-clang"), "{err}");
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn xray_digest_env_reads_staged_elf() {
        let dir = tempfile::tempdir().unwrap();
        let abi_dir = dir.path().join("arm64-v8a");
        fs::create_dir_all(&abi_dir).unwrap();
        assert_eq!(xray_digest_env(dir.path(), Abi::Arm64V8a), None);
        fs::write(abi_dir.join("xray-rust"), b"not an elf").unwrap();
        assert_eq!(xray_digest_env(dir.path(), Abi::Arm64V8a), None);
        let fake_elf = b"\x7fELFpayload";
        fs::write(abi_dir.join("xray-rust"), fake_elf).unwrap();
        assert_eq!(
            xray_digest_env(dir.path(), Abi::Arm64V8a),
            Some(("MV_XRAY_SHA256".to_string(), sha256_hex(fake_elf),))
        );
        assert_eq!(xray_digest_env(dir.path(), Abi::X86_64), None);
    }

    #[test]
    fn prebuilt_layout_names() {
        for abi in Abi::ALL {
            for component in Component::ALL {
                assert!(!abi.android_name().is_empty());
                assert!(!component.exec_name().is_empty());
                assert!(component.lib_name().starts_with("lib"));
                assert!(component.lib_name().ends_with(".so"));
            }
        }
    }
}
