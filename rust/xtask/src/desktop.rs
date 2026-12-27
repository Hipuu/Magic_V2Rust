//! `cargo xtask desktop`: build and assemble the portable PC edition package.
//!
//! The reference PC edition (`desktop/build.sh`) produced
//! `desktop/dist/<os>-amd64/` with `magicv2ray-pc[.exe]`, `xray[.exe]`,
//! `webroot/`, `geoip.dat` and `geosite.dat` (plus optional `wintun.dll`).
//! The Rust package keeps that portable layout with the ADR-002 engine names:
//! the desktop binary is packaged as `magicv2ray-pc[.exe]`, the engine as
//! `xray-rust[.exe]`, and an `xray-rs[.exe]` alias because the desktop
//! default engine lookup expects that name.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

const DESKTOP_USAGE: &str = "\
usage: cargo xtask desktop [options]

Builds mv2r-desktop and the host xray-rust engine (core/xray-rs package
xray-cli) and stages the WASM WebUI bundle, then assembles a portable PC
package into rust/dist/magic_v2rust-pc-<host-triple>/:
  magicv2ray-pc[.exe]   desktop binary (reference PC name)
  xray-rust[.exe]       engine binary (package xray-cli)
  xray-rs[.exe]         engine alias expected by the desktop default lookup
  geoip.dat, geosite.dat
  webroot/              WebUI assets + pkg/ (mv2r-webui.js, mv2r-webui_bg.wasm)
  README.md, LICENSE, LICENSE-geodata, LICENSE-xray-rs

options:
  --release             build desktop binary + engine with cargo --release (default)
  --debug               build desktop binary + engine with the dev profile
                        (faster, much bigger; webui still uses `xtask webui` release)
  --skip-engine         do not build the engine; stage the cached binary if present
  --skip-webui          reuse the existing crates/mv2r-webui/pkg bundle
  --rebuild-engine      rebuild the engine even when a cached binary exists
                        (also enabled by MV2R_REBUILD_ENGINE=1)
  --zip                 also write rust/dist/magic_v2rust-pc-<host-triple>.zip
  --target <triple>     build for a cargo target triple (default: host)
  --linux-tar           package the Linux server tarball instead of the PC zip:
                        rust/dist/magic_v2rust-linux-<arch>.tar.gz (top-level magicv2ray/)
  --dist <dir>          output directory (default: rust/dist)
  -h, --help            show this help

The first host release build of xray-cli can take a long time (aws-lc-rs/LTO)
and needs the pinned toolchain from core/xray-rs/rust-toolchain.toml:
  rustup toolchain install 1.96.0
A cached core/xray-rs/target/<profile>/xray-rust[.exe] is reused; if the engine
build is skipped or fails the package is still written without the engine and a
hint is printed.
";

/// Required top-level assets from the shipped webroot (in addition to pkg/).
const WEBROOT_REQUIRED: &[&str] = &[
    "index.html",
    "login.html",
    "loader.js",
    "style.css",
    "remote-login.css",
    "favicon.png",
    "favicon.svg",
];
const PKG_REQUIRED: &[&str] = &["mv2r-webui.js", "mv2r-webui_bg.wasm"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopOptions {
    pub release: bool,
    pub skip_engine: bool,
    pub skip_webui: bool,
    pub rebuild_engine: bool,
    pub zip: bool,
    pub dist: Option<PathBuf>,
    pub target: Option<String>,
    pub linux_tar: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopInvocation {
    Help,
    Run(DesktopOptions),
}

impl Default for DesktopOptions {
    fn default() -> Self {
        Self {
            release: true,
            skip_engine: false,
            skip_webui: false,
            rebuild_engine: false,
            zip: false,
            dist: None,
            target: None,
            linux_tar: false,
        }
    }
}

pub fn parse_args(args: &[String]) -> Result<DesktopInvocation, String> {
    let mut opts = DesktopOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(DesktopInvocation::Help),
            "--release" => opts.release = true,
            "--debug" | "--dev" => opts.release = false,
            "--skip-engine" => opts.skip_engine = true,
            "--skip-webui" => opts.skip_webui = true,
            "--rebuild-engine" => opts.rebuild_engine = true,
            "--zip" => opts.zip = true,
            "--linux-tar" => opts.linux_tar = true,
            "--target" => {
                i += 1;
                let value = args.get(i).ok_or_else(|| {
                    format!("desktop: `--target` needs a value\n\n{DESKTOP_USAGE}")
                })?;
                if value.is_empty() {
                    return Err(format!(
                        "desktop: `--target` needs a non-empty value\n\n{DESKTOP_USAGE}"
                    ));
                }
                opts.target = Some(value.clone());
            }
            other if other.starts_with("--target=") => {
                let value = &other["--target=".len()..];
                if value.is_empty() {
                    return Err(format!(
                        "desktop: `--target` needs a non-empty value\n\n{DESKTOP_USAGE}"
                    ));
                }
                opts.target = Some(value.to_string());
            }
            "--dist" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| format!("desktop: `--dist` needs a value\n\n{DESKTOP_USAGE}"))?;
                if value.is_empty() {
                    return Err(format!(
                        "desktop: `--dist` needs a non-empty value\n\n{DESKTOP_USAGE}"
                    ));
                }
                opts.dist = Some(PathBuf::from(value));
            }
            other if other.starts_with("--dist=") => {
                let value = &other["--dist=".len()..];
                if value.is_empty() {
                    return Err(format!(
                        "desktop: `--dist` needs a non-empty value\n\n{DESKTOP_USAGE}"
                    ));
                }
                opts.dist = Some(PathBuf::from(value));
            }
            other => {
                return Err(format!(
                    "desktop: unknown option `{other}`\n\n{DESKTOP_USAGE}"
                ))
            }
        }
        i += 1;
    }
    Ok(DesktopInvocation::Run(opts))
}

/// Parses `host: <triple>` from `rustc -vV`.
pub fn parse_rustc_host(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        line.strip_prefix("host: ")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    })
}

fn fallback_host_triple() -> String {
    match (env::consts::ARCH, env::consts::OS) {
        ("x86_64", "windows") => "x86_64-pc-windows-msvc".to_string(),
        ("aarch64", "windows") => "aarch64-pc-windows-msvc".to_string(),
        ("x86_64", "linux") => "x86_64-unknown-linux-gnu".to_string(),
        ("aarch64", "linux") => "aarch64-unknown-linux-gnu".to_string(),
        ("x86_64", "macos") => "x86_64-apple-darwin".to_string(),
        ("aarch64", "macos") => "aarch64-apple-darwin".to_string(),
        (arch, os) => format!("{arch}-unknown-{os}"),
    }
}

fn host_triple() -> String {
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"));
    let parsed = Command::new(rustc)
        .arg("-vV")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| parse_rustc_host(&String::from_utf8_lossy(&out.stdout)));
    parsed.unwrap_or_else(fallback_host_triple)
}

/// `name` with `.exe` appended on Windows hosts.
pub fn host_exe_name(name: &str, windows: bool) -> String {
    if windows {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

fn profile_dir(release: bool) -> &'static str {
    if release {
        "release"
    } else {
        "debug"
    }
}

/// Picks the `cargo` on PATH (the rustup proxy, which honors each nested
/// workspace's `rust-toolchain.toml`) over `$CARGO` (which under `cargo run`
/// points straight at the outer toolchain's binary).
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

fn run_command(mut command: Command, what: &str) -> Result<(), String> {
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

fn build_desktop(
    root: &Path,
    release: bool,
    target: Option<&str>,
    windows: bool,
) -> Result<PathBuf, String> {
    let cargo = cargo_exe();
    let mut cmd = Command::new(&cargo);
    cmd.current_dir(root).args(["build", "-p", "mv2r-desktop"]);
    if release {
        cmd.arg("--release");
    }
    if let Some(triple) = target {
        cmd.args(["--target", triple]);
    }
    cmd.env_remove("RUSTUP_TOOLCHAIN");
    run_command(cmd, "build mv2r-desktop")?;
    let exe = host_exe_name("mv2r-desktop", windows);
    let artifact = match target {
        Some(triple) => target_dir(root)
            .join(triple)
            .join(profile_dir(release))
            .join(exe),
        None => target_dir(root).join(profile_dir(release)).join(exe),
    };
    if artifact.is_file() {
        Ok(artifact)
    } else {
        Err(format!(
            "expected desktop artifact not found: {}",
            artifact.display()
        ))
    }
}

fn xray_engine_binary(
    xray_root: &Path,
    windows: bool,
    release: bool,
    target: Option<&str>,
) -> PathBuf {
    let base = match target {
        Some(triple) => target_dir(xray_root).join(triple),
        None => target_dir(xray_root),
    };
    base.join(profile_dir(release))
        .join(host_exe_name("xray-rust", windows))
}

fn build_xray_engine(xray_root: &Path, release: bool, target: Option<&str>) -> Result<(), String> {
    let cargo = cargo_exe();
    let mut cmd = Command::new(&cargo);
    cmd.current_dir(xray_root).args(["build", "-p", "xray-cli"]);
    if release {
        cmd.arg("--release");
    }
    if let Some(triple) = target {
        cmd.args(["--target", triple]);
    }
    // Drop the outer toolchain override so core/xray-rs's rust-toolchain.toml
    // (1.96.0) is honored.
    cmd.env_remove("RUSTUP_TOOLCHAIN");
    let profile = if release { "release" } else { "dev" };
    run_command(
        cmd,
        &format!(
            "build xray-rust ({profile}{}; core/xray-rs pins Rust 1.96.0)",
            target.map(|t| format!(", target {t}")).unwrap_or_default()
        ),
    )
}

fn engine_hint(release: bool, xray_root: Option<&Path>) -> String {
    let profile = if release { " --release" } else { "" };
    let where_ = match xray_root {
        Some(p) => format!("cd \"{}\" && ", p.display()),
        None => "cd core/xray-rs && ".to_string(),
    };
    format!(
        "hint: build the engine with `{where_}cargo build{profile} -p xray-cli` \
         (needs Rust 1.96.0: `rustup toolchain install 1.96.0`; the first release \
         build is slow due to aws-lc-rs/LTO), then re-run without --skip-engine"
    )
}

/// Reuses a cached engine binary unless `rebuild` is set, otherwise builds it.
/// Build failures never abort packaging: a cached binary is preferred and the
/// function returns `None` with a hint when no binary is available.
fn prepare_engine(
    xray_root: Option<&Path>,
    windows: bool,
    release: bool,
    skip_engine: bool,
    rebuild: bool,
    target: Option<&str>,
) -> Option<PathBuf> {
    let Some(xray_root) = xray_root else {
        println!(
            "xtask: warning: core/xray-rs submodule not found (run `git submodule update --init core/xray-rs`)"
        );
        println!("xtask: {}", engine_hint(release, None));
        return None;
    };
    let artifact = xray_engine_binary(xray_root, windows, release, target);

    if skip_engine {
        if artifact.is_file() {
            println!(
                "xtask: --skip-engine: staging cached engine {}",
                artifact.display()
            );
            return Some(artifact);
        }
        println!(
            "xtask: warning: --skip-engine and no cached engine at {}",
            artifact.display()
        );
        println!("xtask: {}", engine_hint(release, Some(xray_root)));
        return None;
    }

    let env_rebuild = env::var("MV2R_REBUILD_ENGINE")
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            !v.is_empty() && v != "0" && v != "false" && v != "no"
        })
        .unwrap_or(false);
    if artifact.is_file() && !rebuild && !env_rebuild {
        println!(
            "xtask: reusing cached engine {} (pass --rebuild-engine to rebuild)",
            artifact.display()
        );
        return Some(artifact);
    }

    match build_xray_engine(xray_root, release, target) {
        Ok(()) if artifact.is_file() => Some(artifact),
        Ok(()) => {
            println!(
                "xtask: warning: engine build finished but {} is missing",
                artifact.display()
            );
            println!("xtask: {}", engine_hint(release, Some(xray_root)));
            None
        }
        Err(err) => {
            println!("xtask: warning: {err}");
            if artifact.is_file() {
                println!(
                    "xtask: using previously built engine {}",
                    artifact.display()
                );
                Some(artifact)
            } else {
                println!("xtask: packaging without the xray-rust engine");
                println!("xtask: {}", engine_hint(release, Some(xray_root)));
                None
            }
        }
    }
}

fn copy_file(src: &Path, dst: &Path) -> Result<u64, String> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    fs::copy(src, dst).map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
    let len = fs::metadata(dst)
        .map_err(|e| format!("cannot stat {}: {e}", dst.display()))?
        .len();
    Ok(len)
}

fn remove_path(path: &Path) -> Result<(), String> {
    if path.is_dir() {
        fs::remove_dir_all(path).map_err(|e| format!("cannot clear {}: {e}", path.display()))
    } else if path.exists() {
        fs::remove_file(path).map_err(|e| format!("cannot remove {}: {e}", path.display()))
    } else {
        Ok(())
    }
}

fn copy_dir_contents(src: &Path, dst: &Path, skip_top: &[&str]) -> Result<(usize, u64), String> {
    fs::create_dir_all(dst).map_err(|e| format!("cannot create {}: {e}", dst.display()))?;
    let read = fs::read_dir(src).map_err(|e| format!("cannot read {}: {e}", src.display()))?;
    let mut entries = Vec::new();
    for entry in read {
        entries.push(entry.map_err(|e| format!("cannot read {}: {e}", src.display()))?);
    }
    entries.sort_by_key(|e| e.file_name());
    let mut count = 0usize;
    let mut bytes = 0u64;
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if skip_top.contains(&name.as_str()) {
            continue;
        }
        let path = entry.path();
        let ty = entry
            .file_type()
            .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        if ty.is_dir() {
            let (c, b) = copy_dir_contents(&path, &dst.join(&name), &[])?;
            count += c;
            bytes += b;
        } else if ty.is_file() {
            bytes += copy_file(&path, &dst.join(&name))?;
            count += 1;
        }
    }
    Ok((count, bytes))
}

fn missing_files(dir: &Path, required: &[&str]) -> Vec<String> {
    required
        .iter()
        .copied()
        .filter(|rel| !dir.join(rel).is_file())
        .map(str::to_string)
        .collect()
}

/// Copies the shipped webroot assets (everything except `pkg/`, including the
/// `flag/` directory and favicons) and stages the WASM bundle into
/// `dest/pkg/`. Returns `(file count, total bytes)`.
pub fn stage_webroot(
    webroot_src: &Path,
    pkg_src: &Path,
    dest: &Path,
) -> Result<(usize, u64), String> {
    if !webroot_src.is_dir() {
        return Err(format!(
            "webroot source directory not found: {}",
            webroot_src.display()
        ));
    }
    let missing = missing_files(webroot_src, WEBROOT_REQUIRED);
    if !missing.is_empty() {
        return Err(format!(
            "webroot {} is missing required assets: {}",
            webroot_src.display(),
            missing.join(", ")
        ));
    }
    let missing_pkg = missing_files(pkg_src, PKG_REQUIRED);
    if !missing_pkg.is_empty() {
        return Err(format!(
            "WebUI WASM bundle is incomplete in {}: missing {}. \
             Run `cargo run -p xtask -- webui` first (or drop --skip-webui).",
            pkg_src.display(),
            missing_pkg.join(", ")
        ));
    }
    remove_path(dest)?;
    let (mut count, mut bytes) = copy_dir_contents(webroot_src, dest, &["pkg"])?;
    let pkg_dest = dest.join("pkg");
    fs::create_dir_all(&pkg_dest)
        .map_err(|e| format!("cannot create {}: {e}", pkg_dest.display()))?;
    for name in PKG_REQUIRED {
        bytes += copy_file(&pkg_src.join(name), &pkg_dest.join(name))?;
        count += 1;
    }
    Ok((count, bytes))
}

/// Copies the engine binary as `xray-rust[.exe]` and the desktop-lookup alias
/// `xray-rs[.exe]`. Returns the staged `(file name, bytes)` entries.
pub fn stage_engine_binary(
    artifact: &Path,
    dest_dir: &Path,
    windows: bool,
) -> Result<Vec<(String, u64)>, String> {
    if !artifact.is_file() {
        return Err(format!("engine binary not found: {}", artifact.display()));
    }
    fs::create_dir_all(dest_dir)
        .map_err(|e| format!("cannot create {}: {e}", dest_dir.display()))?;
    let mut staged = Vec::new();
    for name in [
        host_exe_name("xray-rust", windows),
        host_exe_name("xray-rs", windows),
    ] {
        let bytes = copy_file(artifact, &dest_dir.join(&name))?;
        staged.push((name, bytes));
    }
    Ok(staged)
}

fn collect_files(dir: &Path, rel: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let read = fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    let mut entries = Vec::new();
    for entry in read {
        entries.push(entry.map_err(|e| format!("cannot read {}: {e}", dir.display()))?);
    }
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name();
        let path = entry.path();
        let next_rel = rel.join(&name);
        let ty = entry
            .file_type()
            .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        if ty.is_dir() {
            collect_files(&path, &next_rel, out)?;
        } else if ty.is_file() {
            out.push(next_rel);
        }
    }
    Ok(())
}

fn is_executable_entry(rel: &Path) -> bool {
    if rel.components().count() != 1 {
        return false;
    }
    let name = rel.to_string_lossy().to_ascii_lowercase();
    name.ends_with(".exe") || !name.contains('.')
}

/// Writes every file under `dir` into a deflated zip named `zip_path`, with
/// entry names prefixed by `top_level/` (forward slashes on every host).
pub fn write_zip(dir: &Path, zip_path: &Path, top_level: &str) -> Result<u64, String> {
    if let Some(parent) = zip_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    remove_path(zip_path)?;
    let file = fs::File::create(zip_path)
        .map_err(|e| format!("cannot create {}: {e}", zip_path.display()))?;
    let mut files = Vec::new();
    collect_files(dir, Path::new(""), &mut files)?;
    files.sort();
    let prefix = top_level.trim_matches('/');
    let mut writer = zip::ZipWriter::new(file);
    for rel in &files {
        let normalized = rel.to_string_lossy().replace('\\', "/");
        let name = if prefix.is_empty() {
            normalized
        } else {
            format!("{prefix}/{normalized}")
        };
        let mode = if is_executable_entry(rel) {
            0o755
        } else {
            0o644
        };
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .unix_permissions(mode);
        writer
            .start_file(name, options)
            .map_err(|e| format!("zip error: {e}"))?;
        let data = fs::read(dir.join(rel))
            .map_err(|e| format!("cannot read {}: {e}", dir.join(rel).display()))?;
        writer
            .write_all(&data)
            .map_err(|e| format!("zip write error: {e}"))?;
    }
    writer
        .finish()
        .map_err(|e| format!("zip finish error: {e}"))?;
    let size = fs::metadata(zip_path)
        .map_err(|e| format!("cannot stat {}: {e}", zip_path.display()))?
        .len();
    Ok(size)
}

pub struct AssembleInput {
    pub out_dir: PathBuf,
    pub windows: bool,
    pub desktop_binary: PathBuf,
    pub engine_binary: Option<PathBuf>,
    /// `(source path, destination file name)` pairs for optional support files
    /// (geo databases, README, licenses). Missing sources are skipped with a
    /// warning.
    pub support_sources: Vec<(PathBuf, String)>,
    pub webroot_src: PathBuf,
    pub pkg_src: PathBuf,
    pub zip_path: Option<PathBuf>,
}

pub struct AssembleReport {
    pub files: Vec<(String, u64)>,
    pub total_files: usize,
    pub total_bytes: u64,
    pub engine_included: bool,
    pub zip: Option<(PathBuf, u64)>,
}

/// Assembles the portable directory from already-built artifacts and
/// optionally writes its zip. All inputs are explicit so tests can run with
/// fake files in a temp directory.
pub fn assemble_portable(input: &AssembleInput) -> Result<AssembleReport, String> {
    if !input.desktop_binary.is_file() {
        return Err(format!(
            "desktop binary not found: {}",
            input.desktop_binary.display()
        ));
    }
    remove_path(&input.out_dir)?;
    fs::create_dir_all(&input.out_dir)
        .map_err(|e| format!("cannot create {}: {e}", input.out_dir.display()))?;

    let mut files: Vec<(String, u64)> = Vec::new();
    let mut total_files = 0usize;
    let mut total_bytes = 0u64;

    let desktop_name = host_exe_name("magicv2ray-pc", input.windows);
    let bytes = copy_file(&input.desktop_binary, &input.out_dir.join(&desktop_name))?;
    files.push((desktop_name, bytes));
    total_files += 1;
    total_bytes += bytes;

    let mut engine_included = false;
    if let Some(engine) = &input.engine_binary {
        if engine.is_file() {
            let staged = stage_engine_binary(engine, &input.out_dir, input.windows)?;
            for (name, bytes) in staged {
                files.push((name, bytes));
                total_files += 1;
                total_bytes += bytes;
            }
            engine_included = true;
        } else {
            println!(
                "xtask: warning: engine binary disappeared: {}",
                engine.display()
            );
        }
    }

    let (webroot_files, webroot_bytes) = stage_webroot(
        &input.webroot_src,
        &input.pkg_src,
        &input.out_dir.join("webroot"),
    )?;
    files.push((format!("webroot/ ({webroot_files} files)"), webroot_bytes));
    total_files += webroot_files;
    total_bytes += webroot_bytes;

    for (src, dest_name) in &input.support_sources {
        if dest_name.contains('/') || dest_name.contains('\\') || dest_name == "webroot" {
            return Err(format!("invalid support file name: {dest_name}"));
        }
        if src.is_file() {
            let bytes = copy_file(src, &input.out_dir.join(dest_name))?;
            files.push((dest_name.clone(), bytes));
            total_files += 1;
            total_bytes += bytes;
        } else {
            println!("xtask: warning: support file not found: {}", src.display());
        }
    }

    let zip = match &input.zip_path {
        Some(zip_path) => {
            let top_level = input
                .out_dir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "magic_v2rust-pc".to_string());
            let size = write_zip(&input.out_dir, zip_path, &top_level)?;
            Some((zip_path.clone(), size))
        }
        None => None,
    };

    Ok(AssembleReport {
        files,
        total_files,
        total_bytes,
        engine_included,
        zip,
    })
}

/// Entry point for `cargo xtask desktop`.
pub fn cmd_desktop(args: &[String]) -> Result<(), String> {
    let opts = match parse_args(args)? {
        DesktopInvocation::Help => {
            print!("{DESKTOP_USAGE}");
            return Ok(());
        }
        DesktopInvocation::Run(opts) => opts,
    };
    let root = crate::workspace_root()?;
    let repo = root
        .parent()
        .ok_or_else(|| "cannot locate repository root".to_string())?
        .to_path_buf();
    let host = host_triple();
    let target = opts.target.clone();
    let triple = target.clone().unwrap_or_else(|| host.clone());
    let windows = triple.contains("windows");
    let dist = opts.dist.clone().unwrap_or_else(|| root.join("dist"));
    let linux_arch = if opts.linux_tar {
        Some(linux_arch_for_triple(&triple)?)
    } else {
        None
    };
    let package_name = match linux_arch {
        Some(arch) => format!("linux-{arch}"),
        None => format!("magic_v2rust-pc-{host}"),
    };
    let out_dir = match linux_arch {
        Some(_) => dist.join(&package_name).join("magicv2ray"),
        None => dist.join(&package_name),
    };
    let zip_path = if linux_arch.is_none() && opts.zip {
        Some(dist.join(format!("{package_name}.zip")))
    } else {
        None
    };
    let tar_path = linux_arch.map(|arch| dist.join(format!("magic_v2rust-linux-{arch}.tar.gz")));
    println!(
        "==> desktop package {package_name} ({})",
        if opts.release { "release" } else { "debug" }
    );
    println!("    output: {}", out_dir.display());

    println!("==> [1/4] build mv2r-desktop");
    let desktop_binary = build_desktop(&root, opts.release, target.as_deref(), windows)?;

    println!("==> [2/4] webui bundle");
    let pkg_dir = root.join("crates").join("mv2r-webui").join("pkg");
    let pkg_src = if opts.skip_webui {
        println!(
            "xtask: --skip-webui: using existing bundle in {}",
            pkg_dir.display()
        );
        pkg_dir.clone()
    } else {
        crate::cmd_webui(&[])?;
        pkg_dir
    };
    let webroot_src = repo
        .join("app")
        .join("src")
        .join("main")
        .join("assets")
        .join("webroot");

    println!("==> [3/4] engine xray-rust");
    let xray_root = crate::native::locate_xray_rs(&root).ok();
    if xray_root.is_none() {
        println!(
            "xtask: warning: xray-rs submodule not found (run `git submodule update --init core/xray-rs`)"
        );
    }
    let engine_binary = if opts.skip_engine {
        prepare_engine(
            xray_root.as_deref(),
            windows,
            opts.release,
            true,
            false,
            target.as_deref(),
        )
    } else {
        prepare_engine(
            xray_root.as_deref(),
            windows,
            opts.release,
            false,
            opts.rebuild_engine,
            target.as_deref(),
        )
    };

    println!("==> [4/4] assemble portable directory");
    let mut support_sources = vec![
        (
            repo.join("module").join("bin").join("geoip.dat"),
            "geoip.dat".to_string(),
        ),
        (
            repo.join("module").join("bin").join("geosite.dat"),
            "geosite.dat".to_string(),
        ),
        (repo.join("LICENSE"), "LICENSE".to_string()),
        (
            repo.join("module").join("bin").join("LICENSE"),
            "LICENSE-geodata".to_string(),
        ),
        (
            repo.join("core").join("xray-rs").join("LICENSE"),
            "LICENSE-xray-rs".to_string(),
        ),
        (
            root.join("crates").join("mv2r-desktop").join("README.md"),
            "README.md".to_string(),
        ),
    ];
    if linux_arch.is_some() {
        support_sources.push((repo.join("install.sh"), "install.sh".to_string()));
    }
    let report = assemble_portable(&AssembleInput {
        out_dir: out_dir.clone(),
        windows,
        desktop_binary,
        engine_binary,
        support_sources,
        webroot_src,
        pkg_src,
        zip_path,
    })?;
    println!("xtask: portable PC package contents:");
    for (name, bytes) in &report.files {
        println!("    {name:<32} {bytes} bytes");
    }
    println!(
        "xtask: {} ({total_files} files, {total_bytes} bytes)",
        out_dir.display(),
        total_files = report.total_files,
        total_bytes = report.total_bytes
    );
    if let Some((zip, size)) = &report.zip {
        println!("xtask: zip {} ({size} bytes)", zip.display());
    }
    if !report.engine_included {
        if linux_arch.is_some() {
            return Err(format!(
                "Linux server package {} has no engine binary; build xray-rust first",
                out_dir.display()
            ));
        }
        println!(
            "xtask: warning: package has no engine binary; the UI starts but the proxy needs xray-rs/xray-rust next to the exe"
        );
    }
    if let Some(tar) = &tar_path {
        let parent = dist.join(&package_name);
        let size = write_tar_gz(&parent, "magicv2ray", tar)?;
        println!("xtask: tar {} ({size} bytes)", tar.display());
        #[cfg(unix)]
        write_sha256_file(&dist, tar)?;
    }
    Ok(())
}

/// Linux release asset arch name (`amd64` / `arm64`) for a target triple.
fn linux_arch_for_triple(triple: &str) -> Result<&'static str, String> {
    if !triple.contains("linux") {
        return Err(format!(
            "desktop: --linux-tar needs a Linux target (got {triple})"
        ));
    }
    if triple.starts_with("x86_64-") {
        Ok("amd64")
    } else if triple.starts_with("aarch64-") {
        Ok("arm64")
    } else {
        Err(format!(
            "desktop: --linux-tar supports x86_64-* and aarch64-* Linux targets (got {triple})"
        ))
    }
}

/// `tar -C <parent> -czf <tar_path> <entry>`: the Linux server tarball keeps
/// the top-level `magicv2ray/` directory install.sh extracts into /usr/local.
fn write_tar_gz(parent: &Path, entry: &str, tar_path: &Path) -> Result<u64, String> {
    if let Some(dir) = tar_path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let _ = fs::remove_file(tar_path);
    let status = Command::new("tar")
        .arg("-C")
        .arg(parent)
        .arg("-czf")
        .arg(tar_path)
        .arg(entry)
        .status()
        .map_err(|e| format!("cannot run tar: {e}"))?;
    if !status.success() {
        return Err(format!("tar failed with {status}"));
    }
    fs::metadata(tar_path)
        .map(|m| m.len())
        .map_err(|e| format!("cannot stat {}: {e}", tar_path.display()))
}

/// Writes `<file name>.sha256` with `sha256sum`'s `<hash>  <name>` line.
#[cfg(unix)]
fn write_sha256_file(dist: &Path, tar_path: &Path) -> Result<(), String> {
    let name = tar_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let out = Command::new("sha256sum")
        .current_dir(dist)
        .arg(&name)
        .output()
        .map_err(|e| format!("cannot run sha256sum: {e}"))?;
    if !out.status.success() {
        return Err(format!("sha256sum failed with {}", out.status));
    }
    let sha_path = dist.join(format!("{name}.sha256"));
    fs::write(&sha_path, out.stdout)
        .map_err(|e| format!("cannot write {}: {e}", sha_path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::Read;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn touch(path: &Path, data: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, data).unwrap();
    }

    fn fake_webroot(base: &Path) -> (PathBuf, PathBuf) {
        let webroot = base.join("webroot-src");
        for rel in WEBROOT_REQUIRED {
            touch(&webroot.join(rel), format!("asset {rel}").as_bytes());
        }
        touch(
            &webroot.join("flag").join("flags_w40").join("ad.png"),
            b"png",
        );
        // The staged pkg/ inside the source webroot is ignored; pkg_src wins.
        touch(&webroot.join("pkg").join("stale.txt"), b"stale");
        let pkg = base.join("pkg-src");
        touch(&pkg.join("mv2r-webui.js"), b"export default {};");
        touch(&pkg.join("mv2r-webui_bg.wasm"), b"\0asm\x01\0\0\0");
        (webroot, pkg)
    }

    #[test]
    fn parse_args_defaults_and_flags() {
        let DesktopInvocation::Run(defaults) = parse_args(&[]).unwrap() else {
            panic!("expected run");
        };
        assert_eq!(defaults, DesktopOptions::default());
        assert!(defaults.release);
        assert!(!defaults.skip_engine && !defaults.skip_webui && !defaults.zip);
        assert!(defaults.dist.is_none());
        assert!(defaults.target.is_none() && !defaults.linux_tar);

        let DesktopInvocation::Run(o) =
            parse_args(&args(&["--debug", "--skip-engine", "--zip"])).unwrap()
        else {
            panic!("expected run");
        };
        assert!(!o.release);
        assert!(o.skip_engine);
        assert!(o.zip);
        assert!(!o.skip_webui);

        let DesktopInvocation::Run(o) = parse_args(&args(&[
            "--debug",
            "--release",
            "--skip-webui",
            "--rebuild-engine",
            "--dist",
            "out/pkg",
        ]))
        .unwrap() else {
            panic!("expected run");
        };
        assert!(o.release);
        assert!(o.skip_webui);
        assert!(o.rebuild_engine);
        assert_eq!(o.dist, Some(PathBuf::from("out/pkg")));

        let DesktopInvocation::Run(o) =
            parse_args(&args(&["--dist=custom/dir", "--debug"])).unwrap()
        else {
            panic!("expected run");
        };
        assert_eq!(o.dist, Some(PathBuf::from("custom/dir")));
        assert!(!o.release);

        let DesktopInvocation::Run(o) = parse_args(&args(&[
            "--linux-tar",
            "--target",
            "aarch64-unknown-linux-gnu",
        ]))
        .unwrap() else {
            panic!("expected run");
        };
        assert!(o.linux_tar);
        assert_eq!(o.target.as_deref(), Some("aarch64-unknown-linux-gnu"));
        let DesktopInvocation::Run(o) =
            parse_args(&args(&["--target=x86_64-unknown-linux-gnu"])).unwrap()
        else {
            panic!("expected run");
        };
        assert_eq!(o.target.as_deref(), Some("x86_64-unknown-linux-gnu"));
        assert!(!o.linux_tar);
    }

    #[test]
    fn linux_tar_arch_names() {
        assert_eq!(
            linux_arch_for_triple("x86_64-unknown-linux-gnu").unwrap(),
            "amd64"
        );
        assert_eq!(
            linux_arch_for_triple("aarch64-unknown-linux-gnu").unwrap(),
            "arm64"
        );
        assert_eq!(
            linux_arch_for_triple("x86_64-unknown-linux-musl").unwrap(),
            "amd64"
        );
        assert!(linux_arch_for_triple("x86_64-pc-windows-msvc").is_err());
        assert!(linux_arch_for_triple("i686-unknown-linux-gnu").is_err());
    }

    #[test]
    fn parse_args_help_and_errors() {
        for flag in ["-h", "--help"] {
            assert_eq!(parse_args(&args(&[flag])).unwrap(), DesktopInvocation::Help);
        }
        for bad in [
            args(&["--nope"]),
            args(&["--dist"]),
            args(&["--dist="]),
            args(&["--dist", ""]),
        ] {
            let err = parse_args(&bad).unwrap_err();
            assert!(err.contains("desktop:"), "{err}");
            assert!(err.contains("usage: cargo xtask desktop"), "{err}");
        }
        assert!(DESKTOP_USAGE.contains("--skip-engine"));
        assert!(DESKTOP_USAGE.contains("--skip-webui"));
        assert!(DESKTOP_USAGE.contains("--zip"));
        assert!(DESKTOP_USAGE.contains("--release"));
        assert!(DESKTOP_USAGE.contains("--debug"));
        assert!(DESKTOP_USAGE.contains("xray-rs[.exe]"));
    }

    #[test]
    fn host_triple_and_exe_names() {
        let sample = "rustc 1.96.0 (abc 2026-01-01)\nbinary: rustc\nhost: x86_64-pc-windows-msvc\nrelease: 1.96.0\n";
        assert_eq!(
            parse_rustc_host(sample).as_deref(),
            Some("x86_64-pc-windows-msvc")
        );
        assert_eq!(parse_rustc_host("no host line"), None);
        assert_eq!(parse_rustc_host("host: \n"), None);
        assert_eq!(host_exe_name("xray-rust", true), "xray-rust.exe");
        assert_eq!(host_exe_name("xray-rust", false), "xray-rust");
        assert!(!fallback_host_triple().is_empty());
    }

    #[test]
    fn stage_engine_binary_writes_both_names() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = dir.path().join("built-xray-rust");
        touch(&artifact, b"fake engine bytes");
        let dest = dir.path().join("out");
        let staged = stage_engine_binary(&artifact, &dest, true).unwrap();
        assert_eq!(
            staged.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            vec!["xray-rust.exe", "xray-rs.exe"]
        );
        for (name, bytes) in &staged {
            assert_eq!(*bytes, b"fake engine bytes".len() as u64);
            assert_eq!(fs::read(dest.join(name)).unwrap(), b"fake engine bytes");
        }
        let staged = stage_engine_binary(&artifact, &dest, false).unwrap();
        assert_eq!(
            staged.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            vec!["xray-rust", "xray-rs"]
        );
        assert!(stage_engine_binary(&dir.path().join("missing"), &dest, true).is_err());
    }

    #[test]
    fn stage_webroot_copies_assets_flags_and_pkg() {
        let dir = tempfile::tempdir().unwrap();
        let (webroot, pkg) = fake_webroot(dir.path());
        let dest = dir.path().join("out").join("webroot");
        // Pre-existing stale file is removed before staging.
        touch(&dest.join("stale.txt"), b"old");
        let (count, bytes) = stage_webroot(&webroot, &pkg, &dest).unwrap();
        assert!(!dest.join("stale.txt").exists());
        for rel in WEBROOT_REQUIRED {
            assert_eq!(
                fs::read_to_string(dest.join(rel)).unwrap(),
                format!("asset {rel}")
            );
        }
        assert_eq!(
            fs::read(dest.join("flag").join("flags_w40").join("ad.png")).unwrap(),
            b"png"
        );
        assert_eq!(
            fs::read(dest.join("pkg").join("mv2r-webui.js")).unwrap(),
            b"export default {};"
        );
        assert_eq!(
            fs::read(dest.join("pkg").join("mv2r-webui_bg.wasm")).unwrap(),
            b"\0asm\x01\0\0\0"
        );
        assert!(!dest.join("pkg").join("stale.txt").exists());
        assert_eq!(count, WEBROOT_REQUIRED.len() + 1 + PKG_REQUIRED.len());
        assert!(bytes > 0);

        // Missing pkg is a clear error with the xtask hint.
        let empty_pkg = dir.path().join("no-pkg");
        fs::create_dir_all(&empty_pkg).unwrap();
        let err = stage_webroot(&webroot, &empty_pkg, &dir.path().join("out2")).unwrap_err();
        assert!(err.contains("mv2r-webui.js"), "{err}");
        assert!(err.contains("mv2r-webui_bg.wasm"), "{err}");
        assert!(err.contains("xtask -- webui"), "{err}");
    }

    #[test]
    fn assemble_portable_layout_and_zip_with_fake_files() {
        let dir = tempfile::tempdir().unwrap();
        let (webroot, pkg) = fake_webroot(dir.path());
        let desktop = dir.path().join("built").join("mv2r-desktop.exe");
        let engine = dir.path().join("built").join("xray-rust.exe");
        touch(&desktop, b"desktop exe");
        touch(&engine, b"engine exe");
        let support = dir.path().join("support");
        touch(&support.join("geoip.dat"), b"geoip");
        touch(&support.join("geosite.dat"), b"geosite");
        touch(&support.join("LICENSE"), b"GPL");
        touch(&support.join("README.md"), b"# readme");
        let dist = dir.path().join("dist");
        let out_dir = dist.join("magic_v2rust-pc-x86_64-pc-windows-msvc");
        let zip_path = dist.join("magic_v2rust-pc-x86_64-pc-windows-msvc.zip");
        let input = AssembleInput {
            out_dir: out_dir.clone(),
            windows: true,
            desktop_binary: desktop.clone(),
            engine_binary: Some(engine.clone()),
            support_sources: vec![
                (support.join("geoip.dat"), "geoip.dat".to_string()),
                (support.join("geosite.dat"), "geosite.dat".to_string()),
                (support.join("LICENSE"), "LICENSE".to_string()),
                (support.join("README.md"), "README.md".to_string()),
                (support.join("missing-optional"), "OPTIONAL".to_string()),
            ],
            webroot_src: webroot,
            pkg_src: pkg,
            zip_path: Some(zip_path.clone()),
        };
        let report = assemble_portable(&input).unwrap();
        assert!(report.engine_included);
        assert_eq!(report.zip.as_ref().map(|(p, _)| p), Some(&zip_path));

        // Top-level layout matches the reference package with Rust engine names.
        for rel in [
            "magicv2ray-pc.exe",
            "xray-rust.exe",
            "xray-rs.exe",
            "geoip.dat",
            "geosite.dat",
            "LICENSE",
            "README.md",
            "webroot/index.html",
            "webroot/loader.js",
            "webroot/flag/flags_w40/ad.png",
            "webroot/pkg/mv2r-webui.js",
            "webroot/pkg/mv2r-webui_bg.wasm",
        ] {
            assert!(out_dir.join(rel).is_file(), "missing {rel}");
        }
        assert!(!out_dir.join("OPTIONAL").exists());
        assert_eq!(
            fs::read(out_dir.join("magicv2ray-pc.exe")).unwrap(),
            b"desktop exe"
        );
        assert_eq!(
            fs::read(out_dir.join("xray-rust.exe")).unwrap(),
            b"engine exe"
        );
        assert_eq!(
            fs::read(out_dir.join("xray-rs.exe")).unwrap(),
            b"engine exe"
        );
        assert!(!out_dir.join("xray.exe").exists());

        // Report counts match the files actually written.
        let on_disk: Vec<_> = {
            let mut files = Vec::new();
            collect_files(&out_dir, Path::new(""), &mut files).unwrap();
            files
        };
        assert_eq!(report.total_files, on_disk.len());
        let sum: u64 = on_disk
            .iter()
            .map(|rel| fs::metadata(out_dir.join(rel)).unwrap().len())
            .sum();
        assert_eq!(report.total_bytes, sum);

        // Zip has the top-level folder prefix and forward-slash entry names.
        let zip_bytes = fs::metadata(&zip_path).unwrap().len();
        assert_eq!(report.zip.unwrap().1, zip_bytes);
        let mut archive = zip::ZipArchive::new(fs::File::open(&zip_path).unwrap()).unwrap();
        let mut names = BTreeMap::new();
        for i in 0..archive.len() {
            let mut file = archive.by_index(i).unwrap();
            let name = file.name().to_string();
            assert!(
                name.starts_with("magic_v2rust-pc-x86_64-pc-windows-msvc/"),
                "{name}"
            );
            assert!(!name.contains('\\'), "{name}");
            let mut data = Vec::new();
            file.read_to_end(&mut data).unwrap();
            names.insert(name, data);
        }
        assert_eq!(
            names
                .get("magic_v2rust-pc-x86_64-pc-windows-msvc/xray-rs.exe")
                .map(Vec::as_slice),
            Some(b"engine exe".as_slice())
        );
        assert_eq!(
            names
                .get("magic_v2rust-pc-x86_64-pc-windows-msvc/webroot/pkg/mv2r-webui_bg.wasm")
                .map(Vec::as_slice),
            Some(b"\0asm\x01\0\0\0".as_slice())
        );
        assert_eq!(names.len(), report.total_files);
    }

    #[test]
    fn assemble_portable_without_engine_still_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let (webroot, pkg) = fake_webroot(dir.path());
        let desktop = dir.path().join("mv2r-desktop");
        touch(&desktop, b"desktop");
        let out_dir = dir.path().join("magic_v2rust-pc-linux");
        let input = AssembleInput {
            out_dir: out_dir.clone(),
            windows: false,
            desktop_binary: desktop,
            engine_binary: None,
            support_sources: Vec::new(),
            webroot_src: webroot,
            pkg_src: pkg,
            zip_path: None,
        };
        let report = assemble_portable(&input).unwrap();
        assert!(!report.engine_included);
        assert!(report.zip.is_none());
        assert!(out_dir.join("magicv2ray-pc").is_file());
        assert!(!out_dir.join("magicv2ray-pc.exe").exists());
        assert!(!out_dir.join("xray-rust").exists());
        assert!(!out_dir.join("xray-rs").exists());
    }
}
