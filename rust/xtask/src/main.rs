//! Workspace build tasks: `cargo xtask <command>`.
//!
//! Commands:
//!   webui [--debug]   Build `mv2r-webui` for wasm32-unknown-unknown and run
//!                     wasm-bindgen into `crates/mv2r-webui/pkg/`
//!                     (`mv2r-webui.js` + `mv2r-webui_bg.wasm`).
//!   android [opts]    Generate the logic-free Android shim, compile it,
//!                     build `mv2r-android` with the NDK and package/sign an
//!                     APK into `rust/dist/` (`cargo xtask android --help`).
//!   native [opts]     Build the Rust Android payload binaries
//!                     (`xhuskydg_helper`, `bpf2socks`, `xray-rust`, `busybox`)
//!                     with the NDK into `rust/prebuilt/<abi>/` (`cargo xtask native --help`).
//!   module-scripts [--regen|--stub-zip]
//!                     Generate/check the Magisk/KernelSU module entry scripts
//!                     from Rust source-of-truth, or build the installer stub zip.
//!   desktop [opts]    Build and assemble the portable PC edition package into
//!                     `rust/dist/magic_v2rust-pc-<host-triple>/` (`cargo xtask
//!                     desktop --help`).
//!   build-all [opts]  Run the whole Rust packaging flow (module-scripts --regen,
//!                     webui, native, android --module-zip).

mod android;
mod desktop;
mod modscripts;
mod native;
mod upstream;

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const USAGE: &str = "\
usage: cargo xtask <command>

commands:
  webui [--debug]     build mv2r-webui for wasm32-unknown-unknown + wasm-bindgen glue into crates/mv2r-webui/pkg
  android [options]   build a Rust-driven APK into rust/dist/magic_v2rust-<abi>.apk
                      (run `cargo xtask android --help` for options)
  native [options]    build the Rust Android payload binaries into rust/prebuilt/<abi>/
                      (run `cargo xtask native --help` for options)
  module-scripts [options]
                      generate/check module/{customize,service,action,uninstall}.sh,
                      module/module.prop and stub/action.sh from Rust
                      (`--regen` rewrites, `--stub-zip` builds dist/*-stub.zip)
  desktop [options]   build the portable PC edition package into
                      rust/dist/magic_v2rust-pc-<host-triple>/
                      (run `cargo xtask desktop --help` for options)
  build-all [options] run module-scripts --regen, webui, native, android --module-zip
                      (options: --abi <name> --debug --skip-native --skip-webui
                       --no-sign --stub-zip)
  upstream <command>  track upstream alpha (status | refs | pin | check;
                      run `cargo xtask upstream help`)
  help                show this message
";

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(command) = args.next() else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    let rest: Vec<String> = args.collect();
    let result = match command.as_str() {
        "webui" => cmd_webui(&rest),
        "android" => android::cmd_android(&rest),
        "native" => native::cmd_native(&rest),
        "module-scripts" => modscripts::cmd_module_scripts(&rest),
        "desktop" => desktop::cmd_desktop(&rest),
        "build-all" => cmd_build_all(&rest),
        "upstream" => upstream::cmd_upstream(&rest),
        "help" | "--help" | "-h" => {
            print!("{USAGE}");
            Ok(())
        }
        other => Err(format!("unknown command `{other}`\n\n{USAGE}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("xtask: {message}");
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn workspace_root() -> Result<PathBuf, String> {
    // xtask lives at <workspace>/xtask.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot locate workspace root from xtask manifest dir".to_string())
}

pub(crate) fn cmd_webui(args: &[String]) -> Result<(), String> {
    let mut debug = false;
    for arg in args {
        match arg.as_str() {
            "--debug" | "--dev" => debug = true,
            "--release" => debug = false,
            other => return Err(format!("webui: unknown option `{other}`\n\n{USAGE}")),
        }
    }

    let root = workspace_root()?;
    let cargo = env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
    let wasm_bindgen = find_wasm_bindgen()?;

    // wasm-bindgen refuses to run when the CLI version differs from the
    // wasm-bindgen crate version the module was compiled with.
    let locked = locked_wasm_bindgen_version(&root)?;
    let cli = tool_version(&wasm_bindgen)?;
    if cli != locked {
        return Err(format!(
            "wasm-bindgen CLI version mismatch: `{}` reports {cli}, Cargo.lock pins wasm-bindgen {locked}. \
             Install the matching CLI (cargo install wasm-bindgen-cli --version {locked} or the matching \
             prebuilt release) or point WASM_BINDGEN at it.",
            wasm_bindgen.display()
        ));
    }

    // 1. cargo build -p mv2r-webui --target wasm32-unknown-unknown
    let mut build = Command::new(&cargo);
    build
        .current_dir(&root)
        .arg("build")
        .arg("--package")
        .arg("mv2r-webui")
        .arg("--target")
        .arg("wasm32-unknown-unknown");
    if debug {
        build.arg("--profile").arg("dev");
    } else {
        build.arg("--release");
        // The workspace release profile sets `strip = true`; stripped wasm
        // loses the `target_features` custom section wasm-bindgen reads (and
        // warns about). Final size comes from wasm-bindgen's output instead.
        build.arg("--config").arg("profile.release.strip=\"none\"");
    }
    run(build, "cargo build mv2r-webui (wasm32)")?;

    let profile_dir = if debug { "debug" } else { "release" };
    let wasm = root
        .join("target")
        .join("wasm32-unknown-unknown")
        .join(profile_dir)
        .join("mv2r_webui.wasm");
    if !wasm.is_file() {
        return Err(format!(
            "expected wasm artifact not found: {}",
            wasm.display()
        ));
    }

    // 2. wasm-bindgen --target web --out-name mv2r-webui --out-dir crates/mv2r-webui/pkg
    let pkg_dir = root.join("crates").join("mv2r-webui").join("pkg");
    if pkg_dir.exists() {
        fs::remove_dir_all(&pkg_dir)
            .map_err(|e| format!("cannot clear {}: {e}", pkg_dir.display()))?;
    }
    let mut bindgen = Command::new(&wasm_bindgen);
    bindgen
        .current_dir(&root)
        .arg(&wasm)
        .arg("--target")
        .arg("web")
        .arg("--out-name")
        .arg("mv2r-webui")
        .arg("--out-dir")
        .arg(&pkg_dir)
        .arg("--no-typescript");
    run(bindgen, "wasm-bindgen")?;

    for name in ["mv2r-webui.js", "mv2r-webui_bg.wasm"] {
        let path = pkg_dir.join(name);
        let meta = fs::metadata(&path)
            .map_err(|e| format!("missing wasm-bindgen output {}: {e}", path.display()))?;
        println!("xtask: {} ({} bytes)", path.display(), meta.len());
    }

    // 3. Stage the bundle into the shipped webroot (`webroot/loader.js` imports
    //    `./pkg/mv2r-webui.js`). The folder is generated and gitignored.
    let repo = root
        .parent()
        .ok_or_else(|| format!("workspace root {} has no parent", root.display()))?;
    let stage_dir = repo
        .join("app")
        .join("src")
        .join("main")
        .join("assets")
        .join("webroot")
        .join("pkg");
    if stage_dir.exists() {
        fs::remove_dir_all(&stage_dir)
            .map_err(|e| format!("cannot clear {}: {e}", stage_dir.display()))?;
    }
    fs::create_dir_all(&stage_dir)
        .map_err(|e| format!("cannot create {}: {e}", stage_dir.display()))?;
    for name in ["mv2r-webui.js", "mv2r-webui_bg.wasm"] {
        let src = pkg_dir.join(name);
        let dst = stage_dir.join(name);
        fs::copy(&src, &dst)
            .map_err(|e| format!("cannot copy {} -> {}: {e}", src.display(), dst.display()))?;
    }
    println!("xtask: staged wasm bundle -> {}", stage_dir.display());
    Ok(())
}

const BUILD_ALL_USAGE: &str = "\
usage: cargo xtask build-all [options]

Runs the Rust packaging flow end to end:
  1. module-scripts --regen   (module/*.sh, module.prop, stub/action.sh)
  2. webui                    (WASM bundle staged into the webroot)
  3. native                   (xray-rust, xhuskydg_helper, bpf2socks, busybox)
  4. android --module-zip     (APK that also doubles as the module zip)
  5. optional --stub-zip      (stage rust/dist APKs into dist/ and build the stub zip;
                               needs all four ABIs, i.e. arm64-v8a + x86_64 from
                               the Rust flow plus any legacy armeabi-v7a/x86 APKs)

options:
  --abi <name>        arm64-v8a, x86_64, or all (default: all)
  --debug             use dev profiles for webui/native/android
  --skip-webui        skip step 2
  --skip-native       skip step 3 and pass --skip-native to xtask android
  --no-sign           pass --no-sign to xtask android
  --stub-zip          also build dist/<id>-<version>-stub.zip
  -h, --help          show this help
";

fn cmd_build_all(args: &[String]) -> Result<(), String> {
    let mut abi = "all".to_string();
    let mut debug = false;
    let mut skip_webui = false;
    let mut skip_native = false;
    let mut no_sign = false;
    let mut stub_zip = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{BUILD_ALL_USAGE}");
                return Ok(());
            }
            "--debug" | "--dev" => debug = true,
            "--release" => debug = false,
            "--skip-webui" => skip_webui = true,
            "--skip-native" => skip_native = true,
            "--no-sign" => no_sign = true,
            "--stub-zip" => stub_zip = true,
            "--abi" => {
                i += 1;
                abi = args
                    .get(i)
                    .cloned()
                    .ok_or_else(|| "build-all: `--abi` needs a value".to_string())?;
            }
            other if other.starts_with("--abi=") => {
                abi = other["--abi=".len()..].to_string();
            }
            other => {
                return Err(format!(
                    "build-all: unknown option `{other}`\n\n{BUILD_ALL_USAGE}"
                ))
            }
        }
        i += 1;
    }
    // Validate the ABI selector early using the shared parser.
    native::Abi::parse_selector(&abi).map_err(|e| format!("build-all: {e}"))?;
    let root = workspace_root()?;
    let repo = root
        .parent()
        .ok_or_else(|| "cannot locate repository root".to_string())?
        .to_path_buf();

    println!("==> [1/5] module-scripts --regen");
    let written = modscripts::regen_generated(&repo)?;
    for p in &written {
        println!("    {}", p.display());
    }

    if skip_webui {
        println!("==> [2/5] webui skipped (--skip-webui)");
    } else {
        println!("==> [2/5] webui");
        let wargs: Vec<String> = if debug {
            vec!["--debug".to_string()]
        } else {
            Vec::new()
        };
        cmd_webui(&wargs)?;
    }

    if skip_native {
        println!("==> [3/5] native skipped (--skip-native)");
    } else {
        println!("==> [3/5] native (abi {abi})");
        let mut nargs: Vec<String> = vec!["--abi".to_string(), abi.clone()];
        if debug {
            nargs.push("--debug".to_string());
        }
        native::cmd_native(&nargs)?;
    }

    println!("==> [4/5] android --module-zip (abi {abi})");
    let mut aargs: Vec<String> = vec!["--abi".to_string(), abi.clone(), "--module-zip".to_string()];
    if debug {
        aargs.push("--debug".to_string());
    }
    if skip_native {
        aargs.push("--skip-native".to_string());
    }
    if no_sign {
        aargs.push("--no-sign".to_string());
    }
    android::cmd_android(&aargs)?;

    if stub_zip {
        println!("==> [5/5] stub zip");
        // Stage the built APKs under the release file names build.sh uses.
        let dist_dir = repo.join("dist");
        let _ = fs::create_dir_all(&dist_dir);
        let prop = fs::read_to_string(repo.join("module").join("module.prop"))
            .map_err(|e| format!("cannot read module/module.prop: {e}"))?;
        let id = modscripts::prop_value_pub(&prop, "id");
        let version = modscripts::file_version(&modscripts::prop_value_pub(&prop, "version"));
        let abis: Vec<native::Abi> = native::Abi::parse_selector(&abi)?;
        for a in abis {
            let src = root
                .join("dist")
                .join(format!("magic_v2rust-{}.apk", a.android_name()));
            if src.is_file() {
                let dst = dist_dir.join(format!("{id}-{version}-{}.apk", a.android_name()));
                fs::copy(&src, &dst).map_err(|e| format!("cannot stage {}: {e}", dst.display()))?;
                println!("    staged {}", dst.display());
            }
        }
        let slug = env::var("GITHUB_REPOSITORY")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| modscripts::DEFAULT_REPO.to_string());
        modscripts::build_stub_zip(&repo, Path::new("dist"), &slug, None)?;
    } else {
        println!("==> [5/5] stub zip skipped (pass --stub-zip to build it)");
    }
    println!("xtask: build-all complete");
    Ok(())
}

fn run(mut command: Command, what: &str) -> Result<(), String> {
    let status = command
        .status()
        .map_err(|e| format!("failed to start {what}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{what} failed with {status}"))
    }
}

/// `version` of the wasm-bindgen crate in `Cargo.lock`.
fn locked_wasm_bindgen_version(root: &Path) -> Result<String, String> {
    let lock_path = root.join("Cargo.lock");
    let text = fs::read_to_string(&lock_path)
        .map_err(|e| format!("cannot read {}: {e}", lock_path.display()))?;
    let mut in_package = false;
    for line in text.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            in_package = false;
        } else if line == "name = \"wasm-bindgen\"" {
            in_package = true;
        } else if in_package && line.starts_with("version = ") {
            return Ok(line
                .trim_start_matches("version = ")
                .trim_matches('"')
                .to_string());
        }
    }
    Err("Cargo.lock has no wasm-bindgen package entry".to_string())
}

fn find_wasm_bindgen() -> Result<PathBuf, String> {
    if let Some(explicit) = env::var_os("WASM_BINDGEN") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!(
            "WASM_BINDGEN points to a missing file: {}",
            path.display()
        ));
    }
    if let Some(found) = search_path() {
        return Ok(found);
    }
    // Default `cargo install` / prebuilt-release location, in case PATH was
    // not refreshed for this process.
    let home = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME"));
    if let Some(home) = home {
        for name in ["wasm-bindgen.exe", "wasm-bindgen"] {
            let candidate = PathBuf::from(&home).join(".cargo").join("bin").join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err("wasm-bindgen CLI not found. Install wasm-bindgen-cli with the version pinned in Cargo.lock \
         (`cargo install wasm-bindgen-cli --version <ver>`) or download the matching prebuilt release, \
         then put it on PATH or set WASM_BINDGEN."
        .to_string())
}

fn search_path() -> Option<PathBuf> {
    let names: &[&str] = if cfg!(windows) {
        &["wasm-bindgen.exe", "wasm-bindgen"]
    } else {
        &["wasm-bindgen"]
    };
    let path = env::var_os("PATH")?;
    for dir in env::split_paths(&path) {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn tool_version(tool: &Path) -> Result<String, String> {
    let output = Command::new(tool)
        .arg("--version")
        .output()
        .map_err(|e| format!("failed to run {}: {e}", tool.display()))?;
    if !output.status.success() {
        return Err(format!(
            "{} --version failed: {}",
            tool.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    // "wasm-bindgen 0.2.130"
    text.split_whitespace()
        .last()
        .map(str::to_string)
        .ok_or_else(|| format!("cannot parse version from `{}`", text.trim()))
}
