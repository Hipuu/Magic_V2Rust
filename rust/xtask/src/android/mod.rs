//! `cargo xtask android`: Rust-driven Android APK pipeline (U16, ADR-007).
//!
//! Steps:
//! 1. discover Android SDK (platform android.jar, build-tools), NDK and JDK;
//! 2. generate the logic-free Java component shim + clean manifest from Rust;
//! 3. `aidl` the IHotspotService interface, `javac` the shim against android.jar,
//!    `d8` the classes to `classes.dex`;
//! 4. `aapt2 compile` the reference resources, stage webroot (+ wasm pkg) assets,
//!    `aapt2 link` the resource APK;
//! 5. build `mv2r-android` cdylib per ABI with the NDK clang linker (or write a
//!    placeholder `.so` with `--skip-native`);
//! 6. assemble `lib/<abi>/libmv2r_android.so` + `classes.dex` [+ module files]
//!    into the APK, `zipalign`, sign with the debug keystore via `apksigner`;
//! 7. verify with `apksigner verify` and `aapt2 dump badging`, write
//!    `rust/dist/magic_v2rust-<abi>.apk`.

pub mod apk;
pub mod payload;
pub mod shim;
pub mod toolchain;

use apk::{
    aapt2_badging_invocation, aapt2_compile_invocation, aapt2_link_invocation, aidl_invocation,
    apksigner_sign_invocation, apksigner_verify_invocation, assemble_apk, collect_class_files,
    copy_dir_recursive, d8_invocation, d8_java_invocation, javac_invocation, keytool_invocation,
    zipalign_invocation, AddedFile, EntryCompression, Invocation,
};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use toolchain::{
    discover_ndk, discover_sdk, native_plan, ndk_layout, placeholder_so, version_info, Abi,
    SdkLayout, MIN_SDK, TARGET_SDK,
};

pub const ANDROID_USAGE: &str = "\
usage: cargo xtask android [options]

Builds a Rust-driven Magic V2Rust APK into rust/dist/magic_v2rust-<abi>.apk:
  - generates the logic-free Android component shim + clean manifest from Rust
  - compiles it with aidl/javac + d8, compiles resources with aapt2
  - builds the mv2r-android cdylib per ABI with the Android NDK clang linker
  - adds classes.dex + lib/<abi>/libmv2r_android.so, zipaligns and signs
    (release keystore when MV_KEYSTORE* is set / MV2R_KEYSTORE.env exists,
    otherwise the debug keystore, generated on first use via keytool)
  - bundles the prebuilt payload binaries from rust/prebuilt/<abi>/
    (libxray.so, libxhuskydg_helper.so, libbpf2socks.so, libbusybox.so, built by
    `cargo xtask native`) into lib/<abi>/ and, with --module-zip, also into
    bin/<abi>/{xray,xhuskydg_helper,bpf2socks,busybox}; missing ones are skipped
    with a note in the summary

options:
  --debug             build the native library with cargo profile dev (faster, bigger)
  --abi <name>        arm64-v8a (default), x86_64, or all
  --skip-native       skip cargo/NDK; package a placeholder libmv2r_android.so
                      (ELF header only, NOT loadable on a device); prebuilt payload
                      binaries are still bundled when present
  --no-sign           stop after zipalign; write the unsigned APK
  --module-zip        also add module/ installer files at the APK root so the APK
                      doubles as a Magisk/KernelSU/APatch module zip (with
                      bin/<abi>/ payload binaries when prebuilt files exist)
  --regen-shim        rewrite rust/android/shim/java/** and AndroidManifest.xml
                      from the Rust generator and exit
  -h, --help          show this help

environment:
  ANDROID_HOME / ANDROID_SDK_ROOT   Android SDK (default: C:\\android-toolchain\\android-sdk on Windows,
                                    ~/Android/Sdk, local.properties, ./.toolchain/android-sdk)
  ANDROID_NDK_HOME / ANDROID_NDK_ROOT / ANDROID_NDK_LATEST_HOME
                                    NDK (fallback: newest <sdk>/ndk/*)
  JAVA_HOME                         JDK 17+ (javac, keytool); otherwise PATH
  MV_KEYSTORE, MV_KEYSTORE_PASSWORD, MV_KEY_ALIAS, MV_KEY_PASSWORD
                                    release signing key (same contract as upstream build.sh);
                                    MV_KEYSTORE_BASE64 may be used instead of a path.
                                    Without them rust/../MV2R_KEYSTORE.env is read (or the
                                    file named by MV2R_KEYSTORE_ENV_FILE); environment
                                    variables win over the file. Without any key the debug
                                    keystore is used (generated on first use).
  WASM pkg                          crates/mv2r-webui/pkg is copied to assets/webroot/pkg
                                    when present (`cargo xtask webui` builds it)
";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AndroidOptions {
    pub debug: bool,
    pub abis: Vec<Abi>,
    pub skip_native: bool,
    pub no_sign: bool,
    pub regen_shim: bool,
    pub module_zip: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedAndroid {
    Help,
    Run(AndroidOptions),
}

/// Parses `xtask android` arguments.
pub fn parse_android_args(args: &[String]) -> Result<ParsedAndroid, String> {
    let mut opts = AndroidOptions {
        debug: false,
        abis: vec![Abi::Arm64V8a],
        skip_native: false,
        no_sign: false,
        regen_shim: false,
        module_zip: false,
    };
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(ParsedAndroid::Help),
            "--debug" | "--dev" => opts.debug = true,
            "--release" => opts.debug = false,
            "--skip-native" => opts.skip_native = true,
            "--no-sign" => opts.no_sign = true,
            "--regen-shim" => opts.regen_shim = true,
            "--module-zip" => opts.module_zip = true,
            "--abi" => {
                let value = iter
                    .next()
                    .ok_or_else(|| format!("android: `--abi` needs a value\n\n{ANDROID_USAGE}"))?;
                opts.abis = Abi::parse_selector(value).map_err(|e| format!("android: {e}"))?;
            }
            other => {
                if let Some(value) = other.strip_prefix("--abi=") {
                    opts.abis = Abi::parse_selector(value).map_err(|e| format!("android: {e}"))?;
                } else {
                    return Err(format!(
                        "android: unknown option `{other}`\n\n{ANDROID_USAGE}"
                    ));
                }
            }
        }
    }
    Ok(ParsedAndroid::Run(opts))
}

/// Entry point used by `main.rs`.
pub fn cmd_android(args: &[String]) -> Result<(), String> {
    match parse_android_args(args)? {
        ParsedAndroid::Help => {
            print!("{ANDROID_USAGE}");
            Ok(())
        }
        ParsedAndroid::Run(opts) => run_android(&opts),
    }
}

fn rust_root() -> Result<PathBuf, String> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot locate rust/ workspace root from xtask manifest dir".to_string())
}

/// Repository root (parent of `rust/`), where `app/`, `module/` live.
fn repo_root(rust_root: &Path) -> PathBuf {
    rust_root
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| rust_root.to_path_buf())
}

fn run_invocation(inv: &Invocation, what: &str) -> Result<(), String> {
    let status = inv
        .command()
        .status()
        .map_err(|e| format!("failed to start {what} ({}): {e}", inv.display()))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{what} failed with {status}: {}", inv.display()))
    }
}

fn capture_invocation(inv: &Invocation, what: &str) -> Result<String, String> {
    let output = inv
        .command()
        .output()
        .map_err(|e| format!("failed to start {what} ({}): {e}", inv.display()))?;
    if !output.status.success() {
        return Err(format!(
            "{what} failed with {}: {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            inv.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn missing_ndk_message(sdk: &SdkLayout) -> String {
    let sdkmanager = sdk
        .sdkmanager
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "sdkmanager".to_string());
    format!(
        "Android NDK not found, and the native library libmv2r_android.so needs the NDK LLVM toolchain.\n\
         Install an NDK (about 600 MB download, then accept licenses) with:\n  \
         \"{sdkmanager}\" --sdk_root=\"{sdk}\" --install \"ndk;27.3.13750724\"\n\
         or set ANDROID_NDK_HOME to an installed NDK (r27+ recommended), then re-run.\n\
         To exercise APK assembly without an NDK, pass --skip-native (packages a placeholder .so \
         that is NOT loadable on a device).",
        sdk = sdk.root.display()
    )
}

fn cargo_command() -> OsString {
    env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"))
}

fn module_files(repo: &Path) -> Vec<AddedFile> {
    let mut out = Vec::new();
    for rel in [
        "customize.sh",
        "module.prop",
        "service.sh",
        "uninstall.sh",
        "action.sh",
        "META-INF/com/google/android/update-binary",
        "META-INF/com/google/android/updater-script",
        "bin/geoip.dat",
        "bin/geosite.dat",
    ] {
        let source = repo.join("module").join(rel);
        if source.is_file() {
            out.push(AddedFile {
                name: rel.to_string(),
                source,
                compression: EntryCompression::Deflated,
            });
        }
    }
    out
}

struct ApkReport {
    abi: Abi,
    path: PathBuf,
    size: u64,
    signed: bool,
    verify: Option<String>,
    badging: Option<String>,
    payload: payload::AbiPayload,
}

fn run_android(opts: &AndroidOptions) -> Result<(), String> {
    let rust_root = rust_root()?;
    let repo = repo_root(&rust_root);
    let version = version_info(&repo)?;

    if opts.regen_shim {
        let written = regen_checked_in_shim()?;
        let manifest_path = rust_root
            .join("android")
            .join("shim")
            .join("AndroidManifest.xml");
        println!(
            "xtask: regenerated {} shim file(s) for version {} ({}), manifest written to {}",
            written.len() - 1,
            version.name,
            version.code,
            manifest_path.display()
        );
        return Ok(());
    }

    let sdk = discover_sdk(&rust_root)?;
    println!(
        "==> toolchain: SDK {} (platform {}, build-tools {}), JDK javac {}",
        sdk.root.display(),
        sdk.platform,
        sdk.build_tools_version,
        sdk.javac.display()
    );

    let ndk = if opts.skip_native {
        None
    } else {
        let Some(ndk_root) = discover_ndk(&sdk.root) else {
            return Err(missing_ndk_message(&sdk));
        };
        let layout = ndk_layout(&ndk_root)?;
        println!(
            "==> NDK: {} (host {})",
            layout.root.display(),
            layout.host_tag
        );
        Some(layout)
    };

    let stage = rust_root.join("target").join("android-build");
    if stage.exists() {
        fs::remove_dir_all(&stage)
            .map_err(|e| format!("cannot clear staging dir {}: {e}", stage.display()))?;
    }
    fs::create_dir_all(&stage).map_err(|e| format!("cannot create {}: {e}", stage.display()))?;

    // 1. Generate shim sources + manifest from Rust.
    let gen_java = stage.join("gen").join("java");
    let manifest_path = stage.join("AndroidManifest.xml");
    let written = shim::write_shim(&gen_java, &manifest_path, &version.name, version.code)?;
    println!(
        "==> [1/7] generated {} shim classes + manifest (version {} / {}, from {})",
        written.len() - 1,
        version.name,
        version.code,
        version.source
    );

    // 2. aidl + javac.
    let aidl_root = repo.join("app").join("src").join("main").join("aidl");
    let aidl_file = aidl_root
        .join("com")
        .join("huskydg")
        .join("magicv2ray")
        .join("IHotspotService.aidl");
    if !aidl_file.is_file() {
        return Err(format!(
            "missing AIDL source {} (needed for the HotspotService shim)",
            aidl_file.display()
        ));
    }
    let aidl_gen = stage.join("aidl-gen");
    fs::create_dir_all(&aidl_gen)
        .map_err(|e| format!("cannot create {}: {e}", aidl_gen.display()))?;
    run_invocation(
        &aidl_invocation(&sdk.aidl, &aidl_root, &aidl_gen, &aidl_file),
        "aidl",
    )?;
    let aidl_java = stage
        .join("aidl-gen")
        .join("com")
        .join("huskydg")
        .join("magicv2ray")
        .join("IHotspotService.java");
    if !aidl_java.is_file() {
        return Err(format!(
            "aidl did not produce the expected interface file {}",
            aidl_java.display()
        ));
    }

    let mut sources: Vec<PathBuf> = shim::shim_sources()
        .into_iter()
        .map(|(rel, _)| gen_java.join(rel))
        .collect();
    sources.push(aidl_java);
    let classes_dir = stage.join("classes");
    fs::create_dir_all(&classes_dir)
        .map_err(|e| format!("cannot create {}: {e}", classes_dir.display()))?;
    println!(
        "==> [2/7] javac: {} source files against {}",
        sources.len(),
        sdk.android_jar.display()
    );
    run_invocation(
        &javac_invocation(&sdk.javac, &sdk.android_jar, &classes_dir, &sources),
        "javac",
    )?;

    // 3. d8 -> classes.dex.
    let class_files = collect_class_files(&classes_dir)?;
    if class_files.is_empty() {
        return Err("javac produced no .class files".to_string());
    }
    let dex_dir = stage.join("dex");
    fs::create_dir_all(&dex_dir)
        .map_err(|e| format!("cannot create {}: {e}", dex_dir.display()))?;
    let d8_inv = d8_invocation(
        &sdk.d8,
        &sdk.android_jar,
        MIN_SDK,
        &dex_dir,
        &class_files,
        !opts.debug,
    );
    // On Windows msvc d8 is a .bat; run the JVM directly so the class list is
    // not capped by cmd.exe's 8191-character command line.
    let d8_java = sdk
        .javac
        .parent()
        .map(|dir| dir.join(if cfg!(windows) { "java.exe" } else { "java" }));
    let d8_inv = d8_java
        .as_deref()
        .and_then(|java| d8_java_invocation(java, &d8_inv))
        .unwrap_or(d8_inv);
    run_invocation(&d8_inv, "d8")?;
    let classes_dex = dex_dir.join("classes.dex");
    if !classes_dex.is_file() {
        return Err(format!("d8 did not produce {}", classes_dex.display()));
    }
    println!(
        "==> [3/7] d8: {} class files -> {} ({} bytes)",
        class_files.len(),
        classes_dex.display(),
        fs::metadata(&classes_dex).map(|m| m.len()).unwrap_or(0)
    );

    // 4. aapt2 compile resources, stage assets, aapt2 link.
    let res_dir = repo.join("app").join("src").join("main").join("res");
    if !res_dir.is_dir() {
        return Err(format!("missing reference resources {}", res_dir.display()));
    }
    let compiled_res = stage.join("res.zip");
    run_invocation(
        &aapt2_compile_invocation(&sdk.aapt2, &res_dir, &compiled_res),
        "aapt2 compile",
    )?;

    let assets_dir = stage.join("assets");
    let webroot_src = repo
        .join("app")
        .join("src")
        .join("main")
        .join("assets")
        .join("webroot");
    let mut asset_files = 0usize;
    if webroot_src.is_dir() {
        copy_dir_recursive(&webroot_src, &assets_dir.join("webroot"))?;
        asset_files += count_files(&assets_dir.join("webroot"))?;
    } else {
        println!(
            "    note: {} not found, APK has no webroot assets",
            webroot_src.display()
        );
    }
    let wasm_pkg = rust_root.join("crates").join("mv2r-webui").join("pkg");
    let mut wasm_included = false;
    if wasm_pkg.join("mv2r-webui.js").is_file() && wasm_pkg.join("mv2r-webui_bg.wasm").is_file() {
        let dst = assets_dir.join("webroot").join("pkg");
        copy_dir_recursive(&wasm_pkg, &dst)?;
        asset_files += count_files(&dst)?;
        wasm_included = true;
    }
    if !assets_dir.is_dir() {
        fs::create_dir_all(&assets_dir)
            .map_err(|e| format!("cannot create {}: {e}", assets_dir.display()))?;
    }

    let base_apk = stage.join("base.apk");
    run_invocation(
        &aapt2_link_invocation(
            &sdk.aapt2,
            &sdk.android_jar,
            &manifest_path,
            &compiled_res,
            &assets_dir,
            &base_apk,
            &version.name,
            version.code,
            MIN_SDK,
            TARGET_SDK,
        ),
        "aapt2 link",
    )?;
    println!(
        "==> [4/7] aapt2: resources + manifest + {} asset files (wasm pkg {}) -> {}",
        asset_files,
        if wasm_included {
            "included"
        } else {
            "not built; run `cargo xtask webui`"
        },
        base_apk.display()
    );

    // 5. Native library per ABI (or placeholder) + prebuilt payload staging.
    let profile_dir = if opts.debug { "debug" } else { "release" };
    let prebuilt_root = rust_root.join("prebuilt");
    let mut native_paths: Vec<(Abi, PathBuf, payload::AbiPayload)> = Vec::new();
    for abi in &opts.abis {
        let lib_dir = stage.join("lib").join(abi.android_name());
        fs::create_dir_all(&lib_dir)
            .map_err(|e| format!("cannot create {}: {e}", lib_dir.display()))?;
        let dest = lib_dir.join("libmv2r_android.so");
        if let Some(ndk) = &ndk {
            let plan = native_plan(ndk, *abi, MIN_SDK)?;
            let mut build = Command::new(cargo_command());
            build
                .current_dir(&rust_root)
                .arg("build")
                .arg("--package")
                .arg("mv2r-android")
                .arg("--lib")
                .arg("--target")
                .arg(abi.rust_target());
            if opts.debug {
                build.arg("--profile").arg("dev");
            } else {
                build.arg("--release");
            }
            build.args(&plan.cargo_config_args);
            build.env(
                format!("CARGO_TARGET_{}_LINKER", abi.env_key()),
                &plan.linker,
            );
            for (key, value) in &plan.env {
                build.env(key, value);
            }
            println!(
                "==> [5/7] cargo build mv2r-android ({}, {}) with {} (linker {})",
                abi.android_name(),
                abi.rust_target(),
                if opts.debug { "dev" } else { "release" },
                plan.linker.display()
            );
            let status = build.status().map_err(|e| {
                format!(
                    "failed to start cargo build for {}: {e}",
                    abi.android_name()
                )
            })?;
            if !status.success() {
                return Err(format!(
                    "cargo build -p mv2r-android --target {} failed with {status}",
                    abi.rust_target()
                ));
            }
            let artifact = rust_root
                .join("target")
                .join(abi.rust_target())
                .join(profile_dir)
                .join("libmv2r_android.so");
            if !artifact.is_file() {
                return Err(format!(
                    "expected native artifact not found: {}",
                    artifact.display()
                ));
            }
            fs::copy(&artifact, &dest).map_err(|e| {
                format!(
                    "cannot copy {} -> {}: {e}",
                    artifact.display(),
                    dest.display()
                )
            })?;
        } else {
            fs::write(&dest, placeholder_so(*abi))
                .map_err(|e| format!("cannot write {}: {e}", dest.display()))?;
            println!(
                "==> [5/7] --skip-native: wrote 64-byte placeholder ELF for {} -> {} (NOT loadable on a device)",
                abi.android_name(),
                dest.display()
            );
        }
        println!(
            "    lib/{}/libmv2r_android.so ({} bytes)",
            abi.android_name(),
            fs::metadata(&dest).map(|m| m.len()).unwrap_or(0)
        );
        let staged = payload::stage_abi(&prebuilt_root, *abi)?;
        println!("    {}", payload::summary_line(&staged));
        for m in &staged.missing {
            println!("    note: {}", m.note);
        }
        native_paths.push((*abi, dest, staged));
    }

    // 6/7. Assemble, align, sign and verify each APK.
    let dist_dir = rust_root.join("dist");
    fs::create_dir_all(&dist_dir)
        .map_err(|e| format!("cannot create {}: {e}", dist_dir.display()))?;
    let keystore = rust_root
        .join("android")
        .join("keystore")
        .join("debug.keystore");
    // Release signing uses the same MV_KEYSTORE* / MV2R_KEYSTORE.env contract
    // as upstream's build.sh; without it the debug keystore is used.
    let env_file_override = env::var("MV2R_KEYSTORE_ENV_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let keystore_env_file = env_file_override
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| repo.join("MV2R_KEYSTORE.env"));
    let signing_env = apk::SigningEnv {
        keystore: env::var("MV_KEYSTORE").ok(),
        keystore_base64: env::var("MV_KEYSTORE_BASE64").ok(),
        store_password: env::var("MV_KEYSTORE_PASSWORD").ok(),
        key_alias: env::var("MV_KEY_ALIAS").ok(),
        key_password: env::var("MV_KEY_PASSWORD").ok(),
    };
    let release_signing =
        apk::resolve_release_signing(signing_env, Some(&keystore_env_file), &stage, &repo)?;
    let signing = if opts.no_sign {
        None
    } else if let Some(config) = release_signing {
        println!(
            "==> signing with release key {} (alias {})",
            config.keystore.display(),
            config.key_alias
        );
        Some(config)
    } else {
        Some(apk::SigningConfig::debug(&keystore))
    };
    let mut reports = Vec::new();
    let mut keystore_ready = keystore.is_file();
    for (abi, so_path, staged) in &native_paths {
        let mut additions = vec![
            AddedFile {
                name: "classes.dex".to_string(),
                source: classes_dex.clone(),
                compression: EntryCompression::Deflated,
            },
            AddedFile {
                name: format!("lib/{}/libmv2r_android.so", abi.android_name()),
                source: so_path.clone(),
                compression: EntryCompression::Deflated,
            },
        ];
        // Prebuilt payload binaries: APK native libs (extracted by
        // PackageManager / ModuleInstaller) and, for --module-zip, the
        // headless module layout bin/<abi>/{xray,xhuskydg_helper,bpf2socks}.
        for pf in &staged.files {
            additions.push(AddedFile {
                name: pf.apk_entry.clone(),
                source: pf.source.clone(),
                compression: EntryCompression::Deflated,
            });
        }
        // Non-root mode extracts the geo databases from `bin/*.dat` at the
        // APK root (NonRootEnv.ensure) into files/module/bin. With
        // --module-zip `module_files()` already adds them at the same paths.
        if !opts.module_zip {
            for rel in ["bin/geoip.dat", "bin/geosite.dat"] {
                let source = repo.join("module").join(rel);
                if source.is_file() {
                    additions.push(AddedFile {
                        name: rel.to_string(),
                        source,
                        compression: EntryCompression::Deflated,
                    });
                }
            }
        }
        if opts.module_zip {
            additions.extend(module_files(&repo));
            for pf in &staged.files {
                additions.push(AddedFile {
                    name: pf.module_entry.clone(),
                    source: pf.source.clone(),
                    compression: EntryCompression::Deflated,
                });
            }
        }
        let unaligned = stage.join(format!("{}-unaligned.apk", abi.android_name()));
        assemble_apk(&base_apk, &unaligned, &additions)?;
        let aligned = stage.join(format!("{}-aligned.apk", abi.android_name()));
        run_invocation(
            &zipalign_invocation(&sdk.zipalign, &unaligned, &aligned),
            &format!("zipalign ({})", abi.android_name()),
        )?;
        let final_apk = dist_dir.join(format!("magic_v2rust-{}.apk", abi.android_name()));
        if final_apk.exists() {
            fs::remove_file(&final_apk)
                .map_err(|e| format!("cannot replace {}: {e}", final_apk.display()))?;
        }
        let mut verify = None;
        if opts.no_sign {
            fs::copy(&aligned, &final_apk).map_err(|e| {
                format!(
                    "cannot copy {} -> {}: {e}",
                    aligned.display(),
                    final_apk.display()
                )
            })?;
        } else {
            let signing = signing
                .as_ref()
                .ok_or_else(|| "internal error: signing config missing".to_string())?;
            if signing.debug && !keystore_ready {
                if let Some(parent) = keystore.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
                }
                println!(
                    "==> debug keystore missing; generating {} with keytool (debug key: alias {}, password android; not for release)",
                    keystore.display(),
                    apk::DEBUG_KEY_ALIAS
                );
                run_invocation(&keytool_invocation(&sdk.keytool, &keystore), "keytool")?;
                keystore_ready = true;
            }
            run_invocation(
                &apksigner_sign_invocation(&sdk.apksigner, signing, &aligned, &final_apk),
                &format!("apksigner sign ({})", abi.android_name()),
            )?;
            let verify_out = capture_invocation(
                &apksigner_verify_invocation(&sdk.apksigner, &final_apk),
                "apksigner verify",
            )?;
            verify = Some(verify_out);
        }
        let badging = Some(capture_invocation(
            &aapt2_badging_invocation(&sdk.aapt2, &final_apk),
            "aapt2 dump badging",
        )?);
        let size = fs::metadata(&final_apk).map(|m| m.len()).unwrap_or(0);
        reports.push(ApkReport {
            abi: *abi,
            path: final_apk,
            size,
            signed: !opts.no_sign,
            verify,
            badging,
            payload: staged.clone(),
        });
    }

    // Summary.
    println!(
        "==> [6/7] assembled, zipaligned{}",
        if opts.no_sign { "" } else { ", signed" }
    );
    println!("==> [7/7] summary");
    let lib_tag = if ndk.is_some() {
        match &ndk {
            Some(n) => format!("NDK {}", n.root.display()),
            None => unreachable!(),
        }
    } else {
        "--skip-native placeholder ELF (NOT loadable on a device)".to_string()
    };
    let mut lines = vec![
        format!(
            "SDK: {} (platform {}, build-tools {})",
            sdk.root.display(),
            sdk.platform,
            sdk.build_tools_version
        ),
        format!("Native: {lib_tag}"),
        format!(
            "Version: {} ({}) from {}",
            version.name, version.code, version.source
        ),
        format!(
            "Assets: webroot{}, wasm pkg {}",
            if asset_files > 0 { "" } else { " missing" },
            if wasm_included {
                "included"
            } else {
                "missing (run `cargo xtask webui`)"
            }
        ),
        format!(
            "Module zip files: {}",
            if opts.module_zip {
                "included at APK root (+ bin/<abi>/ payload binaries)"
            } else {
                "not included (use --module-zip)"
            }
        ),
        payload_summary_line(&reports),
    ];
    for report in &reports {
        println!();
        println!(
            "APK [{}]: {} ({:.2} MiB, {})",
            report.abi.android_name(),
            report.path.display(),
            report.size as f64 / (1024.0 * 1024.0),
            if report.signed {
                if signing.as_ref().is_some_and(|s| !s.debug) {
                    "release-signed"
                } else {
                    "debug-signed"
                }
            } else {
                "UNSIGNED (--no-sign)"
            }
        );
        if let Some(verify) = &report.verify {
            let verified = verify.lines().any(|l| l.trim() == "Verifies");
            println!(
                "  apksigner verify: {}",
                if verified { "Verifies" } else { "FAILED" }
            );
            for line in verify.lines().filter(|l| l.starts_with("Verified using")) {
                println!("  {}", line.trim());
            }
            if let Some(cert) = verify
                .lines()
                .find(|l| l.contains("certificate SHA-256 digest:"))
            {
                println!("  {}", cert.trim());
            }
        }
        if let Some(badging) = &report.badging {
            for key in [
                "package:",
                "minSdkVersion:'",
                "targetSdkVersion:'",
                "native-code:",
                "launchable-activity:",
                "application-label:",
            ] {
                if let Some(line) = badging.lines().find(|l| l.starts_with(key)) {
                    println!("  {}", line.trim());
                }
            }
        }
        println!("  {}", payload::summary_line(&report.payload));
        for m in &report.payload.missing {
            println!("  note: {}", m.note);
        }
        if opts.module_zip {
            let bins: Vec<&str> = report
                .payload
                .files
                .iter()
                .map(|f| f.module_entry.as_str())
                .collect();
            println!(
                "  module zip payload: {}",
                if bins.is_empty() {
                    "none (no prebuilt payload staged)".to_string()
                } else {
                    bins.join(", ")
                }
            );
        }
    }
    println!();
    for line in lines.drain(..) {
        println!("  {line}");
    }
    Ok(())
}

/// Top-level summary of the prebuilt payload staging across all ABIs.
fn payload_summary_line(reports: &[ApkReport]) -> String {
    let libs: usize = reports.iter().map(|r| r.payload.files.len()).sum();
    let missing: usize = reports.iter().map(|r| r.payload.missing.len()).sum();
    let complete = reports
        .iter()
        .filter(|r| r.payload.is_complete() && !r.payload.files.is_empty())
        .count();
    if missing == 0 && libs > 0 {
        format!(
            "Payload: {libs} prebuilt binaries from rust/prebuilt/ staged ({complete}/{} ABIs complete)",
            reports.len()
        )
    } else if libs == 0 {
        format!(
            "Payload: none staged from rust/prebuilt/ ({missing} missing; run `cargo xtask native --abi <abi>`)"
        )
    } else {
        format!(
            "Payload: {libs} prebuilt binaries staged, {missing} missing (run `cargo xtask native --abi <abi>`)"
        )
    }
}

fn count_files(dir: &Path) -> Result<usize, String> {
    let mut count = 0;
    let entries = fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
        if entry.path().is_dir() {
            count += count_files(&entry.path())?;
        } else {
            count += 1;
        }
    }
    Ok(count)
}

/// Rewrites the checked-in generated shim (`rust/android/shim/java/**` and
/// `rust/android/shim/AndroidManifest.xml`) from the Rust generator.
pub fn regen_checked_in_shim() -> Result<Vec<PathBuf>, String> {
    let rust_root = rust_root()?;
    let version = version_info(&repo_root(&rust_root))?;
    let java_root = rust_root.join("android").join("shim").join("java");
    let manifest_path = rust_root
        .join("android")
        .join("shim")
        .join("AndroidManifest.xml");
    shim::write_shim(&java_root, &manifest_path, &version.name, version.code)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_default_options() {
        let parsed = parse_android_args(&[]).unwrap();
        assert_eq!(
            parsed,
            ParsedAndroid::Run(AndroidOptions {
                debug: false,
                abis: vec![Abi::Arm64V8a],
                skip_native: false,
                no_sign: false,
                regen_shim: false,
                module_zip: false,
            })
        );
    }

    #[test]
    fn parses_all_flags() {
        let parsed = parse_android_args(&args(&[
            "--debug",
            "--abi",
            "all",
            "--skip-native",
            "--no-sign",
            "--module-zip",
        ]))
        .unwrap();
        let ParsedAndroid::Run(opts) = parsed else {
            panic!("expected run options");
        };
        assert!(opts.debug);
        assert_eq!(opts.abis, vec![Abi::Arm64V8a, Abi::X86_64]);
        assert!(opts.skip_native);
        assert!(opts.no_sign);
        assert!(opts.module_zip);
        assert!(!opts.regen_shim);
    }

    #[test]
    fn parses_abi_equals_and_single_selector() {
        let parsed = parse_android_args(&args(&["--abi=x86_64", "--release"])).unwrap();
        let ParsedAndroid::Run(opts) = parsed else {
            panic!("expected run options");
        };
        assert_eq!(opts.abis, vec![Abi::X86_64]);
        assert!(!opts.debug);

        let parsed = parse_android_args(&args(&["--abi", "arm64-v8a", "--regen-shim"])).unwrap();
        let ParsedAndroid::Run(opts) = parsed else {
            panic!("expected run options");
        };
        assert!(opts.regen_shim);
        assert_eq!(opts.abis, vec![Abi::Arm64V8a]);
    }

    #[test]
    fn help_and_errors() {
        assert_eq!(
            parse_android_args(&args(&["--help"])).unwrap(),
            ParsedAndroid::Help
        );
        assert_eq!(
            parse_android_args(&args(&["-h"])).unwrap(),
            ParsedAndroid::Help
        );
        let err = parse_android_args(&args(&["--bogus"])).unwrap_err();
        assert!(err.contains("unknown option `--bogus`"), "{err}");
        assert!(err.contains("usage: cargo xtask android"));
        let err = parse_android_args(&args(&["--abi"])).unwrap_err();
        assert!(err.contains("`--abi` needs a value"), "{err}");
        let err = parse_android_args(&args(&["--abi", "mips"])).unwrap_err();
        assert!(err.contains("unknown ABI `mips`"), "{err}");
    }

    #[test]
    fn module_files_are_optional_and_named_at_apk_root() {
        let dir = tempfile::tempdir().unwrap();
        let module = dir.path().join("module");
        fs::create_dir_all(module.join("META-INF/com/google/android")).unwrap();
        fs::create_dir_all(module.join("bin")).unwrap();
        fs::write(module.join("module.prop"), "id=magic_v2ray").unwrap();
        fs::write(
            module.join("META-INF/com/google/android/update-binary"),
            "#!/sbin/sh",
        )
        .unwrap();
        fs::write(module.join("bin/geoip.dat"), "geo").unwrap();
        let files = module_files(dir.path());
        let names: Vec<&str> = files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "module.prop",
                "META-INF/com/google/android/update-binary",
                "bin/geoip.dat"
            ]
        );
        // Real repo module/ yields all nine files.
        let repo = repo_root(&rust_root().unwrap());
        let all: Vec<String> = module_files(&repo).into_iter().map(|f| f.name).collect();
        assert_eq!(all.len(), 9, "{all:?}");
        assert!(all.contains(&"META-INF/com/google/android/updater-script".to_string()));
        assert!(all.contains(&"bin/geosite.dat".to_string()));
    }

    #[test]
    fn payload_summary_reports_missing_and_staged_binaries() {
        let report = |p: payload::AbiPayload| ApkReport {
            abi: Abi::Arm64V8a,
            path: PathBuf::from("/tmp/x.apk"),
            size: 0,
            signed: false,
            verify: None,
            badging: None,
            payload: p,
        };
        let missing_one = payload::MissingPayload {
            component: payload::PAYLOAD_COMPONENTS[0],
            note: "run cargo xtask native".into(),
        };
        let empty = payload::AbiPayload {
            abi: Abi::Arm64V8a,
            files: vec![],
            missing: vec![missing_one.clone(), missing_one.clone(), missing_one],
        };
        let line = payload_summary_line(&[report(empty)]);
        assert!(line.contains("none staged"), "{line}");
        assert!(line.contains("3 missing"), "{line}");
        let staged = payload::AbiPayload {
            abi: Abi::Arm64V8a,
            files: vec![payload::PayloadFile {
                apk_entry: "lib/arm64-v8a/libxray.so".into(),
                module_entry: "bin/arm64-v8a/xray".into(),
                source: PathBuf::from("/prebuilt/arm64-v8a/libxray.so"),
                size: 10,
                sha256: "0".repeat(64),
                component: payload::PAYLOAD_COMPONENTS[0],
            }],
            missing: vec![],
        };
        let line = payload_summary_line(&[report(staged)]);
        assert!(line.contains("1 prebuilt binaries"), "{line}");
        assert!(line.contains("1/1 ABIs complete"), "{line}");
    }

    #[test]
    fn usage_mentions_all_options() {
        for flag in [
            "--debug",
            "--abi",
            "--skip-native",
            "--no-sign",
            "--module-zip",
            "--regen-shim",
            "--help",
        ] {
            assert!(ANDROID_USAGE.contains(flag), "usage misses {flag}");
        }
    }
}
