//! Port of `ModuleInstaller.java`: checks root and makes sure the Magic V2Ray
//! module is present and current in `/data/adb/modules/magic_v2ray`.
//!
//! Pure, host-testable parts:
//! * payload manifest ([`module_files`], [`stage_files`]), `module.prop`
//!   parsing ([`prop`], [`version_code`]), SHA-256 manifest ([`expected_hashes`]);
//! * the exact root scripts: probe + hash check ([`probe_script`],
//!   [`hash_check_script`]), staging/install ([`install_script`]),
//!   [`start_service_script`], [`restart_service_script`];
//! * probe output parsing ([`parse_probe_output`]) and the update decision
//!   ([`decide`]): content hash comparison when a sha256 tool works, else
//!   version string comparison; no downgrade; dynamic updates from
//!   versionCode >= [`DYNAMIC_UPDATE_MIN_VC`] (176), older modules staged in
//!   `modules_update` + reboot; service start / dynamic-update restart and
//!   the reboot recommendation;
//! * [`ensure_installed`] orchestrating it all over [`InstallerHost`].
//!
//! The zip [listing] and file copies staged into `<cacheDir>/mv_stage` stay
//! platform glue (`InstallerHost::expected_hashes` / `install_payload`).

use crate::external_nodes::java_trim;
use crate::org_json;
use crate::shell_quote::sq;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

pub const MODDIR: &str = "/data/adb/modules/magic_v2ray";
pub const UPDATE_DIR: &str = "/data/adb/modules_update/magic_v2ray";
pub const DATADIR: &str = "/data/adb/magic_v2ray";
pub const STUB_DIR: &str = "/mnt/runtime/magicv2ray";
pub const LEGACY_STUB_DIR: &str = "/dev/sysctl_stubs";
pub const HELPER: &str = "/data/adb/modules/magic_v2ray/bin/xhuskydg_helper";
/// First versionCode whose service understands `stop_svc` (live update).
pub const DYNAMIC_UPDATE_MIN_VC: i32 = 176;
pub const TEXT_ASSETS: [&str; 4] = ["service.sh", "uninstall.sh", "action.sh", "module.prop"];
pub const DATA_ASSETS: [&str; 2] = ["bin/geoip.dat", "bin/geosite.dat"];
/// `lib file in nativeLibraryDir -> path inside the module`.
pub const NATIVE_BINS: [(&str, &str); 3] = [
    ("libxray.so", "bin/xray"),
    ("libxhuskydg_helper.so", "bin/xhuskydg_helper"),
    ("libbpf2socks.so", "bin/bpf2socks"),
];
pub const SUPPORTED_ABIS: &str = "arm64-v8a, armeabi-v7a, x86_64, x86";
/// First SHA-256 tool self-test string (`printf abc | sha256sum`).
pub const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

// ------------------------------------------------------------------ payload

/// Where a module file comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadSource {
    /// Entry at the root of the APK zip.
    ZipEntry(&'static str),
    /// File in `nativeLibraryDir` (`lib*.so`).
    NativeLib(&'static str),
    /// The app's own APK (`ApplicationInfo.sourceDir`).
    Apk,
}

/// One file written into the module directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleFile {
    pub path: &'static str,
    pub mode: &'static str,
    pub source: PayloadSource,
}

/// Files `install()` writes into the module (`bin/curl` is a symlink created
/// by the install script, not listed here).
pub fn module_files() -> Vec<ModuleFile> {
    vec![
        ModuleFile {
            path: "bin/xray",
            mode: "0755",
            source: PayloadSource::NativeLib("libxray.so"),
        },
        ModuleFile {
            path: "bin/xhuskydg_helper",
            mode: "0755",
            source: PayloadSource::NativeLib("libxhuskydg_helper.so"),
        },
        ModuleFile {
            path: "bin/bpf2socks",
            mode: "0755",
            source: PayloadSource::NativeLib("libbpf2socks.so"),
        },
        ModuleFile {
            path: "bin/geoip.dat",
            mode: "0644",
            source: PayloadSource::ZipEntry("bin/geoip.dat"),
        },
        ModuleFile {
            path: "bin/geosite.dat",
            mode: "0644",
            source: PayloadSource::ZipEntry("bin/geosite.dat"),
        },
        ModuleFile {
            path: "service.sh",
            mode: "0755",
            source: PayloadSource::ZipEntry("service.sh"),
        },
        ModuleFile {
            path: "uninstall.sh",
            mode: "0755",
            source: PayloadSource::ZipEntry("uninstall.sh"),
        },
        ModuleFile {
            path: "action.sh",
            mode: "0755",
            source: PayloadSource::ZipEntry("action.sh"),
        },
        ModuleFile {
            path: "app.apk",
            mode: "0644",
            source: PayloadSource::Apk,
        },
        ModuleFile {
            path: "module.prop",
            mode: "0644",
            source: PayloadSource::ZipEntry("module.prop"),
        },
    ]
}

/// Files `install()` copies into `<cacheDir>/mv_stage` before running the
/// root script, in order (`app.apk` is copied by the script from `$APK`).
pub fn stage_files() -> Vec<(&'static str, PayloadSource)> {
    let mut v: Vec<(&'static str, PayloadSource)> = Vec::new();
    for f in TEXT_ASSETS {
        v.push((f, PayloadSource::ZipEntry(f)));
    }
    for f in DATA_ASSETS {
        v.push((f, PayloadSource::ZipEntry(f)));
    }
    for (lib, dest) in NATIVE_BINS {
        v.push((dest, PayloadSource::NativeLib(lib)));
    }
    v
}

/// `expectedHashes` order: `(module path, source)` for every file hashed.
pub fn expected_hash_entries() -> Vec<(&'static str, PayloadSource)> {
    let mut v: Vec<(&'static str, PayloadSource)> = Vec::new();
    for f in TEXT_ASSETS {
        v.push((f, PayloadSource::ZipEntry(f)));
    }
    for f in DATA_ASSETS {
        v.push((f, PayloadSource::ZipEntry(f)));
    }
    for (lib, dest) in NATIVE_BINS {
        v.push((dest, PayloadSource::NativeLib(lib)));
    }
    v.push(("app.apk", PayloadSource::Apk));
    v
}

/// SHA-256 hex (lower-case) of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// `ModuleInstaller.expectedHashes`: SHA-256 of every file `install()` would
/// write, in module path order. `apk_entry(name)` reads a zip entry (`Err` is
/// the IOException message), `native_lib(lib)` returns `None` when the file
/// is missing or empty, `apk_file()` reads the app's APK.
pub fn expected_hashes(
    apk_entry: &mut dyn FnMut(&str) -> Result<Vec<u8>, String>,
    native_lib: &mut dyn FnMut(&str) -> Option<Vec<u8>>,
    apk_file: &mut dyn FnMut() -> Result<Vec<u8>, String>,
) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (dest, src) in expected_hash_entries() {
        let (key, hash) = match src {
            PayloadSource::ZipEntry(name) => {
                let bytes = apk_entry(name)?;
                (dest.to_string(), sha256_hex(&bytes))
            }
            PayloadSource::NativeLib(lib) => {
                let bytes = native_lib(lib)
                    .ok_or_else(|| format!("missing native binary for this CPU: {lib}"))?;
                (dest.to_string(), sha256_hex(&bytes))
            }
            PayloadSource::Apk => {
                let bytes = apk_file()?;
                ("app.apk".to_string(), sha256_hex(&bytes))
            }
        };
        out.push((key, hash));
    }
    Ok(out)
}

/// `missing native binary for this CPU: <lib> (supported ABIs: ...)`.
pub fn missing_native_error(lib: &str) -> String {
    format!("missing native binary for this CPU: {lib} (supported ABIs: {SUPPORTED_ABIS})")
}

// ------------------------------------------------------------------ module.prop

/// `ModuleInstaller.prop`: first line `key=...` (multiline `^key=(.*)$`),
/// value trimmed; `""` when absent.
pub fn prop(text: &str, key: &str) -> String {
    let prefix = format!("{key}=");
    for line in text.split(['\n', '\r']) {
        if let Some(rest) = line.strip_prefix(&prefix) {
            return java_trim(rest).to_string();
        }
    }
    String::new()
}

/// `ModuleInstaller.parseInt`: `Integer.parseInt(s.trim())`, `-1` on failure.
pub fn parse_int(s: &str) -> i32 {
    java_trim(s).parse::<i32>().unwrap_or(-1)
}

/// `ModuleInstaller.versionCode`: `parseInt(prop(text, "versionCode"))`.
pub fn version_code(text: &str) -> i32 {
    parse_int(&prop(text, "versionCode"))
}

// ------------------------------------------------------------------ scripts

fn hash_check_script_into(
    sb: &mut String,
    expected: &[(String, String)],
    native_library_dir: &str,
) {
    let nb = format!("{native_library_dir}/libbusybox.so");
    let _ = writeln!(sb, "NB={}", sq(&nb));
    sb.push_str("H=''\n");
    sb.push_str("for c in \"sha256sum\" \"toybox sha256sum\" \"$NB sha256sum\" \"$M/bin/busybox sha256sum\"; do\n");
    sb.push_str("  t=$(printf abc | $c 2>/dev/null); t=${t%% *}\n");
    let _ = writeln!(
        sb,
        "  if [ \"$t\" = {SHA256_ABC} ]; then H=\"$c\"; break; fi"
    );
    sb.push_str("done\n");
    sb.push_str("if [ -n \"$H\" ]; then\n");
    sb.push_str("echo HASHER=1\n");
    sb.push_str("chk() {\n");
    sb.push_str("  f=\"$M/$2\"\n");
    sb.push_str("  if [ -f \"$f\" ]; then s=$($H \"$f\" 2>/dev/null); s=${s%% *}; [ \"$s\" = \"$1\" ] || echo \"DIFF=$2\"\n");
    sb.push_str("  else echo \"DIFF=$2\"; fi\n");
    sb.push_str("}\n");
    for (path, hash) in expected {
        let _ = writeln!(sb, "chk {hash} {}", sq(path));
    }
    sb.push_str("else echo HASHER=0; fi\n");
}

/// `ModuleInstaller.hashCheckScript`: root-shell snippet appended to the
/// probe script (`$M` is the module dir). `None` expected -> `"echo HASHER=0\n"`.
pub fn hash_check_script(
    expected: Option<&[(String, String)]>,
    native_library_dir: &str,
) -> String {
    let Some(expected) = expected else {
        return "echo HASHER=0\n".to_string();
    };
    let mut sb = String::new();
    hash_check_script_into(&mut sb, expected, native_library_dir);
    sb
}

/// `ModuleInstaller.ensureInstalled` probe script (120 s timeout): reports
/// `VC=`, `VER=`, `MISSING`, `SVC=1|0` and the hash check lines.
pub fn probe_script(native_library_dir: &str, expected: Option<&[(String, String)]>) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "M={}", sq(MODDIR));
    s.push_str("if [ -s \"$M/module.prop\" ]; then\n");
    s.push_str("  echo \"VC=$(sed -n 's/^versionCode=//p' \"$M/module.prop\" | head -n 1 | tr -d '\\r')\"\n");
    s.push_str(
        "  echo \"VER=$(sed -n 's/^version=//p' \"$M/module.prop\" | head -n 1 | tr -d '\\r')\"\n",
    );
    s.push_str("fi\n");
    s.push_str("if [ -s \"$M/module.prop\" ] && [ -x \"$M/bin/xray\" ] && [ -x \"$M/bin/xhuskydg_helper\" ] && [ -x \"$M/bin/bpf2socks\" ] && [ -x \"$M/bin/curl\" ] \\\n");
    s.push_str("   && [ -s \"$M/bin/geoip.dat\" ] && [ -s \"$M/bin/geosite.dat\" ] \\\n");
    s.push_str("   && [ -x \"$M/service.sh\" ] && [ -s \"$M/app.apk\" ]; then\n");
    s.push_str("  :\n");
    s.push_str("else echo MISSING; fi\n");
    let _ = writeln!(
        s,
        "{{ [ -p {STUB_DIR}/run/control.pipe ] || [ -p {LEGACY_STUB_DIR}/run/control.pipe ]; }} && echo SVC=1 || echo SVC=0"
    );
    match expected {
        Some(entries) => hash_check_script_into(&mut s, entries, native_library_dir),
        None => s.push_str("echo HASHER=0\n"),
    }
    s
}

/// `ModuleInstaller.install` root script: copies the staged payload into
/// `target` (atomically via `.new` + `mv`), recreates `bin/curl` as a symlink
/// to `xhuskydg_helper`, installs `app.apk` from `$APK`, writes `module.prop`
/// last, removes obsolete files and, when `stage_for_reboot`, flags the live
/// module with `update`.
pub fn install_script(
    stage_path: &str,
    target: &str,
    apk_path: &str,
    stage_for_reboot: bool,
) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "STAGE={}", sq(stage_path));
    let _ = writeln!(s, "MOD={}", sq(target));
    let _ = writeln!(s, "DATA={}", sq(DATADIR));
    let _ = writeln!(s, "APK={}", sq(apk_path));
    s.push_str("umask 022\n");
    s.push_str("fail() { echo \"install failed at: $1\" >&2; exit 1; }\n");
    s.push_str("mkdir -p \"$MOD/bin\" || fail mkdir-module\n");
    s.push_str(
        "mkdir -p \"$DATA\" && chmod 700 \"$DATA\" && chown 0:0 \"$DATA\" || fail datadir\n",
    );
    s.push_str("put() {\n");
    s.push_str("  cp \"${3:-$STAGE/$1}\" \"$MOD/$1.new\" || return 1\n");
    s.push_str("  chmod \"$2\" \"$MOD/$1.new\" && chown 0:0 \"$MOD/$1.new\" || return 1\n");
    s.push_str("  chcon u:object_r:system_file:s0 \"$MOD/$1.new\" 2>/dev/null\n");
    s.push_str("  mv -f \"$MOD/$1.new\" \"$MOD/$1\"\n");
    s.push_str("}\n");
    s.push_str("put bin/xray 0755 || fail bin/xray\n");
    s.push_str("put bin/xhuskydg_helper 0755 || fail bin/xhuskydg_helper\n");
    s.push_str("put bin/bpf2socks 0755 || fail bin/bpf2socks\n");
    s.push_str(
        "rm -f \"$MOD/bin/curl\"; ln -s xhuskydg_helper \"$MOD/bin/curl\" || fail bin/curl\n",
    );
    s.push_str("put bin/geoip.dat 0644 || fail bin/geoip.dat\n");
    s.push_str("put bin/geosite.dat 0644 || fail bin/geosite.dat\n");
    s.push_str("put service.sh 0755 || fail service.sh\n");
    s.push_str("put uninstall.sh 0755 || fail uninstall.sh\n");
    s.push_str("put action.sh 0755 || fail action.sh\n");
    s.push_str("put app.apk 0644 \"$APK\" || fail app.apk\n");
    s.push_str("put module.prop 0644 || fail module.prop\n");
    s.push_str("rm -rf \"$MOD/webroot\" \"$MOD/remove\"\n");
    s.push_str("rm -f \"$MOD/proxy_control.sh\"\n");
    s.push_str("chown 0:0 \"$MOD\" \"$MOD/bin\"; chmod 0755 \"$MOD\" \"$MOD/bin\"\n");
    s.push_str("chcon u:object_r:system_file:s0 \"$MOD\" \"$MOD/bin\" 2>/dev/null\n");
    s.push_str(
        "for f in profiles.base64 settings.base64 active_config.txt config.json ip_hunt.list; do\n",
    );
    s.push_str("  [ -f \"$DATA/$f\" ] && chmod 600 \"$DATA/$f\"\n");
    s.push_str("done\n");
    if stage_for_reboot {
        let _ = writeln!(
            s,
            "mkdir -p {} && touch {} || fail update-flag",
            sq(MODDIR),
            sq(&format!("{MODDIR}/update"))
        );
    }
    s.push_str("exit 0\n");
    s
}

/// `ModuleInstaller.startService` script (30 s timeout): launches
/// `service.sh` detached unless the control pipe already exists. Text is
/// byte-for-byte what the Java class builds.
pub fn start_service_script() -> String {
    format!(
        "M={}\n[ -p {STUB_DIR}/run/control.pipe ] && exit 0\n[ -x \"$M/service.sh\" ] || exit 1\n( sh \"$M/service.sh\" </dev/null >/dev/null 2>&1 & )\nsleep 2\nexit 0\n",
        sq(MODDIR)
    )
}

/// `ModuleInstaller.restartService` script (60 s timeout): `service --stop`,
/// verify both control pipes are gone, start the new `service.sh`, report
/// `STARTED` / `NOT_STARTED`. Text is byte-for-byte what the Java class builds.
pub fn restart_service_script() -> String {
    format!(
        "M={}\n\"$M/bin/xhuskydg_helper\" service --stop >/dev/null 2>&1\n[ -p {STUB_DIR}/run/control.pipe ] && {{ echo STILL_UP; exit 0; }}\n[ -p {LEGACY_STUB_DIR}/run/control.pipe ] && {{ echo STILL_UP; exit 0; }}\n( sh \"$M/service.sh\" </dev/null >/dev/null 2>&1 & )\nsleep 2\n[ -p {STUB_DIR}/run/control.pipe ] && echo STARTED || echo NOT_STARTED\nexit 0\n",
        sq(MODDIR)
    )
}

/// `restartService` success: exit 0, output has `STARTED` and not `NOT_STARTED`.
pub fn restart_ok(result: &crate::ksu_bridge::ExecResult) -> bool {
    result.ok() && result.out.contains("STARTED") && !result.out.contains("NOT_STARTED")
}

// ------------------------------------------------------------------ probe output / decision

/// Parsed output of [`probe_script`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProbeOutput {
    pub missing: bool,
    pub service_up: bool,
    pub installed_vc: i32,
    pub installed_ver: String,
    /// `HASHER=1` appeared (a sha256 tool works on the device).
    pub hasher_ok: bool,
    /// `DIFF=<path>` entries in output order (trimmed).
    pub diffs: Vec<String>,
}

/// `ModuleInstaller.ensureInstalled` probe output parsing.
pub fn parse_probe_output(out: &str) -> ProbeOutput {
    let mut p = ProbeOutput {
        missing: out.contains("MISSING"),
        service_up: out.contains("SVC=1"),
        installed_vc: -1,
        installed_ver: String::new(),
        hasher_ok: out.contains("HASHER=1"),
        diffs: Vec::new(),
    };
    for line in out.split('\n') {
        if let Some(rest) = line.strip_prefix("VC=") {
            p.installed_vc = parse_int(rest);
        } else if let Some(rest) = line.strip_prefix("VER=") {
            p.installed_ver = java_trim(rest).to_string();
        } else if let Some(rest) = line.strip_prefix("DIFF=") {
            p.diffs.push(java_trim(rest).to_string());
        }
    }
    p
}

/// The need/legacy decision of `ensureInstalled`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstallDecision {
    pub hashed: bool,
    pub content_differs: bool,
    pub need: bool,
    /// An installed module predating dynamic updates (0 <= vc < 176).
    pub legacy: bool,
}

/// `ensureInstalled` decision: every installed file must have the same
/// SHA-256 as the bundled one when a sha256 tool works, else the version
/// string decides; a newer module is never downgraded; content differences
/// only matter at equal versionCode; `missing` always needs an install.
pub fn decide(
    bundled_vc: i32,
    bundled_ver: &str,
    expected_present: bool,
    probe: &ProbeOutput,
) -> InstallDecision {
    let hashed = expected_present && probe.hasher_ok;
    let content_differs = if hashed {
        !probe.diffs.is_empty()
    } else {
        probe.installed_ver != bundled_ver
    };
    let need = probe.missing
        || probe.installed_vc < bundled_vc
        || (probe.installed_vc == bundled_vc && content_differs);
    let legacy = probe.installed_vc >= 0 && probe.installed_vc < DYNAMIC_UPDATE_MIN_VC;
    InstallDecision {
        hashed,
        content_differs,
        need,
        legacy,
    }
}

/// Where an install goes: live module dir, staged `modules_update` + reboot
/// flag for legacy modules, or nothing when `need` is false.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallTarget {
    None,
    Live,
    StageForReboot,
}

pub fn install_target(decision: &InstallDecision) -> InstallTarget {
    if !decision.need {
        InstallTarget::None
    } else if decision.legacy {
        InstallTarget::StageForReboot
    } else {
        InstallTarget::Live
    }
}

/// `ensureInstalled` after the optional install: start the service when it
/// was not up, restart it after a live install when it was up, else nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceAction {
    None,
    Start,
    Restart,
}

pub fn service_action(installed: bool, service_up: bool) -> ServiceAction {
    if !service_up {
        ServiceAction::Start
    } else if installed {
        ServiceAction::Restart
    } else {
        ServiceAction::None
    }
}

/// `install()` failure text from a non-zero script result: trimmed stderr,
/// or `"installer exited with code <code>"` when stderr is empty.
pub fn install_failure_text(code: i32, err: &str) -> String {
    let e = java_trim(err);
    if e.is_empty() {
        format!("installer exited with code {code}")
    } else {
        e.to_string()
    }
}

// ------------------------------------------------------------------ orchestration

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    NoRoot,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub status: Status,
    pub detail: String,
    pub installed: bool,
    pub reboot_recommended: bool,
}

/// `R.string.setup_*` progress steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressStep {
    CheckingRoot,
    CheckingModule,
    Installing,
    Starting,
}

/// Platform side of `ModuleInstaller.ensureInstalled`.
pub trait InstallerHost {
    fn has_root(&mut self) -> bool {
        false
    }
    fn progress(&mut self, _step: ProgressStep) {}
    /// Reads a zip entry from the APK as UTF-8 (`Err` = IOException message).
    fn read_apk_entry(&mut self, _name: &str) -> Result<String, String> {
        Err(format!("not in APK: {_name}"))
    }
    fn expected_hashes(&mut self) -> Result<Vec<(String, String)>, String> {
        Err("unavailable".to_string())
    }
    fn log_warn(&mut self, _msg: &str) {}
    fn log_info(&mut self, _msg: &str) {}
    fn native_library_dir(&mut self) -> String {
        String::new()
    }
    /// `RootShell.run(script, timeoutMs)`.
    fn root_run(&mut self, _script: &str, _timeout_ms: u64) -> crate::ksu_bridge::ExecResult {
        crate::ksu_bridge::ExecResult::default()
    }
    /// `ModuleInstaller.install(ctx, target, stageForReboot)`: stages the
    /// payload in `<cacheDir>/mv_stage` and runs [`install_script`]; `Err`
    /// carries the error text returned to `Outcome.detail`.
    fn install_payload(&mut self, _target: &str, _stage_for_reboot: bool) -> Result<(), String> {
        Ok(())
    }
    /// `NonRootEnv.installBusybox(ctx, new File(nativeLibraryDir))`.
    fn install_busybox(&mut self) {}
}

/// `ModuleInstaller.ensureInstalled` over [`InstallerHost`].
pub fn ensure_installed(host: &mut dyn InstallerHost) -> Outcome {
    host.progress(ProgressStep::CheckingRoot);
    if !host.has_root() {
        return Outcome {
            status: Status::NoRoot,
            detail: String::new(),
            installed: false,
            reboot_recommended: false,
        };
    }

    host.progress(ProgressStep::CheckingModule);
    let bundled = match host.read_apk_entry("module.prop") {
        Ok(t) => t,
        Err(e) => {
            return Outcome {
                status: Status::Failed,
                detail: format!("bundled module.prop missing: {e}"),
                installed: false,
                reboot_recommended: false,
            }
        }
    };
    let bundled_vc = version_code(&bundled);
    let bundled_ver = prop(&bundled, "version");

    let expected = match host.expected_hashes() {
        Ok(m) => Some(m),
        Err(e) => {
            host.log_warn(&format!("cannot hash payload: {e}"));
            None
        }
    };
    let lib_dir = host.native_library_dir();
    let probe = host.root_run(&probe_script(&lib_dir, expected.as_deref()), 120_000);
    if !probe.ok() {
        return Outcome {
            status: Status::Failed,
            detail: java_trim(&probe.err).to_string(),
            installed: false,
            reboot_recommended: false,
        };
    }
    let parsed = parse_probe_output(&probe.out);
    let decision = decide(bundled_vc, &bundled_ver, expected.is_some(), &parsed);

    let diff: String = parsed.diffs.iter().map(|d| format!(" {d}")).collect();
    let mut info = format!(
        "module installed vc={} bundled vc={} hashed={} missing={} need={}",
        parsed.installed_vc, bundled_vc, decision.hashed, parsed.missing, decision.need
    );
    if !parsed.diffs.is_empty() {
        let _ = write!(info, " changed:{diff}");
    }
    host.log_info(&info);

    match install_target(&decision) {
        InstallTarget::StageForReboot => {
            host.progress(ProgressStep::Installing);
            if let Err(err) = host.install_payload(UPDATE_DIR, true) {
                return Outcome {
                    status: Status::Failed,
                    detail: err,
                    installed: false,
                    reboot_recommended: false,
                };
            }
            return Outcome {
                status: Status::Ok,
                detail: String::new(),
                installed: true,
                reboot_recommended: true,
            };
        }
        InstallTarget::Live => {
            host.progress(ProgressStep::Installing);
            if let Err(err) = host.install_payload(MODDIR, false) {
                return Outcome {
                    status: Status::Failed,
                    detail: err,
                    installed: false,
                    reboot_recommended: false,
                };
            }
        }
        InstallTarget::None => {}
    }
    let installed = decision.need;

    // busybox applets for the WebUI shell (idempotent; skipped when already current)
    host.install_busybox();

    let mut reboot = false;
    match service_action(installed, parsed.service_up) {
        ServiceAction::Start => {
            host.progress(ProgressStep::Starting);
            host.root_run(&start_service_script(), 30_000);
        }
        ServiceAction::Restart => {
            host.progress(ProgressStep::Starting);
            let r = host.root_run(&restart_service_script(), 60_000);
            reboot = !restart_ok(&r);
        }
        ServiceAction::None => {}
    }
    Outcome {
        status: Status::Ok,
        detail: String::new(),
        installed,
        reboot_recommended: reboot,
    }
}

/// Convenience JSON view of an [`Outcome`] (not in the Java class).
pub fn outcome_json(o: &Outcome) -> String {
    org_json::to_string(&serde_json::json!({
        "status": match o.status { Status::Ok => "OK", Status::NoRoot => "NO_ROOT", Status::Failed => "FAILED" },
        "detail": o.detail,
        "installed": o.installed,
        "rebootRecommended": o.reboot_recommended,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ksu_bridge::ExecResult;

    #[test]
    fn prop_and_version_code_parsing() {
        let text = "id=magic_v2ray\nname=Magic V2Ray\nversion=1.2.3\nversionCode=176\nauthor=x\n";
        assert_eq!(prop(text, "id"), "magic_v2ray");
        assert_eq!(prop(text, "version"), "1.2.3");
        assert_eq!(prop(text, "versionCode"), "176");
        assert_eq!(prop(text, "missing"), "");
        assert_eq!(version_code(text), 176);
        // CRLF, spaces around the value, first occurrence wins.
        let crlf = "versionCode = 1\r\nversionCode= 200 \r\nversion= 2.0 \r\n";
        assert_eq!(prop(crlf, "versionCode"), "200");
        assert_eq!(version_code(crlf), 200);
        assert_eq!(prop(crlf, "version"), "2.0");
        // Keys match literally from line start (`xversionCode=` does not match).
        assert_eq!(prop("xversionCode=5\n", "versionCode"), "");
        // Non-numeric / out-of-range -> -1.
        assert_eq!(parse_int(" 42 "), 42);
        assert_eq!(parse_int("+7"), 7);
        assert_eq!(parse_int("-3"), -3);
        assert_eq!(parse_int("abc"), -1);
        assert_eq!(parse_int(""), -1);
        assert_eq!(parse_int("999999999999"), -1);
        assert_eq!(parse_int("1.5"), -1);
        assert_eq!(version_code("module.prop without code"), -1);
        assert_eq!(version_code("versionCode=abc"), -1);
        // A key that is a prefix of another: `version` is not read from `versionCode`.
        assert_eq!(prop("versionCode=176\n", "version"), "");
        // \r-only lines are line breaks too.
        assert_eq!(prop("a=1\rversionCode=9\r", "versionCode"), "9");
    }

    #[test]
    fn payload_manifest_and_stage_order() {
        let files = module_files();
        let paths: Vec<&str> = files.iter().map(|f| f.path).collect();
        assert_eq!(
            paths,
            vec![
                "bin/xray",
                "bin/xhuskydg_helper",
                "bin/bpf2socks",
                "bin/geoip.dat",
                "bin/geosite.dat",
                "service.sh",
                "uninstall.sh",
                "action.sh",
                "app.apk",
                "module.prop"
            ]
        );
        assert_eq!(files[0].mode, "0755");
        assert_eq!(files[0].source, PayloadSource::NativeLib("libxray.so"));
        assert_eq!(files[3].mode, "0644");
        assert_eq!(files[3].source, PayloadSource::ZipEntry("bin/geoip.dat"));
        assert_eq!(files[8].source, PayloadSource::Apk);
        let stage = stage_files();
        let stage_paths: Vec<&str> = stage.iter().map(|(p, _)| *p).collect();
        assert_eq!(
            stage_paths,
            vec![
                "service.sh",
                "uninstall.sh",
                "action.sh",
                "module.prop",
                "bin/geoip.dat",
                "bin/geosite.dat",
                "bin/xray",
                "bin/xhuskydg_helper",
                "bin/bpf2socks"
            ]
        );
        let hash_entries = expected_hash_entries();
        let hash_paths: Vec<&str> = hash_entries.iter().map(|(p, _)| *p).collect();
        assert_eq!(
            hash_paths,
            vec![
                "service.sh",
                "uninstall.sh",
                "action.sh",
                "module.prop",
                "bin/geoip.dat",
                "bin/geosite.dat",
                "bin/xray",
                "bin/xhuskydg_helper",
                "bin/bpf2socks",
                "app.apk"
            ]
        );
        assert_eq!(missing_native_error("libxray.so"), "missing native binary for this CPU: libxray.so (supported ABIs: arm64-v8a, armeabi-v7a, x86_64, x86)");
    }

    #[test]
    fn expected_hashes_hashes_every_file_in_order() {
        let mut seen_entries = Vec::new();
        let mut seen_libs = Vec::new();
        let mut apk_calls = 0;
        let out = expected_hashes(
            &mut |name| {
                seen_entries.push(name.to_string());
                Ok(format!("zip:{name}").into_bytes())
            },
            &mut |lib| {
                seen_libs.push(lib.to_string());
                Some(format!("lib:{lib}").into_bytes())
            },
            &mut || {
                apk_calls += 1;
                Ok(b"apk-bytes".to_vec())
            },
        )
        .unwrap();
        assert_eq!(apk_calls, 1);
        assert_eq!(
            seen_entries,
            TEXT_ASSETS
                .iter()
                .chain(DATA_ASSETS.iter())
                .copied()
                .collect::<Vec<_>>()
        );
        assert_eq!(
            seen_libs,
            vec!["libxray.so", "libxhuskydg_helper.so", "libbpf2socks.so"]
        );
        assert_eq!(out.len(), 10);
        assert_eq!(
            out[0],
            ("service.sh".to_string(), sha256_hex(b"zip:service.sh"))
        );
        assert_eq!(
            out[4],
            (
                "bin/geoip.dat".to_string(),
                sha256_hex(b"zip:bin/geoip.dat")
            )
        );
        assert_eq!(
            out[6],
            ("bin/xray".to_string(), sha256_hex(b"lib:libxray.so"))
        );
        assert_eq!(out[9], ("app.apk".to_string(), sha256_hex(b"apk-bytes")));
        assert_eq!(sha256_hex(b"abc"), SHA256_ABC);

        // Missing native library -> exact error without the ABI suffix.
        let err = expected_hashes(
            &mut |name| Ok(name.as_bytes().to_vec()),
            &mut |lib| {
                if lib == "libbpf2socks.so" {
                    None
                } else {
                    Some(vec![1])
                }
            },
            &mut || Ok(vec![1]),
        )
        .unwrap_err();
        assert_eq!(err, "missing native binary for this CPU: libbpf2socks.so");

        // Zip entry error propagates as returned by the closure.
        let err = expected_hashes(
            &mut |name| Err(format!("not in APK: {name}")),
            &mut |_| Some(vec![1]),
            &mut || Ok(vec![1]),
        )
        .unwrap_err();
        assert_eq!(err, "not in APK: service.sh");
    }

    #[test]
    fn probe_and_hash_check_scripts_exact() {
        let expected = vec![
            ("service.sh".to_string(), "aa".repeat(32)),
            ("app.apk".to_string(), "bb".repeat(32)),
        ];
        assert_eq!(hash_check_script(None, "/lib"), "echo HASHER=0\n");
        let h = hash_check_script(Some(&expected), "/data/app/lib");
        let expected_h = [
            "NB='/data/app/lib/libbusybox.so'".to_string(),
            "H=''".to_string(),
            "for c in \"sha256sum\" \"toybox sha256sum\" \"$NB sha256sum\" \"$M/bin/busybox sha256sum\"; do".to_string(),
            "  t=$(printf abc | $c 2>/dev/null); t=${t%% *}".to_string(),
            format!("  if [ \"$t\" = {SHA256_ABC} ]; then H=\"$c\"; break; fi"),
            "done".to_string(),
            "if [ -n \"$H\" ]; then".to_string(),
            "echo HASHER=1".to_string(),
            "chk() {".to_string(),
            "  f=\"$M/$2\"".to_string(),
            "  if [ -f \"$f\" ]; then s=$($H \"$f\" 2>/dev/null); s=${s%% *}; [ \"$s\" = \"$1\" ] || echo \"DIFF=$2\"".to_string(),
            "  else echo \"DIFF=$2\"; fi".to_string(),
            "}".to_string(),
            format!("chk {} 'service.sh'", "aa".repeat(32)),
            format!("chk {} 'app.apk'", "bb".repeat(32)),
            "else echo HASHER=0; fi".to_string(),
        ]
        .join("\n")
            + "\n";
        assert_eq!(h, expected_h);

        let probe = probe_script("/data/app/lib", Some(&expected));
        let expected_probe = [
            "M='/data/adb/modules/magic_v2ray'".to_string(),
            "if [ -s \"$M/module.prop\" ]; then".to_string(),
            "  echo \"VC=$(sed -n 's/^versionCode=//p' \"$M/module.prop\" | head -n 1 | tr -d '\\r')\"".to_string(),
            "  echo \"VER=$(sed -n 's/^version=//p' \"$M/module.prop\" | head -n 1 | tr -d '\\r')\"".to_string(),
            "fi".to_string(),
            "if [ -s \"$M/module.prop\" ] && [ -x \"$M/bin/xray\" ] && [ -x \"$M/bin/xhuskydg_helper\" ] && [ -x \"$M/bin/bpf2socks\" ] && [ -x \"$M/bin/curl\" ] \\".to_string(),
            "   && [ -s \"$M/bin/geoip.dat\" ] && [ -s \"$M/bin/geosite.dat\" ] \\".to_string(),
            "   && [ -x \"$M/service.sh\" ] && [ -s \"$M/app.apk\" ]; then".to_string(),
            "  :".to_string(),
            "else echo MISSING; fi".to_string(),
            "{ [ -p /mnt/runtime/magicv2ray/run/control.pipe ] || [ -p /dev/sysctl_stubs/run/control.pipe ]; } && echo SVC=1 || echo SVC=0".to_string(),
            h.clone(),
        ]
        .join("\n");
        assert_eq!(probe, expected_probe);
        assert!(
            probe_script("/lib", None).ends_with("&& echo SVC=1 || echo SVC=0\necho HASHER=0\n")
        );
    }

    #[test]
    fn install_start_and_restart_scripts() {
        let s = install_script("/cache/mv_stage", MODDIR, "/data/app/base.apk", false);
        assert!(s.starts_with("STAGE='/cache/mv_stage'\nMOD='/data/adb/modules/magic_v2ray'\nDATA='/data/adb/magic_v2ray'\nAPK='/data/app/base.apk'\numask 022\n"));
        assert!(s.contains("fail() { echo \"install failed at: $1\" >&2; exit 1; }\n"));
        assert!(s.contains("mkdir -p \"$MOD/bin\" || fail mkdir-module\n"));
        assert!(s.contains(
            "mkdir -p \"$DATA\" && chmod 700 \"$DATA\" && chown 0:0 \"$DATA\" || fail datadir\n"
        ));
        assert!(s.contains("  cp \"${3:-$STAGE/$1}\" \"$MOD/$1.new\" || return 1\n"));
        assert!(
            s.contains("  chmod \"$2\" \"$MOD/$1.new\" && chown 0:0 \"$MOD/$1.new\" || return 1\n")
        );
        assert!(s.contains("  chcon u:object_r:system_file:s0 \"$MOD/$1.new\" 2>/dev/null\n"));
        assert!(s.contains("  mv -f \"$MOD/$1.new\" \"$MOD/$1\"\n}\n"));
        assert!(s.contains("put bin/xray 0755 || fail bin/xray\n"));
        assert!(s.contains("put bin/xhuskydg_helper 0755 || fail bin/xhuskydg_helper\n"));
        assert!(s.contains("put bin/bpf2socks 0755 || fail bin/bpf2socks\n"));
        assert!(s.contains(
            "rm -f \"$MOD/bin/curl\"; ln -s xhuskydg_helper \"$MOD/bin/curl\" || fail bin/curl\n"
        ));
        assert!(s.contains("put bin/geoip.dat 0644 || fail bin/geoip.dat\n"));
        assert!(s.contains("put bin/geosite.dat 0644 || fail bin/geosite.dat\n"));
        assert!(s.contains("put service.sh 0755 || fail service.sh\n"));
        assert!(s.contains("put uninstall.sh 0755 || fail uninstall.sh\n"));
        assert!(s.contains("put action.sh 0755 || fail action.sh\n"));
        assert!(s.contains("put app.apk 0644 \"$APK\" || fail app.apk\n"));
        assert!(s.contains("put module.prop 0644 || fail module.prop\n"));
        // module.prop is installed last and the script exits 0.
        let idx_prop = s.find("put module.prop 0644").unwrap();
        let idx_rm = s.find("rm -rf \"$MOD/webroot\" \"$MOD/remove\"").unwrap();
        assert!(idx_prop < idx_rm);
        assert!(s.contains("rm -f \"$MOD/proxy_control.sh\"\n"));
        assert!(s.contains("chown 0:0 \"$MOD\" \"$MOD/bin\"; chmod 0755 \"$MOD\" \"$MOD/bin\"\n"));
        assert!(s.contains("chcon u:object_r:system_file:s0 \"$MOD\" \"$MOD/bin\" 2>/dev/null\n"));
        assert!(s.contains("for f in profiles.base64 settings.base64 active_config.txt config.json ip_hunt.list; do\n  [ -f \"$DATA/$f\" ] && chmod 600 \"$DATA/$f\"\ndone\n"));
        assert!(!s.contains("update-flag"));
        assert!(s.ends_with("exit 0\n"));

        // stage for reboot: update flag line before exit 0.
        let s2 = install_script("/cache/st'age", UPDATE_DIR, "/data/app/a'b.apk", true);
        assert!(s2.starts_with(
            "STAGE='/cache/st'\\''age'\nMOD='/data/adb/modules_update/magic_v2ray'\n"
        ));
        assert!(s2.contains("APK='/data/app/a'\\''b.apk'\n"));
        assert!(s2.contains("mkdir -p '/data/adb/modules/magic_v2ray' && touch '/data/adb/modules/magic_v2ray/update' || fail update-flag\nexit 0\n"));

        assert_eq!(
            start_service_script(),
            "M='/data/adb/modules/magic_v2ray'\n[ -p /mnt/runtime/magicv2ray/run/control.pipe ] && exit 0\n[ -x \"$M/service.sh\" ] || exit 1\n( sh \"$M/service.sh\" </dev/null >/dev/null 2>&1 & )\nsleep 2\nexit 0\n"
        );
        assert_eq!(
            restart_service_script(),
            "M='/data/adb/modules/magic_v2ray'\n\"$M/bin/xhuskydg_helper\" service --stop >/dev/null 2>&1\n[ -p /mnt/runtime/magicv2ray/run/control.pipe ] && { echo STILL_UP; exit 0; }\n[ -p /dev/sysctl_stubs/run/control.pipe ] && { echo STILL_UP; exit 0; }\n( sh \"$M/service.sh\" </dev/null >/dev/null 2>&1 & )\nsleep 2\n[ -p /mnt/runtime/magicv2ray/run/control.pipe ] && echo STARTED || echo NOT_STARTED\nexit 0\n"
        );
        assert!(restart_ok(&ExecResult::new(0, "STARTED\n", "")));
        assert!(!restart_ok(&ExecResult::new(
            0,
            "STARTED\nNOT_STARTED\n",
            ""
        )));
        assert!(!restart_ok(&ExecResult::new(0, "NOT_STARTED\n", "")));
        assert!(!restart_ok(&ExecResult::new(1, "STARTED\n", "")));
        assert_eq!(
            install_failure_text(1, "  install failed at: bin/xray \n"),
            "install failed at: bin/xray"
        );
        assert_eq!(
            install_failure_text(7, "   "),
            "installer exited with code 7"
        );
    }

    #[test]
    fn probe_output_parsing_and_decision_rules() {
        let out = "VC=176\nVER=1.2.3\nSVC=1\nHASHER=1\nDIFF= service.sh\nDIFF=bin/xray \n";
        let p = parse_probe_output(out);
        assert!(p.service_up);
        assert!(!p.missing);
        assert!(p.hasher_ok);
        assert_eq!(p.installed_vc, 176);
        assert_eq!(p.installed_ver, "1.2.3");
        assert_eq!(p.diffs, vec!["service.sh", "bin/xray"]);

        let p2 = parse_probe_output("MISSING\nVC= 175 \nVER= old \nSVC=0\nHASHER=0\n");
        assert!(p2.missing);
        assert!(!p2.service_up);
        assert!(!p2.hasher_ok);
        assert_eq!(p2.installed_vc, 175);
        assert_eq!(p2.installed_ver, "old");
        assert!(p2.diffs.is_empty());
        // Bad VC -> parseInt -> -1; a later VC line overrides.
        let p3 = parse_probe_output("VC=bad\nVC=12\nVER=\n");
        assert_eq!(p3.installed_vc, 12);

        // hashed mode (expected present + HASHER=1): diffs decide content.
        let mut p = parse_probe_output("VC=176\nVER=1\nSVC=1\nHASHER=1\n");
        let d = decide(176, "1", true, &p);
        assert_eq!(
            d,
            InstallDecision {
                hashed: true,
                content_differs: false,
                need: false,
                legacy: false
            }
        );
        assert_eq!(install_target(&d), InstallTarget::None);
        p.diffs.push("service.sh".into());
        let d = decide(176, "1", true, &p);
        assert!(d.content_differs && d.need && !d.legacy);
        assert_eq!(install_target(&d), InstallTarget::Live);

        // After hashing succeeded, differing version strings without diffs are NOT a difference.
        let d = decide(176, "other", true, &p);
        assert!(d.content_differs); // still the diff
        p.diffs.clear();
        assert!(!decide(176, "other", true, &p).content_differs);

        // Fallback: expected missing or HASHER=0 -> compare version strings.
        let p = parse_probe_output("VC=176\nVER=1.0\nSVC=1\nHASHER=1\n");
        let d = decide(176, "1.0", false, &p);
        assert!(!d.hashed && !d.content_differs && !d.need);
        let d = decide(176, "1.1", false, &p);
        assert!(!d.hashed && d.content_differs && d.need);
        let p = parse_probe_output("VC=176\nVER=1.0\nSVC=1\nHASHER=0\nDIFF=x\n");
        // No working hasher: DIFF lines are ignored and the version string decides.
        let d = decide(176, "1.0", true, &p);
        assert!(!d.hashed && !d.content_differs && !d.need);
        let d = decide(176, "1.1", true, &p);
        assert!(!d.hashed && d.content_differs && d.need);

        // Version comparison: older needs install, newer is never downgraded, equal with
        // different content needs install, missing always needs install.
        let p = parse_probe_output("VC=170\nVER=1.0\nSVC=1\nHASHER=0\n");
        assert!(decide(176, "1.0", true, &p).need);
        let p = parse_probe_output("VC=180\nVER=2.0\nSVC=1\nHASHER=0\n");
        let d = decide(176, "1.0", true, &p);
        assert!(!d.need && d.content_differs && !d.legacy);
        let p = parse_probe_output("MISSING\nVC=180\nVER=2.0\nSVC=0\nHASHER=0\n");
        assert!(decide(176, "2.0", true, &p).need);

        // Legacy: installedVc between 0 and 175 -> staged for reboot; -1 is not legacy.
        for (vc, ver, need, legacy, target) in [
            (-1, "old", true, false, InstallTarget::Live),
            (0, "old", true, true, InstallTarget::StageForReboot),
            (175, "old", true, true, InstallTarget::StageForReboot),
            (176, "new", false, false, InstallTarget::None),
            (200, "old", false, false, InstallTarget::None),
        ] {
            let p = parse_probe_output(&format!("VC={vc}\nVER={ver}\nSVC=1\nHASHER=0\n"));
            let d = decide(176, "new", true, &p);
            assert_eq!(d.legacy, legacy, "vc {vc}");
            assert_eq!(d.need, need, "vc {vc}");
            assert_eq!(install_target(&d), target, "vc {vc}");
        }
        // Service actions.
        assert_eq!(service_action(false, false), ServiceAction::Start);
        assert_eq!(service_action(true, false), ServiceAction::Start);
        assert_eq!(service_action(true, true), ServiceAction::Restart);
        assert_eq!(service_action(false, true), ServiceAction::None);
    }

    #[derive(Default)]
    struct FakeInstaller {
        root: bool,
        prop: Option<String>,
        expected: Option<Result<Vec<(String, String)>, String>>,
        lib_dir: String,
        probe: ExecResult,
        probe_scripts: Vec<(String, u64)>,
        installs: Vec<(String, bool)>,
        install_result: Option<Result<(), String>>,
        busybox: usize,
        restart_result: ExecResult,
        steps: Vec<ProgressStep>,
        warns: Vec<String>,
        infos: Vec<String>,
        runs: Vec<(String, u64)>,
    }

    impl FakeInstaller {
        fn new(prop: &str) -> Self {
            Self {
                root: true,
                prop: Some(prop.to_string()),
                expected: Some(Ok(vec![("service.sh".into(), "aa".repeat(32))])),
                lib_dir: "/data/app/lib".into(),
                probe: ExecResult::default(),
                ..Default::default()
            }
        }
    }

    impl InstallerHost for FakeInstaller {
        fn has_root(&mut self) -> bool {
            self.root
        }
        fn progress(&mut self, step: ProgressStep) {
            self.steps.push(step);
        }
        fn read_apk_entry(&mut self, name: &str) -> Result<String, String> {
            match &self.prop {
                Some(p) if name == "module.prop" => Ok(p.clone()),
                _ => Err(format!("not in APK: {name}")),
            }
        }
        fn expected_hashes(&mut self) -> Result<Vec<(String, String)>, String> {
            self.expected
                .clone()
                .unwrap_or_else(|| Ok(vec![("service.sh".into(), "aa".repeat(32))]))
        }
        fn log_warn(&mut self, msg: &str) {
            self.warns.push(msg.to_string());
        }
        fn log_info(&mut self, msg: &str) {
            self.infos.push(msg.to_string());
        }
        fn native_library_dir(&mut self) -> String {
            self.lib_dir.clone()
        }
        fn root_run(&mut self, script: &str, timeout_ms: u64) -> ExecResult {
            self.runs.push((script.to_string(), timeout_ms));
            if script.starts_with("M='/data/adb/modules/magic_v2ray'\nif [ -s") {
                self.probe_scripts.push((script.to_string(), timeout_ms));
                self.probe.clone()
            } else if script.contains("service --stop") {
                self.restart_result.clone()
            } else {
                ExecResult::default()
            }
        }
        fn install_payload(&mut self, target: &str, stage: bool) -> Result<(), String> {
            self.installs.push((target.to_string(), stage));
            self.install_result.clone().unwrap_or(Ok(()))
        }
        fn install_busybox(&mut self) {
            self.busybox += 1;
        }
    }

    const PROP_NEW: &str = "id=magic_v2ray\nversion=7.1.6\nversionCode=176\n";

    #[test]
    fn ensure_installed_no_root_and_failures() {
        let mut host = FakeInstaller::new(PROP_NEW);
        host.root = false;
        let o = ensure_installed(&mut host);
        assert_eq!(
            o,
            Outcome {
                status: Status::NoRoot,
                detail: String::new(),
                installed: false,
                reboot_recommended: false
            }
        );
        assert_eq!(host.steps, vec![ProgressStep::CheckingRoot]);
        assert!(host.probe_scripts.is_empty());

        // Missing bundled module.prop.
        let mut host = FakeInstaller::new(PROP_NEW);
        host.prop = None;
        let o = ensure_installed(&mut host);
        assert_eq!(o.status, Status::Failed);
        assert_eq!(
            o.detail,
            "bundled module.prop missing: not in APK: module.prop"
        );
        assert_eq!(
            host.steps,
            vec![ProgressStep::CheckingRoot, ProgressStep::CheckingModule]
        );

        // Probe non-zero: detail = trimmed stderr.
        let mut host = FakeInstaller::new(PROP_NEW);
        host.probe = ExecResult::new(1, "", "  permission denied \n");
        let o = ensure_installed(&mut host);
        assert_eq!(
            o,
            Outcome {
                status: Status::Failed,
                detail: "permission denied".into(),
                installed: false,
                reboot_recommended: false
            }
        );
        assert_eq!(host.probe_scripts.len(), 1);
        assert_eq!(host.probe_scripts[0].1, 120_000);

        // expected hash failure -> warning, probe has HASHER=0 snippet.
        let mut host = FakeInstaller::new(PROP_NEW);
        host.expected = Some(Err("cannot open APK".into()));
        host.probe = ExecResult::new(0, "VC=176\nVER=7.1.6\nSVC=1\nHASHER=0\n", "");
        let o = ensure_installed(&mut host);
        assert_eq!(o.status, Status::Ok);
        assert!(!o.installed);
        assert_eq!(host.warns, vec!["cannot hash payload: cannot open APK"]);
        assert!(host.probe_scripts[0]
            .0
            .ends_with("echo SVC=1 || echo SVC=0\necho HASHER=0\n"));
        assert!(host.installs.is_empty());
        assert_eq!(host.busybox, 1);
        assert!(host.runs.iter().all(|(_, t)| *t != 60_000 && *t != 30_000));
    }

    #[test]
    fn ensure_installed_up_to_date_and_live_install() {
        // Up to date, service running: nothing installed, busybox refreshed.
        let mut host = FakeInstaller::new(PROP_NEW);
        host.probe = ExecResult::new(0, "VC=176\nVER=7.1.6\nSVC=1\nHASHER=1\n", "");
        let o = ensure_installed(&mut host);
        assert_eq!(
            o,
            Outcome {
                status: Status::Ok,
                detail: String::new(),
                installed: false,
                reboot_recommended: false
            }
        );
        assert!(host.installs.is_empty());
        assert_eq!(host.busybox, 1);
        assert_eq!(
            host.steps,
            vec![ProgressStep::CheckingRoot, ProgressStep::CheckingModule]
        );
        assert_eq!(
            host.infos,
            vec!["module installed vc=176 bundled vc=176 hashed=true missing=false need=false"]
        );

        // Missing on device, service down -> live install + startService script (30 s).
        let mut host = FakeInstaller::new(PROP_NEW);
        host.probe = ExecResult::new(0, "MISSING\nSVC=0\nHASHER=1\nDIFF= service.sh\n", "");
        let o = ensure_installed(&mut host);
        assert_eq!(
            o,
            Outcome {
                status: Status::Ok,
                detail: String::new(),
                installed: true,
                reboot_recommended: false
            }
        );
        assert_eq!(host.installs, vec![(MODDIR.to_string(), false)]);
        assert_eq!(host.busybox, 1);
        assert_eq!(
            host.steps,
            vec![
                ProgressStep::CheckingRoot,
                ProgressStep::CheckingModule,
                ProgressStep::Installing,
                ProgressStep::Starting
            ]
        );
        let start = host.runs.iter().find(|(_, t)| *t == 30_000).unwrap();
        assert_eq!(start.0, start_service_script());
        assert!(host.infos[0].contains("missing=true need=true changed: service.sh"));

        // Content differs at same vc, service up, dynamic update -> restart, STARTED -> no reboot.
        let mut host = FakeInstaller::new(PROP_NEW);
        host.probe = ExecResult::new(
            0,
            "VC=176\nVER=7.1.6\nSVC=1\nHASHER=1\nDIFF= bin/xray\nDIFF= service.sh\n",
            "",
        );
        host.restart_result = ExecResult::new(0, "STARTED\n", "");
        let o = ensure_installed(&mut host);
        assert_eq!(
            o,
            Outcome {
                status: Status::Ok,
                detail: String::new(),
                installed: true,
                reboot_recommended: false
            }
        );
        assert_eq!(host.installs, vec![(MODDIR.to_string(), false)]);
        let restart = host.runs.iter().find(|(_, t)| *t == 60_000).unwrap();
        assert_eq!(restart.0, restart_service_script());
        assert_eq!(host.infos[0], "module installed vc=176 bundled vc=176 hashed=true missing=false need=true changed: bin/xray service.sh");

        // Restart not confirmed (NOT_STARTED / STILL_UP / exit != 0) -> reboot recommended.
        for bad in [
            ExecResult::new(0, "NOT_STARTED\n", ""),
            ExecResult::new(1, "STARTED\n", ""),
            ExecResult::new(0, "", ""),
        ] {
            let mut host = FakeInstaller::new(PROP_NEW);
            host.probe = ExecResult::new(
                0,
                "VC=176\nVER=7.1.6\nSVC=1\nHASHER=1\nDIFF= service.sh\n",
                "",
            );
            host.restart_result = bad;
            let o = ensure_installed(&mut host);
            assert_eq!(o.status, Status::Ok);
            assert!(o.installed);
            assert!(o.reboot_recommended);
        }
    }

    #[test]
    fn ensure_installed_legacy_stages_for_reboot_and_install_failures() {
        // Legacy module (vc 175) with newer bundle: staged in modules_update, reboot, no busybox.
        let mut host = FakeInstaller::new(PROP_NEW);
        host.probe = ExecResult::new(0, "VC=175\nVER=7.1.5\nSVC=1\nHASHER=0\n", "");
        let o = ensure_installed(&mut host);
        assert_eq!(
            o,
            Outcome {
                status: Status::Ok,
                detail: String::new(),
                installed: true,
                reboot_recommended: true
            }
        );
        assert_eq!(host.installs, vec![(UPDATE_DIR.to_string(), true)]);
        assert_eq!(host.busybox, 0);
        assert_eq!(
            host.steps,
            vec![
                ProgressStep::CheckingRoot,
                ProgressStep::CheckingModule,
                ProgressStep::Installing
            ]
        );
        assert!(!host.runs.iter().any(|(_, t)| *t == 30_000 || *t == 60_000));

        // Legacy module that is already current: no install, normal path (busybox, service action).
        let mut host = FakeInstaller::new("id=magic_v2ray\nversion=7.1.5\nversionCode=175\n");
        host.probe = ExecResult::new(0, "VC=175\nVER=7.1.5\nSVC=0\nHASHER=0\n", "");
        let o = ensure_installed(&mut host);
        assert_eq!(
            o,
            Outcome {
                status: Status::Ok,
                detail: String::new(),
                installed: false,
                reboot_recommended: false
            }
        );
        assert!(host.installs.is_empty());
        assert_eq!(host.busybox, 1);
        assert!(host.runs.iter().any(|(_, t)| *t == 30_000));

        // Newer module on device (vc 180 > bundled 176): never downgraded.
        let mut host = FakeInstaller::new(PROP_NEW);
        host.probe = ExecResult::new(
            0,
            "VC=180\nVER=9.0\nSVC=1\nHASHER=1\nDIFF= service.sh\n",
            "",
        );
        let o = ensure_installed(&mut host);
        assert_eq!(o.status, Status::Ok);
        assert!(!o.installed);
        assert!(host.installs.is_empty());
        assert_eq!(host.infos[0], "module installed vc=180 bundled vc=176 hashed=true missing=false need=false changed: service.sh");

        // Live install failure -> FAILED with the returned error text; busybox not called.
        let mut host = FakeInstaller::new(PROP_NEW);
        host.probe = ExecResult::new(0, "VC=170\nVER=1\nSVC=1\nHASHER=0\n", "");
        host.install_result = Some(Err("install failed at: bin/xray".into()));
        let o = ensure_installed(&mut host);
        assert_eq!(
            o,
            Outcome {
                status: Status::Failed,
                detail: "install failed at: bin/xray".into(),
                installed: false,
                reboot_recommended: false
            }
        );
        assert_eq!(host.busybox, 0);

        // Legacy install failure -> FAILED, not OK.
        let mut host = FakeInstaller::new(PROP_NEW);
        host.probe = ExecResult::new(0, "VC=100\nVER=1\nSVC=0\nHASHER=0\n", "");
        host.install_result = Some(Err("cannot stage payload: boom".into()));
        let o = ensure_installed(&mut host);
        assert_eq!(
            o,
            Outcome {
                status: Status::Failed,
                detail: "cannot stage payload: boom".into(),
                installed: false,
                reboot_recommended: false
            }
        );
        assert_eq!(host.installs, vec![(UPDATE_DIR.to_string(), true)]);
        // Outcome JSON helper.
        assert_eq!(
            outcome_json(&o),
            r#"{"status":"FAILED","detail":"cannot stage payload: boom","installed":false,"rebootRecommended":false}"#
        );
    }
}
