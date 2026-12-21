//! Prebuilt Android payload staging for `cargo xtask android`.
//!
//! The native-payload build (`cargo xtask native`) writes the Rust Android
//! binaries into `rust/prebuilt/<abi>/` under both their module executable
//! name and the `lib<name>.so` name used inside APKs:
//!
//! | component | module zip entry (`--module-zip`) | APK native lib entry |
//! |---|---|---|
//! | xray | `bin/<abi>/xray` | `lib/<abi>/libxray.so` |
//! | helper | `bin/<abi>/xhuskydg_helper` | `lib/<abi>/libxhuskydg_helper.so` |
//! | bpf2socks | `bin/<abi>/bpf2socks` | `lib/<abi>/libbpf2socks.so` |
//! | busybox | `bin/<abi>/busybox` | `lib/<abi>/libbusybox.so` |
//!
//! The APK is also a flashable module zip: `module/customize.sh` extracts
//! `lib/<abi>/lib{xray,xhuskydg_helper,bpf2socks,busybox}.so` from an APK
//! (renamed to `.zip`) or `bin/<abi>/*` from a headless module zip, so both
//! layouts are produced from the same prebuilt files.
//!
//! Staging is intentionally graceful: when a prebuilt binary is missing the
//! APK is still assembled and the summary lists exactly what is missing and
//! which `cargo xtask native` command produces it. Files that exist are
//! sanity-checked: non-empty, ELF magic, 64-bit little-endian ELF for the
//! requested ABI, and the `lib<name>.so` copy must be byte-identical to its
//! module-named alias (`xray-rust`, `xhuskydg_helper`, `bpf2socks`) when that
//! alias is present.

use super::toolchain::Abi;
use std::fs;
use std::path::{Path, PathBuf};

/// One payload binary of the Android app/module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadComponent {
    /// Name inside `bin/<abi>/` of a module zip (`customize.sh`).
    pub module_name: &'static str,
    /// Name inside `lib/<abi>/` of the APK (native library directory).
    pub lib_name: &'static str,
    /// Name of the same binary under the module executable name in `prebuilt/<abi>/`.
    pub alias_name: &'static str,
    /// `--only <component>` selector of `cargo xtask native`.
    pub native_only: &'static str,
}

pub const PAYLOAD_COMPONENTS: [PayloadComponent; 4] = [
    PayloadComponent {
        module_name: "xray",
        lib_name: "libxray.so",
        alias_name: "xray-rust",
        native_only: "xray",
    },
    PayloadComponent {
        module_name: "xhuskydg_helper",
        lib_name: "libxhuskydg_helper.so",
        alias_name: "xhuskydg_helper",
        native_only: "helper",
    },
    PayloadComponent {
        module_name: "bpf2socks",
        lib_name: "libbpf2socks.so",
        alias_name: "bpf2socks",
        native_only: "bpf2socks",
    },
    PayloadComponent {
        module_name: "busybox",
        lib_name: "libbusybox.so",
        alias_name: "busybox",
        native_only: "busybox",
    },
];

/// A staged payload binary ready to be added to the APK / module zip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadFile {
    /// APK entry name, e.g. `lib/arm64-v8a/libxray.so`.
    pub apk_entry: String,
    /// Module zip entry name, e.g. `bin/arm64-v8a/xray`.
    pub module_entry: String,
    /// Source file under `rust/prebuilt/<abi>/`.
    pub source: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub component: PayloadComponent,
}

/// A missing payload binary, with the command that builds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingPayload {
    pub component: PayloadComponent,
    /// Clear note for the build summary.
    pub note: String,
}

/// Staged payload for one ABI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbiPayload {
    pub abi: Abi,
    pub files: Vec<PayloadFile>,
    pub missing: Vec<MissingPayload>,
}

impl AbiPayload {
    pub fn is_complete(&self) -> bool {
        self.missing.is_empty()
    }

    pub fn missing_libs(&self) -> Vec<&'static str> {
        self.missing.iter().map(|m| m.component.lib_name).collect()
    }
}

/// Checks that `data` is a 64-bit little-endian ELF for `abi`
/// (`e_machine`: AArch64 = 183, x86-64 = 62).
pub fn validate_elf(data: &[u8], abi: Abi, name: &str) -> Result<(), String> {
    if data.len() < 20 {
        return Err(format!(
            "prebuilt payload {name} is too small to be an ELF binary"
        ));
    }
    if &data[..4] != b"\x7fELF" {
        return Err(format!(
            "prebuilt payload {name} is not an ELF binary (bad magic)"
        ));
    }
    if data[4] != 2 || data[5] != 1 {
        return Err(format!(
            "prebuilt payload {name} is not a 64-bit little-endian ELF (class {}, data {})",
            data[4], data[5]
        ));
    }
    let machine = u16::from_le_bytes([data[18], data[19]]);
    let expected = match abi {
        Abi::Arm64V8a => 183u16,
        Abi::X86_64 => 62u16,
    };
    if machine != expected {
        return Err(format!(
            "prebuilt payload {name} is built for another ABI (ELF machine {machine}, expected {expected} for {})",
            abi.android_name()
        ));
    }
    Ok(())
}

/// Stages the payload of one ABI from `prebuilt_root/<abi>/`.
///
/// Missing files are reported in [`AbiPayload::missing`] (never an error);
/// corrupt files, wrong-ABI ELFs and mismatching `lib<name>.so` / alias pairs
/// are errors. Sources are tried in order: `lib<name>.so`, then the
/// module-named alias; when both exist their SHA-256 digests must match.
pub fn stage_abi(prebuilt_root: &Path, abi: Abi) -> Result<AbiPayload, String> {
    let dir = prebuilt_root.join(abi.android_name());
    let abi_name = abi.android_name();
    let mut out = AbiPayload {
        abi,
        files: Vec::new(),
        missing: Vec::new(),
    };
    for component in PAYLOAD_COMPONENTS {
        let lib_path = dir.join(component.lib_name);
        let alias_path = dir.join(component.alias_name);
        let (source, lib_data, alias_data) = if lib_path.is_file() {
            let lib_data = fs::read(&lib_path)
                .map_err(|e| format!("cannot read prebuilt payload {}: {e}", lib_path.display()))?;
            let alias_data = if alias_path.is_file() {
                Some(fs::read(&alias_path).map_err(|e| {
                    format!("cannot read prebuilt payload {}: {e}", alias_path.display())
                })?)
            } else {
                None
            };
            (lib_path, lib_data, alias_data)
        } else if alias_path.is_file() {
            let alias_data = fs::read(&alias_path).map_err(|e| {
                format!("cannot read prebuilt payload {}: {e}", alias_path.display())
            })?;
            (alias_path, alias_data, None)
        } else {
            out.missing.push(MissingPayload {
                component,
                note: format!(
                    "payload {}/{} missing (run `cargo xtask native --abi {abi_name} --only {}`)",
                    abi_name, component.lib_name, component.native_only
                ),
            });
            continue;
        };
        let sha256 = crate::native::sha256_hex(&lib_data);
        validate_elf(
            &lib_data,
            abi,
            &format!("{abi_name}/{}", component.lib_name),
        )?;
        if let Some(alias) = alias_data {
            validate_elf(&alias, abi, &format!("{abi_name}/{}", component.alias_name))?;
            if alias != lib_data {
                let alias_sha = crate::native::sha256_hex(&alias);
                return Err(format!(
                    "prebuilt payload mismatch for {abi_name}: {} (sha256 {sha256}) differs from {} (sha256 {alias_sha})",
                    component.lib_name, component.alias_name
                ));
            }
        }
        let size = lib_data.len() as u64;
        out.files.push(PayloadFile {
            apk_entry: format!("lib/{abi_name}/{}", component.lib_name),
            module_entry: format!("bin/{abi_name}/{}", component.module_name),
            source,
            size,
            sha256,
            component,
        });
    }
    Ok(out)
}

/// Entry names (APK `lib/<abi>/...` and, with `module_zip`, `bin/<abi>/...`)
/// produced for one ABI payload, in component order.
#[cfg(test)]
pub fn entry_names(payload: &AbiPayload, module_zip: bool) -> Vec<String> {
    let mut names = Vec::new();
    for f in &payload.files {
        names.push(f.apk_entry.clone());
        if module_zip {
            names.push(f.module_entry.clone());
        }
    }
    names
}

/// One-line summary of a staged payload for the build log.
pub fn summary_line(payload: &AbiPayload) -> String {
    let abi = payload.abi.android_name();
    if payload.files.is_empty() {
        let libs: Vec<&str> = payload.missing_libs();
        return format!(
            "payload {abi}: none staged (missing {}; run `cargo xtask native --abi {abi}`)",
            libs.join(", ")
        );
    }
    let included: Vec<String> = payload
        .files
        .iter()
        .map(|f| {
            format!(
                "{} ({:.2} MiB)",
                f.component.lib_name,
                f.size as f64 / (1024.0 * 1024.0)
            )
        })
        .collect();
    if payload.missing.is_empty() {
        format!(
            "payload {abi}: {} ({}/{})",
            included.join(", "),
            payload.files.len(),
            PAYLOAD_COMPONENTS.len()
        )
    } else {
        format!(
            "payload {abi}: {} (missing: {})",
            included.join(", "),
            payload.missing_libs().join(", ")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elf_for(abi: Abi) -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // 64-bit
        b[5] = 1; // little-endian
        let machine: u16 = match abi {
            Abi::Arm64V8a => 183,
            Abi::X86_64 => 62,
        };
        b[18..20].copy_from_slice(&machine.to_le_bytes());
        b
    }

    fn write_payload(dir: &Path, abi: Abi) {
        let abi_dir = dir.join(abi.android_name());
        fs::create_dir_all(&abi_dir).unwrap();
        let elf = elf_for(abi);
        for c in PAYLOAD_COMPONENTS {
            fs::write(abi_dir.join(c.lib_name), &elf).unwrap();
            fs::write(abi_dir.join(c.alias_name), &elf).unwrap();
        }
    }

    #[test]
    fn stages_all_components_for_apk_and_module_zip() {
        let dir = tempfile::tempdir().unwrap();
        write_payload(dir.path(), Abi::Arm64V8a);
        let p = stage_abi(dir.path(), Abi::Arm64V8a).unwrap();
        assert!(p.is_complete());
        assert_eq!(p.files.len(), 4);
        let apk: Vec<&str> = p.files.iter().map(|f| f.apk_entry.as_str()).collect();
        assert_eq!(
            apk,
            vec![
                "lib/arm64-v8a/libxray.so",
                "lib/arm64-v8a/libxhuskydg_helper.so",
                "lib/arm64-v8a/libbpf2socks.so",
                "lib/arm64-v8a/libbusybox.so",
            ]
        );
        let module: Vec<&str> = p.files.iter().map(|f| f.module_entry.as_str()).collect();
        assert_eq!(
            module,
            vec![
                "bin/arm64-v8a/xray",
                "bin/arm64-v8a/xhuskydg_helper",
                "bin/arm64-v8a/bpf2socks",
                "bin/arm64-v8a/busybox",
            ]
        );
        assert_eq!(
            entry_names(&p, false),
            vec![
                "lib/arm64-v8a/libxray.so",
                "lib/arm64-v8a/libxhuskydg_helper.so",
                "lib/arm64-v8a/libbpf2socks.so",
                "lib/arm64-v8a/libbusybox.so",
            ]
        );
        assert_eq!(entry_names(&p, true).len(), 8);
        assert!(p.files.iter().all(|f| f.size == 64 && f.sha256.len() == 64));
        assert!(summary_line(&p).contains("4/4"));
    }

    #[test]
    fn missing_files_are_skipped_with_clear_notes() {
        let dir = tempfile::tempdir().unwrap();
        let p = stage_abi(dir.path(), Abi::X86_64).unwrap();
        assert!(p.files.is_empty());
        assert_eq!(p.missing.len(), 4);
        assert_eq!(
            p.missing_libs(),
            vec![
                "libxray.so",
                "libxhuskydg_helper.so",
                "libbpf2socks.so",
                "libbusybox.so"
            ]
        );
        assert!(p
            .missing
            .iter()
            .all(|m| m.note.contains("cargo xtask native --abi x86_64")));
        let line = summary_line(&p);
        assert!(line.contains("payload x86_64: none staged"));
        assert!(line.contains("libxray.so"));

        // partial: only the helper present
        let abi_dir = dir.path().join("x86_64");
        fs::create_dir_all(&abi_dir).unwrap();
        fs::write(abi_dir.join("libxhuskydg_helper.so"), elf_for(Abi::X86_64)).unwrap();
        let p = stage_abi(dir.path(), Abi::X86_64).unwrap();
        assert_eq!(p.files.len(), 1);
        assert_eq!(p.missing.len(), 3);
        let line = summary_line(&p);
        assert!(line.contains("libxhuskydg_helper.so"));
        assert!(line.contains("missing: libxray.so, libbpf2socks.so, libbusybox.so"));
    }

    #[test]
    fn falls_back_to_module_named_alias_when_lib_name_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        write_payload(dir.path(), Abi::Arm64V8a);
        let abi_dir = dir.path().join("arm64-v8a");
        fs::remove_file(abi_dir.join("libxray.so")).unwrap();
        fs::remove_file(abi_dir.join("libbpf2socks.so")).unwrap();
        let p = stage_abi(dir.path(), Abi::Arm64V8a).unwrap();
        assert_eq!(p.files.len(), 4);
        assert_eq!(p.files[0].source, abi_dir.join("xray-rust"));
        assert_eq!(p.files[2].source, abi_dir.join("bpf2socks"));
        assert_eq!(p.files[1].source, abi_dir.join("libxhuskydg_helper.so"));
        assert_eq!(p.files[3].source, abi_dir.join("libbusybox.so"));
        assert!(p.is_complete());
    }

    #[test]
    fn rejects_corrupt_wrong_abi_and_mismatched_copies() {
        let dir = tempfile::tempdir().unwrap();
        let abi_dir = dir.path().join("arm64-v8a");
        fs::create_dir_all(&abi_dir).unwrap();
        // not an ELF (long enough for the magic check)
        fs::write(abi_dir.join("libxray.so"), b"not an elf at all, just text").unwrap();
        let err = stage_abi(dir.path(), Abi::Arm64V8a).unwrap_err();
        assert!(err.contains("not an ELF binary"), "{err}");
        // ELF for the wrong ABI
        fs::write(abi_dir.join("libxray.so"), elf_for(Abi::X86_64)).unwrap();
        let err = stage_abi(dir.path(), Abi::Arm64V8a).unwrap_err();
        assert!(err.contains("built for another ABI"), "{err}");
        // lib and alias copies disagree (same length, different bytes)
        let mut elf = elf_for(Abi::Arm64V8a);
        fs::write(abi_dir.join("libxray.so"), &elf).unwrap();
        elf[32] = 1;
        fs::write(abi_dir.join("xray-rust"), &elf).unwrap();
        let err = stage_abi(dir.path(), Abi::Arm64V8a).unwrap_err();
        assert!(
            err.contains("prebuilt payload mismatch for arm64-v8a"),
            "{err}"
        );
        assert!(
            err.contains("libxray.so") && err.contains("xray-rust"),
            "{err}"
        );
        // 32-bit ELF rejected
        let mut elf32 = elf_for(Abi::Arm64V8a);
        elf32[4] = 1;
        fs::remove_file(abi_dir.join("xray-rust")).unwrap();
        fs::write(abi_dir.join("libxray.so"), &elf32).unwrap();
        let err = stage_abi(dir.path(), Abi::Arm64V8a).unwrap_err();
        assert!(err.contains("not a 64-bit little-endian ELF"), "{err}");
    }

    #[test]
    fn validate_elf_accepts_minimal_headers_for_both_abis() {
        assert!(validate_elf(&elf_for(Abi::Arm64V8a), Abi::Arm64V8a, "a").is_ok());
        assert!(validate_elf(&elf_for(Abi::X86_64), Abi::X86_64, "b").is_ok());
        assert!(validate_elf(&elf_for(Abi::X86_64), Abi::Arm64V8a, "c").is_err());
        assert!(validate_elf(b"\x7fELF", Abi::Arm64V8a, "d").is_err());
    }
}
