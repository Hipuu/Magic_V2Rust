//! Android build-tool command construction and APK zip assembly for
//! `xtask android`. Every external tool invocation is built as an
//! [`Invocation`] first so argument lists can be unit-tested without the SDK.

use std::fs::{self, File};
#[cfg(test)]
use std::io;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A fully constructed external tool invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invocation {
    pub program: PathBuf,
    pub args: Vec<String>,
}

impl Invocation {
    pub fn new(program: impl Into<PathBuf>, args: Vec<String>) -> Self {
        Self {
            program: program.into(),
            args,
        }
    }

    /// Builds a `std::process::Command` (std handles `.bat`/`.cmd` wrappers
    /// on Windows).
    pub fn command(&self) -> Command {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args);
        cmd
    }

    /// Shell-like rendering for logs and error messages.
    pub fn display(&self) -> String {
        let mut out = String::new();
        if self.program.to_string_lossy().contains(' ') {
            out.push('"');
            out.push_str(&self.program.to_string_lossy());
            out.push('"');
        } else {
            out.push_str(&self.program.to_string_lossy());
        }
        for arg in &self.args {
            out.push(' ');
            if arg.is_empty() || arg.contains(' ') || arg.contains('"') {
                out.push('"');
                out.push_str(&arg.replace('"', "\\\""));
                out.push('"');
            } else {
                out.push_str(arg);
            }
        }
        out
    }
}

fn s(path: &Path) -> String {
    path.display().to_string()
}

/// `aidl -I<aidl_root> -o<out_dir> <aidl_file>` (generates Java sources).
pub fn aidl_invocation(
    aidl: &Path,
    aidl_root: &Path,
    out_dir: &Path,
    aidl_file: &Path,
) -> Invocation {
    Invocation::new(
        aidl,
        vec![
            format!("-I{}", s(aidl_root)),
            format!("-o{}", s(out_dir)),
            s(aidl_file),
        ],
    )
}

/// `javac -source 17 -target 17 ... -classpath android.jar -d classes sources...`
pub fn javac_invocation(
    javac: &Path,
    android_jar: &Path,
    classes_dir: &Path,
    sources: &[PathBuf],
) -> Invocation {
    let mut args = vec![
        "-encoding".to_string(),
        "UTF-8".to_string(),
        "-source".to_string(),
        "17".to_string(),
        "-target".to_string(),
        "17".to_string(),
        "-Xlint:-options".to_string(),
        "-classpath".to_string(),
        s(android_jar),
        "-d".to_string(),
        s(classes_dir),
    ];
    args.extend(sources.iter().map(|p| s(p)));
    Invocation::new(javac, args)
}

/// `d8 --release|--debug --min-api <api> --lib <android.jar> --output <dex_dir> <classes...>`
pub fn d8_invocation(
    d8: &Path,
    android_jar: &Path,
    min_api: u32,
    dex_dir: &Path,
    class_files: &[PathBuf],
    release: bool,
) -> Invocation {
    let mut args = vec![
        if release { "--release" } else { "--debug" }.to_string(),
        "--min-api".to_string(),
        min_api.to_string(),
        "--lib".to_string(),
        s(android_jar),
        "--output".to_string(),
        s(dex_dir),
    ];
    args.extend(class_files.iter().map(|p| s(p)));
    Invocation::new(d8, args)
}

/// Rewrites a `d8.bat`/`d8.cmd` invocation into a direct `java -cp lib/d8.jar
/// com.android.tools.r8.D8 ...` command. Windows batch wrappers run through
/// cmd.exe, whose 8191-character command line is exceeded once the shim has
/// ~80 class files; starting java.exe directly has a much larger limit.
/// Returns `None` for non-batch tools or when the jar/java are absent.
pub fn d8_java_invocation(java: &Path, d8: &Invocation) -> Option<Invocation> {
    let ext = d8
        .program
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    if !matches!(ext.as_deref(), Some("bat") | Some("cmd")) {
        return None;
    }
    let jar = d8.program.parent()?.join("lib").join("d8.jar");
    if !jar.is_file() || !java.is_file() {
        return None;
    }
    let mut args = vec![
        "-Xmx1024M".to_string(),
        "-Xss1m".to_string(),
        "-cp".to_string(),
        s(&jar),
        "com.android.tools.r8.D8".to_string(),
    ];
    args.extend(d8.args.iter().cloned());
    Some(Invocation::new(java, args))
}

/// `aapt2 compile --dir <res_dir> -o <out_zip>`
pub fn aapt2_compile_invocation(aapt2: &Path, res_dir: &Path, out_zip: &Path) -> Invocation {
    Invocation::new(
        aapt2,
        vec![
            "compile".to_string(),
            "--dir".to_string(),
            s(res_dir),
            "-o".to_string(),
            s(out_zip),
        ],
    )
}

/// `aapt2 link -o <out_apk> -I <android.jar> --manifest ... -A <assets> ...`
#[allow(clippy::too_many_arguments)]
pub fn aapt2_link_invocation(
    aapt2: &Path,
    android_jar: &Path,
    manifest: &Path,
    compiled_res: &Path,
    assets_dir: &Path,
    out_apk: &Path,
    version_name: &str,
    version_code: u32,
    min_sdk: u32,
    target_sdk: u32,
) -> Invocation {
    Invocation::new(
        aapt2,
        vec![
            "link".to_string(),
            "-o".to_string(),
            s(out_apk),
            "-I".to_string(),
            s(android_jar),
            "--manifest".to_string(),
            s(manifest),
            "--min-sdk-version".to_string(),
            min_sdk.to_string(),
            "--target-sdk-version".to_string(),
            target_sdk.to_string(),
            "--version-code".to_string(),
            version_code.to_string(),
            "--version-name".to_string(),
            version_name.to_string(),
            "-A".to_string(),
            s(assets_dir),
            s(compiled_res),
        ],
    )
}

/// `zipalign -f -p 4 <in> <out>`
pub fn zipalign_invocation(zipalign: &Path, in_apk: &Path, out_apk: &Path) -> Invocation {
    Invocation::new(
        zipalign,
        vec![
            "-f".to_string(),
            "-p".to_string(),
            "4".to_string(),
            s(in_apk),
            s(out_apk),
        ],
    )
}

/// Debug keystore parameters (`keytool -genkeypair`).
pub const DEBUG_KEYSTORE_PASSWORD: &str = "android";
pub const DEBUG_KEY_ALIAS: &str = "androiddebugkey";

/// `keytool -genkeypair ... -keystore <keystore>` for the debug key.
pub fn keytool_invocation(keytool: &Path, keystore: &Path) -> Invocation {
    Invocation::new(
        keytool,
        vec![
            "-genkeypair".to_string(),
            "-keystore".to_string(),
            s(keystore),
            "-storetype".to_string(),
            "PKCS12".to_string(),
            "-storepass".to_string(),
            DEBUG_KEYSTORE_PASSWORD.to_string(),
            "-alias".to_string(),
            DEBUG_KEY_ALIAS.to_string(),
            "-keypass".to_string(),
            DEBUG_KEYSTORE_PASSWORD.to_string(),
            "-keyalg".to_string(),
            "RSA".to_string(),
            "-keysize".to_string(),
            "2048".to_string(),
            "-validity".to_string(),
            "10000".to_string(),
            "-dname".to_string(),
            "CN=Android Debug,O=Android,C=US".to_string(),
        ],
    )
}

/// `apksigner sign --ks <keystore> --ks-pass pass:android ... --out <out> <in>`
pub fn apksigner_sign_invocation(
    apksigner: &Path,
    keystore: &Path,
    in_apk: &Path,
    out_apk: &Path,
) -> Invocation {
    Invocation::new(
        apksigner,
        vec![
            "sign".to_string(),
            "--ks".to_string(),
            s(keystore),
            "--ks-type".to_string(),
            "PKCS12".to_string(),
            "--ks-pass".to_string(),
            format!("pass:{DEBUG_KEYSTORE_PASSWORD}"),
            "--ks-key-alias".to_string(),
            DEBUG_KEY_ALIAS.to_string(),
            "--key-pass".to_string(),
            format!("pass:{DEBUG_KEYSTORE_PASSWORD}"),
            "--out".to_string(),
            s(out_apk),
            s(in_apk),
        ],
    )
}

/// `apksigner verify --verbose --print-certs <apk>`
pub fn apksigner_verify_invocation(apksigner: &Path, apk: &Path) -> Invocation {
    Invocation::new(
        apksigner,
        vec![
            "verify".to_string(),
            "--verbose".to_string(),
            "--print-certs".to_string(),
            s(apk),
        ],
    )
}

/// `aapt2 dump badging <apk>`
pub fn aapt2_badging_invocation(aapt2: &Path, apk: &Path) -> Invocation {
    Invocation::new(
        aapt2,
        vec!["dump".to_string(), "badging".to_string(), s(apk)],
    )
}

/// Compression choice for files added while assembling the APK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryCompression {
    Stored,
    Deflated,
}

/// A file to add to the resource APK while assembling the final APK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddedFile {
    /// Path inside the APK (forward slashes), e.g. `lib/arm64-v8a/libmv2r_android.so`.
    pub name: String,
    pub source: PathBuf,
    pub compression: EntryCompression,
}

/// Recursively collects `.class` files below `dir`, sorted for deterministic
/// `d8` command lines.
pub fn collect_class_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    collect_class_files_into(dir, &mut out)?;
    out.sort();
    Ok(out)
}

fn collect_class_files_into(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_class_files_into(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("class") {
            out.push(path);
        }
    }
    Ok(())
}

/// Recursively copies `src` into `dst`, creating directories as needed.
pub fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    if !src.is_dir() {
        return Err(format!("{} is not a directory", src.display()));
    }
    fs::create_dir_all(dst).map_err(|e| format!("cannot create {}: {e}", dst.display()))?;
    let entries = fs::read_dir(src).map_err(|e| format!("cannot read {}: {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read {}: {e}", src.display()))?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if from.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else {
            fs::copy(&from, &to)
                .map_err(|e| format!("cannot copy {} -> {}: {e}", from.display(), to.display()))?;
        }
    }
    Ok(())
}

/// Assembles the final unsigned APK: copies every entry of the aapt2 resource
/// APK (preserving STORED vs DEFLATED so `resources.arsc` stays uncompressed)
/// and adds `additions`. Duplicate entry names are rejected.
pub fn assemble_apk(
    base_apk: &Path,
    out_apk: &Path,
    additions: &[AddedFile],
) -> Result<Vec<String>, String> {
    let base_file =
        File::open(base_apk).map_err(|e| format!("cannot open {}: {e}", base_apk.display()))?;
    let mut archive = zip::ZipArchive::new(base_file)
        .map_err(|e| format!("cannot read resource APK {}: {e}", base_apk.display()))?;
    if let Some(parent) = out_apk.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let out_file =
        File::create(out_apk).map_err(|e| format!("cannot create {}: {e}", out_apk.display()))?;
    let mut writer = zip::ZipWriter::new(out_file);
    let mut names: Vec<String> = Vec::new();

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("cannot read APK entry #{i}: {e}"))?;
        // aapt2 on Windows can emit asset entries with `\` separators
        // (`assets/webroot\index.html`); the Android AssetManager needs `/`.
        let name = entry.name().replace('\\', "/");
        let method = match entry.compression() {
            zip::CompressionMethod::Stored => EntryCompression::Stored,
            _ => EntryCompression::Deflated,
        };
        let mut data = Vec::with_capacity(usize::try_from(entry.size()).unwrap_or(0));
        entry
            .read_to_end(&mut data)
            .map_err(|e| format!("cannot read APK entry {name}: {e}"))?;
        write_entry(&mut writer, &name, &data, method)?;
        names.push(name);
    }

    for added in additions {
        if names.iter().any(|n| n == &added.name) {
            return Err(format!("duplicate APK entry `{}`", added.name));
        }
        let data = fs::read(&added.source)
            .map_err(|e| format!("cannot read {}: {e}", added.source.display()))?;
        write_entry(&mut writer, &added.name, &data, added.compression)?;
        names.push(added.name.clone());
    }

    let mut out_file = writer
        .finish()
        .map_err(|e| format!("cannot finalize {}: {e}", out_apk.display()))?;
    out_file
        .flush()
        .map_err(|e| format!("cannot flush {}: {e}", out_apk.display()))?;
    Ok(names)
}

fn write_entry<W: Write + Seek>(
    writer: &mut zip::ZipWriter<W>,
    name: &str,
    data: &[u8],
    compression: EntryCompression,
) -> Result<(), String> {
    let method = match compression {
        EntryCompression::Stored => zip::CompressionMethod::Stored,
        EntryCompression::Deflated => zip::CompressionMethod::Deflated,
    };
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(method)
        .unix_permissions(0o644);
    writer
        .start_file(name, options)
        .map_err(|e| format!("cannot add APK entry {name}: {e}"))?;
    writer
        .write_all(data)
        .map_err(|e| format!("cannot write APK entry {name}: {e}"))?;
    Ok(())
}

/// Reads an APK back for verification / tests: `(entry name, compressed
/// method, bytes)`.
#[cfg(test)]
pub fn read_apk_entries(path: &Path) -> Result<Vec<(String, EntryCompression, Vec<u8>)>, String> {
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut archive =
        zip::ZipArchive::new(file).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut out = Vec::new();
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| e.to_string())?;
        let name = entry.name().to_string();
        let method = match entry.compression() {
            zip::CompressionMethod::Stored => EntryCompression::Stored,
            _ => EntryCompression::Deflated,
        };
        let mut data = Vec::new();
        io::copy(&mut entry, &mut data).map_err(|e| e.to_string())?;
        out.push((name, method, data));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn win_or_unix(p: &str) -> PathBuf {
        PathBuf::from(p)
    }

    #[test]
    fn javac_command_has_android_jar_and_sources() {
        let inv = javac_invocation(
            &win_or_unix("/sdk/jdk/bin/javac"),
            &win_or_unix("/sdk/platforms/android-37.0/android.jar"),
            &win_or_unix("/stage/classes"),
            &[
                win_or_unix("/stage/gen/com/huskydg/magicv2ray/MainActivity.java"),
                win_or_unix("/stage/gen/com/huskydg/magicv2ray/NativeBridge.java"),
            ],
        );
        assert_eq!(inv.program, win_or_unix("/sdk/jdk/bin/javac"));
        let args = &inv.args;
        assert!(args.windows(2).any(|w| w == ["-source", "17"]));
        assert!(args.windows(2).any(|w| w == ["-target", "17"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["-classpath", "/sdk/platforms/android-37.0/android.jar"]));
        assert!(args.windows(2).any(|w| w == ["-d", "/stage/classes"]));
        assert!(args.iter().any(|a| a.ends_with("MainActivity.java")));
        assert!(args.iter().any(|a| a.ends_with("NativeBridge.java")));
        assert!(inv
            .display()
            .contains("-classpath /sdk/platforms/android-37.0/android.jar"));
    }

    #[test]
    fn aidl_command_shape() {
        let inv = aidl_invocation(
            &win_or_unix("/sdk/build-tools/37.0.0/aidl"),
            &win_or_unix("/repo/app/src/main/aidl"),
            &win_or_unix("/stage/aidl-gen"),
            &win_or_unix("/repo/app/src/main/aidl/com/huskydg/magicv2ray/IHotspotService.aidl"),
        );
        assert_eq!(
            inv.args,
            vec![
                "-I/repo/app/src/main/aidl",
                "-o/stage/aidl-gen",
                "/repo/app/src/main/aidl/com/huskydg/magicv2ray/IHotspotService.aidl"
            ]
        );
    }

    #[test]
    fn d8_command_shape() {
        let classes = vec![
            win_or_unix("/stage/classes/com/huskydg/magicv2ray/MainActivity.class"),
            win_or_unix("/stage/classes/com/huskydg/magicv2ray/NativeBridge.class"),
        ];
        let inv = d8_invocation(
            &win_or_unix("/sdk/build-tools/37.0.0/d8.bat"),
            &win_or_unix("/sdk/platforms/android-37.0/android.jar"),
            26,
            &win_or_unix("/stage/dex"),
            &classes,
            true,
        );
        assert_eq!(inv.args[0], "--release");
        assert!(inv.args.windows(2).any(|w| w == ["--min-api", "26"]));
        assert!(inv
            .args
            .windows(2)
            .any(|w| w == ["--lib", "/sdk/platforms/android-37.0/android.jar"]));
        assert!(inv.args.windows(2).any(|w| w == ["--output", "/stage/dex"]));
        assert!(inv.args.iter().any(|a| a.ends_with("MainActivity.class")));

        let debug = d8_invocation(
            &win_or_unix("d8"),
            &win_or_unix("android.jar"),
            26,
            &win_or_unix("dex"),
            &classes[..1],
            false,
        );
        assert_eq!(debug.args[0], "--debug");

        // A batch wrapper is rewritten to a direct JVM invocation when the
        // jar and java.exe exist; non-batch tools stay untouched.
        let tmp = tempfile::tempdir().unwrap();
        let bt = tmp.path().join("build-tools");
        fs::create_dir_all(bt.join("lib")).unwrap();
        fs::write(bt.join("lib").join("d8.jar"), b"jar").unwrap();
        let java = tmp.path().join("java.exe");
        fs::write(&java, b"exe").unwrap();
        let bat = d8_invocation(
            &bt.join("d8.bat"),
            &win_or_unix("/sdk/platforms/android-37.0/android.jar"),
            26,
            &win_or_unix("/stage/dex"),
            &classes,
            true,
        );
        let jvm = d8_java_invocation(&java, &bat).expect("batch wrapper rewritten");
        assert_eq!(jvm.program, java);
        assert_eq!(jvm.args[0], "-Xmx1024M");
        assert_eq!(jvm.args[2], "-cp");
        assert_eq!(jvm.args[3], s(&bt.join("lib").join("d8.jar")));
        assert_eq!(jvm.args[4], "com.android.tools.r8.D8");
        assert_eq!(&jvm.args[5..], &bat.args[..]);
        assert!(d8_java_invocation(&java, &debug).is_none());
    }

    #[test]
    fn aapt2_link_command_shape() {
        let compile = aapt2_compile_invocation(
            &win_or_unix("/sdk/aapt2"),
            &win_or_unix("/repo/app/src/main/res"),
            &win_or_unix("/stage/res.zip"),
        );
        assert_eq!(
            compile.args,
            vec![
                "compile",
                "--dir",
                "/repo/app/src/main/res",
                "-o",
                "/stage/res.zip"
            ]
        );

        let link = aapt2_link_invocation(
            &win_or_unix("/sdk/aapt2"),
            &win_or_unix("/sdk/platforms/android-37.0/android.jar"),
            &win_or_unix("/stage/AndroidManifest.xml"),
            &win_or_unix("/stage/res.zip"),
            &win_or_unix("/stage/assets"),
            &win_or_unix("/stage/base.apk"),
            "v7.1.6",
            251,
            26,
            37,
        );
        let args = &link.args;
        assert_eq!(args[0], "link");
        assert!(args.windows(2).any(|w| w == ["-o", "/stage/base.apk"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["-I", "/sdk/platforms/android-37.0/android.jar"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["--manifest", "/stage/AndroidManifest.xml"]));
        assert!(args.windows(2).any(|w| w == ["--min-sdk-version", "26"]));
        assert!(args.windows(2).any(|w| w == ["--target-sdk-version", "37"]));
        assert!(args.windows(2).any(|w| w == ["--version-code", "251"]));
        assert!(args.windows(2).any(|w| w == ["--version-name", "v7.1.6"]));
        assert!(args.windows(2).any(|w| w == ["-A", "/stage/assets"]));
        assert_eq!(args.last().unwrap(), "/stage/res.zip");
    }

    #[test]
    fn align_and_sign_commands_shape() {
        let align = zipalign_invocation(
            &win_or_unix("/sdk/zipalign"),
            &win_or_unix("/stage/unaligned.apk"),
            &win_or_unix("/stage/aligned.apk"),
        );
        assert_eq!(
            align.args,
            vec![
                "-f",
                "-p",
                "4",
                "/stage/unaligned.apk",
                "/stage/aligned.apk"
            ]
        );

        let keytool = keytool_invocation(
            &win_or_unix("/jdk/keytool"),
            &win_or_unix("/repo/rust/android/keystore/debug.keystore"),
        );
        assert_eq!(keytool.args[0], "-genkeypair");
        assert!(keytool
            .args
            .windows(2)
            .any(|w| w == ["-keystore", "/repo/rust/android/keystore/debug.keystore"]));
        assert!(keytool
            .args
            .windows(2)
            .any(|w| w == ["-alias", "androiddebugkey"]));
        assert!(keytool
            .args
            .windows(2)
            .any(|w| w == ["-storepass", "android"]));
        assert!(keytool
            .args
            .windows(2)
            .any(|w| w == ["-storetype", "PKCS12"]));

        let sign = apksigner_sign_invocation(
            &win_or_unix("/sdk/apksigner.bat"),
            &win_or_unix("/repo/rust/android/keystore/debug.keystore"),
            &win_or_unix("/stage/aligned.apk"),
            &win_or_unix("/dist/magic_v2rust-arm64-v8a.apk"),
        );
        assert_eq!(sign.args[0], "sign");
        assert!(sign
            .args
            .windows(2)
            .any(|w| w == ["--ks", "/repo/rust/android/keystore/debug.keystore"]));
        assert!(sign
            .args
            .windows(2)
            .any(|w| w == ["--ks-key-alias", "androiddebugkey"]));
        assert!(sign
            .args
            .windows(2)
            .any(|w| w == ["--ks-pass", "pass:android"]));
        assert!(sign
            .args
            .windows(2)
            .any(|w| w == ["--out", "/dist/magic_v2rust-arm64-v8a.apk"]));
        assert_eq!(sign.args.last().unwrap(), "/stage/aligned.apk");

        let verify = apksigner_verify_invocation(
            &win_or_unix("/sdk/apksigner.bat"),
            &win_or_unix("/dist/magic_v2rust-arm64-v8a.apk"),
        );
        assert_eq!(verify.args[0], "verify");
        assert_eq!(
            verify.args.last().unwrap(),
            "/dist/magic_v2rust-arm64-v8a.apk"
        );

        let badging = aapt2_badging_invocation(
            &win_or_unix("/sdk/aapt2"),
            &win_or_unix("/dist/magic_v2rust-arm64-v8a.apk"),
        );
        assert_eq!(
            badging.args,
            vec!["dump", "badging", "/dist/magic_v2rust-arm64-v8a.apk"]
        );
    }

    #[test]
    fn assemble_apk_preserves_entries_and_adds_files() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base.apk");
        {
            let file = File::create(&base).unwrap();
            let mut writer = zip::ZipWriter::new(file);
            let stored = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            let deflated = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            writer.start_file("AndroidManifest.xml", deflated).unwrap();
            writer.write_all(b"<manifest/>").unwrap();
            writer.start_file("resources.arsc", stored).unwrap();
            writer.write_all(b"ARSCDATA").unwrap();
            writer.start_file("res/raw/keep.txt", deflated).unwrap();
            writer.write_all(b"keep me").unwrap();
            // Windows aapt2 emits asset paths with backslashes.
            writer
                .start_file("assets/webroot\\index.html", deflated)
                .unwrap();
            writer.write_all(b"<html>").unwrap();
            writer.finish().unwrap();
        }
        let dex = dir.path().join("classes.dex");
        fs::write(&dex, b"dex\n035\0").unwrap();
        let so = dir.path().join("libmv2r_android.so");
        fs::write(&so, b"\x7fELF-fake").unwrap();
        let out = dir.path().join("out.apk");
        let additions = vec![
            AddedFile {
                name: "classes.dex".to_string(),
                source: dex,
                compression: EntryCompression::Deflated,
            },
            AddedFile {
                name: "lib/arm64-v8a/libmv2r_android.so".to_string(),
                source: so,
                compression: EntryCompression::Deflated,
            },
        ];
        let names = assemble_apk(&base, &out, &additions).unwrap();
        assert_eq!(names.len(), 6);
        assert!(names.iter().all(|n| !n.contains('\\')), "{names:?}");
        let entries = read_apk_entries(&out).unwrap();
        let find = |name: &str| entries.iter().find(|(n, _, _)| n == name).unwrap();
        assert_eq!(find("assets/webroot/index.html").2, b"<html>");
        assert_eq!(find("resources.arsc").1, EntryCompression::Stored);
        assert_eq!(find("resources.arsc").2, b"ARSCDATA");
        assert_eq!(find("AndroidManifest.xml").2, b"<manifest/>");
        assert_eq!(find("res/raw/keep.txt").2, b"keep me");
        assert_eq!(find("classes.dex").2, b"dex\n035\0");
        assert_eq!(find("lib/arm64-v8a/libmv2r_android.so").2, b"\x7fELF-fake");

        // Duplicate entry names are rejected.
        let dup = vec![AddedFile {
            name: "resources.arsc".to_string(),
            source: dir.path().join("classes.dex"),
            compression: EntryCompression::Stored,
        }];
        let err = assemble_apk(&base, &dir.path().join("dup.apk"), &dup).unwrap_err();
        assert!(
            err.contains("duplicate APK entry `resources.arsc`"),
            "{err}"
        );
    }

    #[test]
    fn collect_class_files_recurses_and_sorts() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("com/huskydg/magicv2ray");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(pkg.join("B.class"), b"b").unwrap();
        fs::write(pkg.join("A.class"), b"a").unwrap();
        fs::write(pkg.join("notes.txt"), b"ignored").unwrap();
        let files = collect_class_files(dir.path()).unwrap();
        let names: Vec<String> = files
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["A.class", "B.class"]);
    }

    #[test]
    fn copy_dir_recursive_copies_tree() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        fs::create_dir_all(src.join("flag/flags_w40")).unwrap();
        fs::write(src.join("index.html"), b"<html>").unwrap();
        fs::write(src.join("flag/flags_w40/vn.svg"), b"<svg/>").unwrap();
        let dst = dir.path().join("assets/webroot");
        copy_dir_recursive(&src, &dst).unwrap();
        assert_eq!(fs::read(dst.join("index.html")).unwrap(), b"<html>");
        assert_eq!(
            fs::read(dst.join("flag/flags_w40/vn.svg")).unwrap(),
            b"<svg/>"
        );
        assert!(copy_dir_recursive(&dir.path().join("missing"), &dst).is_err());
    }
}
