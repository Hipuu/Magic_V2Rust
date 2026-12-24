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
        let mut redact_next = false;
        for arg in &self.args {
            out.push(' ');
            if redact_next {
                out.push_str("\"***\"");
                redact_next = false;
                continue;
            }
            if arg.is_empty() || arg.contains(' ') || arg.contains('"') {
                out.push('"');
                out.push_str(&arg.replace('"', "\\\""));
                out.push('"');
            } else {
                out.push_str(arg);
            }
            if matches!(
                arg.as_str(),
                "--ks-pass" | "--key-pass" | "-storepass" | "-keypass"
            ) {
                redact_next = true;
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

/// Signing parameters for `apksigner sign`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningConfig {
    pub keystore: PathBuf,
    pub store_type: String,
    pub store_password: String,
    pub key_alias: String,
    pub key_password: String,
    /// True when this is the generated debug key rather than a release key.
    pub debug: bool,
}

impl SigningConfig {
    /// Debug key defaults (`alias androiddebugkey`, password `android`).
    pub fn debug(keystore: &Path) -> Self {
        Self {
            keystore: keystore.to_path_buf(),
            store_type: "PKCS12".to_string(),
            store_password: DEBUG_KEYSTORE_PASSWORD.to_string(),
            key_alias: DEBUG_KEY_ALIAS.to_string(),
            key_password: DEBUG_KEYSTORE_PASSWORD.to_string(),
            debug: true,
        }
    }
}

/// Release signing environment variables shared with upstream's `build.sh` /
/// Gradle signing config (`MV2R_KEYSTORE.env`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SigningEnv {
    pub keystore: Option<String>,
    pub keystore_base64: Option<String>,
    pub store_password: Option<String>,
    pub key_alias: Option<String>,
    pub key_password: Option<String>,
}

impl SigningEnv {
    /// Applies the `MV_*` entries of a `MV2R_KEYSTORE.env` file when the
    /// corresponding variable is not already set in the environment (env wins
    /// over the file, matching upstream `build.sh`). Only the four documented
    /// keys are read; the file is parsed, never sourced.
    pub fn apply_file_text(&mut self, text: &str) {
        for (key, val) in parse_keystore_env_file(text) {
            let slot = match key.as_str() {
                "MV_KEYSTORE_BASE64" => &mut self.keystore_base64,
                "MV_KEYSTORE_PASSWORD" => &mut self.store_password,
                "MV_KEY_ALIAS" => &mut self.key_alias,
                "MV_KEY_PASSWORD" => &mut self.key_password,
                _ => continue,
            };
            if slot.as_deref().is_none_or(str::is_empty) {
                *slot = Some(val);
            }
        }
    }

    /// True when any release-signing variable is configured.
    pub fn is_configured(&self) -> bool {
        self.keystore.as_deref().is_some_and(|v| !v.is_empty())
            || self
                .keystore_base64
                .as_deref()
                .is_some_and(|v| !v.is_empty())
    }
}

/// Parses a `MV2R_KEYSTORE.env` file into the four supported signing keys.
/// Blank lines, `#` comments, a leading `export ` and matching surrounding
/// quotes are accepted, mirroring upstream `build.sh`'s `load_keystore_env`.
pub fn parse_keystore_env_file(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() || line.starts_with('#') || !line.contains('=') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let mut val = val.to_string();
        if val.len() >= 2
            && ((val.starts_with('"') && val.ends_with('"'))
                || (val.starts_with('\'') && val.ends_with('\'')))
        {
            val = val[1..val.len() - 1].to_string();
        }
        if !val.is_empty()
            && matches!(
                key,
                "MV_KEYSTORE_BASE64" | "MV_KEYSTORE_PASSWORD" | "MV_KEY_ALIAS" | "MV_KEY_PASSWORD"
            )
        {
            out.push((key.to_string(), val));
        }
    }
    out
}

/// Resolves the release [`SigningConfig`] from the signing environment,
/// decoding `MV_KEYSTORE_BASE64` into `stage` when no keystore path is given.
/// Returns `Ok(None)` when no release signing variables are configured.
pub fn resolve_release_signing(
    mut signing: SigningEnv,
    env_file: Option<&Path>,
    stage: &Path,
    repo_root: &Path,
) -> Result<Option<SigningConfig>, String> {
    if let Some(path) = env_file {
        if path.is_file() {
            let text = fs::read_to_string(path)
                .map_err(|e| format!("cannot read signing config {}: {e}", path.display()))?;
            signing.apply_file_text(&text);
        }
    }
    if !signing.is_configured() {
        return Ok(None);
    }
    let non_empty = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
    let store_password = non_empty(signing.store_password)
        .ok_or_else(|| "MV_KEYSTORE is set but MV_KEYSTORE_PASSWORD is missing".to_string())?;
    let key_alias = non_empty(signing.key_alias)
        .ok_or_else(|| "MV_KEYSTORE is set but MV_KEY_ALIAS is missing".to_string())?;
    let key_password = non_empty(signing.key_password).unwrap_or_else(|| store_password.clone());
    let (keystore, store_type) = if let Some(raw) = non_empty(signing.keystore) {
        let raw_path = PathBuf::from(&raw);
        let path = if raw_path.is_absolute() {
            raw_path
        } else {
            let candidates = [
                raw_path.clone(),
                repo_root.join(&raw_path),
                env_file
                    .and_then(|p| p.parent())
                    .map(|d| d.join(&raw_path))
                    .unwrap_or_else(|| raw_path.clone()),
            ];
            candidates
                .into_iter()
                .find(|p| p.is_file())
                .unwrap_or(raw_path)
        };
        if !path.is_file() {
            return Err(format!("keystore file not found: {}", path.display()));
        }
        let store_type = match path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("jks") => "JKS",
            _ => "PKCS12",
        };
        (path, store_type.to_string())
    } else {
        let encoded = non_empty(signing.keystore_base64)
            .ok_or_else(|| "MV_KEYSTORE_BASE64 is empty".to_string())?;
        let cleaned: String = encoded.chars().filter(|c| !c.is_whitespace()).collect();
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(cleaned.as_bytes())
            .map_err(|e| format!("MV_KEYSTORE_BASE64 is not valid base64: {e}"))?;
        if bytes.is_empty() {
            return Err("MV_KEYSTORE_BASE64 decoded to an empty keystore".to_string());
        }
        fs::create_dir_all(stage).map_err(|e| format!("cannot create {}: {e}", stage.display()))?;
        let path = stage.join("release.keystore");
        fs::write(&path, &bytes).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        (path, "PKCS12".to_string())
    };
    Ok(Some(SigningConfig {
        keystore,
        store_type,
        store_password,
        key_alias,
        key_password,
        debug: false,
    }))
}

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

/// `apksigner sign --ks <keystore> --ks-type <type> --ks-pass pass:<...> ... --out <out> <in>`
pub fn apksigner_sign_invocation(
    apksigner: &Path,
    signing: &SigningConfig,
    in_apk: &Path,
    out_apk: &Path,
) -> Invocation {
    Invocation::new(
        apksigner,
        vec![
            "sign".to_string(),
            "--ks".to_string(),
            s(&signing.keystore),
            "--ks-type".to_string(),
            signing.store_type.clone(),
            "--ks-pass".to_string(),
            format!("pass:{}", signing.store_password),
            "--ks-key-alias".to_string(),
            signing.key_alias.clone(),
            "--key-pass".to_string(),
            format!("pass:{}", signing.key_password),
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
            &SigningConfig::debug(&win_or_unix("/repo/rust/android/keystore/debug.keystore")),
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

        let release = SigningConfig {
            keystore: win_or_unix("/repo/rust/android/keystore/release.keystore"),
            store_type: "PKCS12".to_string(),
            store_password: "store-secret".to_string(),
            key_alias: "magicv2rust".to_string(),
            key_password: "key-secret".to_string(),
            debug: false,
        };
        let sign_release = apksigner_sign_invocation(
            &win_or_unix("/sdk/apksigner.bat"),
            &release,
            &win_or_unix("/stage/aligned.apk"),
            &win_or_unix("/dist/magic_v2rust-arm64-v8a.apk"),
        );
        assert!(sign_release
            .args
            .windows(2)
            .any(|w| w == ["--ks", "/repo/rust/android/keystore/release.keystore"]));
        assert!(sign_release
            .args
            .windows(2)
            .any(|w| w == ["--ks-key-alias", "magicv2rust"]));
        assert!(sign_release
            .args
            .windows(2)
            .any(|w| w == ["--ks-pass", "pass:store-secret"]));
        assert!(sign_release
            .args
            .windows(2)
            .any(|w| w == ["--key-pass", "pass:key-secret"]));
        let rendered = sign_release.display();
        assert!(!rendered.contains("store-secret"), "{rendered}");
        assert!(!rendered.contains("key-secret"), "{rendered}");
        assert!(rendered.contains("\"***\""), "{rendered}");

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

    #[test]
    fn keystore_env_file_parsing_matches_upstream_rules() {
        let text = "# comment\r\nexport MV_KEYSTORE_PASSWORD=\"store pass\"\r\n\
                    MV_KEY_ALIAS='myalias'\nMV_KEY_PASSWORD=keypass\n\
                    MV_KEYSTORE_BASE64=QUJD\nUNRELATED=ignored\n\nbadline\n";
        let parsed = parse_keystore_env_file(text);
        assert_eq!(
            parsed,
            vec![
                ("MV_KEYSTORE_PASSWORD".to_string(), "store pass".to_string()),
                ("MV_KEY_ALIAS".to_string(), "myalias".to_string()),
                ("MV_KEY_PASSWORD".to_string(), "keypass".to_string()),
                ("MV_KEYSTORE_BASE64".to_string(), "QUJD".to_string()),
            ]
        );

        let mut env = SigningEnv {
            store_password: Some("from-env".to_string()),
            ..Default::default()
        };
        env.apply_file_text(text);
        // Process environment wins over the file.
        assert_eq!(env.store_password.as_deref(), Some("from-env"));
        assert_eq!(env.key_alias.as_deref(), Some("myalias"));
    }

    #[test]
    fn release_signing_resolves_base64_and_requires_passwords() {
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().join("stage");
        let vars = SigningEnv {
            keystore_base64: Some("ZmFrZS1rZXk=".to_string()),
            store_password: Some("storepw".to_string()),
            key_alias: Some("releasealias".to_string()),
            key_password: None,
            ..Default::default()
        };
        let config = resolve_release_signing(vars, None, &stage, dir.path())
            .unwrap()
            .expect("release signing");
        assert!(!config.debug);
        assert_eq!(config.key_alias, "releasealias");
        assert_eq!(config.store_password, "storepw");
        assert_eq!(config.key_password, "storepw");
        assert_eq!(config.store_type, "PKCS12");
        assert_eq!(fs::read(&config.keystore).unwrap(), b"fake-key");

        let missing = resolve_release_signing(
            SigningEnv {
                keystore_base64: Some("QUJD".to_string()),
                store_password: None,
                key_alias: None,
                key_password: None,
                keystore: None,
            },
            None,
            &stage,
            dir.path(),
        )
        .unwrap_err();
        assert!(missing.contains("MV_KEYSTORE_PASSWORD"), "{missing}");

        let invalid_b64 = resolve_release_signing(
            SigningEnv {
                keystore_base64: Some("not base64!!".to_string()),
                store_password: Some("pw".to_string()),
                key_alias: Some("a".to_string()),
                key_password: None,
                keystore: None,
            },
            None,
            &stage,
            dir.path(),
        )
        .unwrap_err();
        assert!(invalid_b64.contains("MV_KEYSTORE_BASE64"), "{invalid_b64}");

        // MV_KEYSTORE itself is read only from the environment (like upstream),
        // so a file with only passwords/alias does not enable release signing.
        let env_file = dir.path().join("MV2R_KEYSTORE.env");
        fs::write(
            &env_file,
            "MV_KEYSTORE_PASSWORD='filepw'\nMV_KEY_ALIAS=filealias\nMV_KEYSTORE=missing.keystore\n",
        )
        .unwrap();
        let from_file =
            resolve_release_signing(SigningEnv::default(), Some(&env_file), &stage, dir.path())
                .unwrap();
        assert!(from_file.is_none());

        let missing_key = resolve_release_signing(
            SigningEnv {
                keystore: Some("missing.keystore".to_string()),
                store_password: Some("pw".to_string()),
                key_alias: Some("a".to_string()),
                key_password: None,
                keystore_base64: None,
            },
            None,
            &stage,
            dir.path(),
        )
        .unwrap_err();
        assert!(
            missing_key.contains("keystore file not found"),
            "{missing_key}"
        );
        assert!(resolve_release_signing(
            SigningEnv::default(),
            Some(&dir.path().join("missing.env")),
            &stage,
            dir.path()
        )
        .unwrap()
        .is_none());
    }
}
