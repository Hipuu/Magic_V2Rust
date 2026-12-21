//! Pure logic of `ApkInstaller.java`: the in-app update download/verify/install
//! flow. The actual HTTP download (`HttpURLConnection`), `PackageInstaller`
//! sessions, `PendingIntent` broadcasting and file I/O stay platform glue.
//!
//! Ported here:
//! * entry state (`busy` / `cancelled` / `awaitingPermission`):
//!   [`ApkInstallerState`], `can_install`;
//! * mirror list ([`mirrors_of`]): original URLs first, then GitHub-hosted ones
//!   through `https://gh-proxy.com/`;
//! * APK verification ([`verify_apk`]): valid archive, same package, not older
//!   than installed, matches the announced versionCode when one is known, same
//!   signing key (API 28+ key-rotation history vs. installed signers, older
//!   API exact signature set) — exact error strings in evaluation order;
//! * download checks and progress ([`http_status_ok`],
//!   [`download_percent`], [`should_emit_progress`],
//!   [`finish_download_error`], [`download_error_text`]);
//! * the JSON events of `MainActivity.apkEvent` ([`emit_json`],
//!   [`error_event`]) and the cleanup rule ([`cleanup_file_decision`]).

use crate::external_nodes::java_trim;
use crate::org_json;
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use url::Url;

pub const ACTION_RESULT: &str = "com.huskydg.magicv2ray.action.APK_INSTALL_RESULT";
pub const DIR: &str = "updates";
pub const FILE: &str = "update.apk";
pub const PART_FILE: &str = "update.apk.part";
/// `ApkInstaller.MAX_BYTES`.
pub const MAX_BYTES: i64 = 300 * 1024 * 1024;
pub const CONNECT_TIMEOUT_MS: i32 = 15_000;
pub const READ_TIMEOUT_MS: i32 = 30_000;
/// `ApkInstaller.PROGRESS_EVERY_MS`.
pub const PROGRESS_EVERY_MS: i64 = 250;
/// A `.part` file older than this is dropped by cleanup (`24L * 3600 * 1000`).
pub const PART_MAX_AGE_MS: i64 = 24 * 3600 * 1000;
pub const USER_AGENT: &str = "MagicV2Ray-updater";
pub const ACCEPT: &str = "application/octet-stream, */*";
pub const MIRROR_PREFIX: &str = "https://gh-proxy.com/";
/// Download chunk size and progress throttle.
pub const READ_CHUNK: usize = 32 * 1024;

/// `ApkInstaller.hostOf`: host of an URL, or the raw text when it does not parse.
pub fn host_of(address: &str) -> String {
    match Url::parse(address) {
        Ok(u) => u.host_str().unwrap_or("").to_string(),
        Err(_) => address.to_string(),
    }
}

/// `ApkInstaller.mirrorsOf`: each URL once in order, then GitHub-hosted ones
/// (`github.com` or `*.githubusercontent.com`) through `https://gh-proxy.com/`.
pub fn mirrors_of(urls: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for u in urls {
        if !out.contains(u) {
            out.push(u.clone());
        }
    }
    for u in urls {
        let host = host_of(u);
        if host == "github.com" || host.ends_with(".githubusercontent.com") {
            let m = format!("{MIRROR_PREFIX}{u}");
            if !out.contains(&m) {
                out.push(m);
            }
        }
    }
    out
}

// ------------------------------------------------------------------ signer / verify

/// `SigningInfo` (API 28+): certificate history and current APK signers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SigningInfo {
    /// `getSigningCertificateHistory()` (`None` = null array).
    pub history: Option<Vec<String>>,
    /// `getApkContentsSigners()` (`None` = null array).
    pub contents: Option<Vec<String>>,
}

/// The `PackageInfo` fields `verify` / `cleanup` / `codeOf` read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApkIdentity {
    pub package_name: String,
    /// `PackageInfo.versionCode` (used before API 28).
    pub version_code: i64,
    /// `PackageInfo.getLongVersionCode()` (API 28+).
    pub long_version_code: i64,
    pub version_name: Option<String>,
    /// API 28+ signing info (null when absent).
    pub signing_info: Option<SigningInfo>,
    /// Pre-28 `PackageInfo.signatures`.
    pub signatures: Option<Vec<String>>,
}

/// `ApkInstaller.codeOf`: `getLongVersionCode()` on API 28+, else `versionCode`.
pub fn code_of(p: &ApkIdentity, sdk: i32) -> i64 {
    if sdk >= 28 {
        p.long_version_code
    } else {
        p.version_code
    }
}

/// `ApkInstaller.sameSigner`:
/// * API 28+: both `SigningInfo` non-null; the new APK's key history plus its
///   current signers must contain at least one of the installed app's current
///   signers (Android key rotation);
/// * older: the non-empty signature sets must be equal.
pub fn same_signer(apk: &ApkIdentity, installed: &ApkIdentity, sdk: i32) -> bool {
    if sdk >= 28 {
        let (Some(sa), Some(sb)) = (&apk.signing_info, &installed.signing_info) else {
            return false;
        };
        let mut a: Vec<&String> = Vec::new();
        for s in sa
            .history
            .iter()
            .flatten()
            .chain(sa.contents.iter().flatten())
        {
            if !a.contains(&s) {
                a.push(s);
            }
        }
        let Some(b) = &sb.contents else {
            return false;
        };
        for s in b {
            if a.contains(&s) {
                return true;
            }
        }
        false
    } else {
        let a: BTreeSet<&String> = apk.signatures.iter().flatten().collect();
        let b: BTreeSet<&String> = installed.signatures.iter().flatten().collect();
        !a.is_empty() && a == b
    }
}

/// `ApkInstaller.verify`: `None` when the downloaded APK may be installed,
/// else the reason (exact Java strings, in check order). `installed` is
/// `Err(message)` when `getPackageInfo(own)` threw NameNotFoundException /
/// RuntimeException (`message(e)`).
pub fn verify_apk(
    own_package: &str,
    candidate: Option<&ApkIdentity>,
    installed: Result<&ApkIdentity, &str>,
    expected_code: i64,
    sdk: i32,
) -> Option<String> {
    let Some(ai) = candidate else {
        return Some("the downloaded file is not a valid APK".to_string());
    };
    if ai.package_name != own_package {
        return Some(format!("the APK is for another app ({})", ai.package_name));
    }
    let me = match installed {
        Ok(me) => me,
        Err(msg) => return Some(format!("cannot verify the APK: {msg}")),
    };
    let code = code_of(ai, sdk);
    if code < code_of(me, sdk) {
        return Some("the APK is older than the installed version".to_string());
    }
    if expected_code > 0 && code != expected_code {
        return Some(format!(
            "the APK version ({code}) is not the announced one ({expected_code})"
        ));
    }
    if !same_signer(ai, me, sdk) {
        return Some("the APK is signed with a different key than the installed app".to_string());
    }
    None
}

/// `run`: a leftover `update.apk` is reused when it exists and verifies
/// (`verify == None`), else deleted and downloaded again.
pub fn reuse_existing_download(apk_is_file: bool, verify_reason: Option<&str>) -> bool {
    apk_is_file && verify_reason.is_none()
}

// ------------------------------------------------------------------ download

/// `download`: a non-200 response is `IOException("HTTP " + code)`.
pub fn http_status_ok(code: i32) -> Result<(), String> {
    if code == 200 {
        Ok(())
    } else {
        Err(format!("HTTP {code}"))
    }
}

/// `download` progress percentage: `(int)(done * 100 / total)` when total is
/// known (> 0), else `-1`.
pub fn download_percent(done: i64, total: i64) -> i32 {
    if total > 0 {
        (done * 100 / total) as i32
    } else {
        -1
    }
}

/// Throttle rule of `download`: emit when at least 250 ms passed since the
/// last emit and the percentage changed.
pub fn should_emit_progress(
    now_ms: i64,
    last_emit_ms: i64,
    percent: i32,
    last_percent: i32,
) -> bool {
    now_ms - last_emit_ms >= PROGRESS_EVERY_MS && percent != last_percent
}

/// Percent sent to the UI: never negative (`Math.max(percent, 0)`).
pub fn emitted_percent(percent: i32) -> i32 {
    percent.max(0)
}

/// End-of-stream checks of `download` (in order): incomplete when the
/// announced length differs, empty when nothing was received. `None` = ok to
/// rename into place.
pub fn finish_download_error(total: i64, done: i64) -> Option<&'static str> {
    if total > 0 && done != total {
        return Some("incomplete download");
    }
    if done == 0 {
        return Some("empty download");
    }
    None
}

/// Per-route error text: `"[proxy ]<host>: <message>"`.
pub fn download_error_text(via_proxy: bool, url: &str, message: &str) -> String {
    let prefix = if via_proxy { "proxy " } else { "" };
    format!("{prefix}{}: {message}", host_of(url))
}

/// `ApkInstaller.message(Throwable)`: non-empty message, else the simple class name.
pub fn error_message(class_simple_name: &str, message: Option<&str>) -> String {
    match message {
        Some(m) if !m.is_empty() => m.to_string(),
        _ => class_simple_name.to_string(),
    }
}

// ------------------------------------------------------------------ events

/// `ApkInstaller.emit`: `{"state","percent","done","total"[,"code"][,"error"]}`
/// (the optional fields are appended only when present).
pub fn emit_json(
    state: &str,
    percent: i32,
    done: i64,
    total: i64,
    code: Option<&str>,
    error: Option<&str>,
) -> String {
    let mut o = Map::new();
    o.insert("state".into(), Value::String(state.to_string()));
    o.insert("percent".into(), Value::from(percent));
    o.insert("done".into(), Value::from(done));
    o.insert("total".into(), Value::from(total));
    if let Some(c) = code {
        o.insert("code".into(), Value::String(c.to_string()));
    }
    if let Some(e) = error {
        o.insert("error".into(), Value::String(e.to_string()));
    }
    org_json::to_string(&Value::Object(o))
}

/// `ApkInstaller.emitError(code, error)`.
pub fn error_event(code: &str, error: &str) -> String {
    emit_json("error", 0, 0, 0, Some(code), Some(error))
}

// ------------------------------------------------------------------ install permission

/// `ApkInstaller.canInstall`: allowed before Android 8.0, else the user must
/// have granted "install unknown apps".
pub fn can_install(sdk: i32, can_request_package_installs: bool) -> bool {
    sdk < 26 || can_request_package_installs
}

/// The static state of `ApkInstaller` (`busy`, `cancelled`, `awaitingPermission`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApkInstallerState {
    pub busy: bool,
    pub cancelled: bool,
    pub awaiting_permission: bool,
}

impl ApkInstallerState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Worker entry (`start`): one update at a time; a new run clears `cancelled`.
    pub fn try_start(&mut self) -> bool {
        if self.busy {
            return false;
        }
        self.busy = true;
        self.cancelled = false;
        true
    }

    /// Worker `finally`: no longer busy.
    pub fn finish(&mut self) {
        self.busy = false;
    }

    /// `cancel`: marks cancelled and clears the permission wait.
    pub fn cancel(&mut self) {
        self.cancelled = true;
        self.awaiting_permission = false;
    }

    /// `run` when `canInstall` is false: parks `awaitingPermission` and emits
    /// `need_permission`; the worker returns and becomes not busy.
    pub fn need_permission(&mut self) {
        self.awaiting_permission = true;
    }

    /// `MainActivity.onResume` -> `resumeAfterPermission`: only resumes a
    /// parked update once install permission is granted; returns whether a
    /// new worker was started.
    pub fn resume_after_permission(&mut self, can_install: bool) -> bool {
        if !self.awaiting_permission {
            return false;
        }
        if !can_install {
            return false;
        }
        self.awaiting_permission = false;
        self.try_start()
    }

    /// Error code reported in the worker `catch`: `"aborted"` when cancelled,
    /// else `"failed"`.
    pub fn error_code(&self) -> &'static str {
        if self.cancelled {
            "aborted"
        } else {
            "failed"
        }
    }
}

// ------------------------------------------------------------------ cleanup

/// `String.valueOf(versionName)` for the cleanup comparison (`null` -> `"null"`).
fn value_of_version_name(v: &Option<String>) -> String {
    v.clone().unwrap_or_else(|| "null".to_string())
}

/// `cleanup` for a non-`.part` file: delete when the archive is unreadable
/// (`candidate` None), older than the installed version, or the same code
/// with the same `String.valueOf(versionName)`; when the installed package
/// cannot be read (`installed` Err) the file is left alone.
pub fn cleanup_should_delete(
    candidate: Option<&ApkIdentity>,
    installed: Result<&ApkIdentity, &str>,
    sdk: i32,
) -> bool {
    let Ok(me) = installed else {
        return false;
    };
    let Some(ai) = candidate else {
        return true;
    };
    let ai_code = code_of(ai, sdk);
    let me_code = code_of(me, sdk);
    ai_code < me_code
        || (ai_code == me_code
            && value_of_version_name(&ai.version_name) == value_of_version_name(&me.version_name))
}

/// `cleanup` decision for one file in `cacheDir/updates`: `.part` files are
/// dropped after 24 hours; others follow [`cleanup_should_delete`].
pub fn cleanup_file_decision(
    file_name: &str,
    now_ms: i64,
    last_modified_ms: i64,
    candidate: Option<&ApkIdentity>,
    installed: Result<&ApkIdentity, &str>,
    sdk: i32,
) -> bool {
    if file_name.ends_with(".part") {
        return now_ms - last_modified_ms > PART_MAX_AGE_MS;
    }
    cleanup_should_delete(candidate, installed, sdk)
}

/// `cacheDir/updates/{update.apk, update.apk.part}` and the directory.
pub fn cache_paths(cache_dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let dir = cache_dir.join(DIR);
    let apk = dir.join(FILE);
    let part = dir.join(PART_FILE);
    (dir, apk, part)
}

/// Trimmed error text for the HTTP settings (helper shared by the Android
/// download glue).
pub fn last_error_text(code: i32, err: &str) -> String {
    let e = java_trim(err);
    if e.is_empty() {
        format!("installer exited with code {code}")
    } else {
        e.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(pkg: &str, code: i64, signer: &str) -> ApkIdentity {
        ApkIdentity {
            package_name: pkg.into(),
            version_code: code,
            long_version_code: code,
            version_name: Some("1.0".into()),
            signing_info: Some(SigningInfo {
                history: None,
                contents: Some(vec![signer.into()]),
            }),
            signatures: Some(vec![signer.into()]),
        }
    }

    #[test]
    fn host_and_mirrors() {
        assert_eq!(host_of("https://github.com/a/b.apk"), "github.com");
        assert_eq!(
            host_of("https://objects.githubusercontent.com/x"),
            "objects.githubusercontent.com"
        );
        assert_eq!(host_of("not a url"), "not a url");
        assert_eq!(host_of("file:///x"), "");

        let urls = vec![
            "https://github.com/a/app.apk".to_string(),
            "https://example.com/app.apk".to_string(),
            "https://github.com/a/app.apk".to_string(),
            "https://raw.githubusercontent.com/b/app.apk".to_string(),
            "https://mygithub.com/app.apk".to_string(),
        ];
        assert_eq!(
            mirrors_of(&urls),
            vec![
                "https://github.com/a/app.apk",
                "https://example.com/app.apk",
                "https://raw.githubusercontent.com/b/app.apk",
                "https://mygithub.com/app.apk",
                "https://gh-proxy.com/https://github.com/a/app.apk",
                "https://gh-proxy.com/https://raw.githubusercontent.com/b/app.apk",
            ]
        );
        assert!(mirrors_of(&[]).is_empty());
        // A URL that is already the mirror of a GitHub URL is not duplicated.
        let dup = vec![
            "https://gh-proxy.com/https://github.com/a/app.apk".to_string(),
            "https://github.com/a/app.apk".to_string(),
        ];
        assert_eq!(
            mirrors_of(&dup),
            vec![
                "https://gh-proxy.com/https://github.com/a/app.apk",
                "https://github.com/a/app.apk",
                // the mirror form is added again once for github.com; it is already present -> skipped
            ]
        );
    }

    #[test]
    fn signer_rules() {
        let a = identity("p", 5, "keyA");
        let b = identity("p", 5, "keyB");
        assert!(same_signer(&a, &a, 33));
        assert!(!same_signer(&a, &b, 33));
        // API 28+: key rotation history of the new APK matches the installed signer.
        let mut rotated = identity("p", 6, "keyNew");
        rotated.signing_info = Some(SigningInfo {
            history: Some(vec!["keyOld".into(), "keyNew".into()]),
            contents: Some(vec!["keyNew".into()]),
        });
        let mut installed = identity("p", 5, "keyOld");
        installed.signing_info = Some(SigningInfo {
            history: None,
            contents: Some(vec!["keyOld".into()]),
        });
        assert!(same_signer(&rotated, &installed, 28));
        // Installed history is NOT used: only its current contents signers count.
        installed.signing_info = Some(SigningInfo {
            history: Some(vec!["keyNew".into()]),
            contents: Some(vec!["keyOther".into()]),
        });
        assert!(!same_signer(&rotated, &installed, 28));
        // Null SigningInfo on either side -> false on API 28+.
        let mut null_si = identity("p", 5, "keyA");
        null_si.signing_info = None;
        assert!(!same_signer(&a, &null_si, 28));
        assert!(!same_signer(&null_si, &a, 28));
        // History alone (null current contents) still counts: a = history ∪ contents.
        let mut hist_only = identity("p", 5, "keyA");
        hist_only.signing_info = Some(SigningInfo {
            history: Some(vec!["keyA".into()]),
            contents: None,
        });
        assert!(same_signer(&hist_only, &a, 28));
        // Null contents on the installed side -> false (b is empty; installed history is not consulted).
        assert!(!same_signer(&a, &hist_only, 28));

        // Pre-28: exact set equality of signatures, non-empty.
        assert!(same_signer(&a, &a, 27));
        assert!(!same_signer(&a, &b, 27));
        let mut two = identity("p", 5, "keyA");
        two.signatures = Some(vec!["keyA".into(), "keyB".into()]);
        assert!(!same_signer(&two, &a, 27));
        let mut two_b = identity("p", 5, "keyA");
        two_b.signatures = Some(vec!["keyB".into(), "keyA".into()]);
        assert!(same_signer(&two, &two_b, 27));
        let mut none_sig = identity("p", 5, "keyA");
        none_sig.signatures = None;
        assert!(!same_signer(&none_sig, &none_sig, 27));
        assert!(!same_signer(&a, &none_sig, 27));
    }

    #[test]
    fn verify_order_and_error_strings() {
        let me = identity("com.huskydg.magicv2ray", 176, "keyA");
        let ok = identity("com.huskydg.magicv2ray", 177, "keyA");
        // Valid, newer, announced version matches (or none announced).
        assert_eq!(
            verify_apk("com.huskydg.magicv2ray", Some(&ok), Ok(&me), 177, 33),
            None
        );
        assert_eq!(
            verify_apk("com.huskydg.magicv2ray", Some(&ok), Ok(&me), 0, 33),
            None
        );
        // 1. Not an APK.
        assert_eq!(
            verify_apk("com.huskydg.magicv2ray", None, Ok(&me), 177, 33),
            Some("the downloaded file is not a valid APK".into())
        );
        // 2. Another app (before installed lookup).
        let other = identity("com.evil", 200, "keyA");
        assert_eq!(
            verify_apk("com.huskydg.magicv2ray", Some(&other), Err("boom"), 200, 33),
            Some("the APK is for another app (com.evil)".into())
        );
        // 3. Installed package unreadable.
        assert_eq!(
            verify_apk(
                "com.huskydg.magicv2ray",
                Some(&ok),
                Err("NameNotFound"),
                177,
                33
            ),
            Some("cannot verify the APK: NameNotFound".into())
        );
        // 4. Older than installed.
        let older = identity("com.huskydg.magicv2ray", 175, "keyA");
        assert_eq!(
            verify_apk("com.huskydg.magicv2ray", Some(&older), Ok(&me), 175, 33),
            Some("the APK is older than the installed version".into())
        );
        // Equal code is allowed (reinstall / same version announced).
        let same = identity("com.huskydg.magicv2ray", 176, "keyA");
        assert_eq!(
            verify_apk("com.huskydg.magicv2ray", Some(&same), Ok(&me), 176, 33),
            None
        );
        // 5. Announced code mismatch (only checked when expectedCode > 0).
        assert_eq!(
            verify_apk("com.huskydg.magicv2ray", Some(&ok), Ok(&me), 178, 33),
            Some("the APK version (177) is not the announced one (178)".into())
        );
        // 6. Different signer.
        let bad_sig = identity("com.huskydg.magicv2ray", 177, "keyB");
        assert_eq!(
            verify_apk("com.huskydg.magicv2ray", Some(&bad_sig), Ok(&me), 177, 33),
            Some("the APK is signed with a different key than the installed app".into())
        );
        // API < 28 uses version_code instead of long_version_code.
        let mut old_api_apk = identity("com.huskydg.magicv2ray", 0, "keyA");
        old_api_apk.version_code = 177;
        old_api_apk.long_version_code = 1; // would fail on API 28+
        assert_eq!(
            verify_apk(
                "com.huskydg.magicv2ray",
                Some(&old_api_apk),
                Ok(&me),
                177,
                27
            ),
            None
        );
        assert_eq!(
            verify_apk(
                "com.huskydg.magicv2ray",
                Some(&old_api_apk),
                Ok(&me),
                177,
                28
            ),
            Some("the APK is older than the installed version".into())
        );
        // Reuse rule for leftovers.
        assert!(reuse_existing_download(true, None));
        assert!(!reuse_existing_download(true, Some("bad")));
        assert!(!reuse_existing_download(false, None));
    }

    #[test]
    fn download_checks_progress_and_errors() {
        assert_eq!(http_status_ok(200), Ok(()));
        assert_eq!(http_status_ok(404), Err("HTTP 404".into()));
        assert_eq!(http_status_ok(302), Err("HTTP 302".into()));
        assert_eq!(download_percent(0, 1000), 0);
        assert_eq!(download_percent(500, 1000), 50);
        assert_eq!(download_percent(1000, 1000), 100);
        assert_eq!(download_percent(5, 0), -1);
        assert_eq!(download_percent(5, -1), -1);
        assert_eq!(emitted_percent(-1), 0);
        assert_eq!(emitted_percent(42), 42);

        assert!(!should_emit_progress(100, 0, 10, -1)); // < 250 ms
        assert!(!should_emit_progress(250, 0, -1, -1)); // percent unchanged
        assert!(should_emit_progress(250, 0, 10, -1));
        assert!(should_emit_progress(500, 250, 20, 10));

        // total unknown (0 or -1): no incomplete check; empty still errors.
        assert_eq!(finish_download_error(0, 0), Some("empty download"));
        assert_eq!(finish_download_error(-1, 0), Some("empty download"));
        assert_eq!(finish_download_error(0, 10), None);
        assert_eq!(finish_download_error(100, 99), Some("incomplete download"));
        assert_eq!(finish_download_error(100, 0), Some("incomplete download"));
        assert_eq!(finish_download_error(100, 100), None);
        assert_eq!(finish_download_error(100, 101), Some("incomplete download"));

        assert_eq!(
            download_error_text(false, "https://example.com/a.apk", "HTTP 500"),
            "example.com: HTTP 500"
        );
        assert_eq!(
            download_error_text(true, "https://github.com/a.apk", "timeout"),
            "proxy github.com: timeout"
        );
        assert_eq!(download_error_text(false, "not a url", "x"), "not a url: x");

        assert_eq!(error_message("IOException", Some("boom")), "boom");
        assert_eq!(error_message("IOException", None), "IOException");
        assert_eq!(error_message("IOException", Some("")), "IOException");
        assert_eq!(last_error_text(3, "  "), "installer exited with code 3");
        assert_eq!(last_error_text(3, " err "), "err");
    }

    #[test]
    fn emit_json_shapes() {
        assert_eq!(
            emit_json("need_permission", 0, 0, 0, None, None),
            r#"{"state":"need_permission","percent":0,"done":0,"total":0}"#
        );
        assert_eq!(
            emit_json("downloading", 50, 500, 1000, None, None),
            r#"{"state":"downloading","percent":50,"done":500,"total":1000}"#
        );
    }

    #[test]
    fn error_event_and_emit_with_optional_fields() {
        assert_eq!(
            error_event("aborted", "cancelled"),
            r#"{"state":"error","percent":0,"done":0,"total":0,"code":"aborted","error":"cancelled"}"#
        );
        assert_eq!(
            emit_json("installing", 100, 0, 0, None, None),
            r#"{"state":"installing","percent":100,"done":0,"total":0}"#
        );
        assert_eq!(
            emit_json("x", 1, 2, 3, Some("c"), None),
            r#"{"state":"x","percent":1,"done":2,"total":3,"code":"c"}"#
        );
        assert_eq!(
            emit_json("x", 1, 2, 3, None, Some("e")),
            r#"{"state":"x","percent":1,"done":2,"total":3,"error":"e"}"#
        );
        assert!(error_event("failed", "boom").contains(r#""error":"boom""#));
    }

    #[test]
    fn permission_and_state_machine() {
        assert!(can_install(25, false));
        assert!(!can_install(26, false));
        assert!(can_install(26, true));
        assert!(can_install(33, true));

        let mut st = ApkInstallerState::new();
        assert!(!st.cancelled);
        assert!(st.try_start());
        assert!(st.busy);
        // Second start while busy is ignored (and does not clear cancelled).
        st.cancelled = true;
        assert!(!st.try_start());
        assert!(st.cancelled);
        st.finish();
        assert!(!st.busy);
        // New start clears cancelled.
        assert!(st.try_start());
        assert!(!st.cancelled);
        st.cancel();
        assert!(st.cancelled);
        assert_eq!(st.error_code(), "aborted");
        st.finish();
        assert_eq!(st.error_code(), "aborted");
        st.cancelled = false;
        assert_eq!(st.error_code(), "failed");

        // Permission flow: blocked worker parks awaitingPermission, resume only
        // continues once permission is granted; cancel clears the wait.
        st.try_start();
        st.need_permission();
        assert!(st.awaiting_permission);
        st.finish();
        assert!(!st.resume_after_permission(false));
        assert!(st.awaiting_permission);
        assert!(st.resume_after_permission(true));
        assert!(!st.awaiting_permission);
        assert!(st.busy);
        assert!(!st.cancelled);
        st.finish();
        // resume without awaiting does nothing.
        assert!(!st.resume_after_permission(true));
        assert!(!st.busy);
        // cancel clears awaitingPermission.
        st.need_permission();
        st.cancel();
        assert!(!st.awaiting_permission);
        assert!(st.cancelled);
    }

    #[test]
    fn cleanup_rules() {
        let me = identity("com.huskydg.magicv2ray", 176, "keyA");
        let older = identity("com.huskydg.magicv2ray", 175, "keyA");
        let same = identity("com.huskydg.magicv2ray", 176, "keyA");
        let mut same_diff_name = same.clone();
        same_diff_name.version_name = Some("1.1".into());
        let newer = identity("com.huskydg.magicv2ray", 177, "keyA");
        // .part files: deleted only after 24h.
        assert!(!cleanup_file_decision(
            "x.part",
            1_000,
            1_000,
            None,
            Ok(&me),
            33
        ));
        assert!(!cleanup_file_decision(
            "x.part",
            PART_MAX_AGE_MS,
            0,
            None,
            Ok(&me),
            33
        ));
        assert!(cleanup_file_decision(
            "x.part",
            PART_MAX_AGE_MS + 1,
            0,
            None,
            Ok(&me),
            33
        ));
        // Other files: unreadable archive or older / same code+same version -> delete.
        assert!(cleanup_should_delete(None, Ok(&me), 33));
        assert!(cleanup_should_delete(Some(&older), Ok(&me), 33));
        assert!(cleanup_should_delete(Some(&same), Ok(&me), 33));
        assert!(!cleanup_should_delete(Some(&same_diff_name), Ok(&me), 33));
        assert!(!cleanup_should_delete(Some(&newer), Ok(&me), 33));
        // Installed package unreadable -> keep everything (NameNotFound ignored).
        assert!(!cleanup_should_delete(None, Err("NameNotFound"), 33));
        assert!(!cleanup_should_delete(
            Some(&older),
            Err("NameNotFound"),
            33
        ));
        // null versionName compares as "null" on both sides.
        let mut a_null = same.clone();
        a_null.version_name = None;
        let mut me_null = me.clone();
        me_null.version_name = None;
        assert!(cleanup_should_delete(Some(&a_null), Ok(&me_null), 33));
        assert!(!cleanup_should_delete(Some(&a_null), Ok(&me), 33));
        assert!(!cleanup_should_delete(Some(&same), Ok(&a_null), 33));
        // version_code vs long_version_code by API level.
        let mut old_api = identity("com.huskydg.magicv2ray", 0, "keyA");
        old_api.version_code = 100;
        old_api.long_version_code = 200;
        assert!(cleanup_should_delete(Some(&old_api), Ok(&me), 27));
        assert!(!cleanup_should_delete(Some(&old_api), Ok(&me), 28));
        // Names that merely contain ".part" in the middle are treated as archives.
        assert!(!cleanup_file_decision(
            "a.part.apk",
            PART_MAX_AGE_MS + 1,
            0,
            Some(&newer),
            Ok(&me),
            33
        ));
        // Cache layout.
        let (dir, apk, part) = cache_paths(Path::new("/cache"));
        assert_eq!(dir, PathBuf::from("/cache/updates"));
        assert_eq!(apk, PathBuf::from("/cache/updates/update.apk"));
        assert_eq!(part, PathBuf::from("/cache/updates/update.apk.part"));
    }
}
