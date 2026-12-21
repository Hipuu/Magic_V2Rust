//! Pure logic of `UpdateChecker.java`: update feed URLs and mirrors,
//! `update.json` parsing, ABI-specific APK selection, "is newer" rules
//! (`versionCode`, then version string for alpha builds), the JSON shapes
//! returned to the WebUI, release-notes selection/truncation, cache-busting
//! URLs, the cached `last_result` helpers (`apkUrls`, `lastVersionCode`,
//! `info`) and the auto-check / notification / JobScheduler decisions.
//!
//! HTTP fetching (`HttpURLConnection` through `LocalProxy`), `PackageManager`
//! version lookup, `SharedPreferences`, notifications and the job scheduler
//! stay platform glue. The notes fetch and the "first successful address"
//! loop are injected as closures.

use crate::org_json;
use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;

/// Stable builds update feed.
pub const UPDATE_URL: &str =
    "https://raw.githubusercontent.com/vincentng295/magic-v2ray-site/refs/heads/main/update.json";
/// Alpha builds update feed.
pub const ALPHA_UPDATE_URL: &str =
    "https://raw.githubusercontent.com/vincentng295/Magic_V2Ray/refs/heads/alpha-build/update.json";
/// Version-name prefix of alpha builds.
pub const ALPHA_PREFIX: &str = "x-alpha-build-";
/// Prefix of the gh-proxy mirror.
pub const MIRROR_PREFIX: &str = "https://gh-proxy.com/";
/// Auto check is on until the user turns it off in App settings.
pub const DEFAULT_AUTO: bool = true;
/// The start-up check is skipped when the last one is newer than this (12 h).
pub const MIN_INTERVAL_MS: i64 = 12 * 60 * 60 * 1000;
/// Daily job period (24 h).
pub const JOB_PERIOD_MS: i64 = 24 * 60 * 60 * 1000;
/// `JOB_ID` (`"MV"`).
pub const JOB_ID: i32 = 0x4d56;
pub const CONNECT_TIMEOUT_MS: u64 = 10_000;
pub const READ_TIMEOUT_MS: u64 = 15_000;
/// `MAX_BYTES`: update.json is a few hundred bytes.
pub const MAX_BYTES: usize = 64 * 1024;
/// `MAX_NOTES_BYTES`: CHANGELOG.md cap.
pub const MAX_NOTES_BYTES: usize = 256 * 1024;
/// `MAX_NOTES_CHARS`: release-notes text cap.
pub const MAX_NOTES_CHARS: usize = 20_000;
pub const CHANNEL: &str = "mv_update";
pub const NOTIF_ID: i32 = 4;
pub const REQ_OPEN: i32 = 4;
pub const PREFS: &str = "update_prefs";
pub const K_AUTO: &str = "auto";
pub const K_LAST_CHECK: &str = "last_check";
pub const K_LAST_RESULT: &str = "last_result";
pub const K_NOTIFIED: &str = "notified_code";
pub const K_NOTIFIED_VER: &str = "notified_version";
pub const USER_AGENT: &str = "MagicV2Ray-update-check";
/// Request headers `UpdateChecker.fetch` sends.
pub const FETCH_HEADERS: [(&str, &str); 4] = [
    ("Cache-Control", "no-cache, no-store, max-age=0"),
    ("Pragma", "no-cache"),
    ("Accept", "application/json"),
    ("User-Agent", USER_AGENT),
];

/// The installed version (`UpdateChecker.current`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentVersion {
    pub name: String,
    pub code: i64,
}

impl CurrentVersion {
    pub fn new(name: impl Into<String>, code: i64) -> Self {
        Self {
            name: name.into(),
            code,
        }
    }

    /// `{"name": ..., "code": ...}` (key order: name, code).
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("name".into(), Value::String(self.name.clone()));
        m.insert("code".into(), Value::from(self.code));
        Value::Object(m)
    }
}

/// Parsed `update.json` reduced to what the app uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateManifest {
    pub version_code: i64,
    pub version: String,
    /// `zipUrl` (https only, else empty).
    pub universal_url: String,
    /// ABI-specific URL from `arch` when one matches `Build.SUPPORTED_ABIS`,
    /// else [`Self::universal_url`].
    pub url: String,
    pub changelog: String,
    /// The optional inline `notes` text, trimmed.
    pub notes: String,
}

/// `UpdateChecker.updateUrls`: alpha feed for alpha builds, then its mirror.
pub fn update_urls(current_name: &str) -> Vec<String> {
    let base = if current_name.starts_with(ALPHA_PREFIX) {
        ALPHA_UPDATE_URL
    } else {
        UPDATE_URL
    };
    vec![base.to_string(), format!("{MIRROR_PREFIX}{base}")]
}

fn https_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)^https://[^\s'"]+$"#).expect("valid https regex"))
}

/// `UpdateChecker.httpsOrEmpty`: trimmed URL kept only when it matches
/// `(?i)^https://[^\s'"]+$`; anything else becomes `""`.
pub fn https_or_empty(u: Option<&str>) -> String {
    let u = u.unwrap_or("").trim();
    if https_re().is_match(u) {
        u.to_string()
    } else {
        String::new()
    }
}

/// `UpdateChecker.mirrors`: the URL itself, plus gh-proxy for a
/// raw.githubusercontent.com link.
pub fn mirrors(u: &str) -> Vec<String> {
    if u.starts_with("https://raw.githubusercontent.com/") {
        vec![u.to_string(), format!("{MIRROR_PREFIX}{u}")]
    } else {
        vec![u.to_string()]
    }
}

/// `UpdateChecker.noCacheUrl`: add `nocache=<now>` before any fragment, with
/// `?` or `&` depending on an existing query.
pub fn no_cache_url(address: &str, now_ms: i64) -> String {
    let (base, frag) = match address.find('#') {
        Some(i) => (&address[..i], &address[i..]),
        None => (address, ""),
    };
    let sep = if base.contains('?') { '&' } else { '?' };
    format!("{base}{sep}nocache={now_ms}{frag}")
}

/// `hostOf`: `new URL(a).getHost()`, or `a` itself when it is not a URL.
pub fn host_of(a: &str) -> String {
    match url::Url::parse(a) {
        Ok(u) => u.host_str().unwrap_or("").to_string(),
        Err(_) => a.to_string(),
    }
}

/// `UpdateChecker.parse` of `update.json`: version selection and ABI choice.
/// `abis` is `Build.SUPPORTED_ABIS` (most preferred first). Error text is
/// `"update.json has no version"` (Java `JSONException`) or a parse error.
pub fn parse_update_json(body: &str, abis: &[String]) -> Result<UpdateManifest, String> {
    let Ok(Value::Object(j)) = crate::remote_json::parse(body) else {
        return Err("update.json is not a JSON object".to_string());
    };
    let v = Value::Object(j);
    let code = org_json::opt_int(&v, "versionCode", 0);
    let version = org_json::opt_string(&v, "version", "").trim().to_string();
    if code <= 0 || version.is_empty() {
        return Err("update.json has no version".to_string());
    }
    let universal = https_or_empty(Some(&org_json::opt_str(&v, "zipUrl")));
    let mut url = universal.clone();
    if let Some(arch) = org_json::opt_object(&v, "arch") {
        let arch_value = Value::Object(arch.clone());
        for abi in abis {
            let candidate = https_or_empty(Some(&org_json::opt_str(&arch_value, abi)));
            if !candidate.is_empty() {
                url = candidate;
                break;
            }
        }
    }
    let changelog = https_or_empty(Some(&org_json::opt_str(&v, "changelog")));
    let notes = org_json::opt_string(&v, "notes", "").trim().to_string();
    Ok(UpdateManifest {
        version_code: code,
        version,
        universal_url: universal,
        url,
        changelog,
        notes,
    })
}

/// `UpdateChecker.isNewer`: higher `versionCode` wins; on the same code a
/// different, non-empty version string (another alpha build) counts as newer.
pub fn is_newer(code: i64, version: &str, cur: &CurrentVersion) -> bool {
    if code != cur.code {
        return code > cur.code;
    }
    let name = cur.name.trim();
    !version.is_empty() && !name.is_empty() && version != name
}

/// `UpdateChecker.notes`: `""` when no update is available; the inline
/// `notes` if present, else the fetched changelog text; capped to
/// [`MAX_NOTES_CHARS`] characters. `fetch` receives candidate addresses
/// (with mirrors) and the byte limit.
pub fn choose_notes(
    manifest: &UpdateManifest,
    available: bool,
    fetch: &mut dyn FnMut(&[String], usize) -> Option<String>,
) -> String {
    if !available {
        return String::new();
    }
    let mut n = manifest.notes.clone();
    if n.is_empty() && !manifest.changelog.is_empty() {
        n = fetch(&mirrors(&manifest.changelog), MAX_NOTES_BYTES)
            .unwrap_or_default()
            .trim()
            .to_string();
    }
    n.chars().take(MAX_NOTES_CHARS).collect()
}

/// The `{"ok":false,"error":...,"current":...}` result.
pub fn error_result(cur: &CurrentVersion, message: &str) -> Value {
    let mut m = Map::new();
    m.insert("ok".into(), Value::Bool(false));
    m.insert("error".into(), Value::String(message.to_string()));
    m.insert("current".into(), cur.to_json());
    Value::Object(m)
}

/// `UpdateChecker.check` evaluation of a fetched `update.json` body: the
/// result object `{ok, available, version, versionCode, url, universalUrl,
/// changelog, notes, checkedAt, current}` in Java key order, or
/// [`error_result`] on a bad body.
pub fn evaluate_check(
    body: &str,
    abis: &[String],
    cur: &CurrentVersion,
    now_ms: i64,
    fetch_notes: &mut dyn FnMut(&[String], usize) -> Option<String>,
) -> Value {
    let manifest = match parse_update_json(body, abis) {
        Ok(m) => m,
        Err(e) => return error_result(cur, &e),
    };
    let avail = is_newer(manifest.version_code, &manifest.version, cur);
    let notes = choose_notes(&manifest, avail, fetch_notes);
    let mut m = Map::new();
    m.insert("ok".into(), Value::Bool(true));
    m.insert("available".into(), Value::Bool(avail));
    m.insert("version".into(), Value::String(manifest.version.clone()));
    m.insert("versionCode".into(), Value::from(manifest.version_code));
    m.insert("url".into(), Value::String(manifest.url.clone()));
    m.insert(
        "universalUrl".into(),
        Value::String(manifest.universal_url.clone()),
    );
    m.insert(
        "changelog".into(),
        Value::String(manifest.changelog.clone()),
    );
    m.insert("notes".into(), Value::String(notes));
    m.insert("checkedAt".into(), Value::from(now_ms));
    m.insert("current".into(), cur.to_json());
    Value::Object(m)
}

/// `UpdateChecker.apkUrls`: APK addresses of the last good check, best first
/// (device ABI URL, then universal when different).
pub fn apk_urls(last_result: Option<&str>) -> Vec<String> {
    let Some(last) = last_result.filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    let Ok(v) = crate::remote_json::parse(last) else {
        return Vec::new();
    };
    if !v.is_object() {
        return Vec::new();
    }
    let a = https_or_empty(Some(&org_json::opt_str(&v, "url")));
    let b = https_or_empty(Some(&org_json::opt_str(&v, "universalUrl")));
    let mut out = Vec::new();
    if !a.is_empty() {
        out.push(a.clone());
    }
    if !b.is_empty() && b != a {
        out.push(b);
    }
    out
}

/// `UpdateChecker.lastVersionCode`: announced versionCode, 0 when unknown.
pub fn last_version_code(last_result: Option<&str>) -> i64 {
    let Some(last) = last_result.filter(|s| !s.is_empty()) else {
        return 0;
    };
    let Ok(v) = crate::remote_json::parse(last) else {
        return 0;
    };
    if !v.is_object() {
        return 0;
    }
    org_json::opt_long(&v, "versionCode", 0)
}

/// `UpdateChecker.info`: the installed version plus the cached last result
/// re-evaluated against it (`available` and `current` refreshed).
pub fn info_json(cur: &CurrentVersion, last_result: Option<&str>) -> String {
    let mut out = Map::new();
    out.insert("current".into(), cur.to_json());
    if let Some(last) = last_result.filter(|s| !s.is_empty()) {
        if let Ok(Value::Object(mut r)) = crate::remote_json::parse(last) {
            let rv = Value::Object(r.clone());
            let code = org_json::opt_int(&rv, "versionCode", 0);
            let version = org_json::opt_str(&rv, "version");
            let avail = is_newer(code, &version, cur);
            r.insert("available".into(), Value::Bool(avail));
            r.insert("current".into(), cur.to_json());
            out.insert("last".into(), Value::Object(r));
        }
    }
    org_json::to_string(&Value::Object(out))
}

/// `UpdateChecker.maybeAutoCheck` gate: auto enabled and the last check is
/// missing, old enough, or in the future (`last > now` also runs).
pub fn should_auto_check(auto_enabled: bool, last_check_ms: i64, now_ms: i64) -> bool {
    if !auto_enabled {
        return false;
    }
    if last_check_ms <= now_ms && now_ms - last_check_ms < MIN_INTERVAL_MS {
        return false;
    }
    true
}

/// `UpdateChecker.notifyAvailable` gate: once per version, and only while
/// the app is not on screen (`resumed == false`).
pub fn should_notify(
    seen_code: i64,
    seen_version: &str,
    code: i64,
    version: &str,
    resumed: bool,
) -> bool {
    if seen_code > code || (seen_code == code && version == seen_version) {
        return false;
    }
    !resumed
}

/// What `UpdateChecker.syncJob` does for the current state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobAction {
    /// Auto check off: `JobScheduler.cancel(JOB_ID)`.
    Cancel,
    /// An existing pending job keeps its schedule.
    Keep,
    /// Schedule the persisted, periodic network-any job.
    Schedule,
}

/// `UpdateChecker.syncJob` decision.
pub fn sync_job_action(auto_enabled: bool, pending_job_exists: bool) -> JobAction {
    if !auto_enabled {
        JobAction::Cancel
    } else if pending_job_exists {
        JobAction::Keep
    } else {
        JobAction::Schedule
    }
}

/// One failed address in `fetchFirst`'s error list.
pub fn format_fetch_error(address: &str, via_proxy: bool, error: &str) -> String {
    format!(
        "{}{}: {}",
        if via_proxy { "proxy " } else { "" },
        host_of(address),
        error
    )
}

/// `fetchFirst` throws `IOException(errors.join("; "))` when every address
/// failed.
pub fn join_fetch_errors(errors: &[String]) -> String {
    errors.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn abis(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn body() -> String {
        r#"{
            "version": " v3.3 ",
            "versionCode": 201,
            "zipUrl": "https://example.com/app-universal.apk",
            "arch": {
                "arm64-v8a": "https://example.com/app-arm64.apk",
                "armeabi-v7a": "http://example.com/app-arm.apk",
                "x86_64": "  https://example.com/app-x86_64.apk  "
            },
            "changelog": "https://raw.githubusercontent.com/vincentng295/Magic_V2Ray/main/CHANGELOG.md",
            "notes": "  Fixes & polish  "
        }"#
        .to_string()
    }

    #[test]
    fn feed_urls_and_mirrors_for_stable_and_alpha() {
        assert_eq!(
            update_urls("v3.2"),
            vec![
                UPDATE_URL.to_string(),
                format!("{MIRROR_PREFIX}{UPDATE_URL}")
            ]
        );
        let alpha = update_urls("x-alpha-build-abc123");
        assert_eq!(alpha[0], ALPHA_UPDATE_URL);
        assert_eq!(alpha[1], format!("{MIRROR_PREFIX}{ALPHA_UPDATE_URL}"));
        // Prefix must match at the start only.
        assert_eq!(update_urls("v3.2-x-alpha-build-abc")[0], UPDATE_URL);

        assert_eq!(
            mirrors("https://raw.githubusercontent.com/a/b/c"),
            vec![
                "https://raw.githubusercontent.com/a/b/c".to_string(),
                "https://gh-proxy.com/https://raw.githubusercontent.com/a/b/c".to_string()
            ]
        );
        assert_eq!(
            mirrors("https://example.com/CHANGELOG.md"),
            vec!["https://example.com/CHANGELOG.md".to_string()]
        );
    }

    #[test]
    fn https_or_empty_matches_regex() {
        assert_eq!(https_or_empty(Some(" https://a.b/c ")), "https://a.b/c");
        assert_eq!(https_or_empty(Some("HTTPS://A.B/C")), "HTTPS://A.B/C");
        assert_eq!(https_or_empty(Some("https://")), "");
        assert_eq!(https_or_empty(Some("http://a.b/c")), "");
        assert_eq!(https_or_empty(Some("https://a b")), "");
        assert_eq!(https_or_empty(Some("https://a'b")), "");
        assert_eq!(https_or_empty(Some("https://a\"b")), "");
        assert_eq!(https_or_empty(Some("javascript:alert(1)")), "");
        assert_eq!(https_or_empty(Some("")), "");
        assert_eq!(https_or_empty(None), "");
        assert_eq!(https_or_empty(Some("https://a.b/c\nx")), "");
    }

    #[test]
    fn no_cache_url_adds_query_before_fragment() {
        assert_eq!(
            no_cache_url("https://a.b/update.json", 1700000000000),
            "https://a.b/update.json?nocache=1700000000000"
        );
        assert_eq!(
            no_cache_url("https://a.b/update.json?x=1", 42),
            "https://a.b/update.json?x=1&nocache=42"
        );
        assert_eq!(
            no_cache_url("https://a.b/update.json#frag", 42),
            "https://a.b/update.json?nocache=42#frag"
        );
        assert_eq!(
            no_cache_url("https://a.b/update.json?x=1#frag", 42),
            "https://a.b/update.json?x=1&nocache=42#frag"
        );
        // Query marker only counts before the fragment.
        assert_eq!(
            no_cache_url("https://a.b/u#x?y", 7),
            "https://a.b/u?nocache=7#x?y"
        );
        assert_eq!(
            host_of("https://raw.githubusercontent.com/a/b"),
            "raw.githubusercontent.com"
        );
        assert_eq!(host_of("not a url"), "not a url");
    }

    #[test]
    fn parse_update_json_selects_abi_in_supported_order() {
        let m = parse_update_json(&body(), &abis(&["armeabi-v7a", "arm64-v8a"])).unwrap();
        assert_eq!(m.version_code, 201);
        assert_eq!(m.version, "v3.3");
        // armeabi-v7a matches first, but its http URL is rejected: arm64-v8a is used next.
        assert_eq!(m.url, "https://example.com/app-arm64.apk");
        assert_eq!(m.universal_url, "https://example.com/app-universal.apk");
        assert_eq!(
            m.changelog,
            "https://raw.githubusercontent.com/vincentng295/Magic_V2Ray/main/CHANGELOG.md"
        );
        assert_eq!(m.notes, "Fixes & polish");

        // x86_64 entry has surrounding spaces -> trimmed and accepted.
        let m = parse_update_json(&body(), &abis(&["x86_64"])).unwrap();
        assert_eq!(m.url, "https://example.com/app-x86_64.apk");

        // No ABI match -> universal URL; no zipUrl either -> empty.
        let m = parse_update_json(&body(), &abis(&["mips"])).unwrap();
        assert_eq!(m.url, "https://example.com/app-universal.apk");
        let m = parse_update_json(r#"{"version":"v1","versionCode":1}"#, &[]).unwrap();
        assert_eq!(m.url, "");
        assert_eq!(m.universal_url, "");
        assert_eq!(m.changelog, "");
        assert_eq!(m.notes, "");
    }

    #[test]
    fn parse_update_json_rejects_bad_manifests() {
        let e = parse_update_json(r#"{"versionCode":201}"#, &[]).unwrap_err();
        assert_eq!(e, "update.json has no version");
        let e = parse_update_json(r#"{"version":"v1","versionCode":0}"#, &[]).unwrap_err();
        assert_eq!(e, "update.json has no version");
        let e = parse_update_json(r#"{"version":"  ","versionCode":5}"#, &[]).unwrap_err();
        assert_eq!(e, "update.json has no version");
        let e = parse_update_json(r#"{"version":"v1","versionCode":"abc"}"#, &[]).unwrap_err();
        assert_eq!(e, "update.json has no version");
        assert!(parse_update_json("not json", &[]).is_err());
        assert!(parse_update_json("[]", &[]).is_err());
        // Numeric strings are accepted by optInt/optString's numeric handling.
        let m = parse_update_json(r#"{"version":3,"versionCode":"201"}"#, &[]).unwrap();
        assert_eq!(m.version, "3");
        assert_eq!(m.version_code, 201);
    }

    #[test]
    fn is_newer_rules() {
        let cur = CurrentVersion::new("v3.2", 199);
        assert!(is_newer(201, "v3.3", &cur));
        assert!(!is_newer(198, "v3.4", &cur));
        assert!(!is_newer(199, "v3.2", &cur), "same code and name");
        assert!(
            is_newer(199, "x-alpha-build-b", &cur),
            "same code, other alpha"
        );
        let alpha = CurrentVersion::new("x-alpha-build-aaa", 199);
        assert!(is_newer(199, "x-alpha-build-bbb", &alpha));
        assert!(!is_newer(199, "x-alpha-build-aaa", &alpha));
        assert!(
            !is_newer(199, "", &alpha),
            "empty version never newer on equal code"
        );
        let unnamed = CurrentVersion::new("  ", 199);
        assert!(
            !is_newer(199, "v1", &unnamed),
            "empty installed name never newer"
        );
        // The installed name is trimmed before comparison.
        let padded = CurrentVersion::new(" v3.2 ", 199);
        assert!(!is_newer(199, "v3.2", &padded));
    }

    #[test]
    fn check_result_shape_notes_and_key_order() {
        let cur = CurrentVersion::new("v3.2", 199);
        let mut fetched: Vec<(Vec<String>, usize)> = Vec::new();
        let mut fetch = |addrs: &[String], max: usize| {
            fetched.push((addrs.to_vec(), max));
            Some("  # Changelog\n\n- item  ".to_string())
        };
        let res = evaluate_check(
            &body(),
            &abis(&["arm64-v8a"]),
            &cur,
            1_700_000_000_000,
            &mut fetch,
        );
        assert!(fetched.is_empty(), "inline notes win over fetching");
        let keys: Vec<&str> = res
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            vec![
                "ok",
                "available",
                "version",
                "versionCode",
                "url",
                "universalUrl",
                "changelog",
                "notes",
                "checkedAt",
                "current"
            ]
        );
        assert_eq!(res["ok"], true);
        assert_eq!(res["available"], true);
        assert_eq!(res["version"], "v3.3");
        assert_eq!(res["versionCode"], 201);
        assert_eq!(res["url"], "https://example.com/app-arm64.apk");
        assert_eq!(res["universalUrl"], "https://example.com/app-universal.apk");
        assert_eq!(res["notes"], "Fixes & polish");
        assert_eq!(res["checkedAt"], 1_700_000_000_000i64);
        assert_eq!(res["current"], json!({"name": "v3.2", "code": 199}));

        // No inline notes -> changelog fetched through mirrors, trimmed, capped.
        let no_notes = body().replace("\"notes\": \"  Fixes & polish  \"", "\"notes\": \"\"");
        let mut fetch = |addrs: &[String], max: usize| {
            fetched.push((addrs.to_vec(), max));
            Some(format!("  {}  ", "a".repeat(MAX_NOTES_CHARS + 10)))
        };
        let res = evaluate_check(&no_notes, &abis(&["arm64-v8a"]), &cur, 5, &mut fetch);
        assert_eq!(res["notes"].as_str().unwrap().len(), MAX_NOTES_CHARS);
        assert_eq!(fetched.len(), 1);
        assert_eq!(fetched[0].1, MAX_NOTES_BYTES);
        assert_eq!(fetched[0].0.len(), 2);
        assert_eq!(fetched[0].0[0], res["changelog"].as_str().unwrap());
        assert!(fetched[0].0[1].starts_with(MIRROR_PREFIX));

        // Not available -> notes empty and nothing fetched.
        let mut calls = 0;
        let mut fetch = |_: &[String], _: usize| {
            calls += 1;
            Some("unused".into())
        };
        let res = evaluate_check(
            &no_notes,
            &[],
            &CurrentVersion::new("v3.3", 201),
            5,
            &mut fetch,
        );
        assert_eq!(res["available"], false);
        assert_eq!(res["notes"], "");
        assert_eq!(calls, 0);

        // Fetch failure -> notes "" and check still ok.
        let mut fetch = |_: &[String], _: usize| None;
        let res = evaluate_check(&no_notes, &[], &cur, 5, &mut fetch);
        assert_eq!(res["ok"], true);
        assert_eq!(res["notes"], "");
    }

    #[test]
    fn error_results_and_re_evaluation_helpers() {
        let cur = CurrentVersion::new("v3.2", 199);
        let err = evaluate_check("not json", &[], &cur, 1, &mut |_, _| None);
        assert_eq!(err["ok"], false);
        assert_eq!(err["current"], json!({"name": "v3.2", "code": 199}));
        assert!(err["error"].is_string());
        let keys: Vec<&str> = err
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, vec!["ok", "error", "current"]);

        let ok_text = {
            let res = evaluate_check(&body(), &[], &cur, 1, &mut |_, _| None);
            org_json::to_string(&res)
        };
        assert_eq!(
            apk_urls(Some(&ok_text)),
            vec!["https://example.com/app-universal.apk".to_string()]
        );
        // url + universalUrl distinct -> both, in order.
        let last = r#"{"url":"https://a/arm64.apk","universalUrl":"https://a/all.apk","versionCode":201,"version":"v3.3"}"#;
        assert_eq!(
            apk_urls(Some(last)),
            vec![
                "https://a/arm64.apk".to_string(),
                "https://a/all.apk".to_string()
            ]
        );
        assert_eq!(
            apk_urls(Some(
                r#"{"url":"http://bad","universalUrl":"https://a/all.apk"}"#
            )),
            vec!["https://a/all.apk"]
        );
        assert!(apk_urls(None).is_empty());
        assert!(apk_urls(Some("")).is_empty());
        assert!(apk_urls(Some("bad")).is_empty());
        assert_eq!(last_version_code(Some(last)), 201);
        assert_eq!(last_version_code(Some("[1]")), 0);
        assert_eq!(last_version_code(None), 0);
        assert_eq!(last_version_code(Some("bad")), 0);

        // info: cached result re-evaluated against the installed version.
        let info = info_json(&cur, Some(last));
        let v = crate::remote_json::parse(&info).unwrap();
        assert_eq!(v["current"], json!({"name": "v3.2", "code": 199}));
        assert_eq!(v["last"]["available"], true);
        assert_eq!(v["last"]["current"], json!({"name": "v3.2", "code": 199}));
        assert_eq!(v["last"]["url"], "https://a/arm64.apk");
        // Installed version now equals the cached one -> no longer available.
        let info = info_json(&CurrentVersion::new("v3.3", 201), Some(last));
        let v = crate::remote_json::parse(&info).unwrap();
        assert_eq!(v["last"]["available"], false);
        // No / broken cache -> only current.
        let info = info_json(&cur, None);
        assert_eq!(
            crate::remote_json::parse(&info).unwrap(),
            json!({"current": {"name": "v3.2", "code": 199}})
        );
        let info = info_json(&cur, Some("bad"));
        assert_eq!(
            crate::remote_json::parse(&info).unwrap(),
            json!({"current": {"name": "v3.2", "code": 199}})
        );
    }

    #[test]
    fn auto_check_notification_and_job_decisions() {
        let now = 1_000_000_000_000i64;
        assert!(!should_auto_check(false, 0, now));
        assert!(should_auto_check(true, 0, now));
        assert!(!should_auto_check(true, now - MIN_INTERVAL_MS + 1, now));
        assert!(should_auto_check(true, now - MIN_INTERVAL_MS, now));
        assert!(!should_auto_check(true, now, now), "just checked: skipped");
        // Clock went backwards (last in the future): run.
        assert!(should_auto_check(true, now + 5, now));

        assert!(should_notify(0, "", 201, "v3.3", false));
        assert!(!should_notify(0, "", 201, "v3.3", true), "app on screen");
        assert!(should_notify(200, "v3.2", 201, "v3.3", false));
        assert!(
            !should_notify(201, "v3.3", 201, "v3.3", false),
            "already notified"
        );
        assert!(should_notify(
            201,
            "x-alpha-build-a",
            201,
            "x-alpha-build-b",
            false
        ));
        assert!(
            !should_notify(202, "v3.4", 201, "v3.3", false),
            "newer code already notified"
        );
        assert!(should_notify(200, "v3.2", 200, "x-alpha-build-b", false));

        assert_eq!(sync_job_action(false, false), JobAction::Cancel);
        assert_eq!(sync_job_action(false, true), JobAction::Cancel);
        assert_eq!(sync_job_action(true, true), JobAction::Keep);
        assert_eq!(sync_job_action(true, false), JobAction::Schedule);
        assert_eq!(JOB_ID, 0x4d56);
        assert_eq!(MIN_INTERVAL_MS, 43_200_000);
        assert_eq!(JOB_PERIOD_MS, 86_400_000);
    }

    #[test]
    fn fetch_error_listing_matches_fetch_first() {
        assert_eq!(
            format_fetch_error(
                "https://raw.githubusercontent.com/a/u.json",
                false,
                "HTTP 404"
            ),
            "raw.githubusercontent.com: HTTP 404"
        );
        assert_eq!(
            format_fetch_error("https://gh-proxy.com/https://x/u.json", true, "timeout"),
            "proxy gh-proxy.com: timeout"
        );
        assert_eq!(
            join_fetch_errors(&["a: 1".into(), "b: 2".into()]),
            "a: 1; b: 2"
        );
        assert_eq!(join_fetch_errors(&[]), "");
    }
}
