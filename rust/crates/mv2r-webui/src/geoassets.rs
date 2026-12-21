//! `geoassets.js`: Routing settings > "Geo databases" management
//! (`<DATADIR>/location_assets/*.dat`: list, import, download, rename,
//! remove, bundled-file reseed).
//!
//! The pure helpers (size/date formatting, list parsing, name/URL validation,
//! shell command builders, result classification, row subtitles) are
//! host-testable and checked against the reference JS by
//! `rust/tools/webui-oracle.mjs`. The wasm glue (`mod web`) drives the DOM,
//! `execShellAsync`, `httpDownload`, `showConfirm`, `ksu.importGeoFile` and
//! `_forceRestart` exactly like the original IIFE.
//!
//! Globals exported to the page (same names as the original JS):
//! `geoImport`, `geoDownload`, `geoOpenDownload`, `geoCloseDownload`,
//! `geoRefresh` (plus the `switchTab` wrapper installed by [`init`]).

use regex::Regex;
use std::sync::OnceLock;
use wasm_bindgen::prelude::*;

pub const NAME_RE: &str = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.dat$";

fn name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(NAME_RE).expect("valid geo name regex"))
}

/// File locations used by the command builders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoPaths {
    pub moddir: String,
    pub geo_dir: String,
}

impl GeoPaths {
    pub fn new(moddir: &str, datadir: &str) -> Self {
        GeoPaths {
            moddir: moddir.to_string(),
            geo_dir: format!("{datadir}/location_assets"),
        }
    }
}

/// JS regex `$` also matches before a single trailing newline.
fn js_anchor_test(re: &Regex, s: &str) -> bool {
    if re.is_match(s) {
        return true;
    }
    if let Some(stripped) = s.strip_suffix('\n') {
        return re.is_match(stripped);
    }
    false
}

/// `NAME_RE.test(name)`.
pub fn valid_name(name: &str) -> bool {
    js_anchor_test(name_re(), name)
}

/// JS `Number.prototype.toFixed(1)` for finite values (round half toward +∞
/// as the ECMAScript spec's "pick the larger n" rule does).
pub fn to_fixed_1(n: f64) -> String {
    if !n.is_finite() {
        return mv2r_core::util::js_number_to_string(n);
    }
    let scaled = n * 10.0;
    let floor = scaled.floor();
    let rounded = if scaled - floor >= 0.5 {
        floor + 1.0
    } else {
        floor
    };
    let neg = rounded < 0.0 || (rounded == 0.0 && n < 0.0);
    let abs = rounded.abs();
    let abs_int = abs as i128;
    let whole = abs_int / 10;
    let frac = abs_int % 10;
    format!("{}{}.{}", if neg { "-" } else { "" }, whole, frac)
}

/// `fmtSize(n)`: `n = Number(n) || 0`; MB with one decimal, rounded KB, or B.
pub fn fmt_size_js(n: f64) -> String {
    let n = if n == 0.0 || n.is_nan() { 0.0 } else { n };
    if n >= 1048576.0 {
        format!("{} MB", to_fixed_1(n / 1048576.0))
    } else if n >= 1024.0 {
        format!(
            "{} KB",
            mv2r_core::util::js_number_to_string((n / 1024.0).round())
        )
    } else {
        format!("{} B", mv2r_core::util::js_number_to_string(n))
    }
}

/// `fmtSize(string)` (the list rows carry the size as a string).
pub fn fmt_size_str(s: &str) -> String {
    let n = mv2r_core::util::parse_js_number(s).unwrap_or(f64::NAN);
    fmt_size_js(n)
}

/// Days-from-civil / civil-from-days (Howard Hinnant's algorithms).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

/// `fmtDate(sec)` using an explicit local-timezone offset in minutes
/// (`Date.prototype.getTimezoneOffset()` convention: UTC = local + offset).
pub fn fmt_date_with_offset(sec: &str, offset_minutes: i32) -> String {
    // `if (isNaN(d.getTime()) || !sec) return '';`
    if sec.is_empty() {
        return String::new();
    }
    let num = mv2r_core::util::parse_js_number(sec).unwrap_or(f64::NAN);
    let x = if num == 0.0 || num.is_nan() { 0.0 } else { num };
    if !x.is_finite() {
        return String::new();
    }
    let ms = x * 1000.0 - offset_minutes as f64 * 60000.0;
    if !ms.is_finite() || ms.abs() > 8.64e15 {
        return String::new();
    }
    let days = (ms / 86_400_000.0).floor() as i64;
    let (y, m, d) = civil_from_days(days);
    format!("{y}-{m:02}-{d:02}")
}

/// `fmtDate(sec)` for UTC (host-test / oracle with `TZ=UTC`).
pub fn fmt_date_utc(sec: &str) -> String {
    fmt_date_with_offset(sec, 0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoRow {
    pub name: String,
    pub size: String,
    pub mtime: String,
    pub bundled: bool,
}

/// `list()` output parsing: `name|size|mtime|link`, `*.new` and malformed
/// lines skipped.
pub fn parse_list_rows(out: &str) -> Vec<GeoRow> {
    let mut rows = Vec::new();
    for line in out.split('\n') {
        let line = mv2r_core::util::js_trim(line);
        let p: Vec<&str> = line.split('|').collect();
        if p.len() == 4 && valid_name(p[0]) {
            rows.push(GeoRow {
                name: p[0].to_string(),
                size: p[1].to_string(),
                mtime: p[2].to_string(),
                bundled: p[3] == "1",
            });
        }
    }
    rows
}

/// `fmtSize` + `fmtDate` subtitle of a row (the third part is empty for
/// bundled files; falsy parts are dropped and the rest joined with ` · `).
pub fn row_subtitle(row: &GeoRow, lang: &str, offset_minutes: i32) -> String {
    let kind = if row.bundled {
        crate::i18n::lookup(lang, "geo_bundled")
    } else {
        crate::i18n::lookup(lang, "geo_custom")
    };
    let size = fmt_size_str(&row.size);
    let date = if row.bundled {
        String::new()
    } else {
        fmt_date_with_offset(&row.mtime, offset_minutes)
    };
    [kind, size, date]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" · ")
}

// ---------------------------------------------------------------------------
// Validation / rename / download helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenameName {
    /// Fails `NAME_RE` (show `geo_err_name`).
    Invalid,
    /// Same as the old name: success without running any command.
    Same,
    /// New normalized name.
    Renamed(String),
}

/// Normalizes a rename target: trims, appends `.dat` when missing (and the
/// value is non-empty), then validates.
pub fn normalize_rename_name(old_name: &str, new_name: &str) -> RenameName {
    let trimmed = mv2r_core::util::js_trim(new_name);
    let mut name = trimmed.to_string();
    if !name.is_empty() && !name.to_lowercase().ends_with(".dat") {
        name.push_str(".dat");
    }
    if !valid_name(&name) {
        return RenameName::Invalid;
    }
    if name == old_name {
        return RenameName::Same;
    }
    RenameName::Renamed(name)
}

/// `/^https?:\/\/[^\s'"`$\\]+$/i`.
pub fn valid_download_url(url: &str) -> bool {
    let rest = if url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://") {
        &url[8..]
    } else if url.len() >= 7 && url[..7].eq_ignore_ascii_case("http://") {
        &url[7..]
    } else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    rest.chars().all(|c| {
        !mv2r_core::util::is_js_whitespace(c) && !matches!(c, '\'' | '"' | '`' | '$' | '\\')
    })
}

/// Target file name of a download URL: query/fragment dropped, last path
/// segment.
pub fn download_target(url: &str) -> String {
    let cut = url.find(['?', '#']).unwrap_or(url.len());
    let base = &url[..cut];
    base.rsplit('/').next().unwrap_or("").to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadOutcome {
    Ok,
    FailFormat,
    FailSize,
    FailOther,
}

/// Classification of the shell output of the download move command.
pub fn classify_download_out(out: &str) -> DownloadOutcome {
    if out.contains("OK") && !out.contains("FAIL") {
        DownloadOutcome::Ok
    } else if out.contains("FAIL_FORMAT") {
        DownloadOutcome::FailFormat
    } else if out.contains("FAIL_SIZE") {
        DownloadOutcome::FailSize
    } else {
        DownloadOutcome::FailOther
    }
}

/// i18n key of the download failure toast.
pub fn download_error_key(outcome: &DownloadOutcome) -> &'static str {
    match outcome {
        DownloadOutcome::FailFormat => "geo_err_format",
        DownloadOutcome::FailSize => "geo_err_size",
        _ => "geo_err_download",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenameOutcome {
    Exists,
    Fail,
    Ok,
}

/// Classification of the rename shell output (`EXISTS`, then `OK`).
pub fn classify_rename_out(out: &str) -> RenameOutcome {
    if out.contains("EXISTS") {
        RenameOutcome::Exists
    } else if !out.contains("OK") {
        RenameOutcome::Fail
    } else {
        RenameOutcome::Ok
    }
}

// ---------------------------------------------------------------------------
// Shell command builders
// ---------------------------------------------------------------------------

fn shq(s: &str) -> String {
    crate::paths::sh_quote(s)
}

/// `reseedScript(name)`: copies the bundled geoip.dat / geosite.dat back.
pub fn reseed_script(name: &str, paths: &GeoPaths) -> String {
    if name != "geoip.dat" && name != "geosite.dat" {
        return String::new();
    }
    let d = shq(&paths.geo_dir);
    let n = shq(name);
    let t = shq(&format!("{}/{}.new", paths.geo_dir, name));
    format!(
        "cp {} {} && chmod 644 {} && chown 0:0 {} 2>/dev/null; chcon u:object_r:system_file:s0 {} 2>/dev/null; mv -f {} {}/{} 2>/dev/null\n",
        shq(&format!("{}/bin/{}", paths.moddir, name)),
        t,
        t,
        t,
        t,
        t,
        d,
        n
    )
}

/// `list()`'s shell command.
pub fn list_cmd(paths: &GeoPaths) -> String {
    let bin = shq(&format!("{}/bin/", paths.moddir));
    format!(
        "cd {} 2>/dev/null || exit 0\nfor f in *.dat; do\n  [ -e \"$f\" ] || continue\n  b=0; [ -f {}\"$f\" ] && cmp -s \"$f\" {}\"$f\" && b=1\n  s=$(stat -L -c %s \"$f\" 2>/dev/null); m=$(stat -L -c %Y \"$f\" 2>/dev/null)\n  echo \"$f|$s|$m|$b\"\ndone",
        shq(&paths.geo_dir),
        bin,
        bin
    )
}

/// `remove(name)`'s shell command.
pub fn remove_cmd(name: &str, paths: &GeoPaths) -> String {
    let d = shq(&paths.geo_dir);
    let n = shq(name);
    format!("rm -f {}/{}\n{}echo ok", d, n, reseed_script(name, paths))
}

/// `rename(old, new)`'s shell command.
pub fn rename_cmd(old_name: &str, new_name: &str, paths: &GeoPaths) -> String {
    let d = shq(&paths.geo_dir);
    let n = shq(new_name);
    let o = shq(old_name);
    format!(
        "cd {} 2>/dev/null || {{ echo FAIL; exit 0; }}\n[ -e {} ] || [ -L {} ] && {{ echo EXISTS; exit 0; }}\nmv {} {} && echo OK || echo FAIL\n{}",
        d,
        n,
        n,
        o,
        n,
        reseed_script(old_name, paths)
    )
}

/// `download()`'s move-into-place shell command.
pub fn download_move_cmd(target: &str, src_path: &str, paths: &GeoPaths) -> String {
    let d = shq(&paths.geo_dir);
    let t = shq(&format!("{}/{}.new", paths.geo_dir, target));
    let f = shq(&format!("{}/{}", paths.geo_dir, target));
    let s = shq(src_path);
    format!(
        "umask 022\nmkdir -p {} && chmod 755 {}\ncp -f {} {} || {{ rm -f {} {}; echo FAIL_DL; exit 0; }}\nrm -f {}\n[ \"$(stat -c %s {} 2>/dev/null || echo 0)\" -ge 16 ] || {{ rm -f {}; echo FAIL_SIZE; exit 0; }}\n[ \"$(head -c1 {} | od -An -tx1 | tr -d ' ')\" = \"0a\" ] || {{ rm -f {}; echo FAIL_FORMAT; exit 0; }}\nchmod 644 {}; chown 0:0 {} 2>/dev/null; chcon u:object_r:system_file:s0 {} 2>/dev/null\nmv -f {} {} && echo OK || {{ rm -f {}; echo FAIL_MV; }}",
        d, d, s, t, s, t, s, t, t, t, t, t, t, t, t, f, t
    )
}

/// Helper used by the import callback: `code === 0` success; `err` is only
/// shown when it is not `'cancelled'`.
pub fn import_result_error(code: i64, err: &str) -> Option<&'static str> {
    if code == 0 {
        None
    } else if err != "cancelled" {
        Some("geo_toast_failed")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn size_formatting_matches_js_examples() {
        assert_eq!(fmt_size_js(0.0), "0 B");
        assert_eq!(fmt_size_js(512.0), "512 B");
        assert_eq!(fmt_size_js(1023.0), "1023 B");
        assert_eq!(fmt_size_js(1024.0), "1 KB");
        assert_eq!(fmt_size_js(1536.0), "2 KB");
        assert_eq!(fmt_size_js(1048576.0), "1.0 MB");
        assert_eq!(fmt_size_js(1572864.0), "1.5 MB");
        assert_eq!(fmt_size_str(""), "0 B");
        assert_eq!(fmt_size_str("abc"), "0 B");
        assert_eq!(fmt_size_str("2048"), "2 KB");
        assert_eq!(fmt_size_str("2097152"), "2.0 MB");
        assert_eq!(to_fixed_1(-0.04), "-0.0");
        assert_eq!(to_fixed_1(1.25), "1.3");
        assert_eq!(to_fixed_1(1.24), "1.2");
    }

    #[test]
    fn date_formatting_and_quirks() {
        assert_eq!(fmt_date_utc("1700000000"), "2023-11-14");
        assert_eq!(fmt_date_utc("0"), "1970-01-01");
        assert_eq!(fmt_date_utc(""), "");
        assert_eq!(fmt_date_utc("abc"), "1970-01-01");
        assert_eq!(fmt_date_utc("Infinity"), "");
        assert_eq!(fmt_date_with_offset("1700000000", -420), "2023-11-15");
        assert_eq!(fmt_date_with_offset("1700000000", 300), "2023-11-14");
    }

    #[test]
    fn list_rows_skip_temp_and_bad_lines() {
        let out = "geoip.dat|123|1700000000|1\r\ngeosite.dat|2048|1700000001|0\nfoo.dat.new|10|0|0\nbad name.dat|1|2|3\nshort|1\n\n";
        let rows = parse_list_rows(out);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "geoip.dat");
        assert!(rows[0].bundled);
        assert_eq!(rows[1].size, "2048");
        assert!(!rows[1].bundled);
        assert_eq!(row_subtitle(&rows[0], "en", 0), "bundled · 123 B");
        assert_eq!(
            row_subtitle(&rows[1], "en", 0),
            "custom · 2 KB · 2023-11-14"
        );
        assert_eq!(
            row_subtitle(&rows[1], "vi", 0),
            "tùy chỉnh · 2 KB · 2023-11-14"
        );
        let custom = GeoRow {
            name: "x.dat".into(),
            size: "1024".into(),
            mtime: "".into(),
            bundled: false,
        };
        assert_eq!(row_subtitle(&custom, "en", 0), "custom · 1 KB");
    }

    #[test]
    fn name_rename_url_rules() {
        assert!(valid_name("geoip.dat"));
        assert!(valid_name("a-b_c.1.dat"));
        assert!(!valid_name(".dat"));
        assert!(!valid_name("a.dat.new"));
        assert!(!valid_name("a/b.dat"));
        assert!(valid_name(&format!("{}.dat", "a".repeat(64))));
        assert!(!valid_name(&format!("{}.dat", "a".repeat(65))));

        assert_eq!(
            normalize_rename_name("geoip.dat", " foo "),
            RenameName::Renamed("foo.dat".into())
        );
        // JS keeps an upper-case `.DAT` suffix (the case-insensitive check sees
        // it) and then NAME_RE (case-sensitive) rejects it.
        assert_eq!(
            normalize_rename_name("geoip.dat", "FOO.DAT"),
            RenameName::Invalid
        );
        assert_eq!(
            normalize_rename_name("geoip.dat", "foo.DAT"),
            RenameName::Invalid
        );
        assert_eq!(
            normalize_rename_name("geoip.dat", "geoip.dat"),
            RenameName::Same
        );
        assert_eq!(normalize_rename_name("geoip.dat", ""), RenameName::Invalid);
        assert_eq!(
            normalize_rename_name("geoip.dat", "bad name"),
            RenameName::Invalid
        );

        assert!(valid_download_url("https://example.com/geoip.dat"));
        assert!(valid_download_url("HTTP://example.com/a?b=1"));
        assert!(!valid_download_url("ftp://example.com/a.dat"));
        assert!(!valid_download_url("https://example.com/a b.dat"));
        assert!(!valid_download_url("https://example.com/a'b.dat"));
        assert!(!valid_download_url("https://example.com/a$b.dat"));
        assert!(!valid_download_url("https://"));
        assert_eq!(
            download_target("https://example.com/x/geoip.dat?y=1#z"),
            "geoip.dat"
        );
        assert_eq!(
            download_target("https://example.com/geoip.dat"),
            "geoip.dat"
        );
    }

    #[test]
    fn commands_and_outcomes() {
        let paths = GeoPaths::new("/mod", "/data");
        assert_eq!(paths.geo_dir, "/data/location_assets");
        let reseed = reseed_script("geoip.dat", &paths);
        assert!(reseed.starts_with(
            "cp '/mod/bin/geoip.dat' '/data/location_assets/geoip.dat.new' && chmod 644 "
        ));
        assert!(reseed.ends_with("mv -f '/data/location_assets/geoip.dat.new' '/data/location_assets'/'geoip.dat' 2>/dev/null\n"));
        assert_eq!(reseed_script("custom.dat", &paths), "");
        assert!(list_cmd(&paths).starts_with("cd '/data/location_assets' 2>/dev/null || exit 0\n"));
        assert_eq!(parse_list_rows(&list_cmd(&paths)).len(), 0);
        assert!(rename_cmd("a.dat", "b.dat", &paths)
            .contains("mv 'a.dat' 'b.dat' && echo OK || echo FAIL"));
        assert!(download_move_cmd("x.dat", "/cache/dl", &paths)
            .contains("cp -f '/cache/dl' '/data/location_assets/x.dat.new'"));
        assert_eq!(classify_download_out("OK"), DownloadOutcome::Ok);
        assert_eq!(
            classify_download_out("FAIL_FORMAT"),
            DownloadOutcome::FailFormat
        );
        assert_eq!(
            classify_download_out("FAIL_SIZE"),
            DownloadOutcome::FailSize
        );
        assert_eq!(classify_download_out("FAIL_DL"), DownloadOutcome::FailOther);
        assert_eq!(classify_download_out("OK FAIL"), DownloadOutcome::FailOther);
        assert_eq!(classify_rename_out("EXISTS"), RenameOutcome::Exists);
        assert_eq!(classify_rename_out("FAIL"), RenameOutcome::Fail);
        assert_eq!(classify_rename_out("OK"), RenameOutcome::Ok);
        let _ = json!(null);
    }
}

// ---------------------------------------------------------------------------
// wasm32 DOM glue
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
pub mod web {
    use super::*;
    use crate::dom;
    use crate::i18n;
    use crate::js_async;
    use crate::paths::run_paths;
    use std::sync::Mutex;
    use wasm_bindgen::JsCast;

    static BUSY: Mutex<bool> = Mutex::new(false);
    static RAW_SWITCH_TAB: Mutex<Option<js_sys::Function>> = Mutex::new(None);

    fn paths() -> GeoPaths {
        let p = run_paths();
        GeoPaths::new(&p.moddir, &p.datadir)
    }

    fn busy() -> bool {
        *BUSY.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_busy(v: bool) {
        *BUSY.lock().unwrap_or_else(|e| e.into_inner()) = v;
    }

    fn toast(msg: &str, kind: &str) {
        if let Ok(f) = dom::global_prop("showToast").dyn_into::<js_sys::Function>() {
            let _ = dom::call_function(
                &f,
                &JsValue::UNDEFINED,
                &[JsValue::from_str(msg), JsValue::from_str(kind)],
            );
        }
    }

    fn toast_ok(key: &str, name: &str) {
        let msg = i18n::tr(key, &[("name", name)]);
        toast(&msg, "success");
    }

    fn toast_err(key: &str, params: &[(&str, &str)]) {
        let msg = i18n::tr(key, params);
        toast(&msg, "error");
    }

    fn local_offset_minutes() -> i32 {
        // new Date().getTimezoneOffset()
        let ctor = dom::global_prop("Date");
        let Ok(ctor) = ctor.dyn_into::<js_sys::Function>() else {
            return 0;
        };
        let Ok(date) = js_sys::Reflect::construct(&ctor, &js_sys::Array::new()) else {
            return 0;
        };
        dom::call_method(&date, "getTimezoneOffset", &[])
            .and_then(|v| v.as_f64())
            .map(|v| v as i32)
            .unwrap_or(0)
    }

    pub async fn list() -> Vec<GeoRow> {
        let out = js_async::exec_shell_async(&list_cmd(&paths())).await;
        parse_list_rows(&out)
    }

    fn set_checked_bool(el: &web_sys::Element, prop: &str, v: bool) {
        dom::set_bool_prop(el, prop, v);
    }

    pub async fn refresh() {
        let Some(box_el) = dom::el("geo-assets-list") else {
            return;
        };
        let rows = list().await;
        dom::set_text(&box_el, "");
        if rows.is_empty() {
            if let Some(e) = dom::create("div") {
                dom::set_class(&e, "routing-strategy-hint");
                dom::set_text(&e, &i18n::tr("geo_empty", &[]));
                dom::append(&box_el, &e);
            }
            return;
        }
        let offset = local_offset_minutes();
        let lang = i18n::effective_lang();
        for r in rows {
            let Some(row) = dom::create("div") else {
                continue;
            };
            dom::set_class(&row, "setting-item-row");
            let Some(lab) = dom::create("label") else {
                continue;
            };
            let Some(nm) = dom::create("span") else {
                continue;
            };
            dom::set_text(&nm, &r.name);
            let Some(sm) = dom::create("small") else {
                continue;
            };
            dom::set_text(&sm, &row_subtitle(&r, &lang, offset));
            dom::append(&lab, &nm);
            dom::append(&lab, &sm);
            dom::append(&row, &lab);
            if !r.bundled {
                let Some(rn) = dom::create("button") else {
                    continue;
                };
                dom::set_prop(&rn, "type", JsValue::from_str("button"));
                dom::set_class(&rn, "btn btn-secondary");
                dom::set_text(&rn, &i18n::tr("geo_btn_rename", &[]));
                let row_c = row.clone();
                let name_c = r.name.clone();
                let onclick = wasm_bindgen::closure::Closure::once_into_js(move || {
                    start_rename(&row_c, &name_c);
                });
                dom::set_prop(&rn, "onclick", onclick);
                dom::append(&row, &rn);
                let Some(b) = dom::create("button") else {
                    continue;
                };
                dom::set_prop(&b, "type", JsValue::from_str("button"));
                dom::set_class(&b, "btn btn-secondary");
                dom::set_text(&b, &i18n::tr("geo_btn_delete", &[]));
                let name_d = r.name.clone();
                let onclick = wasm_bindgen::closure::Closure::once_into_js(move || {
                    js_async::spawn(remove(name_d.clone()));
                });
                dom::set_prop(&b, "onclick", onclick);
                dom::append(&row, &b);
            }
            dom::append(&box_el, &row);
        }
    }

    async fn offer_restart() {
        let moddir = paths().moddir;
        let status = js_async::exec_shell_async(&format!(
            "{moddir}/bin/xhuskydg_helper proxy_control status"
        ))
        .await;
        if status != "running" {
            return;
        }
        if !js_async::show_confirm(&i18n::tr("geo_confirm_restart", &[])).await {
            return;
        }
        if let Ok(f) = dom::global_prop("showLoading").dyn_into::<js_sys::Function>() {
            let _ = dom::call_function(
                &f,
                &JsValue::UNDEFINED,
                &[JsValue::from_str(&i18n::tr("toast_reload_xray", &[]))],
            );
        }
        let Ok(f) = dom::global_prop("_forceRestart").dyn_into::<js_sys::Function>() else {
            return;
        };
        let options = js_sys::Object::new();
        dom::set_bool_prop(&options, "onlyIfRunning", true);
        let on_done = wasm_bindgen::closure::Closure::once_into_js(move || {
            js_async::spawn(refresh());
        });
        let _ = dom::call_function(&f, &JsValue::UNDEFINED, &[options.into(), on_done]);
    }

    pub fn import_file() {
        if busy() {
            return;
        }
        let ksu = dom::ksu();
        let has_import = ksu
            .as_ref()
            .map(|k| dom::has_method(k, "importGeoFile"))
            .unwrap_or(false);
        if !has_import {
            toast_err("geo_toast_failed", &[("err", "unsupported")]);
            return;
        }
        set_busy(true);
        let now = js_sys::Date::now() as i64;
        let cb = format!("geoImportCb_{now}");
        let cb_name = cb.clone();
        let closure = wasm_bindgen::closure::Closure::once_into_js(
            move |code: JsValue, name: JsValue, err: JsValue| {
                let g = dom::global();
                let _ = js_sys::Reflect::delete_property(&g, &JsValue::from_str(&cb_name));
                set_busy(false);
                let code_num = dom::to_number_js(&code);
                let err_s = if err.is_undefined() || err.is_null() {
                    String::new()
                } else {
                    dom::js_to_string(&err)
                };
                if code_num == 0.0 {
                    let name_s = dom::js_to_string(&name);
                    toast_ok("geo_toast_imported", &name_s);
                    js_async::spawn(refresh());
                    js_async::spawn(offer_restart());
                } else if err_s != "cancelled" {
                    toast_err("geo_toast_failed", &[("err", &err_s)]);
                }
            },
        );
        dom::set_prop(&dom::global(), &cb, closure);
        if let Some(k) = ksu {
            let _ = dom::call_method(
                &k,
                "importGeoFile",
                &[JsValue::from_str(""), JsValue::from_str(&cb)],
            );
        }
    }

    pub async fn remove(name: String) {
        if !valid_name(&name) {
            return;
        }
        let msg = i18n::tr("geo_confirm_delete", &[("name", &name)]);
        if !js_async::show_confirm(&msg).await {
            return;
        }
        let _ = js_async::exec_shell_async(&remove_cmd(&name, &paths())).await;
        toast_ok("geo_toast_deleted", &name);
        refresh().await;
        js_async::spawn(offer_restart());
    }

    pub async fn rename(old_name: &str, new_name: &str) -> bool {
        let target = match normalize_rename_name(old_name, new_name) {
            RenameName::Invalid => {
                toast_err("geo_err_name", &[]);
                return false;
            }
            RenameName::Same => return true,
            RenameName::Renamed(n) => n,
        };
        let out = js_async::exec_shell_async(&rename_cmd(old_name, &target, &paths())).await;
        match classify_rename_out(&out) {
            RenameOutcome::Exists => {
                toast_err("geo_err_exists", &[("name", &target)]);
                false
            }
            RenameOutcome::Fail => {
                toast_err("geo_toast_failed", &[("err", "rename")]);
                false
            }
            RenameOutcome::Ok => {
                toast_ok("geo_toast_renamed", &target);
                refresh().await;
                js_async::spawn(offer_restart());
                true
            }
        }
    }

    fn start_rename(row: &web_sys::Element, name: &str) {
        dom::set_text(row, "");
        let Some(inp) = dom::create("input") else {
            return;
        };
        dom::set_prop(&inp, "type", JsValue::from_str("text"));
        dom::set_value(&inp, name);
        dom::set_style(&inp, "flex", "1");
        dom::set_style(&inp, "minWidth", "120px");
        dom::set_prop(&inp, "autocapitalize", JsValue::from_str("off"));
        dom::set_bool_prop(&inp, "spellcheck", false);
        let Some(ok) = dom::create("button") else {
            return;
        };
        dom::set_prop(&ok, "type", JsValue::from_str("button"));
        dom::set_class(&ok, "btn btn-primary");
        dom::set_text(&ok, &i18n::tr("confirm_ok", &[]));
        let Some(no) = dom::create("button") else {
            return;
        };
        dom::set_prop(&no, "type", JsValue::from_str("button"));
        dom::set_class(&no, "btn btn-secondary");
        dom::set_text(&no, &i18n::tr("confirm_cancel", &[]));
        dom::set_style(row, "gap", "6px");
        dom::append(row, &inp);
        dom::append(row, &ok);
        dom::append(row, &no);

        let old_for_ok = name.to_string();
        let inp_for_ok = inp.clone();
        let on_ok = wasm_bindgen::closure::Closure::once_into_js(move || {
            let old = old_for_ok.clone();
            let inp = inp_for_ok.clone();
            js_async::spawn(async move {
                let v = dom::get_value(&inp);
                if !rename(&old, &v).await {
                    dom::focus(&inp);
                }
            });
        });
        dom::set_prop(&ok, "onclick", on_ok);
        let on_no = wasm_bindgen::closure::Closure::once_into_js(move || {
            js_async::spawn(refresh());
        });
        dom::set_prop(&no, "onclick", on_no);
        let old_for_key = name.to_string();
        let inp_for_key = inp.clone();
        let on_key = wasm_bindgen::closure::Closure::<dyn FnMut(web_sys::Event)>::new(
            move |e: web_sys::Event| {
                let key = dom::string_prop(&e, "key");
                if key == "Enter" {
                    let old = old_for_key.clone();
                    let inp = inp_for_key.clone();
                    js_async::spawn(async move {
                        let v = dom::get_value(&inp);
                        if !rename(&old, &v).await {
                            dom::focus(&inp);
                        }
                    });
                } else if key == "Escape" {
                    js_async::spawn(refresh());
                }
            },
        );
        let key_fn: &JsValue = on_key.as_ref().unchecked_ref();
        dom::set_prop(&inp, "onkeydown", key_fn.clone());
        on_key.forget();
        dom::focus(&inp);
        dom::select(&inp);
    }

    pub fn open_download() {
        if let Some(inp) = dom::el("geo-dl-url") {
            dom::set_value(&inp, "");
        }
        if let Some(m) = dom::el("geo-download-modal") {
            dom::set_display(&m, "block");
        }
    }

    pub fn close_download() {
        if let Some(m) = dom::el("geo-download-modal") {
            dom::set_display(&m, "none");
        }
    }

    pub async fn download() {
        if busy() {
            return;
        }
        let url = dom::el("geo-dl-url")
            .map(|e| dom::get_value(&e))
            .unwrap_or_default();
        let url = mv2r_core::util::js_trim(&url);
        if !valid_download_url(url) {
            toast_err("geo_err_url", &[]);
            return;
        }
        let target = download_target(url);
        if !valid_name(&target) {
            toast_err("geo_err_name", &[]);
            return;
        }
        close_download();
        set_busy(true);
        if let Some(btn) = dom::el("geo-dl-btn") {
            set_checked_bool(&btn, "disabled", true);
        }
        toast(&i18n::tr("geo_downloading", &[]), "success");
        let opts = js_sys::Object::new();
        dom::set_prop(&opts, "url", JsValue::from_str(url));
        dom::set_prop(&opts, "schemes", JsValue::from_str("http,https"));
        dom::set_prop(&opts, "maxRedirects", JsValue::from_f64(5.0));
        dom::set_prop(&opts, "connectTimeoutMs", JsValue::from_f64(15000.0));
        dom::set_prop(&opts, "timeoutMs", JsValue::from_f64(600000.0));
        let dl = js_async::call_global_async("httpDownload", vec![opts.into()]).await;
        let out = match dl {
            Ok(dl) => {
                let ok = dom::get_prop(&dl, "ok").is_truthy();
                let path = dom::string_prop(&dl, "path");
                if !ok || path.is_empty() {
                    "FAIL_DL".to_string()
                } else {
                    js_async::exec_shell_async(&download_move_cmd(&target, &path, &paths())).await
                }
            }
            Err(_) => "FAIL_DL".to_string(),
        };
        set_busy(false);
        if let Some(btn) = dom::el("geo-dl-btn") {
            set_checked_bool(&btn, "disabled", false);
        }
        let outcome = classify_download_out(&out);
        if outcome == DownloadOutcome::Ok {
            toast_ok("geo_toast_downloaded", &target);
            refresh().await;
            js_async::spawn(offer_restart());
        } else {
            toast_err(
                "geo_toast_failed",
                &[("err", &i18n::tr(download_error_key(&outcome), &[]))],
            );
        }
    }

    pub fn init() {
        let raw = dom::global_prop("switchTab");
        let Ok(raw) = raw.dyn_into::<js_sys::Function>() else {
            return;
        };
        *RAW_SWITCH_TAB.lock().unwrap_or_else(|e| e.into_inner()) = Some(raw.clone());
        let wrapper = wasm_bindgen::closure::Closure::<dyn FnMut(JsValue, JsValue) -> JsValue>::new(
            move |tab_id: JsValue, evt: JsValue| {
                let result = raw
                    .apply(&JsValue::UNDEFINED, &js_sys::Array::of2(&tab_id, &evt))
                    .unwrap_or(JsValue::UNDEFINED);
                if tab_id.as_string().as_deref() == Some("tab-routing") {
                    js_async::spawn(refresh());
                }
                result
            },
        );
        let _ = js_sys::Reflect::set(
            &dom::global(),
            &JsValue::from_str("switchTab"),
            wrapper.as_ref(),
        );
        wrapper.forget();
    }
}

// ---------------------------------------------------------------------------
// wasm-bindgen exports (same global names as the original JS)
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = geoImport)]
pub fn geo_import_js() {
    #[cfg(target_arch = "wasm32")]
    web::import_file();
}

#[wasm_bindgen(js_name = geoDownload)]
pub fn geo_download_js() {
    #[cfg(target_arch = "wasm32")]
    crate::js_async::spawn(web::download());
}

#[wasm_bindgen(js_name = geoOpenDownload)]
pub fn geo_open_download_js() {
    #[cfg(target_arch = "wasm32")]
    web::open_download();
}

#[wasm_bindgen(js_name = geoCloseDownload)]
pub fn geo_close_download_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_download();
}

#[wasm_bindgen(js_name = geoRefresh)]
pub fn geo_refresh_js() {
    #[cfg(target_arch = "wasm32")]
    crate::js_async::spawn(web::refresh());
}

/// Bootstrap hook: wraps `switchTab` so opening the Routing tab refreshes the
/// geo database list (the original IIFE did this at script load).
pub fn init() {
    #[cfg(target_arch = "wasm32")]
    web::init();
}
