//! Pure logic of `LogExporter.java` ("Export app logs"): entry naming,
//! export file assembly in the same order as the Java `LinkedHashMap`, UUID
//! masking, `config.json` secret redaction and `dns.hosts` shortening, the
//! entry size cap, device-info helpers (`getprop` filtering, line layout) and
//! the root shell scripts the exporter runs.
//!
//! What stays platform glue: `logcat`, `RootShell.run`, the WebView settings
//! blob source, `SharedPreferences`, MediaStore saving and the ZIP container
//! (a stored/deflated ZIP writer over the rendered entries). `config.json`
//! pretty printing uses `serde_json`'s two-space formatter, which matches
//! `JSONObject.toString(2)` for the machine-generated configs handled here.

use crate::org_json;
use crate::shell_quote::sq;
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// `LogExporter.MASK`.
pub const MASK: &str = "xxxxx";
/// Per log file: only the newest part is kept.
pub const LOG_TAIL_BYTES: usize = 2 * 1024 * 1024;
/// `LogExporter.APP_LOG_LINES`.
pub const APP_LOG_LINES: u32 = 6000;
/// Upper bound for `proxy_control log_read`.
pub const XRAY_LOG_LINES: u32 = 100000;
/// `LogExporter.MAX_TEXT_CHARS`: longer entries keep the newest characters.
pub const MAX_TEXT_CHARS: usize = 6 * 1024 * 1024;
/// `LogExporter.HOSTS_KEPT`: `dns.hosts` entries kept in `config.json`.
pub const HOSTS_KEPT: usize = 50;
/// Download sub-folder on Android 10+.
pub const SAVE_DIR: &str = "MagicV2Ray";
/// `LogExporter.UUID_RE`.
pub const UUID_RE: &str =
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";
/// JSON keys in `config.json` whose (non-empty string) values are credentials.
pub const SECRET_KEYS: [&str; 12] = [
    "id",
    "uuid",
    "password",
    "pass",
    "privatekey",
    "secretkey",
    "psk",
    "auth",
    "seed",
    "shortid",
    "token",
    "secret",
];
/// `getprop` keys kept in the device info.
pub const PROP_PREFIXES: [&str; 18] = [
    "ro.product.",
    "ro.build.version.",
    "ro.build.id",
    "ro.build.display.id",
    "ro.build.flavor",
    "ro.miui.",
    "ro.mi.os.",
    "ro.oplus.",
    "ro.vendor.oplus.",
    "ro.oppo.",
    "ro.vivo.",
    "ro.config.marketing_name",
    "ro.soc.",
    "ro.board.platform",
    "ro.hardware",
    "ro.treble.enabled",
    "ro.boot.verifiedbootstate",
    "ro.boot.flash.locked",
];
/// Timings of the root helper scripts.
pub const TAIL_FILE_TIMEOUT_MS: u64 = 20_000;
pub const XRAY_LOG_TIMEOUT_MS: u64 = 30_000;
pub const DEVICE_INFO_SCRIPT_TIMEOUT_MS: u64 = 30_000;
pub const NETWORK_INFO_TIMEOUT_MS: u64 = 40_000;
pub const SESSION_LS_TIMEOUT_MS: u64 = 10_000;

/// Market-name properties tried in order for the "Device (full name)" line.
pub const MARKET_PROPS: [&str; 8] = [
    "ro.product.marketname",
    "ro.product.vendor.marketname",
    "ro.product.odm.marketname",
    "ro.product.system.marketname",
    "ro.vendor.oplus.market.name",
    "ro.oppo.market.name",
    "ro.config.marketing_name",
    "ro.vivo.market.name",
];

fn uuid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(UUID_RE).expect("valid UUID_RE"))
}

/// `LogExporter.mask`: every UUID-like token replaced with [`MASK`].
pub fn mask(s: &str) -> String {
    uuid_re().replace_all(s, MASK).into_owned()
}

/// Entry names from the WebUI blob: every character outside
/// `[A-Za-z0-9._-]` becomes `_`; empty names are dropped. Duplicate
/// sanitised names keep the first position and the last value
/// (`LinkedHashMap.put`).
pub fn sanitize_entry_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// The `webFiles` JSON object (`name -> text`) the WebUI builds
/// (`settings.txt`, `config.txt`): sanitised names in insertion order.
/// `None`/empty/invalid JSON/non-object yields no entries.
pub fn parse_web_files(web_files: Option<&str>) -> Vec<(String, String)> {
    let text = match web_files {
        None | Some("") => "{}",
        Some(t) => t,
    };
    let Ok(Value::Object(o)) = crate::remote_json::parse(text) else {
        return Vec::new();
    };
    let mut entries: Vec<(String, String)> = Vec::new();
    for (k, v) in &o {
        let safe = sanitize_entry_name(k);
        if safe.is_empty() {
            continue;
        }
        let val = match v {
            Value::Null => String::new(),
            Value::String(s) => s.clone(),
            other => org_json::java_to_string(other),
        };
        if let Some(slot) = entries.iter_mut().find(|(name, _)| *name == safe) {
            slot.1 = val;
        } else {
            entries.push((safe, val));
        }
    }
    entries
}

/// Header line of `app.log`.
pub fn app_log_header() -> String {
    format!(
        "# app.log - logcat of this app (last {APP_LOG_LINES} lines; includes WebUI console output, tag \"chromium\")\n"
    )
}

/// The `logcat` command used for `app.log`.
pub fn logcat_command() -> Vec<String> {
    vec![
        "logcat".into(),
        "-d".into(),
        "-v".into(),
        "threadtime".into(),
        "-t".into(),
        APP_LOG_LINES.to_string(),
    ]
}

/// `tailFile` placeholder when the file was empty.
pub fn empty_file_note(path: &str) -> String {
    format!("(empty: {path})\n")
}

/// `tailFile` note when the file does not exist.
pub fn file_not_found_note(path: &str) -> String {
    format!("(file not found: {path})")
}

/// `LogExporter.tailFile` script.
pub fn tail_file_script(path: &str) -> String {
    format!(
        "if [ -f {} ]; then tail -c {} {}; else echo '{}'; fi",
        sq(path),
        LOG_TAIL_BYTES,
        sq(path),
        file_not_found_note(path)
    )
}

/// `LogExporter.xrayLogFromService` script (root mode ring-buffer dump).
pub fn xray_log_from_service_script(moddir: &str, stubdir: &str) -> String {
    let ctl = format!("{stubdir}/run/control.pipe");
    let tmp = format!("{stubdir}/run/export_xray.$$.log");
    format!(
        "T=\"{tmp}\"\n\
rm -f \"$T\"\n\
ERR=$({helper} proxy_control log_read {XRAY_LOG_LINES} -o \"$T\" 2>&1)\n\
RC=$?\n\
if [ -s \"$T\" ]; then\n\
\x20 tail -c {LOG_TAIL_BYTES} \"$T\"\n\
else\n\
\x20 echo \"(log_read returned no log lines: exit code $RC)\"\n\
\x20 [ -n \"$ERR\" ] && echo \"$ERR\"\n\
\x20 [ -p {ctl} ] && echo '(control pipe exists)' || echo '(control pipe missing: the service is not running)'\n\
fi\n\
rm -f \"$T\"\n",
        helper = sq(&format!("{moddir}/bin/xhuskydg_helper")),
        ctl = sq(&ctl),
    )
}

/// `LogExporter.configJson` shell read (file content or `(file not found)`).
pub fn config_json_cat_script(path: &str) -> String {
    format!(
        "if [ -f {} ]; then cat {}; else echo '{}'; fi",
        sq(path),
        sq(path),
        file_not_found_note(path)
    )
}

/// `LogExporter.maskJson`: masks credential string values in place.
/// * object keys in [`SECRET_KEYS`] (lower-cased) with a non-empty string
///   value become [`MASK`];
/// * `encryption` values longer than 16 characters containing a dot keep the
///   first three dot-separated fields (`"mlkem768x25519plus.native.0rtt.KEY"`
///   -> `"mlkem768x25519plus.native.0rtt.xxxxx"`);
/// * arrays recurse into non-string items only (strings in arrays are not
///   masked, like the Java code).
pub fn mask_json(node: &mut Value) {
    match node {
        Value::Object(o) => {
            let keys: Vec<String> = o.keys().cloned().collect();
            for k in keys {
                let lk = k.to_lowercase();
                let replaced = match o.get(&k) {
                    Some(Value::String(s)) => {
                        if !s.is_empty() && SECRET_KEYS.contains(&lk.as_str()) {
                            Some(Value::String(MASK.to_string()))
                        } else if lk == "encryption"
                            && s.len() > 16
                            && s.find('.').is_some_and(|i| i > 0)
                        {
                            Some(Value::String(mask_encryption(s)))
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some(new_value) = replaced {
                    o.insert(k, new_value);
                } else if let Some(child) = o.get_mut(&k) {
                    if !child.is_string() {
                        mask_json(child);
                    }
                }
            }
        }
        Value::Array(a) => {
            for item in a.iter_mut() {
                if !item.is_string() {
                    mask_json(item);
                }
            }
        }
        _ => {}
    }
}

/// VLESS Encryption value masking: first three `String.split("\\.")` fields
/// (trailing empty fields dropped like Java) each followed by a `.`, then
/// [`MASK`].
pub fn mask_encryption(s: &str) -> String {
    let mut parts: Vec<&str> = s.split('.').collect();
    // Java String.split(regex) with limit 0 drops trailing empty strings.
    while parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    let mut out = String::new();
    for p in parts.iter().take(3) {
        out.push_str(p);
        out.push('.');
    }
    out.push_str(MASK);
    out
}

/// `LogExporter.configJson`: redact secrets and shorten `dns.hosts` to
/// [`HOSTS_KEPT`] entries plus `__omitted__`; pretty-print with two spaces.
/// Non-JSON text, a non-object root or an invalid file is returned as is
/// (UUID masking happens later on the whole entry).
pub fn mask_config_json(raw: &str) -> String {
    let mut value = match crate::remote_json::parse(raw) {
        Ok(v @ Value::Object(_)) => v,
        _ => return raw.to_string(),
    };
    mask_json(&mut value);
    let Value::Object(mut root) = value else {
        return raw.to_string();
    };
    if let Some(Value::Object(dns)) = root.get_mut("dns") {
        let truncated = match dns.get("hosts") {
            Some(Value::Object(hosts)) if hosts.len() > HOSTS_KEPT => {
                let total = hosts.len();
                let mut kept = Map::new();
                for (k, v) in hosts.iter().take(HOSTS_KEPT) {
                    kept.insert(k.clone(), v.clone());
                }
                kept.insert(
                    "__omitted__".to_string(),
                    Value::String(format!("{} more entries not exported", total - HOSTS_KEPT)),
                );
                Some(Value::Object(kept))
            }
            _ => None,
        };
        if let Some(new_hosts) = truncated {
            dns.insert("hosts".to_string(), new_hosts);
        }
    }
    org_json::to_string_pretty(&Value::Object(root))
}

/// Truncation marker of an oversized export entry.
pub fn truncated_marker() -> String {
    format!("[... truncated, newest {MAX_TEXT_CHARS} chars kept ...]\n")
}

/// Applies the size cap of `LogExporter.build`: an entry longer than
/// [`MAX_TEXT_CHARS`] characters keeps the newest [`MAX_TEXT_CHARS`]
/// characters behind [`truncated_marker`].
pub fn truncate_entry(text: &str) -> String {
    let count = text.chars().count();
    if count > MAX_TEXT_CHARS {
        let tail: String = text.chars().skip(count - MAX_TEXT_CHARS).collect();
        format!("{}{}", truncated_marker(), tail)
    } else {
        text.to_string()
    }
}

/// `format!("{:<22} {}\n", k + ":", v.trim())` of `LogExporter.line`.
pub fn append_line(sb: &mut String, k: &str, v: Option<&str>) {
    let v = v.unwrap_or("").trim();
    sb.push_str(&format!("{:<22} {}\n", format!("{k}:"), v));
}

/// Everything the exporter gathered from the device and the WebUI before the
/// final masking/truncation step.
#[derive(Debug, Clone, Default)]
pub struct ExportInputs {
    pub non_root: bool,
    pub device_info: String,
    pub app_log: String,
    /// `xrayLogFromService(moddir, stubdir)` output (root mode).
    pub xray_log_service: String,
    /// `tailFile(stubdir + "/logs/xray.log")` (non-root).
    pub xray_log_file: String,
    pub xray_datadir_log: String,
    pub service_log: String,
    pub proxy_control_log: String,
    pub hotspot_log: String,
    pub session_active: bool,
    pub session_info: String,
    /// Raw (unmasked) `config.json` text; [`mask_config_json`] is applied
    /// unless the caller already did.
    pub config_raw: String,
    pub network_info: String,
}

/// The zip entries that go into the export, in the Java `LinkedHashMap`
/// order. `web_files` is the WebUI JSON (`settings.txt`, `config.txt`).
/// Values are not masked/truncated yet; see [`render_entries`].
pub fn build_entries(web_files: Option<&str>, inputs: &ExportInputs) -> Vec<(String, String)> {
    fn put(entries: &mut Vec<(String, String)>, name: &str, value: String) {
        if let Some(slot) = entries.iter_mut().find(|(n, _)| n == name) {
            slot.1 = value;
        } else {
            entries.push((name.to_string(), value));
        }
    }
    let mut entries = parse_web_files(web_files);
    put(&mut entries, "deviceinfo.txt", inputs.device_info.clone());
    put(&mut entries, "app.log", inputs.app_log.clone());
    put(
        &mut entries,
        "xray.log",
        if inputs.non_root {
            inputs.xray_log_file.clone()
        } else {
            inputs.xray_log_service.clone()
        },
    );
    if !inputs.non_root {
        put(
            &mut entries,
            "xray-datadir.log",
            inputs.xray_datadir_log.clone(),
        );
        put(&mut entries, "service.log", inputs.service_log.clone());
        put(
            &mut entries,
            "proxy_control.log",
            inputs.proxy_control_log.clone(),
        );
    } else {
        put(&mut entries, "hotspot.log", inputs.hotspot_log.clone());
    }
    // While another app's session runs, cfgDir is the override dir.
    // putIfAbsent: a webFiles entry named session.txt wins.
    if inputs.session_active && !entries.iter().any(|(n, _)| n == "session.txt") {
        put(&mut entries, "session.txt", inputs.session_info.clone());
    }
    put(
        &mut entries,
        "config.json",
        mask_config_json(&inputs.config_raw),
    );
    put(&mut entries, "network.txt", inputs.network_info.clone());
    entries
}

/// Final per-entry transform of `LogExporter.build`: UUID masking, then the
/// [`MAX_TEXT_CHARS`] cap. `None` values become `""`.
pub fn render_entries(entries: &[(String, String)]) -> Vec<(String, String)> {
    entries
        .iter()
        .map(|(name, value)| {
            let masked = mask(value);
            (name.clone(), truncate_entry(&masked))
        })
        .collect()
}

/// The export zip file name: `MagicV2Ray_logs_<yyyyMMdd_HHmmss>.zip`.
pub fn zip_file_name(stamp: &str) -> String {
    format!("MagicV2Ray_logs_{stamp}.zip")
}

/// `LogExporter.firstNonEmpty`: first property with a non-blank value,
/// trimmed; `""` when none.
pub fn first_non_empty(props: &BTreeMap<String, String>, keys: &[&str]) -> String {
    for k in keys {
        if let Some(v) = props.get(*k) {
            let t = v.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
    }
    String::new()
}

/// `LogExporter.deviceInfo` "Device (full name)" value.
pub fn device_full_name(
    props: &BTreeMap<String, String>,
    manufacturer: &str,
    model: &str,
) -> String {
    let market = first_non_empty(props, &MARKET_PROPS);
    let prefix = if market.is_empty() {
        String::new()
    } else {
        format!("{market} / ")
    };
    format!("{prefix}{manufacturer} {model}")
}

/// One `getprop` line `[key]: [value]` -> `(key, value)`.
pub fn parse_getprop_line(line: &str) -> Option<(String, String)> {
    let a = line.find("]: [")?;
    if !line.starts_with('[') || !line.ends_with(']') || a < 1 {
        return None;
    }
    let value_start = a + 4;
    let value_end = line.len() - 1;
    if value_start > value_end {
        return None;
    }
    Some((
        line[1..a].to_string(),
        line[value_start..value_end].to_string(),
    ))
}

/// `LogExporter.props`: `getprop` output reduced to [`PROP_PREFIXES`], in
/// `TreeMap` (sorted by key) order. Later duplicates overwrite earlier ones.
pub fn filter_props(getprop_output: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in getprop_output.lines() {
        let Some((k, v)) = parse_getprop_line(line) else {
            continue;
        };
        if PROP_PREFIXES.iter().any(|p| k.starts_with(p)) {
            out.insert(k, v);
        }
    }
    out
}

/// The "system tools" script of `LogExporter.deviceInfo`.
pub fn device_info_script(non_root: bool, datadir: &str, moddir: &str) -> String {
    let mut s = String::new();
    s.push_str("echo '== Runtime =='\n");
    s.push_str("echo \"id: $(id 2>&1)\"\n");
    s.push_str("echo \"uname: $(uname -a 2>&1)\"\n");
    s.push_str("echo \"SELinux: $(getenforce 2>&1)\"\n");
    if !non_root {
        s.push_str(
            "echo \"magisk: $(magisk -V 2>&1 | head -n 1) ($(magisk -v 2>&1 | head -n 1))\"\n",
        );
        s.push_str("echo \"ksud: $(ksud -V 2>&1 | head -n 1)\"\n");
        s.push_str("echo \"apd: $(apd -V 2>&1 | head -n 1)\"\n");
    }
    s.push_str("echo\n");
    s.push_str("echo '== Xray core =='\n");
    s.push_str(&format!(
        "{} version 2>&1 | head -n 3\n",
        sq(&format!("{moddir}/bin/xray"))
    ));
    s.push_str("echo\n");
    s.push_str("echo '== module.prop =='\n");
    s.push_str(&format!(
        "cat {} 2>&1\n",
        sq(&format!("{moddir}/module.prop"))
    ));
    s.push_str("echo\n");
    s.push_str("echo '== data dir =='\n");
    s.push_str(&format!("ls -la {} 2>&1 | head -n 60\n", sq(datadir)));
    s
}

/// The "Properties" block: `[key]: [value]` lines in sorted key order.
pub fn format_properties(props: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for (k, v) in props {
        out.push_str(&format!("[{k}]: [{v}]\n"));
    }
    out
}

/// `LogExporter.networkInfo` script: interfaces, policy routing, firewall
/// rules, processes and stub dirs.
pub fn network_info_script(non_root: bool, stubdir: &str) -> String {
    let mut s = String::new();
    s.push_str("echo '### ip addr'; ip addr 2>&1\n");
    s.push_str("echo; echo '### ip rule'; ip rule 2>&1; ip -6 rule 2>&1\n");
    s.push_str("echo; echo '### ip route (all tables, first 300 lines)'; ip route show table all 2>&1 | head -n 300\n");
    s.push_str("echo; echo '### ip -6 route (first 200 lines)'; ip -6 route show table all 2>&1 | head -n 200\n");
    if !non_root {
        for t in ["mangle", "nat", "filter"] {
            s.push_str(&format!(
                "echo; echo '### iptables -t {t} -S'; iptables -t {t} -S 2>&1 | head -n 400\n"
            ));
            s.push_str(&format!(
                "echo; echo '### ip6tables -t {t} -S'; ip6tables -t {t} -S 2>&1 | head -n 400\n"
            ));
        }
    }
    s.push_str("echo; echo '### processes'; ps -A 2>/dev/null | grep -i -E 'xray|magic|vpnrun|openxtun' | grep -v grep\n");
    s.push_str("echo; echo '### listening sockets'; (ss -ltnup 2>/dev/null || netstat -ltnup 2>/dev/null) | head -n 80\n");
    s.push_str(&format!(
        "echo; echo '### stub dirs'; ls -laR {} {} 2>&1 | head -n 120\n",
        sq(&format!("{stubdir}/run")),
        sq(&format!("{stubdir}/logs"))
    ));
    s
}

fn days_to_civil(z: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil_from_days.
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Formats Unix milliseconds like Java `SimpleDateFormat("yyyy-MM-dd HH:mm:ss Z",
/// Locale.US)` at the given zone offset in minutes east of UTC (`+0000`,
/// `+0700`, `-0530`).
pub fn format_timestamp(ms: i64, offset_minutes: i32) -> String {
    let local = ms + i64::from(offset_minutes) * 60_000;
    let secs = local.div_euclid(1000);
    let millis = local.rem_euclid(1000);
    let _ = millis;
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, mo, d) = days_to_civil(days);
    let h = tod / 3600;
    let mi = (tod % 3600) / 60;
    let s = tod % 60;
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    let abs = offset_minutes.abs();
    format!(
        "{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02} {sign}{:02}{:02}",
        abs / 60,
        abs % 60
    )
}

/// `LogExporter.sessionInfo`: what the export says about a running external
/// session. `ls_output` is the stdout of `ls -la <dir> 2>&1`.
pub fn session_info_text(state: &Value, dir: &str, ls_output: &str) -> String {
    let mut sb = String::new();
    sb.push_str("Magic V2Ray - external session (config.json is the session's config, not the user's own)\n");
    let app = format!(
        "{} [{}]",
        org_json::opt_string(state, "callerLabel", "(unknown)"),
        org_json::opt_str(state, "caller")
    );
    append_line(&mut sb, "App", Some(&app));
    append_line(
        &mut sb,
        "Session name",
        Some(&org_json::opt_str(state, "name")),
    );
    let sections = match org_json::opt_array(state, "sections") {
        Some(a) => org_json::to_string(&Value::Array(a.clone())),
        None => "null".to_string(),
    };
    append_line(&mut sb, "Sections overridden", Some(&sections));
    let exclude = match org_json::opt_array(state, "exclude") {
        Some(a) => org_json::to_string(&Value::Array(a.clone())),
        None => "null".to_string(),
    };
    append_line(&mut sb, "Excluded apps", Some(&exclude));
    let ran = if org_json::opt_bool(state, "wasRunning", false) {
        "true"
    } else {
        "false"
    };
    append_line(&mut sb, "Engine ran before", Some(ran));
    let started = format_timestamp(org_json::opt_long(state, "startedAt", 0), 0);
    append_line(&mut sb, "Started at", Some(&started));
    sb.push_str("\nSession files:\n");
    sb.push_str(ls_output);
    let _ = dir;
    sb
}

/// `LogExporter.sessionInfo` `ls` script.
pub fn session_ls_script(dir: &str) -> String {
    format!("ls -la {} 2>&1", sq(dir))
}

/// `LogExporter.saveToDownloads` returned user-visible path.
pub fn downloads_display_path(zip_name: &str) -> String {
    format!("Download/{SAVE_DIR}/{zip_name}")
}

/// Local `SimpleDateFormat("yyyyMMdd_HHmmss")` stamp of the export zip name.
pub fn stamp(ms: i64, offset_minutes: i32) -> String {
    let local = ms + i64::from(offset_minutes) * 60_000;
    let secs = local.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, mo, d) = days_to_civil(days);
    let h = tod / 3600;
    let mi = (tod % 3600) / 60;
    let s = tod % 60;
    format!("{y:04}{mo:02}{d:02}_{h:02}{mi:02}{s:02}")
}

fn device_str(v: &Value, key: &str) -> String {
    org_json::opt_string(v, key, "")
}

/// `LogExporter.deviceInfo`: full text from the `device.info` platform JSON
/// (Build fields, RAM, screen, locale, app/WebView), the filtered `getprop`
/// map, the runtime script output and the export time.
#[allow(clippy::too_many_arguments)]
pub fn device_info_text(
    device: &Value,
    props: &BTreeMap<String, String>,
    runtime_out: &str,
    now_ms: i64,
    tz_offset_minutes: i32,
    tz_id: &str,
    non_root: bool,
) -> String {
    let mut sb = String::new();
    sb.push_str("Magic V2Ray - device info\n");
    sb.push_str(&format!(
        "Generated: {} ({})\n\n",
        format_timestamp(now_ms, tz_offset_minutes),
        tz_id
    ));

    let manufacturer = device_str(device, "manufacturer");
    let model = device_str(device, "model");
    let full_name = device_full_name(props, &manufacturer, &model);
    sb.push_str("== Device ==\n");
    append_line(&mut sb, "Device (full name)", Some(&full_name));
    append_line(&mut sb, "Manufacturer", Some(&manufacturer));
    append_line(&mut sb, "Brand", Some(&device_str(device, "brand")));
    append_line(&mut sb, "Model", Some(&model));
    append_line(
        &mut sb,
        "Device codename",
        Some(&device_str(device, "device")),
    );
    append_line(&mut sb, "Product", Some(&device_str(device, "product")));
    let hw_board = format!(
        "{} / {}",
        device_str(device, "hardware"),
        device_str(device, "board")
    );
    append_line(&mut sb, "Hardware / board", Some(&hw_board));
    let soc = format!(
        "{} {} (platform {})",
        first_non_empty(props, &["ro.soc.manufacturer"]),
        first_non_empty(props, &["ro.soc.model"]),
        first_non_empty(props, &["ro.board.platform"])
    );
    append_line(&mut sb, "SoC", Some(&soc));
    let abis = match device.get("supportedAbis") {
        Some(Value::Array(a)) => {
            let items: Vec<String> = a
                .iter()
                .map(|x| x.as_str().unwrap_or("").to_string())
                .collect();
            format!("[{}]", items.join(", "))
        }
        Some(Value::String(s)) => s.clone(),
        _ => device_str(device, "supportedAbis"),
    };
    append_line(&mut sb, "CPU ABIs", Some(&abis));
    if org_json::opt_bool(device, "hasRam", false) {
        let low = if org_json::opt_bool(device, "lowMemory", false) {
            " (LOW MEMORY)"
        } else {
            ""
        };
        let ram = format!(
            "{} MB total, {} MB available{}",
            org_json::opt_long(device, "ramTotalMb", 0),
            org_json::opt_long(device, "ramAvailMb", 0),
            low
        );
        append_line(&mut sb, "RAM", Some(&ram));
    }
    append_line(&mut sb, "Screen", Some(&device_str(device, "screen")));
    let locale_tz = format!(
        "{} / {}",
        device_str(device, "locale"),
        if tz_id.is_empty() {
            device_str(device, "timeZone")
        } else {
            tz_id.to_string()
        }
    );
    append_line(&mut sb, "Locale / time zone", Some(&locale_tz));

    sb.push_str("\n== Android ==\n");
    let codename = device_str(device, "codename");
    let codename_part = if codename == "REL" || codename.is_empty() {
        String::new()
    } else {
        format!(", {codename}")
    };
    let version = format!(
        "{} (SDK {}{})",
        device_str(device, "release"),
        org_json::opt_long(device, "sdkInt", 0),
        codename_part
    );
    append_line(&mut sb, "Version", Some(&version));
    append_line(
        &mut sb,
        "Security patch",
        Some(&device_str(device, "securityPatch")),
    );
    let build_id_display = format!(
        "{} / {}",
        device_str(device, "buildId"),
        device_str(device, "display")
    );
    append_line(&mut sb, "Build ID / display", Some(&build_id_display));
    append_line(
        &mut sb,
        "Incremental",
        Some(&device_str(device, "incremental")),
    );
    append_line(
        &mut sb,
        "Fingerprint",
        Some(&device_str(device, "fingerprint")),
    );
    let type_tags = format!(
        "{} / {}",
        device_str(device, "buildType"),
        device_str(device, "tags")
    );
    append_line(&mut sb, "Build type / tags", Some(&type_tags));
    append_line(
        &mut sb,
        "Kernel (java)",
        Some(&device_str(device, "kernelVersion")),
    );
    for k in [
        "ro.miui.ui.version.name",
        "ro.mi.os.version.name",
        "ro.build.version.oplusrom",
        "ro.build.version.emui",
        "ro.build.version.opporom",
        "ro.vivo.os.version",
        "ro.build.version.oneui",
    ] {
        if let Some(v) = props.get(k) {
            if !v.is_empty() {
                append_line(&mut sb, k, Some(v));
            }
        }
    }

    sb.push_str("\n== App ==\n");
    let package = device_str(device, "packageName");
    if org_json::opt_bool(device, "hasPackageInfo", false) {
        append_line(&mut sb, "Package", Some(&package));
        let ver = format!(
            "{} ({})",
            device_str(device, "versionName"),
            org_json::opt_long(device, "versionCode", 0)
        );
        append_line(&mut sb, "Version", Some(&ver));
        append_line(&mut sb, "Installer", Some(&device_str(device, "installer")));
    } else {
        append_line(&mut sb, "Package", Some(&package));
    }
    let webview = device_str(device, "webview");
    if !webview.is_empty() {
        append_line(&mut sb, "WebView", Some(&webview));
    }
    append_line(
        &mut sb,
        "Run mode",
        Some(if non_root {
            "Non-root (VpnService)"
        } else {
            "Root (iptables / policy routing)"
        }),
    );

    sb.push('\n');
    sb.push_str(runtime_out);
    sb.push_str("\n\n== Properties ==\n");
    for (k, v) in props {
        sb.push_str(&format!("[{k}]: [{v}]\n"));
    }
    sb
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn uuid_masking_replaces_every_uuid_form() {
        let s =
            "id=123e4567-e89b-12d3-a456-426614174000 other ABCDEF01-2345-6789-ABCD-EF0123456789";
        assert_eq!(mask(s), "id=xxxxx other xxxxx");
        assert_eq!(
            mask("no uuid here 123e4567-e89b-12d3-a456-42661417400"),
            "no uuid here 123e4567-e89b-12d3-a456-42661417400"
        );
        assert_eq!(mask(""), "");
        // Two adjacent UUIDs are two matches.
        assert_eq!(
            mask("123e4567-e89b-12d3-a456-426614174000123e4567-e89b-12d3-a456-426614174000"),
            "xxxxxxxxxx"
        );
    }

    #[test]
    fn web_files_are_sanitised_ordered_and_deduped() {
        assert!(parse_web_files(None).is_empty());
        assert!(parse_web_files(Some("")).is_empty());
        assert!(parse_web_files(Some("bad")).is_empty());
        assert!(parse_web_files(Some("[1]")).is_empty());
        let entries = parse_web_files(Some(
            r#"{"settings.txt":"a=1","config.txt":"vless://...","../evil name":"x","a/b":"x","a?b":"y","nil":null,"n":5}"#,
        ));
        assert_eq!(
            entries,
            vec![
                ("settings.txt".to_string(), "a=1".to_string()),
                ("config.txt".to_string(), "vless://...".to_string()),
                (".._evil_name".to_string(), "x".to_string()),
                // "a/b" and "a?b" both sanitise to "a_b": first position, last value.
                ("a_b".to_string(), "y".to_string()),
                ("nil".to_string(), String::new()),
                ("n".to_string(), "5".to_string()),
            ]
        );
        assert_eq!(sanitize_entry_name("中文"), "__");
        assert_eq!(sanitize_entry_name(""), "");
    }

    #[test]
    fn config_json_masks_secrets_and_shortens_hosts() {
        let raw = r#"{
            "inbounds":[{"tag":"socks-test-in","settings":{"auth":"user","users":[{"id":"123e4567-e89b-12d3-a456-426614174000","email":"a@b"}]}}],
            "outbounds":[{"protocol":"vless","settings":{"vnext":[{"users":[{"id":"11111111-2222-3333-4444-555555555555","encryption":"mlkem768x25519plus.native.0rtt.SECRETKEYMATERIAL","flow":""}]}]},
              "streamSettings":{"realitySettings":{"shortId":"abcd","privateKey":"PRIVATE","seed":"SEED","password":"pw","pass":"p2","secretKey":"sk","psk":"k","secret":"s","token":"t","uuid":"u","auth":"","Id":"upper"}}}],
            "dns":{"hosts":{"a.local":["1.1.1.1"]}},
            "_mv2r_dyn":{"v":1}
        }"#;
        let out = mask_config_json(raw);
        let v: Value = crate::remote_json::parse(&out).unwrap();
        let user0 = &v["inbounds"][0]["settings"]["users"][0];
        assert_eq!(user0["id"], MASK);
        assert_eq!(user0["email"], "a@b");
        assert_eq!(v["inbounds"][0]["settings"]["auth"], MASK);
        let user = &v["outbounds"][0]["settings"]["vnext"][0]["users"][0];
        assert_eq!(user["id"], MASK);
        assert_eq!(user["encryption"], "mlkem768x25519plus.native.0rtt.xxxxx");
        assert_eq!(user["flow"], "");
        let rs = &v["outbounds"][0]["streamSettings"]["realitySettings"];
        assert_eq!(rs["shortId"], MASK);
        assert_eq!(rs["privateKey"], MASK);
        assert_eq!(rs["seed"], MASK);
        assert_eq!(rs["password"], MASK);
        assert_eq!(rs["pass"], MASK);
        assert_eq!(rs["secretKey"], MASK);
        assert_eq!(rs["psk"], MASK);
        assert_eq!(rs["secret"], MASK);
        assert_eq!(rs["token"], MASK);
        assert_eq!(rs["uuid"], MASK);
        assert_eq!(rs["auth"], ""); // empty stays empty
        assert_eq!(rs["Id"], MASK); // lower-cased key lookup
        assert!(
            out.contains("\n  \"inbounds\": ["),
            "two-space pretty print"
        );

        // Non-JSON and non-object roots are returned as is.
        assert_eq!(mask_config_json("garbage"), "garbage");
        assert_eq!(
            mask_config_json("[{\"id\":\"secret\"}]"),
            "[{\"id\":\"secret\"}]"
        );
        assert_eq!(mask_config_json(""), "");

        // Arrays only recurse into nothing; strings inside arrays stay untouched.
        let raw = r#"{"list":["11111111-2222-3333-4444-555555555555",{"password":"x"}],"encryption":"short.a.b.c.d.e.f"}"#;
        let v: Value = crate::remote_json::parse(&mask_config_json(raw)).unwrap();
        assert_eq!(v["list"][0], "11111111-2222-3333-4444-555555555555");
        assert_eq!(v["list"][1]["password"], MASK);
        assert_eq!(v["encryption"], "short.a.b.xxxxx");
        // encryption edge cases
        assert_eq!(mask_encryption("a.b.c.d.e"), "a.b.c.xxxxx");
        assert_eq!(mask_encryption("a.b.c..."), "a.b.c.xxxxx");
        assert_eq!(mask_encryption("a..c.d"), "a..c.xxxxx");
        // Dot at index 0 or length <= 16: not treated as an encryption value.
        let v: Value = crate::remote_json::parse(&mask_config_json(
            r#"{"encryption":".abcdefghijklmnopqrst","k":{"encryption":"mlkem768.xx.123"},"l":{"encryption":"mlkem768.native.0rtt"}}"#,
        ))
        .unwrap();
        assert_eq!(v["encryption"], ".abcdefghijklmnopqrst");
        assert_eq!(v["k"]["encryption"], "mlkem768.xx.123"); // <= 16 chars
        assert_eq!(v["l"]["encryption"], "mlkem768.native.0rtt.xxxxx");
    }

    #[test]
    fn hosts_over_50_are_shortened_with_omitted_marker() {
        let mut hosts = Map::new();
        for i in 0..53 {
            hosts.insert(format!("h{i:02}.local"), json!([format!("10.0.0.{i}")]));
        }
        let raw =
            org_json::to_string(&json!({"dns": {"hosts": hosts}, "log": {"loglevel": "warning"}}));
        let out = mask_config_json(&raw);
        let v: Value = crate::remote_json::parse(&out).unwrap();
        let h = v["dns"]["hosts"].as_object().unwrap();
        assert_eq!(h.len(), 51);
        assert!(h.contains_key("h00.local"));
        assert!(h.contains_key("h49.local"));
        assert!(!h.contains_key("h50.local"));
        assert_eq!(h["__omitted__"], "3 more entries not exported");
        // Exactly 50 entries are kept untouched.
        let mut hosts = Map::new();
        for i in 0..50 {
            hosts.insert(format!("h{i:02}.local"), json!(["1.1.1.1"]));
        }
        let raw = org_json::to_string(&json!({"dns": {"hosts": hosts}}));
        let v: Value = crate::remote_json::parse(&mask_config_json(&raw)).unwrap();
        assert_eq!(v["dns"]["hosts"].as_object().unwrap().len(), 50);
        assert!(v["dns"]["hosts"].get("__omitted__").is_none());
    }

    #[test]
    fn entries_follow_java_linked_hash_map_order() {
        let mut inputs = ExportInputs {
            non_root: false,
            device_info: "DEV".into(),
            app_log: "APP".into(),
            xray_log_service: "XRAY_SVC".into(),
            xray_log_file: "XRAY_FILE".into(),
            xray_datadir_log: "XRAY_DATA".into(),
            service_log: "SVC".into(),
            proxy_control_log: "CTL".into(),
            hotspot_log: "HOT".into(),
            session_active: false,
            session_info: String::new(),
            config_raw: r#"{"inbounds":[],"myself":{"id":"11111111-2222-3333-4444-555555555555"}}"#
                .into(),
            network_info: "NET".into(),
        };
        let entries = build_entries(
            Some(r#"{"settings.txt":"theme=dark","config.txt":"cfg","weird name.txt":"w"}"#),
            &inputs,
        );
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "settings.txt",
                "config.txt",
                "weird_name.txt",
                "deviceinfo.txt",
                "app.log",
                "xray.log",
                "xray-datadir.log",
                "service.log",
                "proxy_control.log",
                "config.json",
                "network.txt",
            ]
        );
        let rendered = render_entries(&entries);
        let cfg = rendered.iter().find(|(n, _)| n == "config.json").unwrap();
        assert!(cfg.1.contains(MASK));
        assert!(!cfg.1.contains("11111111-2222-3333-4444-555555555555"));
        // A webFiles entry named like an app entry is overwritten in place.
        let entries2 = build_entries(Some(r#"{"app.log":"fake","session.txt":"WEB"}"#), &inputs);
        assert_eq!(entries2[0], ("app.log".to_string(), "APP".to_string()));
        assert_eq!(entries2[1], ("session.txt".to_string(), "WEB".to_string()));

        // Non-root: file tail for xray.log, hotspot.log, no root logs.
        inputs.non_root = true;
        inputs.session_active = true;
        inputs.session_info = "SESSION".into();
        let entries = build_entries(None, &inputs);
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "deviceinfo.txt",
                "app.log",
                "xray.log",
                "hotspot.log",
                "session.txt",
                "config.json",
                "network.txt",
            ]
        );
        assert_eq!(entries[2].1, "XRAY_FILE");
        // UUIDs in every entry are masked, including plain text logs.
        let mut entries = entries;
        entries[0].1 = "id 11111111-2222-3333-4444-555555555555".into();
        let rendered = render_entries(&entries);
        assert_eq!(rendered[0].1, "id xxxxx");
    }

    #[test]
    fn entry_truncation_keeps_newest_chars() {
        let small = "abc";
        assert_eq!(truncate_entry(small), "abc");
        // Marker text exact.
        assert_eq!(
            truncated_marker(),
            "[... truncated, newest 6291456 chars kept ...]\n"
        );
        let big = "x".repeat(MAX_TEXT_CHARS + 5);
        let out = truncate_entry(&big);
        assert_eq!(out.len(), truncated_marker().len() + MAX_TEXT_CHARS);
        assert!(out.starts_with("[... truncated, newest 6291456 chars kept ...]\n"));
    }

    #[test]
    fn getprop_parsing_filtering_and_device_name() {
        assert_eq!(
            parse_getprop_line("[ro.product.model]: [Pixel 8]"),
            Some(("ro.product.model".into(), "Pixel 8".into()))
        );
        assert_eq!(
            parse_getprop_line("[ro.empty]: []"),
            Some(("ro.empty".into(), String::new()))
        );
        assert_eq!(
            parse_getprop_line("[ro.a]: [b]: [c]]"),
            Some(("ro.a".into(), "b]: [c]".into()))
        );
        assert_eq!(parse_getprop_line("ro.product.model=Pixel"), None);
        assert_eq!(parse_getprop_line("[ro.x] [y]"), None);
        assert_eq!(
            parse_getprop_line("[]: []"),
            Some((String::new(), String::new()))
        );

        let getprop = "[ro.product.model]: [Pixel 8]\n\
[persist.sys.timezone]: [UTC]\n\
[ro.product.marketname]: [Pixel 8 Pro]\n\
[ro.build.version.release]: [14]\n\
[ro.miui.ui.version.name]: [V816]\n\
[ro.soc.model]: [Tensor G3]\n\
[ro.build.id]: [AP2A]\n\
[ro.build.id]: [AP2B]\n\
malformed\n";
        let props = filter_props(getprop);
        let keys: Vec<&str> = props.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            vec![
                "ro.build.id",
                "ro.build.version.release",
                "ro.miui.ui.version.name",
                "ro.product.marketname",
                "ro.product.model",
                "ro.soc.model",
            ]
        );
        assert_eq!(props["ro.build.id"], "AP2B");
        assert_eq!(
            device_full_name(&props, "Google", "Pixel 8"),
            "Pixel 8 Pro / Google Pixel 8"
        );
        let mut empty_props = props.clone();
        empty_props.insert("ro.product.marketname".into(), "  ".into());
        assert_eq!(
            device_full_name(&empty_props, "Google", "Pixel 8"),
            "Google Pixel 8"
        );
        assert_eq!(
            first_non_empty(&props, &["missing", "ro.product.marketname"]),
            "Pixel 8 Pro"
        );
        assert_eq!(
            format_properties(&props),
            "[ro.build.id]: [AP2B]\n[ro.build.version.release]: [14]\n[ro.miui.ui.version.name]: [V816]\n[ro.product.marketname]: [Pixel 8 Pro]\n[ro.product.model]: [Pixel 8]\n[ro.soc.model]: [Tensor G3]\n"
        );
    }

    #[test]
    fn line_layout_and_timestamp_format() {
        let mut sb = String::new();
        append_line(&mut sb, "Device (full name)", Some("  Pixel 8  "));
        append_line(&mut sb, "App", Some("x [com.y]"));
        append_line(&mut sb, "Empty", None);
        append_line(&mut sb, "A very long key name beyond 22", Some("v"));
        assert_eq!(
            sb,
            "Device (full name):    Pixel 8\n\
App:                   x [com.y]\n\
Empty:                 \n\
A very long key name beyond 22: v\n"
        );
        assert_eq!(format_timestamp(0, 0), "1970-01-01 00:00:00 +0000");
        assert_eq!(
            format_timestamp(1_700_000_000_000, 0),
            "2023-11-14 22:13:20 +0000"
        );
        assert_eq!(
            format_timestamp(1_700_000_000_000, 420),
            "2023-11-15 05:13:20 +0700"
        );
        assert_eq!(
            format_timestamp(1_700_000_000_000, -330),
            "2023-11-14 16:43:20 -0530"
        );
        assert_eq!(format_timestamp(-1000, 0), "1969-12-31 23:59:59 +0000");
        assert_eq!(
            format_timestamp(951_782_400_000, 0),
            "2000-02-29 00:00:00 +0000"
        );
    }

    #[test]
    fn session_info_matches_log_exporter_format() {
        let state = json!({
            "callerLabel": "Some App", "caller": "com.example", "name": "My Session",
            "sections": ["dns", "routing"], "wasRunning": true, "startedAt": 1700000000000i64
        });
        let text = session_info_text(&state, "/cache/override", "total 2\nfoo\n");
        assert_eq!(
            text,
            "Magic V2Ray - external session (config.json is the session's config, not the user's own)\n\
App:                   Some App [com.example]\n\
Session name:          My Session\n\
Sections overridden:   [\"dns\",\"routing\"]\n\
Excluded apps:         null\n\
Engine ran before:     true\n\
Started at:            2023-11-14 22:13:20 +0000\n\
\n\
Session files:\n\
total 2\n\
foo\n"
        );
        // Missing fields fall back to the opt* defaults.
        let text = session_info_text(&json!({}), "/x", "");
        assert!(text.contains("App:                   (unknown) []\n"));
        assert!(text.contains("Session name:          \n"));
        assert!(text.contains("Excluded apps:         null\n"));
        assert!(text.contains("Engine ran before:     false\n"));
        assert!(text.contains("Started at:            1970-01-01 00:00:00 +0000\n"));
        assert_eq!(
            session_ls_script("/cache/it's"),
            "ls -la '/cache/it'\\''s' 2>&1"
        );
    }

    #[test]
    fn scripts_and_names_match_log_exporter() {
        assert_eq!(
            app_log_header(),
            "# app.log - logcat of this app (last 6000 lines; includes WebUI console output, tag \"chromium\")\n"
        );
        assert_eq!(
            logcat_command(),
            vec!["logcat", "-d", "-v", "threadtime", "-t", "6000"]
        );
        assert_eq!(
            tail_file_script("/data/x.log"),
            "if [ -f '/data/x.log' ]; then tail -c 2097152 '/data/x.log'; else echo '(file not found: /data/x.log)'; fi"
        );
        assert_eq!(empty_file_note("/a"), "(empty: /a)\n");
        assert_eq!(
            zip_file_name("20261221_101500"),
            "MagicV2Ray_logs_20261221_101500.zip"
        );
        assert_eq!(downloads_display_path("z.zip"), "Download/MagicV2Ray/z.zip");

        let xray = xray_log_from_service_script("/mod", "/stub");
        assert!(xray.contains("T=\"/stub/run/export_xray.$$.log\"\nrm -f \"$T\"\n"));
        assert!(xray.contains(
            "ERR=$('/mod/bin/xhuskydg_helper' proxy_control log_read 100000 -o \"$T\" 2>&1)"
        ));
        assert!(xray.contains("  tail -c 2097152 \"$T\"\n"));
        assert!(xray.contains("  [ -p '/stub/run/control.pipe' ] && echo '(control pipe exists)' || echo '(control pipe missing: the service is not running)'\n"));
        assert!(xray.ends_with("rm -f \"$T\"\n"));

        let di_root = device_info_script(false, "/data", "/mod");
        assert!(di_root.contains(
            "echo \"magisk: $(magisk -V 2>&1 | head -n 1) ($(magisk -v 2>&1 | head -n 1))\"\n"
        ));
        assert!(di_root.contains("'/mod/bin/xray' version 2>&1 | head -n 3\n"));
        assert!(di_root.contains("cat '/mod/module.prop' 2>&1\n"));
        assert!(di_root.contains("ls -la '/data' 2>&1 | head -n 60\n"));
        let di_nonroot = device_info_script(true, "/data", "/mod");
        assert!(!di_nonroot.contains("magisk"));
        assert!(!di_nonroot.contains("ksud"));
        assert!(di_nonroot.contains("echo \"SELinux: $(getenforce 2>&1)\"\n"));

        let net_root = network_info_script(false, "/stub");
        assert!(net_root.contains(
            "echo; echo '### iptables -t mangle -S'; iptables -t mangle -S 2>&1 | head -n 400\n"
        ));
        assert!(net_root.contains(
            "echo; echo '### ip6tables -t filter -S'; ip6tables -t filter -S 2>&1 | head -n 400\n"
        ));
        assert!(net_root.contains("ls -laR '/stub/run' '/stub/logs' 2>&1 | head -n 120\n"));
        let net_nonroot = network_info_script(true, "/stub");
        assert!(!net_nonroot.contains("iptables"));
        assert!(net_nonroot.contains("ip rule 2>&1; ip -6 rule 2>&1"));
        assert_eq!(
            config_json_cat_script("/d/config.v3.json"),
            "if [ -f '/d/config.v3.json' ]; then cat '/d/config.v3.json'; else echo '(file not found: /d/config.v3.json)'; fi"
        );
    }

    #[test]
    fn stamp_and_device_info_text_match_log_exporter() {
        assert_eq!(stamp(0, 0), "19700101_000000");
        assert_eq!(stamp(0, 420), "19700101_070000");
        let mut props = BTreeMap::new();
        props.insert("ro.product.marketname".to_string(), "Pixel 9".to_string());
        props.insert("ro.soc.model".to_string(), "Tensor".to_string());
        props.insert("ro.miui.ui.version.name".to_string(), "V816".to_string());
        let device = json!({
            "manufacturer": "Google", "brand": "google", "model": "Pixel",
            "device": "tokay", "product": "tokay", "hardware": "tensor",
            "board": "tokay", "supportedAbis": ["arm64-v8a", "armeabi-v7a"],
            "hasRam": true, "ramTotalMb": 8192, "ramAvailMb": 4096, "lowMemory": false,
            "screen": "1080x2400 @420dpi", "locale": "en-US", "timeZone": "UTC",
            "sdkInt": 34, "release": "14", "codename": "REL", "securityPatch": "2024-01-05",
            "buildId": "AP1A", "display": "AP1A.240105", "incremental": "123",
            "fingerprint": "google/tokay/tokay:14/AP1A", "buildType": "user", "tags": "release-keys",
            "kernelVersion": "5.15.1", "packageName": "com.huskydg.magicv2ray",
            "hasPackageInfo": true, "versionName": "v7.1.6", "versionCode": 251,
            "installer": "com.android.vending", "webview": "com.google.android.webview 120.0"
        });
        let out = device_info_text(
            &device,
            &props,
            "== Runtime ==\nid: uid=1\n",
            0,
            0,
            "UTC",
            true,
        );
        let line = |k: &str, v: &str| format!("{:<22} {}\n", format!("{k}:"), v.trim());
        assert!(out.starts_with("Magic V2Ray - device info\nGenerated: 1970-01-01 00:00:00 +0000 (UTC)\n\n== Device ==\n"));
        assert!(out.contains(&line("Device (full name)", "Pixel 9 / Google Pixel")));
        assert!(out.contains(&line("Hardware / board", "tensor / tokay")));
        assert!(out.contains(&line("SoC", "Tensor (platform )")));
        assert!(out.contains(&line("CPU ABIs", "[arm64-v8a, armeabi-v7a]")));
        assert!(out.contains(&line("RAM", "8192 MB total, 4096 MB available")));
        assert!(out.contains(&line("Version", "14 (SDK 34)")));
        assert!(out.contains(&line("ro.miui.ui.version.name", "V816")));
        assert!(out.contains(&line("Version", "v7.1.6 (251)")));
        assert!(out.contains(&line("Installer", "com.android.vending")));
        assert!(out.contains(&line("WebView", "com.google.android.webview 120.0")));
        assert!(out.contains(&line("Run mode", "Non-root (VpnService)")));
        assert!(out.contains("== Runtime ==\nid: uid=1\n"));
        assert!(out.ends_with("== Properties ==\n[ro.miui.ui.version.name]: [V816]\n[ro.product.marketname]: [Pixel 9]\n[ro.soc.model]: [Tensor]\n"));
    }
}
