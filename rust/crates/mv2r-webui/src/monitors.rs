//! `main.js` monitors and remaining page panels (U9 batch 5): proxy-info
//! panel, Traffic Monitor (tunnel + devices), Latency monitor + chart, Mobile
//! IP Hunter, Shizuku share card, WARP account generation, pending-subscription
//! import, deep links and background-work suspend/resume.
//!
//! Pure helpers (`tmon_dev_state`, `tmon_groups`, `latency_stats_view`,
//! `latency_chart_svg`, `pinfo_values`, `shizuku_share_view`,
//! `warp_registration_fields`, `traffic_limit_parse`, ...) are host-testable
//! and pinned by `tests/fixtures/batch5.json`.

use mv2r_core::util::{js_to_string, js_trim, truthy};
use mv2r_core::webui_misc;
use serde_json::{json, Map, Value};
use std::sync::OnceLock;
use wasm_bindgen::prelude::*;

pub const TMON_POLL_MS: i32 = 1000;
pub const TMON_IP_POLL_MS: i32 = 2000;
pub const TMON_MAX_SAMPLES: usize = 120;
pub const TMON_MAX_ROWS: usize = 100;
pub const TMON_IFACE: &str = "xraytun0";
pub const LATENCY_MAX_SAMPLES: usize = 60;
pub const LATENCY_POLL_MS: i32 = 2000;
pub const LATENCY_ADDR_SPLIT_MARKER: &str = "___ADDR_INFO_SPLIT___";
pub const PINFO_FIELDS: [&str; 14] = [
    "ip",
    "isp",
    "org",
    "asn",
    "node",
    "latency",
    "country",
    "region",
    "city",
    "timezone",
    "postal",
    "continent",
    "lat",
    "lon",
];

fn num_js(n: f64) -> String {
    mv2r_core::util::js_number_to_string(n)
}

fn num_val(v: Option<&Value>) -> f64 {
    match v {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(Value::String(s)) => mv2r_core::util::parse_js_number(s).unwrap_or(f64::NAN),
        _ => f64::NAN,
    }
}

#[cfg(target_arch = "wasm32")]
fn finite_or_nan(v: Option<&Value>) -> f64 {
    let n = num_val(v);
    if n.is_finite() {
        n
    } else {
        f64::NAN
    }
}

fn js_round(x: f64) -> f64 {
    if !x.is_finite() {
        return x;
    }
    (x + 0.5).floor()
}

// ---------------------------------------------------------------------------
// Traffic monitor pure helpers
// ---------------------------------------------------------------------------

/// `_tmonDevState(mac)` over `_tmonCtl` (`{blocked:[], limit:{}, quota:{}}`).
pub fn tmon_dev_state(mac: &str, ctl: &Value) -> Value {
    let blocked = ctl
        .get("blocked")
        .and_then(Value::as_array)
        .map(|a| a.iter().any(|x| x.as_str() == Some(mac)))
        .unwrap_or(false);
    let limit_obj = ctl.get("limit").and_then(Value::as_object);
    let own = limit_obj
        .and_then(|m| m.get(mac))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let star = limit_obj
        .and_then(|m| m.get("*"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    // JS `own || c.limit['*'] || 0`: a stored 0 falls through to the default.
    let own_truthy = own != 0.0;
    let limit = if own_truthy {
        own
    } else if star != 0.0 {
        star
    } else {
        0.0
    };
    let mut used = 0.0;
    let q = ctl.get("quota").and_then(|q| q.get(mac));
    if limit != 0.0 {
        if let Some(Value::Object(qm)) = q {
            for (_fam, left) in qm {
                let left_n = num_val(Some(left));
                if left_n.is_finite() {
                    used += (limit - left_n).max(0.0);
                }
            }
        }
    }
    let left = limit - used;
    let by_default = !own_truthy && limit != 0.0;
    let mut m = Map::new();
    m.insert("blocked".into(), Value::Bool(blocked));
    m.insert("limit".into(), js_num_value(limit));
    m.insert("byDefault".into(), Value::Bool(by_default));
    m.insert("left".into(), js_num_value(left));
    Value::Object(m)
}

fn js_num_value(n: f64) -> Value {
    if n.is_finite() {
        if n.fract() == 0.0 && n.abs() < 9e15 {
            json!(n as i64)
        } else {
            mv2r_core::util::number_value(n)
        }
    } else {
        Value::Null
    }
}

/// `_tmonGroups(sample, ipRate, ipDRate)` given the IP -> MAC memo.
pub fn tmon_groups(sample: &Value, ip_rate: &Value, ip_drate: &Value, mac_memo: &Value) -> Value {
    let empty_map = Map::new();
    let ips = sample
        .get("ips")
        .and_then(Value::as_object)
        .unwrap_or(&empty_map);
    let dips = sample
        .get("dips")
        .and_then(Value::as_object)
        .unwrap_or(&empty_map);
    let self_set: Vec<String> = sample
        .get("self")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(js_to_string).collect())
        .unwrap_or_default();
    let mut all_ips: Vec<String> = Vec::new();
    for k in ips.keys() {
        if !all_ips.contains(k) {
            all_ips.push(k.clone());
        }
    }
    for k in dips.keys() {
        if !all_ips.contains(k) {
            all_ips.push(k.clone());
        }
    }
    struct Group {
        self_: bool,
        mac: String,
        ips: Vec<String>,
        bytes: f64,
        rate: f64,
        down: f64,
        drate: f64,
    }
    let mut groups: Vec<(String, Group)> = Vec::new();
    let mut known = 0.0;
    let mut known_down = 0.0;
    for ip in &all_ips {
        let bytes = ips.get(ip).and_then(Value::as_f64).unwrap_or(0.0);
        let down = dips.get(ip).and_then(Value::as_f64).unwrap_or(0.0);
        known += bytes;
        known_down += down;
        if !(bytes > 0.0 || down > 0.0) {
            continue;
        }
        let (key, mac) = if self_set.iter().any(|x| x == ip) {
            ("self".to_string(), String::new())
        } else {
            let mac = mac_memo
                .get(ip)
                .filter(|v| truthy(Some(v)))
                .map(|v| js_to_string(v).to_lowercase())
                .unwrap_or_default();
            let key = if mac.is_empty() {
                format!("ip:{ip}")
            } else {
                format!("mac:{mac}")
            };
            (key, mac)
        };
        let idx = groups.iter().position(|(k, _)| *k == key);
        let gi = match idx {
            Some(i) => i,
            None => {
                groups.push((
                    key.clone(),
                    Group {
                        self_: key == "self",
                        mac: mac.clone(),
                        ips: Vec::new(),
                        bytes: 0.0,
                        rate: 0.0,
                        down: 0.0,
                        drate: 0.0,
                    },
                ));
                groups.len() - 1
            }
        };
        let g = &mut groups[gi].1;
        g.ips.push(ip.clone());
        g.bytes += bytes;
        g.down += down;
        g.rate += ip_rate.get(ip).and_then(Value::as_f64).unwrap_or(0.0);
        g.drate += ip_drate.get(ip).and_then(Value::as_f64).unwrap_or(0.0);
    }
    let mut ctl_macs: Vec<String> = Vec::new();
    if let Some(arr) = sample.get("blocked").and_then(Value::as_array) {
        for m in arr {
            let s = js_to_string(m);
            if !ctl_macs.contains(&s) {
                ctl_macs.push(s);
            }
        }
    }
    if let Some(m) = sample.get("limit").and_then(Value::as_object) {
        for k in m.keys() {
            if k != "*" && !ctl_macs.contains(k) {
                ctl_macs.push(k.clone());
            }
        }
    }
    for mac in ctl_macs {
        let key = format!("mac:{mac}");
        if groups.iter().any(|(k, _)| *k == key) {
            continue;
        }
        groups.push((
            key,
            Group {
                self_: false,
                mac,
                ips: Vec::new(),
                bytes: 0.0,
                rate: 0.0,
                down: 0.0,
                drate: 0.0,
            },
        ));
    }
    let mut rows: Vec<Group> = groups.into_iter().map(|(_, g)| g).collect();
    for g in &mut rows {
        g.ips.sort_by(|a, b| {
            let va = !a.contains(':');
            let vb = !b.contains(':');
            match (va, vb) {
                (true, false) => std::cmp::Ordering::Less,
                (false, true) => std::cmp::Ordering::Greater,
                _ => a.cmp(b),
            }
        });
    }
    rows.sort_by(|a, b| {
        let ta = a.bytes + a.down;
        let tb = b.bytes + b.down;
        tb.partial_cmp(&ta).unwrap_or(std::cmp::Ordering::Equal)
    });
    let rows_json: Vec<Value> = rows
        .into_iter()
        .map(|g| {
            json!({
                "self": g.self_,
                "mac": g.mac,
                "ips": g.ips,
                "bytes": js_num_value(g.bytes),
                "rate": js_num_value(g.rate),
                "down": js_num_value(g.down),
                "drate": js_num_value(g.drate),
            })
        })
        .collect();
    json!({ "rows": rows_json, "known": js_num_value(known), "knownDown": js_num_value(known_down) })
}

/// `_tmonCtlRun` verb validation: `^[a-z_]+( [0-9a-f:]+){1,2}$`.
pub fn tmon_ctl_cmd_valid(s: &str) -> bool {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"^[a-z_]+( [0-9a-f:]+){1,2}$").unwrap());
    re.is_match(s)
}

/// Error returned by [traffic_limit_parse] for an invalid limit input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrafficLimitError;

/// `promptTrafficLimit` OK handler: empty -> 0; otherwise bytes or Err.
pub fn traffic_limit_parse(raw: &str, unit_bytes: f64) -> Result<f64, TrafficLimitError> {
    let trimmed = js_trim(raw);
    if trimmed.is_empty() {
        return Ok(0.0);
    }
    let fixed = match trimmed.find(',') {
        Some(i) => format!("{}.{}", &trimmed[..i], &trimmed[i + 1..]),
        None => trimmed.to_string(),
    };
    let n = match mv2r_core::util::parse_js_number(&fixed) {
        Some(v) => v,
        None => return Err(TrafficLimitError),
    };
    let bytes = js_round(n * unit_bytes);
    if !n.is_finite() || n < 0.0 || bytes > 1e15 {
        return Err(TrafficLimitError);
    }
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// Latency monitor pure helpers
// ---------------------------------------------------------------------------

/// `parseFloat(raw)` for the probe time file; `None` when it did not produce
/// a positive number.
pub fn parse_latency_ms(raw: &str) -> Option<f64> {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r"^[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?").unwrap()
    });
    let t = js_trim(raw);
    if t.is_empty() {
        return None;
    }
    let m = re.find(t)?;
    let num = m.as_str().parse::<f64>().ok()?;
    if !num.is_normal() && num != 0.0 && num.is_nan() {
        return None;
    }
    if num.is_finite() && num > 0.0 {
        Some(js_round(num * 1000.0))
    } else {
        None
    }
}

/// `updateLatencyStats()` text/class view for `_latencySamples`.
pub fn latency_stats_view(samples: &[Option<f64>], lang: &str) -> Value {
    let last = samples.last().copied();
    let current = match last {
        Some(Some(ms)) => format!("{} ms", num_js(ms)),
        Some(None) => crate::i18n::tr_for(lang, "latency_timeout_label", &[]),
        None => "— ms".to_string(),
    };
    let timeout_class = matches!(last, Some(None));
    let valid: Vec<f64> = samples.iter().filter_map(|s| *s).collect();
    let loss_pct = if !samples.is_empty() {
        js_round(((samples.len() - valid.len()) as f64 / samples.len() as f64) * 100.0) as i64
    } else {
        0
    };
    let avg = if !valid.is_empty() {
        let sum: f64 = valid.iter().sum();
        format!("{} ms", num_js(js_round(sum / valid.len() as f64)))
    } else {
        "—".to_string()
    };
    let min = if !valid.is_empty() {
        let m = valid.iter().cloned().fold(f64::INFINITY, f64::min);
        format!("{} ms", num_js(m))
    } else {
        "—".to_string()
    };
    let max = if !valid.is_empty() {
        let m = valid.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        format!("{} ms", num_js(m))
    } else {
        "—".to_string()
    };
    let loss = if !samples.is_empty() {
        format!("{loss_pct}%")
    } else {
        "—".to_string()
    };
    json!({
        "current": current,
        "timeout_class": timeout_class,
        "avg": avg,
        "min": min,
        "max": max,
        "loss": loss,
    })
}

/// `renderLatencyChart()` SVG markup for a given chart width.
pub fn latency_chart_svg(samples: &[Option<f64>], width: f64) -> String {
    if samples.is_empty() {
        return String::new();
    }
    let height = 200.0_f64;
    let pad = 10.0_f64;
    let n = LATENCY_MAX_SAMPLES as f64;
    let slot_w = (width - pad * 2.0) / (n - 1.0).max(1.0);
    let valid: Vec<f64> = samples.iter().filter_map(|s| *s).collect();
    let data_max = if !valid.is_empty() {
        valid.iter().cloned().fold(f64::NEG_INFINITY, f64::max)
    } else {
        300.0
    };
    let chart_max = 3000.0_f64.max(((data_max * 1.25) / 100.0).ceil() * 100.0);
    let top = pad;
    let bottom = height - pad;
    let usable_h = bottom - top;
    let y_for = |ms: f64| bottom - (ms.min(chart_max) / chart_max) * usable_h;
    let mut parts: Vec<String> = Vec::new();
    for f in [0.0_f64, 0.5_f64, 1.0_f64] {
        let y = bottom - f * usable_h;
        parts.push(format!(
            "<line x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"var(--md-outline-variant)\" stroke-width=\"1\" stroke-dasharray=\"3,4\"/>",
            num_js(pad), num_js(y), num_js(width - pad), num_js(y)
        ));
        let ty = (y - 4.0).max(10.0);
        parts.push(format!(
            "<text x=\"{}\" y=\"{}\" font-size=\"10\" fill=\"var(--md-on-surface-variant)\" font-family=\"var(--md-font-mono)\">{}ms</text>",
            num_js(pad + 4.0), num_js(ty), num_js(js_round(f * chart_max))
        ));
    }
    let mut line_points: Vec<String> = Vec::new();
    let flush = |line_points: &mut Vec<String>, parts: &mut Vec<String>| {
        if line_points.len() > 1 {
            parts.push(format!(
                "<polyline points=\"{}\" fill=\"none\" stroke=\"var(--md-success)\" stroke-width=\"2\" stroke-linejoin=\"round\" stroke-linecap=\"round\"/>",
                line_points.join(" ")
            ));
        } else if line_points.len() == 1 {
            if let Some((x, y)) = line_points[0].split_once(',') {
                parts.push(format!(
                    "<circle cx=\"{x}\" cy=\"{y}\" r=\"2.5\" fill=\"var(--md-success)\"/>"
                ));
            }
        }
        line_points.clear();
    };
    for (i, s) in samples.iter().enumerate() {
        let x = pad + i as f64 * slot_w;
        match s {
            None => {
                flush(&mut line_points, &mut parts);
                let band_w = slot_w.max(3.0);
                parts.push(format!(
                    "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"var(--md-error)\" opacity=\"0.28\"/>",
                    num_js(x - band_w / 2.0), num_js(top), num_js(band_w), num_js(usable_h)
                ));
            }
            Some(ms) => {
                line_points.push(format!("{},{}", num_js(x), num_js(y_for(*ms))));
            }
        }
    }
    flush(&mut line_points, &mut parts);
    for i in (0..samples.len()).rev() {
        if let Some(ms) = samples[i] {
            let x = pad + i as f64 * slot_w;
            let y = y_for(ms);
            parts.push(format!(
                "<circle cx=\"{}\" cy=\"{}\" r=\"3.5\" fill=\"var(--md-success)\" stroke=\"var(--md-surface)\" stroke-width=\"1.5\"/>",
                num_js(x), num_js(y)
            ));
            break;
        }
    }
    parts.join("")
}

// ---------------------------------------------------------------------------
// Proxy info pure helpers
// ---------------------------------------------------------------------------

fn pinfo_field(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "-".to_string(),
        Some(Value::String(s)) if s.is_empty() => "-".to_string(),
        Some(other) => js_to_string(other),
    }
}

/// `refreshProxyInfo` panel values for a normalised geo reply.
pub fn pinfo_values(d: Option<&Value>, ms: Option<f64>, node_label: &str, lang: &str) -> Value {
    let maps = Map::new();
    let d = d.unwrap_or(&Value::Null);
    let _ = maps;
    let get = |k: &str| d.get(k);
    let isp = match get("isp") {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    };
    let org = match get("organization") {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    };
    let asn = match get("asn") {
        Some(v) if truthy(Some(v)) => format!("AS{}", js_to_string(v)),
        _ => String::new(),
    };
    let country = match get("country") {
        Some(v) if truthy(Some(v)) => {
            let c = js_to_string(v);
            match get("country_code") {
                Some(cc) if truthy(Some(cc)) => format!("{c} ({})", js_to_string(cc)),
                _ => c,
            }
        }
        _ => get("country_code").map(js_to_string).unwrap_or_default(),
    };
    let region = match get("region") {
        Some(v) if truthy(Some(v)) => {
            let c = js_to_string(v);
            match get("region_code") {
                Some(cc) if truthy(Some(cc)) => format!("{c} ({})", js_to_string(cc)),
                _ => c,
            }
        }
        _ => get("region_code").map(js_to_string).unwrap_or_default(),
    };
    let latency = match ms {
        Some(v) => format!("{} ms", num_js(v)),
        None => String::new(),
    };
    let mut fields = Map::new();
    fields.insert("ip".into(), Value::String(pinfo_field(get("ip"))));
    fields.insert(
        "isp".into(),
        Value::String(pinfo_field(Some(&Value::String(isp)))),
    );
    fields.insert(
        "org".into(),
        Value::String(pinfo_field(Some(&Value::String(org)))),
    );
    fields.insert(
        "asn".into(),
        Value::String(pinfo_field(Some(&Value::String(asn)))),
    );
    fields.insert(
        "node".into(),
        Value::String(pinfo_field(Some(&Value::String(node_label.to_string())))),
    );
    fields.insert(
        "latency".into(),
        Value::String(pinfo_field(Some(&Value::String(latency)))),
    );
    fields.insert(
        "country".into(),
        Value::String(pinfo_field(Some(&Value::String(country)))),
    );
    fields.insert(
        "region".into(),
        Value::String(pinfo_field(Some(&Value::String(region)))),
    );
    for (dst, key) in [
        ("city", "city"),
        ("timezone", "timezone"),
        ("postal", "postal_code"),
        ("continent", "continent_code"),
        ("lat", "latitude"),
        ("lon", "longitude"),
    ] {
        fields.insert(dst.into(), Value::String(pinfo_field(get(key))));
    }
    let (state_text, state_kind) = match ms {
        Some(v) => {
            let text = crate::i18n::tr_for(lang, "pinfo_check_ok", &[("ms", &num_js(v))]);
            (text, "ok".to_string())
        }
        None => (String::new(), String::new()),
    };
    json!({
        "fields": Value::Object(fields),
        "state_text": state_text,
        "state_kind": state_kind,
    })
}

// ---------------------------------------------------------------------------
// Shizuku share pure helpers
// ---------------------------------------------------------------------------

/// `_shizukuErrorText(code, detail)` in a specific language.
pub fn shizuku_error_text_lang(code: &str, detail: &str, lang: &str) -> String {
    let clean: String = code
        .chars()
        .filter(|c| c.is_ascii_lowercase() || *c == '_')
        .collect();
    let code_s = if code.is_empty() { "failed" } else { &clean };
    let key = format!("shizuku_err_{code_s}");
    let has = crate::i18n::has_key(lang, &key) || crate::i18n::has_key("en", &key);
    let base = if has {
        crate::i18n::tr_for(lang, &key, &[])
    } else {
        crate::i18n::tr_for(lang, "shizuku_err_failed", &[])
    };
    if detail.is_empty() {
        base
    } else {
        format!("{base} ({detail})")
    }
}

/// `refreshShizukuShare` message / button / enabled logic.
pub fn shizuku_share_view(info: &Value, lang: &str) -> Value {
    let flag = |k: &str| info.get(k).map(|v| truthy(Some(v))).unwrap_or(false);
    let s = |k: &str| match info.get(k) {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    };
    let supported = flag("supported");
    let state = s("state");
    let shizuku = s("shizuku");
    let adb_paired = flag("adbPaired");
    let root = flag("root");
    let engine_running = flag("engineRunning");
    let mut enabled = true;
    let (msg, label) = if !supported {
        enabled = false;
        (
            crate::i18n::tr_for(lang, "shizuku_state_unsupported", &[]),
            crate::i18n::tr_for(lang, "btn_shizuku_start", &[]),
        )
    } else if state == "STARTING" {
        (
            crate::i18n::tr_for(lang, "shizuku_state_starting", &[]),
            crate::i18n::tr_for(lang, "btn_shizuku_stop", &[]),
        )
    } else if state == "ACTIVE" {
        let n = info
            .get("clientCount")
            .map(|v| {
                if truthy(Some(v)) {
                    js_to_string(v)
                } else {
                    "0".to_string()
                }
            })
            .unwrap_or_else(|| "0".to_string());
        let up = webui_misc::shizuku_fmt_bytes(info.get("bytesUp"));
        let down = webui_misc::shizuku_fmt_bytes(info.get("bytesDown"));
        (
            crate::i18n::tr_for(
                lang,
                "shizuku_state_active",
                &[("n", &n), ("up", &up), ("down", &down)],
            ),
            crate::i18n::tr_for(lang, "btn_shizuku_stop", &[]),
        )
    } else if shizuku == "not_installed" && !adb_paired && !root {
        (
            crate::i18n::tr_for(lang, "shizuku_state_not_installed", &[]),
            crate::i18n::tr_for(lang, "btn_shizuku_install", &[]),
        )
    } else if shizuku == "not_running" && !adb_paired && !root {
        (
            crate::i18n::tr_for(lang, "shizuku_state_not_running", &[]),
            crate::i18n::tr_for(lang, "btn_shizuku_open", &[]),
        )
    } else if shizuku == "permission" && !adb_paired && !root {
        (
            crate::i18n::tr_for(lang, "shizuku_state_permission", &[]),
            crate::i18n::tr_for(lang, "btn_shizuku_grant", &[]),
        )
    } else if state == "ERROR" {
        let code = s("code");
        let detail = s("detail");
        (
            shizuku_error_text_lang(
                if code.is_empty() { "failed" } else { &code },
                &detail,
                lang,
            ),
            crate::i18n::tr_for(lang, "btn_shizuku_start", &[]),
        )
    } else if !engine_running {
        enabled = false;
        (
            crate::i18n::tr_for(lang, "shizuku_state_engine_off", &[]),
            crate::i18n::tr_for(lang, "btn_shizuku_start", &[]),
        )
    } else {
        (
            crate::i18n::tr_for(lang, "shizuku_state_ready", &[]),
            crate::i18n::tr_for(lang, "btn_shizuku_start", &[]),
        )
    };
    let adb_status_key = if adb_paired {
        if flag("adbTcp") {
            "adb_state_paired_tcp"
        } else {
            "adb_state_paired"
        }
    } else {
        "adb_state_unpaired"
    };
    let adb_btn_key = if adb_paired {
        "btn_adb_repair"
    } else {
        "btn_adb_pair"
    };
    json!({
        "msg": msg,
        "label": label,
        "enabled": enabled,
        "adb_status_text": crate::i18n::tr_for(lang, adb_status_key, &[]),
        "adb_btn_text": crate::i18n::tr_for(lang, adb_btn_key, &[]),
    })
}

/// `shizukuShareAction` start-callback error split on the first `|`.
pub fn parse_shizuku_start_error(err: &str) -> (String, String) {
    match err.find('|') {
        Some(i) => (err[..i].to_string(), err[i + 1..].to_string()),
        None => ("failed".to_string(), err.to_string()),
    }
}

// ---------------------------------------------------------------------------
// WARP registration pure helper
// ---------------------------------------------------------------------------

/// Reads the fields `generateWarpAccount` fills from Cloudflare's reply.
pub fn warp_registration_fields(reg: &Value) -> Option<Value> {
    let c = reg.get("config")?;
    let peer = c.get("peers")?.as_array()?.first()?;
    let public_key = peer.get("public_key").filter(|v| truthy(Some(v)))?;
    let endpoint_host = peer
        .get("endpoint")
        .and_then(|e| {
            e.get("host")
                .filter(|v| truthy(Some(v)))
                .or_else(|| e.get("v4").filter(|v| truthy(Some(v))))
        })
        .map(js_to_string)
        .unwrap_or_else(|| "engage.cloudflareclient.com:2408".to_string());
    let host_part = endpoint_host.split(':').next().unwrap_or("").to_string();
    let port_part = if endpoint_host.contains(':') {
        endpoint_host
            .split(':')
            .next_back()
            .unwrap_or("2408")
            .to_string()
    } else {
        "2408".to_string()
    };
    let reserved = c
        .get("client_id")
        .filter(|v| truthy(Some(v)))
        .map(|v| mv2r_core::node_config::warp_reserved_from_client_id(&js_to_string(v)))
        .unwrap_or_default();
    let mut addrs: Vec<String> = Vec::new();
    if let Some(v4) = c
        .get("interface")
        .and_then(|i| i.get("addresses"))
        .and_then(|a| a.get("v4"))
        .filter(|v| truthy(Some(v)))
    {
        addrs.push(format!("{}/32", js_to_string(v4)));
    }
    if let Some(v6) = c
        .get("interface")
        .and_then(|i| i.get("addresses"))
        .and_then(|a| a.get("v6"))
        .filter(|v| truthy(Some(v)))
    {
        addrs.push(format!("{}/128", js_to_string(v6)));
    }
    let local_address = if addrs.is_empty() {
        "172.16.0.2/32".to_string()
    } else {
        addrs.join(",")
    };
    Some(json!({
        "address": host_part,
        "port": if port_part.is_empty() { "2408".to_string() } else { port_part },
        "public_key": js_to_string(public_key),
        "reserved": reserved,
        "local_address": local_address,
    }))
}

// ---------------------------------------------------------------------------
// exports
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = openProxyInfo)]
pub fn open_proxy_info_js() {
    #[cfg(target_arch = "wasm32")]
    web::open_proxy_info();
}

#[wasm_bindgen(js_name = _pinfoSet)]
pub fn pinfo_set_js(field: JsValue, value: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let f = crate::dom::js_to_string(&field);
        web::pinfo_set(&f, &value);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (field, value);
}

#[wasm_bindgen(js_name = _pinfoState)]
pub fn pinfo_state_js(text: JsValue, kind: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let t = if text.is_undefined() || text.is_null() {
            String::new()
        } else {
            crate::dom::js_to_string(&text)
        };
        let k = if kind.is_undefined() || kind.is_null() {
            String::new()
        } else {
            crate::dom::js_to_string(&kind)
        };
        web::pinfo_state(&t, &k);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (text, kind);
}

#[wasm_bindgen(js_name = _fetchGeoRace)]
pub fn fetch_geo_race_js() -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        web::fetch_geo_race_js()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        js_sys::Promise::resolve(&JsValue::NULL)
    }
}

#[wasm_bindgen(js_name = refreshProxyInfo)]
pub fn refresh_proxy_info_js() {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn(web::refresh_proxy_info_impl());
    }
}

// ---- traffic monitor exports ----------------------------------------------

#[wasm_bindgen(js_name = _activeTrafficTab)]
pub fn active_traffic_tab_js() -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        match web::active_traffic_tab() {
            Some(s) => JsValue::from_str(&s),
            None => JsValue::NULL,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = _isTrafficTabActive)]
pub fn is_traffic_tab_active_js() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        web::active_traffic_tab().is_some()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

#[wasm_bindgen(js_name = _tmonSyncSubtabs)]
pub fn tmon_sync_subtabs_js() {
    #[cfg(target_arch = "wasm32")]
    web::tmon_sync_subtabs();
}

#[wasm_bindgen(js_name = switchTrafficSub)]
pub fn switch_traffic_sub_js(name: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let n = crate::dom::js_to_string(&name);
        web::switch_traffic_sub(&n);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = name;
}

#[wasm_bindgen(js_name = _tmonVerb)]
pub fn tmon_verb_js(verb: JsValue) -> String {
    let v = match crate::from_js(verb) {
        Some(Value::String(s)) => s,
        Some(x) if truthy(Some(&x)) => js_to_string(&x),
        _ => String::new(),
    };
    #[cfg(target_arch = "wasm32")]
    {
        crate::web_common::helper_cmd(&v)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        format!(
            "{}/bin/xhuskydg_helper proxy_control {v}",
            crate::paths::ROOT_MODDIR
        )
    }
}

#[wasm_bindgen(js_name = startTrafficMonitor)]
pub fn start_traffic_monitor_js() {
    #[cfg(target_arch = "wasm32")]
    web::start_traffic_monitor();
}

#[wasm_bindgen(js_name = startTrafficPolling)]
pub fn start_traffic_polling_js() {
    #[cfg(target_arch = "wasm32")]
    web::start_traffic_polling();
}

#[wasm_bindgen(js_name = stopTrafficPolling)]
pub fn stop_traffic_polling_js() {
    #[cfg(target_arch = "wasm32")]
    web::stop_traffic_polling();
}

#[wasm_bindgen(js_name = pollTraffic)]
pub fn poll_traffic_js() {
    #[cfg(target_arch = "wasm32")]
    web::poll_traffic();
}

#[wasm_bindgen(js_name = pollTrafficNonRoot)]
pub fn poll_traffic_non_root_js() {
    #[cfg(target_arch = "wasm32")]
    web::poll_traffic_non_root();
}

#[wasm_bindgen(js_name = pollTrafficIps)]
pub fn poll_traffic_ips_js() {
    #[cfg(target_arch = "wasm32")]
    web::poll_traffic_ips();
}

#[wasm_bindgen(js_name = _tmonApplyTun)]
pub fn tmon_apply_tun_js(sample: JsValue, meta: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let tx = crate::dom::to_number_js(&crate::dom::get_prop(&sample, "tx"));
        let rx = crate::dom::to_number_js(&crate::dom::get_prop(&sample, "rx"));
        let iface = crate::dom::string_prop(&meta, "iface");
        let unsupported = crate::dom::get_prop(&meta, "unsupported").is_truthy();
        let uid_tx = crate::dom::get_prop(&meta, "uidTx").as_f64();
        let uid_rx = crate::dom::get_prop(&meta, "uidRx").as_f64();
        web::apply_tun(
            &web::TunSample { tx, rx },
            &web::TunMeta {
                iface,
                unsupported,
                uid_tx,
                uid_rx,
            },
        );
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (sample, meta);
}

#[wasm_bindgen(js_name = renderTrafficChart)]
pub fn render_traffic_chart_js() {
    #[cfg(target_arch = "wasm32")]
    web::render_traffic_chart();
}

#[wasm_bindgen(js_name = _tmonGroups)]
pub fn tmon_groups_js(sample: JsValue, ip_rate: JsValue, ip_drate: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let s = crate::from_js(sample).unwrap_or(Value::Null);
        let r = crate::from_js(ip_rate).unwrap_or(json!({}));
        let dr = crate::from_js(ip_drate).unwrap_or(json!({}));
        let memo = web::mac_memo_json();
        crate::to_js(tmon_groups(&s, &r, &dr, &memo))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (sample, ip_rate, ip_drate);
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = _tmonApplyIps)]
pub fn tmon_apply_ips_js(sample: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let s = if sample.is_null() || sample.is_undefined() {
            None
        } else {
            crate::from_js(sample)
        };
        web::apply_ips(s.as_ref());
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = sample;
}

#[wasm_bindgen(js_name = renderTrafficIpList)]
pub fn render_traffic_ip_list_js(
    rows: JsValue,
    other: JsValue,
    other_down: JsValue,
    total: JsValue,
) {
    #[cfg(target_arch = "wasm32")]
    {
        let r = match crate::from_js(rows) {
            Some(Value::Array(a)) => a,
            _ => Vec::new(),
        };
        let o = crate::dom::to_number_js(&other);
        let od = crate::dom::to_number_js(&other_down);
        let t = crate::dom::to_number_js(&total);
        web::render_traffic_ip_list(&r, o, od, t);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (rows, other, other_down, total);
}

#[wasm_bindgen(js_name = _tmonDevState)]
pub fn tmon_dev_state_js(mac: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let m = crate::dom::js_to_string(&mac);
        let ctl = web::current_ctl();
        crate::to_js(tmon_dev_state(&m, &ctl))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = mac;
        crate::to_js(json!({}))
    }
}

#[wasm_bindgen(js_name = _tmonDevActions)]
pub fn tmon_dev_actions_js(mac: JsValue, st: JsValue) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        let m = crate::dom::js_to_string(&mac);
        let s = crate::from_js(st).unwrap_or(json!({}));
        match web::tmon_dev_actions(&m, &s) {
            Some(el) => el.into(),
            None => JsValue::NULL,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (mac, st);
        JsValue::NULL
    }
}

#[wasm_bindgen(js_name = _tmonCtlRun)]
pub fn tmon_ctl_run_js(verb_with_args: JsValue, ok_key: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let v = crate::dom::js_to_string(&verb_with_args);
        let k = crate::dom::js_to_string(&ok_key);
        web::tmon_ctl_run(&v, &k);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (verb_with_args, ok_key);
}

#[wasm_bindgen(js_name = trafficBlockToggle)]
pub fn traffic_block_toggle_js(mac: JsValue, blocked: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let m = crate::dom::js_to_string(&mac);
        let b = blocked.is_truthy();
        crate::js_async::spawn(web::traffic_block_toggle(m, b));
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (mac, blocked);
}

#[wasm_bindgen(js_name = trafficSetLimit)]
pub fn traffic_set_limit_js(mac: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let m = crate::dom::js_to_string(&mac);
        crate::js_async::spawn(web::traffic_set_limit(m));
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = mac;
}

#[wasm_bindgen(js_name = trafficSetLimitAll)]
pub fn traffic_set_limit_all_js() {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn(web::traffic_set_limit_all());
    }
}

#[wasm_bindgen(js_name = trafficResetDevice)]
pub fn traffic_reset_device_js(mac: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let m = crate::dom::js_to_string(&mac);
        web::traffic_reset_device(&m);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = mac;
}

#[wasm_bindgen(js_name = _tmonSyncLimitAll)]
pub fn tmon_sync_limit_all_js() {
    #[cfg(target_arch = "wasm32")]
    web::tmon_sync_limit_all();
}

#[wasm_bindgen(js_name = promptTrafficLimit)]
pub fn prompt_traffic_limit_js(title: JsValue, current: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let t = crate::dom::js_to_string(&title);
        let c = crate::dom::to_number_js(&current);
        web::prompt_traffic_limit_js(&t, c)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (title, current);
        js_sys::Promise::resolve(&JsValue::NULL)
    }
}

#[wasm_bindgen(js_name = resetTrafficCounters)]
pub fn reset_traffic_counters_js() {
    #[cfg(target_arch = "wasm32")]
    web::reset_traffic_counters();
}

#[wasm_bindgen(js_name = toggleTrafficCounting)]
pub fn toggle_traffic_counting_js() {
    #[cfg(target_arch = "wasm32")]
    web::toggle_traffic_counting();
}

// ---- latency monitor exports ----------------------------------------------

#[wasm_bindgen(js_name = _isLatencyTabActive)]
pub fn is_latency_tab_active_js() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        web::is_latency_tab_active()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

#[wasm_bindgen(js_name = startLatencyMonitor)]
pub fn start_latency_monitor_js() {
    #[cfg(target_arch = "wasm32")]
    web::start_latency_monitor();
}

#[wasm_bindgen(js_name = stopLatencyMonitor)]
pub fn stop_latency_monitor_js() {
    #[cfg(target_arch = "wasm32")]
    web::stop_latency_monitor();
}

#[wasm_bindgen(js_name = syncLatencyMonitorState)]
pub fn sync_latency_monitor_state_js() {
    #[cfg(target_arch = "wasm32")]
    web::sync_latency_monitor_state();
}

#[wasm_bindgen(js_name = startLatencyPolling)]
pub fn start_latency_polling_js() {
    #[cfg(target_arch = "wasm32")]
    web::start_latency_polling();
}

#[wasm_bindgen(js_name = stopLatencyPolling)]
pub fn stop_latency_polling_js() {
    #[cfg(target_arch = "wasm32")]
    web::stop_latency_polling();
}

#[wasm_bindgen(js_name = _latencyProbeKeepAlive)]
pub fn latency_probe_keep_alive_js() -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        web::latency_probe_keep_alive_js()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        js_sys::Promise::resolve(&JsValue::NULL)
    }
}

#[wasm_bindgen(js_name = _latencyProbeFresh)]
pub fn latency_probe_fresh_js() -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        web::latency_probe_fresh_js()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        js_sys::Promise::resolve(&JsValue::NULL)
    }
}

#[wasm_bindgen(js_name = pollLatencyNonRoot)]
pub fn poll_latency_non_root_js() {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn(web::poll_latency_non_root_impl());
    }
}

#[wasm_bindgen(js_name = pollLatency)]
pub fn poll_latency_js() {
    #[cfg(target_arch = "wasm32")]
    web::poll_latency();
}

#[wasm_bindgen(js_name = renderNetworkInterfaceInfo)]
pub fn render_network_interface_info_js(raw: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let r = if raw.is_undefined() || raw.is_null() {
            String::new()
        } else {
            crate::dom::js_to_string(&raw)
        };
        web::render_network_interface_info(&r);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = raw;
}

#[wasm_bindgen(js_name = updateLatencyStats)]
pub fn update_latency_stats_js() {
    #[cfg(target_arch = "wasm32")]
    web::update_latency_stats_impl();
}

#[wasm_bindgen(js_name = renderLatencyChart)]
pub fn render_latency_chart_js() {
    #[cfg(target_arch = "wasm32")]
    web::render_latency_chart_impl();
}

// ---- IP hunter exports -----------------------------------------------------

#[wasm_bindgen(js_name = syncIpHunterState)]
pub fn sync_ip_hunter_state_js() {
    #[cfg(target_arch = "wasm32")]
    web::sync_ip_hunter_state();
}

#[wasm_bindgen(js_name = toggleIpHunter)]
pub fn toggle_ip_hunter_js() {
    #[cfg(target_arch = "wasm32")]
    web::toggle_ip_hunter();
}

#[wasm_bindgen(js_name = onIpHunterInputChange)]
pub fn on_ip_hunter_input_change_js() {
    #[cfg(target_arch = "wasm32")]
    web::on_ip_hunter_input_change();
}

#[wasm_bindgen(js_name = saveIpHunterPrefixes)]
pub fn save_ip_hunter_prefixes_js() {
    #[cfg(target_arch = "wasm32")]
    web::save_ip_hunter_prefixes();
}

// ---- Shizuku share exports -------------------------------------------------

#[wasm_bindgen(js_name = initShizukuShare)]
pub fn init_shizuku_share_js() {
    #[cfg(target_arch = "wasm32")]
    web::init_shizuku_share_impl();
}

#[wasm_bindgen(js_name = saveShizukuShareSettings)]
pub fn save_shizuku_share_settings_js() {
    #[cfg(target_arch = "wasm32")]
    web::save_shizuku_share_settings_impl();
}

#[wasm_bindgen(js_name = refreshShizukuShare)]
pub fn refresh_shizuku_share_js() {
    #[cfg(target_arch = "wasm32")]
    web::refresh_shizuku_share_impl();
}

#[wasm_bindgen(js_name = adbPairAction)]
pub fn adb_pair_action_js() {
    #[cfg(target_arch = "wasm32")]
    web::adb_pair_action_impl();
}

#[wasm_bindgen(js_name = shizukuShareAction)]
pub fn shizuku_share_action_js() {
    #[cfg(target_arch = "wasm32")]
    web::shizuku_share_action_impl();
}

// ---- WARP, pending sublist, deep links, suspend/resume exports -------------

#[wasm_bindgen(js_name = generateWarpAccount)]
pub fn generate_warp_account_js() {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn(web::generate_warp_account_impl());
    }
}

#[wasm_bindgen(js_name = importPendingSublist)]
pub fn import_pending_sublist_js() {
    #[cfg(target_arch = "wasm32")]
    web::import_pending_sublist_impl();
}

#[wasm_bindgen(js_name = checkDeepLink)]
pub fn check_deep_link_js() {
    #[cfg(target_arch = "wasm32")]
    {
        crate::js_async::spawn(web::check_deep_link_impl());
    }
}

#[wasm_bindgen(js_name = _suspendBackgroundWork)]
pub fn suspend_background_work_js() {
    #[cfg(target_arch = "wasm32")]
    web::suspend_background_work();
}

#[wasm_bindgen(js_name = _resumeBackgroundWork)]
pub fn resume_background_work_js() {
    #[cfg(target_arch = "wasm32")]
    web::resume_background_work();
}

/// Called from `webuiInit`: hides the IP hunter panel in non-root mode and
/// starts the Shizuku card poller after page load.
pub fn init() {
    #[cfg(target_arch = "wasm32")]
    web::init();
}

// ---------------------------------------------------------------------------
// wasm DOM glue
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
pub(crate) mod web {
    use super::*;
    use crate::app_state as st;
    use crate::dom;
    use crate::js_async;
    use crate::paths::{run_paths, sh_quote};
    use crate::state_flow;
    use crate::web_common as wc;
    use mv2r_core::util::parse_int_str;
    use serde_json::json;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::JsCast;
    use web_sys::Element;

    fn t(key: &str) -> String {
        crate::i18n::tr(key, &[])
    }

    fn t_params(key: &str, params: &[(&str, &str)]) -> String {
        crate::i18n::tr(key, params)
    }

    fn toast(msg: &str, kind: &str) {
        dom::show_toast(msg, Some(kind));
    }

    fn active_tab_id() -> Option<String> {
        dom::doc_query_all(".tab-content.active")
            .into_iter()
            .next()
            .and_then(|e| e.get_attribute("id"))
    }

    fn doc_hidden() -> bool {
        dom::document().map(|d| d.hidden()).unwrap_or(false)
    }

    // ---- proxy info panel -----------------------------------------------------

    thread_local! {
        static PINFO_BUSY: Cell<bool> = const { Cell::new(false) };
    }

    pub fn pinfo_set(field: &str, value: &JsValue) {
        let Some(el) = dom::el(&format!("pinfo-{field}")) else {
            return;
        };
        let v = if value.is_undefined() || value.is_null() {
            "-".to_string()
        } else {
            let s = dom::js_to_string(value);
            if s.is_empty() {
                "-".to_string()
            } else {
                s
            }
        };
        dom::set_text(&el, &v);
    }

    fn pinfo_set_str(field: &str, value: &str) {
        pinfo_set(field, &JsValue::from_str(value));
    }

    pub fn pinfo_state(text: &str, kind: &str) {
        let Some(el) = dom::el("pinfo-state") else {
            return;
        };
        dom::set_inner_html(&el, "");
        dom::set_class(
            &el,
            &format!(
                "pinfo-state{}",
                if kind.is_empty() {
                    String::new()
                } else {
                    format!(" {kind}")
                }
            ),
        );
        if text.is_empty() {
            dom::set_bool_prop(el.as_ref(), "hidden", true);
            return;
        }
        if kind == "busy" {
            if let Some(sp) = dom::create("div") {
                dom::set_class(&sp, "spinner-sm");
                dom::append(&el, &sp);
            }
        }
        if let Some(tx) = dom::create("span") {
            dom::set_text(&tx, text);
            dom::append(&el, &tx);
        }
        dom::set_bool_prop(el.as_ref(), "hidden", false);
    }

    struct GeoRace {
        pending: usize,
        done: bool,
        partial: Option<(Value, Option<f64>)>,
    }

    pub fn fetch_geo_race_js() -> js_sys::Promise {
        let resolve_slot: Rc<RefCell<Option<js_sys::Function>>> = Rc::new(RefCell::new(None));
        let rs = resolve_slot.clone();
        let promise = js_sys::Promise::new(&mut |resolve, _reject| {
            *rs.borrow_mut() = Some(resolve);
        });
        let state = Rc::new(RefCell::new(GeoRace {
            pending: 2,
            done: false,
            partial: None,
        }));
        let resolve_slot_c = resolve_slot.clone();
        let finish: Rc<dyn Fn(&Rc<RefCell<GeoRace>>, Value)> =
            Rc::new(move |state: &Rc<RefCell<GeoRace>>, value: Value| {
                let mut s = state.borrow_mut();
                if s.done {
                    return;
                }
                s.done = true;
                drop(s);
                if let Some(resolve) = resolve_slot_c.borrow_mut().take() {
                    let d = value.get("d").cloned().unwrap_or(Value::Null);
                    let ms = value.get("ms").cloned().unwrap_or(Value::Null);
                    let obj = js_sys::Object::new();
                    dom::set_prop(
                        &obj,
                        "d",
                        if d.is_null() {
                            JsValue::NULL
                        } else {
                            crate::to_js(d)
                        },
                    );
                    dom::set_prop(
                        &obj,
                        "ms",
                        match ms {
                            Value::Number(n) => JsValue::from_f64(n.as_f64().unwrap_or(f64::NAN)),
                            _ => JsValue::NULL,
                        },
                    );
                    let _ = resolve.call1(&JsValue::UNDEFINED, &obj);
                }
            });
        let (addr, port) = st::socks_endpoint();
        let socks = format!("{addr}:{port}");
        for (url, is_who) in [
            ("https://api.ip.sb/geoip", false),
            ("https://ipwho.is/", true),
        ] {
            let state_c = state.clone();
            let socks_c = socks.clone();
            let finish_c = finish.clone();
            js_async::spawn(async move {
                let opts = json!({
                    "url": url,
                    "socks": socks_c,
                    "timeoutMs": 8000,
                    "failOnError": false
                });
                let res = state_flow::web::http_request_value(opts).await;
                let ok = res.get("ok").map(|v| truthy(Some(v))).unwrap_or(false);
                let body = res.get("body").and_then(Value::as_str).unwrap_or("");
                let mut d_val = Value::Null;
                if let Ok(parsed) = serde_json::from_str::<Value>(js_trim(body)) {
                    d_val = if is_who {
                        webui_misc::normalize_geo_ip_who(Some(&parsed))
                    } else {
                        webui_misc::normalize_geo_ip_sb(Some(&parsed))
                    };
                }
                if !d_val.is_null() {
                    let ms = if ok {
                        res.get("totalMs")
                            .filter(|v| !v.is_null())
                            .and_then(Value::as_f64)
                    } else {
                        None
                    };
                    if webui_misc::geo_complete(Some(&d_val)) {
                        finish_c(&state_c, json!({ "d": d_val, "ms": ms }));
                        return;
                    }
                    let mut s = state_c.borrow_mut();
                    if !s.done && s.partial.is_none() {
                        s.partial = Some((d_val, ms));
                    }
                }
                let mut s = state_c.borrow_mut();
                if s.done {
                    return;
                }
                s.pending = s.pending.saturating_sub(1);
                if s.pending == 0 {
                    let partial = s.partial.take();
                    drop(s);
                    match partial {
                        Some((d, ms)) => finish_c(&state_c, json!({ "d": d, "ms": ms })),
                        None => finish_c(&state_c, json!({ "d": Value::Null, "ms": Value::Null })),
                    }
                }
            });
        }
        promise
    }

    pub fn open_proxy_info() {
        let Some(badge) = dom::el("service-status") else {
            return;
        };
        if !badge.class_list().contains("active") {
            toast(&t("status_ip_not_running"), "error");
            return;
        }
        crate::main_shell::web::switch_tab(JsValue::from_str("tab-proxyinfo"), JsValue::UNDEFINED);
        js_async::spawn(refresh_proxy_info_impl());
    }

    /// Real ping of the server through the running proxy (`_testServerResponse`).
    /// `ksu.latencyProbe` (LatencyProbe.java) measures a warm connection, like
    /// "Check HTTP"; without that bridge call (remote WebUI, older APK) it
    /// falls back to a fresh request, which counts the handshakes.
    /// Independent of the IP lookup, so it shows even if that fails.
    async fn test_server_response_impl() {
        let Some(el) = dom::el("pinfo-server") else {
            return;
        };
        dom::set_class(&el, "");
        dom::set_text(&el, &t("pinfo_server_checking"));
        let has_bridge = dom::ksu()
            .map(|k| dom::has_method(&k, "latencyProbe"))
            .unwrap_or(false);
        let ms: Option<f64> = if has_bridge {
            // drop a connection left from an earlier node, so this measures the current one
            if let Some(k) = dom::ksu() {
                if dom::has_method(&k, "latencyProbeReset") {
                    let _ = dom::call_method(&k, "latencyProbeReset", &[]);
                }
            }
            match js_async::JsFuture::new(latency_probe_keep_alive_js()).await {
                Ok(v) => v.as_f64().filter(|n| n.is_finite()),
                Err(_) => None,
            }
        } else {
            match js_async::JsFuture::new(latency_probe_fresh_js()).await {
                Ok(v) => v.as_f64().filter(|n| n.is_finite()),
                Err(_) => None,
            }
        };
        let Some(el) = dom::el("pinfo-server") else {
            return;
        };
        match ms {
            None => {
                dom::set_class(&el, "error");
                dom::set_text(&el, &t("pinfo_server_failed"));
            }
            Some(ms) => {
                dom::set_class(&el, "ok");
                dom::set_text(&el, &format!("{} ms", num_js(ms.round())));
            }
        }
    }

    pub async fn refresh_proxy_info_impl() {
        if PINFO_BUSY.with(|b| b.get()) {
            return;
        }
        PINFO_BUSY.with(|b| b.set(true));
        let panel = dom::document().and_then(|d| d.query_selector(".pinfo-panel").ok().flatten());
        let btn = dom::el("pinfo-refresh-btn");
        if let Some(b) = &btn {
            dom::set_bool_prop(b.as_ref(), "disabled", true);
        }
        if let Some(p) = &panel {
            let _ = p.class_list().add_1("loading");
        }
        pinfo_state(&t("pinfo_checking"), "busy");
        let race = fetch_geo_race_js();
        // Runs in parallel with the IP lookup; "Check again" stays disabled until both are done.
        let server_test = test_server_response_impl();
        let result = match js_async::JsFuture::new(race).await {
            Ok(v) => crate::from_js(v).unwrap_or(Value::Null),
            Err(_) => Value::Null,
        };
        let d = result.get("d").filter(|v| truthy(Some(v))).cloned();
        let ms = result.get("ms").and_then(Value::as_f64);
        if let Some(d_val) = d {
            let node_label = state_flow::web::get_active_node_label_impl();
            let lang = crate::i18n::effective_lang();
            let view = pinfo_values(Some(&d_val), ms, &node_label, &lang);
            if let Some(fields) = view.get("fields").and_then(Value::as_object) {
                for f in PINFO_FIELDS {
                    let v = fields.get(f).and_then(Value::as_str).unwrap_or("-");
                    pinfo_set_str(f, v);
                }
            }
            pinfo_state(
                view.get("state_text").and_then(Value::as_str).unwrap_or(""),
                view.get("state_kind").and_then(Value::as_str).unwrap_or(""),
            );
        } else {
            for f in PINFO_FIELDS {
                pinfo_set(f, &JsValue::NULL);
            }
            pinfo_state(&t("pinfo_failed"), "error");
        }
        server_test.await;
        PINFO_BUSY.with(|b| b.set(false));
        if let Some(b) = &btn {
            dom::set_bool_prop(b.as_ref(), "disabled", false);
        }
        if let Some(p) = &panel {
            let _ = p.class_list().remove_1("loading");
        }
    }

    // ---- traffic monitor ------------------------------------------------------

    struct TrafficState {
        timer: Option<(i32, Closure<dyn FnMut()>)>,
        busy: bool,
        counting: bool,
        prev: Option<(f64, bool, f64, f64)>,
        ip_prev: Option<(f64, Value, Value)>,
        hist: Vec<(f64, f64)>, // (up, down)
        mac_memo: Map<String, Value>,
        sub: String,
        ctl: Value,
    }

    thread_local! {
        static TRAFFIC: RefCell<TrafficState> = RefCell::new(TrafficState {
            timer: None,
            busy: false,
            counting: true,
            prev: None,
            ip_prev: None,
            hist: Vec::new(),
            mac_memo: Map::new(),
            sub: "tun".to_string(),
            ctl: json!({ "blocked": [], "limit": {}, "quota": {} }),
        });
    }

    pub fn mac_memo_json() -> Value {
        TRAFFIC.with(|t| Value::Object(t.borrow().mac_memo.clone()))
    }

    pub fn current_ctl() -> Value {
        TRAFFIC.with(|t| t.borrow().ctl.clone())
    }

    pub fn active_traffic_tab() -> Option<String> {
        if active_tab_id().as_deref() == Some("tab-traffic") {
            Some(TRAFFIC.with(|t| t.borrow().sub.clone()))
        } else {
            None
        }
    }

    pub fn tmon_sync_subtabs() {
        let sub = TRAFFIC.with(|t| t.borrow().sub.clone());
        for name in ["tun", "ip"] {
            let on = name == sub;
            if let Some(btn) = dom::el(&format!("traffic-subtab-{name}")) {
                dom::toggle_class(&btn, "active", on);
                dom::set_attr(&btn, "aria-selected", if on { "true" } else { "false" });
            }
            if let Some(pane) = dom::el(&format!("traffic-pane-{name}")) {
                dom::toggle_class(&pane, "active", on);
            }
        }
    }

    pub fn switch_traffic_sub(name: &str) {
        if name != "tun" && name != "ip" {
            return;
        }
        let cur = TRAFFIC.with(|t| t.borrow().sub.clone());
        if name == cur {
            return;
        }
        TRAFFIC.with(|t| t.borrow_mut().sub = name.to_string());
        tmon_sync_subtabs();
        if active_traffic_tab().is_some() {
            start_traffic_monitor();
        }
    }

    pub fn stop_traffic_polling() {
        let old = TRAFFIC.with(|t| t.borrow_mut().timer.take());
        if let Some((id, closure)) = old {
            let _ = dom::call_global("clearInterval", &[JsValue::from_f64(id as f64)]);
            drop(closure);
        }
        for id in ["traffic-status-dot", "traffic-ip-dot"] {
            if let Some(dot) = dom::el(id) {
                let _ = dot.class_list().remove_1("live");
            }
        }
    }

    pub fn start_traffic_polling() {
        stop_traffic_polling();
        TRAFFIC.with(|t| {
            let mut s = t.borrow_mut();
            s.prev = None;
            s.ip_prev = None;
        });
        poll_traffic();
        let ms = if active_traffic_tab().as_deref() == Some("ip") {
            TMON_IP_POLL_MS
        } else {
            TMON_POLL_MS
        };
        let closure = Closure::<dyn FnMut()>::new(|| {
            poll_traffic();
        });
        let func: &js_sys::Function = closure.as_ref().unchecked_ref();
        let id = dom::call_global(
            "setInterval",
            &[JsValue::from(func.clone()), JsValue::from_f64(ms as f64)],
        )
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0) as i32;
        if id != 0 {
            TRAFFIC.with(|t| t.borrow_mut().timer = Some((id, closure)));
        } else {
            closure.forget();
        }
    }

    pub fn start_traffic_monitor() {
        TRAFFIC.with(|t| t.borrow_mut().hist.clear());
        tmon_sync_subtabs();
        if let Some(acts) = dom::el("traffic-root-actions") {
            dom::set_style(
                &acts,
                "display",
                if run_paths().non_root { "none" } else { "" },
            );
        }
        render_traffic_chart();
        start_traffic_polling();
    }

    pub struct TunSample {
        pub tx: f64,
        pub rx: f64,
    }

    #[derive(Default)]
    pub struct TunMeta {
        pub iface: String,
        pub unsupported: bool,
        pub uid_tx: Option<f64>,
        pub uid_rx: Option<f64>,
    }

    pub fn poll_traffic() {
        let busy = TRAFFIC.with(|t| t.borrow().busy);
        if busy {
            return;
        }
        let Some(tab) = active_traffic_tab() else {
            return;
        };
        if tab == "ip" {
            poll_traffic_ips();
            return;
        }
        if run_paths().non_root {
            poll_traffic_non_root();
            return;
        }
        TRAFFIC.with(|t| t.borrow_mut().busy = true);
        let base = format!("/sys/class/net/{TMON_IFACE}/statistics");
        let cmd = format!("cat {base}/tx_bytes {base}/rx_bytes 2>/dev/null");
        dom::exec_shell(&cmd, move |out, _err, _errno| {
            TRAFFIC.with(|t| t.borrow_mut().busy = false);
            if active_traffic_tab().as_deref() != Some("tun") || doc_hidden() {
                return;
            }
            let out_s = if out.is_truthy() {
                dom::js_to_string(&out)
            } else {
                String::new()
            };
            let parts: Vec<&str> = out_s
                .split(|c: char| mv2r_core::util::is_js_whitespace(c))
                .filter(|s| !s.is_empty())
                .collect();
            let tx = parts
                .first()
                .and_then(|s| parse_int_str(s))
                .map(|v| v.trunc())
                .unwrap_or(f64::NAN);
            let rx = parts
                .get(1)
                .and_then(|s| parse_int_str(s))
                .map(|v| v.trunc())
                .unwrap_or(f64::NAN);
            apply_tun(
                &TunSample { tx, rx },
                &TunMeta {
                    iface: TMON_IFACE.to_string(),
                    ..Default::default()
                },
            );
        });
    }

    pub fn poll_traffic_non_root() {
        let mut j: Option<Value> = None;
        if let Some(k) = dom::ksu() {
            if dom::has_method(&k, "trafficStats") {
                if let Ok(ret) = dom::call_method_result(&k, "trafficStats", &[]) {
                    if ret.is_truthy() {
                        let s = dom::js_to_string(&ret);
                        j = serde_json::from_str::<Value>(js_trim(&s)).ok();
                    }
                }
            }
        }
        let Some(j) = j.filter(|v| v.is_object()) else {
            apply_tun(
                &TunSample {
                    tx: f64::NAN,
                    rx: f64::NAN,
                },
                &TunMeta {
                    iface: String::new(),
                    unsupported: true,
                    ..Default::default()
                },
            );
            return;
        };
        let tx = finite_or_nan(j.get("tx"));
        let rx = finite_or_nan(j.get("rx"));
        let iface = j
            .get("iface")
            .filter(|v| truthy(Some(v)))
            .map(js_to_string)
            .unwrap_or_default();
        let uid_tx = j.get("uidTx").and_then(Value::as_f64);
        let uid_rx = j.get("uidRx").and_then(Value::as_f64);
        let _ = j.get("src");
        apply_tun(
            &TunSample { tx, rx },
            &TunMeta {
                iface,
                unsupported: false,
                uid_tx,
                uid_rx,
            },
        );
    }

    pub fn poll_traffic_ips() {
        if run_paths().non_root {
            apply_ips(None);
            return;
        }
        TRAFFIC.with(|t| t.borrow_mut().busy = true);
        let file = format!("{}/run/traffic", wc::stub_dir());
        let cmd = format!(
            "{} >/dev/null 2>&1 && cat '{file}'",
            wc::helper_cmd("traffic_poll")
        );
        dom::exec_shell(&cmd, move |out, _err, _errno| {
            TRAFFIC.with(|t| t.borrow_mut().busy = false);
            if active_traffic_tab().as_deref() != Some("ip") || doc_hidden() {
                return;
            }
            let out_s = if out.is_truthy() {
                dom::js_to_string(&out)
            } else {
                String::new()
            };
            let parsed = webui_misc::tmon_parse(&out_s);
            apply_ips(Some(&parsed));
        });
    }

    pub fn apply_tun(sample: &TunSample, meta: &TunMeta) {
        let now = js_sys::Date::now();
        let have_tun =
            sample.tx.is_finite() && sample.rx.is_finite() && sample.tx >= 0.0 && sample.rx >= 0.0;
        let (up, down) = TRAFFIC.with(|t| {
            let mut s = t.borrow_mut();
            let mut up = f64::NAN;
            let mut down = f64::NAN;
            let dt = match s.prev {
                Some((t0, _, _, _)) => (now - t0) / 1000.0,
                None => 0.0,
            };
            if have_tun {
                if let Some((_, prev_have, prev_tx, prev_rx)) = s.prev {
                    if prev_have && dt > 0.0 {
                        up = ((sample.tx - prev_tx) / dt).max(0.0);
                        down = ((sample.rx - prev_rx) / dt).max(0.0);
                    }
                }
            }
            s.prev = Some((now, have_tun, sample.tx, sample.rx));
            if up.is_finite() {
                s.hist.push((up, down));
                if s.hist.len() > TMON_MAX_SAMPLES {
                    s.hist.remove(0);
                }
            }
            (up, down)
        });
        let non_root = run_paths().non_root;
        let iface_name = if !meta.iface.is_empty() {
            meta.iface.clone()
        } else if non_root {
            "—".to_string()
        } else {
            TMON_IFACE.to_string()
        };
        wc::set_text_id("traffic-iface", &iface_name);
        if let Some(dot) = dom::el("traffic-status-dot") {
            dom::toggle_class(&dot, "live", have_tun);
        }
        wc::set_text_id("traffic-up-rate", &webui_misc::fmt_traffic_rate(up));
        wc::set_text_id("traffic-down-rate", &webui_misc::fmt_traffic_rate(down));
        let up_total = if have_tun {
            webui_misc::fmt_traffic_bytes(sample.tx)
        } else {
            "—".to_string()
        };
        let down_total = if have_tun {
            webui_misc::fmt_traffic_bytes(sample.rx)
        } else {
            "—".to_string()
        };
        wc::set_text_id("traffic-up-total", &up_total);
        wc::set_text_id("traffic-down-total", &down_total);
        let note = if non_root {
            if meta.unsupported || meta.iface.is_empty() {
                t("traffic_vpn_off")
            } else if !have_tun {
                t_params("traffic_unsupported", &[("iface", &meta.iface)])
            } else {
                t_params("traffic_note_nonroot", &[("iface", &meta.iface)])
            }
        } else if !have_tun {
            t_params("traffic_iface_missing", &[("iface", &iface_name)])
        } else {
            t_params("traffic_note_tun", &[("iface", &iface_name)])
        };
        wc::set_text_id("traffic-note", &note);
        if let Some(extra) = dom::el("traffic-extra") {
            let text = match (non_root, meta.uid_tx) {
                (true, Some(tx)) if tx.is_finite() && tx >= 0.0 => {
                    let up_s = webui_misc::fmt_traffic_bytes(tx);
                    let down_s = webui_misc::fmt_traffic_bytes(meta.uid_rx.unwrap_or(f64::NAN));
                    t_params("traffic_extra_app", &[("up", &up_s), ("down", &down_s)])
                }
                _ => String::new(),
            };
            dom::set_text(&extra, &text);
        }
        render_traffic_chart();
    }

    fn to_fixed1(x: f64) -> String {
        let n = js_sys::Number::from(x);
        match js_sys::Number::to_fixed(&n, 1) {
            Ok(s) => String::from(s),
            Err(_) => num_js(x),
        }
    }

    pub fn render_traffic_chart() {
        let Some(svg) = dom::el("traffic-chart-svg") else {
            return;
        };
        dom::set_inner_html(&svg, "");
        let peak_el = dom::el("traffic-peak");
        let hist = TRAFFIC.with(|t| t.borrow().hist.clone());
        let n = hist.len();
        if n < 2 {
            if let Some(p) = peak_el {
                dom::set_text(&p, "");
            }
            return;
        }
        let w = 600.0_f64;
        let h = 200.0_f64;
        let pad = 8.0_f64;
        let mut max = 1.0_f64;
        for (up, down) in &hist {
            max = max.max(*up).max(*down);
        }
        let step = w / (TMON_MAX_SAMPLES as f64 - 1.0);
        let draw_line = |key_up: bool, cls: &str| {
            let pts = hist
                .iter()
                .enumerate()
                .map(|(i, (up, down))| {
                    let val = if key_up { *up } else { *down };
                    let x = w - ((n - 1) as f64 - i as f64) * step;
                    let y = h - pad - (val / max) * (h - 2.0 * pad);
                    format!("{},{}", to_fixed1(x), to_fixed1(y))
                })
                .collect::<Vec<_>>()
                .join(" ");
            if let Some(doc) = dom::document() {
                if let Ok(el) =
                    doc.create_element_ns(Some("http://www.w3.org/2000/svg"), "polyline")
                {
                    dom::set_attr(&el, "class", &format!("traffic-line {cls}"));
                    dom::set_attr(&el, "points", &pts);
                    dom::append(&svg, &el);
                }
            }
        };
        draw_line(false, "traffic-line--down");
        draw_line(true, "traffic-line--up");
        if let Some(p) = peak_el {
            let text = t_params("traffic_peak", &[("v", &webui_misc::fmt_traffic_rate(max))]);
            dom::set_text(&p, &text);
        }
    }

    pub fn apply_ips(sample: Option<&Value>) {
        let non_root = run_paths().non_root;
        if non_root || sample.is_none() {
            if let Some(dot) = dom::el("traffic-ip-dot") {
                let _ = dot.class_list().remove_1("live");
            }
            wc::set_text_id("traffic-ip-note", &t("traffic_ip_needs_root"));
            for id in [
                "traffic-ip-count",
                "traffic-ip-total",
                "traffic-ip-rate",
                "traffic-ip-down-total",
                "traffic-ip-down-rate",
            ] {
                wc::set_text_id(id, "—");
            }
            if let Some(l) = dom::el("traffic-ip-list") {
                dom::set_inner_html(&l, "");
            }
            return;
        }
        let sample = sample.unwrap();
        let empty = json!({});
        let s_ips = sample.get("ips").cloned().unwrap_or_else(|| empty.clone());
        let s_dips = sample.get("dips").cloned().unwrap_or_else(|| empty.clone());
        let now = js_sys::Date::now();
        let prev = TRAFFIC.with(|t| t.borrow().ip_prev.clone());
        let dt = match &prev {
            Some((t0, _, _)) => (now - t0) / 1000.0,
            None => 0.0,
        };
        let mut ip_rate = Map::new();
        let mut ip_drate = Map::new();
        if let Some((_, prev_ips, prev_dips)) = &prev {
            if dt > 0.0 {
                if let Some(ips_map) = s_ips.as_object() {
                    for (ip, cur) in ips_map {
                        let before = prev_ips.get(ip).and_then(Value::as_f64);
                        let rate = match before {
                            None => 0.0,
                            Some(b) => {
                                let cur_n = cur.as_f64().unwrap_or(f64::NAN);
                                ((cur_n - b) / dt).max(0.0)
                            }
                        };
                        ip_rate.insert(ip.clone(), js_num_value(rate));
                    }
                }
                if let Some(dips_map) = s_dips.as_object() {
                    for (ip, cur) in dips_map {
                        let before = prev_dips.get(ip).and_then(Value::as_f64);
                        let rate = match before {
                            None => 0.0,
                            Some(b) => {
                                let cur_n = cur.as_f64().unwrap_or(f64::NAN);
                                ((cur_n - b) / dt).max(0.0)
                            }
                        };
                        ip_drate.insert(ip.clone(), js_num_value(rate));
                    }
                }
            }
        }
        let ip_rate_v = Value::Object(ip_rate);
        let ip_drate_v = Value::Object(ip_drate);
        let ctl = json!({
            "blocked": sample.get("blocked").cloned().unwrap_or_else(|| json!([])),
            "limit": sample.get("limit").cloned().unwrap_or_else(|| json!({})),
            "quota": sample.get("quota").cloned().unwrap_or_else(|| json!({})),
        });
        let counting_now = TRAFFIC.with(|t| {
            let mut s = t.borrow_mut();
            s.ip_prev = Some((now, s_ips.clone(), s_dips.clone()));
            s.ctl = ctl;
            if let Some(on) = sample.get("on") {
                if !on.is_null() {
                    s.counting = truthy(Some(on));
                }
            }
            if let Some(macs) = sample.get("mac").and_then(Value::as_object) {
                for (ip, mac) in macs {
                    s.mac_memo.insert(ip.clone(), mac.clone());
                }
            }
            s.counting
        });
        let err = sample.get("err").map(|v| truthy(Some(v))).unwrap_or(false);
        if let Some(dot) = dom::el("traffic-ip-dot") {
            dom::toggle_class(&dot, "live", counting_now && !err);
        }
        let note = if !counting_now {
            t("traffic_ip_stopped")
        } else if err {
            t("traffic_no_iptables")
        } else {
            t("traffic_ip_note")
        };
        wc::set_text_id("traffic-ip-note", &note);
        if let Some(tog) = dom::el("btn-traffic-toggle") {
            dom::set_text(
                &tog,
                &t(if counting_now {
                    "traffic_stop"
                } else {
                    "traffic_start"
                }),
            );
        }
        let memo = mac_memo_json();
        let groups = tmon_groups(sample, &ip_rate_v, &ip_drate_v, &memo);
        let rows = groups
            .get("rows")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let known = groups.get("known").and_then(Value::as_f64).unwrap_or(0.0);
        let known_down = groups
            .get("knownDown")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let all = sample.get("all").and_then(Value::as_f64).unwrap_or(0.0);
        let dall = sample.get("dall").and_then(Value::as_f64).unwrap_or(0.0);
        let other = (all - known).max(0.0);
        let other_down = (dall - known_down).max(0.0);
        let total = all.max(known);
        let total_down = dall.max(known_down);
        let mut rate = 0.0;
        let mut drate = 0.0;
        for r in &rows {
            rate += r.get("rate").and_then(Value::as_f64).unwrap_or(0.0);
            drate += r.get("drate").and_then(Value::as_f64).unwrap_or(0.0);
        }
        let live = counting_now && !err;
        let has_prev = prev.is_some();
        let count_txt = if live {
            rows.len().to_string()
        } else {
            "—".to_string()
        };
        let total_txt = if live {
            webui_misc::fmt_traffic_bytes(total)
        } else {
            "—".to_string()
        };
        let rate_txt = if live && has_prev && dt > 0.0 {
            webui_misc::fmt_traffic_rate(rate)
        } else {
            "—".to_string()
        };
        let down_total_txt = if live {
            webui_misc::fmt_traffic_bytes(total_down)
        } else {
            "—".to_string()
        };
        let down_rate_txt = if live && has_prev && dt > 0.0 {
            webui_misc::fmt_traffic_rate(drate)
        } else {
            "—".to_string()
        };
        wc::set_text_id("traffic-ip-count", &count_txt);
        wc::set_text_id("traffic-ip-total", &total_txt);
        wc::set_text_id("traffic-ip-rate", &rate_txt);
        wc::set_text_id("traffic-ip-down-total", &down_total_txt);
        wc::set_text_id("traffic-ip-down-rate", &down_rate_txt);
        render_traffic_ip_list(&rows, other, other_down, (total + total_down).max(1.0));
    }

    pub fn render_traffic_ip_list(rows: &[Value], other: f64, other_down: f64, total: f64) {
        let Some(list) = dom::el("traffic-ip-list") else {
            return;
        };
        dom::set_inner_html(&list, "");
        let counting = TRAFFIC.with(|t| t.borrow().counting);
        if !counting {
            return;
        }
        let mut shown: Vec<Value> = rows.iter().take(TMON_MAX_ROWS).cloned().collect();
        if other > 0.0 || other_down > 0.0 {
            shown.push(json!({
                "other": true,
                "bytes": js_num_value(other),
                "down": js_num_value(other_down),
                "rate": 0,
                "drate": 0,
                "ips": []
            }));
        }
        if shown.is_empty() {
            if let Some(d) = dom::create("div") {
                dom::set_class(&d, "traffic-empty");
                dom::set_text(&d, &t("traffic_ip_empty"));
                dom::append(&list, &d);
            }
            return;
        }
        let mk_div = |class: &str| -> Option<Element> {
            let d = dom::create("div")?;
            if !class.is_empty() {
                dom::set_class(&d, class);
            }
            Some(d)
        };
        for r in &shown {
            let Some(row) = mk_div("traffic-ip-row") else {
                continue;
            };
            let Some(head) = mk_div("traffic-ip-head") else {
                continue;
            };
            let Some(left) = mk_div("") else { continue };
            let Some(addr) = mk_div("traffic-ip-addr") else {
                continue;
            };
            let is_other = r.get("other").map(|v| truthy(Some(v))).unwrap_or(false);
            let is_self = r.get("self").map(|v| truthy(Some(v))).unwrap_or(false);
            let mac = r.get("mac").map(js_to_string).unwrap_or_default();
            let ips: Vec<String> = r
                .get("ips")
                .and_then(Value::as_array)
                .map(|a| a.iter().map(js_to_string).collect())
                .unwrap_or_default();
            let bytes = r.get("bytes").and_then(Value::as_f64).unwrap_or(0.0);
            let down = r.get("down").and_then(Value::as_f64).unwrap_or(0.0);
            let rate = r.get("rate").and_then(Value::as_f64).unwrap_or(0.0);
            let drate = r.get("drate").and_then(Value::as_f64).unwrap_or(0.0);
            let addr_text = if is_other {
                t("traffic_other")
            } else if is_self {
                t("traffic_this_device")
            } else if !mac.is_empty() {
                mac.clone()
            } else {
                ips.first().cloned().unwrap_or_default()
            };
            dom::set_text(&addr, &addr_text);
            let mut sub_txt = String::new();
            if !is_other && (!mac.is_empty() || is_self) {
                let max_ips = 3usize;
                let mut parts: Vec<String> = ips.iter().take(max_ips).cloned().collect();
                if ips.len() > max_ips {
                    let more = t_params(
                        "traffic_ip_more",
                        &[("n", &(ips.len() - max_ips).to_string())],
                    );
                    parts.push(more);
                }
                sub_txt = parts.join(" · ");
            }
            dom::append(&left, &addr);
            if !sub_txt.is_empty() {
                if let Some(sub) = mk_div("traffic-ip-sub") {
                    dom::set_text(&sub, &sub_txt);
                    dom::append(&left, &sub);
                }
            }
            let st = if !is_other && !is_self && !mac.is_empty() {
                let ctl = current_ctl();
                Some(tmon_dev_state(&mac, &ctl))
            } else {
                None
            };
            let st_blocked = st
                .as_ref()
                .map(|s| s.get("blocked").map(|v| truthy(Some(v))).unwrap_or(false))
                .unwrap_or(false);
            let st_limit = st
                .as_ref()
                .and_then(|s| s.get("limit"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let st_left = st
                .as_ref()
                .and_then(|s| s.get("left"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            if st_blocked {
                if let Some(tag) = dom::create("span") {
                    dom::set_class(&tag, "traffic-tag traffic-tag--block");
                    dom::set_text(&tag, &t("traffic_blocked"));
                    dom::append(&addr, &tag);
                }
            } else if st.is_some() && st_limit != 0.0 && st_left <= 0.0 {
                if let Some(tag) = dom::create("span") {
                    dom::set_class(&tag, "traffic-tag traffic-tag--block");
                    dom::set_text(&tag, &t("traffic_limit_reached"));
                    dom::append(&addr, &tag);
                }
            }
            let Some(val) = mk_div("traffic-ip-val") else {
                continue;
            };
            let arrow_line = |arrow: &str, b: f64, rt: f64| -> String {
                let mut s = format!("{arrow} {}", webui_misc::fmt_traffic_bytes(b));
                if !is_other {
                    s.push_str(" · ");
                    s.push_str(&webui_misc::fmt_traffic_rate(rt));
                }
                s
            };
            for (arrow, b, rt) in [("↑", bytes, rate), ("↓", down, drate)] {
                if let Some(d) = dom::create("div") {
                    dom::set_text(&d, &arrow_line(arrow, b, rt));
                    dom::append(&val, &d);
                }
            }
            dom::append(&head, &left);
            dom::append(&head, &val);
            let Some(bar) = mk_div("traffic-ip-bar") else {
                continue;
            };
            if let Some(fill) = dom::create("i") {
                let pct = ((bytes + down) / total * 100.0).min(100.0);
                dom::set_style(&fill, "width", &format!("{}%", to_fixed1(pct)));
                dom::append(&bar, &fill);
            }
            dom::append(&row, &head);
            dom::append(&row, &bar);
            if let Some(st_v) = &st {
                let by_default = st_v
                    .get("byDefault")
                    .map(|v| truthy(Some(v)))
                    .unwrap_or(false);
                if st_limit != 0.0 {
                    if let Some(lim) = mk_div("traffic-ip-sub") {
                        let used_s = webui_misc::fmt_traffic_bytes(st_limit - st_left.max(0.0));
                        let limit_s = webui_misc::fmt_traffic_bytes(st_limit);
                        let mut text = t_params(
                            "traffic_limit_used",
                            &[("used", &used_s), ("limit", &limit_s)],
                        );
                        if by_default {
                            text.push_str(" · ");
                            text.push_str(&t("traffic_limit_default"));
                        }
                        dom::set_text(&lim, &text);
                        dom::append(&row, &lim);
                    }
                }
                if let Some(actions) = tmon_dev_actions(&mac, st_v) {
                    dom::append(&row, &actions);
                }
            }
            dom::append(&list, &row);
        }
    }

    fn dev_actions_el(mac: &str, st: &Value) -> Option<Element> {
        let bbox = dom::create("div")?;
        dom::set_class(&bbox, "traffic-dev-actions");
        let blocked = st.get("blocked").map(|v| truthy(Some(v))).unwrap_or(false);
        let add_btn = |key: &str, bbox: &Element, handler: Box<dyn Fn()>| {
            let Some(b) = dom::create("button") else {
                return;
            };
            dom::set_prop(&b, "type", JsValue::from_str("button"));
            dom::set_class(&b, "traffic-btn");
            dom::set_text(&b, &t(key));
            let handler = Rc::new(handler);
            dom::on_event(&b, "click", move |_e: web_sys::Event| {
                handler();
            });
            dom::append(bbox, &b);
        };
        let mac_s = mac.to_string();
        let mac_s2 = mac_s.clone();
        let mac_s3 = mac_s.clone();
        add_btn(
            if blocked {
                "traffic_unblock"
            } else {
                "traffic_block"
            },
            &bbox,
            Box::new(move || {
                let m = mac_s.clone();
                js_async::spawn(traffic_block_toggle(m, blocked));
            }),
        );
        add_btn(
            "traffic_limit",
            &bbox,
            Box::new(move || {
                let m = mac_s2.clone();
                js_async::spawn(traffic_set_limit(m));
            }),
        );
        add_btn(
            "traffic_reset_one",
            &bbox,
            Box::new(move || {
                traffic_reset_device(&mac_s3);
            }),
        );
        Some(bbox)
    }

    pub fn tmon_dev_actions(mac: &str, st: &Value) -> Option<Element> {
        dev_actions_el(mac, st)
    }

    pub fn tmon_ctl_run(verb_with_args: &str, ok_key: &str) {
        if run_paths().non_root || TRAFFIC.with(|t| t.borrow().busy) {
            return;
        }
        if !tmon_ctl_cmd_valid(verb_with_args) {
            return;
        }
        TRAFFIC.with(|t| t.borrow_mut().busy = true);
        let cmd = format!(
            "{} >/dev/null 2>&1; echo $?",
            wc::helper_cmd(verb_with_args)
        );
        let ok_key_s = ok_key.to_string();
        dom::exec_shell(&cmd, move |out, _err, _errno| {
            TRAFFIC.with(|t| t.borrow_mut().busy = false);
            let out_s = if out.is_truthy() {
                js_trim(&dom::js_to_string(&out)).to_string()
            } else {
                String::new()
            };
            if out_s == "0" {
                toast(&t(&ok_key_s), "success");
                TRAFFIC.with(|t| t.borrow_mut().ip_prev = None);
            } else {
                toast(&t("traffic_ctl_failed"), "error");
            }
            if active_traffic_tab().as_deref() == Some("ip") {
                poll_traffic();
            }
        });
    }

    fn valid_mac(mac: &str) -> bool {
        static RE: OnceLock<regex::Regex> = OnceLock::new();
        let re = RE.get_or_init(|| regex::Regex::new(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$").unwrap());
        re.is_match(mac)
    }

    pub async fn traffic_block_toggle(mac: String, blocked: bool) {
        if !valid_mac(&mac) {
            return;
        }
        if !blocked {
            let msg = t_params("confirm_traffic_block", &[("mac", &mac)]);
            let p =
                crate::main_shell::web::show_confirm(JsValue::from_str(&msg), JsValue::UNDEFINED);
            let ok = js_async::JsFuture::new(p)
                .await
                .map(|v| v.is_truthy())
                .unwrap_or(false);
            if !ok {
                return;
            }
        }
        let verb = if blocked {
            format!("traffic_unblock {mac}")
        } else {
            format!("traffic_block {mac}")
        };
        tmon_ctl_run(
            &verb,
            if blocked {
                "toast_traffic_unblocked"
            } else {
                "toast_traffic_blocked"
            },
        );
    }

    fn ctl_limit(key: &str) -> f64 {
        current_ctl()
            .get("limit")
            .and_then(|l| l.get(key))
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
    }

    pub fn prompt_traffic_limit_js(title: &str, current_bytes: f64) -> js_sys::Promise {
        let title_s = title.to_string();
        js_sys::Promise::new(&mut |resolve, _reject| {
            let (Some(overlay), Some(num), Some(unit), Some(ok), Some(cancel), Some(err)) = (
                dom::el("traffic-limit-overlay"),
                dom::el("traffic-limit-value"),
                dom::el("traffic-limit-unit"),
                dom::el("traffic-limit-ok"),
                dom::el("traffic-limit-cancel"),
                dom::el("traffic-limit-error"),
            ) else {
                let _ = resolve.call1(&JsValue::UNDEFINED, &JsValue::NULL);
                return;
            };
            wc::set_text_id("traffic-limit-title", &title_s);
            let gb = 1024.0_f64 * 1024.0 * 1024.0;
            let mb = 1024.0_f64 * 1024.0;
            if current_bytes >= gb && current_bytes.rem_euclid(gb / 10.0) == 0.0 {
                dom::set_value(&unit, &num_js(gb));
                dom::set_value(&num, &num_js(current_bytes / gb));
            } else if current_bytes > 0.0 {
                dom::set_value(&unit, &num_js(mb));
                dom::set_value(&num, &num_js((current_bytes / mb).round().max(1.0)));
            } else {
                dom::set_value(&unit, &num_js(gb));
                dom::set_value(&num, "");
            }
            dom::set_text(&err, "");
            dom::set_style(&overlay, "display", "flex");
            let resolve_rc = Rc::new(RefCell::new(Some(resolve)));
            let cleanup_el = |overlay: &Element, ok: &Element, cancel: &Element| {
                dom::set_style(overlay, "display", "none");
                dom::set_prop(ok.as_ref(), "onclick", JsValue::NULL);
                dom::set_prop(cancel.as_ref(), "onclick", JsValue::NULL);
            };
            let overlay_c = overlay.clone();
            let ok_c = ok.clone();
            let cancel_c = cancel.clone();
            let res_c = resolve_rc.clone();
            let cancel_cb = Closure::once_into_js(move || {
                cleanup_el(&overlay_c, &ok_c, &cancel_c);
                if let Some(r) = res_c.borrow_mut().take() {
                    let _ = r.call1(&JsValue::UNDEFINED, &JsValue::NULL);
                }
            });
            dom::set_prop(cancel.as_ref(), "onclick", cancel_cb);
            let overlay_c2 = overlay.clone();
            let ok_c2 = ok.clone();
            let cancel_c2 = cancel.clone();
            let num_c = num.clone();
            let unit_c = unit.clone();
            let err_c = err.clone();
            let ok_cb = Closure::once_into_js(move || {
                let raw = dom::get_value(&num_c);
                let unit_v = crate::dom::to_number_js(&dom::get_prop(unit_c.as_ref(), "value"));
                match traffic_limit_parse(&raw, unit_v) {
                    Ok(bytes) => {
                        cleanup_el(&overlay_c2, &ok_c2, &cancel_c2);
                        if let Some(r) = resolve_rc.borrow_mut().take() {
                            let _ = r.call1(&JsValue::UNDEFINED, &JsValue::from_f64(bytes));
                        }
                    }
                    Err(_) => dom::set_text(&err_c, &t("traffic_limit_invalid")),
                }
            });
            dom::set_prop(ok.as_ref(), "onclick", ok_cb);
            dom::focus(&num);
        })
    }

    pub async fn traffic_set_limit(mac: String) {
        if !valid_mac(&mac) {
            return;
        }
        let title = t_params("traffic_limit_title_dev", &[("mac", &mac)]);
        let current = ctl_limit(&mac);
        let p = prompt_traffic_limit_js(&title, current);
        let bytes = match js_async::JsFuture::new(p).await {
            Ok(v) if v.is_null() || v.is_undefined() => None,
            Ok(v) => v.as_f64(),
            Err(_) => None,
        };
        let Some(bytes) = bytes else { return };
        let bytes_n = if bytes.fract() == 0.0 {
            num_js(bytes)
        } else {
            num_js(bytes)
        };
        let key = if bytes > 0.0 {
            "toast_traffic_limit_set"
        } else {
            "toast_traffic_limit_cleared"
        };
        tmon_ctl_run(&format!("traffic_limit {mac} {bytes_n}"), key);
    }

    pub async fn traffic_set_limit_all() {
        let title = t("traffic_limit_title_all");
        let current = ctl_limit("*");
        let p = prompt_traffic_limit_js(&title, current);
        let bytes = match js_async::JsFuture::new(p).await {
            Ok(v) if v.is_null() || v.is_undefined() => None,
            Ok(v) => v.as_f64(),
            Err(_) => None,
        };
        let Some(bytes) = bytes else { return };
        let key = if bytes > 0.0 {
            "toast_traffic_limit_set"
        } else {
            "toast_traffic_limit_cleared"
        };
        tmon_ctl_run(&format!("traffic_limit_all {}", num_js(bytes)), key);
    }

    pub fn traffic_reset_device(mac: &str) {
        if !valid_mac(mac) {
            return;
        }
        tmon_ctl_run(
            &format!("traffic_reset_mac {mac}"),
            "toast_traffic_dev_reset",
        );
    }

    pub fn tmon_sync_limit_all() {
        let Some(b) = dom::el("btn-traffic-limit-all") else {
            return;
        };
        let v = ctl_limit("*");
        let text = if v != 0.0 {
            t_params(
                "traffic_limit_all_on",
                &[("limit", &webui_misc::fmt_traffic_bytes(v))],
            )
        } else {
            t("traffic_limit_all")
        };
        dom::set_text(&b, &text);
    }

    pub fn reset_traffic_counters() {
        if run_paths().non_root {
            return;
        }
        let cmd = wc::helper_cmd("traffic_reset");
        dom::exec_shell(&cmd, move |_out, _err, _errno| {
            TRAFFIC.with(|t| t.borrow_mut().ip_prev = None);
            toast(&t("toast_traffic_reset"), "success");
            poll_traffic();
        });
    }

    pub fn toggle_traffic_counting() {
        if run_paths().non_root || TRAFFIC.with(|t| t.borrow().busy) {
            return;
        }
        let counting = TRAFFIC.with(|t| t.borrow().counting);
        if counting {
            stop_traffic_polling();
            let cmd = wc::helper_cmd("traffic_stop");
            dom::exec_shell(&cmd, move |_out, _err, _errno| {
                TRAFFIC.with(|t| t.borrow_mut().counting = false);
                toast(&t("toast_traffic_stopped"), "success");
                if active_traffic_tab().is_some() && !doc_hidden() {
                    start_traffic_polling();
                }
            });
        } else {
            let cmd = wc::helper_cmd("traffic_start");
            dom::exec_shell(&cmd, move |_out, _err, _errno| {
                TRAFFIC.with(|t| t.borrow_mut().counting = true);
                toast(&t("toast_traffic_started"), "success");
                start_traffic_polling();
            });
        }
    }

    // ---- latency monitor ------------------------------------------------------

    struct LatencyState {
        timer: Option<(i32, Closure<dyn FnMut()>)>,
        samples: Vec<Option<f64>>,
        busy: bool,
    }

    thread_local! {
        static LATENCY: RefCell<LatencyState> = RefCell::new(LatencyState {
            timer: None,
            samples: Vec::new(),
            busy: false,
        });
    }

    pub fn is_latency_tab_active() -> bool {
        dom::el("tab-latency")
            .map(|e| e.class_list().contains("active"))
            .unwrap_or(false)
    }

    fn time_res_file() -> String {
        format!("{}/run/time_res", wc::stub_dir())
    }
    fn addr_info_file() -> String {
        format!("{}/run/addr_info", wc::stub_dir())
    }
    fn latency_hb_file() -> String {
        format!("{}/run/latency.hb", wc::stub_dir())
    }

    pub fn stop_latency_polling() {
        let old = LATENCY.with(|l| l.borrow_mut().timer.take());
        if let Some((id, closure)) = old {
            let _ = dom::call_global("clearInterval", &[JsValue::from_f64(id as f64)]);
            drop(closure);
        }
    }

    pub fn start_latency_polling() {
        stop_latency_polling();
        poll_latency();
        let closure = Closure::<dyn FnMut()>::new(|| {
            poll_latency();
        });
        let func: &js_sys::Function = closure.as_ref().unchecked_ref();
        let id = dom::call_global(
            "setInterval",
            &[
                JsValue::from(func.clone()),
                JsValue::from_f64(LATENCY_POLL_MS as f64),
            ],
        )
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0) as i32;
        if id != 0 {
            LATENCY.with(|l| l.borrow_mut().timer = Some((id, closure)));
        } else {
            closure.forget();
        }
    }

    pub fn start_latency_monitor() {
        let cmd = wc::helper_cmd("start_monitor_latency");
        dom::exec_shell(&cmd, move |_out, _err, _errno| {
            if !is_latency_tab_active() || doc_hidden() {
                return;
            }
            LATENCY.with(|l| l.borrow_mut().samples.clear());
            render_latency_chart_impl();
            update_latency_stats_impl();
            start_latency_polling();
        });
    }

    pub fn stop_latency_monitor() {
        stop_latency_polling();
        if let Some(dot) = dom::el("latency-status-dot") {
            let _ = dot.class_list().remove_1("live");
        }
        render_network_interface_info("");
        if run_paths().non_root {
            if let Some(k) = dom::ksu() {
                if dom::has_method(&k, "latencyProbeReset") {
                    let _ = dom::call_method(&k, "latencyProbeReset", &[]);
                }
            }
        }
        let cmd = wc::helper_cmd("stop_monitor_latency");
        dom::exec_shell(&cmd, move |_out, _err, _errno| {});
    }

    pub fn sync_latency_monitor_state() {
        if run_paths().non_root {
            if !is_latency_tab_active() || doc_hidden() {
                return;
            }
            render_latency_chart_impl();
            start_latency_polling();
            return;
        }
        let cmd = format!("[ -f {} ] && echo 1 || echo 0", sh_quote(&time_res_file()));
        dom::exec_shell(&cmd, move |output, _err, _errno| {
            if !is_latency_tab_active() || doc_hidden() {
                return;
            }
            let out_s = if output.is_truthy() {
                js_trim(&dom::js_to_string(&output)).to_string()
            } else {
                String::new()
            };
            if out_s == "1" {
                render_latency_chart_impl();
                start_latency_polling();
            } else {
                start_latency_monitor();
            }
        });
    }

    pub fn latency_probe_keep_alive_js() -> js_sys::Promise {
        js_sys::Promise::new(&mut |resolve, _reject| {
            let cb_id = format!(
                "cb_{}_{}",
                js_sys::Date::now() as i64,
                (js_sys::Math::random() * 1e9) as u64
            );
            let cb_id_c = cb_id.clone();
            let cb = Closure::once_into_js(move |ms: JsValue| {
                let g = js_sys::global();
                let _ = js_sys::Reflect::delete_property(&g, &JsValue::from_str(&cb_id_c));
                let v = match ms.as_f64() {
                    Some(n) if n > 0.0 && n.is_finite() => JsValue::from_f64(n),
                    _ => JsValue::NULL,
                };
                let _ = resolve.call1(&JsValue::UNDEFINED, &v);
            });
            dom::set_prop(&dom::global(), &cb_id, cb);
            let Some(k) = dom::ksu() else {
                let g = js_sys::global();
                let _ = js_sys::Reflect::delete_property(&g, &JsValue::from_str(&cb_id));
                return;
            };
            if !dom::has_method(&k, "latencyProbe") {
                let g = js_sys::global();
                let _ = js_sys::Reflect::delete_property(&g, &JsValue::from_str(&cb_id));
                return;
            }
            let (addr, port) = st::socks_endpoint();
            let port_n = port.parse::<f64>().unwrap_or(0.0);
            let _ = dom::call_method(
                &k,
                "latencyProbe",
                &[
                    JsValue::from_str(&addr),
                    JsValue::from_f64(port_n),
                    JsValue::from_str(&cb_id),
                ],
            );
        })
    }

    pub fn latency_probe_fresh_js() -> js_sys::Promise {
        let (addr, port) = st::socks_endpoint();
        let socks = format!("{addr}:{port}");
        js_async::spawn_promise(async move {
            let opts = json!({
                "url": "http://gstatic.com/generate_204",
                "socks": socks,
                "schemes": "http",
                "maxRedirects": 0,
                "timeoutMs": 3000,
                "failOnError": false
            });
            let res = state_flow::web::http_request_value(opts).await;
            let ok = res.get("ok").map(|v| truthy(Some(v))).unwrap_or(false);
            let ttfb = res.get("ttfbMs").and_then(Value::as_f64);
            match (ok, ttfb) {
                (true, Some(ms)) if ms > 0.0 => Ok(JsValue::from_f64(ms)),
                _ => Ok(JsValue::NULL),
            }
        })
    }

    async fn probe_once() -> Option<f64> {
        let has_bridge = dom::ksu()
            .map(|k| dom::has_method(&k, "latencyProbe"))
            .unwrap_or(false);
        let p = if has_bridge {
            latency_probe_keep_alive_js()
        } else {
            latency_probe_fresh_js()
        };
        match js_async::JsFuture::new(p).await {
            Ok(v) => v.as_f64().filter(|n| n.is_finite()),
            Err(_) => None,
        }
    }

    fn push_latency_sample(ms: Option<f64>) {
        LATENCY.with(|l| {
            let mut s = l.borrow_mut();
            s.samples.push(ms);
            if s.samples.len() > LATENCY_MAX_SAMPLES {
                s.samples.remove(0);
            }
        });
    }

    pub async fn poll_latency_non_root_impl() {
        if LATENCY.with(|l| l.borrow().busy) {
            return;
        }
        LATENCY.with(|l| l.borrow_mut().busy = true);
        let ms = probe_once().await;
        LATENCY.with(|l| l.borrow_mut().busy = false);
        if !is_latency_tab_active() || doc_hidden() {
            return;
        }
        push_latency_sample(ms);
        if let Some(dot) = dom::el("latency-status-dot") {
            let _ = dot.class_list().add_1("live");
        }
        update_latency_stats_impl();
        render_latency_chart_impl();
        let mut addr = String::new();
        if let Some(k) = dom::ksu() {
            if dom::has_method(&k, "networkInfo") {
                if let Ok(ret) = dom::call_method_result(&k, "networkInfo", &[]) {
                    if ret.is_truthy() {
                        addr = dom::js_to_string(&ret);
                    }
                }
            }
        }
        render_network_interface_info(&addr);
    }

    pub fn poll_latency() {
        if run_paths().non_root {
            js_async::spawn(poll_latency_non_root_impl());
            return;
        }
        let cmd = format!(
            "[ -f {} ] && date +%s > {}; cat {} 2>/dev/null; echo '{}'; cat {} 2>/dev/null",
            sh_quote(&latency_hb_file()),
            sh_quote(&latency_hb_file()),
            sh_quote(&time_res_file()),
            LATENCY_ADDR_SPLIT_MARKER,
            sh_quote(&addr_info_file())
        );
        dom::exec_shell(&cmd, move |output, _err, _errno| {
            let out_s = if output.is_truthy() {
                dom::js_to_string(&output)
            } else {
                String::new()
            };
            let parts: Vec<&str> = out_s.split(LATENCY_ADDR_SPLIT_MARKER).collect();
            let raw = parts.first().copied().unwrap_or("").trim();
            let addr_raw = parts.get(1).copied().unwrap_or("");
            let ms = parse_latency_ms(raw);
            push_latency_sample(ms);
            if let Some(dot) = dom::el("latency-status-dot") {
                let _ = dot.class_list().add_1("live");
            }
            update_latency_stats_impl();
            render_latency_chart_impl();
            render_network_interface_info(addr_raw);
        });
    }

    pub fn render_network_interface_info(raw: &str) {
        let iface_el = dom::el("latency-iface-value");
        let ipv4_el = dom::el("latency-ipv4-value");
        let ipv6_el = dom::el("latency-ipv6-value");
        if iface_el.is_none() && ipv4_el.is_none() && ipv6_el.is_none() {
            return;
        }
        let parsed = webui_misc::parse_addr_info(raw);
        let none = t("latency_net_none");
        let val = |key: &str| -> String {
            parsed
                .get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| none.clone())
        };
        if let Some(el) = iface_el {
            dom::set_text(&el, &val("iface"));
        }
        if let Some(el) = ipv4_el {
            dom::set_text(&el, &val("ipv4"));
        }
        if let Some(el) = ipv6_el {
            dom::set_text(&el, &val("ipv6"));
        }
    }

    pub fn update_latency_stats_impl() {
        let samples = LATENCY.with(|l| l.borrow().samples.clone());
        let lang = crate::i18n::effective_lang();
        let view = latency_stats_view(&samples, &lang);
        if let Some(v) = dom::el("latency-current-value") {
            dom::set_text(&v, view["current"].as_str().unwrap_or(""));
            dom::toggle_class(
                &v,
                "latency-current-value--timeout",
                view["timeout_class"].as_bool().unwrap_or(false),
            );
        }
        wc::set_text_id("latency-stat-avg", view["avg"].as_str().unwrap_or(""));
        wc::set_text_id("latency-stat-min", view["min"].as_str().unwrap_or(""));
        wc::set_text_id("latency-stat-max", view["max"].as_str().unwrap_or(""));
        wc::set_text_id("latency-stat-loss", view["loss"].as_str().unwrap_or(""));
    }

    pub fn render_latency_chart_impl() {
        let Some(svg) = dom::el("latency-chart-svg") else {
            return;
        };
        let empty_state = dom::el("latency-empty-state");
        let samples = LATENCY.with(|l| l.borrow().samples.clone());
        if samples.is_empty() {
            dom::set_inner_html(&svg, "");
            if let Some(e) = empty_state {
                dom::set_style(&e, "display", "");
            }
            return;
        }
        if let Some(e) = empty_state {
            dom::set_style(&e, "display", "none");
        }
        let width = dom::el("latency-chart-wrap")
            .map(|w| {
                let cw = dom::get_prop(w.as_ref(), "clientWidth")
                    .as_f64()
                    .unwrap_or(600.0);
                cw.max(100.0)
            })
            .unwrap_or(600.0);
        dom::set_attr(&svg, "viewBox", &format!("0 0 {} 200", num_js(width)));
        let html = latency_chart_svg(&samples, width);
        dom::set_inner_html(&svg, &html);
    }

    // ---- IP hunter ------------------------------------------------------------

    fn ip_hunt_file() -> String {
        format!("{}/ip_hunt.list", run_paths().datadir)
    }

    pub fn sync_ip_hunter_state() {
        if run_paths().non_root {
            return;
        }
        let file = ip_hunt_file();
        let q = sh_quote(&file);
        let cmd = format!("if [ -f {q} ]; then echo 1; cat {q}; else echo 0; fi");
        dom::exec_shell(&cmd, move |output, _err, _errno| {
            let out_s = if output.is_truthy() {
                dom::js_to_string(&output)
            } else {
                String::new()
            };
            let lines: Vec<&str> = out_s.split('\n').collect();
            let enabled = lines.first().map(|l| js_trim(l) == "1").unwrap_or(false);
            let content = if lines.len() > 1 {
                js_trim(&lines[1..].join("\n")).to_string()
            } else {
                String::new()
            };
            if let Some(toggle) = dom::el("ip-hunter-toggle") {
                dom::set_checked(&toggle, enabled);
            }
            if let Some(input) = dom::el("ip-hunter-prefixes") {
                dom::set_value(&input, &content);
            }
        });
    }

    pub fn toggle_ip_hunter() {
        let enabled = wc::checked("ip-hunter-toggle");
        if enabled {
            save_ip_hunter_prefixes();
            js_async::spawn(state_flow::web::toggle_service_impl(
                "reset_mobile_network".to_string(),
            ));
        } else {
            let cmd = format!("rm -f {}", sh_quote(&ip_hunt_file()));
            dom::exec_shell(&cmd, move |_out, _err, _errno| {
                toast(&t("toast_ip_hunter_disabled"), "info");
            });
        }
    }

    thread_local! {
        static IP_HUNTER_TIMER: Cell<Option<i32>> = const { Cell::new(None) };
    }

    pub fn on_ip_hunter_input_change() {
        if !wc::checked("ip-hunter-toggle") {
            return;
        }
        if let Some(old) = IP_HUNTER_TIMER.with(|c| c.take()) {
            let _ = dom::call_global("clearTimeout", &[JsValue::from_f64(old as f64)]);
        }
        let cb = Closure::once_into_js(save_ip_hunter_prefixes);
        let id = dom::call_global("setTimeout", &[cb, JsValue::from_f64(600.0)])
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0) as i32;
        if id != 0 {
            IP_HUNTER_TIMER.with(|c| c.set(Some(id)));
        }
    }

    pub fn save_ip_hunter_prefixes() {
        let raw = wc::input_value("ip-hunter-prefixes");
        let sanitized = webui_misc::sanitize_ip_hunter_prefixes(&raw);
        wc::set_value_id("ip-hunter-prefixes", &sanitized);
        if sanitized.is_empty() {
            toast(&t("toast_ip_hunter_invalid"), "error");
            return;
        }
        let datadir = run_paths().datadir.clone();
        let cmd = format!(
            "mkdir -p {} && chmod 700 {}",
            sh_quote(&datadir),
            sh_quote(&datadir)
        );
        let file = ip_hunt_file();
        dom::exec_shell(&cmd, move |_out, _err, _errno| {
            let sanitized_c = sanitized.clone();
            dom::write_file_b64(&file, &sanitized_c, move |_ok| {
                toast(&t("toast_ip_hunter_saved"), "success");
            });
        });
    }

    // ---- Shizuku share card ---------------------------------------------------

    thread_local! {
        static SHIZUKU_TIMER: RefCell<Option<(i32, Closure<dyn FnMut()>)>> = const { RefCell::new(None) };
        static SHIZUKU_INFO: RefCell<Option<Value>> = const { RefCell::new(None) };
    }

    fn hotspot_info_from_bridge() -> Option<Value> {
        let k = dom::ksu()?;
        if !dom::has_method(&k, "hotspotInfo") {
            return None;
        }
        let ret = dom::call_method_result(&k, "hotspotInfo", &[]).ok()?;
        let s = if ret.is_truthy() {
            dom::js_to_string(&ret)
        } else {
            String::new()
        };
        serde_json::from_str::<Value>(js_trim(&s)).ok()
    }

    pub fn init_shizuku_share_impl() {
        let Some(box_el) = dom::el("shizuku-share-box") else {
            return;
        };
        let Some(k) = dom::ksu() else { return };
        if !dom::has_method(&k, "hotspotInfo") {
            return;
        }
        dom::set_style(&box_el, "display", "");
        let non_root = run_paths().non_root;
        if !non_root {
            if let Some(d) = dom::el("shizuku-desc-root") {
                dom::set_style(&d, "display", "");
            }
            if let Some(d0) = dom::call_method(
                box_el.as_ref(),
                "querySelector",
                &[JsValue::from_str("[data-i18n=\"desc_shizuku_share\"]")],
            )
            .and_then(|v| v.dyn_into::<Element>().ok())
            {
                dom::set_style(&d0, "display", "none");
            }
            if let Some(ar) = dom::el("shizuku-auto-row") {
                dom::set_style(&ar, "display", "none");
            }
        }
        wc::set_checked_id("set-shizuku-wifi", true);
        let adv = st::adv();
        wc::set_checked_id(
            "set-shizuku-usb",
            adv.get("shizukuShareUsb") == Some(&Value::Bool(true)),
        );
        wc::set_checked_id(
            "set-shizuku-auto",
            adv.get("shizukuShareAuto") == Some(&Value::Bool(true)),
        );
        refresh_shizuku_share_impl();
        let has_timer = SHIZUKU_TIMER.with(|t| t.borrow().is_some());
        if !has_timer {
            let closure = Closure::<dyn FnMut()>::new(|| {
                if !doc_hidden() {
                    refresh_shizuku_share_impl();
                }
            });
            let func: &js_sys::Function = closure.as_ref().unchecked_ref();
            let id = dom::call_global(
                "setInterval",
                &[JsValue::from(func.clone()), JsValue::from_f64(3000.0)],
            )
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0) as i32;
            if id != 0 {
                SHIZUKU_TIMER.with(|t| *t.borrow_mut() = Some((id, closure)));
            } else {
                closure.forget();
            }
        }
    }

    pub fn save_shizuku_share_settings_impl() {
        let mut adv = st::adv();
        if let Some(m) = adv.as_object_mut() {
            m.insert("shizukuShareWifi".into(), Value::Bool(true));
            m.insert(
                "shizukuShareUsb".into(),
                Value::Bool(wc::checked("set-shizuku-usb")),
            );
            m.insert(
                "shizukuShareAuto".into(),
                Value::Bool(wc::checked("set-shizuku-auto")),
            );
        }
        st::set_adv(&adv);
        let paths = run_paths();
        let content = crate::utoa_js(&mv2r_core::util::to_js_json(&adv));
        dom::write_file_b64(&paths.settings_file, &content, |_ok| {});
    }

    pub fn refresh_shizuku_share_impl() {
        let (Some(txt), Some(btn)) = (
            dom::el("shizuku-status-text"),
            dom::el("shizuku-action-btn"),
        ) else {
            return;
        };
        let Some(k) = dom::ksu() else { return };
        if !dom::has_method(&k, "hotspotInfo") {
            return;
        }
        let Some(info) = hotspot_info_from_bridge() else {
            return;
        };
        SHIZUKU_INFO.with(|i| *i.borrow_mut() = Some(info.clone()));
        let lang = crate::i18n::effective_lang();
        let view = shizuku_share_view(&info, &lang);
        dom::set_text(&txt, view["msg"].as_str().unwrap_or(""));
        dom::set_text(&btn, view["label"].as_str().unwrap_or(""));
        dom::set_bool_prop(
            btn.as_ref(),
            "disabled",
            !view["enabled"].as_bool().unwrap_or(true),
        );
        if let Some(adb_row) = dom::el("adb-pair-row") {
            let root = info.get("root").map(|v| truthy(Some(v))).unwrap_or(false);
            let has = !root && dom::has_method(&k, "hotspotOpenAdbPairing");
            dom::set_style(&adb_row, "display", if has { "" } else { "none" });
            if has {
                wc::set_text_id(
                    "adb-status-text",
                    view["adb_status_text"].as_str().unwrap_or(""),
                );
                wc::set_text_id("adb-pair-btn", view["adb_btn_text"].as_str().unwrap_or(""));
            }
        }
    }

    pub fn adb_pair_action_impl() {
        let Some(k) = dom::ksu() else { return };
        if dom::has_method(&k, "hotspotOpenAdbPairing") {
            let _ = dom::call_method(&k, "hotspotOpenAdbPairing", &[]);
        }
    }

    pub fn shizuku_share_action_impl() {
        let Some(k) = dom::ksu() else { return };
        let info = SHIZUKU_INFO.with(|i| i.borrow().clone());
        let Some(info) = info else { return };
        let s = |key: &str| match info.get(key) {
            Some(v) if truthy(Some(v)) => js_to_string(v),
            _ => String::new(),
        };
        let flag = |key: &str| info.get(key).map(|v| truthy(Some(v))).unwrap_or(false);
        let state = s("state");
        if state == "STARTING" || state == "ACTIVE" {
            let cb = Closure::once_into_js(move || {
                toast(&t("toast_shizuku_stopped"), "success");
                refresh_shizuku_share_impl();
            });
            dom::set_prop(&dom::global(), "__shizukuStopCb", cb);
            let _ = dom::call_method(&k, "hotspotStop", &[JsValue::from_str("__shizukuStopCb")]);
            return;
        }
        let root = flag("root");
        let adb_paired = flag("adbPaired");
        let shizuku = s("shizuku");
        if !root && !adb_paired && (shizuku == "not_installed" || shizuku == "not_running") {
            let _ = dom::call_method(&k, "hotspotOpenShizuku", &[]);
            return;
        }
        if !root && !adb_paired && shizuku == "permission" {
            let ret = dom::call_method(&k, "hotspotRequestPermission", &[])
                .map(|v| {
                    if v.is_truthy() {
                        dom::js_to_string(&v)
                    } else {
                        String::new()
                    }
                })
                .unwrap_or_default();
            if ret == "denied_forever" {
                toast(&t("shizuku_err_denied_forever"), "error");
                let _ = dom::call_method(&k, "hotspotOpenShizuku", &[]);
            }
            return;
        }
        let opts = format!(
            "{{\"wifi\":true,\"usb\":{}}}",
            if wc::checked("set-shizuku-usb") {
                "true"
            } else {
                "false"
            }
        );
        let cb = Closure::once_into_js(move |errno: JsValue, _out: JsValue, err: JsValue| {
            let is_zero = errno.as_f64() == Some(0.0);
            if is_zero {
                toast(&t("toast_shizuku_started"), "success");
            } else {
                let err_s = if err.is_undefined() || err.is_null() {
                    String::new()
                } else {
                    dom::js_to_string(&err)
                };
                let (code, detail) = parse_shizuku_start_error(&err_s);
                let lang = crate::i18n::effective_lang();
                toast(&shizuku_error_text_lang(&code, &detail, &lang), "error");
            }
            refresh_shizuku_share_impl();
        });
        dom::set_prop(&dom::global(), "__shizukuStartCb", cb);
        let _ = dom::call_method(
            &k,
            "hotspotStart",
            &[
                JsValue::from_str(&opts),
                JsValue::from_str("__shizukuStartCb"),
            ],
        );
        refresh_shizuku_share_impl();
    }

    // ---- WARP account ---------------------------------------------------------

    pub async fn generate_warp_account_impl() {
        crate::main_shell::web::show_loading(JsValue::from_str("btn_generate_warp_running"));
        js_async::sleep(100).await;
        let outcome = async {
            let genkey_cmd = format!("{}/bin/xray wg genkey", run_paths().moddir);
            let genkey = wc::exec_shell_async(&genkey_cmd).await;
            let (private_key, public_key) = mv2r_core::node_config::parse_xray_wg_genkey(&genkey);
            if private_key.is_empty() || public_key.is_empty() {
                return false;
            }
            let body = serde_json::to_string(&json!({
                "key": public_key,
                "type": "Android",
                "model": "Android",
                "locale": "en_US"
            }))
            .unwrap_or_else(|_| "{}".to_string());
            let opts = json!({
                "url": "https://api.cloudflareclient.com/v0a2158/reg",
                "method": "POST",
                "headers": {
                    "CF-Client-Version": "a-7.21-0721",
                    "User-Agent": "okhttp/0.7.21",
                    "Content-Type": "application/json; charset=UTF-8"
                },
                "body": body,
                "timeoutMs": 15000
            });
            let res = state_flow::web::http_request_value(opts).await;
            let ok = res.get("ok").map(|v| truthy(Some(v))).unwrap_or(false);
            let json_text = if ok {
                res.get("body").and_then(Value::as_str).unwrap_or("")
            } else {
                ""
            };
            let reg: Value = serde_json::from_str(js_trim(json_text)).unwrap_or(Value::Null);
            let Some(fields) = warp_registration_fields(&reg) else {
                return false;
            };
            wc::set_value_id("edit-address", fields["address"].as_str().unwrap_or(""));
            wc::set_value_id("edit-port", fields["port"].as_str().unwrap_or(""));
            wc::set_value_id("edit-wg-secret-key", &private_key);
            wc::set_value_id(
                "edit-wg-public-key",
                fields["public_key"].as_str().unwrap_or(""),
            );
            wc::set_value_id("edit-wg-preshared-key", "");
            wc::set_value_id(
                "edit-wg-reserved",
                fields["reserved"].as_str().unwrap_or(""),
            );
            wc::set_value_id(
                "edit-wg-local-address",
                fields["local_address"].as_str().unwrap_or("172.16.0.2/32"),
            );
            wc::set_value_id("edit-wg-mtu", "1280");
            if let Some(name_el) = dom::el("edit-remarks") {
                let cur = dom::get_value(&name_el);
                if js_trim(&cur).is_empty() {
                    dom::set_value(&name_el, "WARP");
                }
            }
            true
        }
        .await;
        if outcome {
            toast(&t("toast_warp_success"), "success");
        } else {
            toast(&t("toast_warp_failed"), "error");
        }
        crate::main_shell::web::hide_loading();
    }

    // ---- pending sublist / deep links / suspend-resume ------------------------

    fn pending_file() -> String {
        format!("{}/pending_sublist.txt", run_paths().datadir)
    }

    pub fn import_pending_sublist_impl() {
        let f = sh_quote(&pending_file());
        let w = sh_quote(&format!("{}.processing", pending_file()));
        let cmd = format!("[ -f {f} ] && mv -f {f} {w} && cat {w}");
        dom::exec_shell(&cmd, move |out, _err, errno| {
            if errno.as_f64() != Some(0.0) || !out.is_truthy() {
                return;
            }
            let out_s = dom::js_to_string(&out);
            let parsed = match mv2r_core::settings_migrate::parse_pending_sublist(&out_s) {
                Ok(p) => p,
                Err(_) => {
                    let cache = sh_quote(&format!("{}/sublist_cache", run_paths().datadir));
                    let cmd = format!("rm -rf {cache} {w}");
                    dom::exec_shell(&cmd, move |_o, _e, _n| {});
                    return;
                }
            };
            let profiles = st::profiles();
            let mut updated: Vec<String> = Vec::new();
            let mut routes_changed = false;
            for entry in parsed {
                let has_cat = profiles
                    .get(&entry.category)
                    .map(|c| truthy(Some(c)) && truthy(c.get("url")))
                    .unwrap_or(false);
                if !has_cat {
                    continue;
                }
                let previous = profiles
                    .get(&entry.category)
                    .and_then(|c| c.get("nodes"))
                    .cloned()
                    .unwrap_or_else(|| Value::Array(Vec::new()));
                let ok = state_flow::web::parse_and_append_nodes_impl(
                    &entry.category,
                    &entry.uris,
                    None,
                    true,
                    true,
                );
                if ok {
                    let now = st::profiles();
                    if let Some(cat) = now.get(&entry.category) {
                        let mut adv = st::adv();
                        if mv2r_core::routing_ui::sync_route_nodes(&mut adv, cat, &previous).changed
                        {
                            st::set_adv(&adv);
                            routes_changed = true;
                        }
                    }
                }
                if ok {
                    updated.push(entry.category);
                }
            }
            if !updated.is_empty() {
                state_flow::web::save_profiles();
                if routes_changed {
                    let adv = st::adv();
                    let b64 = crate::utoa_js(&mv2r_core::util::to_js_json(&adv));
                    state_flow::web::write_settings_b64(&b64);
                }
                crate::dashboard::web::render_profiles_impl();
                state_flow::web::refresh_if_policy_groups_used();
                let msg = t_params("toast_sublist_updated", &[("cats", &updated.join(", "))]);
                toast(&msg, "success");
                let arr = js_sys::Array::new();
                for c in &updated {
                    arr.push(&JsValue::from_str(c));
                }
                crate::probes::auto_fetch_flags_js(arr.into());
            }
            let cmd = format!("rm -f {w}");
            dom::exec_shell(&cmd, move |_o, _e, _n| {});
        });
    }

    pub async fn check_deep_link_impl() {
        let Some(k) = dom::ksu() else { return };
        if !dom::has_method(&k, "takePendingLink") {
            return;
        }
        let url = match dom::call_method_result(&k, "takePendingLink", &[]) {
            Ok(v) if v.is_truthy() => js_trim(&dom::js_to_string(&v)).to_string(),
            _ => String::new(),
        };
        if url.is_empty() {
            return;
        }
        let msg = t_params("confirm_deeplink_sub", &[("url", &url)]);
        let p = crate::main_shell::web::show_confirm(JsValue::from_str(&msg), JsValue::UNDEFINED);
        let ok = js_async::JsFuture::new(p)
            .await
            .map(|v| v.is_truthy())
            .unwrap_or(false);
        if !ok {
            return;
        }
        state_flow::web::import_from_text_impl(&url);
    }

    pub fn suspend_background_work() {
        stop_latency_polling();
        crate::logtab::stop_log_auto_refresh();
        stop_traffic_polling();
    }

    pub fn resume_background_work() {
        let active = active_tab_id();
        match active.as_deref() {
            Some("tab-latency") => sync_latency_monitor_state(),
            Some("tab-log") => crate::logtab::start_log_auto_refresh(),
            Some("tab-traffic") => start_traffic_polling(),
            _ => {}
        }
    }

    pub fn init() {
        if run_paths().non_root {
            if let Some(p) = dom::el("ip-hunter-panel") {
                dom::set_style(&p, "display", "none");
            }
        }
        if let Some(doc) = dom::document() {
            let start = move || {
                init_shizuku_share_impl();
            };
            if doc.ready_state() == "loading" {
                dom::add_listener(&doc, "DOMContentLoaded", move |_| {
                    let cb = Closure::once_into_js(start);
                    let _ = dom::call_global("setTimeout", &[cb, JsValue::from_f64(0.0)]);
                });
            } else {
                let cb = Closure::once_into_js(start);
                let _ = dom::call_global("setTimeout", &[cb, JsValue::from_f64(0.0)]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tmon_dev_state_uses_default_and_quota() {
        let ctl = json!({
            "blocked": ["aa:bb:cc:dd:ee:ff"],
            "limit": { "*": 1000, "11:22:33:44:55:66": 500 },
            "quota": { "aa:bb:cc:dd:ee:ff": { "4": 800, "6": 600 }, "11:22:33:44:55:66": { "4": 300 } }
        });
        let s = tmon_dev_state("aa:bb:cc:dd:ee:ff", &ctl);
        assert_eq!(s["blocked"], json!(true));
        assert_eq!(s["limit"], json!(1000));
        assert_eq!(s["byDefault"], json!(true));
        // used = (1000-800)+(1000-600)=600 -> left 400
        assert_eq!(s["left"], json!(400));
        let s2 = tmon_dev_state("11:22:33:44:55:66", &ctl);
        assert_eq!(s2["blocked"], json!(false));
        assert_eq!(s2["limit"], json!(500));
        assert_eq!(s2["byDefault"], json!(false));
        assert_eq!(s2["left"], json!(300));
        let s3 = tmon_dev_state("00:00:00:00:00:00", &ctl);
        assert_eq!(s3["limit"], json!(1000));
        assert_eq!(s3["byDefault"], json!(true));
        assert_eq!(s3["left"], json!(1000));
    }

    #[test]
    fn tmon_groups_folds_ips_and_sorts() {
        let sample = json!({
            "ips": { "192.168.1.2": 100, "192.168.1.3": 50, "10.0.0.5": 0, "172.19.0.1": 30 },
            "dips": { "192.168.1.2": 10, "192.168.1.3": 5, "172.19.0.1": 70 },
            "self": ["172.19.0.1"],
            "blocked": ["aa:bb:cc:dd:ee:ff"],
            "limit": { "*": 1000, "11:22:33:44:55:66": 500 }
        });
        let ip_rate = json!({ "192.168.1.2": 10, "192.168.1.3": 5 });
        let ip_drate = json!({ "192.168.1.2": 2 });
        let memo =
            json!({ "192.168.1.2": "AA:BB:CC:DD:EE:FF", "192.168.1.3": "aa:bb:cc:dd:ee:ff" });
        let out = tmon_groups(&sample, &ip_rate, &ip_drate, &memo);
        let rows = out["rows"].as_array().unwrap();
        // known includes idle 10.0.0.5 (0) but it is not shown
        assert_eq!(out["known"], json!(180));
        assert_eq!(out["knownDown"], json!(85));
        // mac group merges .2 and .3 (sorted IPv4), then self, then control-only macs
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["mac"], json!("aa:bb:cc:dd:ee:ff"));
        assert_eq!(rows[0]["ips"], json!(["192.168.1.2", "192.168.1.3"]));
        assert_eq!(rows[0]["bytes"], json!(150));
        assert_eq!(rows[0]["down"], json!(15));
        assert_eq!(rows[0]["rate"], json!(15));
        assert_eq!(rows[0]["drate"], json!(2));
        assert_eq!(rows[1]["self"], json!(true));
        assert_eq!(rows[1]["ips"], json!(["172.19.0.1"]));
        assert_eq!(rows[2]["mac"], json!("11:22:33:44:55:66"));
        assert_eq!(rows[2]["ips"], json!([]));
    }

    #[test]
    fn tmon_ctl_and_limit_validation() {
        assert!(tmon_ctl_cmd_valid("traffic_block aa:bb:cc:dd:ee:ff"));
        assert!(tmon_ctl_cmd_valid("traffic_limit_all 1024"));
        assert!(!tmon_ctl_cmd_valid("traffic_poll"));
        assert!(!tmon_ctl_cmd_valid("rm -rf /"));
        assert_eq!(traffic_limit_parse("", 1024.0), Ok(0.0));
        assert_eq!(traffic_limit_parse(" 1.5 ", 1024.0), Ok(1536.0));
        assert_eq!(traffic_limit_parse("1,5", 1024.0), Ok(1536.0));
        assert_eq!(traffic_limit_parse("1,5,7", 1024.0), Err(TrafficLimitError));
        assert_eq!(traffic_limit_parse("-1", 1024.0), Err(TrafficLimitError));
        assert_eq!(traffic_limit_parse("abc", 1024.0), Err(TrafficLimitError));
        assert_eq!(
            traffic_limit_parse("1000000000000", 1024.0),
            Err(TrafficLimitError)
        );
    }

    #[test]
    fn latency_math_and_stats() {
        assert_eq!(parse_latency_ms("1.234"), Some(1234.0));
        assert_eq!(parse_latency_ms(" 0.05 \n"), Some(50.0));
        assert_eq!(parse_latency_ms("0"), None);
        assert_eq!(parse_latency_ms(""), None);
        assert_eq!(parse_latency_ms("abc"), None);
        assert_eq!(parse_latency_ms("-2"), None);
        let v = latency_stats_view(&[Some(10.0), None, Some(30.0)], "en");
        assert_eq!(v["current"], json!("30 ms"));
        assert_eq!(v["timeout_class"], json!(false));
        assert_eq!(v["avg"], json!("20 ms"));
        assert_eq!(v["min"], json!("10 ms"));
        assert_eq!(v["max"], json!("30 ms"));
        assert_eq!(v["loss"], json!("33%"));
        let v2 = latency_stats_view(&[Some(10.0), None], "en");
        assert_eq!(
            v2["current"],
            json!(crate::i18n::tr_for("en", "latency_timeout_label", &[]))
        );
        assert_eq!(v2["timeout_class"], json!(true));
        assert_eq!(v2["loss"], json!("50%"));
        let v3 = latency_stats_view(&[], "en");
        assert_eq!(v3["current"], json!("— ms"));
        assert_eq!(v3["avg"], json!("—"));
        assert_eq!(v3["loss"], json!("—"));
    }

    #[test]
    fn latency_chart_markup_shapes() {
        let html = latency_chart_svg(&[Some(100.0), None, Some(250.0)], 320.0);
        assert!(html.contains("<line x1=\"10\" y1=\"190\" x2=\"310\" y2=\"190\""));
        assert!(html.contains(">0ms</text>"));
        assert!(html.contains(">1500ms</text>"));
        assert!(html.contains(">3000ms</text>"));
        assert!(html.contains("<rect x=\""));
        assert!(html.contains("fill=\"var(--md-error)\" opacity=\"0.28\"/>"));
        assert!(html.contains("<circle cx=\"10\" cy=\""));
        // Last valid point highlighted
        assert!(html.contains("r=\"3.5\""));
        assert_eq!(latency_chart_svg(&[], 320.0), "");
    }

    #[test]
    fn pinfo_values_fill_fields() {
        let d = json!({
            "ip": "1.2.3.4", "isp": "ISP", "organization": "Org", "asn": 64512,
            "country": "Vietnam", "country_code": "VN", "region": "Hanoi", "region_code": "HN",
            "city": "Hanoi", "timezone": "Asia/Bangkok", "postal_code": "100000",
            "continent_code": "AS", "latitude": 21.0, "longitude": 105.8
        });
        let v = pinfo_values(Some(&d), Some(123.0), "HK 1", "en");
        let f = &v["fields"];
        assert_eq!(f["ip"], json!("1.2.3.4"));
        assert_eq!(f["asn"], json!("AS64512"));
        assert_eq!(f["latency"], json!("123 ms"));
        assert_eq!(f["country"], json!("Vietnam (VN)"));
        assert_eq!(f["region"], json!("Hanoi (HN)"));
        assert_eq!(f["lat"], json!("21"));
        assert_eq!(f["lon"], json!("105.8"));
        assert_eq!(f["node"], json!("HK 1"));
        assert_eq!(v["state_kind"], json!("ok"));
        assert!(v["state_text"].as_str().unwrap().contains("123"));
        let empty = pinfo_values(None, None, "", "en");
        assert_eq!(empty["fields"]["ip"], json!("-"));
        assert_eq!(empty["fields"]["asn"], json!("-"));
        assert_eq!(empty["state_text"], json!(""));
    }

    #[test]
    fn shizuku_views_and_errors() {
        let view = shizuku_share_view(&json!({ "supported": false }), "en");
        assert_eq!(view["enabled"], json!(false));
        assert_eq!(view["label"], json!("Start sharing"));
        let active = shizuku_share_view(
            &json!({ "supported": true, "state": "ACTIVE", "clientCount": 2, "bytesUp": 2048, "bytesDown": 1048576 }),
            "en",
        );
        assert!(active["msg"].as_str().unwrap().contains("2"));
        assert!(active["msg"].as_str().unwrap().contains("2.0 KB"));
        assert!(active["msg"].as_str().unwrap().contains("1.0 MB"));
        assert_eq!(active["label"], json!("Stop sharing"));
        let err = shizuku_share_view(
            &json!({ "supported": true, "state": "ERROR", "code": "sdk", "detail": "x" }),
            "en",
        );
        assert_eq!(err["msg"], json!("Needs Android 11 or newer (x)"));
        let none = shizuku_share_view(
            &json!({ "supported": true, "shizuku": "not_installed", "adbPaired": true }),
            "en",
        );
        assert_eq!(none["label"], json!("Start sharing"));
        assert_eq!(none["adb_btn_text"], json!("Pair again"));
        assert_eq!(
            parse_shizuku_start_error("failed|boom"),
            ("failed".to_string(), "boom".to_string())
        );
        assert_eq!(
            parse_shizuku_start_error("nope"),
            ("failed".to_string(), "nope".to_string())
        );
    }

    #[test]
    fn warp_registration_fields_extracted() {
        let reg = json!({
            "config": {
                "client_id": "AQID",
                "interface": { "addresses": { "v4": "172.16.0.2", "v6": "2606:4700:110:8a36::1" } },
                "peers": [ { "public_key": "PUB", "endpoint": { "host": "engage.example.com:2408" } } ]
            }
        });
        let f = warp_registration_fields(&reg).unwrap();
        assert_eq!(f["address"], json!("engage.example.com"));
        assert_eq!(f["port"], json!("2408"));
        assert_eq!(f["public_key"], json!("PUB"));
        assert_eq!(f["reserved"], json!("1,2,3"));
        assert_eq!(
            f["local_address"],
            json!("172.16.0.2/32,2606:4700:110:8a36::1/128")
        );
        let f2 = warp_registration_fields(&json!({
            "config": { "peers": [ { "public_key": "P", "endpoint": { "v4": "162.159.192.1" } } ] }
        }))
        .unwrap();
        assert_eq!(f2["address"], json!("162.159.192.1"));
        assert_eq!(f2["port"], json!("2408"));
        assert_eq!(f2["local_address"], json!("172.16.0.2/32"));
        assert!(warp_registration_fields(&json!({ "config": { "peers": [] } })).is_none());
        assert!(warp_registration_fields(&json!({})).is_none());
    }
}
