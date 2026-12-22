//! Settings model ported from `vars.js`: `advSettings` defaults, Traffic/DNS
//! reset snapshots, LAN bypass CIDR table, file names and the base64 JSON
//! encoding used by `settings.base64` / `profiles.base64`.

use crate::util::{get, js_object_assign, js_trim, obj, to_js_json, truthy};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::Value;
use std::sync::OnceLock;

/// Generated from the reference `vars.js` by `rust/tools/dump-defaults.mjs`.
const DEFAULTS_JSON: &str = include_str!("defaults.json");

fn defaults_root() -> &'static Value {
    static ROOT: OnceLock<Value> = OnceLock::new();
    ROOT.get_or_init(|| {
        serde_json::from_str(DEFAULTS_JSON).expect("embedded defaults.json is valid")
    })
}

// ---- file names inside DATADIR (vars.js paths are `${DATADIR}/<name>`) ----
pub const SETTINGS_FILE: &str = "settings.base64";
pub const PROFILES_FILE: &str = "profiles.base64";
pub const ACTIVE_FILE: &str = "active_config.txt";
pub const CONFIG_JSON: &str = "config.v3.json";
pub const LEGACY_CONFIG_JSON: &str = "config.v2.json";
pub const LEGACY_CONFIG_V1_JSON: &str = "config.json";
pub const IP_HUNT_FILE: &str = "ip_hunt.list";
pub const HOSTS_FILE: &str = "hosts";
pub const BYPASS_IFACE_FILE: &str = "bypassIface.txt";
pub const EXCLUDE_LIST_FILE: &str = "excludelist.txt";
pub const GEO_ASSETS_DIR: &str = "location_assets";
pub const PENDING_SUBLIST_FILE: &str = "pending_sublist.txt";
pub const AUTOCHECK_SUBLIST_FILE: &str = "autocheck_sublist.txt";
pub const TRAFFIC_CTL_FILE: &str = "traffic_ctl";
pub const TRAFFIC_OFF_FILE: &str = "traffic_off";
pub const ENABLED_FILE: &str = "enabled";
pub const CONFIG_BASE_JSON: &str = "config.base.json";
pub const XRAY_LOG_FILE: &str = "xray.log";
pub const SERVICE_LOG_FILE: &str = "service.log";
pub const PROXY_CONTROL_LOG_FILE: &str = "proxy_control.log";

pub const DIRECT_NODE_URI: &str = "freedom://direct";
pub const DEFAULT_SUB_USERAGENT: &str = "v2rayNG/2.2.3";
pub const GATEWAY_LOCAL_HOST: &str = "gateway.local";
pub const LOCAL_DNS_HOST: &str = "localdns";
pub const LOCAL_DNS_HOST_DOTTED: &str = "dns-gateway.local";
pub const TUN_NAME_UI: &str = "xraytun0";
pub const EXPOSE_SOCKS_PORT_MIN: u16 = 1024;
pub const EXPOSE_SOCKS_PORT_MAX: u16 = 65535;
pub const HOSTS_PAGE_SIZE: usize = 40;
pub const LATENCY_MAX_SAMPLES: usize = 60;
pub const LATENCY_POLL_MS: u64 = 2000;

pub const ABOUT_AUTHOR_GITHUB: &str = "vincentng295";
pub const ABOUT_REPO_URL: &str = "https://github.com/vincentng295/Magic_V2Ray";
pub const ABOUT_WEBSITE_URL: &str = "https://magicv2ray.duckdns.org/";
pub const SUPPORT_TELEGRAM_URL: &str = "";

/// `advSettings` default object (deep clone of the `vars.js` literal).
pub fn default_adv_settings() -> Value {
    defaults_root()["advSettings"].clone()
}

/// `DNS_SETTING_KEYS`.
pub fn dns_setting_keys() -> Vec<String> {
    defaults_root()["dnsSettingKeys"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// `TRAFFIC_SETTING_KEYS`: what the Traffic tab's "Reset to defaults" restores.
pub fn traffic_setting_keys() -> Vec<String> {
    defaults_root()["trafficSettingKeys"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// `DNS_SETTINGS_DEFAULTS`: snapshot of `advSettings` for the DNS keys.
pub fn dns_settings_defaults() -> Value {
    defaults_root()["dnsSettingsDefaults"].clone()
}

/// `TRAFFIC_SETTINGS_DEFAULTS`: snapshot of `advSettings` for the Traffic keys.
pub fn traffic_settings_defaults() -> Value {
    defaults_root()["trafficSettingsDefaults"].clone()
}

/// `LAN_BYPASS_CIDRS` as `[{cidr, v, name}, ...]`.
pub fn lan_bypass_cidrs() -> Value {
    defaults_root()["lanBypassCidrs"].clone()
}

/// `dnsSettingsFor(settings)`: while `localDns` is off, the DNS keys fall back
/// to `DNS_SETTINGS_DEFAULTS` (saved values stay untouched in the stored
/// settings); keys not in the snapshot keep their values. The selected
/// built-in DNS preset (`dnsPreset`) is then applied on top as a copy.
pub fn dns_settings_for(settings: Option<&Value>) -> Value {
    let source = match settings {
        Some(s) if truthy(Some(s)) => s,
        _ => return crate::dns::apply_dns_preset(&dns_settings_defaults()),
    };
    if truthy(get(source, "localDns")) {
        return crate::dns::apply_dns_preset(source);
    }
    let defaults = dns_settings_defaults();
    let mut out = obj(vec![]);
    // Object.assign({}, settings, DNS_SETTINGS_DEFAULTS): primitives copy
    // nothing / strings copy index keys, matching JS.
    js_object_assign(&mut out, source);
    js_object_assign(&mut out, &defaults);
    crate::dns::apply_dns_preset(&out)
}

/// `dnsSetting(key)` for a given settings object: `dnsSettingsFor(settings)[key]`.
pub fn dns_setting(settings: Option<&Value>, key: &str) -> Value {
    let s = dns_settings_for(settings);
    get(&s, key).cloned().unwrap_or(Value::Null)
}

/// Applies the Traffic-tab defaults to `settings` (what "Reset to defaults"
/// does): each `TRAFFIC_SETTING_KEYS` entry is overwritten with its default.
pub fn reset_traffic_settings(settings: &mut Value) {
    let defaults = traffic_settings_defaults();
    if let (Value::Object(s), Value::Object(d)) = (settings, &defaults) {
        for (k, v) in d {
            s.insert(k.clone(), v.clone());
        }
    }
}

/// Restores the built-in routing rule list (`ROUTING_RULES_DEFAULTS_JSON`).
pub fn reset_routing_rules(settings: &mut Value) {
    if let Value::Object(s) = settings {
        if let Some(rules) = get(&default_adv_settings(), "routingRules") {
            s.insert("routingRules".into(), rules.clone());
        }
    }
}

/// Loads a `.base64` settings/profiles file: `JSON.parse(decodeBase64(raw.trim()))`.
pub fn decode_stored_json(raw: &str) -> Result<Value, String> {
    let text = crate::util::decode_base64(raw)?;
    serde_json::from_str::<Value>(&text).map_err(|e| format!("JSON parse error: {}", e))
}

/// Produces stored file contents: `utoa(JSON.stringify(value))`, i.e. base64
/// of the compact UTF-8 JSON (JS property order).
pub fn encode_stored_json(value: &Value) -> String {
    let json = to_js_json(value);
    B64.encode(json.as_bytes())
}

/// `settings.base64` text for the given settings object (trailing newline-free,
/// the WebUI writes the raw base64 string).
pub fn save_settings_text(settings: &Value) -> String {
    encode_stored_json(settings)
}

/// Parses `settings.base64` text. Empty/whitespace input yields `Ok(None)`
/// like the WebUI's load path treats a missing file.
pub fn load_settings_text(raw: &str) -> Result<Option<Value>, String> {
    if js_trim(raw).is_empty() {
        return Ok(None);
    }
    decode_stored_json(raw).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_cover_all_expected_keys() {
        let adv = default_adv_settings();
        let obj = adv.as_object().expect("advSettings object");
        assert_eq!(obj.len(), 55);
        assert_eq!(
            obj.get("dnsPreset").and_then(Value::as_str),
            Some("chinese")
        );
        assert_eq!(
            obj.get("fragment_maxsplit").and_then(Value::as_str),
            Some("")
        );
        assert_eq!(
            obj.get("auto_spoof_sni").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(obj.get("tcpFastOpen").and_then(Value::as_bool), Some(false));
        assert_eq!(obj.get("loglevel").and_then(Value::as_str), Some("info"));
        assert_eq!(obj.get("mtu").and_then(Value::as_i64), Some(1350));
        assert_eq!(
            obj.get("queryStrategy").and_then(Value::as_str),
            Some("UseIPv4")
        );
        assert_eq!(obj.get("rootEngine").and_then(Value::as_str), Some("tun"));
        assert_eq!(
            obj.get("routingRules")
                .and_then(Value::as_array)
                .map(|a| a.len()),
            Some(11)
        );
        assert_eq!(dns_setting_keys().len(), 17);
        assert_eq!(traffic_setting_keys().len(), 34);
        assert_eq!(lan_bypass_cidrs().as_array().map(|a| a.len()), Some(24));
    }

    #[test]
    fn dns_settings_for_falls_back_while_local_dns_is_off() {
        let custom = json!({
            "localDns": false, "directDns": "9.9.9.9", "mtu": 1400,
            "dnsDisableCache": true, "dnsServeExpiredTTL": 99
        });
        let out = dns_settings_for(Some(&custom));
        assert_eq!(out["directDns"], "quic+local://223.5.5.5");
        assert_eq!(out["mtu"], 1400);
        assert_eq!(out["localDns"], false);
        assert_eq!(
            dns_setting(Some(&custom), "directDns"),
            "quic+local://223.5.5.5"
        );
        // localDns on: saved values win
        let on = json!({ "localDns": true, "directDns": "9.9.9.9" });
        let out = dns_settings_for(Some(&on));
        assert_eq!(out["directDns"], "9.9.9.9");
        assert!(out.get("dnsDisableCache").is_none());
        assert_eq!(dns_setting(Some(&on), "directDns"), "9.9.9.9");
        // localDns on + key absent from the saved object -> undefined (Null here)
        assert_eq!(dns_setting(Some(&on), "dnsDisableCache"), Value::Null);
        // localDns off -> the DNS snapshot default applies
        assert_eq!(dns_setting(Some(&custom), "dnsDisableCache"), false);
    }

    #[test]
    fn reset_traffic_settings_restores_tab_keys_only() {
        let mut s = default_adv_settings();
        s["mtu"] = json!(1400);
        s["loglevel"] = json!("debug");
        s["enableIPv6"] = json!(true);
        s["routingRules"] = json!([]);
        reset_traffic_settings(&mut s);
        assert_eq!(s["mtu"], 1350);
        assert_eq!(s["loglevel"], "info");
        assert_eq!(s["enableIPv6"], true); // not a Traffic-tab key
        assert_eq!(s["routingRules"], json!([])); // not a Traffic-tab key
    }

    #[test]
    fn settings_base64_round_trip() {
        let s = default_adv_settings();
        let text = save_settings_text(&s);
        let loaded = load_settings_text(&text).unwrap().unwrap();
        assert_eq!(loaded, s);
        assert!(load_settings_text("  ").unwrap().is_none());
        assert!(load_settings_text("!!!").is_err());
        // uota of ASCII JSON is standard padded base64
        let small = json!({"a": 1});
        assert_eq!(encode_stored_json(&small), "eyJhIjoxfQ==");
    }
}
