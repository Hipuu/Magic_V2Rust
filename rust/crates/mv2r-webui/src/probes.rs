//! `main.js` node probe pipelines and country-flag lookups (U9 batch 5).
//!
//! Exported page globals: `_acquireTestSlot`, `_releaseTestSlot`,
//! `_resolveNodeConfigStr`, `_resolveDialHosts`, `_tcpPing`,
//! `_buildXrayTestInbound`, `_pinProbeDns`, `_buildProbeScript`,
//! `_startProbeXray`, `_stopProbeXray`, `_pingKey`, `_setPingResult`,
//! `_restorePingResult`, `_runTcping`, `_runObsProbe`, `_runRealDelay`,
//! `_runIpCheck`, `_execNodeProbe`, `_logDial`, `showTestLog`, `closeTestLog`,
//! `copyTestLog`, `_pingCategory`, `runCategoryTest`, `runNodeTest`,
//! `isAutoFlagEnabled`, `_fetchNodeLoc`, `_runFlagLookup`, `_needsFlag`,
//! `fetchCategoryFlags`, `autoFetchFlags`, `runCategoryFlags`, `runNodeFlag`,
//! `parallelWithLimit`.
//!
//! Pure command/config builders are host-testable and pinned by
//! `tests/fixtures/batch5.json`.

use mv2r_core::hosts::default_dns_hosts;
use mv2r_core::settings_migrate;
use mv2r_core::util::{js_to_string, js_trim, parse_int_str, to_js_json, truthy};
use mv2r_core::webui_misc;
use serde_json::{json, Map, Value};
use wasm_bindgen::prelude::*;

pub const OBS_SUBJECT: &str = "proxy";
pub const DELAY_TEST_URL: &str = "https://www.gstatic.com/generate_204";
pub const DELAY_TEST_URL2: &str = "https://www.google.com/generate_204";
pub const OBS_WAIT_MS: i64 = 12000;
pub const NODE_TEST_CONCURRENCY: usize = 10;
pub const NODE_TEST_SLOTS: usize = 16;
pub const TCPING_TIMEOUT_MS: f64 = 1000.0;
pub const TCPING_CONCURRENCY: usize = 20;
pub const PROBE_XRAY_TTL_S: i64 = 40;
pub const SYSDNS_PROBE_TIMEOUT_MS: i32 = 4000;
pub const FLAG_TRACE_URL: &str = "https://cloudflare.com/cdn-cgi/trace";
pub const FLAG_RETRY_AFTER_MS: f64 = 6.0 * 60.0 * 60.0 * 1000.0;
pub const FLAG_AUTO_KEY: &str = "mv_auto_flag";
pub const PING_MUTED: &str = "var(--text-muted)";
pub const PING_GREEN: &str = "var(--green, #00e676)";
pub const PING_RED: &str = "var(--red, #ff1744)";
pub const TEST_TOAST_KEY: [(&str, &str); 3] = [
    ("tcp", "toast_tcping"),
    ("http", "toast_check_http"),
    ("ip", "toast_check_ip"),
];
pub const TEST_LOG_MODE_KEY: [(&str, &str); 3] = [
    ("tcp", "menu_tcping"),
    ("http", "menu_check_http"),
    ("ip", "menu_check_ip"),
];

/// Environment paths used by the probe script builders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeEnv {
    pub moddir: String,
    pub stub_dir: String,
    pub geo_assets_dir: String,
    pub non_root: bool,
}

impl ProbeEnv {
    pub fn root_defaults() -> Self {
        ProbeEnv {
            moddir: crate::paths::ROOT_MODDIR.to_string(),
            stub_dir: "/mnt/runtime/magicv2ray".to_string(),
            geo_assets_dir: format!("{}/location_assets", crate::paths::ROOT_DATADIR),
            non_root: false,
        }
    }
}

fn shq(s: &str) -> String {
    crate::paths::sh_quote(s)
}

fn js_num(n: f64) -> String {
    mv2r_core::util::js_number_to_string(n)
}

/// `_pingKey(category, nodeId)`.
pub fn ping_key(category: &str, node_id: &str) -> String {
    format!("{category}\u{0000}{node_id}")
}

/// `_tcpPing` shell command.
pub fn tcping_cmd(host: &str, port: f64, timeout_ms: f64, moddir: &str) -> String {
    let outer = (timeout_ms / 1000.0).ceil() + 4.0;
    format!(
        "timeout {} {} tcping {} {} {} 2>/dev/null",
        js_num(outer),
        shq(&format!("{moddir}/bin/xhuskydg_helper")),
        shq(host),
        js_num(port),
        js_num(timeout_ms)
    )
}

/// `_tcpPing` result parsing: `parseInt(out.split('\n').pop(), 10)` or -1.
pub fn parse_tcping_output(out: &str) -> i64 {
    let last = out.split('\n').next_back().unwrap_or("");
    match parse_int_str(last) {
        Some(v) if v.is_finite() => v.trunc() as i64,
        _ => -1,
    }
}

/// `_runObsProbe` output parsing: exact tag row with `alive=1`, delay >= 0.
pub fn parse_obsprobe_output(output: &str, subject: &str) -> i64 {
    for line in output.split('\n') {
        let trimmed = js_trim(line);
        let fields: Vec<&str> = trimmed.split('\t').collect();
        if fields.first().copied() != Some(subject) {
            continue;
        }
        let alive = fields.get(1).copied().unwrap_or("");
        let ms = fields
            .get(2)
            .copied()
            .and_then(parse_int_str)
            .filter(|v| v.is_finite());
        return match (alive == "1", ms) {
            (true, Some(ms)) if ms >= 0.0 => (ms.trunc() as i64).max(1),
            _ => -1,
        };
    }
    -1
}

/// `_buildProbeScript(tmpFile, configB64, innerCmd, settleSec = 1)`.
pub fn build_probe_script(
    tmp_file: &str,
    config_b64: &str,
    inner_cmd: &str,
    settle_sec: i64,
    env: &ProbeEnv,
) -> String {
    let node_test_dir = format!("{}/run/nodetest", env.stub_dir);
    let runas = if env.non_root {
        String::new()
    } else {
        format!("{}/bin/xhuskydg_helper runas ", env.moddir)
    };
    let geoip = format!("{}/geoip.dat", env.geo_assets_dir);
    let geosite = format!("{}/geosite.dat", env.geo_assets_dir);
    let geo_q = shq(&env.geo_assets_dir);
    let bin_dir_q = shq(&format!("{}/bin", env.moddir));
    let tmp_q = shq(tmp_file);
    let mut s = String::new();
    s.push_str("\n        umask 077\n");
    s.push_str(&format!(
        "        mkdir -p {} 2>/dev/null\n",
        shq(&node_test_dir)
    ));
    s.push_str(&format!(
        "        chmod 700 {} 2>/dev/null\n",
        shq(&node_test_dir)
    ));
    s.push_str("        XPID=\"\"\n");
    s.push_str(&format!(
        "        cleanup() {{ [ -n \"$XPID\" ] && kill -9 \"$XPID\" 2>/dev/null; rm -f {tmp_q}; }}\n"
    ));
    s.push_str("        trap cleanup EXIT HUP INT TERM\n");
    s.push_str(&format!(
        "        printf '%s' {} | base64 -d > {tmp_q}\n",
        shq(config_b64)
    ));
    s.push_str(&format!(
        "        if [ -s {} ] && [ -s {} ]; then\n",
        shq(&geoip),
        shq(&geosite)
    ));
    s.push_str(&format!("            export XRAY_LOCATION_ASSET={geo_q}\n"));
    s.push_str("        else\n");
    s.push_str(&format!(
        "            export XRAY_LOCATION_ASSET={bin_dir_q}\n"
    ));
    s.push_str("        fi\n");
    s.push_str(&format!(
        "        {runas}{}/bin/xray run -c {tmp_q} >/dev/null 2>&1 &\n",
        env.moddir
    ));
    s.push_str("        XPID=$!\n");
    if settle_sec > 0 {
        s.push_str(&format!("        sleep {settle_sec}\n"));
    } else {
        s.push_str("        \n");
    }
    s.push_str(&format!("        {inner_cmd}\n"));
    s.push_str("        cleanup\n");
    s.push_str("        trap - EXIT\n");
    s.push_str("        printf '%s' \"$RES\"\n");
    s.push_str("    ");
    s
}

/// `_startProbeXray(tmpFile, configB64)` shell script.
pub fn start_probe_xray_script(tmp_file: &str, config_b64: &str, env: &ProbeEnv) -> String {
    let node_test_dir = format!("{}/run/nodetest", env.stub_dir);
    let runas = if env.non_root {
        String::new()
    } else {
        format!("{}/bin/xhuskydg_helper runas ", env.moddir)
    };
    let geoip = format!("{}/geoip.dat", env.geo_assets_dir);
    let geosite = format!("{}/geosite.dat", env.geo_assets_dir);
    let geo_q = shq(&env.geo_assets_dir);
    let bin_dir_q = shq(&format!("{}/bin", env.moddir));
    let tmp_q = shq(tmp_file);
    let mut s = String::new();
    s.push_str("\n        umask 077\n");
    s.push_str(&format!(
        "        mkdir -p {} 2>/dev/null\n",
        shq(&node_test_dir)
    ));
    s.push_str(&format!(
        "        chmod 700 {} 2>/dev/null\n",
        shq(&node_test_dir)
    ));
    s.push_str(&format!(
        "        printf '%s' {} | base64 -d > {tmp_q}\n",
        shq(config_b64)
    ));
    s.push_str(&format!(
        "        if [ -s {} ] && [ -s {} ]; then\n",
        shq(&geoip),
        shq(&geosite)
    ));
    s.push_str(&format!("            export XRAY_LOCATION_ASSET={geo_q}\n"));
    s.push_str("        else\n");
    s.push_str(&format!(
        "            export XRAY_LOCATION_ASSET={bin_dir_q}\n"
    ));
    s.push_str("        fi\n");
    s.push_str(&format!(
        "        {runas}{}/bin/xray run -c {tmp_q} >/dev/null 2>&1 &\n",
        env.moddir
    ));
    s.push_str("        XPID=$!\n");
    s.push_str(&format!("        ( sleep {PROBE_XRAY_TTL_S}\n"));
    s.push_str(&format!(
        "          grep -qa {tmp_q} /proc/$XPID/cmdline 2>/dev/null && kill -9 $XPID 2>/dev/null\n"
    ));
    s.push_str(&format!("          rm -f {tmp_q} ) >/dev/null 2>&1 &\n"));
    s.push_str("        printf '%s %s' \"$XPID\" \"$!\"\n");
    s.push_str("    ");
    s
}

/// `_stopProbeXray(handle, tmpFile)` shell command, `None` for a bad handle.
pub fn stop_probe_xray_cmd(handle: &str, tmp_file: &str) -> Option<String> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"^(\d+) (\d+)$").unwrap());
    let caps = re.captures(handle)?;
    let a = caps.get(1)?.as_str();
    let b = caps.get(2)?.as_str();
    let tmp_q = shq(tmp_file);
    Some(format!(
        "grep -qa {tmp_q} /proc/{a}/cmdline 2>/dev/null && kill -9 {a} 2>/dev/null; kill -9 {b} 2>/dev/null; rm -f {tmp_q}"
    ))
}

/// `obsprobe` inner command used by `_runObsProbe`.
pub fn obsprobe_inner_cmd(moddir: &str, test_ip: &str, test_port: i64) -> String {
    format!(
        "RES=$({} obsprobe {test_ip}:{test_port} {OBS_WAIT_MS} {OBS_SUBJECT} 2>/dev/null)",
        shq(&format!("{moddir}/bin/xhuskydg_helper"))
    )
}

fn default_dns_hosts_json() -> Value {
    let mut m = Map::new();
    for (k, v) in default_dns_hosts() {
        m.insert(k.to_string(), v.to_json());
    }
    Value::Object(m)
}

#[derive(Debug)]
pub struct BuiltProbe {
    pub test_ip: String,
    pub test_port: i64,
    pub tmp_file: String,
    pub config_str: String,
}

/// `_buildXrayTestInbound(baseCfgStr, slot, mode, probeUrl)`.
pub fn build_xray_test_inbound_pure(
    base_cfg_str: &str,
    slot: i64,
    mode: &str,
    probe_url: &str,
    env: &ProbeEnv,
) -> Result<BuiltProbe, String> {
    let test_ip = format!("127.17.1.{}", 10 + slot);
    let test_port = 21000 + slot;
    let tmp_file = format!("{}/run/nodetest/{slot}.json", env.stub_dir);
    let mut cfg: Value = serde_json::from_str(base_cfg_str).map_err(|e| e.to_string())?;
    if let Some(err) = cfg.get("error").filter(|v| truthy(Some(v))) {
        return Err(js_to_string(err));
    }
    if !cfg.is_object() {
        return Err("config is not an object".to_string());
    }
    if mode == "obs" {
        cfg["inbounds"] = json!([]);
        let mut api = Map::new();
        api.insert("tag".into(), Value::String("api".into()));
        api.insert(
            "listen".into(),
            Value::String(format!("{test_ip}:{test_port}")),
        );
        api.insert("services".into(), json!(["ObservatoryService"]));
        cfg["api"] = Value::Object(api);
        let mut obs = Map::new();
        obs.insert("subjectSelector".into(), json!([OBS_SUBJECT]));
        obs.insert("probeUrl".into(), Value::String(probe_url.to_string()));
        obs.insert("probeInterval".into(), Value::String("60s".into()));
        obs.insert("enableConcurrency".into(), Value::Bool(true));
        cfg["observatory"] = Value::Object(obs);
        if let Some(m) = cfg.as_object_mut() {
            m.shift_remove("burstObservatory");
        }
    } else {
        let mut settings = Map::new();
        settings.insert("auth".into(), Value::String("noauth".into()));
        settings.insert("udp".into(), Value::Bool(true));
        let mut inbound = Map::new();
        inbound.insert("tag".into(), Value::String("socks-test-in".into()));
        inbound.insert("port".into(), json!(test_port));
        inbound.insert("listen".into(), Value::String(test_ip.clone()));
        inbound.insert("protocol".into(), Value::String("socks".into()));
        inbound.insert("settings".into(), Value::Object(settings));
        cfg["inbounds"] = json!([Value::Object(inbound)]);
    }
    if let Some(dns) = cfg.get_mut("dns") {
        if dns.is_object() {
            if let Some(m) = dns.as_object_mut() {
                m.insert("hosts".into(), default_dns_hosts_json());
            }
        }
    }
    if env.non_root {
        settings_migrate::strip_sockopt_marks(&mut cfg);
    }
    Ok(BuiltProbe {
        test_ip,
        test_port,
        tmp_file,
        config_str: to_js_json(&cfg),
    })
}

/// `_needsFlag(node, force)` given the current time.
pub fn flag_needs_lookup(node: Option<&Value>, force: bool, now_ms: f64) -> bool {
    let Some(n) = node else { return false };
    if !truthy(Some(n)) || mv2r_core::profiles::is_group_node(n) {
        return false;
    }
    if force {
        return true;
    }
    if !webui_misc::flag_code(n.get("loc")).is_empty() {
        return false;
    }
    let fail_at = n.get("locFail").and_then(Value::as_f64);
    !matches!(fail_at, Some(t) if now_ms - t < FLAG_RETRY_AFTER_MS)
}

/// `/^[0-9a-fA-F:.]{3,45}$/` used by `_runIpCheck`.
pub fn looks_like_ip(s: &str) -> bool {
    let n = s.chars().count();
    (3..=45).contains(&n)
        && s.chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
}

/// `_resolveDialHosts` local part: reserved names, IP literals and
/// `dns.hosts` lookups. `Some((answer, alias))` when resolved locally;
/// `None` means a DNS lookup of `alias` is still needed.
pub fn resolve_dial_hosts_local(
    host: &str,
    base_cfg_str: &str,
    system_dns: &[String],
    local_addrs: &[String],
) -> Option<String> {
    let default_hosts = default_dns_hosts_json();
    if crate::main_logic::is_reserved_local_name(host) {
        let name = host.to_lowercase();
        let mut ips: Vec<String> = Vec::new();
        fn push_ip(ips: &mut Vec<String>, s: &str) {
            if !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
                && !ips.iter().any(|x| x == s)
            {
                ips.push(s.to_string());
            }
        }
        let add_val = |v: &Value, ips: &mut Vec<String>| match v {
            Value::String(s) => push_ip(ips, s),
            Value::Array(items) => {
                for x in items {
                    if let Value::String(s) = x {
                        push_ip(ips, s);
                    }
                }
            }
            _ => {}
        };
        if let Ok(cfg) = serde_json::from_str::<Value>(base_cfg_str) {
            if let Some(h) = cfg
                .get("dns")
                .and_then(|d| d.get("hosts"))
                .and_then(|h| h.get(&name))
                .filter(|v| truthy(Some(v)))
            {
                add_val(h, &mut ips);
            } else if let Some(h) = default_hosts.get(&name).filter(|v| truthy(Some(v))) {
                add_val(h, &mut ips);
            }
        }
        if ips.is_empty() && (name == "localdns" || name == "dns-gateway.local") {
            ips = system_dns.to_vec();
        }
        if ips.is_empty() {
            ips = local_addrs.to_vec();
        }
        if ips.is_empty() {
            ips.push("127.0.0.1".to_string());
        }
        return Some(ips.join(","));
    }
    if mv2r_core::util::is_ip_addr(host) {
        return Some(host.to_string());
    }
    let mut name = host.to_string();
    if let Ok(cfg) = serde_json::from_str::<Value>(base_cfg_str) {
        let mut hosts = match default_hosts {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        if let Some(Value::Object(m)) = cfg
            .get("dns")
            .and_then(|d| d.get("hosts"))
            .filter(|v| v.is_object())
        {
            for (k, v) in m {
                hosts.insert(k.clone(), v.clone());
            }
        }
        let h_val = hosts
            .get(&name)
            .filter(|v| truthy(Some(v)))
            .or_else(|| hosts.get(&name.to_lowercase()).filter(|v| truthy(Some(v))));
        if let Some(hv) = h_val {
            let list: Vec<Value> = match hv {
                Value::Array(a) => a.clone(),
                Value::String(s) => vec![Value::String(s.clone())],
                _ => Vec::new(),
            };
            let ips: Vec<String> = list
                .iter()
                .filter_map(|x| match x {
                    Value::String(s) if mv2r_core::util::is_ip_addr(s) => Some(s.clone()),
                    _ => None,
                })
                .collect();
            if !ips.is_empty() {
                return Some(ips.join(","));
            }
            if let Some(Value::String(first)) = list.first() {
                if first.contains('.') {
                    name = first.clone();
                }
            }
        }
    }
    // DNS lookup needed for `name`; caller falls back to `None`.
    if name == host {
        None
    } else {
        // Alias: expose through a sentinel string marker "alias:" is avoided;
        // the wasm caller handles aliases by re-running the lookup with the
        // returned name. Here return None when unresolved.
        None
    }
}

// ---------------------------------------------------------------------------
// wasm-bindgen exports
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = _acquireTestSlot)]
pub fn acquire_test_slot_js() -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        web::acquire_test_slot_promise()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        js_sys::Promise::resolve(&JsValue::from_f64(0.0))
    }
}

#[wasm_bindgen(js_name = _releaseTestSlot)]
pub fn release_test_slot_js(slot: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let s = crate::dom::to_number_js(&slot) as i64;
        web::release_test_slot(s);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = slot;
}

#[wasm_bindgen(js_name = _resolveNodeConfigStr)]
pub fn resolve_node_config_str_js(node: JsValue) -> Result<String, JsValue> {
    #[cfg(target_arch = "wasm32")]
    {
        let n = crate::from_js(node).unwrap_or(Value::Null);
        web::resolve_node_config_str(&n).map_err(|e| JsValue::from_str(&e))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = node;
        Ok(String::new())
    }
}

#[wasm_bindgen(js_name = _resolveDialHosts)]
pub fn resolve_dial_hosts_js(base_cfg_str: JsValue, target: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let cfg = crate::dom::js_to_string(&base_cfg_str);
        let host = crate::dom::string_prop(&target, "host");
        crate::js_async::spawn_promise(async move {
            let out = web::resolve_dial_hosts_impl(&cfg, &host).await;
            Ok(JsValue::from_str(&out))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (base_cfg_str, target);
        js_sys::Promise::resolve(&JsValue::from_str(""))
    }
}

#[wasm_bindgen(js_name = _tcpPing)]
pub fn tcp_ping_js(host: JsValue, port: JsValue, timeout_ms: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let h = crate::dom::js_to_string(&host);
        let p = crate::dom::to_number_js(&port);
        let t = if timeout_ms.is_undefined() {
            TCPING_TIMEOUT_MS
        } else {
            crate::dom::to_number_js(&timeout_ms)
        };
        crate::js_async::spawn_promise(async move {
            let ms = web::tcp_ping_impl(&h, p, t).await;
            Ok(JsValue::from_f64(ms as f64))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (host, port, timeout_ms);
        js_sys::Promise::resolve(&JsValue::from_f64(-1.0))
    }
}

#[wasm_bindgen(js_name = _buildXrayTestInbound)]
pub fn build_xray_test_inbound_js(
    base_cfg_str: JsValue,
    slot: JsValue,
    mode: JsValue,
    probe_url: JsValue,
) -> Result<JsValue, JsValue> {
    #[cfg(target_arch = "wasm32")]
    {
        let base = crate::dom::js_to_string(&base_cfg_str);
        let slot_n = crate::dom::to_number_js(&slot) as i64;
        let mode_s = if mode.is_undefined() {
            "socks".to_string()
        } else {
            crate::dom::js_to_string(&mode)
        };
        let url = if probe_url.is_undefined() {
            DELAY_TEST_URL.to_string()
        } else {
            crate::dom::js_to_string(&probe_url)
        };
        let env = web::runtime_env();
        match build_xray_test_inbound_pure(&base, slot_n, &mode_s, &url, &env) {
            Ok(built) => {
                let mut m = Map::new();
                m.insert("testIp".into(), Value::String(built.test_ip));
                m.insert("testPort".into(), json!(built.test_port));
                m.insert("tmpFile".into(), Value::String(built.tmp_file));
                m.insert("configStr".into(), Value::String(built.config_str));
                Ok(crate::to_js(Value::Object(m)))
            }
            Err(e) => Err(JsValue::from_str(&e)),
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (base_cfg_str, slot, mode, probe_url);
        Ok(JsValue::NULL)
    }
}

#[wasm_bindgen(js_name = _pinProbeDns)]
pub fn pin_probe_dns_js(config_str: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let cfg = crate::dom::js_to_string(&config_str);
        crate::js_async::spawn_promise(async move {
            let out = web::pin_probe_dns_dispatch(&cfg).await;
            Ok(JsValue::from_str(&out))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        js_sys::Promise::resolve(&config_str)
    }
}

#[wasm_bindgen(js_name = _buildProbeScript)]
pub fn build_probe_script_js(
    tmp_file: JsValue,
    config_b64: JsValue,
    inner_cmd: JsValue,
    settle_sec: JsValue,
) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        let tmp = crate::dom::js_to_string(&tmp_file);
        let b64 = crate::dom::js_to_string(&config_b64);
        let inner = crate::dom::js_to_string(&inner_cmd);
        let settle = if settle_sec.is_undefined() {
            1
        } else {
            crate::dom::to_number_js(&settle_sec) as i64
        };
        let env = web::runtime_env();
        build_probe_script(&tmp, &b64, &inner, settle, &env)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (tmp_file, config_b64, inner_cmd, settle_sec);
        String::new()
    }
}

#[wasm_bindgen(js_name = _startProbeXray)]
pub fn start_probe_xray_js(tmp_file: JsValue, config_b64: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let tmp = crate::dom::js_to_string(&tmp_file);
        let b64 = crate::dom::js_to_string(&config_b64);
        crate::js_async::spawn_promise(async move {
            let out = web::start_probe_xray_impl(&tmp, &b64).await;
            Ok(JsValue::from_str(&out))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (tmp_file, config_b64);
        js_sys::Promise::resolve(&JsValue::from_str(""))
    }
}

#[wasm_bindgen(js_name = _stopProbeXray)]
pub fn stop_probe_xray_js(handle: JsValue, tmp_file: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let h = crate::dom::js_to_string(&handle);
        let tmp = crate::dom::js_to_string(&tmp_file);
        crate::js_async::spawn_promise(async move {
            web::stop_probe_xray_impl(&h, &tmp).await;
            Ok(JsValue::UNDEFINED)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (handle, tmp_file);
        js_sys::Promise::resolve(&JsValue::UNDEFINED)
    }
}

#[wasm_bindgen(js_name = _pingKey)]
pub fn ping_key_js(category: JsValue, node_id: JsValue) -> String {
    let to_s = |v: JsValue| -> String {
        match crate::from_js(v) {
            Some(Value::String(s)) => s,
            Some(x) if truthy(Some(&x)) => js_to_string(&x),
            _ => String::new(),
        }
    };
    let c = to_s(category);
    let n = to_s(node_id);
    ping_key(&c, &n)
}

#[wasm_bindgen(js_name = _setPingResult)]
pub fn set_ping_result_js(category: JsValue, node_id: JsValue, text: JsValue, color: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let c = crate::dom::js_to_string(&category);
        let n = crate::dom::js_to_string(&node_id);
        let t = crate::dom::js_to_string(&text);
        let col = crate::dom::js_to_string(&color);
        web::set_ping_result(&c, &n, &t, &col);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (category, node_id, text, color);
}

#[wasm_bindgen(js_name = _restorePingResult)]
pub fn restore_ping_result_js(span: JsValue, category: JsValue, node_id: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let c = crate::dom::js_to_string(&category);
        let n = crate::dom::js_to_string(&node_id);
        web::restore_ping_result(&span, &c, &n);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (span, category, node_id);
}

#[wasm_bindgen(js_name = _runTcping)]
pub fn run_tcping_js(node: JsValue, show: JsValue, log: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let n = crate::from_js(node).unwrap_or(Value::Null);
        crate::js_async::spawn_promise(async move {
            let show_f = show.clone();
            let log_f = log.clone();
            let show_cb = move |text: &str, color: &str| {
                web::call_js2(&show_f, text, color);
            };
            let log_cb = move |line: &str| {
                web::call_js1(&log_f, line);
            };
            web::run_tcping_core(&n, &show_cb, &log_cb).await;
            Ok(JsValue::UNDEFINED)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (node, show, log);
        js_sys::Promise::resolve(&JsValue::UNDEFINED)
    }
}

#[wasm_bindgen(js_name = _runObsProbe)]
pub fn run_obs_probe_js(base_cfg_str: JsValue, probe_url: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let base = crate::dom::js_to_string(&base_cfg_str);
        let url = if probe_url.is_undefined() {
            DELAY_TEST_URL.to_string()
        } else {
            crate::dom::js_to_string(&probe_url)
        };
        crate::js_async::spawn_promise(async move {
            let ms = web::run_obs_probe_core(&base, &url).await;
            Ok(JsValue::from_f64(ms as f64))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (base_cfg_str, probe_url);
        js_sys::Promise::resolve(&JsValue::from_f64(-1.0))
    }
}

#[wasm_bindgen(js_name = _runRealDelay)]
pub fn run_real_delay_js(
    node: JsValue,
    show: JsValue,
    fallback: JsValue,
    log: JsValue,
) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let n = crate::from_js(node).unwrap_or(Value::Null);
        let fb = fallback.is_truthy();
        crate::js_async::spawn_promise(async move {
            let show_f = show.clone();
            let log_f = log.clone();
            let show_cb = move |text: &str, color: &str| web::call_js2(&show_f, text, color);
            let log_cb = move |line: &str| web::call_js1(&log_f, line);
            web::run_real_delay_core(&n, &show_cb, fb, &log_cb).await;
            Ok(JsValue::UNDEFINED)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (node, show, fallback, log);
        js_sys::Promise::resolve(&JsValue::UNDEFINED)
    }
}

#[wasm_bindgen(js_name = _runIpCheck)]
pub fn run_ip_check_js(node: JsValue, show: JsValue, log: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let n = crate::from_js(node).unwrap_or(Value::Null);
        crate::js_async::spawn_promise(async move {
            let show_f = show.clone();
            let log_f = log.clone();
            let show_cb = move |text: &str, color: &str| web::call_js2(&show_f, text, color);
            let log_cb = move |line: &str| web::call_js1(&log_f, line);
            web::run_ip_check_core(&n, &show_cb, &log_cb).await;
            Ok(JsValue::UNDEFINED)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (node, show, log);
        js_sys::Promise::resolve(&JsValue::UNDEFINED)
    }
}

#[wasm_bindgen(js_name = _execNodeProbe)]
pub fn exec_node_probe_js(
    node: JsValue,
    category: JsValue,
    mode: JsValue,
    opts: JsValue,
) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let n = crate::from_js(node).unwrap_or(Value::Null);
        let cat = crate::dom::js_to_string(&category);
        let m = crate::dom::js_to_string(&mode);
        crate::js_async::spawn_promise(async move {
            web::exec_node_probe_js_impl(&n, &cat, &m, &opts).await;
            Ok(JsValue::UNDEFINED)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (node, category, mode, opts);
        js_sys::Promise::resolve(&JsValue::UNDEFINED)
    }
}

#[wasm_bindgen(js_name = _logDial)]
pub fn log_dial_js(log: JsValue, target: JsValue, host: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let host_s = if host.is_truthy() {
            crate::dom::js_to_string(&host)
        } else {
            String::new()
        };
        let port_s = if target.is_undefined() || target.is_null() {
            String::new()
        } else {
            crate::dom::string_prop(&target, "port")
        };
        let target_host = if target.is_undefined() || target.is_null() {
            String::new()
        } else {
            crate::dom::string_prop(&target, "host")
        };
        web::call_js1(&log, &format!("server: {target_host}:{port_s}"));
        let resolve_line = if host_s.is_empty() {
            "resolve: failed".to_string()
        } else {
            format!("resolve: {host_s}")
        };
        web::call_js1(&log, &resolve_line);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (log, target, host);
}

#[wasm_bindgen(js_name = showTestLog)]
pub fn show_test_log_js(title: JsValue, text: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let ttl = crate::dom::js_to_string(&title);
        let body = crate::dom::js_to_string(&text);
        web::show_test_log(&ttl, &body);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (title, text);
}

#[wasm_bindgen(js_name = closeTestLog)]
pub fn close_test_log_js() {
    #[cfg(target_arch = "wasm32")]
    web::close_test_log();
}

#[wasm_bindgen(js_name = copyTestLog)]
pub fn copy_test_log_js() {
    #[cfg(target_arch = "wasm32")]
    web::copy_test_log();
}

#[wasm_bindgen(js_name = _pingCategory)]
pub fn ping_category_js(category: JsValue, mode: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        let m = crate::dom::js_to_string(&mode);
        crate::js_async::spawn_promise(async move {
            let log = web::ping_category_impl(&cat, &m).await;
            Ok(JsValue::from_str(&log))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (category, mode);
        js_sys::Promise::resolve(&JsValue::from_str(""))
    }
}

#[wasm_bindgen(js_name = runCategoryTest)]
pub fn run_category_test_js(event: JsValue, category: JsValue, mode: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = event;
        let cat = crate::dom::js_to_string(&category);
        let m = crate::dom::js_to_string(&mode);
        crate::js_async::spawn(web::run_category_test_impl(cat, m));
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (event, category, mode);
}

#[wasm_bindgen(js_name = runNodeTest)]
pub fn run_node_test_js(event: JsValue, category: JsValue, node_id: JsValue, mode: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = event;
        let cat = crate::dom::js_to_string(&category);
        let id = crate::dom::js_to_string(&node_id);
        let m = crate::dom::js_to_string(&mode);
        crate::js_async::spawn(web::run_node_test_impl(cat, id, m));
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (event, category, node_id, mode);
}

#[wasm_bindgen(js_name = isAutoFlagEnabled)]
pub fn is_auto_flag_enabled_js() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        web::is_auto_flag_enabled()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        true
    }
}

#[wasm_bindgen(js_name = _fetchNodeLoc)]
pub fn fetch_node_loc_js(node: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let n = crate::from_js(node).unwrap_or(Value::Null);
        crate::js_async::spawn_promise(async move {
            let loc = web::fetch_node_loc_impl(&n).await;
            Ok(JsValue::from_str(&loc))
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = node;
        js_sys::Promise::resolve(&JsValue::from_str(""))
    }
}

#[wasm_bindgen(js_name = _runFlagLookup)]
pub fn run_flag_lookup_js(category: JsValue, node: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        let n = crate::from_js(node).unwrap_or(Value::Null);
        crate::js_async::spawn_promise(async move {
            web::run_flag_lookup_impl(&cat, &n).await;
            Ok(JsValue::UNDEFINED)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (category, node);
        js_sys::Promise::resolve(&JsValue::UNDEFINED)
    }
}

#[wasm_bindgen(js_name = _needsFlag)]
pub fn needs_flag_js(node: JsValue, force: JsValue) -> bool {
    let n = crate::from_js(node);
    let now = if cfg!(target_arch = "wasm32") {
        js_sys::Date::now()
    } else {
        0.0
    };
    flag_needs_lookup(n.as_ref(), force.is_truthy(), now)
}

#[wasm_bindgen(js_name = fetchCategoryFlags)]
pub fn fetch_category_flags_js(category: JsValue, force: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        let cat = crate::dom::js_to_string(&category);
        let f = force.is_truthy();
        crate::js_async::spawn_promise(async move {
            web::fetch_category_flags_impl(&cat, f).await;
            Ok(JsValue::UNDEFINED)
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (category, force);
        js_sys::Promise::resolve(&JsValue::UNDEFINED)
    }
}

#[wasm_bindgen(js_name = autoFetchFlags)]
pub fn auto_fetch_flags_js(categories: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        if !web::is_auto_flag_enabled() {
            return;
        }
        let cats: Vec<String> = match crate::from_js(categories.clone()) {
            Some(Value::Array(items)) => items.iter().map(js_to_string).collect(),
            Some(v) if truthy(Some(&v)) => vec![js_to_string(&v)],
            _ => Vec::new(),
        };
        let _ = categories;
        for c in cats {
            if c.is_empty() {
                continue;
            }
            let has_cat = crate::app_state::profiles()
                .get(&c)
                .map(|v| truthy(Some(v)))
                .unwrap_or(false);
            if has_cat {
                crate::js_async::spawn(async move {
                    web::fetch_category_flags_impl(&c, false).await;
                });
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = categories;
}

#[wasm_bindgen(js_name = runCategoryFlags)]
pub fn run_category_flags_js(event: JsValue, category: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = event;
        let cat = crate::dom::js_to_string(&category);
        crate::js_async::spawn(web::run_category_flags_impl(cat));
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (event, category);
}

#[wasm_bindgen(js_name = runNodeFlag)]
pub fn run_node_flag_js(event: JsValue, category: JsValue, node_id: JsValue) {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = event;
        let cat = crate::dom::js_to_string(&category);
        let id = crate::dom::js_to_string(&node_id);
        crate::js_async::spawn(web::run_node_flag_impl(cat, id));
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (event, category, node_id);
}

#[wasm_bindgen(js_name = parallelWithLimit)]
pub fn parallel_with_limit_js(items: JsValue, limit: JsValue, func: JsValue) -> js_sys::Promise {
    #[cfg(target_arch = "wasm32")]
    {
        web::parallel_with_limit_js(items, limit, func)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (items, limit, func);
        js_sys::Promise::resolve(&JsValue::from(js_sys::Array::new()))
    }
}

// ---------------------------------------------------------------------------
// wasm DOM glue
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
pub(crate) mod web {
    use super::*;
    use crate::app_state as st;
    use crate::dns_flow;
    use crate::dom;
    use crate::js_async;
    use crate::paths::run_paths;
    use crate::state_flow;
    use crate::web_common as wc;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::JsCast;

    pub fn runtime_env() -> ProbeEnv {
        let paths = run_paths();
        ProbeEnv {
            moddir: paths.moddir.clone(),
            stub_dir: wc::stub_dir(),
            geo_assets_dir: format!("{}/location_assets", paths.datadir),
            non_root: paths.non_root,
        }
    }

    // ---- test slot pool -------------------------------------------------------

    struct SlotPool {
        busy: Vec<bool>,
        waiters: Vec<js_sys::Function>,
    }

    impl SlotPool {
        fn new(n: usize) -> Self {
            SlotPool {
                busy: vec![false; n],
                waiters: Vec::new(),
            }
        }
    }

    thread_local! {
        static TEST_SLOTS: Rc<RefCell<SlotPool>> = Rc::new(RefCell::new(SlotPool::new(NODE_TEST_SLOTS)));
        static PING_RESULTS: RefCell<Vec<(String, String, String)>> = const { RefCell::new(Vec::new()) };
        static PROBE_RUNS: RefCell<Vec<(String, u64)>> = const { RefCell::new(Vec::new()) };
        static PROBE_RUN_COUNTER: Cell<u64> = const { Cell::new(0) };
        static RUNNING_CATEGORY_TESTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        static FLAG_RUNNING: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    fn pool_acquire(pool: &Rc<RefCell<SlotPool>>) -> js_sys::Promise {
        let pool_c = pool.clone();
        js_sys::Promise::new(&mut |resolve, _reject| {
            let mut p = pool_c.borrow_mut();
            if let Some(idx) = p.busy.iter().position(|b| !*b) {
                p.busy[idx] = true;
                let _ = resolve.call1(&JsValue::UNDEFINED, &JsValue::from_f64(idx as f64));
                return;
            }
            let func = resolve
                .clone()
                .dyn_into::<js_sys::Function>()
                .unwrap_or_else(|_| js_sys::Function::new_no_args(""));
            p.waiters.push(func);
        })
    }

    fn pool_release(pool: &Rc<RefCell<SlotPool>>, slot: usize) {
        let mut p = pool.borrow_mut();
        if slot >= p.busy.len() {
            return;
        }
        if !p.waiters.is_empty() {
            let next = p.waiters.remove(0);
            let _ = next.call1(&JsValue::UNDEFINED, &JsValue::from_f64(slot as f64));
        } else {
            p.busy[slot] = false;
        }
    }

    pub fn acquire_test_slot_promise() -> js_sys::Promise {
        TEST_SLOTS.with(|p| pool_acquire(p))
    }

    pub fn release_test_slot(slot: i64) {
        if slot < 0 || slot >= NODE_TEST_SLOTS as i64 {
            return;
        }
        TEST_SLOTS.with(|p| pool_release(p, slot as usize));
    }

    async fn acquire_slot() -> i64 {
        let p = acquire_test_slot_promise();
        match js_async::JsFuture::new(p).await {
            Ok(v) => v.as_f64().unwrap_or(0.0) as i64,
            Err(_) => 0,
        }
    }

    // ---- ping results ---------------------------------------------------------

    pub fn set_ping_result(category: &str, node_id: &str, text: &str, color: &str) {
        let key = ping_key(category, node_id);
        PING_RESULTS.with(|m| {
            let mut v = m.borrow_mut();
            if let Some(e) = v.iter_mut().find(|(k, _, _)| *k == key) {
                e.1 = text.to_string();
                e.2 = color.to_string();
            } else {
                v.push((key.clone(), text.to_string(), color.to_string()));
            }
        });
        if let Some(span) = dom::el(&format!("ping-{category}-{node_id}")) {
            dom::set_text(&span, text);
            dom::set_style(&span, "color", color);
        }
    }

    pub fn restore_ping_result(span: &JsValue, category: &str, node_id: &str) {
        let key = ping_key(category, node_id);
        let found = PING_RESULTS.with(|m| {
            m.borrow()
                .iter()
                .find(|(k, _, _)| *k == key)
                .map(|(_, t, c)| (t.clone(), c.clone()))
        });
        if let Some((t, c)) = found {
            dom::set_prop(span, "innerText", JsValue::from_str(&t));
            let style = dom::get_prop(span, "style");
            dom::set_prop(&style, "color", JsValue::from_str(&c));
        }
    }

    fn set_run(key: &str, run: u64) {
        PROBE_RUNS.with(|m| {
            let mut v = m.borrow_mut();
            if let Some(e) = v.iter_mut().find(|(k, _)| k == key) {
                e.1 = run;
            } else {
                v.push((key.to_string(), run));
            }
        });
    }

    fn current_run(key: &str) -> Option<u64> {
        PROBE_RUNS.with(|m| m.borrow().iter().find(|(k, _)| k == key).map(|(_, r)| *r))
    }

    // ---- shell helpers --------------------------------------------------------

    pub fn resolve_node_config_str(node: &Value) -> Result<String, String> {
        let raw_uri = match node.get("rawUri") {
            Some(Value::String(s)) => s.clone(),
            Some(v) if truthy(Some(v)) => js_to_string(v),
            _ => String::new(),
        };
        let s = state_flow::web::resolve_xray_config_impl(&raw_uri)?;
        let o: Value = serde_json::from_str(&s).map_err(|e| e.to_string())?;
        if let Some(err) = o.get("error").filter(|v| truthy(Some(v))) {
            return Err(js_to_string(err));
        }
        Ok(s)
    }

    pub async fn tcp_ping_impl(host: &str, port: f64, timeout_ms: f64) -> i64 {
        let paths = run_paths();
        let cmd = tcping_cmd(host, port, timeout_ms, &paths.moddir);
        let out = js_async::exec_shell_async(&cmd).await;
        parse_tcping_output(&out)
    }

    pub async fn resolve_dial_hosts_impl(base_cfg_str: &str, host: &str) -> String {
        let system_dns = crate::main_logic::page_system_dns_servers();
        let local_addrs: Vec<String> = dns_flow::web::cached_local_addrs()
            .iter()
            .filter_map(|a| a.get("addr").and_then(Value::as_str).map(str::to_string))
            .collect();
        if let Some(out) = resolve_dial_hosts_local(host, base_cfg_str, &system_dns, &local_addrs) {
            return out;
        }
        // Hosts alias? resolve_dial_hosts_local returns None for unresolved;
        // recompute alias name if dns.hosts maps it to another domain.
        let mut name = host.to_string();
        if let Ok(cfg) = serde_json::from_str::<Value>(base_cfg_str) {
            if let Some(Value::Object(m)) = cfg
                .get("dns")
                .and_then(|d| d.get("hosts"))
                .filter(|v| v.is_object())
            {
                let lower = name.to_lowercase();
                let h = m.get(&name).or_else(|| m.get(&lower));
                if let Some(Value::String(alias)) = h {
                    if alias.contains('.') {
                        name = alias.clone();
                    }
                }
            }
        }
        let remote = dom::global_prop("MV_REMOTE");
        if remote.is_truthy() {
            return name;
        }
        let adv = st::adv();
        let mut servers = crate::main_logic::outbound_resolver_servers(&adv, &system_dns);
        if servers.is_empty() {
            servers = system_dns;
        }
        let p = js_async::spawn_promise(async move {
            let ips = dns_flow::web::resolve_domain_cached_impl(&name, &servers).await;
            let arr = js_sys::Array::new();
            for s in &ips {
                arr.push(&JsValue::from_str(s));
            }
            Ok(JsValue::from(arr))
        });
        let raced = race_with_timeout(p, SYSDNS_PROBE_TIMEOUT_MS);
        let result = js_async::JsFuture::new(raced).await.ok();
        let ips: Vec<String> = match result.and_then(|v| crate::from_js(v)) {
            Some(Value::Array(items)) => items.iter().map(js_to_string).collect(),
            _ => Vec::new(),
        };
        ips.into_iter().take(8).collect::<Vec<_>>().join(",")
    }

    fn race_with_timeout(p: js_sys::Promise, ms: i32) -> js_sys::Promise {
        js_sys::Promise::new(&mut |resolve, _reject| {
            let r_ok = resolve.clone();
            let ok_cb = Closure::once_into_js(move |v: JsValue| {
                let _ = r_ok.call1(&JsValue::UNDEFINED, &v);
            });
            let r_err = resolve.clone();
            let err_cb = Closure::once_into_js(move |_e: JsValue| {
                let _ = r_err.call1(&JsValue::UNDEFINED, &JsValue::from(js_sys::Array::new()));
            });
            js_async::then2(&p, ok_cb, err_cb);
            let r_to = resolve.clone();
            let to_cb = Closure::once_into_js(move || {
                let _ = r_to.call1(&JsValue::UNDEFINED, &JsValue::from(js_sys::Array::new()));
            });
            let _ = dom::call_global("setTimeout", &[to_cb, JsValue::from_f64(ms as f64)]);
        })
    }

    // Resolve `_pinProbeDns` through the global only when the remote override
    // replaced it; in plain Rust mode calling the export recursively would
    // bounce between wrapper and impl. Detect replacement by checking whether
    // `MV_REMOTE` is present (remote_override only installs in remote mode).
    pub async fn pin_probe_dns_dispatch(config_str: &str) -> String {
        let remote = dom::global_prop("MV_REMOTE").is_truthy();
        if remote && dom::global_prop("_pinProbeDns").is_function() {
            if let Ok(v) =
                js_async::call_global_async("_pinProbeDns", vec![JsValue::from_str(config_str)])
                    .await
            {
                if let Some(s) = v.as_string() {
                    if !s.is_empty() {
                        return s;
                    }
                }
            }
        }
        let pinned = dns_flow::web::resolve_outbound_via_system_dns_impl(
            config_str.to_string(),
            json!({ "cache": true, "timeoutMs": SYSDNS_PROBE_TIMEOUT_MS }),
        )
        .await;
        let servers = crate::main_logic::page_system_dns_servers();
        dns_flow::inject_local_dns_host_pure(&pinned, &servers)
    }

    pub async fn start_probe_xray_impl(tmp_file: &str, config_b64: &str) -> String {
        let remote = dom::global_prop("MV_REMOTE").is_truthy();
        if remote && dom::global_prop("_startProbeXray").is_function() {
            if let Ok(v) = js_async::call_global_async(
                "_startProbeXray",
                vec![JsValue::from_str(tmp_file), JsValue::from_str(config_b64)],
            )
            .await
            {
                if let Some(s) = v.as_string() {
                    return s;
                }
            }
        }
        let env = runtime_env();
        let script = start_probe_xray_script(tmp_file, config_b64, &env);
        let out = wc::exec_shell_async(&script).await;
        let trimmed = js_trim(&out);
        let parts: Vec<&str> = trimmed.split(' ').collect();
        if parts.len() == 2
            && parts[0].chars().all(|c| c.is_ascii_digit())
            && parts[1].chars().all(|c| c.is_ascii_digit())
            && !parts[0].is_empty()
        {
            trimmed.to_string()
        } else {
            String::new()
        }
    }

    pub async fn stop_probe_xray_impl(handle: &str, tmp_file: &str) {
        let remote = dom::global_prop("MV_REMOTE").is_truthy();
        if remote && dom::global_prop("_stopProbeXray").is_function() {
            let _ = js_async::call_global_async(
                "_stopProbeXray",
                vec![JsValue::from_str(handle), JsValue::from_str(tmp_file)],
            )
            .await;
            return;
        }
        if let Some(cmd) = stop_probe_xray_cmd(handle, tmp_file) {
            let _ = wc::exec_shell_async(&cmd).await;
        }
    }

    // ---- core probe runners ---------------------------------------------------

    pub fn call_js1(f: &JsValue, a: &str) {
        if let Ok(func) = f.clone().dyn_into::<js_sys::Function>() {
            let _ = dom::call_function(&func, &JsValue::UNDEFINED, &[JsValue::from_str(a)]);
        }
    }

    pub fn call_js2(f: &JsValue, a: &str, b: &str) {
        if let Ok(func) = f.clone().dyn_into::<js_sys::Function>() {
            let _ = dom::call_function(
                &func,
                &JsValue::UNDEFINED,
                &[JsValue::from_str(a), JsValue::from_str(b)],
            );
        }
    }

    pub async fn run_tcping_core(node: &Value, show: &dyn Fn(&str, &str), log: &dyn Fn(&str)) {
        let base = match resolve_node_config_str(node) {
            Ok(s) => s,
            Err(_) => {
                show("?", PING_RED);
                return;
            }
        };
        let cfg: Value = match serde_json::from_str(&base) {
            Ok(v) => v,
            Err(_) => {
                show("?", PING_RED);
                return;
            }
        };
        let target = webui_misc::node_probe_target(&cfg);
        let Some(target) = target else {
            show("N/A", PING_MUTED);
            return;
        };
        if target.get("udp").map(|v| truthy(Some(v))).unwrap_or(false) {
            show("N/A", PING_MUTED);
            return;
        }
        let host_name = target.get("host").map(js_to_string).unwrap_or_default();
        let port = target.get("port").and_then(Value::as_f64).unwrap_or(0.0);
        let host = resolve_dial_hosts_impl(&base, &host_name).await;
        log_dial_with(log, &host_name, port, &host);
        if host.is_empty() {
            show("?", PING_RED);
            return;
        }
        let ms = tcp_ping_impl(&host, port, TCPING_TIMEOUT_MS).await;
        log(&format!(
            "tcping: {}",
            if ms >= 0 {
                format!("{ms}ms")
            } else {
                "failed".to_string()
            }
        ));
        if ms >= 0 {
            show(&format!("{ms}ms"), PING_GREEN);
        } else {
            show("?", PING_RED);
        }
    }

    fn log_dial_with(log: &dyn Fn(&str), target_host: &str, port: f64, host: &str) {
        log(&format!("server: {target_host}:{}", js_num(port)));
        let line = if host.is_empty() {
            "resolve: failed".to_string()
        } else {
            format!("resolve: {host}")
        };
        log(&line);
    }

    pub async fn run_obs_probe_core(base_cfg_str: &str, probe_url: &str) -> i64 {
        let slot = acquire_slot().await;
        let result = async {
            let env = runtime_env();
            let built =
                match build_xray_test_inbound_pure(base_cfg_str, slot, "obs", probe_url, &env) {
                    Ok(b) => b,
                    Err(_) => return -1,
                };
            let final_config = pin_probe_dns_dispatch(&built.config_str).await;
            let config_b64 = crate::utoa_js(&final_config);
            let paths = run_paths();
            let inner = obsprobe_inner_cmd(&paths.moddir, &built.test_ip, built.test_port);
            let script = build_probe_script(&built.tmp_file, &config_b64, &inner, 0, &env);
            let cmd = format!("timeout 15 sh -c {}", shq(&script));
            let output = wc::exec_shell_async(&cmd).await;
            parse_obsprobe_output(&output, OBS_SUBJECT)
        }
        .await;
        release_test_slot(slot);
        result
    }

    pub async fn run_real_delay_core(
        node: &Value,
        show: &dyn Fn(&str, &str),
        fallback: bool,
        log: &dyn Fn(&str),
    ) {
        let base = match resolve_node_config_str(node) {
            Ok(s) => s,
            Err(_) => {
                show("?", PING_RED);
                return;
            }
        };
        let cfg: Value = match serde_json::from_str(&base) {
            Ok(v) => v,
            Err(_) => {
                show("?", PING_RED);
                return;
            }
        };
        let target = webui_misc::node_probe_target(&cfg);
        if let Some(t) = &target {
            let h = t.get("host").map(js_to_string).unwrap_or_default();
            let p = t.get("port").map(js_to_string).unwrap_or_default();
            log(&format!("server: {h}:{p}"));
        }
        let urls: Vec<&str> = if fallback {
            vec![DELAY_TEST_URL, DELAY_TEST_URL2]
        } else {
            vec![DELAY_TEST_URL]
        };
        let mut ms = -1i64;
        for url in urls {
            let remote = dom::global_prop("MV_REMOTE").is_truthy();
            ms = if remote && dom::global_prop("_runObsProbe").is_function() {
                match js_async::call_global_async(
                    "_runObsProbe",
                    vec![JsValue::from_str(&base), JsValue::from_str(url)],
                )
                .await
                {
                    Ok(v) => v.as_f64().unwrap_or(-1.0) as i64,
                    Err(_) => -1,
                }
            } else {
                run_obs_probe_core(&base, url).await
            };
            log(&format!(
                "http {url}: {}",
                if ms >= 0 {
                    format!("{ms}ms")
                } else {
                    "failed".to_string()
                }
            ));
            if ms >= 0 {
                break;
            }
        }
        if ms >= 0 {
            show(&format!("{ms}ms"), PING_GREEN);
        } else {
            show("?", PING_RED);
        }
    }

    pub async fn run_ip_check_core(node: &Value, show: &dyn Fn(&str, &str), log: &dyn Fn(&str)) {
        let base = match resolve_node_config_str(node) {
            Ok(s) => s,
            Err(_) => {
                show("?", PING_RED);
                return;
            }
        };
        let slot = acquire_slot().await;
        let env = runtime_env();
        let built = match build_xray_test_inbound_pure(&base, slot, "socks", DELAY_TEST_URL, &env) {
            Ok(b) => b,
            Err(_) => {
                release_test_slot(slot);
                show("?", PING_RED);
                return;
            }
        };
        let final_config = pin_probe_dns_dispatch(&built.config_str).await;
        let config_b64 = crate::utoa_js(&final_config);
        let probe = start_probe_xray_impl(&built.tmp_file, &config_b64).await;
        if probe.is_empty() {
            log("xray: could not start");
            show("?", PING_RED);
            release_test_slot(slot);
            return;
        }
        let mut ip = String::new();
        for i in 0..4 {
            if !ip.is_empty() {
                break;
            }
            let opts = json!({
                "url": "https://icanhazip.com",
                "socks": format!("{}:{}", built.test_ip, built.test_port),
                "timeoutMs": 3000
            });
            let r = state_flow::web::http_request_value(opts).await;
            let ok = r.get("ok").map(|v| truthy(Some(v))).unwrap_or(false);
            if ok {
                ip = r
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
            }
            if ip.is_empty() {
                let status = r
                    .get("status")
                    .map(js_to_string)
                    .unwrap_or_else(|| "0".into());
                let err = r
                    .get("error")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("HTTP {status}"));
                log(&format!("ip request #{}: {}", i + 1, err));
                if i < 3 {
                    js_async::sleep(500).await;
                }
            }
        }
        stop_probe_xray_impl(&probe, &built.tmp_file).await;
        if looks_like_ip(&ip) {
            show(&ip, PING_GREEN);
        } else {
            show("?", PING_RED);
        }
        release_test_slot(slot);
    }

    async fn exec_node_probe_core(
        node: &Value,
        category: &str,
        mode: &str,
        fallback: bool,
        log: Option<Rc<dyn Fn(&str)>>,
    ) {
        let node_id = node.get("id").map(js_to_string).unwrap_or_default();
        let key = ping_key(category, &node_id);
        let run = PROBE_RUN_COUNTER.with(|c| {
            let v = c.get() + 1;
            c.set(v);
            v
        });
        set_run(&key, run);
        let log = log.unwrap_or_else(|| Rc::new(|_: &str| {}));
        let show = {
            let log_c = log.clone();
            let key_c = key.clone();
            let cat_c = category.to_string();
            let id_c = node_id.clone();
            Rc::new(move |text: &str, color: &str| {
                if text != "..." {
                    log_c(&format!("=> {text}"));
                }
                if current_run(&key_c) == Some(run) {
                    set_ping_result(&cat_c, &id_c, text, color);
                }
            })
        };
        show("...", PING_MUTED);
        match mode {
            "tcp" => run_tcping_core(node, show.as_ref(), log.as_ref()).await,
            "http" => run_real_delay_core(node, show.as_ref(), fallback, log.as_ref()).await,
            _ => run_ip_check_core(node, show.as_ref(), log.as_ref()).await,
        }
    }

    pub async fn exec_node_probe_js_impl(node: &Value, category: &str, mode: &str, opts: &JsValue) {
        let fallback = dom::get_prop(opts, "fallback").is_truthy();
        let log_val = dom::get_prop(opts, "log");
        let log: Option<Rc<dyn Fn(&str)>> = if log_val.is_truthy() && log_val.is_object() {
            Some(Rc::new(move |line: &str| {
                let _ =
                    dom::call_method(&log_val, "push", &[JsValue::from_str(&format!("  {line}"))]);
            }))
        } else {
            None
        };
        exec_node_probe_core(node, category, mode, fallback, log).await;
    }

    pub async fn exec_node_probe_impl(
        node: &Value,
        category: &str,
        mode: &str,
        fallback: bool,
        log: Option<Rc<dyn Fn(&str)>>,
    ) {
        exec_node_probe_core(node, category, mode, fallback, log).await;
    }

    // ---- test log modal -------------------------------------------------------

    pub fn show_test_log(title: &str, text: &str) {
        if let Some(t) = dom::el("test-log-title") {
            dom::set_text(&t, title);
        }
        if let Some(b) = dom::el("test-log-body") {
            dom::set_text(&b, text);
        }
        if let Some(o) = dom::el("test-log-overlay") {
            dom::set_style(&o, "display", "flex");
        }
    }

    pub fn close_test_log() {
        if let Some(o) = dom::el("test-log-overlay") {
            dom::set_style(&o, "display", "none");
        }
    }

    pub fn copy_test_log() {
        let text = dom::el("test-log-body")
            .map(|e| dom::text_of(&e))
            .unwrap_or_default();
        let nav = dom::global_prop("navigator");
        let clip = dom::get_prop(&nav, "clipboard");
        let ok = wc::tr("testlog_copied");
        let fail = wc::tr("toast_log_copy_fail");
        let Some(p) = dom::call_method(&clip, "writeText", &[JsValue::from_str(&text)]) else {
            wc::toast(&fail, "error");
            return;
        };
        let fail2 = fail.clone();
        dom::promise_then(
            &p,
            move |_| wc::toast(&ok, "success"),
            move |_| wc::toast(&fail2, "error"),
        );
    }

    // ---- category / node tests ------------------------------------------------

    fn test_key(kind: &str, mode: &str) -> &'static str {
        match (kind, mode) {
            ("toast", "tcp") => "toast_tcping",
            ("toast", "http") => "toast_check_http",
            ("toast", "ip") => "toast_check_ip",
            ("log", "tcp") => "menu_tcping",
            ("log", "http") => "menu_check_http",
            ("log", "ip") => "menu_check_ip",
            _ => "",
        }
    }

    /// Runs `tasks` with at most `limit` concurrent futures, waiting for all.
    async fn run_limited<F, Fut>(count: usize, limit: usize, make: F)
    where
        F: Fn(usize) -> Fut,
        Fut: std::future::Future<Output = ()> + 'static,
    {
        if count == 0 {
            return;
        }
        let limit = limit.max(1);
        let pool = Rc::new(RefCell::new(SlotPool::new(limit)));
        let remaining = Rc::new(Cell::new(count));
        let completion = js_sys::Promise::new(&mut |resolve, _reject| {
            let resolve_c = resolve.clone();
            // Store resolver for completion when remaining hits zero.
            COMPLETION_RESOLVERS.with(|m| {
                m.borrow_mut().push((remaining.clone(), resolve_c));
            });
        });
        for i in 0..count {
            let fut = make(i);
            let pool_c = pool.clone();
            let remaining_c = remaining.clone();
            js_async::spawn(async move {
                let slot_p = pool_acquire(&pool_c);
                let slot = match js_async::JsFuture::new(slot_p).await {
                    Ok(v) => v.as_f64().unwrap_or(0.0) as usize,
                    Err(_) => 0,
                };
                fut.await;
                pool_release(&pool_c, slot);
                let left = remaining_c.get() - 1;
                remaining_c.set(left);
                if left == 0 {
                    COMPLETION_RESOLVERS.with(|m| {
                        let mut v = m.borrow_mut();
                        let pos = v.iter().position(|(r, _)| Rc::ptr_eq(r, &remaining_c));
                        if let Some(i) = pos {
                            let (_, resolve) = v.remove(i);
                            let _ = resolve.call0(&JsValue::UNDEFINED);
                        }
                    });
                }
            });
        }
        let _ = js_async::JsFuture::new(completion).await;
    }

    thread_local! {
        static COMPLETION_RESOLVERS: RefCell<Vec<(Rc<Cell<usize>>, js_sys::Function)>> = const { RefCell::new(Vec::new()) };
    }

    pub async fn ping_category_impl(category: &str, mode: &str) -> String {
        let profiles = st::profiles();
        let Some(cat) = profiles.get(category) else {
            return String::new();
        };
        let Some(nodes) = cat.get("nodes").and_then(Value::as_array) else {
            return String::new();
        };
        if nodes.is_empty() {
            return String::new();
        }
        let guard = format!("{mode}\u{0000}{category}");
        let already = RUNNING_CATEGORY_TESTS.with(|s| {
            let b = s.borrow();
            if b.iter().any(|g| g == &guard) {
                true
            } else {
                false
            }
        });
        if already {
            return String::new();
        }
        RUNNING_CATEGORY_TESTS.with(|s| s.borrow_mut().push(guard.clone()));
        let real_nodes: Vec<Value> = nodes
            .iter()
            .filter(|n| !mv2r_core::profiles::is_group_node(n))
            .cloned()
            .collect();
        let logs: Vec<Rc<RefCell<Vec<String>>>> = real_nodes
            .iter()
            .map(|n| {
                let label = n
                    .get("remark")
                    .filter(|v| truthy(Some(v)))
                    .or_else(|| n.get("name").filter(|v| truthy(Some(v))))
                    .or_else(|| n.get("id"))
                    .map(js_to_string)
                    .unwrap_or_default();
                Rc::new(RefCell::new(vec![format!("[{label}]")]))
            })
            .collect();
        let limit = if mode == "tcp" {
            TCPING_CONCURRENCY
        } else {
            NODE_TEST_CONCURRENCY
        };
        let count = real_nodes.len();
        let nodes_c = real_nodes.clone();
        let logs_c = logs.clone();
        let cat_s = category.to_string();
        let mode_s = mode.to_string();
        run_limited(count, limit, move |i| {
            let node = nodes_c[i].clone();
            let log_buf = logs_c[i].clone();
            let cat = cat_s.clone();
            let m = mode_s.clone();
            async move {
                let log_fn: Rc<dyn Fn(&str)> = Rc::new(move |line: &str| {
                    log_buf.borrow_mut().push(line.to_string());
                });
                exec_node_probe_impl(&node, &cat, &m, false, Some(log_fn)).await;
            }
        })
        .await;
        RUNNING_CATEGORY_TESTS.with(|s| s.borrow_mut().retain(|g| g != &guard));
        logs.iter()
            .map(|l| l.borrow().join("\n"))
            .collect::<Vec<_>>()
            .join("\n\n")
    }

    pub async fn run_category_test_impl(category: String, mode: String) {
        crate::main_shell::web::close_all_menus();
        let guard = format!("{mode}\u{0000}{category}");
        let running = RUNNING_CATEGORY_TESTS.with(|s| s.borrow().iter().any(|g| g == &guard));
        if running {
            return;
        }
        let toast_key = test_key("toast", &mode);
        let msg = format!("{}{}...", wc::tr(toast_key), category);
        wc::toast(&msg, "info");
        let log = ping_category_impl(&category, &mode).await;
        let show_log = dom::get_prop(&crate::theme::web::get(), "testLog").is_truthy();
        if !log.is_empty() && show_log {
            let log_key = test_key("log", &mode);
            show_test_log(&format!("{} - {}", wc::tr(log_key), category), &log);
        }
    }

    pub async fn run_node_test_impl(category: String, node_id: String, mode: String) {
        crate::main_shell::web::close_all_menus();
        let profiles = st::profiles();
        let node = profiles
            .get(&category)
            .and_then(|c| c.get("nodes"))
            .and_then(Value::as_array)
            .and_then(|nodes| {
                nodes
                    .iter()
                    .find(|n| n.get("id").and_then(Value::as_str) == Some(node_id.as_str()))
                    .cloned()
            });
        let Some(node) = node else { return };
        if mv2r_core::profiles::is_group_node(&node) {
            return;
        }
        exec_node_probe_core(&node, &category, &mode, true, None).await;
    }

    // ---- country flags --------------------------------------------------------

    pub fn is_auto_flag_enabled() -> bool {
        match dom::store_get(FLAG_AUTO_KEY) {
            Some(v) => v != "0",
            None => true,
        }
    }

    pub async fn fetch_node_loc_impl(node: &Value) -> String {
        let base = match resolve_node_config_str(node) {
            Ok(s) => s,
            Err(_) => return String::new(),
        };
        let cfg: Value = match serde_json::from_str(&base) {
            Ok(v) => v,
            Err(_) => return String::new(),
        };
        let target = webui_misc::node_probe_target(&cfg);
        if let Some(t) = &target {
            let udp = t.get("udp").map(|v| truthy(Some(v))).unwrap_or(false);
            if !udp {
                let host_name = t.get("host").map(js_to_string).unwrap_or_default();
                let port = t.get("port").and_then(Value::as_f64).unwrap_or(0.0);
                let host = resolve_dial_hosts_impl(&base, &host_name).await;
                if !host.is_empty() && tcp_ping_impl(&host, port, TCPING_TIMEOUT_MS * 2.0).await < 0
                {
                    return String::new();
                }
            }
        }
        let slot = acquire_slot().await;
        let env = runtime_env();
        let built = match build_xray_test_inbound_pure(&base, slot, "socks", DELAY_TEST_URL, &env) {
            Ok(b) => b,
            Err(_) => {
                release_test_slot(slot);
                return String::new();
            }
        };
        let final_config = pin_probe_dns_dispatch(&built.config_str).await;
        let config_b64 = crate::utoa_js(&final_config);
        let probe = start_probe_xray_impl(&built.tmp_file, &config_b64).await;
        if probe.is_empty() {
            release_test_slot(slot);
            return String::new();
        }
        let mut text = String::new();
        for i in 0..4 {
            let opts = json!({
                "url": FLAG_TRACE_URL,
                "socks": format!("{}:{}", built.test_ip, built.test_port),
                "maxRedirects": 2,
                "timeoutMs": 4000
            });
            let r = state_flow::web::http_request_value(opts).await;
            let ok = r.get("ok").map(|v| truthy(Some(v))).unwrap_or(false);
            let body = r.get("body").and_then(Value::as_str).unwrap_or("");
            if ok && body.contains("loc=") {
                text = body.to_string();
                break;
            }
            if i < 3 {
                js_async::sleep(1000).await;
            }
        }
        stop_probe_xray_impl(&probe, &built.tmp_file).await;
        release_test_slot(slot);
        webui_misc::parse_trace_loc(Some(&Value::String(text)))
    }

    pub async fn run_flag_lookup_impl(category: &str, node: &Value) {
        if !truthy(Some(node)) || mv2r_core::profiles::is_group_node(node) {
            return;
        }
        let node_id = node.get("id").map(js_to_string).unwrap_or_default();
        let key = ping_key(category, &node_id);
        let already = FLAG_RUNNING.with(|s| s.borrow().iter().any(|k| k == &key));
        if already {
            return;
        }
        FLAG_RUNNING.with(|s| s.borrow_mut().push(key.clone()));
        let loc = fetch_node_loc_impl(node).await;
        let mut profiles = st::profiles();
        let found = profiles
            .get_mut(category)
            .and_then(|c| c.get_mut("nodes"))
            .and_then(Value::as_array_mut)
            .and_then(|nodes| {
                nodes
                    .iter_mut()
                    .find(|n| n.get("id").and_then(Value::as_str) == Some(node_id.as_str()))
            });
        if let Some(live) = found {
            if let Some(m) = live.as_object_mut() {
                if !loc.is_empty() {
                    m.insert("loc".into(), Value::String(loc.clone()));
                    m.shift_remove("locFail");
                } else {
                    m.shift_remove("loc");
                    m.insert("locFail".into(), Value::from(js_sys::Date::now()));
                }
            }
            let live_c = live.clone();
            st::set_profiles(&profiles);
            state_flow::web::save_profiles();
            crate::dashboard::web::refresh_flag_img_impl(category, &live_c);
        }
        FLAG_RUNNING.with(|s| s.borrow_mut().retain(|k| k != &key));
    }

    pub async fn fetch_category_flags_impl(category: &str, force: bool) {
        if !force && !is_auto_flag_enabled() {
            return;
        }
        let profiles = st::profiles();
        let now = js_sys::Date::now();
        let nodes: Vec<Value> = profiles
            .get(category)
            .and_then(|c| c.get("nodes"))
            .and_then(Value::as_array)
            .map(|nodes| {
                nodes
                    .iter()
                    .filter(|n| flag_needs_lookup(Some(n), force, now))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        if nodes.is_empty() {
            return;
        }
        let count = nodes.len();
        let cat_s = category.to_string();
        run_limited(count, NODE_TEST_CONCURRENCY, move |i| {
            let node = nodes[i].clone();
            let cat = cat_s.clone();
            async move {
                run_flag_lookup_impl(&cat, &node).await;
            }
        })
        .await;
    }

    pub async fn run_category_flags_impl(category: String) {
        crate::main_shell::web::close_all_menus();
        if !st::profiles()
            .get(&category)
            .map(|v| truthy(Some(v)))
            .unwrap_or(false)
        {
            return;
        }
        let msg = format!("{}{}...", wc::tr("toast_get_flag"), category);
        wc::toast(&msg, "info");
        fetch_category_flags_impl(&category, true).await;
    }

    pub async fn run_node_flag_impl(category: String, node_id: String) {
        crate::main_shell::web::close_all_menus();
        let profiles = st::profiles();
        let node = profiles
            .get(&category)
            .and_then(|c| c.get("nodes"))
            .and_then(Value::as_array)
            .and_then(|nodes| {
                nodes
                    .iter()
                    .find(|n| n.get("id").and_then(Value::as_str) == Some(node_id.as_str()))
                    .cloned()
            });
        let Some(node) = node else { return };
        if mv2r_core::profiles::is_group_node(&node) {
            return;
        }
        run_flag_lookup_impl(&category, &node).await;
    }

    // ---- parallelWithLimit export --------------------------------------------

    pub fn parallel_with_limit_js(
        items: JsValue,
        limit: JsValue,
        func: JsValue,
    ) -> js_sys::Promise {
        let arr: Vec<JsValue> = if let Some(a) = items.dyn_ref::<js_sys::Array>() {
            (0..a.length()).map(|i| a.get(i)).collect()
        } else {
            Vec::new()
        };
        let lim = dom::to_number_js(&limit);
        let limit_n = if lim.is_finite() && lim > 0.0 {
            lim as usize
        } else {
            1
        };
        let count = arr.len();
        let results: Rc<RefCell<Vec<Option<JsValue>>>> = Rc::new(RefCell::new(vec![None; count]));
        let items_rc = Rc::new(arr);
        let func_rc = Rc::new(func);
        let res_c = results.clone();
        let pool = Rc::new(RefCell::new(SlotPool::new(limit_n.max(1))));
        let remaining = Rc::new(Cell::new(count));
        js_sys::Promise::new(&mut |resolve, _reject| {
            if count == 0 {
                let _ = resolve.call1(&JsValue::UNDEFINED, &JsValue::from(js_sys::Array::new()));
                return;
            }
            let resolve_holder = Rc::new(RefCell::new(Some(resolve)));
            for i in 0..count {
                let item = items_rc[i].clone();
                let func_c = func_rc.clone();
                let res_item = res_c.clone();
                let pool_c = pool.clone();
                let rem = remaining.clone();
                let resolve_c = resolve_holder.clone();
                js_async::spawn(async move {
                    let p = pool_acquire(&pool_c);
                    let slot = match js_async::JsFuture::new(p).await {
                        Ok(v) => v.as_f64().unwrap_or(0.0) as usize,
                        Err(_) => 0,
                    };
                    if let Ok(f) = (*func_c).clone().dyn_into::<js_sys::Function>() {
                        if let Some(ret) = dom::call_function(&f, &JsValue::UNDEFINED, &[item]) {
                            if let Ok(v) = js_async::await_value(ret).await {
                                res_item.borrow_mut()[i] = Some(v);
                            }
                        }
                    }
                    pool_release(&pool_c, slot);
                    let left = rem.get() - 1;
                    rem.set(left);
                    if left == 0 {
                        let out = js_sys::Array::new();
                        for x in res_item_all(&res_item) {
                            out.push(&x.unwrap_or(JsValue::UNDEFINED));
                        }
                        if let Some(r) = resolve_c.borrow_mut().take() {
                            let _ = r.call1(&JsValue::UNDEFINED, &out);
                        }
                    }
                });
            }
        })
    }

    fn res_item_all(res: &Rc<RefCell<Vec<Option<JsValue>>>>) -> Vec<Option<JsValue>> {
        res.borrow().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_output_parsing() {
        assert_eq!(parse_tcping_output("12.5ms\n 42ms"), 42);
        assert_eq!(parse_tcping_output("timeout"), -1);
        assert_eq!(parse_tcping_output(""), -1);
        let obs = "other\t1\t5\nproxy\t1\t123\n";
        assert_eq!(parse_obsprobe_output(obs, "proxy"), 123);
        assert_eq!(parse_obsprobe_output("proxy\t0\t50", "proxy"), -1);
        assert_eq!(parse_obsprobe_output("proxy\t1\t0", "proxy"), 1);
        assert_eq!(parse_obsprobe_output("proxy\t1\tabc", "proxy"), -1);
        assert_eq!(parse_obsprobe_output("", "proxy"), -1);
    }

    #[test]
    fn probe_scripts_match_js_template() {
        let env = ProbeEnv::root_defaults();
        let script = build_probe_script("/x/run/nodetest/0.json", "QUJD", "echo hi", 0, &env);
        assert!(script.starts_with("\n        umask 077\n"));
        assert!(script.contains(
            "cleanup() { [ -n \"$XPID\" ] && kill -9 \"$XPID\" 2>/dev/null; rm -f '/x/run/nodetest/0.json'; }\n"
        ));
        assert!(script.contains("        \n        echo hi\n"));
        assert!(!script.contains("sleep 0"));
        assert!(script.contains("/data/adb/modules/magic_v2ray/bin/xhuskydg_helper runas /data/adb/modules/magic_v2ray/bin/xray run -c '/x/run/nodetest/0.json'"));
        assert!(script.ends_with("\n    "));
        let s1 = build_probe_script("/t", "QQ==", "inner", 1, &env);
        assert!(s1.contains("        sleep 1\n        inner\n"));
        let started = start_probe_xray_script("/t", "QQ==", &env);
        assert!(started.contains("( sleep 40\n"));
        assert!(started.contains("printf '%s %s' \"$XPID\" \"$!\"\n    "));
        let cmd = stop_probe_xray_cmd("123 456", "/t").unwrap();
        assert_eq!(
            cmd,
            "grep -qa '/t' /proc/123/cmdline 2>/dev/null && kill -9 123 2>/dev/null; kill -9 456 2>/dev/null; rm -f '/t'"
        );
        assert!(stop_probe_xray_cmd("bad", "/t").is_none());
        assert_eq!(
            obsprobe_inner_cmd("/m", "127.17.1.10", 21000),
            "RES=$('/m/bin/xhuskydg_helper' obsprobe 127.17.1.10:21000 12000 proxy 2>/dev/null)"
        );
    }

    #[test]
    fn xray_test_inbound_builders() {
        let env = ProbeEnv::root_defaults();
        let base = r#"{"log":{"loglevel":"warning"},"inbounds":[{"tag":"tun-in"}],"dns":{"servers":["1.1.1.1"],"hosts":{"a.com":["1.2.3.4"]}},"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"a.com","port":443}]}}],"burstObservatory":{"x":1}}"#;
        let socks = build_xray_test_inbound_pure(base, 3, "socks", DELAY_TEST_URL, &env).unwrap();
        assert_eq!(socks.test_ip, "127.17.1.13");
        assert_eq!(socks.test_port, 21003);
        assert_eq!(
            socks.tmp_file,
            "/mnt/runtime/magicv2ray/run/nodetest/3.json"
        );
        let cfg: Value = serde_json::from_str(&socks.config_str).unwrap();
        assert_eq!(
            cfg["inbounds"],
            json!([{
                "tag": "socks-test-in", "port": 21003, "listen": "127.17.1.13",
                "protocol": "socks", "settings": { "auth": "noauth", "udp": true }
            }])
        );
        assert_eq!(
            cfg["dns"]["hosts"]["localhost"],
            json!(["127.0.0.1", "::1"])
        );
        assert!(cfg["dns"]["hosts"].get("a.com").is_none());
        assert!(cfg.get("burstObservatory").is_some());
        let obs = build_xray_test_inbound_pure(base, 0, "obs", DELAY_TEST_URL2, &env).unwrap();
        let oc: Value = serde_json::from_str(&obs.config_str).unwrap();
        assert_eq!(oc["inbounds"], json!([]));
        assert_eq!(
            oc["api"],
            json!({"tag":"api","listen":"127.17.1.10:21000","services":["ObservatoryService"]})
        );
        assert_eq!(
            oc["observatory"],
            json!({"subjectSelector":["proxy"],"probeUrl":DELAY_TEST_URL2,"probeInterval":"60s","enableConcurrency":true})
        );
        assert!(oc.get("burstObservatory").is_none());
        let err =
            build_xray_test_inbound_pure(r#"{"error":"boom"}"#, 0, "socks", DELAY_TEST_URL, &env);
        assert!(err.is_err());
        let mut env2 = env.clone();
        env2.non_root = true;
        let nonroot = build_xray_test_inbound_pure(
            r#"{"inbounds":[],"outbounds":[{"sockopt":{"mark":255}}]}"#,
            0,
            "socks",
            DELAY_TEST_URL,
            &env2,
        )
        .unwrap();
        let nc: Value = serde_json::from_str(&nonroot.config_str).unwrap();
        assert!(nc["outbounds"][0]["sockopt"].get("mark").is_none());
    }

    #[test]
    fn flag_and_host_helpers() {
        assert!(flag_needs_lookup(Some(&json!({"id":"n1"})), false, 0.0));
        assert!(!flag_needs_lookup(
            Some(&json!({"id":"n1","loc":"vn"})),
            false,
            0.0
        ));
        assert!(flag_needs_lookup(
            Some(&json!({"id":"n1","loc":"vn"})),
            true,
            0.0
        ));
        assert!(!flag_needs_lookup(
            Some(&json!({"id":"n1","locFail":1000.0})),
            false,
            5000.0
        ));
        assert!(flag_needs_lookup(
            Some(&json!({"id":"n1","locFail":1000.0})),
            false,
            1000.0 + FLAG_RETRY_AFTER_MS + 1.0
        ));
        assert!(!flag_needs_lookup(
            Some(&json!({"id":"g","rawUri":"pgroup://g","pg":{"type":"random"}})),
            true,
            0.0
        ));
        assert!(!flag_needs_lookup(None, true, 0.0));
        assert!(looks_like_ip("1.2.3.4"));
        assert!(looks_like_ip("2001:db8::1"));
        assert!(!looks_like_ip("ab"));
        assert!(!looks_like_ip("not an ip"));

        let cfg = r#"{"dns":{"hosts":{"example.com":["1.2.3.4","2001:db8::1"],"alias.com":"example.com"}}}"#;
        assert_eq!(
            resolve_dial_hosts_local(
                "gateway.local",
                cfg,
                &["8.8.8.8".into()],
                &["192.168.1.5".into()]
            ),
            Some("192.168.1.5".to_string())
        );
        assert_eq!(
            resolve_dial_hosts_local(
                "localdns",
                r#"{"dns":{"hosts":{}}}"#,
                &["8.8.8.8".into()],
                &[]
            ),
            Some("8.8.8.8".to_string())
        );
        assert_eq!(
            resolve_dial_hosts_local("localdns", r#"{"dns":{"hosts":{}}}"#, &[], &[]),
            Some("127.0.0.1".to_string())
        );
        assert_eq!(
            resolve_dial_hosts_local("1.1.1.1", cfg, &[], &[]),
            Some("1.1.1.1".to_string())
        );
        assert_eq!(
            resolve_dial_hosts_local("example.com", cfg, &[], &[]),
            Some("1.2.3.4,2001:db8::1".to_string())
        );
        assert_eq!(resolve_dial_hosts_local("unknown.com", cfg, &[], &[]), None);
    }
}
