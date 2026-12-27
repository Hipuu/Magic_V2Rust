//! Non-root `MagicVpnService` startup planning: which binaries, config files,
//! environment and helper command line the engine uses (`NonRootEnv`,
//! `MagicVpnService.startXray` / `openTun` / `bringUp`), the runtime config
//! transform (`config.nonroot.json`), the tun plan with the excluded-apps
//! list, and the root-mode helper control command lines.
//!
//! The Android framework side (VpnService.Builder, LocalServerSocket fd
//! hand-over, ProcessBuilder, UidLookupServer/SystemDnsServer sockets,
//! notifications, network callbacks) stays in the generated shim; this module
//! produces and validates everything it needs so the decisions are testable on
//! the host.

use crate::android_host::AppEnv;
use crate::nonroot_env::{self, NonRootLayout};
use crate::org_json;
use crate::proxy_notifier;
use crate::shell_quote::sq;
use crate::uid_lookup;
use crate::vpn_plan::{self, TunPlan, VpnSettings};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

/// Runtime config written for the non-root xray (`NonRootEnv.runtimeConfig`).
pub const RUNTIME_CONFIG_FILE: &str = "config.nonroot.json";
/// Abstract socket name prefix of the tun fd hand-over (`MagicVpnService.startXray`).
pub const TUN_SOCKET_PREFIX: &str = "mv-tun-";
/// Abstract socket name prefix of the hotspot bridge (`ShizukuHotspot.startBridge`).
pub const HOTSPOT_SOCKET_PREFIX: &str = "mv-hs-";
/// `MagicVpnService.startXray` wait for the helper to take the tun fd.
pub const HANDOFF_TIMEOUT_MS: u64 = 10_000;
/// `MagicVpnService.startXray` settle delay before checking the process.
pub const START_SETTLE_MS: u64 = 800;
/// Prefix of a line logged to the xray log for DNS refresh outcomes.
pub const DNS_LOG_PREFIX: &str = "[dns-refresh] ";

/// `MagicVpnService.startXray` abstract socket name: `mv-tun-<pid>-<nano>`.
pub fn tun_socket_name(pid: i32, nano_time: i64) -> String {
    format!("{TUN_SOCKET_PREFIX}{pid}-{nano_time}")
}

/// `ShizukuHotspot.startBridge` abstract socket name: `mv-hs-<pid>-<nano>`.
pub fn hotspot_socket_name(pid: i32, nano_time: i64) -> String {
    format!("{HOTSPOT_SOCKET_PREFIX}{pid}-{nano_time}")
}

/// Everything `MagicVpnService.startXray` needs to launch `xhuskydg_helper
/// vpnrun <sock> xray run -c <cfg>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XrayStartPlan {
    pub helper: String,
    pub xray: String,
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: String,
    pub config_path: String,
    pub log_file: String,
    pub tun_sock: String,
    pub uid_sock: String,
    pub assets_dir: String,
}

impl XrayStartPlan {
    /// JSON description consumed by the Java shim (`MagicVpnService.startXray`).
    pub fn to_json(&self) -> Value {
        let env: Map<String, Value> = self
            .env
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        json!({
            "helper": self.helper,
            "xray": self.xray,
            "argv": self.argv,
            "env": Value::Object(env),
            "cwd": self.cwd,
            "configPath": self.config_path,
            "logFile": self.log_file,
            "tunSock": self.tun_sock,
            "uidSock": self.uid_sock,
            "assetsDir": self.assets_dir,
        })
    }
}

/// The full non-root bring-up decision (`MagicVpnService.bringUp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonRootBringUp {
    pub settings: VpnSettings,
    pub routed: bool,
    pub tun: TunPlan,
    pub runtime_config_path: String,
    pub runtime_config_text: String,
    pub start: XrayStartPlan,
    pub log_file: String,
}

/// Inputs of [`plan_bring_up`].
pub struct BringUpInputs<'a> {
    pub env: &'a AppEnv,
    /// `ExternalSession.isActive(c)`.
    pub session_active: bool,
    /// Parsed `settings.base64` JSON object.
    pub settings_json: &'a Value,
    /// `config.v3.json` text (from the session override or the data dir).
    pub config_text: &'a str,
    /// `NonRootEnv.socksLoopback(c)` result (`127.a.b.c:port`).
    pub socks_spec: &'a str,
    /// `NonRootEnv.excludedApps` result.
    pub excluded_apps: &'a [String],
    /// `XRAY_LOCATION_ASSET` directory (`NonRootEnv.runtimeAssets`).
    pub assets_dir: &'a str,
    pub sdk: i32,
    pub pid: i32,
    pub nano_time: i64,
    /// Current default network kind (`MagicVpnService.currentKind`), only read
    /// when `networkMode != 0`.
    pub current_kind: i32,
}

/// `nonroot_env::runtime_config` path selection and directory preparation
/// data for the engine files: `(override_active, override_dir, workdir)`.
pub fn work_dirs(env: &AppEnv, session_active: bool) -> (bool, PathBuf, PathBuf) {
    let layout = env.layout();
    let override_dir = PathBuf::from(env.override_dir());
    let override_active = NonRootLayout::override_active(&override_dir, session_active);
    let workdir = layout.workdir(override_active, &override_dir);
    (override_active, override_dir, workdir)
}

/// Computes the non-root bring-up plan. Pure: file reading/writing happens in
/// the engine, which passes the texts in and stores `runtime_config_text` at
/// `runtime_config_path`.
pub fn plan_bring_up(input: &BringUpInputs<'_>) -> Result<NonRootBringUp, String> {
    let layout: NonRootLayout = input.env.layout();
    let settings = VpnSettings::from_json(input.settings_json);
    let mode = settings.network_mode;
    let routed = vpn_plan::want_routed(mode, input.current_kind, true);
    let tun = vpn_plan::build_tun_plan(
        input.settings_json,
        routed,
        input.sdk,
        &input.env.package_name,
        input.excluded_apps,
    );

    let (host, port) = nonroot_env::split_host_port(input.socks_spec)
        .ok_or_else(|| format!("invalid SOCKS loopback endpoint: {}", input.socks_spec))?;
    let runtime_config_text =
        nonroot_env::runtime_config(input.config_text, &host, port, !settings.enable_ipv6)?;

    let (_override_active, _override_dir, workdir) = work_dirs(input.env, input.session_active);
    let runtime_config_path = workdir.join(RUNTIME_CONFIG_FILE);
    let runtime_config_path = path_string(&runtime_config_path);

    let helper = path_string(&layout.bin("xhuskydg_helper"));
    let xray = path_string(&layout.bin("xray"));
    let log_file = path_string(&layout.log_file());
    let tun_sock = tun_socket_name(input.pid, input.nano_time);
    let uid_sock = uid_lookup::socket_name(input.pid, input.nano_time);
    // `xray-rust run` accepts `-config`/`--config` (not the Go Xray `-c`).
    let argv = vec![
        helper.clone(),
        "vpnrun".to_string(),
        tun_sock.clone(),
        xray.clone(),
        "run".to_string(),
        "-config".to_string(),
        runtime_config_path.clone(),
    ];
    let env_pairs = vec![
        (
            "XRAY_LOCATION_ASSET".to_string(),
            input.assets_dir.to_string(),
        ),
        ("MV_UID_SOCK".to_string(), uid_sock.clone()),
    ];
    let start = XrayStartPlan {
        helper,
        xray,
        argv,
        env: env_pairs,
        cwd: input.env.files_dir.clone(),
        config_path: runtime_config_path.clone(),
        log_file: log_file.clone(),
        tun_sock,
        uid_sock,
        assets_dir: input.assets_dir.to_string(),
    };
    Ok(NonRootBringUp {
        settings,
        routed,
        tun,
        runtime_config_path,
        runtime_config_text,
        start,
        log_file,
    })
}

fn path_string(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

/// JSON form of a [`TunPlan`] for `MagicVpnService.openTun`.
pub fn tun_plan_json(tun: &TunPlan) -> Value {
    let addresses: Vec<Value> = tun.addresses.iter().map(|(a, p)| json!([a, p])).collect();
    let routes: Vec<Value> = tun.routes.iter().map(|(a, p)| json!([a, p])).collect();
    let exclude_routes: Vec<Value> = tun
        .exclude_routes
        .iter()
        .map(|(ip, p)| json!([ip.to_string(), p]))
        .collect();
    json!({
        "session": tun.session,
        "mtu": tun.mtu,
        "addresses": addresses,
        "routes": routes,
        "dnsServers": tun.dns_servers,
        "metered": tun.metered,
        "excludeRoutes": exclude_routes,
        "disallowed": tun.disallowed,
        "establishError": tun.establish_error(),
    })
}

/// `MagicVpnService` `bringUp` JSON plan: the tun builder fields plus the xray
/// start plan and network mode.
pub fn bring_up_plan_json(bring_up: &NonRootBringUp) -> Value {
    let start = bring_up.start.to_json();
    json!({
        "routed": bring_up.routed,
        "netMode": bring_up.settings.network_mode,
        "tun": tun_plan_json(&bring_up.tun),
        "configPath": bring_up.runtime_config_path,
        "logFile": bring_up.log_file,
        "start": start,
    })
}

/// Root-mode control command (`KsuBridge` / toolbar buttons):
/// `<moddir>/bin/xhuskydg_helper proxy_control <verb>`.
pub fn root_control_script(moddir: &str, verb: &str) -> String {
    format!(
        "{} proxy_control {} 2>&1",
        sq(&format!("{moddir}/bin/xhuskydg_helper")),
        verb
    )
}

/// Root-mode xray log ring-buffer dump command (`log_read`).
pub fn root_log_read_script(moddir: &str, lines: u32) -> String {
    format!(
        "{} proxy_control log_read {} 2>&1",
        sq(&format!("{moddir}/bin/xhuskydg_helper")),
        lines
    )
}

/// `NonRootEnv.prepareAssets` decision: the `XRAY_LOCATION_ASSET` directory
/// and the `(source in module/bin, destination in location_assets)` copies of
/// the bundled geo databases that are missing or empty in the destination.
/// The user's non-empty files are never overwritten.
pub fn asset_copies(
    layout: &NonRootLayout,
    existing: &[(&str, bool, u64)],
) -> (String, Vec<(PathBuf, PathBuf)>) {
    let assets = layout.assets_dir();
    let mut copies = Vec::new();
    for &(name, is_file, len) in existing {
        if is_file && len > 0 {
            continue;
        }
        copies.push((layout.bin(name), assets.join(name)));
    }
    (path_string(&assets), copies)
}

/// `NonRootEnv.runtimeAssets`: while an external session provides an
/// `assets` directory in the override dir, xray gets that directory (the
/// engine copies the user's non-session `.dat` files beside the session's
/// own). `override_assets` is `Some(path)` when `<override>/assets` is a
/// directory and a session is active.
pub fn runtime_assets_dir(user_assets: &str, override_assets: Option<&str>) -> String {
    match override_assets {
        Some(p) if !p.is_empty() => p.to_string(),
        _ => user_assets.to_string(),
    }
}

/// Runtime config write path for the hotspot bridge xray
/// (`NonRootEnv.hotspotConfigFile`).
pub fn hotspot_config_path(env: &AppEnv, session_active: bool) -> String {
    let layout = env.layout();
    let (override_active, override_dir, _) = work_dirs(env, session_active);
    path_string(&layout.hotspot_config_file(override_active, &override_dir))
}

/// Builds the hotspot bridge plan used by `ShizukuHotspot.startBridge`:
/// writes `config.hotspot.json` (pointing at the main engine's pinned
/// `socks-test-in` endpoint) and returns every path the Java side needs to
/// hand the TUN fd to the bridge xray.
///
/// Reads the main runtime config from the regular workdir (external-session
/// overrides are not consulted here; the hotspot session is independent from
/// the main engine's session override).
pub fn plan_hotspot_bridge(env: &AppEnv) -> Result<Value, String> {
    let layout = env.layout();
    let root_engine = !env.non_root;
    let (override_active, override_dir, workdir) = work_dirs(env, false);
    let main_runtime = layout.runtime_config_file(override_active, &override_dir);
    let main_text = std::fs::read_to_string(&main_runtime).ok();
    let saved = std::fs::read_to_string(layout.socks_loopback_file())
        .ok()
        .and_then(|s| nonroot_env::parse_loopback(Some(&s)))
        .and_then(|s| nonroot_env::split_host_port(&s));
    let (default_host, default_port) = match saved {
        Some((h, p)) => (h, p as i64),
        None => (
            nonroot_env::SOCKS_LEGACY_HOST.to_string(),
            i64::from(nonroot_env::SOCKS_LEGACY_PORT),
        ),
    };
    let (host, port) = nonroot_env::hotspot_endpoint(
        root_engine,
        &default_host,
        default_port,
        main_text.as_deref(),
    );
    let settings_path = layout.settings_file(override_active, &override_dir);
    let settings = nonroot_env::parse_settings_base64(
        &std::fs::read_to_string(&settings_path).unwrap_or_default(),
    );
    let block_ipv6 = !org_json::opt_bool(&settings, "enableIPv6", false);
    let cfg = nonroot_env::hotspot_config(&host, port, block_ipv6);
    let cfg_path = layout.hotspot_config_file(override_active, &override_dir);
    if let Some(parent) = cfg_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    std::fs::write(&cfg_path, cfg.as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", cfg_path.display()))?;
    Ok(json!({
        "ok": true,
        "config": path_string(&cfg_path),
        "xray": path_string(&layout.bin("xray")),
        "helper": path_string(&layout.bin("xhuskydg_helper")),
        "assets": path_string(&layout.assets_dir()),
        "log": path_string(&layout.hotspot_log_file()),
        "workdir": path_string(&workdir),
        "root": root_engine,
        "socksHost": host,
        "socksPort": port,
    }))
}

/// Notification content JSON helper shared by the JNI `notifContent` entry
/// point: builds content from the stored prefs values and external session
/// facts.
#[allow(clippy::too_many_arguments)]
pub fn notification_json(
    external_name: &str,
    caller_label: &str,
    node: &str,
    standby: bool,
    traffic_enabled: bool,
    meter_running: bool,
    speed: &str,
    totals: &str,
) -> Value {
    proxy_notifier::content_json(&proxy_notifier::NotificationInput {
        external_name: external_name.to_string(),
        caller_label: caller_label.to_string(),
        node: proxy_notifier::sanitize_node(Some(node)),
        standby,
        traffic_enabled,
        meter_running,
        speed: speed.to_string(),
        totals: totals.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> AppEnv {
        AppEnv {
            package_name: "com.huskydg.magicv2ray".into(),
            files_dir: "/data/user/0/com.huskydg.magicv2ray/files".into(),
            cache_dir: "/data/user/0/com.huskydg.magicv2ray/cache".into(),
            native_lib_dir: "/data/app/x/lib/arm64".into(),
            sdk: 34,
            non_root: true,
            version_name: "v1".into(),
            version_code: 1,
        }
    }

    fn config() -> String {
        r#"{"inbounds":[{"tag":"socks-test-in","protocol":"socks","listen":"127.17.1.3","port":50808}],"outbounds":[{"settings":{"sockopt":{"mark":255}}}]}"#.to_string()
    }

    #[test]
    fn plan_bring_up_paths_argv_env_and_runtime_config() {
        let e = env();
        let settings = json!({"networkMode": 0, "mtu": 1400, "enableIPv6": false});
        let inputs = BringUpInputs {
            env: &e,
            session_active: false,
            settings_json: &settings,
            config_text: &config(),
            socks_spec: "127.9.8.7:45678",
            excluded_apps: &["com.a.b".into()],
            assets_dir: "/data/user/0/com.huskydg.magicv2ray/files/data/location_assets",
            sdk: 34,
            pid: 123,
            nano_time: 999,
            current_kind: vpn_plan::NET_MOBILE,
        };
        let plan = plan_bring_up(&inputs).unwrap();
        assert!(plan.routed);
        assert_eq!(plan.tun.mtu, 1400);
        assert_eq!(
            plan.tun.disallowed,
            vec!["com.huskydg.magicv2ray".to_string(), "com.a.b".to_string()]
        );
        assert_eq!(
            plan.runtime_config_path,
            "/data/user/0/com.huskydg.magicv2ray/files/data/config.nonroot.json"
        );
        // strip sockopt.mark, pin socks-test-in, prepend the IPv6 drop rule.
        let cfg: Value = serde_json::from_str(&plan.runtime_config_text).unwrap();
        assert_eq!(cfg["inbounds"][0]["listen"], "127.9.8.7");
        assert_eq!(cfg["inbounds"][0]["port"], 45678);
        assert!(cfg["outbounds"][0]["settings"]["sockopt"]
            .get("mark")
            .is_none());
        assert_eq!(cfg["routing"]["rules"][0]["outboundTag"], "drop");
        assert_eq!(cfg["routing"]["rules"][0]["ip"][0], "::/0");
        assert_eq!(cfg["routing"]["rules"][0]["inboundTag"][0], "tun-in");

        let s = &plan.start;
        assert_eq!(
            s.helper,
            "/data/user/0/com.huskydg.magicv2ray/files/module/bin/xhuskydg_helper"
        );
        assert_eq!(
            s.xray,
            "/data/user/0/com.huskydg.magicv2ray/files/module/bin/xray"
        );
        assert_eq!(s.tun_sock, "mv-tun-123-999");
        assert_eq!(s.uid_sock, "mv-uid-123-999");
        assert_eq!(
            s.argv,
            vec![
                s.helper.clone(),
                "vpnrun".to_string(),
                "mv-tun-123-999".to_string(),
                s.xray.clone(),
                "run".to_string(),
                "-config".to_string(),
                plan.runtime_config_path.clone(),
            ]
        );
        assert_eq!(
            s.env,
            vec![
                (
                    "XRAY_LOCATION_ASSET".to_string(),
                    "/data/user/0/com.huskydg.magicv2ray/files/data/location_assets".to_string()
                ),
                ("MV_UID_SOCK".to_string(), "mv-uid-123-999".to_string()),
            ]
        );
        assert_eq!(s.cwd, "/data/user/0/com.huskydg.magicv2ray/files");
        assert_eq!(
            s.log_file,
            "/data/user/0/com.huskydg.magicv2ray/files/stubs/logs/xray.log"
        );
        let pj = bring_up_plan_json(&plan);
        assert_eq!(pj["routed"], true);
        assert_eq!(pj["netMode"], 0);
        assert_eq!(pj["tun"]["mtu"], 1400);
        assert_eq!(pj["start"]["tunSock"], "mv-tun-123-999");
    }

    fn pj_start(plan: &NonRootBringUp) -> String {
        bring_up_plan_json(plan)["start"]["tunSock"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[test]
    fn plan_bring_up_network_mode_and_invalid_inputs() {
        let e = env();
        // mode 2 (mobile only) on Wi-Fi -> not routed (standby), no routes/DNS.
        let settings = json!({"networkMode": 2, "enableIPv6": true});
        let inputs = BringUpInputs {
            env: &e,
            session_active: false,
            settings_json: &settings,
            config_text: &config(),
            socks_spec: "127.17.1.3:50808",
            excluded_apps: &[],
            assets_dir: "/assets",
            sdk: 34,
            pid: 1,
            nano_time: 2,
            current_kind: vpn_plan::NET_OTHER,
        };
        let plan = plan_bring_up(&inputs).unwrap();
        assert!(!plan.routed);
        assert!(plan.tun.routes.is_empty());
        assert!(plan.tun.dns_servers.is_empty());
        assert_eq!(plan.tun.addresses.len(), 3); // IPv6 on
                                                 // xray still starts on an unselected network (standby).
        assert_eq!(pj_start(&plan), plan.start.tun_sock);
        // blockIpv6 false with enableIPv6 true -> no ::/0 drop rule.
        assert!(!plan.runtime_config_text.contains("\"::/0\""));

        // Unknown kind keeps routed=true.
        let inputs = BringUpInputs {
            current_kind: vpn_plan::NET_UNKNOWN,
            ..inputs
        };
        assert!(plan_bring_up(&inputs).unwrap().routed);

        // Invalid JSON config error text matches NonRootEnv.runtimeConfig.
        let bad = BringUpInputs {
            config_text: "{broken",
            ..inputs
        };
        let err = plan_bring_up(&bad).unwrap_err();
        assert!(
            err.starts_with("config.v3.json is not valid JSON:"),
            "{err}"
        );

        // Invalid socks spec rejected.
        let bad_socks = BringUpInputs {
            config_text: &config(),
            socks_spec: "not-an-endpoint",
            ..inputs
        };
        assert!(plan_bring_up(&bad_socks)
            .unwrap_err()
            .contains("invalid SOCKS loopback endpoint"));
    }

    #[test]
    fn session_override_workdir_and_assets() {
        let mut e = env();
        let tmp = tempfile::tempdir().unwrap();
        let files = tmp.path().join("files");
        let cache = tmp.path().join("cache");
        std::fs::create_dir_all(files.join("data")).unwrap();
        std::fs::create_dir_all(cache.join("override")).unwrap();
        e.files_dir = files.to_string_lossy().replace('\\', "/");
        e.cache_dir = cache.to_string_lossy().replace('\\', "/");
        let override_cfg = cache.join("override").join("config.v3.json");
        std::fs::write(&override_cfg, config()).unwrap();

        let (active, odir, workdir) = work_dirs(&e, true);
        assert!(active);
        assert_eq!(odir, cache.join("override"));
        assert_eq!(workdir, cache.join("override"));
        // Without a session the override dir is ignored.
        let (active2, _, workdir2) = work_dirs(&e, false);
        assert!(!active2);
        assert_eq!(workdir2, files.join("data"));

        let settings = json!({});
        let inputs = BringUpInputs {
            env: &e,
            session_active: true,
            settings_json: &settings,
            config_text: &config(),
            socks_spec: "127.17.1.3:50808",
            excluded_apps: &[],
            assets_dir: "/assets",
            sdk: 34,
            pid: 1,
            nano_time: 2,
            current_kind: vpn_plan::NET_UNKNOWN,
        };
        let plan = plan_bring_up(&inputs).unwrap();
        assert_eq!(
            plan.runtime_config_path,
            format!("{}/override/config.nonroot.json", e.cache_dir)
        );

        // runtimeAssets override selection.
        assert_eq!(runtime_assets_dir("/user", None), "/user");
        assert_eq!(
            runtime_assets_dir("/user", Some("/ov/assets")),
            "/ov/assets"
        );
        assert_eq!(runtime_assets_dir("/user", Some("")), "/user");

        // asset_copies: only missing/empty files are copied.
        let layout = e.layout();
        let (dir, copies) = asset_copies(
            &layout,
            &[("geoip.dat", true, 0), ("geosite.dat", true, 12)],
        );
        assert_eq!(dir, format!("{}/data/location_assets", e.files_dir));
        assert_eq!(copies.len(), 1);
        assert_eq!(copies[0].0, layout.bin("geoip.dat"));
        assert_eq!(copies[0].1, layout.assets_dir().join("geoip.dat"));
    }

    #[test]
    fn names_and_root_scripts() {
        assert_eq!(tun_socket_name(42, 7), "mv-tun-42-7");
        assert_eq!(hotspot_socket_name(42, 7), "mv-hs-42-7");
        assert_eq!(
            root_control_script("/data/adb/modules/magic_v2ray", "status"),
            "'/data/adb/modules/magic_v2ray/bin/xhuskydg_helper' proxy_control status 2>&1"
        );
        assert_eq!(
            root_log_read_script("/m", 100),
            "'/m/bin/xhuskydg_helper' proxy_control log_read 100 2>&1"
        );
    }

    #[test]
    fn hotspot_bridge_plan_writes_config_and_paths() {
        let dir = tempfile::tempdir().unwrap();
        let files = dir.path().join("files");
        let cache = dir.path().join("cache");
        std::fs::create_dir_all(files.join("data")).unwrap();
        std::fs::write(
            files.join("data").join("config.nonroot.json"),
            r#"{"inbounds":[{"tag":"socks-test-in","listen":"127.9.8.7","port":45678}]}"#,
        )
        .unwrap();
        let e = AppEnv {
            files_dir: files.to_string_lossy().replace('\\', "/"),
            cache_dir: cache.to_string_lossy().replace('\\', "/"),
            ..env()
        };
        let v = plan_hotspot_bridge(&e).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["socksHost"], "127.9.8.7");
        assert_eq!(v["socksPort"], 45678);
        assert_eq!(v["xray"], path_string(&e.layout().bin("xray")));
        assert_eq!(v["helper"], path_string(&e.layout().bin("xhuskydg_helper")));
        let cfg_path = v["config"].as_str().unwrap();
        assert_eq!(
            cfg_path,
            path_string(
                &e.layout()
                    .hotspot_config_file(false, &PathBuf::from(e.override_dir()))
            )
        );
        let cfg = std::fs::read_to_string(cfg_path).unwrap();
        assert!(cfg.contains("\"address\":\"127.9.8.7\""));
        assert!(cfg.contains("\"port\":45678"));
        assert!(cfg.contains("\"mtu\":1500"));
        assert!(cfg.contains("\"inboundTag\":[\"tun-in\"]"));
        // The bridge's socks outbound uses the flat `server` settings object.
        let v: Value = serde_json::from_str(&cfg).unwrap();
        assert_eq!(
            v["outbounds"][0]["settings"],
            json!({"address": "127.9.8.7", "port": 45678})
        );
    }

    #[test]
    fn notification_json_uses_proxy_notifier_rules() {
        let v = notification_json("", "", "  Node\nA  ", false, false, false, "", "");
        assert_eq!(v["title"], "Proxy is active");
        assert_eq!(v["contentText"], "Node: Node A");
        let v = notification_json("", "", "", true, false, false, "", "");
        assert_eq!(v["title"], "Proxy paused");
        assert_eq!(
            v["contentText"],
            "VPN connected, proxy paused on this network"
        );
        let v = notification_json("S", "Caller", "N", false, true, true, "↑ 1 B/s", "Σ ↑ 1 B");
        assert_eq!(v["title"], "RUNNING - S");
        assert_eq!(v["contentText"], "↑ 1 B/s  ·  Requested by Caller");
        assert_eq!(v["stopLabel"], "Disconnect");
    }
}
