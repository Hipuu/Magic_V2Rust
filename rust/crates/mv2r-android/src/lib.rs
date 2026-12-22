//! # mv2r-android
//!
//! Rust rewrite of the Android app's Java logic (ADR-007). Units are ported
//! here module by module, starting with the platform-independent pieces that
//! can be verified on the host with `cargo test`.
//!
//! ## Remote WebUI (U13)
//!
//! * [`remote_auth`] — `RemoteAuth.java`: sessions, CSRF tokens, login
//!   back-off and brute-force protection of the remote WebUI.
//! * [`remote_config`] — `RemoteConfig.java`: `webui_remote.json`, credential
//!   rules, PBKDF2-HMAC-SHA256 hashing and constant-time verification.
//! * [`remote_json`] — `MiniJson.java`: strict, dependency-free JSON reader /
//!   writer with insertion-ordered objects and Java-compatible escaping.
//! * [`remote_net`] — pure URL/host checks of `HttpBridge.java` (`blockLocal`
//!   loopback/link-local/unspecified/multicast blocking, SOCKS spec parsing).
//! * [`remote_engine`] — `RemoteEngine.java`, `RemoteRootEngine.java`,
//!   `RemoteProbes.java`: what the API may ask of the device (trait + root
//!   argument-vector engine + probe process manager with a reaper).
//! * [`remote_api`] — `RemoteApi.java`: all typed `/api/...` endpoints.
//! * [`remote_http`] — `RemoteWebServer.java`: plain HTTP/1.1 server, body and
//!   header limits, cookie/CSRF/origin guard, static serving with remote shim
//!   injection.
//! * [`remote_settings`] — pure logic of `RemoteWebSettings.java` (the
//!   "Expose WebUI" settings screen's validation and JSON views).
//!
//! ## Support logic (U15)
//!
//! * [`dns_refresh`] — `DnsRefresh.java`: dynamic `dns.hosts` replay, helper
//!   `dnsjson` handling, tcping host resolution, atomic config rewrite.
//! * [`log_export`] — `LogExporter.java`: export entry naming/order, UUID
//!   masking, `config.json` secret redaction, hosts shortening, script text.
//! * [`update_check`] — `UpdateChecker.java`: feed parsing, ABI URL choice,
//!   newer/notes rules, cached-result helpers, auto-check/notify/job gates.
//! * [`get_real_interface`] — `GetRealInterface.java`: network scoring.
//! * [`net_info`] — `NetInfo.java`: DNS/address filtering, iface skip rule,
//!   gateway addresses, signature.
//! * [`latency_probe`] — `LatencyProbe.java`: SOCKS5 keep-alive probe over
//!   `std::net::TcpStream` (host-tested against a mock SOCKS server).
//! * [`geo_assets`] — `GeoAssets.java`: `.dat` name checks and header check.
//! * [`external_app_log`] — `ExternalAppLog.java`: per-package log arrays.
//! * [`app_prefs`] — `AppPrefs.java`, `RunMode.java`, `Terms.java`.
//!
//! ## VPN / non-root (U11)
//!
//! * [`nonroot_env`] — `NonRootEnv.java`: layout, random loopback endpoint,
//!   settings/exclude parsing, LAN bypass, runtime and hotspot configs.
//! * [`uid_lookup`] — `UidLookupServer.java`: request/reply protocol framing.
//! * [`traffic_meter`] — `TrafficMeter.java`: sampling state machine and
//!   notification byte/rate formatting.
//!
//! ## External API (U12)
//!
//! * [`external_nodes`] — `ExternalNodes.java`: URI predicates, policy
//!   groups, chains, `nodeid://` expansion, anonymisation, grant rules.
//! * [`local_proxy`] — `LocalProxy.java`: loopback SOCKS endpoint parsing and
//!   proxy order for the app's own downloads.
//!
//! ## JNI host (U10 start)
//!
//! * [`android_jni`] — pure JNI handlers + non-Android stub; on Android the
//!   `Java_com_huskydg_magicv2ray_NativeBridge_*` symbols live in the
//!   `jni_bridge` module (compiled only for `target_os = "android"`).
//!
//! * [`org_json`], [`shell_quote`] — shared helpers (`org.json` accessor
//!   semantics, `RootShell.sq`).
//!
//! ## Java layer batch 2 (U10–U15)
//!
//! * [`external_session`] — `ExternalSession.java` + `ExternalAssets.java`
//!   pure parts: caller identity/trust/signing certificates, request
//!   validation, overrides sanitising and fingerprints, parking/TTL, session
//!   state/JSON and the connect/disconnect lifecycle.
//! * [`vpn_plan`] — `MagicVpnService.java` / `VpnController.java` pure parts:
//!   TUN plan, LAN bypass, IPv6 drop rule, xray log trim, "Apply proxy on"
//!   network switch, start-command table and the `proxy_control` state machine.
//! * [`http_bridge`], [`ksu_bridge`] — `HttpBridge.java` execution-planning
//!   glue over `remote_net`, and `KsuBridge.java` as a command dispatcher over
//!   the `BridgeHost` trait.
//! * [`module_installer`], [`always_on`], [`oom_guard`] — `ModuleInstaller.java`
//!   planning/scripts/update decision, `AlwaysOn.java`, `OomGuard.java`.
//! * [`adb_cert`], [`adb_ports`] — `AdbCert.java` self-signed DER/X.509
//!   builder (SHA256withRSA), `AdbPorts.java`/pairing/`AdbHelper.java` helpers.
//! * [`shizuku_hotspot`], [`apk_installer`], [`system_dns`],
//!   [`remote_packages`], [`users_main`] — hotspot/Shizuku protocol and
//!   HotspotService helpers, APK update verification/events, system DNS
//!   framing, remote app list and users JSON.
//!
//! Android-only pieces (WebView bridge, VpnService controller,
//! `HttpBridge`/`RemotePackages` platform implementations, hotspot/Shizuku)
//! are added by later units; this crate deliberately compiles on every host.

pub mod adb_cert;
pub mod adb_ports;
pub mod always_on;
pub mod android_host;
pub mod android_jni;
pub mod apk_installer;
pub mod app_prefs;
pub mod dns_refresh;
pub mod external_app_log;
pub mod external_assets;
pub mod external_nodes;
pub mod external_session;
pub mod geo_assets;
pub mod get_real_interface;
pub mod http_bridge;
pub mod http_client;
pub mod ksu_bridge;
pub mod latency_probe;
pub mod local_proxy;
pub mod log_export;
pub mod log_export_host;
pub mod module_installer;
pub mod net_info;
pub mod nonroot_env;
pub mod oom_guard;
pub mod org_json;
pub mod proxy_notifier;
pub mod remote_api;
pub mod remote_auth;
pub mod remote_config;
pub mod remote_engine;
pub mod remote_http;
pub mod remote_json;
pub mod remote_net;
pub mod remote_packages;
pub mod remote_runtime;
pub mod remote_settings;
pub mod shell_quote;
pub mod shizuku_hotspot;
pub mod sub_updater;
pub mod system_dns;
pub mod traffic_meter;
pub mod uid_lookup;
pub mod update_check;
pub mod update_runtime;
pub mod users_main;
pub mod vpn_plan;
pub mod vpn_runtime;

#[cfg(target_os = "android")]
pub mod jni_bridge;
