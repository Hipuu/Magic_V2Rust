//! # mv2r-android
//!
//! Rust rewrite of the Android app's Java logic (ADR-007). Units are ported
//! here module by module, starting with the platform-independent pieces that
//! can be verified on the host with `cargo test`:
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
//! Android-only pieces (JNI host, WebView bridge, VpnService controller,
//! `HttpBridge`/`RemotePackages` platform implementations) are added by later
//! units; this crate deliberately compiles on every host.

pub mod remote_api;
pub mod remote_auth;
pub mod remote_config;
pub mod remote_engine;
pub mod remote_http;
pub mod remote_json;
pub mod remote_net;
pub mod remote_settings;
