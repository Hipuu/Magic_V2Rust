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
//!
//! Android-only pieces (JNI host, WebView bridge, VpnService controller) are
//! added by later units; this crate deliberately compiles on every host.

pub mod remote_auth;
pub mod remote_config;
