//! Host-facing view of the Android JNI boundary (ADR-007).
//!
//! ADR-007 keeps only framework entry points (`Activity`, `Service`,
//! `VpnService`, `TileService`, `ContentProvider`, receivers) as generated,
//! logic-free Java shim code. Everything else crosses the boundary through
//! JNI functions exported by this crate for the Android target:
//!
//! * [`handlers`] holds the pure Rust functions behind representative JNI
//!   entry points; it compiles and is tested on every host.
//! * On Android, `crate::jni_bridge` (compiled only for
//!   `target_os = "android"`) exports the
//!   `Java_com_huskydg_magicv2ray_NativeBridge_*` symbols and forwards JNI
//!   values to [`handlers`].
//! * On other targets, [`platform`] is a minimal stub with the same entry
//!   points as plain Rust functions over `&str`/`i64`, so host tests exercise
//!   the same forwarding path without a JVM.
//!
//! The generated Java shim declares (logic-free; produced by the build tool
//! in the U16 work):
//!
//! ```java
//! package com.huskydg.magicv2ray;
//! final class NativeBridge {
//!     static { System.loadLibrary("mv2r_android"); }
//!     static native String nativeBridgeInfo();
//!     static native String nativeMaskLogText(String text);
//!     static native String nativeRedactConfig(String raw);
//!     static native String nativeUpdateNoCacheUrl(String address, long nowMs);
//!     static native String nativeUidLookupReply(String line, int sdk, boolean peerIsOwner, long ownerUid);
//! }
//! ```
//!
//! These five entry points are a skeleton proving the build and the calling
//! convention; the full bridge surface (KsuBridge `window.ksu`, MainActivity
//! lifecycle, VpnService callbacks) is added unit by unit.

/// Pure handlers behind the representative JNI entry points.
pub mod handlers {
    use crate::log_export;
    use crate::uid_lookup;
    use crate::update_check;
    use serde_json::json;

    /// Protocol version of the JNI handler set (bump on breaking changes).
    pub const BRIDGE_VERSION: i64 = 1;

    /// Modules already ported and reachable through this crate (informational
    /// for the shim / diagnostics).
    pub const PORTED_MODULES: [&str; 14] = [
        "remote_auth",
        "remote_config",
        "remote_json",
        "remote_net",
        "remote_engine",
        "remote_api",
        "remote_http",
        "remote_settings",
        "dns_refresh",
        "log_export",
        "update_check",
        "get_real_interface",
        "net_info",
        "latency_probe",
    ];

    /// `NativeBridge.nativeBridgeInfo`: `{"ok":true,"bridge":1,"library":"mv2r_android",...}`.
    pub fn bridge_info() -> String {
        let v = json!({
            "ok": true,
            "bridge": BRIDGE_VERSION,
            "library": "mv2r_android",
            "modules": PORTED_MODULES,
        });
        crate::org_json::to_string(&v)
    }

    /// `nativeMaskLogText`: UUID masking applied to exported log text
    /// (`LogExporter.mask`).
    pub fn mask_log_text(text: &str) -> String {
        log_export::mask(text)
    }

    /// `nativeRedactConfig`: `LogExporter.configJson` redaction/shortening.
    pub fn redact_config(raw: &str) -> String {
        log_export::mask_config_json(raw)
    }

    /// `nativeUpdateNoCacheUrl`: `UpdateChecker.noCacheUrl`.
    pub fn update_no_cache_url(address: &str, now_ms: i64) -> String {
        update_check::no_cache_url(address, now_ms)
    }

    /// `nativeUidLookupReply`: `UidLookupServer.replyLine` (peer check and
    /// protocol validation, no socket involved). `line == None` stands for a
    /// null Java string / EOF.
    pub fn uid_lookup_reply(
        line: Option<&str>,
        sdk_int: i32,
        peer_is_owner: bool,
        owner_uid: i64,
    ) -> String {
        uid_lookup::reply_line(line, sdk_int, peer_is_owner, owner_uid)
    }
}

/// Minimal non-Android stub of the JNI entry points: same names as the
/// `Java_com_huskydg_magicv2ray_NativeBridge_*` exported symbols, with plain
/// Rust signatures, forwarding to [`handlers`].
#[cfg(not(target_os = "android"))]
pub mod stub {
    /// Mirrors `Java_com_huskydg_magicv2ray_NativeBridge_nativeBridgeInfo`.
    pub fn native_bridge_info() -> String {
        super::handlers::bridge_info()
    }

    /// Mirrors `Java_com_huskydg_magicv2ray_NativeBridge_nativeMaskLogText`.
    pub fn native_mask_log_text(text: &str) -> String {
        super::handlers::mask_log_text(text)
    }

    /// Mirrors `Java_com_huskydg_magicv2ray_NativeBridge_nativeRedactConfig`.
    pub fn native_redact_config(raw: &str) -> String {
        super::handlers::redact_config(raw)
    }

    /// Mirrors `Java_com_huskydg_magicv2ray_NativeBridge_nativeUpdateNoCacheUrl`.
    pub fn native_update_no_cache_url(address: &str, now_ms: i64) -> String {
        super::handlers::update_no_cache_url(address, now_ms)
    }

    /// Mirrors `Java_com_huskydg_magicv2ray_NativeBridge_nativeUidLookupReply`.
    pub fn native_uid_lookup_reply(
        line: Option<&str>,
        sdk_int: i32,
        peer_is_owner: bool,
        owner_uid: i64,
    ) -> String {
        super::handlers::uid_lookup_reply(line, sdk_int, peer_is_owner, owner_uid)
    }
}

/// The bridge implementation for the current target: the JNI symbols on
/// Android, [`stub`] elsewhere.
#[cfg(target_os = "android")]
pub use crate::jni_bridge as platform;
#[cfg(not(target_os = "android"))]
pub use stub as platform;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handlers_and_host_stub_agree() {
        let info = handlers::bridge_info();
        assert_eq!(info, platform::native_bridge_info());
        assert_eq!(
            info,
            r#"{"ok":true,"bridge":1,"library":"mv2r_android","modules":["remote_auth","remote_config","remote_json","remote_net","remote_engine","remote_api","remote_http","remote_settings","dns_refresh","log_export","update_check","get_real_interface","net_info","latency_probe"]}"#
        );

        let uuid = "11111111-2222-3333-4444-555555555555";
        assert_eq!(
            platform::native_mask_log_text(&format!("id={uuid}")),
            "id=xxxxx"
        );
        let cfg = format!(r#"{{"outbounds":[{{"id":"{uuid}","password":"secret"}}]}}"#);
        let redacted = platform::native_redact_config(&cfg);
        assert!(!redacted.contains(uuid));
        assert!(!redacted.contains("secret"));
        assert!(redacted.contains("xxxxx"));

        assert_eq!(
            platform::native_update_no_cache_url("https://a/b.json#f", 123),
            "https://a/b.json?nocache=123#f"
        );

        assert_eq!(
            platform::native_uid_lookup_reply(
                Some("tcp 10.0.0.2 40000 1.1.1.1 443"),
                34,
                true,
                10123
            ),
            "10123"
        );
        assert_eq!(
            platform::native_uid_lookup_reply(
                Some("tcp 10.0.0.2 40000 1.1.1.1 443"),
                34,
                false,
                10123
            ),
            "err forbidden"
        );
        assert_eq!(
            platform::native_uid_lookup_reply(None, 34, true, 0),
            "err empty request"
        );
    }
}
