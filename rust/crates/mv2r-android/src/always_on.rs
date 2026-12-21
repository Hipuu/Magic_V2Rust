//! Port of `AlwaysOn.java`: Android's "Always-on VPN" state for the VpnService
//! engine. The switch belongs to the system (Settings > Network > VPN > gear
//! icon next to Magic V2Ray); the app only answers when the system starts
//! `MagicVpnService` by itself and shows the state as
//! `{"known","alwaysOn","lockdown"}`.
//!
//! A running service (API 29+) knows for sure via `isAlwaysOn()` /
//! `isLockdownEnabled()`; otherwise `Settings.Secure` (`always_on_vpn_app`,
//! `always_on_vpn_lockdown`) is read. Any exception leaves the fields as they
//! were: `known` stays false when nothing could be read. `lockdown` is only
//! true while `alwaysOn` is true.

use serde_json::{Map, Value};

/// Platform side of `AlwaysOn.java`.
pub trait AlwaysOnHost {
    /// `VpnController.svc != null`.
    fn has_service(&mut self) -> bool {
        false
    }
    /// `Build.VERSION.SDK_INT`.
    fn sdk(&mut self) -> i32 {
        0
    }
    /// `svc.isAlwaysOn()` followed by `svc.isLockdownEnabled()`; `None`
    /// models a RuntimeException from either call.
    fn service_always_on(&mut self) -> Option<(bool, bool)> {
        Some((false, false))
    }
    /// `Context.getPackageName()`.
    fn package_name(&mut self) -> String {
        String::new()
    }
    /// `Settings.Secure.getString(cr, "always_on_vpn_app")` (null when unset)
    /// and `Settings.Secure.getInt(cr, "always_on_vpn_lockdown", 0)`;
    /// `None` models a RuntimeException (not readable on this ROM).
    fn read_secure_settings(&mut self) -> Option<(Option<String>, i64)> {
        None
    }
    /// `Activity.startActivity(new Intent(Settings.ACTION_VPN_SETTINGS))`; `false` = threw.
    fn start_vpn_settings(&mut self) -> bool {
        false
    }
    /// Fallback: `Settings.ACTION_WIRELESS_SETTINGS`; `false` = threw.
    fn start_wireless_settings(&mut self) -> bool {
        false
    }
}

/// `AlwaysOn.state(c)`: `{"known":bool,"alwaysOn":bool,"lockdown":bool}`.
pub fn state(host: &mut dyn AlwaysOnHost) -> Value {
    let mut known = false;
    let mut on = false;
    let mut lock = false;
    if host.has_service() && host.sdk() >= 29 {
        if let Some((always_on, lockdown)) = host.service_always_on() {
            on = always_on;
            lock = always_on && lockdown;
            known = true;
        }
    }
    if !known {
        if let Some((pkg, lockdown)) = host.read_secure_settings() {
            on = pkg.as_deref() == Some(host.package_name().as_str());
            lock = on && lockdown == 1;
            known = true;
        }
    }
    let mut o = Map::new();
    o.insert("known".into(), Value::Bool(known));
    o.insert("alwaysOn".into(), Value::Bool(on));
    o.insert("lockdown".into(), Value::Bool(lock));
    Value::Object(o)
}

/// `AlwaysOn.openSettings`: VPN settings, falling back to wireless settings.
pub fn open_settings(host: &mut dyn AlwaysOnHost) {
    if !host.start_vpn_settings() {
        let _ = host.start_wireless_settings();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::org_json;

    #[derive(Default)]
    struct Fake {
        has_service: bool,
        sdk: i32,
        service: Option<Option<(bool, bool)>>,
        package: String,
        secure: Option<Option<(Option<String>, i64)>>,
        vpn_settings: Option<bool>,
        wireless_settings: Option<bool>,
        calls: Vec<&'static str>,
    }

    impl AlwaysOnHost for Fake {
        fn has_service(&mut self) -> bool {
            self.has_service
        }
        fn sdk(&mut self) -> i32 {
            self.sdk
        }
        fn service_always_on(&mut self) -> Option<(bool, bool)> {
            self.calls.push("service");
            self.service.unwrap_or(Some((false, false)))
        }
        fn package_name(&mut self) -> String {
            self.package.clone()
        }
        fn read_secure_settings(&mut self) -> Option<(Option<String>, i64)> {
            self.calls.push("secure");
            self.secure.clone().unwrap_or(None)
        }
        fn start_vpn_settings(&mut self) -> bool {
            self.calls.push("vpn_settings");
            self.vpn_settings.unwrap_or(false)
        }
        fn start_wireless_settings(&mut self) -> bool {
            self.calls.push("wireless_settings");
            self.wireless_settings.unwrap_or(false)
        }
    }

    fn json(v: Value) -> String {
        org_json::to_string(&v)
    }

    #[test]
    fn nothing_readable_is_unknown() {
        let mut host = Fake::default();
        assert_eq!(
            json(state(&mut host)),
            r#"{"known":false,"alwaysOn":false,"lockdown":false}"#
        );
        assert_eq!(host.calls, vec!["secure"]);
    }

    #[test]
    fn running_service_wins_on_api_29_plus() {
        let mut host = Fake {
            has_service: true,
            sdk: 29,
            package: "com.huskydg.magicv2ray".into(),
            secure: Some(Some((Some("com.other".into()), 1))),
            service: Some(Some((true, true))),
            ..Default::default()
        };
        assert_eq!(
            json(state(&mut host)),
            r#"{"known":true,"alwaysOn":true,"lockdown":true}"#
        );
        // Service answered: settings are not read.
        assert_eq!(host.calls, vec!["service"]);

        // alwaysOn false hides lockdown even if the service reports it.
        host.service = Some(Some((false, true)));
        assert_eq!(
            json(state(&mut host)),
            r#"{"known":true,"alwaysOn":false,"lockdown":false}"#
        );

        // On API < 29 the service methods do not exist: settings are read.
        host.sdk = 28;
        host.calls.clear();
        host.secure = Some(Some((Some("com.huskydg.magicv2ray".into()), 0)));
        assert_eq!(
            json(state(&mut host)),
            r#"{"known":true,"alwaysOn":true,"lockdown":false}"#
        );
        assert_eq!(host.calls, vec!["secure"]);
    }

    #[test]
    fn service_exception_falls_back_to_settings() {
        let mut host = Fake {
            has_service: true,
            sdk: 33,
            package: "com.huskydg.magicv2ray".into(),
            service: Some(None),
            secure: Some(Some((Some("com.huskydg.magicv2ray".into()), 1))),
            ..Default::default()
        };
        assert_eq!(
            json(state(&mut host)),
            r#"{"known":true,"alwaysOn":true,"lockdown":true}"#
        );
        assert_eq!(host.calls, vec!["service", "secure"]);

        // Service unavailable (null): straight to settings.
        host.has_service = false;
        host.calls.clear();
        assert_eq!(
            json(state(&mut host)),
            r#"{"known":true,"alwaysOn":true,"lockdown":true}"#
        );
        assert_eq!(host.calls, vec!["secure"]);
    }

    #[test]
    fn settings_rules() {
        let mut host = Fake {
            package: "com.huskydg.magicv2ray".into(),
            secure: Some(Some((None, 1))),
            ..Default::default()
        };
        // Unset always_on_vpn_app -> false; lockdown only true when alwaysOn.
        assert_eq!(
            json(state(&mut host)),
            r#"{"known":true,"alwaysOn":false,"lockdown":false}"#
        );
        host.secure = Some(Some((Some("com.other".into()), 1)));
        assert_eq!(
            json(state(&mut host)),
            r#"{"known":true,"alwaysOn":false,"lockdown":false}"#
        );
        host.secure = Some(Some((Some("com.huskydg.magicv2ray".into()), 2)));
        assert_eq!(
            json(state(&mut host)),
            r#"{"known":true,"alwaysOn":true,"lockdown":false}"#
        );
        host.secure = Some(Some((Some("com.huskydg.magicv2ray".into()), 1)));
        assert_eq!(
            json(state(&mut host)),
            r#"{"known":true,"alwaysOn":true,"lockdown":true}"#
        );
    }

    #[test]
    fn open_settings_prefers_vpn_settings_and_falls_back() {
        let mut host = Fake {
            vpn_settings: Some(true),
            wireless_settings: Some(true),
            ..Default::default()
        };
        open_settings(&mut host);
        assert_eq!(host.calls, vec!["vpn_settings"]);

        host.calls.clear();
        host.vpn_settings = Some(false);
        open_settings(&mut host);
        assert_eq!(host.calls, vec!["vpn_settings", "wireless_settings"]);

        // Both throwing is ignored (no panic, nothing else happens).
        host.calls.clear();
        host.wireless_settings = Some(false);
        open_settings(&mut host);
        assert_eq!(host.calls, vec!["vpn_settings", "wireless_settings"]);
    }
}
