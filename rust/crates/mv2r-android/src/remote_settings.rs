//! Pure logic of `RemoteWebSettings.java`: the "Expose WebUI" settings
//! screen's backend (`ksu.remoteWebGet / remoteWebApply`).
//!
//! The Java class reads/writes through a root shell in root mode and starts
//! or stops `RemoteWebService` in non-root mode; those platform pieces stay
//! with the Android layer. The validation rules, defaults and JSON shapes are
//! ported here:
//!
//! * the WebUI cannot be switched on without a user name and a password;
//! * a new user name always comes with a new password;
//! * non-root listens on ports >= 1024 only.

use crate::remote_config::{RemoteConfig, DEFAULT_PORT};
use crate::remote_json::{self, number_to_long};
use serde_json::{json, Map, Value};

pub const DEFAULT_PORT_VALUE: i64 = DEFAULT_PORT as i64;

fn err_json(msg: &str) -> String {
    remote_json::write(&json!({"ok": false, "error": msg}))
}

fn ok_json() -> String {
    remote_json::write(&json!({"ok": true}))
}

/// JSON for the settings screen: the stored values (never the hash) and what
/// the server is doing.
pub fn get_json(cfg: &RemoteConfig, mode: &str, listening: bool, log: &str) -> String {
    let mut o: Map<String, Value> = cfg.public_view();
    o.insert("mode".into(), Value::String(mode.to_string()));
    o.insert("defaultPort".into(), Value::from(DEFAULT_PORT_VALUE));
    o.insert("listening".into(), Value::Bool(listening));
    o.insert("log".into(), Value::String(log.to_string()));
    remote_json::write(&Value::Object(o))
}

/// Applies `{"enabled","bind","port","user","password"}` to `cfg`:
/// `"password"` may be left out to keep the stored one. Returns the error
/// text (`{"ok":false,"error":..}` payload) or `Ok(())` with `cfg` updated.
pub fn apply_to_config(cfg: &mut RemoteConfig, text: &str, root: bool) -> Result<(), String> {
    let m = remote_json::parse_object(text).map_err(|_| "bad request".to_string())?;
    let enabled = matches!(m.get("enabled"), Some(Value::Bool(true)));
    let user = match m.get("user") {
        Some(Value::String(s)) => s.trim().to_string(),
        _ => cfg.user.clone(),
    };
    let pass = match m.get("password") {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    };
    let bind = match m.get("bind") {
        Some(Value::String(s)) => s.trim().to_string(),
        _ => cfg.bind.clone(),
    };
    let port = match m.get("port") {
        Some(Value::Number(n)) => number_to_long(n) as i32,
        _ => cfg.port,
    };

    if !RemoteConfig::valid_bind(&bind) {
        return Err(
            "listen address: IPv4 / IPv6 addresses separated by commas, e.g. 0.0.0.0,::"
                .to_string(),
        );
    }
    if !(1..=65535).contains(&port) {
        return Err("port: 1-65535".to_string());
    }
    if !root && port < 1024 {
        return Err("port: below 1024 needs root mode, use 1024-65535".to_string());
    }
    if let Some(e) = RemoteConfig::check_user(Some(&user)) {
        return Err(e);
    }
    if !cfg.has_credentials() && pass.is_empty() {
        return Err("a user name and a password are required".to_string());
    }
    if !pass.is_empty() || user != cfg.user {
        if let Some(e) = cfg.set_credentials(&user, &pass) {
            return Err(e);
        }
    }
    if enabled && !cfg.has_credentials() {
        return Err("a user name and a password are required".to_string());
    }
    cfg.enabled = enabled;
    cfg.bind = bind;
    cfg.port = port;
    Ok(())
}

/// Full Java `RemoteWebSettings.apply` result shape: parses, validates,
/// stores through `store` and returns `{"ok":true}` or
/// `{"ok":false,"error":".."}` as a compact JSON string.
pub fn apply_json<S>(cfg: &mut RemoteConfig, text: &str, root: bool, store: S) -> String
where
    S: FnOnce(&RemoteConfig) -> Result<(), String>,
{
    match apply_to_config(cfg, text, root) {
        Err(e) => err_json(&e),
        Ok(()) => match store(cfg) {
            Ok(()) => ok_json(),
            Err(e) => err_json(&e),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds_config() -> RemoteConfig {
        // use a 10k-iteration hash so tests stay fast
        let mut c = RemoteConfig::default();
        let salt = [7u8; 16];
        let hash = crate::remote_config::pbkdf2_sha256("password123", &salt, 10_000);
        use base64::Engine as _;
        c.user = "admin".into();
        c.salt = base64::engine::general_purpose::STANDARD.encode(salt);
        c.hash = base64::engine::general_purpose::STANDARD.encode(hash);
        c.iter = 10_000;
        c
    }

    #[test]
    fn get_json_shape_never_includes_hash() {
        let mut c = creds_config();
        c.enabled = true;
        c.bind = "127.0.0.1,::1".into();
        c.port = 9090;
        let j = get_json(&c, "root", true, "line1\nline2");
        assert_eq!(
            j,
            "{\"enabled\":true,\"bind\":\"127.0.0.1,::1\",\"port\":9090,\"user\":\"admin\",\"hasPassword\":true,\"mode\":\"root\",\"defaultPort\":8080,\"listening\":true,\"log\":\"line1\\nline2\"}"
        );
        assert!(!j.contains(&c.hash) && !j.contains(&c.salt));
        let empty = get_json(&RemoteConfig::default(), "nonroot", false, "");
        assert!(empty.starts_with("{\"enabled\":false,\"bind\":\"0.0.0.0,::\",\"port\":8080,\"user\":\"\",\"hasPassword\":false,\"mode\":\"nonroot\""));
    }

    #[test]
    fn apply_validates_in_java_order() {
        let mut c = RemoteConfig::default();
        // bad JSON -> "bad request"
        let out = apply_json(&mut c, "{nope", false, |_| Ok(()));
        assert_eq!(out, r#"{"ok":false,"error":"bad request"}"#);
        // bind first
        let out = apply_json(
            &mut c,
            r#"{"enabled":true,"bind":"localhost","port":8080,"user":"admin","password":"password123"}"#,
            false,
            |_| Ok(()),
        );
        assert!(out.contains(
            "listen address: IPv4 / IPv6 addresses separated by commas, e.g. 0.0.0.0,::"
        ));
        // then port range
        let out = apply_json(
            &mut c,
            r#"{"enabled":true,"bind":"127.0.0.1","port":70000,"user":"admin","password":"password123"}"#,
            false,
            |_| Ok(()),
        );
        assert!(out.contains("port: 1-65535"));
        // non-root < 1024
        let out = apply_json(
            &mut c,
            r#"{"enabled":true,"bind":"127.0.0.1","port":80,"user":"admin","password":"password123"}"#,
            false,
            |_| Ok(()),
        );
        assert!(out.contains("port: below 1024 needs root mode, use 1024-65535"));
        // root allows privileged ports
        let mut c2 = RemoteConfig::default();
        let out = apply_json(
            &mut c2,
            r#"{"enabled":true,"bind":"127.0.0.1","port":80,"user":"admin","password":"password123"}"#,
            true,
            |_| Ok(()),
        );
        assert_eq!(out, r#"{"ok":true}"#);
        assert_eq!(c2.port, 80);
        // user name check
        let out = apply_json(
            &mut c,
            r#"{"enabled":true,"bind":"127.0.0.1","port":8080,"user":"a;b","password":"password123"}"#,
            false,
            |_| Ok(()),
        );
        assert!(out.contains("user: 3-32 characters of A-Z a-z 0-9 . _ -"));
        // no credentials and empty password
        let out = apply_json(
            &mut c,
            r#"{"enabled":true,"bind":"127.0.0.1","port":8080,"user":"admin"}"#,
            false,
            |_| Ok(()),
        );
        assert!(out.contains("a user name and a password are required"));
        // weak password
        let out = apply_json(
            &mut c,
            r#"{"enabled":true,"bind":"127.0.0.1","port":8080,"user":"admin","password":"short"}"#,
            false,
            |_| Ok(()),
        );
        assert!(out.contains("password: at least 8 characters"));
        // changed user name with empty password forces a new password
        let mut c3 = creds_config();
        let out = apply_json(
            &mut c3,
            r#"{"enabled":true,"bind":"127.0.0.1","port":8080,"user":"other"}"#,
            false,
            |_| Ok(()),
        );
        assert!(out.contains("password: at least 8 characters"));
        // missing enabled means disabled; store failure is reported
        let mut c4 = creds_config();
        let out = apply_json(
            &mut c4,
            r#"{"bind":" 127.0.0.1 ","port":8081,"user":"admin"}"#,
            false,
            |_| Err("cannot save: disk full".into()),
        );
        assert_eq!(out, r#"{"ok":false,"error":"cannot save: disk full"}"#);
        assert!(!c4.enabled && c4.bind == "127.0.0.1" && c4.port == 8081);
        // keeping the stored password works when the user name is unchanged
        let mut c5 = creds_config();
        let seen = std::cell::Cell::new(false);
        let out = apply_json(
            &mut c5,
            r#"{"enabled":true,"bind":"0.0.0.0","port":9090,"user":"admin"}"#,
            false,
            |c| {
                seen.set(c.enabled && c.verify(Some("admin"), Some("password123")));
                Ok(())
            },
        );
        assert_eq!(out, r#"{"ok":true}"#);
        assert!(seen.get());
        assert!(c5.is_usable());
        assert_eq!(c5.iter, 10_000);
    }
}
