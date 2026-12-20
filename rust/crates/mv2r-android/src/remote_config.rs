//! Port of `RemoteConfig.java`: settings of the remote WebUI ("Expose WebUI"),
//! kept in `<datadir>/webui_remote.json`:
//! `{"enabled":true,"bind":"0.0.0.0,::","port":8080,"user":"admin","salt":"..","hash":"..","iter":150000}`.
//! Only a PBKDF2-HMAC-SHA256 hash of the password is stored. A configuration
//! without a valid user name and password hash is never usable (the server
//! refuses to start, so the WebUI cannot be exposed without credentials).

use crate::remote_auth::const_eq;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use regex::Regex;
use serde_json::{Map, Value};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::OnceLock;

pub const FILE_NAME: &str = "webui_remote.json";
pub const ITER: i32 = 150_000;
pub const MIN_PASSWORD: usize = 8;
pub const MAX_PASSWORD: usize = 128;
pub const DEFAULT_PORT: i32 = 8080;
pub const DEFAULT_BIND: &str = "0.0.0.0,::";
const MAX_LOAD_BYTES: u64 = 16 * 1024;

fn user_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._-]{3,32}$").unwrap())
}

fn bind4_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$").unwrap())
}

fn bind6_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9A-Fa-f:]{2,39}$").unwrap())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteConfig {
    pub enabled: bool,
    pub bind: String,
    pub port: i32,
    pub user: String,
    pub salt: String,
    pub hash: String,
    pub iter: i32,
}

impl Default for RemoteConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: DEFAULT_BIND.to_string(),
            port: DEFAULT_PORT,
            user: String::new(),
            salt: String::new(),
            hash: String::new(),
            iter: ITER,
        }
    }
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// `PBKDF2WithHmacSHA256(password, salt, iter, 256 bit)`.
pub fn pbkdf2_sha256(password: &str, salt: &[u8], iter: i32) -> [u8; 32] {
    let mut out = [0u8; 32];
    let rounds = iter.max(0) as u32;
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), salt, rounds, &mut out);
    out
}

impl RemoteConfig {
    pub fn has_credentials(&self) -> bool {
        user_re().is_match(&self.user)
            && !self.salt.is_empty()
            && !self.hash.is_empty()
            && self.iter >= 10_000
    }

    /// What the server needs to start: switched on, a valid address and port,
    /// credentials set.
    pub fn is_usable(&self) -> bool {
        self.enabled
            && self.has_credentials()
            && Self::valid_bind(&self.bind)
            && (1..=65535).contains(&self.port)
    }

    /// Comma-separated listen addresses: IPv4 and/or IPv6 literals, at most 4.
    pub fn valid_bind(b: &str) -> bool {
        let l = Self::bind_list(Some(b));
        !l.is_empty() && l.len() <= 4 && l.iter().all(|a| Self::valid_address(a))
    }

    /// The trimmed, non-empty entries of `b` (null -> empty list).
    pub fn bind_list(b: Option<&str>) -> Vec<String> {
        let Some(b) = b else {
            return Vec::new();
        };
        b.split(',')
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect()
    }

    pub fn valid_address(a: &str) -> bool {
        if bind4_re().is_match(a) {
            return a
                .split('.')
                .all(|o| o.parse::<u32>().map(|n| n <= 255).unwrap_or(false));
        }
        Self::is_ipv6_literal(a)
    }

    pub fn is_ipv6_literal(a: &str) -> bool {
        if !a.contains(':') || !bind6_re().is_match(a) {
            return false;
        }
        // Only hex digits and colons reach here, so this never resolves names.
        a.parse::<std::net::Ipv6Addr>().is_ok()
    }

    pub fn check_user(u: Option<&str>) -> Option<String> {
        match u {
            Some(u) if user_re().is_match(u) => None,
            _ => Some("user: 3-32 characters of A-Z a-z 0-9 . _ -".to_string()),
        }
    }

    pub fn check_password(p: Option<&str>) -> Option<String> {
        let Some(p) = p else {
            return Some(format!("password: at least {} characters", MIN_PASSWORD));
        };
        let len = utf16_len(p);
        if len < MIN_PASSWORD {
            return Some(format!("password: at least {} characters", MIN_PASSWORD));
        }
        if len > MAX_PASSWORD {
            return Some(format!("password: at most {} characters", MAX_PASSWORD));
        }
        None
    }

    /// Replaces the credentials (new random salt). Returns an error text or None.
    pub fn set_credentials(&mut self, u: &str, password: &str) -> Option<String> {
        if let Some(e) = Self::check_user(Some(u)) {
            return Some(e);
        }
        if let Some(e) = Self::check_password(Some(password)) {
            return Some(e);
        }
        let mut salt_b = [0u8; 16];
        if getrandom::fill(&mut salt_b).is_err() {
            return Some("cannot hash the password: no random source".to_string());
        }
        let h = pbkdf2_sha256(password, &salt_b, ITER);
        self.user = u.to_string();
        self.salt = B64.encode(salt_b);
        self.hash = B64.encode(h);
        self.iter = ITER;
        None
    }

    /// Constant-time check; does the same work for an unknown user name, so
    /// timing does not tell them apart.
    pub fn verify(&self, u: Option<&str>, password: Option<&str>) -> bool {
        let Some(password) = password else {
            return false;
        };
        if !self.has_credentials() || utf16_len(password) > MAX_PASSWORD {
            return false;
        }
        let Ok(want) = B64.decode(&self.hash) else {
            return false;
        };
        let Ok(salt) = B64.decode(&self.salt) else {
            return false;
        };
        let got = pbkdf2_sha256(password, &salt, self.iter);
        let pass_ok = const_eq(Some(&want), Some(&got));
        // Java: MessageDigest.isEqual(user.getBytes(UTF_8), (u == null ? "" : u).getBytes(UTF_8))
        let user_ok = const_eq(Some(self.user.as_bytes()), Some(u.unwrap_or("").as_bytes()));
        pass_ok & user_ok
    }

    // ------------------------------------------------------------ persistence

    /// Reads `<datadir>/webui_remote.json`; a missing, oversized or unreadable
    /// file yields a switched-off default config (never an error).
    pub fn load(f: &Path) -> RemoteConfig {
        match fs::metadata(f) {
            Ok(m) if m.is_file() && m.len() <= MAX_LOAD_BYTES => {}
            _ => return RemoteConfig::default(),
        }
        match fs::read(f) {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(text) => Self::from_json(&text),
                Err(_) => RemoteConfig::default(),
            },
            Err(_) => RemoteConfig::default(),
        }
    }

    /// Never throws; anything unreadable gives a switched-off configuration.
    pub fn from_json(text: &str) -> RemoteConfig {
        let Ok(Value::Object(m)) = serde_json::from_str::<Value>(text) else {
            return RemoteConfig::default();
        };
        let mut c = RemoteConfig {
            enabled: matches!(m.get("enabled"), Some(Value::Bool(true))),
            ..RemoteConfig::default()
        };
        if let Some(Value::String(b)) = m.get("bind") {
            if Self::valid_bind(b) {
                c.bind = b.clone();
            }
        }
        if let Some(Value::Number(n)) = m.get("port") {
            c.port = java_int_value(n.as_f64().unwrap_or(0.0));
        }
        if let Some(Value::String(u)) = m.get("user") {
            c.user = u.clone();
        }
        if let Some(Value::String(s)) = m.get("salt") {
            c.salt = s.clone();
        }
        if let Some(Value::String(h)) = m.get("hash") {
            c.hash = h.clone();
        }
        if let Some(Value::Number(n)) = m.get("iter") {
            c.iter = java_int_value(n.as_f64().unwrap_or(0.0));
        }
        c
    }

    pub fn to_json(&self) -> String {
        let mut m = Map::new();
        m.insert("enabled".into(), Value::Bool(self.enabled));
        m.insert("bind".into(), Value::String(self.bind.clone()));
        m.insert("port".into(), Value::from(self.port as i64));
        m.insert("user".into(), Value::String(self.user.clone()));
        m.insert("salt".into(), Value::String(self.salt.clone()));
        m.insert("hash".into(), Value::String(self.hash.clone()));
        m.insert("iter".into(), Value::from(self.iter as i64));
        Value::Object(m).to_string()
    }

    /// Public view for the settings screen: everything except salt and hash.
    pub fn public_view(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("enabled".into(), Value::Bool(self.enabled));
        m.insert("bind".into(), Value::String(self.bind.clone()));
        m.insert("port".into(), Value::from(self.port as i64));
        m.insert("user".into(), Value::String(self.user.clone()));
        m.insert("hasPassword".into(), Value::Bool(self.has_credentials()));
        m
    }

    /// Atomic (temp file + rename) and owner-only (0600 on Unix). The Java
    /// code uses `File.setReadable/setWritable` + ATOMIC_MOVE; on Windows the
    /// rename-over-existing is retried after removing the target, mirroring
    /// what ATOMIC_MOVE does for an existing file there.
    pub fn save(&self, f: &Path) -> std::io::Result<()> {
        let tmp = f.with_file_name(format!(
            "{}.tmp",
            f.file_name().and_then(|n| n.to_str()).unwrap_or(FILE_NAME)
        ));
        {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp)?;
            file.write_all(self.to_json().as_bytes())?;
            file.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        if fs::rename(&tmp, f).is_err() {
            // Windows cannot rename over an existing file.
            let _ = fs::remove_file(f);
            fs::rename(&tmp, f)?;
        }
        Ok(())
    }
}

/// Java `Number.intValue()` on a double: NaN -> 0, otherwise truncate toward
/// zero with Java's low-32-bit wrapping for out-of-range values.
fn java_int_value(d: f64) -> i32 {
    if d.is_nan() {
        return 0;
    }
    if d >= i32::MIN as f64 && d <= i32::MAX as f64 {
        return d.trunc() as i32;
    }
    if d.is_infinite() {
        return if d > 0.0 { i32::MAX } else { i32::MIN };
    }
    // Java (int)double saturates at Integer.MIN/MAX_VALUE.
    if d > i32::MAX as f64 {
        i32::MAX
    } else {
        i32::MIN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_validation() {
        let c = RemoteConfig::default();
        assert!(!c.enabled);
        assert_eq!(c.bind, "0.0.0.0,::");
        assert_eq!(c.port, 8080);
        assert_eq!(c.iter, 150_000);
        assert!(!c.has_credentials());
        assert!(!c.is_usable());

        assert!(RemoteConfig::valid_bind("0.0.0.0,::"));
        assert!(RemoteConfig::valid_bind(" 127.0.0.1 , ::1 , fe80::1 "));
        assert!(RemoteConfig::valid_bind("255.255.255.255"));
        assert!(!RemoteConfig::valid_bind(""));
        assert!(!RemoteConfig::valid_bind(" , "));
        assert!(!RemoteConfig::valid_bind("256.0.0.1"));
        assert!(!RemoteConfig::valid_bind("1.2.3"));
        assert!(!RemoteConfig::valid_bind("localhost"));
        assert!(!RemoteConfig::valid_bind(
            "1.2.3.4,5.6.7.8,9.9.9.9,1.1.1.1,2.2.2.2"
        ));
        assert!(!RemoteConfig::valid_bind("fe80::1%eth0"));
        assert!(RemoteConfig::is_ipv6_literal("::"));
        assert!(RemoteConfig::is_ipv6_literal("2001:db8::1"));
        assert!(!RemoteConfig::is_ipv6_literal(":::")); // regex ok, parse fails
        assert!(!RemoteConfig::is_ipv6_literal("1.2.3.4"));
        assert_eq!(RemoteConfig::bind_list(None), Vec::<String>::new());
        assert_eq!(
            RemoteConfig::bind_list(Some(" a ,, b , ")),
            vec!["a".to_string(), "b".to_string()]
        );
    }

    #[test]
    fn user_and_password_rules() {
        assert_eq!(RemoteConfig::check_user(Some("admin")), None);
        assert_eq!(RemoteConfig::check_user(Some("a.b_c-1")), None);
        assert!(RemoteConfig::check_user(Some("ab")).is_some());
        assert!(RemoteConfig::check_user(Some("has space")).is_some());
        assert!(RemoteConfig::check_user(None).is_some());
        assert_eq!(
            RemoteConfig::check_user(Some("ab")).unwrap(),
            "user: 3-32 characters of A-Z a-z 0-9 . _ -"
        );
        assert_eq!(RemoteConfig::check_password(Some("12345678")), None);
        assert_eq!(
            RemoteConfig::check_password(Some("1234567")).unwrap(),
            "password: at least 8 characters"
        );
        assert_eq!(
            RemoteConfig::check_password(Some(&"x".repeat(129))).unwrap(),
            "password: at most 128 characters"
        );
        assert_eq!(RemoteConfig::check_password(Some(&"x".repeat(128))), None);
        assert!(RemoteConfig::check_password(None).is_some());
    }

    #[test]
    fn credentials_hash_with_pbkdf2_and_verify_constant_time_semantics() {
        let mut c = RemoteConfig::default();
        assert!(c.set_credentials("ab", "password1").is_some());
        assert_eq!(
            c.set_credentials("admin", "short").unwrap(),
            "password: at least 8 characters"
        );
        assert_eq!(c.set_credentials("admin", "correct horse"), None);
        assert!(c.has_credentials());
        assert!(!c.is_usable()); // still disabled
        assert!(!c.salt.is_empty() && !c.hash.is_empty());
        assert_eq!(c.iter, ITER);
        let salt = B64.decode(&c.salt).unwrap();
        assert_eq!(salt.len(), 16);
        assert_eq!(
            c.hash,
            B64.encode(pbkdf2_sha256("correct horse", &salt, ITER))
        );

        assert!(c.verify(Some("admin"), Some("correct horse")));
        assert!(!c.verify(Some("admin"), Some("wrong horse!")));
        assert!(!c.verify(Some("Admin"), Some("correct horse")));
        assert!(!c.verify(None, Some("correct horse")));
        assert!(!c.verify(Some("admin"), None));
        assert!(!c.verify(Some("admin"), Some(&"x".repeat(129))));

        c.enabled = true;
        assert!(c.is_usable());
        c.bind = "bad host".into();
        assert!(!c.is_usable());
        c.bind = "127.0.0.1".into();
        assert!(c.is_usable());
        c.port = 0;
        assert!(!c.is_usable());
        c.port = 65535;
        assert!(c.is_usable());
        c.iter = 9_999;
        assert!(!c.has_credentials());
        c.iter = 10_000;
        assert!(c.has_credentials());
    }

    #[test]
    fn known_pbkdf2_test_vector() {
        // RFC 7914 / common PBKDF2-HMAC-SHA256 vector: P="password", S="salt", c=1, dkLen=32
        let out = pbkdf2_sha256("password", b"salt", 1);
        let hex: String = out.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(
            hex,
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        let out2 = pbkdf2_sha256("password", b"salt", 2);
        let hex2: String = out2.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(
            hex2,
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    #[test]
    fn json_round_trip_and_tolerance() {
        let mut c = RemoteConfig::default();
        assert_eq!(c.set_credentials("admin", "password123"), None);
        c.enabled = true;
        c.port = 9090;
        c.bind = "127.0.0.1,::1".into();
        let json = c.to_json();
        assert_eq!(
            json,
            format!(
                "{{\"enabled\":true,\"bind\":\"127.0.0.1,::1\",\"port\":9090,\"user\":\"admin\",\"salt\":\"{}\",\"hash\":\"{}\",\"iter\":150000}}",
                c.salt, c.hash
            )
        );
        let back = RemoteConfig::from_json(&json);
        assert_eq!(back, c);
        assert!(back.is_usable());
        let pv = c.public_view();
        assert_eq!(pv.get("enabled"), Some(&Value::Bool(true)));
        assert_eq!(pv.get("hasPassword"), Some(&Value::Bool(true)));
        assert!(!pv.contains_key("salt") && !pv.contains_key("hash"));
        assert_eq!(
            pv.keys().cloned().collect::<Vec<_>>(),
            vec!["enabled", "bind", "port", "user", "hasPassword"]
        );

        // garbage -> switched-off defaults
        assert_eq!(RemoteConfig::from_json("{bad"), RemoteConfig::default());
        assert_eq!(RemoteConfig::from_json("[]"), RemoteConfig::default());
        // invalid bind falls back to default, invalid types ignored, floats truncate
        let tolerant = RemoteConfig::from_json(
            r#"{"enabled":"yes","bind":"nope","port":8080.9,"user":7,"iter":150000.0,"salt":"s","hash":"h"}"#,
        );
        assert!(!tolerant.enabled);
        assert_eq!(tolerant.bind, DEFAULT_BIND);
        assert_eq!(tolerant.port, 8080);
        assert_eq!(tolerant.user, "");
        assert_eq!(tolerant.salt, "s");
        assert_eq!(tolerant.iter, 150_000);
    }

    #[test]
    fn save_and_load_file_round_trip() {
        let dir = std::env::temp_dir().join(format!("mv2r-android-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("webui_remote.json");
        let _ = fs::remove_file(&path);
        let mut c = RemoteConfig::default();
        assert_eq!(c.set_credentials("admin", "password123"), None);
        c.enabled = true;
        c.save(&path).unwrap();
        let loaded = RemoteConfig::load(&path);
        assert_eq!(loaded, c);
        assert!(path.is_file());
        // temp file cleaned up by rename
        assert!(!path.with_file_name("webui_remote.json.tmp").exists());
        // missing file -> default
        let _ = fs::remove_file(&path);
        assert_eq!(RemoteConfig::load(&path), RemoteConfig::default());
        let _ = fs::remove_dir_all(&dir);
    }
}
