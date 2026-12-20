//! `settings.base64` reader, ported from `native/jni/service/settings.c`.
//!
//! The daemon does not JSON-parse the settings object: it decodes the
//! base64 blob and performs the same flat-scalar search the old shell script
//! did with `base64|tr|sed` (`find_key`).  The quirks (garbage skipped by the
//! decoder, `=` stops decoding, keys looked up as `"key"` in the decoded
//! text, strict vs loose separator check) are observable and kept.

use std::fs::File;
use std::io::Read;

use crate::paths::MvPaths;
use crate::service::util;

/// Maximum accepted `settings.base64` size (`4 << 20`).
pub const SETTINGS_MAX_BYTES: u64 = 4 << 20;

fn is_sep(c: u8) -> bool {
    matches!(c, b',' | b'{' | b'}' | b'\n')
}

/// Decoded settings text; behaves like a NUL-terminated C string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsText {
    bytes: Vec<u8>,
}

impl SettingsText {
    /// Decodes raw `settings.base64` bytes with the forgiving `u_b64_decode`
    /// and truncates at the first NUL byte, like the C string.
    pub fn decode(raw: &[u8]) -> Self {
        let decoded = util::b64_decode(raw);
        let end = decoded
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(decoded.len());
        Self {
            bytes: decoded[..end].to_vec(),
        }
    }

    /// Builds a `SettingsText` from already decoded text (tests).
    pub fn from_text(text: &str) -> Self {
        Self {
            bytes: text.as_bytes().to_vec(),
        }
    }

    /// Decoded bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the byte index just after the `:` following `"key"`.
    ///
    /// `strict = true` requires the key to start a segment (the `sed` anchor:
    /// optional spaces/tabs/CR then one of `,{}` or start of text).
    pub fn find_key(&self, key: &str, strict: bool) -> Option<usize> {
        let s = &self.bytes;
        let mut needle = Vec::with_capacity(key.len() + 2);
        needle.push(b'"');
        needle.extend_from_slice(key.as_bytes());
        needle.push(b'"');
        let nlen = needle.len();
        if nlen == 0 || nlen > s.len() {
            return None;
        }
        let mut p = 0usize;
        while p + nlen <= s.len() {
            if &s[p..p + nlen] != needle.as_slice() {
                p += 1;
                continue;
            }
            if strict {
                let mut b = p;
                while b > 0 && matches!(s[b - 1], b' ' | b'\t' | b'\r') {
                    b -= 1;
                }
                if b > 0 && !is_sep(s[b - 1]) {
                    p += 1;
                    continue;
                }
            }
            let mut q = p + nlen;
            while q < s.len() && matches!(s[q], b' ' | b'\t') {
                q += 1;
            }
            if q < s.len() && s[q] == b':' {
                return Some(q + 1);
            }
            p += 1;
        }
        None
    }

    /// `settings_present`: loose key lookup.
    pub fn present(&self, key: &str) -> bool {
        self.find_key(key, false).is_some()
    }

    /// `settings_query`: strict key lookup, returns the raw scalar bytes
    /// (truncated to `cap - 1` bytes, like `snprintf`/`memcpy` in C).
    pub fn query(&self, key: &str, cap: usize) -> Option<Vec<u8>> {
        let s = &self.bytes;
        let mut v = self.find_key(key, true)?;
        while v < s.len() && matches!(s[v], b' ' | b'\t') {
            v += 1;
        }
        if v < s.len() && s[v] == b'"' {
            v += 1;
        }
        let start = v;
        let mut n = 0usize;
        while v + n < s.len() {
            let c = s[v + n];
            if c == b'"' || is_sep(c) {
                break;
            }
            n += 1;
        }
        while n > 0 && matches!(s[v + n - 1], b' ' | b'\t' | b'\r') {
            n -= 1;
        }
        if cap == 0 {
            return Some(Vec::new());
        }
        let n = n.min(cap - 1);
        Some(s[start..start + n].to_vec())
    }

    /// `settings_query` as UTF-8 (lossy for non-UTF-8 bytes).
    pub fn query_string(&self, key: &str, cap: usize) -> Option<String> {
        self.query(key, cap)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    /// `settings_is_true`: value equals exactly `"true"`.
    pub fn is_true(&self, key: &str) -> bool {
        self.query(key, 32).map(|v| v == b"true").unwrap_or(false)
    }
}

/// Loads and decodes `settings.base64`, honoring an override session's file
/// (`OVERRIDE_DIR/settings.base64`) first, like `load()` in `settings.c`.
pub fn load_settings(paths: &MvPaths) -> Option<SettingsText> {
    let normal = paths.settings_file();
    let path = util::ov_path(paths, "settings.base64", &normal);
    let mut file = File::open(&path).ok()?;
    let meta = file.metadata().ok()?;
    if meta.len() == 0 || meta.len() > SETTINGS_MAX_BYTES {
        return None;
    }
    let mut raw = Vec::with_capacity(meta.len() as usize);
    if file.read_to_end(&mut raw).is_err() {
        return None;
    }
    Some(SettingsText::decode(&raw))
}

/// `settings_present` against the settings files of `paths`.
pub fn settings_present(paths: &MvPaths, key: &str) -> bool {
    load_settings(paths)
        .map(|s| s.present(key))
        .unwrap_or(false)
}

/// `settings_query` against the settings files of `paths`.
pub fn settings_query(paths: &MvPaths, key: &str, cap: usize) -> Option<Vec<u8>> {
    load_settings(paths).and_then(|s| s.query(key, cap))
}

/// `settings_is_true` against the settings files of `paths` (absent => false).
pub fn settings_is_true(paths: &MvPaths, key: &str) -> bool {
    load_settings(paths)
        .map(|s| s.is_true(key))
        .unwrap_or(false)
}

/// `settings_present` on a decoded text.
pub fn present_in(text: &SettingsText, key: &str) -> bool {
    text.present(key)
}

/// `settings_query` on a decoded text.
pub fn query_in(text: &SettingsText, key: &str, cap: usize) -> Option<Vec<u8>> {
    text.query(key, cap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn encode(text: &str) -> Vec<u8> {
        // Standard base64 encoder for tests.
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let b = text.as_bytes();
        let mut out = Vec::new();
        for chunk in b.chunks(3) {
            let n = chunk.len();
            let x = ((chunk[0] as u32) << 16)
                | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
                | (*chunk.get(2).unwrap_or(&0) as u32);
            out.push(T[((x >> 18) & 63) as usize]);
            out.push(T[((x >> 12) & 63) as usize]);
            out.push(if n > 1 {
                T[((x >> 6) & 63) as usize]
            } else {
                b'='
            });
            out.push(if n > 2 { T[(x & 63) as usize] } else { b'=' });
        }
        out
    }

    const SAMPLE: &str = r#"{"mtu":1350,"localDns":true,"rootEngine":"tun","serverName":"a b ","quoted":"true","nested":{"mtu":999,"skip":"x"},"empty":""}"#;

    #[test]
    fn loose_and_strict_lookup() {
        let s = SettingsText::from_text(SAMPLE);
        assert!(s.present("mtu"));
        assert_eq!(s.query("mtu", 32).unwrap(), b"1350");
        // strict: `"mtu"` after `{` or `,` is accepted; loose finds nested too.
        assert_eq!(s.query("localDns", 32).unwrap(), b"true");
        assert_eq!(s.query("rootEngine", 32).unwrap(), b"tun");
        // trailing spaces are trimmed, quotes are stripped.
        assert_eq!(s.query("serverName", 32).unwrap(), b"a b");
        // query stops at `"`, `,`, `{`, `}`, newline.
        assert_eq!(s.query("quoted", 32).unwrap(), b"true");
        assert_eq!(s.query("empty", 32).unwrap(), b"");
        assert!(s.is_true("localDns"));
        assert!(s.is_true("quoted"));
        assert!(!s.is_true("mtu"));
        // A nested key after ',' or '{' also passes the strict anchor (the
        // C sed-like anchor only checks the preceding separator).
        assert!(s.present("skip"));
        assert_eq!(s.query("skip", 32).unwrap(), b"x");
        // The first matching key wins.
        assert_eq!(s.query("mtu", 32).unwrap(), b"1350");
        assert!(!s.present("missing"));
        assert!(s.query("missing", 32).is_none());
        // A key occurrence preceded by a non-separator is found by loose grep
        // but rejected by strict (only spaces/tabs/CR are skipped backwards).
        let esc = SettingsText::from_text(r#"{"a":"x" "skip":1,"b":2}"#);
        assert!(esc.present("skip"));
        assert!(esc.query("skip", 32).is_none());
    }

    #[test]
    fn whitespace_before_colon_and_key_boundaries() {
        let s = SettingsText::from_text("{ \"a\" : \"1\" ,\n\"b\"\t:\t\"2\"\r\n,\"c\":3}");
        assert_eq!(s.query("a", 10).unwrap(), b"1");
        // spaces/tabs around key-colon allowed; `\r` before key trimmed as anchor.
        assert_eq!(s.query("b", 10).unwrap(), b"2");
        assert_eq!(s.query("c", 10).unwrap(), b"3");
        // Key not at a segment start: `{x"a": ...}` strict rejects.
        let s = SettingsText::from_text(r#"{"xa":1,"\"a\":2}"#);
        assert!(!s.present("xa2"));
        assert!(s.present("xa"));
        assert!(s.query("xa", 10).is_some());
    }

    #[test]
    fn strict_anchor_accepts_start_of_text() {
        let s = SettingsText::from_text(r#""k":"v""#);
        assert_eq!(s.query("k", 10).unwrap(), b"v");
        assert!(s.present("k"));
    }

    #[test]
    fn value_truncated_to_cap_minus_one() {
        let s = SettingsText::from_text(r#"{"k":"abcdefghij"}"#);
        assert_eq!(s.query("k", 5).unwrap(), b"abcd");
        assert_eq!(s.query("k", 1).unwrap(), b"");
        assert_eq!(s.query("k", 100).unwrap(), b"abcdefghij");
    }

    #[test]
    fn decode_garbage_newlines_and_stops_at_padding() {
        let raw = encode(SAMPLE);
        let s = SettingsText::decode(&raw);
        assert_eq!(s.as_bytes(), SAMPLE.as_bytes());
        // newlines/garbage skipped; bytes after '=' ignored.
        let mut noisy = Vec::new();
        for (i, b) in raw.iter().enumerate() {
            if i % 7 == 0 {
                noisy.push(b'\n');
            }
            if i % 11 == 0 {
                noisy.push(b'!');
            }
            noisy.push(*b);
        }
        noisy.extend_from_slice(b"!!!!");
        let s = SettingsText::decode(&noisy);
        assert_eq!(s.as_bytes(), SAMPLE.as_bytes());
        // Unpadded input decodes too.
        let unpadded = encode(r#"{"a":true}"#);
        let unpadded = &unpadded[..unpadded.len() - 2];
        assert_eq!(SettingsText::decode(unpadded).as_bytes(), br#"{"a":true}"#);
    }

    #[test]
    fn decode_truncates_at_nul() {
        // base64 of `{"a":1}\0{"b":2}`
        let raw = encode("{\"a\":1}\0{\"b\":2}");
        let s = SettingsText::decode(&raw);
        assert_eq!(s.as_bytes(), b"{\"a\":1}");
        assert!(s.present("a"));
        assert!(!s.present("b"));
    }

    #[test]
    fn file_loading_size_limits_and_override() {
        struct Temp(std::path::PathBuf);
        impl Drop for Temp {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "mv2r_settings_{}_{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let _t = Temp(root.clone());
        let mut paths = MvPaths::for_test(&root.to_string_lossy());
        paths.data_dir = root.to_string_lossy().into_owned();
        paths.stub_dir = format!("{}/stub", root.to_string_lossy());
        // Missing file.
        assert!(!settings_present(&paths, "mtu"));
        assert!(!settings_is_true(&paths, "localDns"));
        assert!(settings_query(&paths, "mtu", 10).is_none());
        // Empty file is ignored.
        let settings_path = paths.settings_file();
        fs::write(&settings_path, b"").unwrap();
        assert!(!settings_present(&paths, "mtu"));
        // Real file.
        fs::write(&settings_path, encode(SAMPLE)).unwrap();
        assert!(settings_present(&paths, "mtu"));
        assert_eq!(settings_query(&paths, "mtu", 16).unwrap(), b"1350");
        assert!(settings_is_true(&paths, "localDns"));
        assert!(!settings_is_true(&paths, "quoted2"));
        // Override file replaces the saved one.
        fs::create_dir_all(paths.override_dir()).unwrap();
        fs::write(
            paths.override_file("settings.base64"),
            encode(r#"{"localDns":false,"mtu":1400}"#),
        )
        .unwrap();
        assert_eq!(settings_query(&paths, "mtu", 16).unwrap(), b"1400");
        assert!(!settings_is_true(&paths, "localDns"));
        // Oversized file (> 4 MiB) is rejected.
        fs::write(
            paths.override_file("settings.base64"),
            vec![b'A'; (4 << 20) + 1],
        )
        .unwrap();
        assert!(!settings_present(&paths, "mtu"));
    }

    #[test]
    fn query_cap_and_true_semantics() {
        let s = SettingsText::from_text(r#"{"x":"true","y":"truex","z":" true "}"#);
        assert!(s.is_true("x"));
        assert!(!s.is_true("y"));
        // Spaces before the opening quote are skipped, spaces inside the
        // quotes are trailing-trimmed only (leading space survives) => false.
        assert_eq!(s.query("z", 32).unwrap(), b" true");
        assert!(!s.is_true("z"));
    }
}
