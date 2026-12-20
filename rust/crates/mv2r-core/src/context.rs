//! Host-provided context for config generation (things helper.js reads from
//! globals or from the `window.ksu` bridge).

use std::collections::HashMap;

#[derive(Debug, Clone, Default)]
pub struct ConvertContext {
    /// Contents of `DATADIR/hosts` (`hostsFileText` in the WebUI). An empty
    /// string means "no file" like the JS truthiness check.
    pub hosts_file: Option<String>,
    /// Installed packages as returned by `ksu.getPackagesInfo`.
    pub packages: Vec<(String, i64)>,
    /// `localStorage["mv_user_uid_cache"]`: `"pkg@user" -> uid`.
    pub user_uid_cache: HashMap<String, i64>,
    /// PC platform: process rules match executable names, not UIDs.
    pub is_pc: bool,
    /// Loopback endpoint of `socks-test-in` in non-root mode
    /// (`ksu.socksLoopback()`, stored in `SOCKS_TEST_ADDR/PORT`).
    pub socks_addr: Option<String>,
    pub socks_port: Option<u16>,
}

/// `rememberUserUid(token, uid)`: validates `"<pkg>@<user>"` (package chars
/// `[A-Za-z0-9_.]`, user digits) and a non-negative integer UID, then stores
/// it in the cache. Returns true when the cache changed (the host should
/// persist it to `localStorage["mv_user_uid_cache"]` / `window.__mvUserUids`,
/// which is the write-through side effect the JS original performs).
pub fn remember_user_uid(token: &str, uid: i64, cache: &mut HashMap<String, i64>) -> bool {
    let Some((pkg, user)) = token.split_once('@') else {
        return false;
    };
    let pkg_ok = !pkg.is_empty()
        && pkg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
    let user_ok = !user.is_empty() && user.chars().all(|c| c.is_ascii_digit());
    if !pkg_ok || !user_ok || uid < 0 {
        return false;
    }
    if cache.get(token) == Some(&uid) {
        return false;
    }
    cache.insert(token.to_string(), uid);
    true
}

impl ConvertContext {
    pub fn new() -> Self {
        Self::default()
    }

    /// Looks up a package UID. The original fills an object in array order
    /// (`uidByPkg[x.packageName] = x.uid`), so a later duplicate wins.
    pub fn package_uid(&self, pkg: &str) -> Option<i64> {
        if pkg == "__proto__" {
            return None;
        }
        self.packages
            .iter()
            .rev()
            .find(|(name, _)| name == pkg)
            .map(|(_, uid)| *uid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remember_user_uid_validates_like_helper_js() {
        let mut cache = HashMap::new();
        assert!(remember_user_uid("com.clone@10", 1010345, &mut cache));
        assert!(!remember_user_uid("com.clone@10", 1010345, &mut cache)); // unchanged
        assert!(!remember_user_uid("bad token@10", 5, &mut cache));
        assert!(!remember_user_uid("com.x@ten", 5, &mut cache));
        assert!(!remember_user_uid("com.x@10", -1, &mut cache));
        assert!(!remember_user_uid("com.x", 5, &mut cache));
        assert_eq!(cache.get("com.clone@10"), Some(&1010345));
    }

    #[test]
    fn package_uid_is_last_wins_and_skips_proto() {
        let ctx = ConvertContext {
            packages: vec![
                ("com.dup".into(), 1),
                ("com.dup".into(), 2),
                ("__proto__".into(), 123),
            ],
            ..ConvertContext::default()
        };
        assert_eq!(ctx.package_uid("com.dup"), Some(2));
        assert_eq!(ctx.package_uid("__proto__"), None);
    }
}
