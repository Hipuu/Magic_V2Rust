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

impl ConvertContext {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn package_uid(&self, pkg: &str) -> Option<i64> {
        self.packages
            .iter()
            .find(|(name, _)| name == pkg)
            .map(|(_, uid)| *uid)
    }
}
