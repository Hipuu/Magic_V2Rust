//! File locations from `vars.js` (`MODDIR`, `DATADIR`, `HOSTS_FILE`, ...),
//! resolved from the host bridge (`ksu.mode/moddir/datadir/overrideDir`).
//!
//! `vars.js` computes these once at load from `window.ksu`; the Rust WebUI
//! resolves them on demand from the same bridge, with the same root-mode
//! defaults when no bridge is present (host tests / plain browser).

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunPaths {
    pub non_root: bool,
    pub moddir: String,
    pub datadir: String,
    pub hosts_file: String,
    pub exclude_list_file: String,
    pub settings_file: String,
    pub profiles_file: String,
    pub active_file: String,
    pub override_dir: String,
}

pub const ROOT_MODDIR: &str = "/data/adb/modules/magic_v2ray";
pub const ROOT_DATADIR: &str = "/data/adb/magic_v2ray";
pub const ROOT_OVERRIDE_DIR: &str = "/mnt/runtime/magicv2ray/run/override";
pub const EXT_SESSION_EXCLUDE_NAME: &str = "excludelist.session.txt";

impl RunPaths {
    /// Root-mode paths (the `vars.js` defaults with no `ksu` bridge).
    pub fn root() -> Self {
        let datadir = ROOT_DATADIR.to_string();
        RunPaths {
            non_root: false,
            moddir: ROOT_MODDIR.to_string(),
            hosts_file: format!("{datadir}/hosts"),
            exclude_list_file: format!("{datadir}/excludelist.txt"),
            settings_file: format!("{datadir}/settings.base64"),
            profiles_file: format!("{datadir}/profiles.base64"),
            active_file: format!("{datadir}/active_config.txt"),
            datadir,
            override_dir: ROOT_OVERRIDE_DIR.to_string(),
        }
    }

    /// Pure constructor mirroring the `vars.js` ternaries. `moddir`/`datadir`
    /// are only used in non-root mode; `override_dir` is the result of
    /// `ksu.overrideDir()` when it exists (else `null` -> `DATADIR + "/../override"`).
    pub fn resolve(
        non_root: bool,
        moddir: Option<&str>,
        datadir: Option<&str>,
        override_dir: Option<&str>,
    ) -> Self {
        if !non_root {
            return RunPaths::root();
        }
        let moddir = moddir.unwrap_or("undefined").to_string();
        let datadir = datadir.unwrap_or("undefined").to_string();
        let override_dir = match override_dir {
            Some(dir) => dir.to_string(),
            None => format!("{datadir}/../override"),
        };
        RunPaths {
            non_root: true,
            moddir,
            hosts_file: format!("{datadir}/hosts"),
            exclude_list_file: format!("{datadir}/excludelist.txt"),
            settings_file: format!("{datadir}/settings.base64"),
            profiles_file: format!("{datadir}/profiles.base64"),
            active_file: format!("{datadir}/active_config.txt"),
            datadir,
            override_dir,
        }
    }
}

/// Current run paths from `window.ksu` (wasm) or root defaults (host).
pub fn run_paths() -> RunPaths {
    #[cfg(target_arch = "wasm32")]
    {
        let ksu = crate::dom::ksu();
        let non_root = ksu
            .as_ref()
            .map(|k| {
                crate::dom::has_method(k, "mode")
                    && crate::dom::call_method(k, "mode", &[])
                        .and_then(|v| v.as_string())
                        .as_deref()
                        == Some("nonroot")
            })
            .unwrap_or(false);
        if !non_root {
            return RunPaths::root();
        }
        let moddir = crate::dom::ksu_call("moddir", &[]).map(|v| crate::dom::js_to_string(&v));
        let datadir = crate::dom::ksu_call("datadir", &[]).map(|v| crate::dom::js_to_string(&v));
        let override_dir = if crate::dom::ksu_has("overrideDir") {
            Some(crate::dom::ksu_call("overrideDir", &[]).map(|v| crate::dom::js_to_string(&v)))
        } else {
            None
        };
        RunPaths::resolve(
            true,
            moddir.as_deref(),
            datadir.as_deref(),
            override_dir.flatten().as_deref(),
        )
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        RunPaths::root()
    }
}

/// `shQuote(str)`: POSIX single-quote escaping.
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_defaults_match_vars_js() {
        let p = run_paths();
        assert_eq!(p, RunPaths::root());
        assert_eq!(p.moddir, "/data/adb/modules/magic_v2ray");
        assert_eq!(p.datadir, "/data/adb/magic_v2ray");
        assert_eq!(p.hosts_file, "/data/adb/magic_v2ray/hosts");
        assert_eq!(p.exclude_list_file, "/data/adb/magic_v2ray/excludelist.txt");
        assert_eq!(p.settings_file, "/data/adb/magic_v2ray/settings.base64");
        assert_eq!(p.profiles_file, "/data/adb/magic_v2ray/profiles.base64");
        assert_eq!(p.active_file, "/data/adb/magic_v2ray/active_config.txt");
        assert_eq!(p.override_dir, "/mnt/runtime/magicv2ray/run/override");
    }

    #[test]
    fn non_root_paths_follow_bridge_values() {
        let p = RunPaths::resolve(
            true,
            Some("/data/user/0/app/mod"),
            Some("/data/user/0/app/files"),
            Some("/data/user/0/app/cache/override"),
        );
        assert!(p.non_root);
        assert_eq!(p.moddir, "/data/user/0/app/mod");
        assert_eq!(p.hosts_file, "/data/user/0/app/files/hosts");
        assert_eq!(p.override_dir, "/data/user/0/app/cache/override");
        let fallback = RunPaths::resolve(true, Some("m"), Some("d"), None);
        assert_eq!(fallback.override_dir, "d/../override");
        // Root mode ignores the bridge values.
        let root = RunPaths::resolve(false, Some("m"), Some("d"), Some("o"));
        assert_eq!(root, RunPaths::root());
    }

    #[test]
    fn sh_quote_matches_main_js() {
        assert_eq!(sh_quote("/data/adb/hosts"), "'/data/adb/hosts'");
        assert_eq!(sh_quote("a'b"), "'a'\\''b'");
        assert_eq!(sh_quote(""), "''");
    }
}
