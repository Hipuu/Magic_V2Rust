//! Filesystem layout and shared constants, ported from
//! `native/jni/service/{paths.h,common.h,ipt.h}`.
//!
//! The C daemon uses compile-time path macros (`MV_DATADIR`, `MV_STUB_DIR`,
//! `RUN_DIR`, ...).  [`MvPaths`] keeps the same defaults while allowing tests
//! (and future non-root layouts) to point at private directories.

/// `MV_DATADIR`: user data dir (root module install).
pub const DATADIR: &str = "/data/adb/magic_v2ray";
/// `MV_STUB_DIR`: runtime state directory (tmpfs under `/mnt`).
pub const STUB_DIR: &str = "/mnt/runtime/magicv2ray";
/// `MV_LEGACY_STUB_DIR`: runtime directory used by older builds.
pub const LEGACY_STUB_DIR: &str = "/dev/sysctl_stubs";
/// `MV_RUN_SUBDIR`.
pub const RUN_SUBDIR: &str = "/run";
/// `MV_LOG_SUBDIR`.
pub const LOG_SUBDIR: &str = "/logs";
/// Default module directory (parent of `bin/`).
pub const MODDIR: &str = "/data/adb/modules/magic_v2ray";

/// `MV_XRAY_UID`: uid xray (and probes) run as; exempt from tun routing.
pub const MV_XRAY_UID: u32 = 9999;
/// `MV_XRAY_GID`: gid xray keeps (group 0 files of DATADIR).
pub const MV_XRAY_GID: u32 = 0;
/// `MV_XRAY_BPF_GID`: gid of xray / bpf2socks bridge in the bpf2socks engine.
pub const MV_XRAY_BPF_GID: u32 = 999_909_999;
/// uid used by builds before the uid-9999 bypass.
pub const MV_XRAY_LEGACY_UID: u32 = 999_909_999;
/// `AID_INET` supplementary group.
pub const AID_INET: u32 = 3003;
/// `AID_NET_RAW` supplementary group.
pub const AID_NET_RAW: u32 = 3004;
/// `AID_NET_ADMIN` supplementary group.
pub const AID_NET_ADMIN: u32 = 3005;

/// Generated Xray config file name (`CONFIG_NAME`).
pub const CONFIG_NAME: &str = "config.v3.json";
/// Settings file name inside DATADIR.
pub const SETTINGS_BASENAME: &str = "settings.base64";
/// Enabled flag file name inside DATADIR.
pub const ENABLED_FLAG_NAME: &str = "enabled";
/// `MV_XTABLES_LOCK`.
pub const MV_XTABLES_LOCK: &str = "/system/etc/xtables.lock";
/// `APP_DATA_DIR`.
pub const APP_DATA_DIR: &str = "/data/data";
/// `RT_TABLES_PATH`.
pub const RT_TABLES_PATH: &str = "/data/misc/net/rt_tables";
/// Tun device node.
pub const TUN_DEVICE_PATH: &str = "/dev/net/tun";
/// `TUN_NAME`.
pub const TUN_NAME: &str = "xraytun0";
/// `TUN_ADDR`.
pub const TUN_ADDR: &str = "127.17.1.3";
/// `TUN_PORT`.
pub const TUN_PORT: u16 = 808;
/// `PLAIN_POOL_NET`.
pub const PLAIN_POOL_NET: &str = "127.18.0.0/16";
/// `PLAIN_POOL_PORT`.
pub const PLAIN_POOL_PORT: u16 = 80;
/// `LATENCY_INTERVAL`.
pub const LATENCY_INTERVAL: i32 = 2;
/// `LATENCY_HB_TIMEOUT`.
pub const LATENCY_HB_TIMEOUT: i32 = 15;
/// `PROXY_MARK`: single dedicated bit 30.
pub const PROXY_MARK: u32 = 0x4000_0000;
/// `RULE_PRIORITY`.
pub const RULE_PRIORITY: u32 = 1000;
/// `RULE_BACKUP_PRIORITY`.
pub const RULE_BACKUP_PRIORITY: u32 = 31500;
/// `ULA_PREFIX`.
pub const ULA_PREFIX: &str = "2001:db8:6875:736b::";
/// `ULA_ROUTE_METRIC`.
pub const ULA_ROUTE_METRIC: u32 = 9999;

/// Derives `g_moddir` from the path of this binary (`readlink /proc/self/exe`):
/// the parent directory of the executable, with a trailing `/bin` removed.
///
/// Mirrors `dirname()` on the binary path, then strips `/bin` if present.
pub fn moddir(self_exe: &str) -> String {
    let trimmed = if self_exe.len() > 1 {
        self_exe.trim_end_matches('/')
    } else {
        self_exe
    };
    let mut dir = match trimmed.rfind('/') {
        Some(0) => "/".to_string(),
        Some(i) => trimmed[..i].to_string(),
        None => ".".to_string(),
    };
    if dir.len() >= 4 && dir.ends_with("/bin") {
        dir.truncate(dir.len() - 4);
    }
    dir
}

/// Runtime paths used by the service, the client applet and tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MvPaths {
    /// Module directory holding `bin/` and `module.prop`.
    pub moddir: String,
    /// User data dir (`DATADIR`).
    pub data_dir: String,
    /// Runtime tmpfs dir (`STUB_DIR`).
    pub stub_dir: String,
    /// Legacy runtime dir (`MV_LEGACY_STUB_DIR`).
    pub legacy_stub_dir: String,
}

impl Default for MvPaths {
    fn default() -> Self {
        Self {
            moddir: MODDIR.to_string(),
            data_dir: DATADIR.to_string(),
            stub_dir: STUB_DIR.to_string(),
            legacy_stub_dir: LEGACY_STUB_DIR.to_string(),
        }
    }
}

impl MvPaths {
    /// Paths with explicit module and runtime roots (legacy dir at default).
    pub fn new(
        moddir: impl Into<String>,
        data_dir: impl Into<String>,
        stub_dir: impl Into<String>,
    ) -> Self {
        Self {
            moddir: moddir.into(),
            data_dir: data_dir.into(),
            stub_dir: stub_dir.into(),
            legacy_stub_dir: LEGACY_STUB_DIR.to_string(),
        }
    }

    /// Paths rooted at a single scratch directory, for host tests.
    pub fn for_test(root: &str) -> Self {
        Self {
            moddir: format!("{root}/module"),
            data_dir: format!("{root}/data"),
            stub_dir: format!("{root}/stub"),
            legacy_stub_dir: format!("{root}/legacy"),
        }
    }

    /// `RUN_DIR` (`<stub>/run`).
    pub fn run_dir(&self) -> String {
        format!("{}{}", self.stub_dir, RUN_SUBDIR)
    }

    /// `LOG_DIR` (`<stub>/logs`).
    pub fn log_dir(&self) -> String {
        format!("{}{}", self.stub_dir, LOG_SUBDIR)
    }

    /// `OVERRIDE_DIR` (`<stub>/run/override`).
    pub fn override_dir(&self) -> String {
        format!("{}/override", self.run_dir())
    }

    /// `DATADIR/<name>`.
    pub fn data_file(&self, name: &str) -> String {
        format!("{}/{}", self.data_dir, name)
    }

    /// `RUN_DIR/<name>`.
    pub fn run_file(&self, name: &str) -> String {
        format!("{}/{}", self.run_dir(), name)
    }

    /// `OVERRIDE_DIR/<name>`.
    pub fn override_file(&self, name: &str) -> String {
        format!("{}/{}", self.override_dir(), name)
    }

    /// `CONFIG_NAME` in DATADIR.
    pub fn config_file(&self) -> String {
        self.data_file(CONFIG_NAME)
    }

    /// Override session config path.
    pub fn override_config_file(&self) -> String {
        self.override_file(CONFIG_NAME)
    }

    /// `SETTINGS_FILE` (`DATADIR/settings.base64`).
    pub fn settings_file(&self) -> String {
        self.data_file(SETTINGS_BASENAME)
    }

    /// `XRAY_LOG_FILE` (`DATADIR/xray.log`).
    pub fn xray_log_file(&self) -> String {
        self.data_file("xray.log")
    }

    /// `SERVICE_LOG` (`DATADIR/service.log`).
    pub fn service_log(&self) -> String {
        self.data_file("service.log")
    }

    /// `DATADIR/proxy_control.log`.
    pub fn proxy_control_log(&self) -> String {
        self.data_file("proxy_control.log")
    }

    /// `IP_HUNT_FILE`.
    pub fn ip_hunt_file(&self) -> String {
        self.data_file("ip_hunt.list")
    }

    /// `BYPASS_IFACE_FILE`.
    pub fn bypass_iface_file(&self) -> String {
        self.data_file("bypassIface.txt")
    }

    /// `ENABLED_FLAG`.
    pub fn enabled_flag(&self) -> String {
        self.data_file(ENABLED_FLAG_NAME)
    }

    /// `EXCLUDE_LIST_FILE`.
    pub fn exclude_list_file(&self) -> String {
        self.data_file("excludelist.txt")
    }

    /// `EXCLUDE_SESSION_FILE`.
    pub fn exclude_session_file(&self) -> String {
        self.override_file("excludelist.session.txt")
    }

    /// `SUB_LOOP_PID_FILE`.
    pub fn sub_loop_pid_file(&self) -> String {
        self.data_file(".sub_loop.pid")
    }

    /// `PIDFILE`.
    pub fn pidfile(&self) -> String {
        self.run_file("xray.pid")
    }

    /// `TIME_RES_FILE`.
    pub fn time_res_file(&self) -> String {
        self.run_file("time_res")
    }

    /// `ADDR_INFO_FILE`.
    pub fn addr_info_file(&self) -> String {
        self.run_file("addr_info")
    }

    /// `LATENCY_HB_FILE`.
    pub fn latency_hb_file(&self) -> String {
        self.run_file("latency.hb")
    }

    /// `TRAFFIC_FILE`.
    pub fn traffic_file(&self) -> String {
        self.run_file("traffic")
    }

    /// `PIPE_FILE` (`RUN_DIR/control.pipe`).
    pub fn pipe_file(&self) -> String {
        self.run_file("control.pipe")
    }

    /// `CONTROL_LOOP_PID_FILE`.
    pub fn control_loop_pid_file(&self) -> String {
        self.run_file("control_loop.pid")
    }

    /// Reply FIFO path for a client pid: `<control.pipe>.r<pid>`.
    pub fn control_reply_path(&self, pid: i32) -> String {
        format!("{}.r{}", self.pipe_file(), pid)
    }

    /// `RUN_DIR/xlog.<pid>` dump path for `log_read`.
    pub fn xlog_dump_path(&self, pid: i32) -> String {
        self.run_file(&format!("xlog.{pid}"))
    }

    /// `EXCLUDE_MAP_DIR`.
    pub fn exclude_map_dir(&self) -> String {
        self.run_file("exclude_uids")
    }

    /// `ULA_FLAG`.
    pub fn ula_flag(&self) -> String {
        self.run_file("ula_enabled")
    }

    /// `ULA_IFACE_FILE`.
    pub fn ula_iface_file(&self) -> String {
        self.run_file("ula_iface")
    }

    /// `ULA_SUFFIX_FILE`.
    pub fn ula_suffix_file(&self) -> String {
        self.run_file("ula_suffix")
    }

    /// `ULA_TABLE_FILE`.
    pub fn ula_table_file(&self) -> String {
        self.run_file("ula_table")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_c_macros() {
        let p = MvPaths::default();
        assert_eq!(p.moddir, "/data/adb/modules/magic_v2ray");
        assert_eq!(p.data_dir, "/data/adb/magic_v2ray");
        assert_eq!(p.stub_dir, "/mnt/runtime/magicv2ray");
        assert_eq!(p.legacy_stub_dir, "/dev/sysctl_stubs");
        assert_eq!(p.run_dir(), "/mnt/runtime/magicv2ray/run");
        assert_eq!(p.log_dir(), "/mnt/runtime/magicv2ray/logs");
        assert_eq!(p.override_dir(), "/mnt/runtime/magicv2ray/run/override");
        assert_eq!(p.config_file(), "/data/adb/magic_v2ray/config.v3.json");
        assert_eq!(p.settings_file(), "/data/adb/magic_v2ray/settings.base64");
        assert_eq!(p.enabled_flag(), "/data/adb/magic_v2ray/enabled");
        assert_eq!(p.pipe_file(), "/mnt/runtime/magicv2ray/run/control.pipe");
        assert_eq!(
            p.control_loop_pid_file(),
            "/mnt/runtime/magicv2ray/run/control_loop.pid"
        );
        assert_eq!(
            p.control_reply_path(123),
            "/mnt/runtime/magicv2ray/run/control.pipe.r123"
        );
        assert_eq!(p.xlog_dump_path(42), "/mnt/runtime/magicv2ray/run/xlog.42");
        assert_eq!(
            p.proxy_control_log(),
            "/data/adb/magic_v2ray/proxy_control.log"
        );
        assert_eq!(p.service_log(), "/data/adb/magic_v2ray/service.log");
        assert_eq!(
            p.latency_hb_file(),
            "/mnt/runtime/magicv2ray/run/latency.hb"
        );
        assert_eq!(
            p.exclude_session_file(),
            "/mnt/runtime/magicv2ray/run/override/excludelist.session.txt"
        );
        assert_eq!(p.sub_loop_pid_file(), "/data/adb/magic_v2ray/.sub_loop.pid");
    }

    #[test]
    fn moddir_derivation_matches_dirname_and_bin_strip() {
        assert_eq!(
            moddir("/data/adb/modules/magic_v2ray/bin/xhuskydg_helper"),
            "/data/adb/modules/magic_v2ray"
        );
        // dirname("/a/b/bin") = "/a/b" (does not end with "/bin").
        assert_eq!(moddir("/a/b/bin"), "/a/b");
        assert_eq!(moddir("/a/bin/x"), "/a");
        // dirname("/bin/x") = "/bin"; stripping "/bin" leaves "" like C.
        assert_eq!(moddir("/bin/x"), "");
        assert_eq!(moddir("/usr/local/lib/x"), "/usr/local/lib");
        assert_eq!(moddir("/usr/bin/x"), "/usr");
        assert_eq!(moddir("helper"), ".");
        assert_eq!(moddir("/a/b/bin/"), "/a/b");
        assert_eq!(moddir("/a/binny/x"), "/a/binny");
    }

    #[test]
    fn test_paths_stay_under_root() {
        let p = MvPaths::for_test("/tmp/x");
        assert_eq!(p.data_dir, "/tmp/x/data");
        assert_eq!(p.stub_dir, "/tmp/x/stub");
        assert_eq!(p.run_dir(), "/tmp/x/stub/run");
        assert_eq!(p.legacy_stub_dir, "/tmp/x/legacy");
        assert_eq!(p.config_file(), "/tmp/x/data/config.v3.json");
    }

    #[test]
    fn shared_constants_match_reference() {
        assert_eq!(MV_XRAY_UID, 9999);
        assert_eq!(MV_XRAY_GID, 0);
        assert_eq!(MV_XRAY_BPF_GID, 999_909_999);
        assert_eq!(PROXY_MARK, 0x4000_0000);
        assert_eq!(TUN_NAME, "xraytun0");
        assert_eq!(MV_XTABLES_LOCK, "/system/etc/xtables.lock");
    }
}
