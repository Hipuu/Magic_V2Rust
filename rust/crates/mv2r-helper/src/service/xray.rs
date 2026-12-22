//! Xray lifecycle, ported from `native/jni/service/xray.c`.
//!
//! Engine binary default is `<moddir>/bin/xray` (the module layout extracts
//! `libxray.so` as `bin/xray`; ADR-002 binary is `xray-rust`); the config is
//! passed as `-c stdin: -format json` through an anonymous fd and the tun fd
//! via `XRAY_TUN_FD`, exactly like the C daemon.

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use crate::paths::{CONFIG_NAME, MV_XRAY_BPF_GID, MV_XRAY_GID, MV_XRAY_UID, TUN_NAME};
use crate::service::runtime::{Daemon, XrayLaunch};
use crate::service::util;

/// Default engine binary name inside `<moddir>/bin`.
pub const XRAY_BIN_NAME: &str = "xray";

/// Root engine codes (`ENG_*` in xray.c).
pub const ENG_TUN: i32 = 0;
pub const ENG_BPF: i32 = 1;
pub const ENG_TPROXY: i32 = 2;

#[cfg(any(target_os = "linux", target_os = "android"))]
static NOTIFY_BUSY: AtomicBool = AtomicBool::new(false);
#[cfg(any(target_os = "linux", target_os = "android"))]
static NOTIFY_AGAIN: AtomicBool = AtomicBool::new(false);

/// `notify_app_state`: fire-and-forget `am broadcast ENGINE_CHANGED`,
/// merging bursts.
pub fn notify_app_state() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::sync::atomic::Ordering;
        if NOTIFY_BUSY.swap(true, Ordering::SeqCst) {
            NOTIFY_AGAIN.store(true, Ordering::SeqCst);
            return;
        }
        let _ = std::thread::Builder::new()
            .name("notify".into())
            .spawn(|| loop {
                NOTIFY_AGAIN.store(false, Ordering::SeqCst);
                let _ = std::process::Command::new("/system/bin/am")
                    .args([
                        "broadcast",
                        "--user",
                        "0",
                        "-a",
                        "com.huskydg.magicv2ray.action.ENGINE_CHANGED",
                        "-p",
                        "com.huskydg.magicv2ray",
                    ])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
                if !NOTIFY_AGAIN.load(Ordering::SeqCst) {
                    NOTIFY_BUSY.store(false, Ordering::SeqCst);
                    std::sync::atomic::fence(Ordering::SeqCst);
                    if !NOTIFY_AGAIN.load(Ordering::SeqCst)
                        || NOTIFY_BUSY.swap(true, Ordering::SeqCst)
                    {
                        break;
                    }
                }
            });
    }
}

/// Environment variables added for xray (`XRAY_TUN_FD`, `XRAY_LOCATION_ASSET`,
/// `MV_DNS_SYSTEM_FD`, `MV_FAKEDNS_MAPS_FD`), in the C order.
pub fn xray_env_extras(
    tun_fd: Option<i32>,
    asset_fd: Option<i32>,
    dns_fd: Option<i32>,
    fake_fd: Option<i32>,
) -> Vec<(String, String)> {
    let mut v = Vec::new();
    if let Some(fd) = tun_fd {
        v.push(("XRAY_TUN_FD".into(), fd.to_string()));
    }
    if let Some(fd) = asset_fd {
        v.push(("XRAY_LOCATION_ASSET".into(), format!("/proc/self/fd/{fd}")));
    }
    if let Some(fd) = dns_fd {
        v.push(("MV_DNS_SYSTEM_FD".into(), fd.to_string()));
    }
    if let Some(fd) = fake_fd {
        v.push(("MV_FAKEDNS_MAPS_FD".into(), fd.to_string()));
    }
    v
}

/// Describes a reaped wait status like C `WIFSIGNALED`/`WTERMSIG`/`WEXITSTATUS`.
pub fn describe_wait_status(st: i32) -> (&'static str, i32) {
    if st < 0 {
        return ("unknown", st);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if libc::WIFSIGNALED(st) {
            return ("signal", libc::WTERMSIG(st));
        }
        ("status", libc::WEXITSTATUS(st))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        ("status", st & 0xff)
    }
}

impl Daemon {
    /// Engine binary path (`<moddir>/bin/xray`).
    pub fn xray_binary(&self) -> String {
        format!("{}/bin/{XRAY_BIN_NAME}", self.paths.moddir)
    }

    /// `config_ok`: override or normal config exists and is non-empty.
    pub fn xray_config_ok(&self) -> bool {
        let p = self.ov_path(CONFIG_NAME, &self.paths.config_file());
        matches!(self.host.read_file(&p, 2), Some(b) if !b.is_empty())
    }

    /// Builds the launch description for a verified engine binary (host
    /// testable; includes drop uid/gid selection).
    pub fn build_xray_launch(
        &self,
        resolved: &str,
        use_tun: bool,
        bpf_token: Option<&str>,
    ) -> XrayLaunch {
        let cfg = self.ov_path(CONFIG_NAME, &self.paths.config_file());
        let gid = if bpf_token.is_none() {
            MV_XRAY_GID
        } else {
            MV_XRAY_BPF_GID
        };
        let drop = match crate::service::privdrop::prepare(MV_XRAY_UID, gid) {
            Ok(_) => Some((MV_XRAY_UID, gid)),
            Err(e) => {
                self.log_msg(&format!(
                    "no ambient capabilities on this kernel ({}): xray keeps running as root (gid {})",
                    util::strerror(e),
                    MV_XRAY_BPF_GID
                ));
                None
            }
        };
        XrayLaunch {
            binary: resolved.to_string(),
            argv: vec![
                resolved.to_string(),
                "run".into(),
                "-c".into(),
                "stdin:".into(),
                "-format".into(),
                "json".into(),
            ],
            env_extras: Vec::new(),
            env_remove_prefixes: vec![
                "XRAY_LOCATION_ASSET=".into(),
                "XRAY_TUN_FD=".into(),
                "MV_DNS_SYSTEM_FD=".into(),
                "MV_FAKEDNS_MAPS_FD=".into(),
            ],
            config_path: cfg,
            use_tun,
            tun_name: TUN_NAME.to_string(),
            drop,
            // The logger's xray pipe/file fd (the original `log_fd()`): engine
            // stdout/stderr go through the same ring + `xray.log` as the
            // daemon's own lines. `RealHost::log_fd()` has no logger reference
            // and returns None, which left xray's startup errors invisible.
            log_fd: self.log.log_fd(),
            moddir: self.paths.moddir.clone(),
            data_dir: self.paths.data_dir.clone(),
            override_active: util::ov_active(&self.paths),
        }
    }

    fn kill_and_wait(&self, pid: i32) {
        if pid <= 1 {
            return;
        }
        self.host.kill(pid, 9);
        if !self.tracker.wait_gone(pid, 3000) {
            self.log_msg(&format!("xray pid {pid} still alive 3s after SIGKILL"));
        }
    }

    fn spawn_xray(self: &Arc<Self>) -> Result<(i32, i32), i32> {
        let bin = self.xray_binary();
        let resolved = match self.host.verify_xray(&bin) {
            Ok(r) => r,
            Err(why) => {
                self.log_msg(&why);
                return Err(-1);
            }
        };
        let token = self.bpf_config_token();
        let use_bpf = token.is_some();
        let use_tproxy = !use_bpf && self.tproxy_config_port().is_some();
        let use_tun = !use_bpf && !use_tproxy;
        let launch = self.build_xray_launch(&resolved, use_tun, token.as_deref());
        let (pid, dns_fd) = self.host.spawn_xray(&launch, &self.log)?;
        let log = self.log.clone();
        let cb: crate::service::proc_track::ProcExitCb = Box::new(move |pid, st| {
            if st < 0 {
                log.log_msg(&format!("xray pid {pid} exited (status unknown)"));
            } else {
                let (kind, val) = describe_wait_status(st);
                log.log_msg(&format!("xray pid {pid} exited ({kind} {val})"));
            }
            notify_app_state();
        });
        if self.tracker.track_pid(pid, "xray", Some(cb)) != 0 {
            self.log_msg(&format!(
                "cannot track xray pid {pid} (no reaper thread): killing it"
            ));
            self.host.kill(pid, 9);
            let _ = self.host.wait_child(pid, 3000);
            if dns_fd >= 0 {
                self.host.fd_close(dns_fd);
            }
            return Err(-1);
        }
        self.state.lock().unwrap().xray_pid = pid;
        Ok((pid, dns_fd))
    }

    fn kill_tracked_xray(&self) {
        let alive = self.tracker.running("xray");
        let p = self.state.lock().unwrap().xray_pid;
        self.tracker.untrack("xray");
        if alive {
            self.kill_and_wait(p);
        }
    }

    fn kill_stale_pidfile(&self) {
        let pf = self.paths.pidfile();
        let Some(b) = self.host.read_file(&pf, 32) else {
            return;
        };
        if b.is_empty() {
            return;
        }
        let p = util::c_atoi(&String::from_utf8_lossy(&b));
        let cur = self.state.lock().unwrap().xray_pid;
        if p <= 1 || p == cur {
            return;
        }
        if let Some(got) = self.host.readlink(&format!("/proc/{p}/exe")) {
            let want = self.xray_binary();
            if got == want {
                self.log_msg(&format!("killing untracked xray pid {p} from pidfile"));
                self.kill_and_wait(p);
            } else {
                self.log_msg(&format!("pidfile pid {p} is {got}, not xray: left alone"));
            }
        }
    }

    /// `enabled_set`: override sessions never touch the boot flag.
    pub fn enabled_set(&self, on: bool) {
        if util::ov_active(&self.paths) {
            return;
        }
        let flag = self.paths.enabled_flag();
        if on {
            self.host.write_file(&flag, b"");
        } else {
            self.host.remove_file(&flag);
        }
    }

    /// `start_xray`.
    pub fn start_xray(self: &Arc<Self>) -> i32 {
        if self.tracker.running("xray") {
            let pid = self.state.lock().unwrap().xray_pid;
            self.log_msg(&format!("xray already running (pid {pid})"));
            return 0;
        }
        if !self.xray_config_ok() {
            self.log_msg(&format!(
                "refusing to start: {CONFIG_NAME} missing or empty"
            ));
            return -1;
        }
        self.xlog.flush();
        let (pid, dns_fd) = match self.spawn_xray() {
            Ok(v) => v,
            Err(_) => {
                self.state.lock().unwrap().xray_pid = 0;
                self.sysdns_detach(true);
                return -1;
            }
        };
        self.sysdns_attach(dns_fd);
        self.host
            .write_file(&self.paths.pidfile(), format!("{pid}\n").as_bytes());
        let bpf = self.bpf_config_token();
        let tp_port = if bpf.is_some() {
            None
        } else {
            self.tproxy_config_port()
        };
        let eng = if bpf.is_some() {
            ENG_BPF
        } else if tp_port.is_some() {
            ENG_TPROXY
        } else {
            ENG_TUN
        };
        let tp_port = tp_port.unwrap_or(0);
        if eng == ENG_TPROXY {
            self.log_msg(&format!("xray (tproxy=:{tp_port}) started with pid {pid}"));
        } else if eng == ENG_BPF {
            self.log_msg(&format!("xray (bpf2socks) started with pid {pid}"));
        } else {
            self.log_msg(&format!("xray (tun={TUN_NAME}) started with pid {pid}"));
        }
        if self.apply_routing_rules() != 0 && eng != ENG_TUN {
            // nothing would capture traffic: do not report "running"
            self.stop_xray();
            return -1;
        }
        {
            let mut st = self.state.lock().unwrap();
            st.active_eng = eng;
            st.active_tp_port = tp_port;
        }
        self.refresh_uid_rule();
        self.apps_monitor_start();
        self.enabled_set(true);
        notify_app_state();
        0
    }

    /// `stop_xray`.
    pub fn stop_xray(self: &Arc<Self>) -> i32 {
        self.apps_monitor_stop();
        self.clear_routing_rules();
        self.kill_tracked_xray();
        self.kill_stale_pidfile();
        self.sysdns_detach(true);
        self.host.remove_file(&self.paths.pidfile());
        {
            let mut st = self.state.lock().unwrap();
            st.xray_pid = 0;
            st.active_eng = ENG_TUN;
            st.active_tp_port = 0;
        }
        self.enabled_set(false);
        self.log_msg("xray stopped");
        notify_app_state();
        self.xlog.save(&self.paths.xray_log_file());
        self.xlog.flush();
        0
    }

    /// `restart_xray`: soft reload (config swap, firewall untouched) or a
    /// full stop/start when the engine type changed.
    pub fn restart_xray(self: &Arc<Self>) -> i32 {
        if !self.xray_config_ok() {
            self.log_msg(&format!(
                "refusing to reload: {CONFIG_NAME} missing or empty"
            ));
            return -1;
        }
        let token = self.bpf_config_token();
        let tp_port_opt = if token.is_some() {
            None
        } else {
            self.tproxy_config_port()
        };
        let eng = if token.is_some() {
            ENG_BPF
        } else if tp_port_opt.is_some() {
            ENG_TPROXY
        } else {
            ENG_TUN
        };
        let tp_port = tp_port_opt.unwrap_or(0);
        let active_eng = self.state.lock().unwrap().active_eng;
        let active_tp_port = self.state.lock().unwrap().active_tp_port;
        let was_eng = if self.tracker.pid("bpf2socks") != 0 {
            ENG_BPF
        } else {
            active_eng
        };
        if eng != was_eng || (eng == ENG_TPROXY && tp_port != active_tp_port) {
            // the engine (or TPROXY listener port) changed: rebuild cleanly
            self.hold_traffic();
            self.stop_xray();
            let r = self.start_xray();
            self.release_traffic();
            return r;
        }
        if eng == ENG_TUN {
            self.root_direct_window(true); // uid 0 keeps the real network
            self.install_tun_blackhole(); // fail closed for everyone else
        } else if eng == ENG_TPROXY {
            self.root_direct_window(true); // keep uid 0 direct
        }
        self.kill_tracked_xray();
        self.kill_stale_pidfile();
        self.sysdns_detach(false);
        self.xlog.save(&self.paths.xray_log_file());
        self.xlog.flush();
        let (pid, dns_fd) = match self.spawn_xray() {
            Ok(v) => v,
            Err(_) => {
                self.state.lock().unwrap().xray_pid = 0;
                self.sysdns_detach(true);
                if eng != ENG_BPF {
                    self.root_direct_window(false);
                }
                return -1;
            }
        };
        self.sysdns_attach(dns_fd);
        self.host
            .write_file(&self.paths.pidfile(), format!("{pid}\n").as_bytes());
        self.log_msg(&format!(
            "xray reloaded with pid {pid} (engine={}, firewall/ip-rule left untouched)",
            if eng == ENG_TPROXY {
                "tproxy"
            } else if eng == ENG_BPF {
                "bpf2socks"
            } else {
                TUN_NAME
            }
        ));
        let mut rc = 0;
        if eng == ENG_TUN {
            rc = self.configure_tun_iface();
            self.root_direct_window(false);
        } else if eng == ENG_TPROXY {
            self.root_direct_window(false);
        } else if !self.bpf_running_with(token.as_deref().unwrap_or("")) {
            rc = if self.apply_routing_rules() != 0 {
                -1
            } else {
                0
            };
        }
        if rc < 0 {
            return -1;
        }
        self.enabled_set(true);
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_extras_match_c_contract_and_order() {
        let e = xray_env_extras(Some(7), Some(11), Some(13), Some(17));
        assert_eq!(
            e,
            vec![
                ("XRAY_TUN_FD".to_string(), "7".to_string()),
                (
                    "XRAY_LOCATION_ASSET".to_string(),
                    "/proc/self/fd/11".to_string()
                ),
                ("MV_DNS_SYSTEM_FD".to_string(), "13".to_string()),
                ("MV_FAKEDNS_MAPS_FD".to_string(), "17".to_string()),
            ]
        );
        let e = xray_env_extras(None, None, Some(3), None);
        assert_eq!(e, vec![("MV_DNS_SYSTEM_FD".to_string(), "3".to_string())]);
        assert!(xray_env_extras(None, None, None, None).is_empty());
    }

    #[test]
    fn wait_status_conversion() {
        assert_eq!(describe_wait_status(-1), ("unknown", -1));
        assert_eq!(describe_wait_status(0), ("status", 0));
    }

    #[test]
    fn start_crash_stop_lifecycle_with_fake_host() {
        use crate::netlink::{FakeNetlink, NetlinkBackend};
        use crate::service::iface::tests::test_daemon_with_reaper;
        use crate::service::runtime::{seed_kernel, FakeHost};
        use crate::xtables::FakeKernel;
        use std::sync::Arc;
        let root = std::env::temp_dir().join(format!("mv2r_xray_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let net = Arc::new(FakeNetlink::new());
        net.add_link("lo", 1, true);
        net.add_link("wlan0", 2, true);
        net.add_link(TUN_NAME, 9, false);
        net.with_state(|s| s.default_table = 1002);
        net.route_add_default(crate::netlink::AF_INET, 1002, "wlan0", None, 0);
        let kernel = Arc::new(FakeKernel::new());
        seed_kernel(&kernel);
        let host = Arc::new(FakeHost::new());
        let (d, sink, reaper) = test_daemon_with_reaper(&r, net.clone(), kernel, host.clone());
        d.state.lock().unwrap().real_iface = "wlan0".into();
        d.state.lock().unwrap().real_iface_at = 100000;
        crate::service::util::write_file(&d.paths.config_file(), b"{\"inbounds\":[]}").unwrap();
        assert_eq!(d.start_xray(), 0);
        assert!(d.tracker.running("xray"));
        let launch = host.state.lock().unwrap().xray_launches.clone();
        assert_eq!(launch.len(), 1);
        assert_eq!(launch[0].argv[0], format!("{}/bin/xray", d.paths.moddir));
        assert_eq!(
            &launch[0].argv[1..],
            &["run", "-c", "stdin:", "-format", "json"]
        );
        assert!(launch[0].use_tun);
        assert_eq!(launch[0].tun_name, TUN_NAME);
        assert_eq!(launch[0].config_path, d.paths.config_file());
        assert!(sink
            .text()
            .contains("xray (tun=xraytun0) started with pid 4100"));
        assert!(util::exists(&d.paths.pidfile()));
        assert!(util::exists(&d.paths.enabled_flag()));
        assert!(net.if_nametoindex(TUN_NAME) != 0);
        // crash simulation via reaper callback
        reaper.exit(4100, 0);
        assert!(d.tracker.crashed("xray"));
        assert!(sink.text().contains("xray pid 4100 exited (status 0)"));
        // stop clears everything and logs
        assert_eq!(d.stop_xray(), 0);
        assert!(!d.tracker.running("xray"));
        assert!(!d.tracker.crashed("xray"));
        assert!(!util::exists(&d.paths.pidfile()));
        assert!(!util::exists(&d.paths.enabled_flag()));
        assert!(sink.text().contains("xray stopped"));
        // reload path (soft restart) launches again and returns 0
        assert_eq!(d.restart_xray(), 0);
        assert!(d.tracker.running("xray"));
        assert!(sink.text().contains("xray reloaded with pid 4100"));
        assert_eq!(d.stop_xray(), 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tproxy_engine_start_restart_stop() {
        use crate::netlink::{FakeNetlink, NetlinkBackend};
        use crate::service::iface::tests::{base64, test_daemon_with_reaper};
        use crate::service::runtime::{seed_kernel, FakeHost};
        use crate::xtables::FakeKernel;
        let root = std::env::temp_dir().join(format!("mv2r_xray_tp_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let _ = std::fs::remove_dir_all(&root);
        let net = Arc::new(FakeNetlink::new());
        net.add_link("lo", 1, true);
        net.add_link("wlan0", 2, true);
        net.with_state(|s| s.default_table = 1002);
        net.route_add_default(crate::netlink::AF_INET, 1002, "wlan0", None, 0);
        let kernel = Arc::new(FakeKernel::new());
        seed_kernel(&kernel);
        let host = Arc::new(FakeHost::new());
        let (d, sink, _reaper) =
            test_daemon_with_reaper(&r, net.clone(), kernel.clone(), host.clone());
        d.state.lock().unwrap().real_iface = "wlan0".into();
        d.state.lock().unwrap().real_iface_at = 100_000;
        crate::service::util::write_file(
            &d.paths.settings_file(),
            base64(br#"{"enableIPv6":false,"allowTether":false}"#).as_bytes(),
        )
        .unwrap();
        let cfg = |port: i32| {
            format!(
                r#"{{"inbounds":[{{"tag":"tun-in","protocol":"dokodemo-door","port":{port},"streamSettings":{{"sockopt":{{"tproxy":"tproxy"}}}}}}]}}"#
            )
        };
        crate::service::util::write_file(&d.paths.config_file(), cfg(810).as_bytes()).unwrap();
        assert_eq!(d.start_xray(), 0);
        assert!(
            sink.text()
                .contains("xray (tproxy=:810) started with pid 4100"),
            "{}",
            sink.text()
        );
        {
            let launches = host.state.lock().unwrap().xray_launches.clone();
            assert_eq!(launches.len(), 1);
            assert!(!launches[0].use_tun);
            assert_eq!(launches[0].tun_name, TUN_NAME);
        }
        assert_eq!(d.state.lock().unwrap().active_eng, ENG_TPROXY);
        assert_eq!(d.state.lock().unwrap().active_tp_port, 810);
        assert!(d.tp.lock().unwrap().active);

        // Same engine + port: soft reload keeps the firewall, window uid 0.
        assert_eq!(d.restart_xray(), 0);
        assert!(
            sink.text().contains(
                "xray reloaded with pid 4100 (engine=tproxy, firewall/ip-rule left untouched)"
            ),
            "{}",
            sink.text()
        );
        assert!(sink
            .text()
            .contains("soft restart: uid 0 uses the network directly"));
        assert!(sink
            .text()
            .contains("soft restart: uid 0 back under normal routing"));
        assert!(d.tp.lock().unwrap().active);

        // Listener port changed: full stop/start rebuild.
        crate::service::util::write_file(&d.paths.config_file(), cfg(811).as_bytes()).unwrap();
        assert_eq!(d.restart_xray(), 0);
        assert!(sink.text().contains("xray stopped"));
        assert!(
            sink.text()
                .contains("xray (tproxy=:811) started with pid 4100"),
            "{}",
            sink.text()
        );
        assert_eq!(d.state.lock().unwrap().active_tp_port, 811);
        assert_eq!(d.tp.lock().unwrap().port, 811);
        assert!(sink.text().contains("tproxy: applied on port 811"));

        assert_eq!(d.stop_xray(), 0);
        assert!(!d.tp.lock().unwrap().active);
        assert_eq!(d.state.lock().unwrap().active_eng, ENG_TUN);
        assert_eq!(d.state.lock().unwrap().active_tp_port, 0);
        let _ = std::fs::remove_dir_all(&root);
    }
}
