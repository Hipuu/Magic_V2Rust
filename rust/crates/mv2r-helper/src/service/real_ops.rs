//! [`ServiceOps`] implementation backed by the real [`Daemon`] runtime:
//! wires every control verb, monitor and boot/shutdown hook to the ported
//! modules.

use std::io::Write;
use std::sync::Arc;

use crate::service::control::{OpsError, OpsResult, ServiceOps};
use crate::service::runtime::Daemon;

/// Production operations table.
pub struct RealOps {
    pub daemon: Arc<Daemon>,
}

impl RealOps {
    pub fn new(daemon: Arc<Daemon>) -> Self {
        Self { daemon }
    }
}

impl ServiceOps for RealOps {
    fn real_iface_refresh(&self) -> OpsResult {
        self.daemon.real_iface_refresh();
        Ok(())
    }
    fn refresh_uid_rule(&self) -> OpsResult {
        self.daemon.refresh_uid_rule();
        Ok(())
    }
    fn dns_refresh_prepare(&self) -> OpsResult {
        self.daemon.dns_refresh_prepare();
        Ok(())
    }
    fn start_xray(&self) -> OpsResult {
        if self.daemon.start_xray() == 0 {
            Ok(())
        } else {
            Err(OpsError::Failed(-1))
        }
    }
    fn stop_xray(&self) -> OpsResult {
        self.daemon.stop_xray();
        Ok(())
    }
    fn restart_xray(&self) -> OpsResult {
        if self.daemon.restart_xray() == 0 {
            Ok(())
        } else {
            Err(OpsError::Failed(-1))
        }
    }
    fn hold_traffic(&self) -> OpsResult {
        self.daemon.hold_traffic();
        Ok(())
    }
    fn release_traffic(&self) -> OpsResult {
        self.daemon.release_traffic();
        Ok(())
    }
    fn webui_rules_sync(&self) -> OpsResult {
        self.daemon.webui_rules_sync();
        Ok(())
    }
    fn iface_monitor_start(&self) -> OpsResult {
        self.daemon.iface_monitor_start();
        Ok(())
    }
    fn iface_monitor_stop(&self) -> OpsResult {
        self.daemon.iface_monitor_stop();
        Ok(())
    }
    fn apps_monitor_start(&self) -> OpsResult {
        self.daemon.apps_monitor_start();
        Ok(())
    }
    fn apps_monitor_stop(&self) -> OpsResult {
        self.daemon.apps_monitor_stop();
        Ok(())
    }
    fn latency_monitor_start(&self) -> OpsResult {
        self.daemon.latency_monitor_start();
        Ok(())
    }
    fn latency_monitor_stop(&self) -> OpsResult {
        self.daemon.latency_monitor_stop();
        Ok(())
    }
    fn traffic_poll(&self, counting: bool) -> OpsResult {
        let rc = self.daemon.traffic_poll(counting);
        if rc < 0 {
            Err(OpsError::Failed(rc))
        } else {
            Ok(())
        }
    }
    fn traffic_ctl_cmd(&self, cmd: &str) -> OpsResult {
        let rc = self.daemon.traffic_ctl_cmd(cmd);
        if rc < 0 {
            Err(OpsError::Failed(rc))
        } else {
            Ok(())
        }
    }
    fn traffic_reset(&self) -> OpsResult {
        self.daemon.traffic_reset();
        Ok(())
    }
    fn traffic_set(&self, on: bool) -> OpsResult {
        let rc = self.daemon.traffic_set(on);
        if rc < 0 {
            Err(OpsError::Failed(rc))
        } else {
            Ok(())
        }
    }
    fn get_active_interface(&self) -> OpsResult<String> {
        match self.daemon.get_active_interface() {
            Some(s) => Ok(s),
            None => Err(OpsError::Failed(-1)),
        }
    }
    fn ip_hunt_reset(&self) -> OpsResult {
        self.daemon.ip_hunt_reset();
        Ok(())
    }
    fn check_ip_hunter(&self, iface: &str) -> OpsResult {
        self.daemon.check_ip_hunter(iface);
        Ok(())
    }
    fn sub_update_start(&self) -> OpsResult {
        self.daemon.sub_update_start();
        Ok(())
    }
    fn sub_update_stop(&self) -> OpsResult {
        self.daemon.sub_update_stop();
        Ok(())
    }
    fn webui_start(&self) -> OpsResult {
        self.daemon.webui_start();
        Ok(())
    }
    fn webui_stop(&self) -> OpsResult {
        self.daemon.webui_stop();
        Ok(())
    }
    fn ensure_exclude_app_chain(&self) -> OpsResult {
        self.daemon.ensure_exclude_app_chain();
        Ok(())
    }
    fn traffic_ctl_apply(&self) -> OpsResult {
        self.daemon.traffic_ctl_apply();
        Ok(())
    }
    fn traffic_autostart(&self) -> OpsResult {
        self.daemon.traffic_autostart();
        Ok(())
    }
    fn traffic_ctl_remove(&self) -> OpsResult {
        self.daemon.traffic_ctl_remove();
        Ok(())
    }
    fn traffic_remove(&self) -> OpsResult {
        self.daemon.traffic_remove();
        Ok(())
    }
    fn remove_uid_rule(&self) -> OpsResult {
        self.daemon.remove_uid_rule();
        Ok(())
    }
    fn remove_backup_rule(&self) -> OpsResult {
        self.daemon.remove_backup_rule();
        Ok(())
    }
    fn print_netinfo(&self) -> OpsResult {
        let s = self.daemon.format_netinfo();
        let mut out = std::io::stdout();
        let _ = out.write_all(s.as_bytes());
        let _ = out.flush();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{FakeNetlink, NetlinkBackend};
    use crate::paths::TUN_NAME;
    use crate::service::control::ServiceCore;
    use crate::service::iface::tests::test_daemon_with_reaper;
    use crate::service::runtime::{seed_kernel, FakeHost};
    use crate::service::util;
    use crate::xtables::FakeKernel;

    #[test]
    fn real_ops_control_flow_start_reapply_stop_traffic_monitors() {
        let root = std::env::temp_dir().join(format!("mv2r_e2e_{}", std::process::id()));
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
        let (d, sink, _reaper) =
            test_daemon_with_reaper(&r, net.clone(), kernel.clone(), host.clone());
        d.state.lock().unwrap().real_iface = "wlan0".into();
        d.state.lock().unwrap().real_iface_at = 100000;
        host.with_state(|s| {
            s.app_main.push_back((true, "wlan0\n".into()));
        });
        // settings: IPv6 off, LAN bypass default empty
        let settings = crate::service::iface::tests::base64(br#"{"enableIPv6":false}"#);
        util::write_file(&d.paths.settings_file(), settings.as_bytes()).unwrap();
        util::write_file(&d.paths.config_file(), b"{\"inbounds\":[]}").unwrap();
        let core = ServiceCore::new(
            d.paths.clone(),
            d.log.clone(),
            d.tracker.clone(),
            d.xlog.clone(),
            Arc::new(RealOps::new(d.clone())),
            d.clock.clone(),
        );

        // reapply applies the uid rule
        let out = core.do_job("reapply");
        assert_eq!(out.rc, 0);
        assert_eq!(
            net.uid_rule_table(crate::netlink::AF_INET, 1000, 9999),
            1002
        );
        assert!(sink.text().contains("re-applying uid rule"));

        // start runs boot-equivalent routing and records the pid/flag files
        let out = core.do_job("start");
        assert_eq!(out.rc, 0, "{:?}", out);
        assert_eq!(out.lines(), vec![(b'o', "started".to_string())]);
        assert!(d.tracker.running("xray"));
        assert!(util::exists(&d.paths.pidfile()));
        assert!(util::exists(&d.paths.enabled_flag()));
        assert!(net.rule_exists(
            crate::netlink::AF_INET,
            1010,
            true,
            crate::paths::PROXY_MARK,
            100
        ));
        let tx =
            crate::xtables::IptTx::begin(kernel.as_ref(), crate::xtables::Family::V4, "mangle")
                .unwrap();
        assert_eq!(
            tx.check(
                "OUTPUT",
                &crate::xtables::IptSpec {
                    target: crate::xtables::Target::Jump,
                    jump_chain: Some("XRAY_MARK".into()),
                    ..Default::default()
                }
            ),
            0
        );
        drop(tx);

        // traffic polling writes the report; device control verbs work
        assert_eq!(
            core.do_job("traffic_poll").lines(),
            vec![(b'o', "ok".to_string())]
        );
        assert!(util::exists(&d.paths.traffic_file()));
        assert_eq!(
            core.do_job("traffic_block 02:11:22:33:44:55").lines(),
            vec![(b'o', "ok".to_string())]
        );
        assert_eq!(
            core.do_job("traffic_limit 02:11:22:33:44:55 5000").lines(),
            vec![(b'o', "ok".to_string())]
        );
        assert_eq!(core.do_job("traffic_stop").rc, 0);
        assert!(util::exists(&d.data_path("traffic_off")));
        assert_eq!(core.do_job("traffic_start").rc, 0);

        // monitors start/stop (apps + iface + latency) via RealOps
        assert_eq!(core.do_job("start_monitor_apps").rc, 0);
        assert_eq!(core.do_job("stop_monitor_apps").rc, 0);
        assert!(sink.text().contains("apps monitor stopped"));
        assert_eq!(core.do_job("start_monitor").rc, 0);
        assert_eq!(core.do_job("stop_monitor").rc, 0);
        assert!(sink.text().contains("interface monitor stopped"));
        assert_eq!(core.do_job("stop_monitor_latency").rc, 0);
        assert!(sink.text().contains("latency monitor stopped"));

        // reload swaps xray without stopping routing; restart stop+starts
        let out = core.do_job("reload");
        assert_eq!(out.rc, 0);
        assert_eq!(out.lines(), vec![(b'o', "reloaded".to_string())]);
        assert!(d.tracker.running("xray"));
        let out = core.do_job("restart");
        assert_eq!(out.rc, 0);
        assert_eq!(out.lines(), vec![(b'o', "restarted".to_string())]);

        // status words
        let st = core.verb_status();
        assert_eq!(st.rc, 0);
        assert_eq!(st.lines(), vec![(b'o', "running".to_string())]);

        // stop tears everything down
        let out = core.do_job("stop");
        assert_eq!(out.lines(), vec![(b'o', "stopped".to_string())]);
        assert!(!d.tracker.running("xray"));
        assert!(!util::exists(&d.paths.pidfile()));
        let st = core.verb_status();
        assert_eq!(st.rc, 1);
        assert_eq!(st.lines(), vec![(b'o', "stopped".to_string())]);

        // cleanup traffic control so temp dir removal is clean
        let _ = core.do_job("traffic_ctl_remove");
        let _ = std::fs::remove_dir_all(&root);
    }
}
