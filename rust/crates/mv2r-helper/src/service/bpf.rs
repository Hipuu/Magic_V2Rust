//! Root engine "bpf2socks": config token detection, bridge config, lifecycle.
//! Ported from `native/jni/service/bpf.c`.

use std::sync::Arc;

use crate::netlink::AF_INET6;
use crate::paths::{CONFIG_NAME, MV_XRAY_BPF_GID, MV_XRAY_UID, TUN_ADDR};
use crate::service::runtime::Daemon;
use crate::service::util;

pub const BPF_SOCKS_PORT: u16 = 809;
pub const BPF_PIN_DIR: &str = "/sys/fs/bpf/magicv2ray";
pub const BPF_PORT: u16 = 65532;
pub const BPF_MAX_UIDS: usize = 1024;
pub const BPF_TOKEN6: &str = "fd7a:7374:6572:6973::";

/// `bpf_policy` argument of `bpf_start`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BpfPolicy {
    pub ifaces: Vec<String>,
    pub skip4: Vec<String>,
    pub skip6: Vec<String>,
    pub hotspot: Vec<String>,
    pub ipv6: bool,
}

/// `bpf_config_token` parser: finds `"__asterisk_flow_v1"` then `"pass"`
/// then the first `:`/`"` pair and requires 32 lowercase hex chars + `"`.
pub fn config_token_from_text(s: &[u8]) -> Option<String> {
    let needle = b"\"__asterisk_flow_v1\"";
    let p = find_sub(s, 0, needle)?;
    let mut q = find_sub(s, p, b"\"pass\"")?;
    let colon = s[q + 6..].iter().position(|&b| b == b':')? + q + 6;
    q = colon;
    let quote = s[q..].iter().position(|&b| b == b'"')? + q;
    let start = quote + 1;
    if start + 33 > s.len() {
        return None;
    }
    if !s[start..start + 32]
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return None;
    }
    if s[start + 32] != b'"' {
        return None;
    }
    Some(String::from_utf8_lossy(&s[start..start + 32]).into_owned())
}

fn find_sub(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || from >= hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| from + i)
}

fn json_list(f: &mut String, key: &str, v: &[String]) {
    f.push_str(&format!("  \"{key}\": ["));
    for (i, item) in v.iter().enumerate() {
        if item.contains('"') || item.contains('\\') {
            continue;
        }
        if i > 0 {
            f.push(',');
        }
        f.push_str(&format!("\"{item}\""));
    }
    f.push_str("],\n");
}

/// Renders the bridge JSON config exactly like `write_config`.
pub fn render_bpf_config(token: &str, p: &BpfPolicy, excluded_uids: &[u32]) -> String {
    let mut f = String::new();
    f.push_str("{\n  \"version\": 1,\n  \"socksHost\": \"");
    f.push_str(TUN_ADDR);
    f.push_str(&format!("\",\n  \"socksPort\": {BPF_SOCKS_PORT},\n"));
    f.push_str(&format!("  \"flowMetadataToken\": \"{token}\",\n"));
    f.push_str(&format!(
        "  \"bridgeListenAddress\": \"0.0.0.0\",\n  \"bridgePort\": {BPF_PORT},\n"
    ));
    f.push_str(&format!(
        "  \"pinnedObjectDir\": \"{BPF_PIN_DIR}\",\n  \"cgroupPath\": \"/sys/fs/cgroup\",\n"
    ));
    f.push_str("  \"enableIpv6\": true,\n  \"enableDnsHijack\": true,\n");
    json_list(&mut f, "ignoredInterfaces", &p.ifaces);
    json_list(&mut f, "bypassPrivateCidrsV4", &p.skip4);
    json_list(&mut f, "bypassPrivateCidrsV6", &p.skip6);
    if !p.hotspot.is_empty() {
        json_list(&mut f, "hotspotInterfaces", &p.hotspot);
    }
    f.push_str(&format!(
        "  \"policy\": {{ \"mode\": 2, \"bypassUids\": [{MV_XRAY_UID},1001"
    ));
    for u in excluded_uids {
        f.push_str(&format!(",{u}"));
    }
    f.push_str("] }\n}\n");
    f
}

impl Daemon {
    /// `bpf_config_token`: Some(token) when the active config wants bpf2socks.
    pub fn bpf_config_token(&self) -> Option<String> {
        let path = self.ov_path(CONFIG_NAME, &self.paths.config_file());
        let b = self.host.read_file(&path, (4 << 20) - 1)?;
        if b.is_empty() {
            return None;
        }
        config_token_from_text(&b)
    }

    fn bpf_token6_route(&self, on: bool, ipv6: bool) {
        let Ok(a) = BPF_TOKEN6.parse::<std::net::Ipv6Addr>() else {
            return;
        };
        let a: std::net::IpAddr = a.into();
        if !on {
            self.net.route_del_local(AF_INET6, a, 64);
            self.net.route_del_unreach(AF_INET6, a, 64);
            return;
        }
        if !ipv6 {
            self.net.route_del_local(AF_INET6, a, 64);
            let r = self.net.route_add_unreach(AF_INET6, a, 64);
            if r < 0 {
                self.log_msg(&format!(
                    "bpf2socks: unreachable route for the IPv6 token prefix failed: {}",
                    util::strerror(-r)
                ));
            }
            return;
        }
        self.net.route_del_unreach(AF_INET6, a, 64);
        let rc = self.net.route_add_local(AF_INET6, a, 64);
        if rc < 0 {
            self.log_msg(&format!(
                "bpf2socks: local route for the IPv6 token prefix failed: {}",
                util::strerror(-rc)
            ));
        }
    }

    fn bpf_config_path(&self) -> String {
        self.run_path("bpf2socks.json")
    }

    fn bpf_pidfile(&self) -> String {
        self.run_path("bpf2socks.pid")
    }

    fn bpf_bin_path(&self) -> String {
        format!("{}/bin/bpf2socks", self.paths.moddir)
    }

    fn bpf_write_config(&self, token: &str, p: &BpfPolicy) -> bool {
        let excluded = self.exclude_uids(BPF_MAX_UIDS);
        let text = render_bpf_config(token, p, &excluded);
        let ok = self
            .host
            .write_file(&self.bpf_config_path(), text.as_bytes());
        self.log_msg(&format!("bpf2socks: {} excluded uids", excluded.len()));
        ok
    }

    fn bpf_cleanup_run(&self) {
        let cfg = self.bpf_config_path();
        if !util::exists(&cfg) {
            return;
        }
        let bin = self.bpf_bin_path();
        let argv = vec![
            bin,
            "--stop".into(),
            "--config".into(),
            cfg,
            "--pid".into(),
            self.bpf_pidfile(),
        ];
        let _ = self.host.run_process(&argv, 15000, None);
    }

    /// `bpf_stop`: stops tether filters, the bridge, cleans config/routes.
    pub fn bpf_stop(self: &Arc<Self>) {
        self.tether_stop();
        let pid = self.tracker.pid("bpf2socks");
        self.state.lock().unwrap().bpf_stopping = true;
        if pid > 1 && self.tracker.running("bpf2socks") {
            self.host.kill(pid, 15); // SIGTERM
            if !self.tracker.wait_gone(pid, 10000) {
                self.host.kill(pid, 9);
                self.tracker.wait_gone(pid, 1000);
            }
        }
        self.tracker.untrack("bpf2socks");
        self.bpf_cleanup_run();
        self.bpf_token6_route(false, false);
        self.host.remove_file(&self.bpf_config_path());
        self.state.lock().unwrap().bpf_token.clear();
    }

    /// `bpf_running_with`.
    pub fn bpf_running_with(&self, token: &str) -> bool {
        self.tracker.running("bpf2socks") && self.state.lock().unwrap().bpf_token == token
    }

    /// `bpf_start`: writes config, probes the kernel, forks the bridge.
    pub fn bpf_start(self: &Arc<Self>, token: &str, p: &BpfPolicy) -> i32 {
        let bin = self.bpf_bin_path();
        self.bpf_stop();
        let _ = util::mkdir_p(BPF_PIN_DIR, 0o700);
        if !self.bpf_write_config(token, p) {
            self.log_msg(&format!(
                "bpf2socks: cannot write {}",
                self.bpf_config_path()
            ));
            return -1;
        }
        let cfg = self.bpf_config_path();
        let probe = vec![
            bin.clone(),
            "--probe".into(),
            "--config".into(),
            cfg.clone(),
        ];
        if self.host.run_process(&probe, 30000, None) != Some(0) {
            self.log_msg(
                "bpf2socks: this kernel cannot run it (probe output above), use the TUN engine",
            );
            return -1;
        }
        self.bpf_cleanup_run();
        self.bpf_token6_route(true, p.ipv6);
        let argv = vec![
            bin,
            "--start".into(),
            "--config".into(),
            cfg,
            "--pid".into(),
            self.bpf_pidfile(),
        ];
        let log_fd = self.host.log_fd();
        let pid = match self.host.spawn_bpf(&argv, MV_XRAY_BPF_GID, log_fd) {
            Ok(p) => p,
            Err(_) => {
                self.bpf_token6_route(false, false);
                return -1;
            }
        };
        self.state.lock().unwrap().bpf_stopping = false;
        let weak = Arc::downgrade(self);
        let cb: crate::service::proc_track::ProcExitCb = Box::new(move |pid, st| {
            let stopping = weak
                .upgrade()
                .map(|d| d.state.lock().unwrap().bpf_stopping)
                .unwrap_or(true);
            if !stopping {
                if let Some(d) = weak.upgrade() {
                    d.log_msg(&format!(
                        "bpf2socks pid {pid} exited unexpectedly (status {st}): restart the engine"
                    ));
                }
            }
            crate::service::xray::notify_app_state();
        });
        if self.tracker.track_pid(pid, "bpf2socks", Some(cb)) != 0 {
            self.host.kill(pid, 9);
            self.bpf_token6_route(false, false);
            return -1;
        }
        self.host.sleep_ms(1500);
        if !self.tracker.running("bpf2socks") {
            self.log_msg("bpf2socks did not start");
            self.bpf_stop();
            return -1;
        }
        self.state.lock().unwrap().bpf_token = token.to_string();
        self.log_msg(&format!("bpf2socks started with pid {pid}"));
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::FakeNetlink;
    use crate::service::iface::tests::test_daemon_with;
    use crate::service::runtime::FakeHost;
    use crate::xtables::FakeKernel;

    #[test]
    fn token_parser_matches_c_quirks() {
        let tok = "0123456789abcdef0123456789abcdef";
        let cfg = format!(
            r#"{{"inbounds":[{{"settings":{{"clients":[{{"id":"__asterisk_flow_v1","pass":"{tok}"}}]}}}}]}}"#
        );
        assert_eq!(
            config_token_from_text(cfg.as_bytes()),
            Some(tok.to_string())
        );
        // uppercase or short token rejected
        let bad = cfg.replace(tok, &tok.to_uppercase());
        assert_eq!(config_token_from_text(bad.as_bytes()), None);
        let short = cfg.replace(tok, "0123456789abcdef");
        assert_eq!(config_token_from_text(short.as_bytes()), None);
        assert_eq!(config_token_from_text(b"hello"), None);
        // first colon after pass then first quote: a later "pass" is irrelevant
        let odd = format!(r#""__asterisk_flow_v1" "pass" : "{tok}""#);
        assert_eq!(
            config_token_from_text(odd.as_bytes()),
            Some(tok.to_string())
        );
        let bad_quote = format!(r#""__asterisk_flow_v1" "pass" : "x" "pass": "{tok}""#);
        assert_eq!(config_token_from_text(bad_quote.as_bytes()), None);
    }

    #[test]
    fn renders_bridge_config_exactly_and_escapes_quotes_like_c() {
        let p = BpfPolicy {
            ifaces: vec!["lo".into(), "bad\"if".into(), "eth0".into()],
            skip4: vec!["10.0.0.0/8".into()],
            skip6: vec!["fc00::/7".into()],
            hotspot: vec!["ap+".into()],
            ipv6: true,
        };
        let s = render_bpf_config("deadbeef", &p, &[10050, 10051]);
        let expected = "{\n  \"version\": 1,\n  \"socksHost\": \"127.17.1.3\",\n  \"socksPort\": 809,\n  \"flowMetadataToken\": \"deadbeef\",\n  \"bridgeListenAddress\": \"0.0.0.0\",\n  \"bridgePort\": 65532,\n  \"pinnedObjectDir\": \"/sys/fs/bpf/magicv2ray\",\n  \"cgroupPath\": \"/sys/fs/cgroup\",\n  \"enableIpv6\": true,\n  \"enableDnsHijack\": true,\n  \"ignoredInterfaces\": [\"lo\",\"eth0\"],\n  \"bypassPrivateCidrsV4\": [\"10.0.0.0/8\"],\n  \"bypassPrivateCidrsV6\": [\"fc00::/7\"],\n  \"hotspotInterfaces\": [\"ap+\"],\n  \"policy\": { \"mode\": 2, \"bypassUids\": [9999,1001,10050,10051] }\n}\n";
        assert_eq!(s, expected);
    }

    #[test]
    fn bpf_start_probes_config_and_fails_when_not_running() {
        let root = std::env::temp_dir().join(format!("mv2r_bpf_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let net = Arc::new(FakeNetlink::new());
        let kernel = Arc::new(FakeKernel::new());
        let host = Arc::new(FakeHost::new());
        let (d, sink) = test_daemon_with(&r, net.clone(), kernel, host.clone());
        // probe exits 1 -> start fails with C message
        host.with_state(|s| {
            s.processes.push_back(Some(1));
        });
        let p = BpfPolicy::default();
        assert_eq!(d.bpf_start("tok", &p), -1);
        assert!(sink.text().contains(
            "bpf2socks: this kernel cannot run it (probe output above), use the TUN engine"
        ));
        // probe 0: bridge starts (fake reaper reports it running)
        host.with_state(|s| {
            s.processes.clear();
            s.processes.push_back(Some(0)); // probe
            s.processes.push_back(Some(0)); // cleanup
            s.processes.push_back(Some(0)); // stop run in bpf_stop
        });
        assert_eq!(d.bpf_start("tok", &p), 0);
        assert!(sink.text().contains("bpf2socks started with pid"));
        assert!(!sink.text().contains("not start"));
        d.bpf_stop();
        assert!(host
            .state
            .lock()
            .unwrap()
            .bpf_launches
            .iter()
            .any(|(argv, gid, _)| argv[1] == "--start" && *gid == MV_XRAY_BPF_GID));
        let _ = std::fs::remove_dir_all(&root);
    }
}
