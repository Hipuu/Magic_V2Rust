//! Traffic Monitor daemon side, ported from `native/jni/service/traffic.c`
//! (sysfs counters, netlink neighbours, report file, on/off, device control).
//! Table-image editing helpers live in [`crate::xtables::traffic`].

use crate::netlink::{AF_INET, AF_INET6};
use crate::service::runtime::Daemon;
use crate::service::util;
use crate::xtables::traffic::{
    self as xt, CtlAction, CtlState, Neighbour, TrafficClient, CTL_CHAIN, CTL_MAX, RX_CHAIN,
    TM_CHAIN,
};
use crate::xtables::{Family, IptTx};

pub const TM_MAX_NEIGH: usize = 512;
pub const TRAFFIC_OFF_NAME: &str = "traffic_off";
pub const CTL_STATE_NAME: &str = "traffic_ctl";

fn mac_text(m: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}

impl Daemon {
    fn traffic_off_file(&self) -> String {
        self.data_path(TRAFFIC_OFF_NAME)
    }

    fn ctl_state_file(&self) -> String {
        self.data_path(CTL_STATE_NAME)
    }

    fn read_stat_if(&self, ifn: &str, name: &str) -> i64 {
        let path = format!("/sys/class/net/{ifn}/statistics/{name}");
        match self.host.read_file(&path, 40) {
            Some(b) if !b.is_empty() => util::c_atol(&String::from_utf8_lossy(&b)),
            _ => -1,
        }
    }

    fn read_stat(&self, name: &str) -> i64 {
        self.read_stat_if(crate::paths::TUN_NAME, name)
    }

    fn traffic_enabled(&self) -> bool {
        !util::exists(&self.traffic_off_file())
    }

    fn ctl_load(&self) -> CtlState {
        match std::fs::read_to_string(self.ctl_state_file()) {
            Ok(text) => CtlState::load(&text),
            Err(_) => CtlState::default(),
        }
    }

    fn atomic_write(path: &str, data: &[u8]) -> i32 {
        let tmp = format!("{path}.tmp");
        if let Err(e) = util::write_file(&tmp, data) {
            return -e;
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return -util::errno_of(e);
        }
        0
    }

    fn ctl_save(&self, s: &CtlState) -> i32 {
        Self::atomic_write(&self.ctl_state_file(), s.save().as_bytes())
    }

    fn neighbours(&self, fam: Family) -> Vec<Neighbour> {
        let raw_fam = if fam == Family::V4 { AF_INET } else { AF_INET6 };
        match self.net.neigh_list(raw_fam, TM_MAX_NEIGH) {
            Ok(v) => v
                .into_iter()
                .map(|n| Neighbour {
                    addr: n.addr,
                    mac: if n.has_mac { Some(n.mac) } else { None },
                    state: n.state as u32,
                    ifindex: n.ifindex,
                })
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    fn known_macs(&self) -> Vec<String> {
        let mut nb = self.neighbours(Family::V4);
        nb.extend(self.neighbours(Family::V6));
        let mut v = xt::known_macs(&nb);
        if v.len() > CTL_MAX {
            v.truncate(CTL_MAX);
        }
        v
    }

    fn ctl_apply(
        &self,
        refresh: Option<&str>,
        refresh_default: bool,
        mut rep: Option<&mut String>,
    ) {
        let s = self.ctl_load();
        let known = self.known_macs();
        for fam in [Family::V4, Family::V6] {
            let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), fam, "mangle") else {
                continue;
            };
            let stats = xt::ctl_family(&mut t, &s, &known, refresh, refresh_default);
            if let Some(r) = rep.as_deref_mut() {
                for st in &stats {
                    if st.quota {
                        r.push_str(&format!(
                            "Q {} {} {}\n",
                            if fam == Family::V4 { 4 } else { 6 },
                            st.mac,
                            st.quota_left
                        ));
                    }
                }
            }
            let rc = t.commit(self.kernel.as_ref());
            if rc < 0 {
                self.log_msg(&format!(
                    "traffic: control v{} commit failed: {}",
                    if fam == Family::V4 { 4 } else { 6 },
                    util::strerror(-rc)
                ));
            }
        }
    }

    /// `traffic_ctl_apply` (service start).
    pub fn traffic_ctl_apply(&self) {
        let s = self.ctl_load();
        if !s.blocked.is_empty() || !s.limits.is_empty() || s.all != 0 {
            self.ctl_apply(None, false, None);
        }
    }

    /// `traffic_ctl_remove` (service shutdown; saved settings stay).
    pub fn traffic_ctl_remove(&self) {
        for fam in [Family::V4, Family::V6] {
            let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), fam, "mangle") else {
                continue;
            };
            xt::ctl_remove_tx(&mut t);
            let _ = t.commit(self.kernel.as_ref());
        }
    }

    fn memo_put(&self, ip: &str, mac: &[u8; 6]) {
        let mut st = self.state.lock().unwrap();
        if let Some(e) = st.traffic_memo.iter_mut().find(|(i, _)| i == ip) {
            e.1 = *mac;
            return;
        }
        if st.traffic_memo.len() < TM_MAX_NEIGH {
            st.traffic_memo.push((ip.to_string(), *mac));
        }
    }

    fn reset_mac_counters(&self, mac: &str) {
        let memo = self.state.lock().unwrap().traffic_memo.clone();
        for fam in [Family::V4, Family::V6] {
            let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), fam, "mangle") else {
                continue;
            };
            for (ip, m) in &memo {
                if mac_text(m) == mac && ip.contains(':') == (fam == Family::V6) {
                    t.zero_src(TM_CHAIN, ip);
                    t.zero_dst(RX_CHAIN, ip);
                }
            }
            let raw_fam = if fam == Family::V4 { AF_INET } else { AF_INET6 };
            if let Ok(list) = self.net.neigh_list(raw_fam, TM_MAX_NEIGH) {
                for n in list {
                    if n.has_mac && mac_text(&n.mac) == mac {
                        t.zero_src(TM_CHAIN, &n.addr);
                        t.zero_dst(RX_CHAIN, &n.addr);
                    }
                }
            }
            let _ = t.commit(self.kernel.as_ref());
        }
    }

    /// `traffic_ctl_cmd`: block / unblock / limit / limit_all / reset_mac.
    pub fn traffic_ctl_cmd(&self, cmd: &str) -> i32 {
        let mut s = self.ctl_load();
        let action = match xt::ctl_cmd(&mut s, cmd) {
            Ok(a) => a,
            Err(e) => return e,
        };
        match &action {
            CtlAction::Apply { .. } => {
                let rc = self.ctl_save(&s);
                if rc < 0 {
                    return rc;
                }
                if let CtlAction::Apply {
                    refresh,
                    refresh_default,
                } = action
                {
                    self.ctl_apply(refresh.as_deref(), refresh_default, None);
                }
            }
            CtlAction::ResetMac { mac } => {
                let mac = mac.clone();
                self.reset_mac_counters(&mac);
                self.ctl_apply(Some(&mac), false, None);
            }
        }
        0
    }

    fn family_pass(&self, fam: Family, rep: &mut String, upstream: &str, ifaces: &mut Vec<String>) {
        let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), fam, "mangle") else {
            rep.push_str(&format!("E {}\n", if fam == Family::V4 { 4 } else { 6 }));
            return;
        };
        let nb = self.neighbours(fam);
        for n in &nb {
            if let (Some(m), true) = (n.mac, n.state & (xt::NUD_INCOMPLETE | xt::NUD_FAILED) == 0) {
                self.memo_put(&n.addr, &m);
            }
        }
        let net = self.net.clone();
        let clients: Vec<TrafficClient> =
            xt::collect_clients(fam, &nb, upstream, |idx| net.if_indextoname(idx));
        let fp = xt::family_pass(&mut t, &clients, ifaces);
        for r in &fp.upload {
            if !r.any && !xt::is_group_addr(fam, &r.src) {
                rep.push_str(&format!("R {} {} {}\n", r.src, r.pkts, r.bytes));
            }
        }
        for r in &fp.download {
            if !r.any_dst && !xt::is_group_addr(fam, &r.dst) {
                rep.push_str(&format!("D {} {} {}\n", r.dst, r.pkts, r.bytes));
            }
        }
        for c in &clients {
            if let Some(e) = nb.iter().find(|n| n.addr == c.ip) {
                if let Some(m) = e.mac {
                    rep.push_str(&format!("M {} {}\n", e.addr, mac_text(&m)));
                }
            }
        }
        let rc = t.commit(self.kernel.as_ref());
        if rc < 0 {
            self.log_msg(&format!(
                "traffic: v{} commit failed: {}",
                if fam == Family::V4 { 4 } else { 6 },
                util::strerror(-rc)
            ));
            rep.push_str(&format!("E {}\n", if fam == Family::V4 { 4 } else { 6 }));
        }
    }

    /// `traffic_poll(counting)`: rewrites `run/traffic` atomically.
    pub fn traffic_poll(&self, counting: bool) -> i32 {
        let file = self.paths.traffic_file();
        let tmp = format!("{file}.tmp");
        let mut out = match std::fs::File::create(&tmp) {
            Ok(f) => f,
            Err(e) => return -util::errno_of(e),
        };
        let f = &mut out;
        let tx = self.read_stat("tx_bytes");
        let rx = self.read_stat("rx_bytes");
        let mut rep = format!("T {tx} {rx}\n");
        let on = self.traffic_enabled();
        rep.push_str(&format!("O {}\n", if on { 1 } else { 0 }));
        let cs = self.ctl_load();
        rep.push_str(&cs.save());
        if counting {
            if on {
                let upstream = self.get_upstream_interface().unwrap_or_default();
                let mut ifaces: Vec<String> = Vec::new();
                self.family_pass(Family::V4, &mut rep, &upstream, &mut ifaces);
                self.family_pass(Family::V6, &mut rep, &upstream, &mut ifaces);
                for i in &ifaces {
                    rep.push_str(&format!(
                        "H {} {} {}\n",
                        i,
                        self.read_stat_if(i, "rx_bytes"),
                        self.read_stat_if(i, "tx_bytes")
                    ));
                }
            }
            if !cs.blocked.is_empty() || !cs.limits.is_empty() || cs.all != 0 {
                self.ctl_apply(None, false, Some(&mut rep));
            }
        }
        use std::io::Write;
        if let Err(e) = f.write_all(rep.as_bytes()).and_then(|_| f.flush()) {
            let rc = -util::errno_of(e);
            let _ = std::fs::remove_file(&tmp);
            return rc;
        }
        drop(out);
        if let Err(e) = std::fs::rename(&tmp, &file) {
            let _ = std::fs::remove_file(&tmp);
            return -util::errno_of(e);
        }
        0
    }

    /// `traffic_reset`: zeroes both counter chains.
    pub fn traffic_reset(&self) -> i32 {
        for fam in [Family::V4, Family::V6] {
            let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), fam, "mangle") else {
                continue;
            };
            xt::reset_traffic_counters(&mut t);
            let _ = t.commit(self.kernel.as_ref());
        }
        0
    }

    /// `traffic_remove`: removes hooks/chains and legacy leftovers.
    pub fn traffic_remove(&self) {
        for fam in [Family::V4, Family::V6] {
            let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), fam, "mangle") else {
                continue;
            };
            xt::remove_traffic_rules(&mut t);
            let _ = t.commit(self.kernel.as_ref());
        }
    }

    /// `traffic_set(on)`: persistent per-device counting switch.
    pub fn traffic_set(&self, on: bool) -> i32 {
        if on {
            let p = self.traffic_off_file();
            return match std::fs::remove_file(&p) {
                Ok(()) => 0,
                Err(e) => {
                    let c = util::errno_of(e);
                    if c == 2 {
                        0
                    } else {
                        -c
                    }
                }
            };
        }
        let p = self.traffic_off_file();
        match std::fs::File::create(&p) {
            Ok(_) => {}
            Err(e) => return -util::errno_of(e),
        }
        self.traffic_remove();
        0
    }

    /// `traffic_autostart` (service start).
    pub fn traffic_autostart(&self) {
        if self.traffic_enabled() {
            let _ = self.traffic_poll(true);
        }
    }

    pub(crate) fn _traffic_const_unused(&self) -> usize {
        CTL_CHAIN.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{FakeNetlink, NlNeigh};
    use crate::service::iface::tests::test_daemon_with;
    use crate::service::runtime::{seed_kernel, FakeHost};
    use crate::xtables::FakeKernel;
    use std::sync::Arc;

    fn neigh(addr: &str, mac: [u8; 6], ifindex: u32) -> NlNeigh {
        NlNeigh {
            addr: addr.into(),
            mac,
            has_mac: true,
            state: 0x02,
            ifindex,
        }
    }

    #[test]
    fn traffic_poll_renders_report_and_ctl_controls_rules() {
        let root = std::env::temp_dir().join(format!("mv2r_traffic_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let net = Arc::new(FakeNetlink::new());
        net.add_link("lo", 1, true);
        net.add_link("xraytun0", 9, true);
        net.add_link("ap0", 12, true);
        net.with_state(|s| {
            s.neighs.push((
                AF_INET,
                neigh("192.168.43.10", [0x02, 0x11, 0x22, 0x33, 0x44, 0x55], 12),
            ));
            s.neighs
                .push((AF_INET, neigh("224.0.0.1", [0x01, 0x00, 0x5e, 0, 0, 1], 12)));
            let mut bad = neigh("192.168.43.11", [0x02, 0, 0, 0, 0, 2], 12);
            bad.state = 0x01;
            s.neighs.push((AF_INET, bad));
        });
        let kernel = Arc::new(FakeKernel::new());
        seed_kernel(&kernel);
        let host = Arc::new(FakeHost::new());
        host.with_state(|s| {
            s.files.insert(
                "/sys/class/net/xraytun0/statistics/tx_bytes".into(),
                b"1234\n".to_vec(),
            );
            s.files.insert(
                "/sys/class/net/xraytun0/statistics/rx_bytes".into(),
                b"5678\n".to_vec(),
            );
            s.files.insert(
                "/sys/class/net/ap0/statistics/rx_bytes".into(),
                b"100\n".to_vec(),
            );
            s.files.insert(
                "/sys/class/net/ap0/statistics/tx_bytes".into(),
                b"200\n".to_vec(),
            );
        });
        let (d, _sink) = test_daemon_with(&r, net.clone(), kernel.clone(), host.clone());
        // settings: empty (LAN bypass default? no includeLan -> skip4 empty)
        assert_eq!(d.traffic_poll(true), 0);
        let rep = std::fs::read_to_string(d.paths.traffic_file()).unwrap();
        assert!(rep.starts_with("T 1234 5678\nO 1\n"), "{rep}");
        assert!(rep.contains("R 192.168.43.10 0 0\n"), "{rep}");
        assert!(rep.contains("D 192.168.43.10 0 0\n"), "{rep}");
        assert!(rep.contains("M 192.168.43.10 02:11:22:33:44:55\n"), "{rep}");
        assert!(rep.contains("H ap0 100 200\n"), "{rep}");
        assert!(!rep.contains("224.0.0.1"));
        assert!(!rep.contains("192.168.43.11"));

        // block a device -> state file + DROP rule in MV2R_TRAFFIC_CTL
        assert_eq!(d.traffic_ctl_cmd("block 02:11:22:33:44:55"), 0);
        let state_txt = std::fs::read_to_string(d.data_path(CTL_STATE_NAME)).unwrap();
        assert_eq!(state_txt, "B 02:11:22:33:44:55\n");
        assert_eq!(d.traffic_poll(true), 0);
        let rep = std::fs::read_to_string(d.paths.traffic_file()).unwrap();
        assert!(rep.contains("B 02:11:22:33:44:55\n"), "{rep}");
        // blocked wins over limit; unblock then limit reports Q line
        assert_eq!(d.traffic_ctl_cmd("unblock 02:11:22:33:44:55"), 0);
        assert_eq!(d.traffic_ctl_cmd("limit 02:11:22:33:44:55 100000"), 0);
        assert_eq!(d.traffic_poll(true), 0);
        let rep = std::fs::read_to_string(d.paths.traffic_file()).unwrap();
        assert!(rep.contains("L 02:11:22:33:44:55 100000\n"), "{rep}");
        assert!(rep.contains("Q 4 02:11:22:33:44:55 100000\n"), "{rep}");
        assert!(rep.contains("Q 6 02:11:22:33:44:55 100000\n"), "{rep}");
        // block again for the off-state persistence assertions below
        assert_eq!(d.traffic_ctl_cmd("block 02:11:22:33:44:55"), 0);
        assert_eq!(d.traffic_ctl_cmd("bogus x"), -22);
        assert_eq!(d.traffic_ctl_cmd("block not-a-mac"), -22);
        // off: only T/O/B/L remain and rules removed
        assert_eq!(d.traffic_set(false), 0);
        assert!(util::exists(&d.data_path(TRAFFIC_OFF_NAME)));
        assert_eq!(d.traffic_poll(true), 0);
        let rep = std::fs::read_to_string(d.paths.traffic_file()).unwrap();
        assert!(rep.contains("O 0\n"), "{rep}");
        assert!(!rep.contains("R "), "{rep}");
        assert!(rep.contains("B 02:11:22:33:44:55\n"));
        assert_eq!(d.traffic_set(true), 0);
        // reset_mac accepted
        assert_eq!(d.traffic_ctl_cmd("reset_mac 02:11:22:33:44:55"), 0);
        d.traffic_remove();
        d.traffic_ctl_remove();
        d.traffic_reset();
        let _ = std::fs::remove_dir_all(&root);
    }
}
