//! Hotspot support of the bpf2socks engine: tc filters, reply routes and the
//! forward guard. Ported from `native/jni/service/tether.c`.

use std::net::IpAddr;
use std::sync::Arc;

use crate::netlink::{NlRule, AF_INET, AF_INET6};
use crate::paths::TUN_NAME;
use crate::service::bpf::BPF_PIN_DIR;
use crate::service::runtime::{Daemon, TetherRt};
use crate::service::util;
use crate::service::worker::Worker;
use crate::xtables::{Family, IptSpec, IptTx, Target};

pub const TC_PRIO: u32 = 31990;
pub const TC_HANDLE: u32 = 0xb2a0;
pub const PROG_IN: &str = "b2s_tc_in";
pub const PROG_OUT: &str = "b2s_tc_out";
pub const REPLY_TABLE: u32 = 105;
pub const REPLY_PREF: u32 = 5027;
pub const FWD_CHAIN: &str = "MV_BPF_FWD";
pub const MAX_IF: usize = 16;
pub const MAX_RT: usize = 64;
pub const TOKEN4: &str = "127.128.0.0";
pub const TOKEN4_LEN: u8 = 9;
pub const TOKEN6: &str = "fd7a:7374:6572:6973::";
pub const TOKEN6_LEN: u8 = 64;
pub const ANDROID_TABLE_BASE: u32 = 1000;

pub const SELECTORS: &[&str] = &[
    "ap+",
    "swlan+",
    "softap+",
    "ap_br_wlan+",
    "wlan1",
    "wlan2",
    "wlan3",
    "rndis+",
    "ncm+",
    "usb+",
    "bt-pan",
    "eth1",
    "eth2",
    "p2p-+",
];

/// `sel_match`: exact name or `prefix+`.
pub fn sel_match(sel: &str, name: &str) -> bool {
    if let Some(pfx) = sel.strip_suffix('+') {
        name.starts_with(pfx)
    } else {
        sel == name
    }
}

/// `is_tether_name`.
pub fn is_tether_name(name: &str) -> bool {
    SELECTORS.iter().any(|s| sel_match(s, name))
}

/// `net_of`: network address masked to `plen` bits (16-byte buffer).
pub fn net_of(family: i32, addr: &[u8], plen: i32) -> Vec<u8> {
    let len = if family == AF_INET { 4 } else { 16 };
    let mut out = vec![0u8; 16];
    for i in 0..len.min(addr.len()) {
        let bits = plen - (i as i32) * 8;
        let mask: u8 = if bits >= 8 {
            0xff
        } else if bits <= 0 {
            0
        } else {
            (0xffu16 << (8 - bits)) as u8
        };
        out[i] = addr[i] & mask;
    }
    out
}

/// Parses addresses of one `nl_addr_show` text block into connected routes
/// (`collect_routes` in tether.c).
pub fn parse_iface_routes(show: &str, dev: &str) -> Vec<TetherRt> {
    let mut out = Vec::new();
    for line in show.lines() {
        let p = line.trim_start_matches(' ');
        let (fam, rest, max_plen) = if let Some(r) = p.strip_prefix("inet6 ") {
            if p.contains(" scope link") || p.contains(" scope host") || p.contains(" tentative") {
                continue;
            }
            (AF_INET6, r, 120)
        } else if let Some(r) = p.strip_prefix("inet ") {
            (AF_INET, r, 30)
        } else {
            continue;
        };
        let Some((ip_s, plen_s)) = rest.split_once('/') else {
            continue;
        };
        let ip_s: String = ip_s.split_whitespace().next().unwrap_or("").into();
        let plen_s: String = plen_s
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap_or("")
            .to_string();
        let Ok(plen) = plen_s.parse::<i32>() else {
            continue;
        };
        if plen <= 0 || plen > max_plen {
            continue;
        }
        let Some(ip) = crate::netlink::parse_ip(fam, &ip_s) else {
            continue;
        };
        let bytes = crate::netlink::ip_bytes(ip);
        out.push(TetherRt {
            family: fam,
            addr: net_of(fam, &bytes, plen),
            plen,
            dev: dev.to_string(),
        });
    }
    out
}

impl Daemon {
    /// `tether_selectors`.
    pub fn tether_selectors(&self) -> Vec<String> {
        SELECTORS.iter().map(|s| s.to_string()).collect()
    }

    fn reply_rule(&self, fam: i32, on: bool) {
        if on {
            let mut r = NlRule::new(fam);
            r.pref = REPLY_PREF;
            r.table = REPLY_TABLE as i32;
            let tok = if fam == AF_INET { TOKEN4 } else { TOKEN6 };
            let Some(ip) = crate::netlink::parse_ip(fam, tok) else {
                return;
            };
            r.src = Some(ip);
            r.src_len = if fam == AF_INET {
                TOKEN4_LEN
            } else {
                TOKEN6_LEN
            };
            let rc = self.net.rule_add(&r);
            if rc < 0 && rc != -17 {
                self.log_msg(&format!(
                    "tether: ip rule (family {fam}) failed: {}",
                    util::strerror(-rc)
                ));
            }
        } else {
            let mut d = NlRule::new(fam);
            d.pref = REPLY_PREF;
            self.net.rule_del_all(&d);
        }
    }

    fn tether_env_up(&self) {
        if self.state.lock().unwrap().tether_env_up {
            return;
        }
        self.reply_rule(AF_INET, true);
        self.reply_rule(AF_INET6, true);
        self.state.lock().unwrap().tether_env_up = true;
    }

    fn tether_env_down(&self) {
        self.net.route_flush_table(AF_INET, REPLY_TABLE);
        self.net.route_flush_table(AF_INET6, REPLY_TABLE);
        self.reply_rule(AF_INET, false);
        self.reply_rule(AF_INET6, false);
        let mut st = self.state.lock().unwrap();
        st.tether_rt.clear();
        st.tether_env_up = false;
    }

    fn collect_routes(&self) -> Vec<TetherRt> {
        let att = self.state.lock().unwrap().tether_att.clone();
        let mut out: Vec<TetherRt> = Vec::new();
        for a in att {
            if out.len() >= MAX_RT {
                break;
            }
            let Some(t) = self.net.addr_show(&a.name) else {
                continue;
            };
            for r in parse_iface_routes(&t, &a.name) {
                if out.len() >= MAX_RT {
                    break;
                }
                if !out.iter().any(|x| x == &r) {
                    out.push(r);
                }
            }
        }
        out
    }

    fn routes_sync(&self) {
        let cur = self.collect_routes();
        if cur == self.state.lock().unwrap().tether_rt {
            return;
        }
        self.net.route_flush_table(AF_INET, REPLY_TABLE);
        self.net.route_flush_table(AF_INET6, REPLY_TABLE);
        for r in &cur {
            let Some(ip) = crate::netlink::parse_ip(r.family, &format_ip_bytes(r)) else {
                continue;
            };
            let rc = self
                .net
                .route_add_net(r.family, REPLY_TABLE, &r.dev, ip, r.plen as u8);
            if rc < 0 {
                self.log_msg(&format!(
                    "tether: reply route on {} failed: {}",
                    r.dev,
                    util::strerror(-rc)
                ));
            }
        }
        self.state.lock().unwrap().tether_rt = cur;
    }

    fn guard_build(&self) {
        let (att, on, valid, built_on, old_sig) = {
            let st = self.state.lock().unwrap();
            (
                st.tether_att.clone(),
                st.tether_guard_on,
                st.tether_guard_valid,
                st.tether_guard_built_on,
                st.tether_guard_sig.clone(),
            )
        };
        let mut sig = String::new();
        for a in &att {
            sig.push_str(&a.name);
            sig.push(',');
        }
        if valid && built_on == on && (!on || sig == old_sig) {
            return;
        }
        for fam in [Family::V4, Family::V6] {
            let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), fam, "filter") else {
                continue;
            };
            let j = IptSpec {
                target: Target::Jump,
                jump_chain: Some(FWD_CHAIN.into()),
                ..IptSpec::default()
            };
            while t.delete("FORWARD", &j) == 0 {}
            if on {
                t.new_chain(FWD_CHAIN);
                t.flush_chain(FWD_CHAIN);
                for a in &att {
                    t.append(
                        FWD_CHAIN,
                        &IptSpec {
                            in_if: Some(a.name.clone()),
                            target: Target::Return,
                            ..IptSpec::default()
                        },
                    );
                    t.append(
                        FWD_CHAIN,
                        &IptSpec {
                            out_if: Some(a.name.clone()),
                            target: Target::Return,
                            ..IptSpec::default()
                        },
                    );
                }
                t.append(
                    FWD_CHAIN,
                    &IptSpec {
                        target: Target::Reject,
                        ..IptSpec::default()
                    },
                );
                t.insert("FORWARD", 1, &j);
            } else {
                t.flush_chain(FWD_CHAIN);
                t.delete_chain(FWD_CHAIN);
            }
            let rc = t.commit(self.kernel.as_ref());
            if rc < 0 {
                self.log_msg(&format!(
                    "tether: forward guard failed: {}",
                    util::strerror(-rc)
                ));
            }
        }
        let mut st = self.state.lock().unwrap();
        st.tether_guard_sig = sig;
        st.tether_guard_built_on = on;
        st.tether_guard_valid = true;
    }

    /// `tether_guard`: reject forwarded traffic except through attached
    /// hotspot interfaces.
    pub fn tether_guard(&self, on: bool) {
        self.state.lock().unwrap().tether_guard_on = on;
        self.state.lock().unwrap().tether_guard_valid = false;
        self.guard_build();
    }

    fn is_upstream(&self, idx: u32) -> bool {
        let tbl = ANDROID_TABLE_BASE + idx;
        self.net.table_has_default(AF_INET, tbl) || self.net.table_has_default(AF_INET6, tbl)
    }

    fn detect(&self) -> Vec<(String, u32)> {
        let mut out = Vec::new();
        for (name, idx) in self.net.list_interfaces() {
            if out.len() >= MAX_IF {
                break;
            }
            if !is_tether_name(&name) || name == TUN_NAME || self.is_upstream(idx) {
                continue;
            }
            out.push((name, idx));
        }
        out
    }

    fn prep_iface(&self, name: &str) -> (String, String) {
        let p1 = format!("/proc/sys/net/ipv4/conf/{name}/route_localnet");
        let prev1 = self
            .host
            .read_file(&p1, 8)
            .map(|b| {
                String::from_utf8_lossy(&b)
                    .trim_end_matches(['\n', ' '])
                    .to_string()
            })
            .unwrap_or_default();
        self.host.write_sysctl(&p1, "1");
        let p2 = format!("/proc/sys/net/ipv4/conf/{name}/rp_filter");
        let prev2 = self
            .host
            .read_file(&p2, 8)
            .map(|b| {
                String::from_utf8_lossy(&b)
                    .trim_end_matches(['\n', ' '])
                    .to_string()
            })
            .unwrap_or_default();
        self.host.write_sysctl(&p2, "2");
        (prev1, prev2)
    }

    fn unprep_iface(&self, name: &str, localnet_prev: &str, rpf_prev: &str) {
        if self.net.if_nametoindex(name) == 0 {
            return;
        }
        let p1 = format!("/proc/sys/net/ipv4/conf/{name}/route_localnet");
        self.host.write_sysctl(
            &p1,
            if localnet_prev.is_empty() {
                "0"
            } else {
                localnet_prev
            },
        );
        let p2 = format!("/proc/sys/net/ipv4/conf/{name}/rp_filter");
        if !rpf_prev.is_empty() {
            self.host.write_sysctl(&p2, rpf_prev);
        }
    }

    fn att_drop(&self, i: usize, detach: bool) {
        let att = self.state.lock().unwrap().tether_att.get(i).cloned();
        let Some(a) = att else { return };
        if detach && self.net.if_nametoindex(&a.name) == a.idx {
            self.detach_idx(a.idx, a.qdisc_ours);
        }
        self.unprep_iface(&a.name, &a.localnet_prev, &a.rpf_prev);
        self.log_msg(&format!("tether: {} detached", a.name));
        let mut st = self.state.lock().unwrap();
        if i < st.tether_att.len() {
            st.tether_att.remove(i);
        }
    }

    fn detach_idx(&self, ifindex: u32, drop_qdisc: bool) {
        let (s_in, _, _) = self.tc_slot_states(ifindex, false);
        let (s_out, _, _) = self.tc_slot_states(ifindex, true);
        if s_in == 1 {
            self.tc_filter_del(ifindex, true);
        }
        if s_out == 1 {
            self.tc_filter_del(ifindex, false);
        }
        if drop_qdisc {
            let (_, total_in, _) = self.tc_slot_states(ifindex, false);
            let (_, total_out, _) = self.tc_slot_states(ifindex, true);
            if total_in + total_out == 0 {
                self.tc_clsact_drop(ifindex);
            }
        }
    }

    fn attach_new(&self, name: &str, idx: u32, in_fd: i32, out_fd: i32, quiet: bool) -> i32 {
        let (s_in, _, _) = self.tc_slot_states(idx, false);
        let (s_out, _, _) = self.tc_slot_states(idx, true);
        if s_in == 2 || s_out == 2 {
            if !quiet {
                self.log_msg(&format!(
                    "tether: {name}: our tc slot (prio {TC_PRIO}) is held by another filter, not touching it"
                ));
            }
            return -4; // -EINTR-ish busy; C returns -EBUSY (-16)
        }
        let (created, rc0) = self.tc_clsact_ensure(idx);
        if rc0 < 0 {
            if !quiet {
                self.log_msg(&format!(
                    "tether: {name}: clsact failed: {}",
                    util::strerror(-rc0)
                ));
            }
            return rc0;
        }
        let (prev1, prev2) = self.prep_iface(name);
        let r1 = self.tc_filter_add(idx, true, in_fd, PROG_IN);
        let rc = if r1 < 0 {
            r1
        } else {
            self.tc_filter_add(idx, false, out_fd, PROG_OUT)
        };
        if rc < 0 {
            if !quiet {
                self.log_msg(&format!(
                    "tether: {name}: attaching the tc filters failed: {}",
                    util::strerror(-rc)
                ));
            }
            self.detach_idx(idx, created);
            self.unprep_iface(name, &prev1, &prev2);
            return rc;
        }
        self.state
            .lock()
            .unwrap()
            .tether_att
            .push(crate::service::runtime::TetherAtt {
                name: name.to_string(),
                idx,
                qdisc_ours: created,
                localnet_prev: prev1,
                rpf_prev: prev2,
            });
        self.log_msg(&format!("tether: {name} (ifindex {idx}) attached"));
        0
    }

    fn sync_all(&self) -> i32 {
        let names = self.detect();
        let att = self.state.lock().unwrap().tether_att.clone();
        for i in (0..att.len()).rev() {
            let k = names
                .iter()
                .position(|(n, ix)| *n == att[i].name && *ix == att[i].idx);
            if k.is_none() {
                self.att_drop(i, true);
            } else {
                let (s_in, _, _) = self.tc_slot_states(att[i].idx, false);
                let (s_out, _, _) = self.tc_slot_states(att[i].idx, true);
                if !(s_in == 1 && s_out == 1) {
                    self.log_msg(&format!("tether: {} lost its filters", att[i].name));
                    self.att_drop(i, true);
                }
            }
        }
        {
            let mut st = self.state.lock().unwrap();
            st.tether_failed
                .retain(|f| *f != 0 && names.iter().any(|(_, ix)| ix == f));
        }
        let mut in_fd = -1;
        let mut out_fd = -1;
        let mut rc = 0;
        for (name, idx) in &names {
            {
                let st = self.state.lock().unwrap();
                if st.tether_att.iter().any(|a| a.name == *name) || st.tether_att.len() >= MAX_IF {
                    continue;
                }
            }
            if in_fd < 0 {
                in_fd = self.host.bpf_open_pin(&format!("{BPF_PIN_DIR}/tc_ingress"));
                out_fd = self.host.bpf_open_pin(&format!("{BPF_PIN_DIR}/tc_egress"));
                if in_fd < 0 || out_fd < 0 {
                    rc = -38;
                    let warned = self.state.lock().unwrap().tether_pin_warned;
                    if !warned {
                        self.log_msg(&format!(
                            "tether: the bridge's tc programs are not pinned ({}): hotspot clients stay rejected",
                            util::strerror(38)
                        ));
                    }
                    self.state.lock().unwrap().tether_pin_warned = true;
                    break;
                }
            }
            let known_bad = {
                let st = self.state.lock().unwrap();
                st.tether_failed.contains(idx)
            };
            if self.attach_new(name, *idx, in_fd, out_fd, known_bad) < 0 && !known_bad {
                let mut st = self.state.lock().unwrap();
                if st.tether_failed.len() < MAX_IF {
                    st.tether_failed.push(*idx);
                }
            }
        }
        if in_fd >= 0 {
            self.host.fd_close(in_fd);
            self.host.fd_close(out_fd);
        }
        let natt = self.state.lock().unwrap().tether_att.len();
        if natt > 0 {
            self.tether_env_up();
            self.routes_sync();
        } else if self.state.lock().unwrap().tether_env_up {
            self.tether_env_down();
        }
        self.guard_build();
        rc
    }

    fn tether_monitor_main(self: Arc<Self>, stop: Arc<crate::service::worker::StopToken>) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let nl = tc::link_monitor_open();
            loop {
                if stop.is_stopped() {
                    break;
                }
                let readable = if nl >= 0 {
                    tc::fd_poll(nl, 200)
                } else {
                    stop.wait(10000)
                };
                if stop.wait(0) {
                    break;
                }
                if readable && nl >= 0 {
                    tc::drain(nl);
                    for _ in 0..20 {
                        if stop.wait(300) {
                            if nl >= 0 {
                                self.host.fd_close(nl);
                            }
                            return;
                        }
                        if !tc::fd_poll(nl, 0) {
                            break;
                        }
                        tc::drain(nl);
                    }
                }
                if self.state.lock().unwrap().tether_started {
                    self.sync_all();
                }
            }
            if nl >= 0 {
                self.host.fd_close(nl);
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (&self, &stop);
        }
    }

    /// `tether_start`: attach filters to hotspot interfaces now, watch later.
    pub fn tether_start(self: &Arc<Self>) -> i32 {
        if let Some(mut w) = self.workers.lock().unwrap().tether.take() {
            w.stop();
        }
        {
            let mut st = self.state.lock().unwrap();
            st.tether_pin_warned = false;
            st.tether_failed.clear();
        }
        let _ = util::mkdir_p(&self.paths.run_dir(), 0o700);
        let marker = self.run_path("tether.active");
        self.host.write_file(&marker, b"1");
        self.state.lock().unwrap().tether_started = true;
        let rc = self.sync_all();
        let mut w = Worker::new();
        let me = self.clone();
        if w.start("tether_monitor", move |stop| {
            me.tether_monitor_main(stop);
        }) {
            self.workers.lock().unwrap().tether = Some(w);
        } else {
            self.log_msg("tether: monitor thread did not start");
        }
        if rc < 0 {
            -1
        } else {
            0
        }
    }

    /// `tether_stop`: detach attached filters and sweep stale ones.
    pub fn tether_stop(self: &Arc<Self>) {
        if let Some(mut w) = self.workers.lock().unwrap().tether.take() {
            w.stop();
        }
        let marker = self.run_path("tether.active");
        let stale = {
            let mut st = self.state.lock().unwrap();
            let s = st.tether_started || util::exists(&marker);
            st.tether_started = false;
            s
        };
        if stale {
            let n = self.state.lock().unwrap().tether_att.len();
            for i in (0..n).rev() {
                self.att_drop(i, true);
            }
            for (name, idx) in self.net.list_interfaces() {
                if name != "lo" {
                    self.detach_idx(idx, false);
                }
            }
            self.tether_env_down();
            self.host.remove_file(&marker);
        }
        self.guard_build();
    }

    // ---- tc over netlink (real OS only; host returns "not supported") ----

    /// Returns `(state, total_filters, total_filters)`; the second item is
    /// `total` (also available on the third slot for callers of this internal
    /// helper; the third holds the other parent's count in C).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn tc_slot_states(&self, idx: u32, ingress: bool) -> (i32, u32, u32) {
        if ingress {
            tc::slot_state(idx, tc::PARENT_IN, PROG_IN, &self.host)
        } else {
            tc::slot_state(idx, tc::PARENT_OUT, PROG_OUT, &self.host)
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn tc_slot_states(&self, _idx: u32, _ingress: bool) -> (i32, u32, u32) {
        (0, 0, 0)
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn tc_clsact_ensure(&self, idx: u32) -> (bool, i32) {
        tc::clsact_ensure(idx)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn tc_clsact_ensure(&self, _idx: u32) -> (bool, i32) {
        (false, -38)
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn tc_clsact_drop(&self, idx: u32) {
        tc::clsact_drop(idx)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn tc_clsact_drop(&self, _idx: u32) {}
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn tc_filter_add(&self, idx: u32, ingress: bool, fd: i32, name: &str) -> i32 {
        tc::filter_add(idx, ingress, fd, name)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn tc_filter_add(&self, _idx: u32, _in: bool, _fd: i32, _name: &str) -> i32 {
        -38
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn tc_filter_del(&self, idx: u32, ingress: bool) {
        let _ = tc::filter_del(idx, ingress);
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn tc_filter_del(&self, _idx: u32, _in: bool) {}
}

fn format_ip_bytes(r: &TetherRt) -> String {
    let ip = if r.family == AF_INET {
        if r.addr.len() >= 4 {
            IpAddr::from(std::net::Ipv4Addr::new(
                r.addr[0], r.addr[1], r.addr[2], r.addr[3],
            ))
        } else {
            return String::new();
        }
    } else {
        let mut a = [0u8; 16];
        a.copy_from_slice(&r.addr[..16]);
        IpAddr::from(std::net::Ipv6Addr::from(a))
    };
    ip.to_string()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod tc {
    use super::*;
    use std::ffi::CString;

    pub const PARENT_IN: u32 = 0xffff_fff2;
    pub const PARENT_OUT: u32 = 0xffff_fff3;
    const TC_H_CLSACT: u32 = 0xffff_fff1;
    const CLSACT_HANDLE: u32 = 0xffff_0000;
    const RTM_NEWQDISC: u16 = 36;
    const RTM_DELQDISC: u16 = 37;
    const RTM_NEWTFILTER: u16 = 120;
    const RTM_DELTFILTER: u16 = 121;
    const RTM_GETTFILTER: u16 = 122;
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_ACK: u16 = 4;
    const NLM_F_EXCL: u16 = 0x200;
    const NLM_F_CREATE: u16 = 0x400;
    const NLM_F_REPLACE: u16 = 0x100;
    const TCA_KIND: u16 = 1;
    const TCA_OPTIONS: u16 = 2;
    const TCA_CHAIN: u16 = 11;
    const TCA_BPF_FD: u16 = 6;
    const TCA_BPF_NAME: u16 = 7;
    const TCA_BPF_FLAGS: u16 = 8;
    const TCA_BPF_ID: u16 = 11;
    const TCA_BPF_FLAG_ACT_DIRECT: u32 = 1;

    fn sock() -> i32 {
        // SAFETY: socket(2).
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return -1;
        }
        let tv = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        // SAFETY: setsockopt timeout.
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        fd
    }

    fn sendto_nl(fd: i32, msg: &[u8]) -> i32 {
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: sendto with valid msg and sockaddr.
        let r = unsafe {
            libc::sendto(
                fd,
                msg.as_ptr().cast(),
                msg.len(),
                0,
                (&sa as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if r < 0 {
            -std::io::Error::last_os_error().raw_os_error().unwrap_or(5)
        } else {
            0
        }
    }

    struct TcReq {
        buf: Vec<u8>,
    }

    impl TcReq {
        fn new(kind: u16, flags: u16, ifindex: u32, parent: u32) -> Self {
            // nlmsghdr 16 + tcmsg 20
            let mut b = vec![0u8; 36];
            b[4..6].copy_from_slice(&kind.to_ne_bytes());
            b[6..8].copy_from_slice(&(NLM_F_REQUEST | flags).to_ne_bytes());
            b[8..12].copy_from_slice(&1u32.to_ne_bytes());
            // tcmsg: family u8, pad[3], ifindex i32 @20, handle u32 @24, parent @28, info @32
            b[20..24].copy_from_slice(&(ifindex as i32).to_ne_bytes());
            b[28..32].copy_from_slice(&parent.to_ne_bytes());
            Self { buf: b }
        }
        fn set_handle(&mut self, h: u32) {
            self.buf[24..28].copy_from_slice(&h.to_ne_bytes());
        }
        fn set_info(&mut self, info: u32) {
            self.buf[32..36].copy_from_slice(&info.to_ne_bytes());
        }
        fn attr(&mut self, typ: u16, data: &[u8]) -> bool {
            let off = (self.buf.len() + 3) & !3;
            self.buf.resize(off, 0);
            let len = 4 + data.len();
            self.buf.extend_from_slice(&(len as u16).to_ne_bytes());
            self.buf.extend_from_slice(&typ.to_ne_bytes());
            self.buf.extend_from_slice(data);
            let end = (self.buf.len() + 3) & !3;
            self.buf.resize(end, 0);
            true
        }
        fn nested_start(&mut self, typ: u16) -> usize {
            let off = (self.buf.len() + 3) & !3;
            self.buf.resize(off, 0);
            let start = self.buf.len();
            self.buf.extend_from_slice(&4u16.to_ne_bytes());
            self.buf.extend_from_slice(&typ.to_ne_bytes());
            start
        }
        fn nested_end(&mut self, start: usize) {
            let len = (self.buf.len() - start) as u16;
            self.buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
        }
        fn finish(mut self) -> Vec<u8> {
            let len = self.buf.len() as u32;
            self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
            self.buf
        }
    }

    fn txn(req: TcReq) -> i32 {
        let msg = req.finish();
        let fd = sock();
        if fd < 0 {
            return -std::io::Error::last_os_error().raw_os_error().unwrap_or(5);
        }
        if sendto_nl(fd, &msg) < 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(5);
            // SAFETY: fd owned.
            unsafe { libc::close(fd) };
            return -e;
        }
        let mut buf = [0u8; 4096];
        let res = loop {
            // SAFETY: recv into buf.
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(5);
                if e == libc::EINTR {
                    continue;
                }
                break -e;
            }
            let msgs = crate::netlink::parse_nlmsgs(&buf[..n as usize]);
            let mut code = None;
            for h in msgs {
                if h.kind == crate::netlink::NLMSG_ERROR && h.payload.len() >= 4 {
                    code = Some(i32::from_ne_bytes([
                        h.payload[0],
                        h.payload[1],
                        h.payload[2],
                        h.payload[3],
                    ]));
                    break;
                }
            }
            if let Some(c) = code {
                break c;
            }
        };
        // SAFETY: fd owned.
        unsafe { libc::close(fd) };
        res
    }

    pub fn clsact_ensure(idx: u32) -> (bool, i32) {
        let mut r = TcReq::new(
            RTM_NEWQDISC,
            NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            idx,
            TC_H_CLSACT,
        );
        r.set_handle(CLSACT_HANDLE);
        r.attr(TCA_KIND, b"clsact\0");
        let rc = txn(r);
        (rc == 0, if rc == -17 { 0 } else { rc })
    }

    pub fn clsact_drop(idx: u32) {
        let mut r = TcReq::new(RTM_DELQDISC, NLM_F_ACK, idx, TC_H_CLSACT);
        r.set_handle(CLSACT_HANDLE);
        let _ = txn(r);
    }

    fn prog_id_is(id: u32, name: &str, host: &Arc<dyn crate::service::runtime::HostOps>) -> bool {
        host.bpf_prog_id_is(id, name)
    }

    pub fn slot_state(
        idx: u32,
        parent: u32,
        prog: &str,
        host: &Arc<dyn crate::service::runtime::HostOps>,
    ) -> (i32, u32, u32) {
        let r = TcReq::new(RTM_GETTFILTER, 0x300, idx, parent);
        let mut msg = r.finish();
        let flags = u16::from_ne_bytes([msg[6], msg[7]]) | NLM_F_REQUEST;
        msg[6..8].copy_from_slice(&flags.to_ne_bytes());
        let fd = sock();
        if fd < 0 {
            return (
                -std::io::Error::last_os_error().raw_os_error().unwrap_or(5),
                0,
                0,
            );
        }
        if sendto_nl(fd, &msg) < 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(5);
            // SAFETY: fd owned.
            unsafe { libc::close(fd) };
            return (-e, 0, 0);
        }
        let mut buf = [0u8; 16384];
        let mut found = 0;
        let mut total = 0u32;
        let res = loop {
            // SAFETY: recv.
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(5);
                if e == libc::EINTR {
                    continue;
                }
                break -e;
            }
            let mut done = false;
            for h in crate::netlink::parse_nlmsgs(&buf[..n as usize]) {
                if h.kind == crate::netlink::NLMSG_DONE {
                    done = true;
                    break;
                }
                if h.kind == crate::netlink::NLMSG_ERROR {
                    let e = if h.payload.len() >= 4 {
                        i32::from_ne_bytes([h.payload[0], h.payload[1], h.payload[2], h.payload[3]])
                    } else {
                        -71
                    };
                    // SAFETY: fd owned.
                    unsafe { libc::close(fd) };
                    if e == -22 || e == -2 || e == -19 {
                        return (found, total, total);
                    }
                    return (if e < 0 { e } else { -71 }, total, total);
                }
                if h.kind != RTM_NEWTFILTER || h.payload.len() < 20 {
                    continue;
                }
                total += 1;
                let p = h.payload;
                let handle = u32::from_ne_bytes(p[8..12].try_into().unwrap());
                let info = u32::from_ne_bytes(p[16..20].try_into().unwrap());
                if handle != TC_HANDLE || (info >> 16) != TC_PRIO {
                    continue;
                }
                let attrs = crate::netlink::parse_attrs(&p[20..]);
                let mut chain = 0u32;
                let mut bpf_kind = false;
                let mut id = 0u32;
                for (typ, data) in &attrs {
                    if *typ == TCA_CHAIN && data.len() == 4 {
                        chain = u32::from_ne_bytes(data[..4].try_into().unwrap());
                    }
                    if *typ == TCA_KIND && data.len() >= 3 && &data[..3] == b"bpf" {
                        bpf_kind = true;
                    }
                    if *typ == TCA_OPTIONS {
                        for (ot, od) in crate::netlink::parse_attrs(data) {
                            if ot == TCA_BPF_ID && od.len() == 4 {
                                id = u32::from_ne_bytes(od[..4].try_into().unwrap());
                            }
                        }
                    }
                }
                if chain != 0 {
                    continue;
                }
                found = 2;
                if bpf_kind && id != 0 && prog_id_is(id, prog, host) {
                    found = 1;
                }
            }
            if done {
                break found;
            }
        };
        // SAFETY: fd owned.
        unsafe { libc::close(fd) };
        (res, total, total)
    }

    pub fn filter_add(idx: u32, ingress: bool, prog_fd: i32, prog_name: &str) -> i32 {
        let parent = if ingress { PARENT_IN } else { PARENT_OUT };
        let mut r = TcReq::new(
            RTM_NEWTFILTER,
            NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            idx,
            parent,
        );
        r.set_handle(TC_HANDLE);
        // tcm_info = (prio << 16) | htons(ETH_P_ALL=3) on little-endian
        r.set_info((TC_PRIO << 16) | 0x0300);
        r.attr(TCA_KIND, b"bpf\0");
        let opt = r.nested_start(TCA_OPTIONS);
        r.attr(TCA_BPF_FD, &prog_fd.to_ne_bytes());
        let mut nm = prog_name.as_bytes().to_vec();
        nm.push(0);
        r.attr(TCA_BPF_NAME, &nm);
        r.attr(TCA_BPF_FLAGS, &TCA_BPF_FLAG_ACT_DIRECT.to_ne_bytes());
        r.nested_end(opt);
        txn(r)
    }

    pub fn filter_del(idx: u32, ingress: bool) -> i32 {
        let parent = if ingress { PARENT_IN } else { PARENT_OUT };
        let mut r = TcReq::new(RTM_DELTFILTER, NLM_F_ACK, idx, parent);
        r.set_handle(TC_HANDLE);
        r.set_info((TC_PRIO << 16) | 0x0300);
        txn(r)
    }

    pub fn link_monitor_open() -> i32 {
        // SAFETY: socket(2).
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return -1;
        }
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as u16;
        sa.nl_groups = 1 | 0x10 | 0x100; // LINK | IPV4_IFADDR | IPV6_IFADDR
                                         // SAFETY: bind sockaddr_nl.
        let rc = unsafe {
            libc::bind(
                fd,
                (&sa as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            // SAFETY: fd owned.
            unsafe { libc::close(fd) };
            return -1;
        }
        fd
    }

    pub fn fd_poll(fd: i32, timeout_ms: i32) -> bool {
        let mut p = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: valid pollfd.
        let r = unsafe { libc::poll(&mut p, 1, timeout_ms) };
        r > 0 && (p.revents & libc::POLLIN) != 0
    }

    pub fn drain(fd: i32) {
        let mut b = [0u8; 8192];
        loop {
            // SAFETY: recv nonblocking.
            let r = unsafe { libc::recv(fd, b.as_mut_ptr().cast(), b.len(), libc::MSG_DONTWAIT) };
            if r <= 0 {
                break;
            }
        }
    }

    #[allow(dead_code)]
    fn _keep(c: &CString) -> usize {
        c.as_bytes().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{FakeNetlink, FakeRoute};
    use crate::service::iface::tests::test_daemon_with;
    use crate::service::runtime::FakeHost;
    use crate::xtables::{FakeKernel, IptTx};
    use std::sync::Arc;

    #[test]
    fn selectors_and_net_of_and_route_parser() {
        assert!(sel_match("ap+", "ap0"));
        assert!(!sel_match("ap+", "wlan0"));
        assert!(sel_match("wlan1", "wlan1"));
        assert!(is_tether_name("swlan0"));
        assert!(is_tether_name("rndis0"));
        assert!(!is_tether_name("rmnet0"));
        let a = net_of(AF_INET, &[192, 168, 1, 77], 24);
        assert_eq!(&a[..4], &[192, 168, 1, 0]);
        let show = "3: ap0: <BROADCAST,MULTICAST,UP> mtu 1500 state UNKNOWN\n    link/ether 02:00:00:00:00:01\n    inet 192.168.43.1/24 brd 192.168.43.255 scope global \n    inet6 fe80::1/64 scope link \n    inet6 2001:db8::1/64 scope global noprefixroute \n";
        let routes = parse_iface_routes(show, "ap0");
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].family, AF_INET);
        assert_eq!(&routes[0].addr[..4], &[192, 168, 43, 0]);
        assert_eq!(routes[1].family, AF_INET6);
        assert_eq!(routes[1].plen, 64);
    }

    #[test]
    fn forward_guard_builds_and_clears_chain() {
        let root = std::env::temp_dir().join(format!("mv2r_teth_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let net = Arc::new(FakeNetlink::new());
        net.add_link("lo", 1, true);
        net.add_link("ap0", 7, true);
        let kernel = Arc::new(FakeKernel::new());
        crate::service::runtime::seed_kernel(&kernel);
        let host = Arc::new(FakeHost::new());
        let (d, _sink) = test_daemon_with(&r, net.clone(), kernel.clone(), host);
        d.tether_guard(true);
        // xraytun0/upstream detection: ap0 has no default -> detected, but pin
        // open fails on host so no filter attaches; guard chain must be there.
        let tx = IptTx::begin(kernel.as_ref(), Family::V4, "filter").unwrap();
        assert_eq!(
            tx.check(
                "FORWARD",
                &IptSpec {
                    target: Target::Jump,
                    jump_chain: Some(FWD_CHAIN.into()),
                    ..IptSpec::default()
                }
            ),
            0
        );
        drop(tx);
        d.tether_guard(false);
        let tx = IptTx::begin(kernel.as_ref(), Family::V4, "filter").unwrap();
        assert_ne!(
            tx.check(
                "FORWARD",
                &IptSpec {
                    target: Target::Jump,
                    jump_chain: Some(FWD_CHAIN.into()),
                    ..IptSpec::default()
                }
            ),
            0
        );
        let _ = std::fs::remove_dir_all(&root);
        let _: Option<FakeRoute> = None;
    }
}
