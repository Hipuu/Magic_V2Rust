//! Root engine "tproxy": kernel Netfilter `xt_TPROXY` + policy routing to
//! loopback, ported from `native/jni/service/tproxy.c`.
//!
//! * Local traffic is filtered in `mangle/OUTPUT` (`XRAY_TP_OUT`) and marked
//!   with `PROXY_MARK`.
//! * Marked packets match `ip rule pref 990 fwmark ... lookup 100`
//!   (`local default dev lo`) and re-enter `mangle/PREROUTING` (`XRAY_TP_PRE`)
//!   on `lo`, where `TPROXY` delivers them to Xray's transparent listener.
//! * Hotspot clients (`allowTether`) are intercepted on detected AP/USB/BT-PAN
//!   interfaces with a dedicated reply table (106 at pref 995); a netlink
//!   address/link monitor keeps `XRAY_TP_LOCAL`, the hotspot hooks and the
//!   reply routes in sync on network handovers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use crate::netlink::{NlRule, AF_INET, AF_INET6};
use crate::paths::{CONFIG_NAME, MV_XRAY_BPF_GID, MV_XRAY_UID, PROXY_MARK, TUN_NAME};
use crate::service::runtime::Daemon;
use crate::service::tether::sel_match;
use crate::service::util;
use crate::service::worker::Worker;
use crate::xtables::{probe_target, proto, Family, IptSpec, IptTx, RejectWith, Target};

pub const TPROXY_PORT: i32 = 810;

pub const TP_OUT_CHAIN: &str = "XRAY_TP_OUT";
pub const TP_PRE_CHAIN: &str = "XRAY_TP_PRE";
pub const TP_HS_CHAIN: &str = "XRAY_TP_HS";
pub const TP_LOCAL_CHAIN: &str = "XRAY_TP_LOCAL";
pub const TP_NET_CHAIN: &str = "XRAY_TP_NET";
pub const TP_IN_CHAIN: &str = "XRAY_TP_IN";
pub const TP_V6BLK_CHAIN: &str = "XRAY_TP_V6BLK";
pub const TP_FWD_CHAIN: &str = "XRAY_TP_FWD";

pub const TP_TABLE: u32 = 100;
pub const TP_PREF: u32 = 990;
pub const TP_REPLY_TABLE: u32 = 106;
pub const TP_REPLY_PREF: u32 = 995;
pub const ANDROID_TBL_BASE: u32 = 1000;

pub const MAX_LOCAL_IPS: usize = 64;
pub const MAX_HS_IFS: usize = 16;
pub const MAX_HS_ROUTES: usize = 64;

const AID_RADIO_UID: u32 = 1001;
const AID_CLAT_UID: u32 = 1029;
const AID_TETHER_DNS: u32 = 1052;

/// One hotspot reply route (`hs_rt_t`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HsRt {
    pub fam: i32,
    pub net: [u8; 16],
    pub plen: i32,
    pub dev: String,
}

/// Dynamic per-network state (`tp_dyn_t`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TpDyn {
    pub v4: Vec<String>,
    pub v6: Vec<String>,
    pub hs: Vec<String>,
    pub rt: Vec<HsRt>,
}

/// Global tproxy state (`g_tp_*` globals in `tproxy.c`).
#[derive(Debug, Default)]
pub struct TproxyState {
    pub active: bool,
    pub have6: bool,
    pub ipv6: bool,
    pub tether: bool,
    pub root_direct: bool,
    pub icmp: bool,
    pub port: i32,
    pub web_port: i32,
    pub bypass: Vec<String>,
    pub dyn_: TpDyn,
}

/// `tp_policy`: settings the routing layer passes to [`Daemon::tproxy_apply`].
#[derive(Clone, Debug, Default)]
pub struct TpPolicy {
    pub ipv6: bool,
    pub tether: bool,
    pub mode: i32,
    pub bypass: Vec<String>,
    pub mobile: Vec<String>,
    pub skip4: Vec<String>,
    pub skip6: Vec<String>,
}

// ============================================================ spec helpers

fn sp(target: Target) -> IptSpec {
    IptSpec {
        target,
        ..IptSpec::default()
    }
}

fn jump(chain: &str) -> IptSpec {
    IptSpec {
        target: Target::Jump,
        jump_chain: Some(chain.to_string()),
        ..IptSpec::default()
    }
}

fn ret_dst(dst: &str) -> IptSpec {
    IptSpec {
        dst: Some(dst.to_string()),
        target: Target::Return,
        ..IptSpec::default()
    }
}

fn ret_out(out_if: &str) -> IptSpec {
    IptSpec {
        out_if: Some(out_if.to_string()),
        target: Target::Return,
        ..IptSpec::default()
    }
}

fn ret_in(in_if: &str) -> IptSpec {
    IptSpec {
        in_if: Some(in_if.to_string()),
        target: Target::Return,
        ..IptSpec::default()
    }
}

fn ret_owner_uid(uid: u32) -> IptSpec {
    IptSpec {
        owner: true,
        uid_lo: uid,
        uid_hi: uid,
        target: Target::Return,
        ..IptSpec::default()
    }
}

fn ret_owner_gid(gid: u32) -> IptSpec {
    IptSpec {
        gid_owner: true,
        gid_lo: gid,
        gid_hi: gid,
        target: Target::Return,
        ..IptSpec::default()
    }
}

fn mark_owner_uid(uid: u32, mask: u32) -> IptSpec {
    IptSpec {
        owner: true,
        uid_lo: uid,
        uid_hi: uid,
        target: Target::Mark,
        set_mark: 0,
        set_mask: mask,
        ..IptSpec::default()
    }
}

fn mark_owner_gid(gid: u32, mask: u32) -> IptSpec {
    IptSpec {
        gid_owner: true,
        gid_lo: gid,
        gid_hi: gid,
        target: Target::Mark,
        set_mark: 0,
        set_mask: mask,
        ..IptSpec::default()
    }
}

fn mark_proto(proto: i32) -> IptSpec {
    IptSpec {
        proto,
        target: Target::Mark,
        set_mark: PROXY_MARK,
        set_mask: PROXY_MARK,
        ..IptSpec::default()
    }
}

fn tproxy_rule(proto: i32, on_ip: &str, port: u16) -> IptSpec {
    IptSpec {
        proto,
        target: Target::Tproxy,
        tproxy_ip: Some(on_ip.to_string()),
        tproxy_port: port,
        set_mark: PROXY_MARK,
        set_mask: PROXY_MARK,
        ..IptSpec::default()
    }
}

fn tproxy_dns(proto: i32, on_ip: &str, port: u16) -> IptSpec {
    IptSpec {
        proto,
        dport_lo: 53,
        target: Target::Tproxy,
        tproxy_ip: Some(on_ip.to_string()),
        tproxy_port: port,
        set_mark: PROXY_MARK,
        set_mask: PROXY_MARK,
        ..IptSpec::default()
    }
}

fn reject_tcp_reset() -> IptSpec {
    IptSpec {
        proto: proto::TCP,
        target: Target::Reject,
        reject_with: RejectWith::TcpReset,
        ..IptSpec::default()
    }
}

fn reject_udp() -> IptSpec {
    IptSpec {
        proto: proto::UDP,
        target: Target::Reject,
        ..IptSpec::default()
    }
}

fn reject_no_route() -> IptSpec {
    IptSpec {
        target: Target::Reject,
        reject_with: RejectWith::NoRoute,
        ..IptSpec::default()
    }
}

// ===================================================== config detection ===

fn skip_ws(s: &[u8], mut p: usize, end: usize) -> usize {
    while p < end && matches!(s[p], b' ' | b'\t' | b'\r' | b'\n') {
        p += 1;
    }
    p
}

/// `p` points past the opening `"`; returns the index past the closing quote.
fn skip_str(s: &[u8], mut p: usize, end: usize) -> usize {
    while p < end {
        if s[p] == b'\\' {
            p += if p + 1 < end { 2 } else { 1 };
            continue;
        }
        if s[p] == b'"' {
            return p + 1;
        }
        p += 1;
    }
    end
}

/// Matches `"key" : "val"` inside `[s, end)`, ignoring string literals that
/// only mention the text inside remarks or paths.
fn obj_has_kv_str(s: &[u8], mut p: usize, end: usize, key: &[u8], val: &[u8]) -> bool {
    let kl = key.len();
    let vl = val.len();
    while p < end {
        if s[p] != b'"' {
            p += 1;
            continue;
        }
        let ks = p + 1;
        let ke = skip_str(s, ks, end);
        let len = if ke > ks { ke - 1 - ks } else { 0 };
        p = skip_ws(s, ke, end);
        if len == kl && s.get(ks..ks + kl) == Some(key) && p < end && s[p] == b':' {
            p = skip_ws(s, p + 1, end);
            if p < end && s[p] == b'"' {
                let vs = p + 1;
                let ve = skip_str(s, vs, end);
                let vlen = if ve > vs { ve - 1 - vs } else { 0 };
                if vlen == vl && s.get(vs..vs + vl) == Some(val) {
                    return true;
                }
                p = ve;
                continue;
            }
        }
    }
    false
}

/// Extracts top-level (depth == 1) `"port": <1..65535>` from one inbound
/// `{...}` object.
fn obj_top_port(s: &[u8], mut p: usize, end: usize) -> i32 {
    let mut depth = 0i32;
    while p < end {
        let c = s[p];
        if c == b'"' {
            let ks = p + 1;
            let ke = skip_str(s, ks, end);
            let len = if ke > ks { ke - 1 - ks } else { 0 };
            if depth == 1 && len == 4 && s.get(ks..ks + 4) == Some(b"port") {
                let mut q = skip_ws(s, ke, end);
                if q < end && s[q] == b':' {
                    q = skip_ws(s, q + 1, end);
                    if q < end && s[q] == b'"' {
                        q += 1;
                    }
                    if q < end && (b'1'..=b'9').contains(&s[q]) {
                        let mut v: i64 = 0;
                        let mut i = q;
                        while i < end && s[i].is_ascii_digit() {
                            v = v.saturating_mul(10).saturating_add(i64::from(s[i] - b'0'));
                            i += 1;
                        }
                        if (1..=65535).contains(&v) {
                            return v as i32;
                        }
                    }
                }
            }
            p = ke;
            continue;
        }
        if c == b'{' || c == b'[' {
            depth += 1;
        } else if c == b'}' || c == b']' {
            depth -= 1;
        }
        p += 1;
    }
    0
}

/// Parses a config text for the TPROXY inbound (`tproxy_config_port`).
pub fn parse_config_port(buf: &[u8]) -> Option<i32> {
    let end = buf.len();
    let mut p = 0usize;
    let mut found = false;
    let mut port = TPROXY_PORT;
    while p < end && !found {
        if buf[p] != b'"' {
            p += 1;
            continue;
        }
        let ks = p + 1;
        let ke = skip_str(buf, ks, end);
        let len = if ke > ks { ke - 1 - ks } else { 0 };
        p = skip_ws(buf, ke, end);
        if len == 8 && buf.get(ks..ks + 8) == Some(b"inbounds") && p < end && buf[p] == b':' {
            p = skip_ws(buf, p + 1, end);
            if p < end && buf[p] == b'[' {
                p += 1;
                let mut arr_depth = 1i32;
                while p < end && arr_depth > 0 {
                    if buf[p] == b'"' {
                        p = skip_str(buf, p + 1, end);
                        continue;
                    }
                    if buf[p] == b'[' && arr_depth > 0 {
                        arr_depth += 1;
                        p += 1;
                        continue;
                    }
                    if buf[p] == b']' {
                        arr_depth -= 1;
                        p += 1;
                        continue;
                    }
                    if buf[p] == b'{' && arr_depth == 1 {
                        let os = p;
                        p += 1;
                        let mut od = 1i32;
                        while p < end && od > 0 {
                            if buf[p] == b'"' {
                                p = skip_str(buf, p + 1, end);
                                continue;
                            }
                            if buf[p] == b'{' {
                                od += 1;
                            } else if buf[p] == b'}' {
                                od -= 1;
                            }
                            p += 1;
                        }
                        if obj_has_kv_str(buf, os, p, b"tproxy", b"tproxy") {
                            let op = obj_top_port(buf, os, p);
                            if op > 0 {
                                port = op;
                            }
                            found = true;
                            break;
                        }
                        continue;
                    }
                    p += 1;
                }
            }
        }
    }
    if found {
        Some(port)
    } else {
        None
    }
}

// ============================================= local IPs & hotspot scan ===

fn is_bypass_iface(st: &TproxyState, name: &str) -> bool {
    st.bypass.iter().any(|s| sel_match(s, name))
}

fn mask_prefix(fam: i32, addr: &[u8], plen: i32, out: &mut [u8; 16]) {
    let len = if fam == AF_INET { 4 } else { 16 };
    *out = [0u8; 16];
    for i in 0..len.min(addr.len()) {
        let bits = plen - (i as i32) * 8;
        let m: u8 = if bits >= 8 {
            0xff
        } else if bits <= 0 {
            0
        } else {
            (0xffu16 << (8 - bits)) as u8
        };
        out[i] = addr[i] & m;
    }
}

fn ip_from_net(fam: i32, net: &[u8; 16]) -> Option<IpAddr> {
    if fam == AF_INET {
        Some(IpAddr::V4(Ipv4Addr::new(net[0], net[1], net[2], net[3])))
    } else {
        Some(IpAddr::V6(Ipv6Addr::from(*net)))
    }
}

impl Daemon {
    /// `tproxy_config_port(NULL)`: true when the active config wants TPROXY.
    pub fn tproxy_config_port(&self) -> Option<i32> {
        let path = self.ov_path(CONFIG_NAME, &self.paths.config_file());
        let cap = 4usize << 20;
        let buf = self.host.read_file(&path, cap - 1)?;
        if buf.is_empty() {
            return None;
        }
        parse_config_port(&buf)
    }

    fn is_tether_candidate(&self, name: &str, act_if: &str) -> bool {
        let sels = self.tether_selectors();
        if sels.iter().any(|s| sel_match(s, name)) {
            return true;
        }
        // Older Android devices run Wi-Fi AP on wlan0 itself while mobile data
        // is the active upstream.
        name == "wlan0" && !act_if.is_empty() && act_if != "wlan0"
    }

    fn is_upstream_idx(&self, idx: u32) -> bool {
        self.net.table_has_default(AF_INET, ANDROID_TBL_BASE + idx)
            || self.net.table_has_default(AF_INET6, ANDROID_TBL_BASE + idx)
    }

    /// `collect_dyn`: local addresses + hotspot interfaces/reply routes.
    fn collect_dyn(&self, st: &TproxyState) -> TpDyn {
        let mut d = TpDyn::default();
        let act_if = self.get_active_interface().unwrap_or_default();
        let mut hs_ok = vec![false; 1024];
        let mut hs_checked = vec![false; 1024];
        for fam in [AF_INET, AF_INET6] {
            for e in self.net.addr_dump(fam) {
                if e.family != fam || e.index == 0 {
                    continue;
                }
                if e.dev == "lo" || e.dev == TUN_NAME {
                    continue;
                }
                if fam == AF_INET6 && e.tentative {
                    continue;
                }
                let bytes = crate::netlink::ip_bytes(e.addr);
                let txt = if fam == AF_INET {
                    if bytes.len() < 4 {
                        continue;
                    }
                    let b = &bytes[..4];
                    if b[0] == 0 || b[0] == 127 || (b[0] & 0xf0) >= 0xe0 {
                        continue;
                    }
                    match crate::netlink::format_ip(AF_INET, b) {
                        Some(t) => t,
                        None => continue,
                    }
                } else {
                    if bytes.len() < 16 {
                        continue;
                    }
                    let b = &bytes[..16];
                    if b.iter().all(|&x| x == 0) {
                        continue;
                    }
                    if b[0] == 0xff {
                        continue; // multicast
                    }
                    if b[0] == 0xfe && (b[1] & 0xc0) == 0x80 {
                        continue; // link-local
                    }
                    if b[..15].iter().all(|&x| x == 0) && b[15] == 1 {
                        continue; // ::1
                    }
                    match crate::netlink::format_ip(AF_INET6, b) {
                        Some(t) => t,
                        None => continue,
                    }
                };
                if fam == AF_INET {
                    if !d.v4.iter().any(|x| x == &txt) && d.v4.len() < MAX_LOCAL_IPS {
                        d.v4.push(txt);
                    }
                } else if !d.v6.iter().any(|x| x == &txt) && d.v6.len() < MAX_LOCAL_IPS {
                    d.v6.push(txt);
                }

                /* Hotspot interface + connected reply subnet discovery */
                if !st.tether || e.index >= 1024 {
                    continue;
                }
                let idx = e.index as usize;
                if !hs_checked[idx] {
                    hs_checked[idx] = true;
                    hs_ok[idx] = (act_if.is_empty() || e.dev != act_if)
                        && !is_bypass_iface(st, &e.dev)
                        && self.is_tether_candidate(&e.dev, &act_if)
                        && self.net.hotspot_iface_up(&e.dev)
                        && !self.is_upstream_idx(e.index);
                }
                if !hs_ok[idx] {
                    continue;
                }
                let plen = i32::from(e.plen);
                if fam == AF_INET && (plen <= 0 || plen > 30) {
                    continue;
                }
                if fam == AF_INET6 && (plen <= 0 || plen > 120) {
                    continue;
                }
                if !d.hs.iter().any(|h| h == &e.dev) && d.hs.len() < MAX_HS_IFS {
                    d.hs.push(e.dev.clone());
                }
                if d.rt.len() < MAX_HS_ROUTES {
                    let mut rt = HsRt {
                        fam,
                        net: [0u8; 16],
                        plen,
                        dev: e.dev.clone(),
                    };
                    mask_prefix(fam, &bytes, plen, &mut rt.net);
                    if !d.rt.contains(&rt) {
                        d.rt.push(rt);
                    }
                }
            }
        }
        d.v4.sort();
        d.v6.sort();
        d.hs.sort();
        d
    }

    // ================================================= policy routing rules

    fn tp_mark_rule(&self, fam: i32, on: bool) {
        let mut r = NlRule::new(fam);
        r.pref = TP_PREF;
        if on {
            r.table = TP_TABLE as i32;
            r.has_mark = true;
            r.mark = PROXY_MARK;
            r.mask = PROXY_MARK;
            let mut d = NlRule::new(fam);
            d.pref = TP_PREF;
            self.net.rule_del_all(&d);
            let rc = self.net.rule_add(&r);
            if rc < 0 && rc != -17 {
                self.log_msg(&format!(
                    "tproxy: ip{} rule pref {} failed: {}",
                    if fam == AF_INET6 { " -6" } else { "" },
                    TP_PREF,
                    util::strerror(-rc)
                ));
            }
        } else {
            self.net.rule_del_all(&r);
        }
    }

    fn tp_reply_sync(&self, st: &TproxyState, d: &TpDyn) {
        self.net.route_flush_table(AF_INET, TP_REPLY_TABLE);
        self.net.route_flush_table(AF_INET6, TP_REPLY_TABLE);
        let mut have4 = false;
        let mut have6 = false;
        for rt in &d.rt {
            if rt.fam == AF_INET6 && !st.ipv6 {
                continue;
            }
            let Some(dst) = ip_from_net(rt.fam, &rt.net) else {
                continue;
            };
            if self
                .net
                .route_add_net(rt.fam, TP_REPLY_TABLE, &rt.dev, dst, rt.plen as u8)
                == 0
            {
                if rt.fam == AF_INET {
                    have4 = true;
                } else {
                    have6 = true;
                }
            }
        }
        for f in 0..2 {
            let fam = if f == 1 { AF_INET6 } else { AF_INET };
            let want = if f == 1 { have6 } else { have4 };
            let mut del = NlRule::new(fam);
            del.pref = TP_REPLY_PREF;
            self.net.rule_del_all(&del);
            if want {
                let mut r = NlRule::new(fam);
                r.pref = TP_REPLY_PREF;
                r.table = TP_REPLY_TABLE as i32;
                let rc = self.net.rule_add(&r);
                if rc < 0 && rc != -17 {
                    self.log_msg(&format!(
                        "tproxy: reply rule (v{}) failed: {}",
                        if f == 1 { 6 } else { 4 },
                        util::strerror(-rc)
                    ));
                }
            }
        }
    }

    // =================================================== firewall builders

    fn loosen_rpf_for_tproxy(&self) {
        self.host
            .write_sysctl("/proc/sys/net/ipv4/conf/all/rp_filter", "2");
        self.host
            .write_sysctl("/proc/sys/net/ipv4/conf/default/rp_filter", "2");
        for e in self.host.list_dir("/proc/sys/net/ipv4/conf") {
            if e.starts_with('.') || e == "lo" {
                continue;
            }
            self.host
                .write_sysctl(&format!("/proc/sys/net/ipv4/conf/{e}/rp_filter"), "2");
        }
    }

    /// `tproxy_fake_icmp_attach`: hotspot fake-ICMP rules for detected APs.
    pub fn tproxy_fake_icmp_attach(&self) {
        let mut st = self.tp.lock().unwrap();
        if st.active && st.tether {
            st.icmp = true;
            let hs = st.dyn_.hs.clone();
            let ipv6 = st.ipv6;
            for h in hs {
                self.fake_icmp_hs_iface(&h, ipv6, true);
            }
        }
    }

    /// `tproxy_webui_sync`: move the WebUI bypass to `port`.
    pub fn tproxy_webui_sync(&self, port: i32) {
        let mut st = self.tp.lock().unwrap();
        if !st.active || port == st.web_port {
            return;
        }
        let old = st.web_port;
        st.web_port = port;
        for f in 0..2 {
            if f == 1 && !st.have6 {
                continue;
            }
            let fam = if f == 1 { Family::V6 } else { Family::V4 };
            let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), fam, "mangle") else {
                continue;
            };
            sync_out_head(&mut t, old, port, st.root_direct);
            let _ = t.commit(self.kernel.as_ref());
        }
    }

    /// `tproxy_root_direct`: uid 0 bypass during a soft restart.
    pub fn tproxy_root_direct(&self, on: bool) {
        let mut st = self.tp.lock().unwrap();
        if !st.active || st.root_direct == on {
            return;
        }
        st.root_direct = on;
        for f in 0..2 {
            if f == 1 && !st.have6 {
                continue;
            }
            let fam = if f == 1 { Family::V6 } else { Family::V4 };
            let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), fam, "mangle") else {
                continue;
            };
            sync_out_head(&mut t, st.web_port, st.web_port, on);
            let _ = t.commit(self.kernel.as_ref());
        }
    }

    fn refresh_dynamic_locked(&self, st: &mut TproxyState) {
        if !st.active {
            return;
        }
        let cur = self.collect_dyn(st);
        let v4_changed = cur.v4 != st.dyn_.v4;
        let v6_changed = cur.v6 != st.dyn_.v6;
        let hs_changed = cur.hs != st.dyn_.hs;
        let rt_changed = cur.rt != st.dyn_.rt;

        if v4_changed || hs_changed {
            if let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), Family::V4, "mangle") {
                if v4_changed {
                    fill_local_chain(&mut t, false, &cur);
                }
                if hs_changed {
                    fill_pre_chain(&mut t, false, st.port, st, &cur);
                }
                let rc = t.commit(self.kernel.as_ref());
                if rc < 0 {
                    self.log_msg(&format!(
                        "tproxy: v4 dynamic sync failed: {}",
                        util::strerror(-rc)
                    ));
                }
            }
        }
        if st.have6 && (v6_changed || hs_changed) {
            if let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), Family::V6, "mangle") {
                if v6_changed {
                    fill_local_chain(&mut t, true, &cur);
                }
                if hs_changed {
                    fill_pre_chain(&mut t, true, st.port, st, &cur);
                }
                let rc = t.commit(self.kernel.as_ref());
                if rc < 0 {
                    self.log_msg(&format!(
                        "tproxy: v6 dynamic sync failed: {}",
                        util::strerror(-rc)
                    ));
                }
            }
        }
        if st.tether && rt_changed {
            self.tp_reply_sync(st, &cur);
        }
        if hs_changed && st.icmp {
            let ipv6 = st.ipv6;
            let old_hs = st.dyn_.hs.clone();
            let new_hs = cur.hs.clone();
            for h in &old_hs {
                self.fake_icmp_hs_iface(h, ipv6, false);
            }
            for h in &new_hs {
                self.fake_icmp_hs_iface(h, ipv6, true);
            }
        }
        if hs_changed && st.tether {
            self.log_msg(&format!(
                "tproxy: hotspot interfaces attached: {}",
                cur.hs.len()
            ));
        }
        st.dyn_ = cur;
    }

    /// One dynamic refresh cycle (the monitor thread's body per wakeup).
    pub fn tproxy_refresh_dynamic(&self) {
        let mut st = self.tp.lock().unwrap();
        self.refresh_dynamic_locked(&mut st);
    }

    fn tproxy_monitor_start(self: &Arc<Self>) -> bool {
        let mut w = Worker::new();
        let me = self.clone();
        if w.start("tproxy_monitor", move |stop| {
            me.tproxy_monitor_main(stop);
        }) {
            self.workers.lock().unwrap().tp_mon = Some(w);
            true
        } else {
            false
        }
    }

    fn tproxy_monitor_stop(&self) {
        let w = self.workers.lock().unwrap().tp_mon.take();
        if let Some(mut w) = w {
            w.stop();
        }
    }

    fn tproxy_monitor_main(self: Arc<Self>, stop: Arc<crate::service::worker::StopToken>) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut nl = match self.net.link_addr_monitor_open() {
                Ok(fd) => fd,
                Err(_) => -1,
            };
            loop {
                if stop.is_stopped() {
                    break;
                }
                let mut event = false;
                if nl >= 0 {
                    let mut waited = 0;
                    while waited < 10000 {
                        if stop.is_stopped() {
                            self.host.fd_close(nl);
                            return;
                        }
                        if crate::netlink::monitor_poll(nl, 100) {
                            event = true;
                            break;
                        }
                        waited += 100;
                    }
                } else if stop.wait(10000) {
                    break;
                }
                if event {
                    crate::netlink::monitor_drain(nl);
                    for _ in 0..15 {
                        if crate::service::worker::worker_wait(&stop, 250) {
                            self.host.fd_close(nl);
                            return;
                        }
                        if !crate::netlink::monitor_poll(nl, 0) {
                            break;
                        }
                        crate::netlink::monitor_drain(nl);
                    }
                }
                self.tproxy_refresh_dynamic();
            }
            if nl >= 0 {
                self.host.fd_close(nl);
                nl = -1;
            }
            let _ = nl;
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            while !stop.wait(10_000) {}
        }
        let _ = &self;
    }

    /// `tproxy_apply`: install the TPROXY firewall + policy routing.
    pub fn tproxy_apply(self: &Arc<Self>, port: i32, p: &TpPolicy) -> i32 {
        if !(1..=65535).contains(&port) {
            return 1;
        }
        let rev4 = probe_target(self.kernel.as_ref(), Family::V4, "TPROXY", 0, 1);
        if rev4 < 0 {
            self.log_msg(&format!(
                "tproxy: kernel lacks IPv4 xt_TPROXY ({}), switch Root engine to TUN",
                util::strerror(-rev4)
            ));
            return 1;
        }
        let rev6 = probe_target(self.kernel.as_ref(), Family::V6, "TPROXY", 1, 1);
        let have6 = rev6 >= 0;
        if p.ipv6 && !have6 {
            self.log_msg(&format!(
                "tproxy: kernel lacks IPv6 xt_TPROXY ({}), IPv6 traffic will be blocked",
                util::strerror(-rev6)
            ));
        }

        self.tproxy_clear();
        self.sync_exclude_apps();
        self.loosen_rpf_for_tproxy();

        {
            let mut st = self.tp.lock().unwrap();
            st.port = port;
            st.ipv6 = p.ipv6;
            st.tether = p.tether;
            st.have6 = have6;
            st.root_direct = false;
            st.web_port = self.webui_port();
            st.bypass.clear();
            for b in p.bypass.iter().take(8) {
                let bytes = b.as_bytes();
                let n = bytes.len().min(15);
                st.bypass
                    .push(String::from_utf8_lossy(&bytes[..n]).into_owned());
            }
            st.dyn_ = self.collect_dyn(&st);

            /* Policy routing: table 100 -> `local default dev lo` */
            let r4 = self.net.route_add_local_default(AF_INET, TP_TABLE);
            if r4 < 0 {
                self.log_msg(&format!(
                    "tproxy: cannot add IPv4 local route in table {}: {}",
                    TP_TABLE,
                    util::strerror(-r4)
                ));
                return 1;
            }
            self.tp_mark_rule(AF_INET, true);

            let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), Family::V4, "mangle") else {
                self.net.route_flush_table(AF_INET, TP_TABLE);
                drop(st);
                self.tproxy_clear();
                self.log_msg("tproxy: iptables mangle table unavailable");
                return 1;
            };
            build_tproxy_mangle(&mut t, false, port, p, &st, &st.dyn_);
            let rc = t.commit(self.kernel.as_ref());
            if rc < 0 {
                self.net.route_flush_table(AF_INET, TP_TABLE);
                drop(st);
                self.tproxy_clear();
                self.log_msg(&format!(
                    "tproxy: v4 mangle commit failed: {}",
                    util::strerror(-rc)
                ));
                return 1;
            }

            if let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), Family::V4, "filter") {
                add_input_guard(&mut t, port);
                if p.tether {
                    ensure_clean_chain(&mut t, TP_FWD_CHAIN);
                    for s in &p.skip4 {
                        t.append(TP_FWD_CHAIN, &ret_dst(s));
                    }
                    t.append(TP_FWD_CHAIN, &reject_tcp_reset());
                    t.append(TP_FWD_CHAIN, &reject_udp());
                    let jfwd = jump(TP_FWD_CHAIN);
                    while t.delete("FORWARD", &jfwd) == 0 {}
                    t.insert("FORWARD", 1, &jfwd);
                }
                let rc = t.commit(self.kernel.as_ref());
                if rc < 0 {
                    self.log_msg(&format!(
                        "tproxy: v4 filter commit failed: {}",
                        util::strerror(-rc)
                    ));
                }
            }

            /* IPv6: when xt_TPROXY v6 exists, mangle always intercepts :53 DNS. */
            let mut dns6_ok = false;
            if have6 && self.net.route_add_local_default(AF_INET6, TP_TABLE) == 0 {
                self.tp_mark_rule(AF_INET6, true);
                if let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), Family::V6, "mangle") {
                    build_tproxy_mangle(&mut t, true, port, p, &st, &st.dyn_);
                    let rc = t.commit(self.kernel.as_ref());
                    if rc == 0 {
                        dns6_ok = true;
                    } else {
                        self.log_msg(&format!(
                            "tproxy: v6 mangle commit failed: {}",
                            util::strerror(-rc)
                        ));
                    }
                }
            }
            st.have6 = dns6_ok;

            if let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), Family::V6, "filter") {
                if dns6_ok {
                    add_input_guard(&mut t, port);
                }
                if !p.ipv6 {
                    add_v6_block_filter(&mut t, p, dns6_ok);
                } else if p.tether {
                    ensure_clean_chain(&mut t, TP_FWD_CHAIN);
                    for s in &p.skip6 {
                        t.append(TP_FWD_CHAIN, &ret_dst(s));
                    }
                    t.append(TP_FWD_CHAIN, &reject_tcp_reset());
                    t.append(TP_FWD_CHAIN, &no_route_udp());
                    let jfwd = jump(TP_FWD_CHAIN);
                    while t.delete("FORWARD", &jfwd) == 0 {}
                    t.insert("FORWARD", 1, &jfwd);
                }
                let rc = t.commit(self.kernel.as_ref());
                if rc < 0 {
                    self.log_msg(&format!(
                        "tproxy: v6 filter commit failed: {}",
                        util::strerror(-rc)
                    ));
                }
            }

            if p.tether {
                self.tp_reply_sync(&st, &st.dyn_);
            }
            st.active = true;
            let v6s = if dns6_ok {
                if p.ipv6 {
                    "enabled"
                } else {
                    "dns-only"
                }
            } else {
                "off"
            };
            self.log_msg(&format!(
                "tproxy: applied on port {} (v4 rev{}, v6 {}, local v4={} v6={}, hotspot={})",
                port,
                rev4,
                v6s,
                st.dyn_.v4.len(),
                st.dyn_.v6.len(),
                st.dyn_.hs.len()
            ));
        }
        if !self.tproxy_monitor_start() {
            self.log_msg("tproxy: address monitor thread did not start");
        }
        0
    }

    /// `tproxy_clear`: remove every chain, rule, route and the monitor.
    pub fn tproxy_clear(&self) {
        self.tproxy_monitor_stop(); // outside self.tp: monitor thread takes it
        let mut st = self.tp.lock().unwrap();
        let was_active = st.active;
        st.active = false;
        st.have6 = false;
        st.root_direct = false;
        st.icmp = false;
        st.web_port = 0;
        st.dyn_ = TpDyn::default();

        for f in 0..2 {
            let fam = if f == 1 { AF_INET6 } else { AF_INET };
            let xfam = if f == 1 { Family::V6 } else { Family::V4 };
            if let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), xfam, "mangle") {
                drop_hook_chain(&mut t, "PREROUTING", TP_PRE_CHAIN);
                drop_hook_chain(&mut t, "OUTPUT", TP_OUT_CHAIN);
                let _ = t.flush_chain(TP_HS_CHAIN);
                let _ = t.delete_chain(TP_HS_CHAIN);
                let _ = t.flush_chain(TP_NET_CHAIN);
                let _ = t.delete_chain(TP_NET_CHAIN);
                let _ = t.flush_chain(TP_LOCAL_CHAIN);
                let _ = t.delete_chain(TP_LOCAL_CHAIN);
                let _ = t.commit(self.kernel.as_ref());
            }
            if let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), xfam, "filter") {
                drop_hook_chain(&mut t, "INPUT", TP_IN_CHAIN);
                drop_hook_chain(&mut t, "OUTPUT", TP_V6BLK_CHAIN);
                drop_hook_chain(&mut t, "FORWARD", TP_FWD_CHAIN);
                let _ = t.commit(self.kernel.as_ref());
            }
            self.tp_mark_rule(fam, false);
            let mut rrep = NlRule::new(fam);
            rrep.pref = TP_REPLY_PREF;
            self.net.rule_del_all(&rrep);
        }
        self.net.route_flush_table(AF_INET, TP_REPLY_TABLE);
        self.net.route_flush_table(AF_INET6, TP_REPLY_TABLE);
        if was_active {
            self.net.route_flush_table(AF_INET, TP_TABLE);
            self.net.route_flush_table(AF_INET6, TP_TABLE);
        }
    }
}

fn no_route_udp() -> IptSpec {
    IptSpec {
        proto: proto::UDP,
        target: Target::Reject,
        reject_with: RejectWith::NoRoute,
        ..IptSpec::default()
    }
}

fn ensure_clean_chain(t: &mut IptTx, chain: &str) {
    let _ = t.new_chain(chain);
    let _ = t.flush_chain(chain);
}

fn drop_hook_chain(t: &mut IptTx, hook: &str, chain: &str) {
    let j = jump(chain);
    while t.delete(hook, &j) == 0 {}
    let _ = t.flush_chain(chain);
    let _ = t.delete_chain(chain);
}

fn fill_local_chain(t: &mut IptTx, v6: bool, d: &TpDyn) {
    ensure_clean_chain(t, TP_LOCAL_CHAIN);
    let list: &[String] = if v6 { &d.v6 } else { &d.v4 };
    for addr in list {
        let cidr = format!("{addr}/{}", if v6 { 128 } else { 32 });
        t.append(TP_LOCAL_CHAIN, &ret_dst(&cidr));
    }
}

/// Rebuilds the dynamic head of XRAY_TP_OUT (WebUI sport bypass + soft-restart
/// root direct window) and XRAY_TP_PRE (lo fast-path + active hotspot jumps).
fn fill_pre_chain(t: &mut IptTx, v6: bool, port: i32, st: &TproxyState, d: &TpDyn) {
    let on_ip = if v6 { "::1" } else { "127.0.0.1" };
    ensure_clean_chain(t, TP_PRE_CHAIN);
    /* No `dport <WebUI port>` bypass: it only ever affected hotspot clients
     * (other ingress falls through anyway) and sent their traffic for that port
     * around TPROXY. Requests to the device itself return in XRAY_TP_HS. */
    for pr in [proto::TCP, proto::UDP] {
        let mut sp = tproxy_rule(pr, on_ip, port as u16);
        sp.in_if = Some("lo".into());
        sp.mark_match = true;
        sp.mark_val = PROXY_MARK;
        sp.mark_mask = PROXY_MARK;
        t.append(TP_PRE_CHAIN, &sp);
    }
    t.append(TP_PRE_CHAIN, &ret_in("lo"));

    if st.tether {
        for h in &d.hs {
            t.append(
                TP_PRE_CHAIN,
                &IptSpec {
                    in_if: Some(h.clone()),
                    target: Target::Jump,
                    jump_chain: Some(TP_HS_CHAIN.into()),
                    ..IptSpec::default()
                },
            );
        }
    }
}

/// The WebUI reply bypass sits above the Xray self rules, so it must not match
/// `lo`: Xray's transparent replies to apps carry the server's port as source
/// port and need those rules to clear PROXY_MARK.
fn sync_out_head(t: &mut IptTx, old_web: i32, new_web: i32, root_direct: bool) {
    let rt = IptSpec {
        owner: true,
        uid_lo: 0,
        uid_hi: 0,
        target: Target::Return,
        ..IptSpec::default()
    };
    if old_web > 0 {
        let old_rep = IptSpec {
            out_if: Some("lo".into()),
            out_inv: true,
            proto: proto::TCP,
            sport_lo: old_web,
            target: Target::Return,
            ..IptSpec::default()
        };
        while t.delete(TP_OUT_CHAIN, &old_rep) == 0 {}
    }
    while t.delete(TP_OUT_CHAIN, &rt) == 0 {}
    if new_web > 0 {
        let rep = IptSpec {
            out_if: Some("lo".into()),
            out_inv: true,
            proto: proto::TCP,
            sport_lo: new_web,
            target: Target::Return,
            ..IptSpec::default()
        };
        while t.delete(TP_OUT_CHAIN, &rep) == 0 {}
    }
    if root_direct {
        t.insert(TP_OUT_CHAIN, 1, &rt);
    }
    if new_web > 0 {
        let rep = IptSpec {
            out_if: Some("lo".into()),
            out_inv: true,
            proto: proto::TCP,
            sport_lo: new_web,
            target: Target::Return,
            ..IptSpec::default()
        };
        t.insert(TP_OUT_CHAIN, 1, &rep);
    }
}

fn build_tproxy_mangle(
    t: &mut IptTx,
    v6: bool,
    port: i32,
    p: &TpPolicy,
    st: &TproxyState,
    d: &TpDyn,
) {
    let on_ip = if v6 { "::1" } else { "127.0.0.1" };
    let skip: &[String] = if v6 { &p.skip6 } else { &p.skip4 };

    let _ = t.new_chain("XRAY_EXCLUDE_APP");
    fill_local_chain(t, v6, d);

    /* Hotspot target chain (only jumped to from active hotspot interfaces). */
    ensure_clean_chain(t, TP_HS_CHAIN);
    if p.tether {
        if v6 {
            t.append(TP_HS_CHAIN, &ret_dst("::1/128"));
            t.append(TP_HS_CHAIN, &ret_dst("fe80::/10"));
            t.append(TP_HS_CHAIN, &ret_dst("ff00::/8"));
        } else {
            t.append(TP_HS_CHAIN, &ret_dst("127.0.0.0/8"));
            t.append(TP_HS_CHAIN, &ret_dst("224.0.0.0/4"));
            t.append(TP_HS_CHAIN, &ret_dst("255.255.255.255/32"));
        }
        t.append(TP_HS_CHAIN, &jump(TP_LOCAL_CHAIN));
        for dport in [500, 4500] {
            t.append(
                TP_HS_CHAIN,
                &IptSpec {
                    proto: proto::UDP,
                    dport_lo: dport,
                    target: Target::Return,
                    ..IptSpec::default()
                },
            );
        }
        for pr in [proto::UDP, proto::TCP] {
            t.append(TP_HS_CHAIN, &tproxy_dns(pr, on_ip, port as u16));
        }
        if !v6 || p.ipv6 {
            let _ = t.new_chain(crate::service::routing::UPSTREAM_CHAIN);
            t.append(TP_HS_CHAIN, &jump(crate::service::routing::UPSTREAM_CHAIN));
            for s in skip {
                if v6 && s == "::ffff:0:0/96" {
                    continue;
                }
                t.append(TP_HS_CHAIN, &ret_dst(s));
            }
            for pr in [proto::UDP, proto::TCP] {
                t.append(TP_HS_CHAIN, &tproxy_rule(pr, on_ip, port as u16));
            }
        }
    }

    fill_pre_chain(t, v6, port, st, d);

    /* Outgoing local traffic chain (mangle/OUTPUT). */
    ensure_clean_chain(t, TP_OUT_CHAIN);
    // 1. Xray self bypass (both uid and gid).
    t.append(TP_OUT_CHAIN, &mark_owner_uid(MV_XRAY_UID, PROXY_MARK));
    t.append(TP_OUT_CHAIN, &ret_owner_uid(MV_XRAY_UID));
    t.append(TP_OUT_CHAIN, &mark_owner_gid(MV_XRAY_BPF_GID, PROXY_MARK));
    t.append(TP_OUT_CHAIN, &ret_owner_gid(MV_XRAY_BPF_GID));
    // 2. Per-app exclusions.
    t.append(TP_OUT_CHAIN, &jump("XRAY_EXCLUDE_APP"));
    // 3. Interface exclusions & networkMode before DNS capture.
    t.append(TP_OUT_CHAIN, &ret_out("lo"));
    for b in &p.bypass {
        t.append(TP_OUT_CHAIN, &ret_out(b));
    }
    if p.mode == 1 {
        for m in &p.mobile {
            t.append(TP_OUT_CHAIN, &ret_out(m));
        }
    } else if p.mode == 2 {
        ensure_clean_chain(t, TP_NET_CHAIN);
        for m in &p.mobile {
            t.append(TP_NET_CHAIN, &ret_out(m));
        }
        t.append(TP_NET_CHAIN, &sp(Target::Accept));
        t.append(TP_OUT_CHAIN, &jump(TP_NET_CHAIN));
    }
    // 4. Radio/IMS, clatd, tethering dnsmasq, IPSec/VoWiFi.
    t.append(TP_OUT_CHAIN, &ret_owner_uid(AID_RADIO_UID));
    t.append(TP_OUT_CHAIN, &ret_owner_uid(AID_CLAT_UID));
    if !p.tether {
        t.append(TP_OUT_CHAIN, &ret_owner_uid(AID_TETHER_DNS));
    }
    for dport in [500, 4500] {
        t.append(
            TP_OUT_CHAIN,
            &IptSpec {
                proto: proto::UDP,
                dport_lo: dport,
                target: Target::Return,
                ..IptSpec::default()
            },
        );
    }
    // 5. Loopback, link-local, multicast and own-device IPs.
    if v6 {
        t.append(TP_OUT_CHAIN, &ret_dst("::1/128"));
        t.append(TP_OUT_CHAIN, &ret_dst("fe80::/10"));
        t.append(TP_OUT_CHAIN, &ret_dst("ff00::/8"));
    } else {
        t.append(TP_OUT_CHAIN, &ret_dst("127.0.0.0/8"));
        t.append(TP_OUT_CHAIN, &ret_dst("224.0.0.0/4"));
        t.append(TP_OUT_CHAIN, &ret_dst("255.255.255.255/32"));
    }
    t.append(TP_OUT_CHAIN, &jump(TP_LOCAL_CHAIN));
    // 6. DNS :53 capture (both v4 and v6, ahead of private LAN CIDR bypass).
    for pr in [proto::UDP, proto::TCP] {
        t.append(
            TP_OUT_CHAIN,
            &IptSpec {
                proto: pr,
                dport_lo: 53,
                target: Target::Mark,
                set_mark: PROXY_MARK,
                set_mask: PROXY_MARK,
                ..IptSpec::default()
            },
        );
        t.append(
            TP_OUT_CHAIN,
            &IptSpec {
                proto: pr,
                dport_lo: 53,
                target: Target::Return,
                ..IptSpec::default()
            },
        );
    }
    // 7. General TCP/UDP marking.
    if !v6 || p.ipv6 {
        let _ = t.new_chain(crate::service::routing::UPSTREAM_CHAIN);
        t.append(TP_OUT_CHAIN, &jump(crate::service::routing::UPSTREAM_CHAIN));
        for s in skip {
            if v6 && s == "::ffff:0:0/96" {
                continue;
            }
            t.append(TP_OUT_CHAIN, &ret_dst(s));
        }
        t.append(TP_OUT_CHAIN, &mark_proto(proto::TCP));
        t.append(TP_OUT_CHAIN, &mark_proto(proto::UDP));
    }

    sync_out_head(t, 0, st.web_port, st.root_direct);

    let jpre = jump(TP_PRE_CHAIN);
    let jout = jump(TP_OUT_CHAIN);
    while t.delete("PREROUTING", &jpre) == 0 {}
    while t.delete("OUTPUT", &jout) == 0 {}
    t.insert("PREROUTING", 1, &jpre);
    t.append("OUTPUT", &jout);
}

/// Stealth + anti-spoofing + loop guard in filter/INPUT.
fn add_input_guard(t: &mut IptTx, port: i32) {
    ensure_clean_chain(t, TP_IN_CHAIN);
    t.append(
        TP_IN_CHAIN,
        &IptSpec {
            proto: proto::TCP,
            dport_lo: port,
            mark_match: true,
            mark_inv: true,
            mark_val: PROXY_MARK,
            mark_mask: PROXY_MARK,
            target: Target::Reject,
            reject_with: RejectWith::TcpReset,
            ..IptSpec::default()
        },
    );
    t.append(
        TP_IN_CHAIN,
        &IptSpec {
            proto: proto::UDP,
            dport_lo: port,
            mark_match: true,
            mark_inv: true,
            mark_val: PROXY_MARK,
            mark_mask: PROXY_MARK,
            target: Target::Reject,
            ..IptSpec::default()
        },
    );
    let jin = jump(TP_IN_CHAIN);
    while t.delete("INPUT", &jin) == 0 {}
    t.insert("INPUT", 1, &jin);
}

/// When enableIPv6 is off: reject non-DNS IPv6 TCP/UDP with ICMPv6 No Route.
fn add_v6_block_filter(t: &mut IptTx, p: &TpPolicy, dns6_tproxied: bool) {
    let _ = t.new_chain("XRAY_EXCLUDE_APP");
    ensure_clean_chain(t, TP_V6BLK_CHAIN);
    t.append(TP_V6BLK_CHAIN, &ret_owner_uid(MV_XRAY_UID));
    t.append(TP_V6BLK_CHAIN, &ret_owner_gid(MV_XRAY_BPF_GID));
    t.append(TP_V6BLK_CHAIN, &jump("XRAY_EXCLUDE_APP"));
    t.append(TP_V6BLK_CHAIN, &ret_out("lo"));
    t.append(TP_V6BLK_CHAIN, &ret_dst("::1/128"));
    t.append(TP_V6BLK_CHAIN, &ret_dst("fe80::/10"));
    t.append(TP_V6BLK_CHAIN, &ret_dst("ff00::/8"));
    t.append(TP_V6BLK_CHAIN, &ret_owner_uid(AID_RADIO_UID));
    t.append(TP_V6BLK_CHAIN, &ret_owner_uid(AID_CLAT_UID));
    for b in &p.bypass {
        t.append(TP_V6BLK_CHAIN, &ret_out(b));
    }
    t.append(
        TP_V6BLK_CHAIN,
        &IptSpec {
            proto: proto::ICMPV6,
            target: Target::Return,
            ..IptSpec::default()
        },
    );
    if dns6_tproxied {
        t.append(
            TP_V6BLK_CHAIN,
            &IptSpec {
                mark_match: true,
                mark_val: PROXY_MARK,
                mark_mask: PROXY_MARK,
                target: Target::Return,
                ..IptSpec::default()
            },
        );
    }
    if p.mode == 1 {
        for m in &p.mobile {
            t.append(TP_V6BLK_CHAIN, &ret_out(m));
        }
        t.append(TP_V6BLK_CHAIN, &reject_no_route());
    } else if p.mode == 2 {
        for m in &p.mobile {
            t.append(
                TP_V6BLK_CHAIN,
                &IptSpec {
                    out_if: Some(m.clone()),
                    target: Target::Reject,
                    reject_with: RejectWith::NoRoute,
                    ..IptSpec::default()
                },
            );
        }
    } else {
        t.append(TP_V6BLK_CHAIN, &reject_no_route());
    }
    let jblk = jump(TP_V6BLK_CHAIN);
    while t.delete("OUTPUT", &jblk) == 0 {}
    t.append("OUTPUT", &jblk);

    /* Also block forwarded IPv6 from hotspot clients when IPv6 is disabled. */
    ensure_clean_chain(t, TP_FWD_CHAIN);
    t.append(TP_FWD_CHAIN, &reject_no_route());
    let jfwd = jump(TP_FWD_CHAIN);
    while t.delete("FORWARD", &jfwd) == 0 {}
    t.insert("FORWARD", 1, &jfwd);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{FakeNetlink, NetlinkBackend, RTN_LOCAL, RT_TABLE_MAIN};
    use crate::paths::TUN_NAME;
    use crate::service::iface::tests::{base64, test_daemon_with};
    use crate::service::runtime::{seed_kernel, FakeHost};
    use crate::xtables::FakeKernel;

    fn write_settings(d: &Daemon, json: &str) {
        util::write_file(&d.paths.settings_file(), base64(json.as_bytes()).as_bytes()).unwrap();
    }

    fn write_config(d: &Daemon, json: &str) {
        util::write_file(&d.paths.config_file(), json.as_bytes()).unwrap();
    }

    const TPROXY_CFG: &str = r#"{"inbounds":[{"tag":"tun-in","protocol":"dokodemo-door","port":810,"settings":{},"streamSettings":{"sockopt":{"tproxy":"tproxy"}}}]}"#;

    fn chain_check(
        kernel: &FakeKernel,
        fam: Family,
        table: &str,
        chain: &str,
        spec: &IptSpec,
    ) -> i32 {
        match IptTx::begin(kernel, fam, table) {
            Ok(t) => t.check(chain, spec),
            Err(e) => e,
        }
    }

    fn has_local_default_route(net: &FakeNetlink, fam: i32, table: u32) -> bool {
        net.state
            .lock()
            .unwrap()
            .routes
            .iter()
            .any(|r| r.family == fam && r.table == table && r.rtype == RTN_LOCAL && r.dst.is_none())
    }

    #[test]
    fn tproxy_apply_clear_webui_and_root_direct() {
        let root = std::env::temp_dir().join(format!("mv2r_tp_life_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let _ = std::fs::remove_dir_all(&root);
        let net = Arc::new(FakeNetlink::new());
        net.add_link("lo", 1, true);
        net.add_link("wlan0", 2, true);
        net.add_link(TUN_NAME, 9, false);
        net.with_state(|s| s.default_table = 1002);
        net.route_add_default(AF_INET, 1002, "wlan0", None, 0);
        let a4: IpAddr = "192.168.1.5".parse().unwrap();
        let a6: IpAddr = "2001:db8:1::5".parse().unwrap();
        assert_eq!(net.addr_add(AF_INET, "wlan0", a4, 24, 0, false), 0);
        assert_eq!(net.addr_add(AF_INET6, "wlan0", a6, 64, 0, false), 0);
        let kernel = Arc::new(FakeKernel::new());
        seed_kernel(&kernel);
        let host = Arc::new(FakeHost::new());
        host.with_state(|s| {
            s.dirs.insert(
                "/proc/sys/net/ipv4/conf".into(),
                vec![
                    ".".into(),
                    "..".into(),
                    "all".into(),
                    "default".into(),
                    "lo".into(),
                    "wlan0".into(),
                ],
            );
        });
        let (d, sink) = test_daemon_with(&r, net.clone(), kernel.clone(), host.clone());
        write_settings(&d, r#"{"enableIPv6":false,"allowTether":false}"#);
        write_config(&d, TPROXY_CFG);
        d.state.lock().unwrap().real_iface = "wlan0".into();
        d.state.lock().unwrap().real_iface_at = 100_000;

        assert_eq!(d.apply_routing_rules(), 0);
        let logs = sink.text();
        assert!(
            logs.contains(
                "tproxy: applied on port 810 (v4 rev1, v6 dns-only, local v4=1 v6=1, hotspot=0)"
            ),
            "{logs}"
        );
        {
            let st = d.tp.lock().unwrap();
            assert!(st.active);
            assert!(st.have6);
            assert_eq!(st.port, 810);
            assert_eq!(st.dyn_.v4, vec!["192.168.1.5".to_string()]);
            assert_eq!(st.dyn_.v6, vec!["2001:db8:1::5".to_string()]);
            assert!(st.dyn_.hs.is_empty());
        }
        // rp_filter loosened everywhere except lo.
        host.with_state(|s| {
            assert_eq!(
                s.sysctl
                    .get("/proc/sys/net/ipv4/conf/all/rp_filter")
                    .map(String::as_str),
                Some("2")
            );
            assert_eq!(
                s.sysctl
                    .get("/proc/sys/net/ipv4/conf/default/rp_filter")
                    .map(String::as_str),
                Some("2")
            );
            assert_eq!(
                s.sysctl
                    .get("/proc/sys/net/ipv4/conf/wlan0/rp_filter")
                    .map(String::as_str),
                Some("2")
            );
            assert!(!s
                .sysctl
                .contains_key("/proc/sys/net/ipv4/conf/lo/rp_filter"));
        });

        // Policy routing: pref 990 mark rule + local default route in table 100
        // for both families (v6 is dns-only even with enableIPv6 off).
        assert!(net.rule_exists(AF_INET, TP_PREF, true, PROXY_MARK, 100));
        assert!(net.rule_exists(AF_INET6, TP_PREF, true, PROXY_MARK, 100));
        assert!(has_local_default_route(&net, AF_INET, 100));
        assert!(has_local_default_route(&net, AF_INET6, 100));
        // Upstream on-link bypass lives in the XRAY_UPSTREAM chain in tproxy
        // mode (the ip rules 5026/5031 are tun-only: g_up_tun = !tproxy).
        let snap = net.snapshot();
        assert!(!snap.iter().any(|r| r.pref == 5026 || r.pref == 5031));
        assert!(
            logs.contains("upstream bypass: 192.168.1.0/24 (wlan0)"),
            "{logs}"
        );
        let up_accept = IptSpec {
            dst: Some("192.168.1.0/24".into()),
            target: Target::Accept,
            ..IptSpec::default()
        };
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                crate::service::routing::UPSTREAM_CHAIN,
                &up_accept
            ),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                TP_OUT_CHAIN,
                &jump(crate::service::routing::UPSTREAM_CHAIN)
            ),
            0
        );

        // mangle rules
        let pre_tcp = IptSpec {
            in_if: Some("lo".into()),
            proto: proto::TCP,
            mark_match: true,
            mark_val: PROXY_MARK,
            mark_mask: PROXY_MARK,
            target: Target::Tproxy,
            tproxy_ip: Some("127.0.0.1".into()),
            tproxy_port: 810,
            set_mark: PROXY_MARK,
            set_mask: PROXY_MARK,
            ..IptSpec::default()
        };
        let pre_udp = IptSpec {
            proto: proto::UDP,
            ..pre_tcp.clone()
        };
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                "PREROUTING",
                &jump(TP_PRE_CHAIN)
            ),
            0
        );
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", "OUTPUT", &jump(TP_OUT_CHAIN)),
            0
        );
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", TP_PRE_CHAIN, &pre_tcp),
            0
        );
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", TP_PRE_CHAIN, &pre_udp),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                TP_OUT_CHAIN,
                &mark_owner_uid(MV_XRAY_UID, PROXY_MARK)
            ),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                TP_OUT_CHAIN,
                &ret_owner_uid(MV_XRAY_UID)
            ),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                TP_OUT_CHAIN,
                &mark_owner_gid(MV_XRAY_BPF_GID, PROXY_MARK)
            ),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                TP_OUT_CHAIN,
                &ret_owner_gid(MV_XRAY_BPF_GID)
            ),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                TP_LOCAL_CHAIN,
                &ret_dst("192.168.1.5/32")
            ),
            0
        );
        // Step 6: :53 DNS capture in XRAY_TP_OUT marks (with PROXY_MARK) and
        // returns BEFORE the LAN skip list; step 7 then marks general TCP/UDP
        // (v4 always; v6 only when enableIPv6 is on).
        let any_mark = |pr: i32| IptSpec {
            proto: pr,
            target: Target::Mark,
            set_mark: PROXY_MARK,
            set_mask: PROXY_MARK,
            ..IptSpec::default()
        };
        for pr in [proto::UDP, proto::TCP] {
            let dns_mark = IptSpec {
                proto: pr,
                dport_lo: 53,
                target: Target::Mark,
                set_mark: PROXY_MARK,
                set_mask: PROXY_MARK,
                ..IptSpec::default()
            };
            let dns_ret = IptSpec {
                proto: pr,
                dport_lo: 53,
                target: Target::Return,
                ..IptSpec::default()
            };
            assert_eq!(
                chain_check(&kernel, Family::V4, "mangle", TP_OUT_CHAIN, &dns_mark),
                0
            );
            assert_eq!(
                chain_check(&kernel, Family::V4, "mangle", TP_OUT_CHAIN, &dns_ret),
                0
            );
            assert_eq!(
                chain_check(&kernel, Family::V4, "mangle", TP_OUT_CHAIN, &any_mark(pr)),
                0
            );
            assert_eq!(
                chain_check(&kernel, Family::V6, "mangle", TP_OUT_CHAIN, &dns_mark),
                0
            );
            assert_eq!(
                chain_check(&kernel, Family::V6, "mangle", TP_OUT_CHAIN, &any_mark(pr)),
                -2
            );
        }
        // Step 4: radio/clat/clat-tether + IKE bypasses.
        for uid in [1001u32, 1029, 1052] {
            assert_eq!(
                chain_check(
                    &kernel,
                    Family::V4,
                    "mangle",
                    TP_OUT_CHAIN,
                    &ret_owner_uid(uid)
                ),
                0
            );
        }
        for dport in [500, 4500] {
            assert_eq!(
                chain_check(
                    &kernel,
                    Family::V4,
                    "mangle",
                    TP_OUT_CHAIN,
                    &IptSpec {
                        proto: proto::UDP,
                        dport_lo: dport,
                        target: Target::Return,
                        ..IptSpec::default()
                    }
                ),
                0
            );
        }
        assert_eq!(
            chain_check(&kernel, Family::V6, "mangle", TP_PRE_CHAIN, &pre_tcp),
            -22 // 127.0.0.1 is not valid for v6; verify using v6 spec below
        );
        let pre_tcp6 = IptSpec {
            tproxy_ip: Some("::1".into()),
            ..pre_tcp.clone()
        };
        assert_eq!(
            chain_check(&kernel, Family::V6, "mangle", TP_PRE_CHAIN, &pre_tcp6),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V6,
                "mangle",
                TP_LOCAL_CHAIN,
                &ret_dst("2001:db8:1::5/128")
            ),
            0
        );
        // filter: input guard (v4 + v6), v6 block when IPv6 is off.
        let guard_tcp = IptSpec {
            proto: proto::TCP,
            dport_lo: 810,
            mark_match: true,
            mark_inv: true,
            mark_val: PROXY_MARK,
            mark_mask: PROXY_MARK,
            target: Target::Reject,
            reject_with: RejectWith::TcpReset,
            ..IptSpec::default()
        };
        assert_eq!(
            chain_check(&kernel, Family::V4, "filter", "INPUT", &jump(TP_IN_CHAIN)),
            0
        );
        assert_eq!(
            chain_check(&kernel, Family::V4, "filter", TP_IN_CHAIN, &guard_tcp),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V6,
                "filter",
                "OUTPUT",
                &jump(TP_V6BLK_CHAIN)
            ),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V6,
                "filter",
                TP_V6BLK_CHAIN,
                &reject_no_route()
            ),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V6,
                "filter",
                "FORWARD",
                &jump(TP_FWD_CHAIN)
            ),
            0
        );
        // tproxy engine must not build the tun chains.
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", "OUTPUT", &jump("XRAY_MARK")),
            -2
        );

        // WebUI sync while tproxy is active: TP chains updated, and the tun
        // XRAY_MARK rules are skipped because OUTPUT does not jump XRAY_MARK.
        util::write_file(
            &d.data_path("webui_remote.json"),
            br#"{"enabled": true, "user":"admin", "hash":"x", "salt":"y", "port":8443}"#,
        )
        .unwrap();
        d.webui_rules_sync();
        assert_eq!(d.state.lock().unwrap().web_port, 8443);
        let web_rep = IptSpec {
            out_if: Some("lo".into()),
            out_inv: true,
            proto: proto::TCP,
            sport_lo: 8443,
            target: Target::Return,
            ..IptSpec::default()
        };
        let web_req = IptSpec {
            proto: proto::TCP,
            dport_lo: 8443,
            target: Target::Return,
            ..IptSpec::default()
        };
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", TP_OUT_CHAIN, &web_rep),
            0
        );
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", TP_PRE_CHAIN, &web_req),
            -2
        );
        assert_eq!(
            chain_check(&kernel, Family::V6, "mangle", TP_OUT_CHAIN, &web_rep),
            0
        );
        assert_eq!(
            chain_check(&kernel, Family::V6, "mangle", TP_PRE_CHAIN, &web_req),
            -2
        );
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", "OUTPUT", &jump("XRAY_MARK")),
            -2
        );

        // Soft-restart root direct window.
        d.tproxy_root_direct(true);
        let uid0 = owner_spec_zero();
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", TP_OUT_CHAIN, &uid0),
            0
        );
        assert_eq!(
            chain_check(&kernel, Family::V6, "mangle", TP_OUT_CHAIN, &uid0),
            0
        );
        d.tproxy_root_direct(false);
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", TP_OUT_CHAIN, &uid0),
            -2
        );
        // WebUI bypass still present after the window closes.
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", TP_OUT_CHAIN, &web_rep),
            0
        );

        // Changing the WebUI port deletes the old `! -o lo` reply bypass and
        // inserts the new one (XRAY_TP_PRE is untouched).
        util::write_file(
            &d.data_path("webui_remote.json"),
            br#"{"enabled": true, "user":"admin", "hash":"x", "salt":"y", "port":9443}"#,
        )
        .unwrap();
        d.webui_rules_sync();
        assert_eq!(d.state.lock().unwrap().web_port, 9443);
        let web_rep2 = IptSpec {
            sport_lo: 9443,
            ..web_rep.clone()
        };
        for fam in [Family::V4, Family::V6] {
            assert_eq!(
                chain_check(&kernel, fam, "mangle", TP_OUT_CHAIN, &web_rep),
                -2
            );
            assert_eq!(
                chain_check(&kernel, fam, "mangle", TP_OUT_CHAIN, &web_rep2),
                0
            );
        }
        let web_req2 = IptSpec {
            dport_lo: 9443,
            ..web_req.clone()
        };
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", TP_PRE_CHAIN, &web_req2),
            -2
        );
        assert_eq!(
            chain_check(&kernel, Family::V6, "mangle", TP_PRE_CHAIN, &web_req2),
            -2
        );

        // Teardown.
        d.clear_routing_rules();
        let logs = sink.text();
        assert!(!d.tp.lock().unwrap().active);
        assert!(!d.tp.lock().unwrap().have6);
        assert!(d.workers.lock().unwrap().tp_mon.is_none());
        assert!(!net.rule_exists(AF_INET, TP_PREF, true, PROXY_MARK, 100));
        assert!(!net.rule_exists(AF_INET6, TP_PREF, true, PROXY_MARK, 100));
        assert!(!net.rule_exists(AF_INET, 5026, false, 0, RT_TABLE_MAIN as i32));
        assert!(!has_local_default_route(&net, AF_INET, 100));
        assert!(!has_local_default_route(&net, AF_INET6, 100));
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                "PREROUTING",
                &jump(TP_PRE_CHAIN)
            ),
            -2
        );
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", "OUTPUT", &jump(TP_OUT_CHAIN)),
            -2
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                TP_OUT_CHAIN,
                &ret_owner_uid(MV_XRAY_UID)
            ),
            -2
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                "OUTPUT",
                &jump("XRAY_UPSTREAM")
            ),
            -2
        );
        assert_eq!(
            chain_check(&kernel, Family::V4, "filter", "INPUT", &jump(TP_IN_CHAIN)),
            -2
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V6,
                "filter",
                "OUTPUT",
                &jump(TP_V6BLK_CHAIN)
            ),
            -2
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V6,
                "filter",
                "FORWARD",
                &jump(TP_FWD_CHAIN)
            ),
            -2
        );
        let _ = logs;
        let _ = std::fs::remove_dir_all(&root);
    }

    fn owner_spec_zero() -> IptSpec {
        IptSpec {
            owner: true,
            uid_lo: 0,
            uid_hi: 0,
            target: Target::Return,
            ..IptSpec::default()
        }
    }

    #[test]
    fn tproxy_tether_hotspot_and_dynamic_refresh() {
        let root = std::env::temp_dir().join(format!("mv2r_tp_hs_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let _ = std::fs::remove_dir_all(&root);
        let net = Arc::new(FakeNetlink::new());
        net.add_link("lo", 1, true);
        net.add_link("wlan0", 2, true);
        net.add_link("rmnet_data0", 3, true);
        net.with_state(|s| s.default_table = 1003);
        net.route_add_default(AF_INET, 1003, "rmnet_data0", None, 0);
        // Hotspot AP address + CE client subnet on wlan0.
        let hs4: IpAddr = "192.168.43.1".parse().unwrap();
        let hs6: IpAddr = "2001:db8:aa::1".parse().unwrap();
        let linklocal: IpAddr = "fe80::1".parse().unwrap();
        let up4: IpAddr = "10.0.0.5".parse().unwrap();
        assert_eq!(net.addr_add(AF_INET, "wlan0", hs4, 24, 0, false), 0);
        assert_eq!(net.addr_add(AF_INET6, "wlan0", hs6, 64, 0, false), 0);
        assert_eq!(net.addr_add(AF_INET6, "wlan0", linklocal, 64, 0, false), 0);
        assert_eq!(net.addr_add(AF_INET, "rmnet_data0", up4, 30, 0, false), 0);
        let kernel = Arc::new(FakeKernel::new());
        seed_kernel(&kernel);
        let host = Arc::new(FakeHost::new());
        let (d, sink) = test_daemon_with(&r, net.clone(), kernel.clone(), host);
        write_settings(&d, r#"{"enableIPv6":true,"allowTether":true}"#);
        write_config(&d, TPROXY_CFG);
        d.state.lock().unwrap().real_iface = "rmnet_data0".into();
        d.state.lock().unwrap().real_iface_at = 100_000;

        assert_eq!(d.apply_routing_rules(), 0);
        let logs = sink.text();
        assert!(
            logs.contains(
                "tproxy: applied on port 810 (v4 rev1, v6 enabled, local v4=2 v6=1, hotspot=1)"
            ),
            "{logs}"
        );
        {
            let st = d.tp.lock().unwrap();
            assert_eq!(st.dyn_.hs, vec!["wlan0".to_string()]);
            assert_eq!(st.dyn_.rt.len(), 2);
        }
        // Reply table 106 + rule pref 995 for both families.
        assert!(net.rule_exists(AF_INET, TP_REPLY_PREF, false, 0, TP_REPLY_TABLE as i32));
        assert!(net.rule_exists(AF_INET6, TP_REPLY_PREF, false, 0, TP_REPLY_TABLE as i32));
        net.with_state(|s| {
            assert!(s.routes.iter().any(|r| r.family == AF_INET
                && r.table == TP_REPLY_TABLE
                && r.dev.as_deref() == Some("wlan0")
                && r.dst == Some("192.168.43.0".parse().unwrap())
                && r.plen == 24));
            assert!(s.routes.iter().any(|r| r.family == AF_INET6
                && r.table == TP_REPLY_TABLE
                && r.dev.as_deref() == Some("wlan0")
                && r.dst == Some("2001:db8:aa::".parse().unwrap())
                && r.plen == 64));
        });
        // Upstream on-link bypass chain (10.0.0.4/30); tproxy keeps ip rules
        // 5026/5031 out (they are tun-only), only the chain is used.
        let snap = net.snapshot();
        assert!(!snap.iter().any(|r| r.pref == 5026 || r.pref == 5031));
        let up_accept = IptSpec {
            dst: Some("10.0.0.4/30".into()),
            target: Target::Accept,
            ..IptSpec::default()
        };
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                crate::service::routing::UPSTREAM_CHAIN,
                &up_accept
            ),
            0
        );
        // TP_PRE jumps into TP_HS for the hotspot interface.
        let hs_jump = IptSpec {
            in_if: Some("wlan0".into()),
            target: Target::Jump,
            jump_chain: Some(TP_HS_CHAIN.into()),
            ..IptSpec::default()
        };
        let hs_jump6 = hs_jump.clone();
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", TP_PRE_CHAIN, &hs_jump),
            0
        );
        assert_eq!(
            chain_check(&kernel, Family::V6, "mangle", TP_PRE_CHAIN, &hs_jump6),
            0
        );
        // TP_HS has the DNS TPROXY rules, skip bypass and general TPROXY.
        let hs_dns = IptSpec {
            proto: proto::UDP,
            dport_lo: 53,
            target: Target::Tproxy,
            tproxy_ip: Some("127.0.0.1".into()),
            tproxy_port: 810,
            set_mark: PROXY_MARK,
            set_mask: PROXY_MARK,
            ..IptSpec::default()
        };
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", TP_HS_CHAIN, &hs_dns),
            0
        );
        let hs_dns6 = IptSpec {
            tproxy_ip: Some("::1".into()),
            ..hs_dns.clone()
        };
        assert_eq!(
            chain_check(&kernel, Family::V6, "mangle", TP_HS_CHAIN, &hs_dns6),
            0
        );
        // Forward guard chains reject unproxied forwarding.
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "filter",
                TP_FWD_CHAIN,
                &reject_tcp_reset()
            ),
            0
        );
        assert_eq!(
            chain_check(&kernel, Family::V6, "filter", TP_FWD_CHAIN, &no_route_udp()),
            0
        );
        // fake ICMP hotspot rules attached for wlan0 (nat v4 + mangle v6).
        let icmp4 = IptSpec {
            in_if: Some("wlan0".into()),
            proto: proto::ICMP,
            icmp: true,
            icmp_type: 8,
            target: Target::Redirect,
            ..IptSpec::default()
        };
        let icmp6 = IptSpec {
            in_if: Some("wlan0".into()),
            proto: proto::ICMPV6,
            icmp: true,
            icmp_type: 128,
            target: Target::Mark,
            set_mark: crate::service::routing::ICMP_MARK,
            set_mask: crate::service::routing::ICMP_MARK,
            ..IptSpec::default()
        };
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "nat",
                crate::service::routing::ICMP_HS_CHAIN,
                &icmp4
            ),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V6,
                "mangle",
                crate::service::routing::ICMP_HS_CHAIN,
                &icmp6
            ),
            0
        );

        // Hotspot goes away: dynamic refresh removes hooks, reply routes,
        // rules, local IPs and fake-ICMP hotspot rules.
        net.with_state(|s| s.addrs.retain(|a| a.dev != "wlan0"));
        d.tproxy_refresh_dynamic();
        let logs = sink.text();
        assert!(
            logs.contains("tproxy: hotspot interfaces attached: 0"),
            "{logs}"
        );
        assert!(!net.rule_exists(AF_INET, TP_REPLY_PREF, false, 0, TP_REPLY_TABLE as i32));
        assert!(!net.rule_exists(AF_INET6, TP_REPLY_PREF, false, 0, TP_REPLY_TABLE as i32));
        net.with_state(|s| {
            assert!(!s.routes.iter().any(|r| r.table == TP_REPLY_TABLE));
        });
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", TP_PRE_CHAIN, &hs_jump),
            -2
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                TP_LOCAL_CHAIN,
                &ret_dst("192.168.43.1/32")
            ),
            -2
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "nat",
                crate::service::routing::ICMP_HS_CHAIN,
                &icmp4
            ),
            -2
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V6,
                "mangle",
                crate::service::routing::ICMP_HS_CHAIN,
                &icmp6
            ),
            -2
        );

        d.clear_routing_rules();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn config_port_detects_tproxy_inbound() {
        let cfg = br#"{"inbounds":[{"tag":"socks","protocol":"socks","port":1080,"settings":{}},{"tag":"tun-in","port":810,"protocol":"dokodemo-door","streamSettings":{"sockopt":{"tproxy":"tproxy"}}}]}"#;
        assert_eq!(parse_config_port(cfg), Some(810));
        // port as string and custom value
        let cfg =
            br#"{"inbounds":[{"port":"12345","streamSettings":{"sockopt":{"tproxy":"tproxy"}}}]}"#;
        assert_eq!(parse_config_port(cfg), Some(12345));
        // tproxy requested without a top-level port: default 810
        let cfg = br#"{"inbounds":[{"settings":{"tproxy":"tproxy"}}]}"#;
        assert_eq!(parse_config_port(cfg), Some(TPROXY_PORT));
        // "tproxy":"tproxy" only mentioned inside a remark string is ignored
        let cfg = br#"{"inbounds":[{"port":1080,"remark":"\"tproxy\":\"tproxy\"","settings":{}}]}"#;
        assert_eq!(parse_config_port(cfg), None);
        // nested port inside sockopt is not top-level
        let cfg = br#"{"inbounds":[{"port":810,"streamSettings":{"sockopt":{"port":999,"tproxy":"tproxy"}}}]}"#;
        assert_eq!(parse_config_port(cfg), Some(810));
        // first tproxy inbound wins
        let cfg = br#"{"inbounds":[{"port":900,"streamSettings":{"sockopt":{"tproxy":"tproxy"}}},{"port":901,"streamSettings":{"sockopt":{"tproxy":"tproxy"}}}]}"#;
        assert_eq!(parse_config_port(cfg), Some(900));
        assert_eq!(parse_config_port(b""), None);
        assert_eq!(parse_config_port(br#"{"inbounds":[]}"#), None);
    }
}
