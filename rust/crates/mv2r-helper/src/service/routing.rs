//! Routing rules and firewall, ported from `native/jni/service/routing.c`.

use std::net::IpAddr;
use std::sync::Arc;

use crate::netlink::{
    NlRule, AF_INET, AF_INET6, FR_ACT_GOTO, FR_ACT_NOP, FR_ACT_UNREACHABLE, RT_TABLE_MAIN,
};
use crate::paths::{
    MV_XRAY_BPF_GID, MV_XRAY_LEGACY_UID, MV_XRAY_UID, PLAIN_POOL_NET, PLAIN_POOL_PORT, PROXY_MARK,
    TUN_ADDR, TUN_NAME, TUN_PORT,
};
use crate::service::iface::parse_bypass_ifaces;
use crate::service::runtime::Daemon;
use crate::service::util;
use crate::xtables::{errno, Family, IptSpec, IptTx, RejectWith, Target};

pub const LAN_V4: &[&str] = &[
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
];
pub const LAN_V6: &[&str] = &[
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "100::/64",
    "2001::/32",
    "2001:10::/28",
    "2001:20::/28",
    "2001:db8::/32",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];
pub const ALWAYS_V4: &str = "127.0.0.0/8";
pub const ALWAYS_V6: &str = "::1/128";
pub const TUN_BLOCK_CHAIN: &str = "XRAY_EXCLUDE_TUN";
pub const ICMP_CHAIN: &str = "XRAY_FAKE_ICMP";
pub const ICMP_HS_CHAIN: &str = "XRAY_FAKE_ICMP_HS";
pub const ICMP_TABLE: u32 = 909999;
pub const ICMP_PREF: u32 = 900;
pub const ICMP_MARK: u32 = 0x2000_0000;
pub const DNS_NAT_CHAIN: &str = "XRAY_DNS_NAT";
pub const DNS_NAT_TO: &str = "1.1.1.1";
pub const DNS_NAT_UIDS: usize = 1024;
pub const DNS_PRIVATE_V4: &[&str] = &[
    "10.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
];
/// Universal cellular + 464xlat CLAT prefixes across Qualcomm, MediaTek,
/// Exynos, Tensor, UNISOC, Kirin.
pub const MOBILE_IF: &[&str] = &[
    "rmnet+",
    "r_rmnet+",
    "ccmni+",
    "ccemni+",
    "cc2mni+",
    "pdp+",
    "wwan+",
    "seth+",
    "usb_rmnet+",
    "v4-rmnet+",
    "v4-r_rmnet+",
    "v4-ccmni+",
    "v4-pdp+",
    "v4-wwan+",
    "v4-seth+",
];
/// `XRAY_UPSTREAM`: the upstream's own on-link prefixes (always bypassed).
pub const UPSTREAM_CHAIN: &str = "XRAY_UPSTREAM";
const UP_MAX: usize = 8;
const UID_LIST: &[(u32, u32)] = &[(0, 2_147_483_647)];
const UID_EXCLUDE: &[u32] = &[1001];
const HIDE_UID_LO: u32 = 10000;
const LEGACY_HIDE_UID_LO: u32 = 9999;

/// Upstream on-link bypass state (`g_up_*` in routing.c).
#[derive(Clone, Debug, Default)]
pub struct UpstreamState {
    pub on: bool,
    pub tun: bool,
    pub tether: bool,
    pub v6: bool,
    pub cur: [Vec<String>; 2],
    pub n: [usize; 2],
}

/// Loaded routing configuration (`cfg_t`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoutingCfg {
    pub ipv6: bool,
    pub tether: bool,
    pub mode: i32,
    pub skip4: Vec<String>,
    pub skip6: Vec<String>,
    pub bypass: Vec<String>,
}

/// `in_words`: whole-word match in a space separated list.
pub fn in_words(words: &str, w: &str) -> bool {
    if w.is_empty() {
        return false;
    }
    let wb = w.as_bytes();
    let b = words.as_bytes();
    let mut start = 0;
    while start + wb.len() <= b.len() {
        let Some(rel) = b[start..].windows(wb.len()).position(|x| x == wb) else {
            break;
        };
        let p = start + rel;
        let before_ok = p == 0 || b[p - 1] == b' ';
        let after = p + wb.len();
        let after_ok = after == b.len() || b[after] == b' ';
        if before_ok && after_ok {
            return true;
        }
        start = p + 1;
    }
    false
}

/// `lan_skip`: all entries except the unticked ones; always kept.
pub fn lan_skip(all: &[&str], unticked: &str, always: &str) -> Vec<String> {
    all.iter()
        .filter(|x| !in_words(unticked, x) || **x == always)
        .map(|s| s.to_string())
        .collect()
}

fn jump(chain: &str) -> IptSpec {
    IptSpec {
        target: Target::Jump,
        jump_chain: Some(chain.to_string()),
        ..IptSpec::default()
    }
}

fn owner_spec(uid_lo: u32, uid_hi: u32, target: Target) -> IptSpec {
    IptSpec {
        owner: true,
        uid_lo,
        uid_hi,
        target,
        ..IptSpec::default()
    }
}

fn xray_self() -> IptSpec {
    owner_spec(MV_XRAY_UID, MV_XRAY_UID, Target::Return)
}

fn xray_self_gid() -> IptSpec {
    IptSpec {
        gid_owner: true,
        gid_lo: MV_XRAY_BPF_GID,
        gid_hi: MV_XRAY_BPF_GID,
        target: Target::Return,
        ..IptSpec::default()
    }
}

fn proxy_allow_spec(uid: u32) -> IptSpec {
    IptSpec {
        proto: crate::xtables::proto::TCP,
        dport_lo: TUN_PORT as i32,
        dst: Some(TUN_ADDR.to_string()),
        owner: true,
        uid_lo: uid,
        uid_hi: uid,
        target: Target::Accept,
        ..IptSpec::default()
    }
}

/// Parses `"addr[/len]"` for `family`; default length 32/128.
pub fn parse_cidr(family: i32, s: &str) -> Option<(IpAddr, u8)> {
    let (addr_s, len) = match s.split_once('/') {
        Some((a, l)) => {
            let lv = util::c_atoi(l);
            if !(0..=128).contains(&lv) {
                return None;
            }
            (a, lv as u8)
        }
        None => (s, if family == AF_INET { 32 } else { 128 }),
    };
    let ip = crate::netlink::parse_ip(family, addr_s)?;
    Some((ip, len))
}

impl Daemon {
    /// `load_cfg`.
    pub fn routing_load_cfg(&self) -> RoutingCfg {
        let mode = self.settings_query("networkMode", 1024).unwrap_or_default();
        let mut c = RoutingCfg {
            ipv6: self.settings_true("enableIPv6"),
            mode: if mode.is_empty() {
                0
            } else {
                util::c_atoi(&mode)
            },
            ..RoutingCfg::default()
        };
        self.log_msg(&format!(
            "IPv6 enabled: {}",
            if c.ipv6 { "true" } else { "false" }
        ));
        self.log_msg(&format!("Network mode: {}", c.mode));
        c.tether = self.settings_true("allowTether");
        self.log_msg(&format!(
            "Allow tether from proxy: {}",
            if c.tether { "true" } else { "false" }
        ));
        let mut unticked = String::new();
        if self.settings_present("lanProxyCidrs") {
            unticked = self
                .settings_query("lanProxyCidrs", 1024)
                .unwrap_or_default();
        } else if self.settings_true("includeLan") {
            for p in LAN_V4 {
                unticked.push_str(p);
                unticked.push(' ');
            }
            for p in LAN_V6 {
                unticked.push_str(p);
                unticked.push(' ');
            }
        }
        c.skip4 = lan_skip(LAN_V4, &unticked, ALWAYS_V4);
        c.skip6 = lan_skip(LAN_V6, &unticked, ALWAYS_V6);
        self.log_msg(&format!(
            "Bypass LAN IPv4: {} entries, IPv6: {} entries",
            c.skip4.len(),
            c.skip6.len()
        ));
        let bfile = self.ov_path("bypassIface.txt", &self.paths.bypass_iface_file());
        if let Some(b) = self.host.read_file(&bfile, 256) {
            let mut raw = util::trim_c(&String::from_utf8_lossy(&b)).to_string();
            if raw == "-" {
                raw.clear();
            } else if raw.is_empty() {
                raw = "tailscale0,wt0".to_string();
            }
            c.bypass = parse_bypass_ifaces(&raw, 8);
        }
        self.log_msg(&format!("Bypass interfaces: {}", c.bypass.len()));
        c
    }

    fn sysctl_w(&self, path: &str, v: &str) {
        self.host.write_sysctl(path, v);
    }

    fn enable_forward(&self, ipv6: bool) {
        self.sysctl_w("/proc/sys/net/ipv4/ip_forward", "1");
        let v = if ipv6 { "1" } else { "0" };
        self.sysctl_w("/proc/sys/net/ipv6/conf/all/forwarding", v);
        self.sysctl_w("/proc/sys/net/ipv6/conf/default/forwarding", v);
    }

    fn loosen_rp_filter(&self) {
        self.sysctl_w("/proc/sys/net/ipv4/conf/all/rp_filter", "2");
        self.sysctl_w("/proc/sys/net/ipv4/conf/default/rp_filter", "2");
        for name in self.host.list_dir("/proc/sys/net/ipv4/conf") {
            if name.starts_with('.') || name == "lo" || name == TUN_NAME {
                continue;
            }
            self.sysctl_w(&format!("/proc/sys/net/ipv4/conf/{name}/rp_filter"), "2");
        }
    }

    /// `install_tun_blackhole`.
    pub fn install_tun_blackhole(&self) {
        self.net.route_blackhole(AF_INET, 100, 4000);
        self.net.route_blackhole(AF_INET6, 100, 4000);
    }

    /// `configure_tun_iface`.
    pub fn configure_tun_iface(&self) -> i32 {
        let mut retry = 0;
        while retry < 20 {
            if self.net.if_nametoindex(TUN_NAME) != 0 {
                break;
            }
            self.host.sleep_ms(500);
            retry += 1;
        }
        if retry == 20 {
            self.log_msg(&format!(
                "error: {TUN_NAME} did not appear after 20 retries, abort"
            ));
            return -1;
        }
        let v6 = self.settings_true("enableIPv6");
        let rpf = format!("/proc/sys/net/ipv4/conf/{TUN_NAME}/rp_filter");
        if self.host.stat_uid(&rpf).is_some() {
            self.sysctl_w(&rpf, "0");
        }
        let mut mtu = 1350i32;
        if let Some(mv) = self.settings_query("mtu", 16) {
            if !mv.is_empty() {
                mtu = util::c_atoi(&mv);
            }
        }
        if !(1280..=9000).contains(&mtu) {
            mtu = 1350;
        }
        self.net.link_set_mtu(TUN_NAME, mtu);
        let a4: IpAddr = "198.18.0.1".parse().unwrap();
        self.net.addr_add(AF_INET, TUN_NAME, a4, 16, 0, false);
        self.net.link_set_up(TUN_NAME, true);
        self.net.route_replace_dev(AF_INET, 100, TUN_NAME, None, 0);
        if v6 {
            for (s, len) in [("fdfe:dcba:9876::1", 64u8), ("2001:db8:7872:6179::1", 64u8)] {
                let a: IpAddr = s.parse().unwrap();
                self.net.addr_add(AF_INET6, TUN_NAME, a, len, 0, false);
            }
            self.net.route_replace_dev(AF_INET6, 100, TUN_NAME, None, 0);
        }
        0
    }

    /// `begin` with the exact C logging on failure.
    pub fn routing_begin(&self, fam: Family, table: &str) -> Option<IptTx> {
        match IptTx::begin(self.kernel.as_ref(), fam, table) {
            Ok(tx) => Some(tx),
            Err(e) => {
                let errno = if e < 0 { -e } else { e };
                self.log_msg(&format!(
                    "{} {} table unavailable ({}), skipping its rules",
                    if fam == Family::V4 {
                        "iptables"
                    } else {
                        "ip6tables"
                    },
                    table,
                    util::strerror(errno)
                ));
                if errno == errno::EPROTO {
                    let d = crate::xtables::diagnose(self.kernel.as_ref(), fam, table).1;
                    self.log_msg(&format!("  parse diagnosis: {d}"));
                }
                None
            }
        }
    }

    /// `commit` with the exact C logging.
    pub fn routing_commit(&self, tx: IptTx, what: &str) {
        let rc = tx.commit(self.kernel.as_ref());
        if rc < 0 {
            self.log_msg(&format!("firewall: {what} failed: {}", util::strerror(-rc)));
        } else {
            self.log_debug(&format!("firewall: {what} committed"));
        }
    }

    fn hide_rules(&self, t: &mut IptTx, add: bool) {
        let ranges: [(u32, u32, bool); 4] = [
            (HIDE_UID_LO, 2_147_483_647, true),
            (HIDE_UID_LO, MV_XRAY_LEGACY_UID - 1, false),
            (MV_XRAY_LEGACY_UID + 1, 2_147_483_647, false),
            (LEGACY_HIDE_UID_LO, 2_147_483_647, false),
        ];
        for (lo, hi, cur) in ranges {
            if add && !cur {
                continue;
            }
            for k in 0..2 {
                let sp = IptSpec {
                    proto: crate::xtables::proto::TCP,
                    dport_lo: if k != 0 {
                        PLAIN_POOL_PORT as i32
                    } else {
                        TUN_PORT as i32
                    },
                    dst: Some(if k != 0 { PLAIN_POOL_NET } else { TUN_ADDR }.to_string()),
                    owner: true,
                    uid_lo: lo,
                    uid_hi: hi,
                    target: Target::Reject,
                    reject_with: RejectWith::TcpReset,
                    ..IptSpec::default()
                };
                if add {
                    t.insert("OUTPUT", 1, &sp);
                } else {
                    t.delete("OUTPUT", &sp);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn ip_rule(
        &self,
        fam: i32,
        action: u8,
        pref: u32,
        table: i32,
        iif: Option<&str>,
        src: Option<&str>,
        dst: Option<&str>,
        suppress: i32,
        goto: u32,
        mark: bool,
        markv: u32,
    ) {
        let mut r = NlRule::new(fam);
        r.action = action;
        r.pref = pref;
        r.table = table;
        r.iif = iif.map(str::to_string);
        r.suppress_plen = suppress;
        r.goto_pref = goto;
        r.has_mark = mark;
        r.mark = markv;
        if mark && markv == PROXY_MARK {
            r.mask = PROXY_MARK;
        }
        for (is_dst, s) in [(false, src), (true, dst)] {
            let Some(s) = s else { continue };
            let Some((ip, len)) = parse_cidr(fam, s) else {
                return;
            };
            if is_dst {
                r.dst = Some(ip);
                r.dst_len = len;
            } else {
                r.src = Some(ip);
                r.src_len = len;
            }
        }
        let rc = self.net.rule_add(&r);
        if rc < 0 && rc != -17 {
            self.log_debug(&format!(
                "ip rule add pref {pref} failed: {}",
                util::strerror(-rc)
            ));
        }
    }

    fn rule_del(&self, fam: i32, pref: u32, all: bool) {
        let mut r = NlRule::new(fam);
        r.pref = pref;
        if all {
            self.net.rule_del_all(&r);
        } else {
            self.net.rule_del(&r);
        }
    }

    fn forward_rules(&self, t: &mut IptTx, add: bool) {
        let inp = IptSpec {
            in_if: Some(TUN_NAME.to_string()),
            target: Target::Accept,
            ..IptSpec::default()
        };
        let outp = IptSpec {
            out_if: Some(TUN_NAME.to_string()),
            target: Target::Accept,
            ..IptSpec::default()
        };
        if add {
            t.insert("FORWARD", 1, &inp);
            t.insert("FORWARD", 1, &outp);
        } else {
            t.delete("FORWARD", &inp);
            t.delete("FORWARD", &outp);
        }
    }

    /// Remote WebUI bypass: `XRAY_MARK tcp sport <port> RETURN` so replies
    /// leave directly.  Requests need no rule: the local routing table wins
    /// over the fwmark rules for the device's own addresses, and a
    /// `dport <port>` bypass would also send hotspot clients' traffic to remote
    /// servers on that port around the proxy.
    fn web_rules(&self, t: &mut IptTx, port: i32, add: bool) {
        let rep = IptSpec {
            proto: crate::xtables::proto::TCP,
            sport_lo: port,
            sport_hi: port,
            target: Target::Return,
            ..IptSpec::default()
        };
        if add {
            if t.check("XRAY_MARK", &rep) != 0 {
                t.insert("XRAY_MARK", 1, &rep);
            }
        } else {
            while t.delete("XRAY_MARK", &rep) == 0 {}
        }
    }

    /// `webui_rules_sync`: moves the WebUI bypass to the current port.
    pub fn webui_rules_sync(&self) {
        let port = self.webui_port();
        self.tproxy_webui_sync(port);
        let (cur4, cur6, v6) = {
            let st = self.state.lock().unwrap();
            (st.web_port, st.web_port6, st.v6_rules)
        };
        if port != cur4 {
            if let Some(mut t) = self.routing_begin(Family::V4, "mangle") {
                if cur4 != 0 {
                    self.web_rules(&mut t, cur4, false);
                }
                if port != 0 && t.check("OUTPUT", &jump("XRAY_MARK")) == 0 {
                    self.web_rules(&mut t, port, true);
                }
                self.routing_commit(t, "webui bypass");
                self.state.lock().unwrap().web_port = port;
            }
        }
        if v6 && port != cur6 {
            if let Some(mut t) = self.routing_begin(Family::V6, "mangle") {
                if cur6 != 0 {
                    self.web_rules(&mut t, cur6, false);
                }
                if port != 0 && t.check("OUTPUT", &jump("XRAY_MARK")) == 0 {
                    self.web_rules(&mut t, port, true);
                }
                self.routing_commit(t, "webui bypass v6");
                self.state.lock().unwrap().web_port6 = port;
            }
        }
    }

    fn mark_uid(&self, t: &mut IptTx, oif: Option<&str>) {
        for &(lo, hi) in UID_LIST {
            t.append(
                "XRAY_MARK",
                &IptSpec {
                    out_if: oif.map(str::to_string),
                    owner: true,
                    uid_lo: lo,
                    uid_hi: hi,
                    target: Target::Mark,
                    set_mark: PROXY_MARK,
                    set_mask: PROXY_MARK,
                    ..IptSpec::default()
                },
            );
        }
    }

    fn build_xray_mark(&self, t: &mut IptTx, v6: bool, c: &RoutingCfg) {
        let always = if v6 { ALWAYS_V6 } else { ALWAYS_V4 };
        let skip = if v6 { &c.skip6 } else { &c.skip4 };
        t.new_chain("XRAY_EXCLUDE_APP");
        t.new_chain("XRAY_MARK");
        t.append("XRAY_MARK", &jump("XRAY_EXCLUDE_APP"));
        t.append("XRAY_MARK", &xray_self());
        t.append("XRAY_MARK", &xray_self_gid());
        for b in &c.bypass {
            t.append(
                "XRAY_MARK",
                &IptSpec {
                    out_if: Some(b.clone()),
                    target: Target::Return,
                    ..IptSpec::default()
                },
            );
        }
        // networkMode interface bypass BEFORE DNS capture so non-proxied
        // networks keep their native DNS.
        if c.mode == 1 {
            for m in MOBILE_IF {
                t.append(
                    "XRAY_MARK",
                    &IptSpec {
                        out_if: Some((*m).to_string()),
                        target: Target::Return,
                        ..IptSpec::default()
                    },
                );
            }
        }
        for proto in [crate::xtables::proto::UDP, crate::xtables::proto::TCP] {
            if c.mode == 2 {
                for m in MOBILE_IF {
                    let base = IptSpec {
                        out_if: Some((*m).to_string()),
                        proto,
                        dport_lo: 53,
                        dport_hi: 53,
                        dst: Some(always.to_string()),
                        dst_inv: true,
                        target: Target::Mark,
                        set_mark: PROXY_MARK,
                        set_mask: PROXY_MARK,
                        ..IptSpec::default()
                    };
                    t.append("XRAY_MARK", &base);
                    let mut ret = base;
                    ret.target = Target::Return;
                    ret.set_mark = 0;
                    ret.set_mask = 0;
                    t.append("XRAY_MARK", &ret);
                }
            } else {
                let base = IptSpec {
                    proto,
                    dport_lo: 53,
                    dport_hi: 53,
                    dst: Some(always.to_string()),
                    dst_inv: true,
                    target: Target::Mark,
                    set_mark: PROXY_MARK,
                    set_mask: PROXY_MARK,
                    ..IptSpec::default()
                };
                t.append("XRAY_MARK", &base);
                let mut ret = base;
                ret.target = Target::Return;
                ret.set_mark = 0;
                ret.set_mask = 0;
                t.append("XRAY_MARK", &ret);
            }
        }
        for s in skip {
            t.append(
                "XRAY_MARK",
                &IptSpec {
                    dst: Some(s.clone()),
                    target: Target::Return,
                    ..IptSpec::default()
                },
            );
        }
        t.new_chain(UPSTREAM_CHAIN);
        t.append("XRAY_MARK", &jump(UPSTREAM_CHAIN));
        for &u in UID_EXCLUDE {
            t.append("XRAY_MARK", &owner_spec(u, u, Target::Return));
        }
        if c.mode == 1 {
            // Wi-Fi/Ethernet only: mobile already returned above.
            self.mark_uid(t, None);
        } else if c.mode == 2 {
            for m in MOBILE_IF {
                self.mark_uid(t, Some(m));
            }
            t.append(
                "XRAY_MARK",
                &IptSpec {
                    target: Target::Return,
                    ..IptSpec::default()
                },
            );
        } else {
            self.mark_uid(t, None);
        }
        t.append("OUTPUT", &jump("XRAY_MARK"));
    }

    fn build_v6_block(&self, t: &mut IptTx, c: &RoutingCfg) {
        t.new_chain("XRAY_EXCLUDE_APP");
        t.new_chain("XRAY_MARK");
        t.append("XRAY_MARK", &jump("XRAY_EXCLUDE_APP"));
        t.append("XRAY_MARK", &xray_self());
        t.append("XRAY_MARK", &xray_self_gid());
        for &u in UID_EXCLUDE {
            t.append("XRAY_MARK", &owner_spec(u, u, Target::Return));
        }
        if c.mode == 1 {
            for m in MOBILE_IF {
                t.append(
                    "XRAY_MARK",
                    &IptSpec {
                        out_if: Some((*m).to_string()),
                        target: Target::Return,
                        ..IptSpec::default()
                    },
                );
            }
            t.append(
                "XRAY_MARK",
                &IptSpec {
                    target: Target::Drop,
                    ..IptSpec::default()
                },
            );
        } else if c.mode == 2 {
            for m in MOBILE_IF {
                t.append(
                    "XRAY_MARK",
                    &IptSpec {
                        out_if: Some((*m).to_string()),
                        target: Target::Drop,
                        ..IptSpec::default()
                    },
                );
            }
            t.append(
                "XRAY_MARK",
                &IptSpec {
                    target: Target::Return,
                    ..IptSpec::default()
                },
            );
        } else {
            t.append(
                "XRAY_MARK",
                &IptSpec {
                    target: Target::Drop,
                    ..IptSpec::default()
                },
            );
        }
        t.append("OUTPUT", &jump("XRAY_MARK"));
    }

    fn icmp_hook(&self, t: &mut IptTx, hook: &str, chain: &str) {
        let j = jump(chain);
        while t.delete(hook, &j) == 0 {}
        t.insert(hook, 1, &j);
    }

    fn icmp_chain(&self, t: &mut IptTx, chain: &str) {
        t.new_chain(chain);
        t.flush_chain(chain);
    }

    fn icmp_returns(&self, t: &mut IptTx, ifaces: &[String], skip: &[String]) {
        for u in [MV_XRAY_UID, 0, 1001] {
            t.append(ICMP_CHAIN, &owner_spec(u, u, Target::Return));
        }
        t.append(
            ICMP_CHAIN,
            &IptSpec {
                out_if: Some("lo".into()),
                target: Target::Return,
                ..IptSpec::default()
            },
        );
        for i in ifaces {
            t.append(
                ICMP_CHAIN,
                &IptSpec {
                    out_if: Some(i.clone()),
                    target: Target::Return,
                    ..IptSpec::default()
                },
            );
        }
        for s in skip {
            t.append(
                ICMP_CHAIN,
                &IptSpec {
                    dst: Some(s.clone()),
                    target: Target::Return,
                    ..IptSpec::default()
                },
            );
        }
    }

    fn fake_icmp_apply(&self, c: &RoutingCfg, ifaces: &[String], skip6: &[String], hs: &[String]) {
        let skip4: Vec<String> = c.skip4.iter().take(32).cloned().collect();
        let icmpv4 = IptSpec {
            proto: crate::xtables::proto::ICMP,
            icmp: true,
            icmp_type: 8,
            target: Target::Dnat,
            dnat_to: Some("127.0.0.1".into()),
            ..IptSpec::default()
        };
        if let Some(mut t) = self.routing_begin(Family::V4, "nat") {
            self.icmp_chain(&mut t, ICMP_CHAIN);
            self.icmp_returns(&mut t, ifaces, &skip4);
            t.append(ICMP_CHAIN, &icmpv4);
            self.icmp_hook(&mut t, "OUTPUT", ICMP_CHAIN);
            self.icmp_chain(&mut t, ICMP_HS_CHAIN);
            for s in &skip4 {
                t.append(
                    ICMP_HS_CHAIN,
                    &IptSpec {
                        dst: Some(s.clone()),
                        target: Target::Return,
                        ..IptSpec::default()
                    },
                );
            }
            for h in hs {
                t.append(
                    ICMP_HS_CHAIN,
                    &IptSpec {
                        in_if: Some(h.clone()),
                        proto: crate::xtables::proto::ICMP,
                        icmp: true,
                        icmp_type: 8,
                        target: Target::Redirect,
                        ..IptSpec::default()
                    },
                );
            }
            self.icmp_hook(&mut t, "PREROUTING", ICMP_HS_CHAIN);
            self.routing_commit(t, "v4 nat (fake icmp)");
        }
        if !c.ipv6 {
            if let Some(mut t) = self.routing_begin(Family::V6, "filter") {
                self.icmp_chain(&mut t, ICMP_CHAIN);
                self.icmp_returns(&mut t, ifaces, skip6);
                t.append(
                    ICMP_CHAIN,
                    &IptSpec {
                        proto: crate::xtables::proto::ICMPV6,
                        icmp: true,
                        icmp_type: 128,
                        target: Target::Drop,
                        ..IptSpec::default()
                    },
                );
                self.icmp_hook(&mut t, "OUTPUT", ICMP_CHAIN);
                self.routing_commit(t, "v6 filter (icmp)");
            }
            return;
        }
        if self.net.route_add_local_default(AF_INET6, ICMP_TABLE) < 0 {
            self.log_msg("fake icmp: no IPv6 local route");
            return;
        }
        let mut rule = NlRule::new(AF_INET6);
        rule.pref = ICMP_PREF;
        rule.table = ICMP_TABLE as i32;
        rule.has_mark = true;
        rule.mark = ICMP_MARK;
        rule.mask = ICMP_MARK;
        let rc = self.net.rule_add(&rule);
        if rc < 0 && rc != -17 {
            self.log_msg(&format!(
                "fake icmp: IPv6 rule failed: {}",
                util::strerror(-rc)
            ));
            return;
        }
        if let Some(mut t) = self.routing_begin(Family::V6, "mangle") {
            self.icmp_chain(&mut t, ICMP_CHAIN);
            self.icmp_returns(&mut t, ifaces, skip6);
            t.append(
                ICMP_CHAIN,
                &IptSpec {
                    proto: crate::xtables::proto::ICMPV6,
                    icmp: true,
                    icmp_type: 128,
                    target: Target::Mark,
                    set_mark: ICMP_MARK,
                    set_mask: ICMP_MARK,
                    ..IptSpec::default()
                },
            );
            self.icmp_hook(&mut t, "OUTPUT", ICMP_CHAIN);
            self.icmp_chain(&mut t, ICMP_HS_CHAIN);
            for s in skip6 {
                t.append(
                    ICMP_HS_CHAIN,
                    &IptSpec {
                        dst: Some(s.clone()),
                        target: Target::Return,
                        ..IptSpec::default()
                    },
                );
            }
            for h in hs {
                t.append(
                    ICMP_HS_CHAIN,
                    &IptSpec {
                        in_if: Some(h.clone()),
                        proto: crate::xtables::proto::ICMPV6,
                        icmp: true,
                        icmp_type: 128,
                        target: Target::Mark,
                        set_mark: ICMP_MARK,
                        set_mask: ICMP_MARK,
                        ..IptSpec::default()
                    },
                );
            }
            self.icmp_hook(&mut t, "PREROUTING", ICMP_HS_CHAIN);
            self.routing_commit(t, "v6 mangle (fake icmp)");
        }
    }

    /// `fake_icmp_hs_iface`: tproxy engine hotspot interfaces are only known at
    /// run time, so its monitor adds and removes the per-interface rules one
    /// by one after the RETURNs `fake_icmp_apply` put in the chain.
    pub fn fake_icmp_hs_iface(&self, ifn: &str, ipv6: bool, add: bool) {
        let r4 = IptSpec {
            in_if: Some(ifn.to_string()),
            proto: crate::xtables::proto::ICMP,
            icmp: true,
            icmp_type: 8,
            target: Target::Redirect,
            ..IptSpec::default()
        };
        let r6 = IptSpec {
            in_if: Some(ifn.to_string()),
            proto: crate::xtables::proto::ICMPV6,
            icmp: true,
            icmp_type: 128,
            target: Target::Mark,
            set_mark: ICMP_MARK,
            set_mask: ICMP_MARK,
            ..IptSpec::default()
        };
        for f in 0..(if ipv6 { 2 } else { 1 }) {
            let xfam = if f == 1 { Family::V6 } else { Family::V4 };
            let table = if f == 1 { "mangle" } else { "nat" };
            let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), xfam, table) else {
                continue;
            };
            let r = if f == 1 { &r6 } else { &r4 };
            while t.delete(ICMP_HS_CHAIN, r) == 0 {}
            if add {
                t.append(ICMP_HS_CHAIN, r);
            }
            self.routing_commit(t, "fake icmp hotspot");
        }
    }

    // ============================================= upstream on-link prefixes

    fn upstream_prefixes(&self, ifn: &str, fam: i32) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        if ifn.is_empty() {
            return out;
        }
        let len = if fam == AF_INET { 4usize } else { 16usize };
        for a in self.net.addr_dump(fam) {
            if out.len() >= UP_MAX {
                break;
            }
            if a.family != fam || a.dev != ifn {
                continue;
            }
            let mut ip = crate::netlink::ip_bytes(a.addr);
            if ip.len() < len {
                continue;
            }
            ip.truncate(len);
            if fam == AF_INET6 && (ip[0] & 0xe0) != 0x20 {
                continue; // global unicast only
            }
            let mut masked = ip.clone();
            let mut plen = 0i32;
            for (i, b) in ip.iter().enumerate() {
                let bits = i32::from(a.plen) - (i as i32) * 8;
                let m: u8 = if bits >= 8 {
                    0xff
                } else if bits <= 0 {
                    0
                } else {
                    (0xffu16 << (8 - bits)) as u8
                };
                masked[i] = *b & m;
                plen += i32::from(m.count_ones() as u8);
            }
            if plen == 0 {
                continue;
            }
            let Some(text) = crate::netlink::format_ip(fam, &masked) else {
                continue;
            };
            let p = format!("{text}/{plen}");
            if !out.iter().any(|x| x == &p) {
                out.push(p);
            }
        }
        out
    }

    /// 5026: to `<prefix>` lookup main; 5031: from `<prefix>` lookup 100.
    /// Rules are added and deleted by their exact prefix.
    fn upstream_rule(&self, fam: i32, prefix: &str, from: bool, add: bool) {
        let mut r = NlRule::new(fam);
        let Some((ip_s, len_s)) = prefix.split_once('/') else {
            return;
        };
        let Some(ip) = crate::netlink::parse_ip(fam, ip_s) else {
            return;
        };
        r.pref = if from { 5031 } else { 5026 };
        r.table = if from { 100 } else { RT_TABLE_MAIN as i32 };
        r.suppress_plen = -1;
        let plen = util::c_atoi(len_s) as u8;
        if from {
            r.src = Some(ip);
            r.src_len = plen;
        } else {
            r.dst = Some(ip);
            r.dst_len = plen;
        }
        let rc = if add {
            self.net.rule_add(&r)
        } else {
            self.net.rule_del(&r)
        };
        if add && rc < 0 && rc != -17 {
            self.log_msg(&format!(
                "upstream bypass: ip rule {} failed: {}",
                r.pref,
                util::strerror(-rc)
            ));
        }
    }

    fn upstream_rules(&self, st: &UpstreamState, fam: i32, k: usize, add: bool) {
        let count = st.n[k].min(st.cur[k].len());
        for i in 0..count {
            let p = st.cur[k][i].clone();
            self.upstream_rule(fam, &p, false, add);
            if st.tether {
                self.upstream_rule(fam, &p, true, add);
            }
        }
    }

    fn upstream_apply_locked(&self, st: &mut UpstreamState, ifn: &str, force: bool) {
        for k in 0..2 {
            let fam = if k == 1 { AF_INET6 } else { AF_INET };
            let xfam = if k == 1 { Family::V6 } else { Family::V4 };
            if k == 1 && !st.v6 {
                continue;
            }
            let now = self.upstream_prefixes(ifn, fam);
            let n = now.len();
            let mut same = n == st.n[k];
            let mut i = 0;
            while same && i < n {
                same = st.cur[k].get(i).map(|s| s == &now[i]).unwrap_or(false);
                i += 1;
            }
            if same && !force {
                continue;
            }
            let Some(mut t) = self.routing_begin(xfam, "mangle") else {
                continue;
            };
            t.new_chain(UPSTREAM_CHAIN);
            t.flush_chain(UPSTREAM_CHAIN);
            for p in &now {
                t.append(
                    UPSTREAM_CHAIN,
                    &IptSpec {
                        dst: Some(p.clone()),
                        target: Target::Accept,
                        ..IptSpec::default()
                    },
                );
            }
            self.routing_commit(t, "upstream bypass");
            if st.tun {
                self.upstream_rules(st, fam, k, false); // the previous prefixes
            }
            st.n[k] = n;
            st.cur[k] = now.clone();
            for p in &now {
                self.log_msg(&format!("upstream bypass: {} ({})", p, ifn));
            }
            if st.tun {
                self.upstream_rules(st, fam, k, true);
            }
        }
    }

    /// `upstream_bypass_sync`: interface monitor callback.
    pub fn upstream_bypass_sync(&self, ifn: &str) {
        let mut st = self.up.lock().unwrap();
        if st.on {
            self.upstream_apply_locked(&mut st, ifn, false);
        }
    }

    fn upstream_bypass_clear(&self) {
        let mut st = self.up.lock().unwrap();
        st.on = false;
        for k in 0..2 {
            let fam = if k == 1 { AF_INET6 } else { AF_INET };
            let xfam = if k == 1 { Family::V6 } else { Family::V4 };
            if st.tun {
                self.upstream_rules(&st, fam, k, false);
            }
            if let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), xfam, "mangle") {
                let _ = t.flush_chain(UPSTREAM_CHAIN);
                let _ = t.delete_chain(UPSTREAM_CHAIN);
                self.routing_commit(t, "upstream bypass clear");
            }
            st.n[k] = 0;
        }
    }

    fn fake_icmp_clear(&self) {
        for (fam, table) in [
            (Family::V4, "nat"),
            (Family::V6, "mangle"),
            (Family::V6, "filter"),
        ] {
            if let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), fam, table) {
                self.drop_chain(&mut t, "OUTPUT", ICMP_CHAIN);
                self.drop_chain(&mut t, "PREROUTING", ICMP_HS_CHAIN);
                self.routing_commit(t, "fake icmp clear");
            }
        }
        self.rule_del(AF_INET6, ICMP_PREF, true);
        self.net.route_flush_table(AF_INET6, ICMP_TABLE);
    }

    fn dns_nat_apply(&self, c: &RoutingCfg, ifaces: &[String]) {
        let Some(mut t) = self.routing_begin(Family::V4, "nat") else {
            return;
        };
        t.new_chain(DNS_NAT_CHAIN);
        t.flush_chain(DNS_NAT_CHAIN);
        let mut uids: Vec<u32> = vec![MV_XRAY_UID, 1001];
        if let Some(self_uid) = self.self_app_uid(1) {
            uids.push(self_uid);
        }
        uids.extend(self.exclude_uids(DNS_NAT_UIDS));
        for u in &uids {
            t.append(DNS_NAT_CHAIN, &owner_spec(*u, *u, Target::Return));
        }
        t.append(
            DNS_NAT_CHAIN,
            &IptSpec {
                out_if: Some("lo".into()),
                target: Target::Return,
                ..IptSpec::default()
            },
        );
        for i in ifaces {
            t.append(
                DNS_NAT_CHAIN,
                &IptSpec {
                    out_if: Some(i.clone()),
                    target: Target::Return,
                    ..IptSpec::default()
                },
            );
        }
        let mut rules = 0;
        for p in DNS_PRIVATE_V4 {
            if !c.skip4.iter().any(|s| s == p) {
                continue;
            }
            for proto in [crate::xtables::proto::UDP, crate::xtables::proto::TCP] {
                t.append(
                    DNS_NAT_CHAIN,
                    &IptSpec {
                        dst: Some((*p).to_string()),
                        proto,
                        dport_lo: 53,
                        dport_hi: 53,
                        target: Target::Dnat,
                        dnat_to: Some(DNS_NAT_TO.into()),
                        ..IptSpec::default()
                    },
                );
                rules += 1;
            }
        }
        let hook = jump(DNS_NAT_CHAIN);
        while t.delete("OUTPUT", &hook) == 0 {}
        t.insert("OUTPUT", 1, &hook);
        self.routing_commit(t, "v4 nat (private dns)");
        self.log_msg(&format!(
            "private DNS -> {DNS_NAT_TO}: {rules} rules, {} uids kept",
            uids.len()
        ));
    }

    fn dns_nat_clear(&self) {
        let Some(mut t) = self.routing_begin(Family::V4, "nat") else {
            return;
        };
        self.drop_chain(&mut t, "OUTPUT", DNS_NAT_CHAIN);
        self.routing_commit(t, "private dns clear");
    }

    fn setup_ula(self: &Arc<Self>, c: &RoutingCfg) {
        if c.ipv6 && self.settings_true("enableIPv6ULA") {
            let len = if c.tether { 64 } else { 128 };
            self.log_msg(&format!("IPv6 ULA decoy: on (/{len})"));
            self.host
                .write_file(&self.paths.ula_flag(), format!("{len}\n").as_bytes());
            let mut got = self.get_active_interface();
            let mut tries = 0;
            while got.is_none() && tries < 5 {
                self.host.sleep_ms(200);
                got = self.get_active_interface();
                tries += 1;
            }
            match got {
                Some(ifn) => self.ula_apply(&ifn),
                None => self.log_msg("ULA: no active interface yet, will attach when one appears"),
            }
            if c.tether {
                self.radvd_start(&c.bypass);
            } else {
                self.radvd_stop();
            }
        } else {
            self.radvd_stop();
            self.ula_remove();
        }
    }

    fn apply_bpf_rules(self: &Arc<Self>, c: &RoutingCfg, token: &str) -> i32 {
        let mut ifaces: Vec<String> = Vec::new();
        for b in c.bypass.iter().take(32) {
            ifaces.push(b.clone());
        }
        if c.mode == 1 {
            for m in MOBILE_IF {
                if ifaces.len() >= 32 {
                    break;
                }
                ifaces.push((*m).to_string());
            }
        } else if c.mode == 2 {
            if ifaces.len() < 32 {
                ifaces.push("wlan+".into());
            }
            if ifaces.len() < 32 {
                ifaces.push("eth+".into());
            }
        }
        if let Some(mut t) = self.routing_begin(Family::V4, "filter") {
            self.hide_rules(&mut t, true);
            self.state.lock().unwrap().allowed_uid = None;
            let self_uid = self.self_app_uid(1).map(|u| u as i64);
            self.proxy_allow_locked(Some(&mut t), self_uid);
            self.routing_commit(t, "v4 filter (bpf)");
        }
        self.tether_guard(c.tether);
        let skip6: Vec<String> = c
            .skip6
            .iter()
            .filter(|s| s.as_str() != "::ffff:0:0/96")
            .cloned()
            .collect();
        let hs: Vec<String> = if c.tether {
            self.tether_selectors()
        } else {
            Vec::new()
        };
        let p = crate::service::bpf::BpfPolicy {
            ifaces: ifaces.clone(),
            skip4: c.skip4.clone(),
            skip6: skip6.clone(),
            hotspot: hs.clone(),
            ipv6: c.ipv6,
        };
        if self.bpf_start(token, &p) != 0 {
            if c.tether {
                self.log_msg("bpf2socks: not running, hotspot clients stay rejected");
            }
            return 1;
        }
        if c.tether && self.tether_start() != 0 {
            self.log_msg("bpf2socks: hotspot filters could not be attached, clients stay rejected");
        }
        self.fake_icmp_apply(c, &ifaces, &skip6, &hs);
        self.dns_nat_apply(c, &ifaces);
        self.setup_ula(c);
        0
    }

    fn apply_tproxy_rules(self: &Arc<Self>, c: &RoutingCfg, tp_port: i32) -> i32 {
        let bifs: Vec<String> = c.bypass.iter().take(8).cloned().collect();
        let mut ifaces: Vec<String> = c.bypass.iter().take(32).cloned().collect();
        if c.mode == 1 {
            for m in MOBILE_IF {
                if ifaces.len() >= 32 {
                    break;
                }
                ifaces.push((*m).to_string());
            }
        } else if c.mode == 2 {
            if ifaces.len() < 32 {
                ifaces.push("wlan+".into());
            }
            if ifaces.len() < 32 {
                ifaces.push("eth+".into());
            }
        }
        let skip6: Vec<String> = c
            .skip6
            .iter()
            .filter(|s| s.as_str() != "::ffff:0:0/96")
            .cloned()
            .collect();

        self.enable_forward(c.ipv6);
        let p = crate::service::tproxy::TpPolicy {
            ipv6: c.ipv6,
            tether: c.tether,
            mode: c.mode,
            bypass: bifs,
            mobile: MOBILE_IF.iter().map(|s| (*s).to_string()).collect(),
            skip4: c.skip4.clone(),
            skip6: skip6.clone(),
        };
        if self.tproxy_apply(tp_port, &p) != 0 {
            return 1;
        }

        // Hide socks-test-in / plain pool from ordinary apps, allowing Magic
        // V2Ray's own uid.
        if let Some(mut t) = self.routing_begin(Family::V4, "filter") {
            self.hide_rules(&mut t, true);
            self.state.lock().unwrap().allowed_uid = None;
            let self_uid = self.self_app_uid(1).map(|u| u as i64);
            self.proxy_allow_locked(Some(&mut t), self_uid);
            self.routing_commit(t, "v4 filter (tproxy)");
        }

        self.fake_icmp_apply(c, &ifaces, &skip6, &[]);
        self.tproxy_fake_icmp_attach(); // hotspot rules: interfaces tproxy detected
        self.setup_ula(c);
        0
    }

    /// `apply_engine_rules`.
    fn apply_engine_rules(self: &Arc<Self>) -> i32 {
        let c = self.routing_load_cfg();
        if let Some(token) = self.bpf_config_token() {
            return self.apply_bpf_rules(&c, &token);
        }
        if let Some(tp_port) = self.tproxy_config_port() {
            return self.apply_tproxy_rules(&c, tp_port);
        }
        self.setup_ula(&c);
        self.enable_forward(c.ipv6);
        if self.configure_tun_iface() < 0 {
            return 1;
        }
        self.sync_exclude_apps();
        self.loosen_rp_filter();
        // IPv4
        self.install_tun_blackhole();
        self.ip_rule(
            AF_INET, 0, 1010, 100, None, None, None, -1, 0, true, PROXY_MARK,
        );
        if let Some(mut t) = self.routing_begin(Family::V4, "mangle") {
            self.build_xray_mark(&mut t, false, &c);
            t.new_chain("HOTSPOT_PREROUTING");
            for s in &c.skip4 {
                t.append(
                    "HOTSPOT_PREROUTING",
                    &IptSpec {
                        dst: Some(s.clone()),
                        target: Target::Return,
                        ..IptSpec::default()
                    },
                );
            }
            t.new_chain(UPSTREAM_CHAIN);
            t.append("HOTSPOT_PREROUTING", &jump(UPSTREAM_CHAIN));
            if c.tether {
                for proto in [
                    crate::xtables::proto::TCP,
                    crate::xtables::proto::UDP,
                    crate::xtables::proto::ICMP,
                ] {
                    t.append(
                        "HOTSPOT_PREROUTING",
                        &IptSpec {
                            in_if: Some(TUN_NAME.into()),
                            in_inv: true,
                            proto,
                            target: Target::Mark,
                            set_mark: PROXY_MARK,
                            set_mask: PROXY_MARK,
                            ..IptSpec::default()
                        },
                    );
                }
            }
            t.insert("PREROUTING", 1, &jump("HOTSPOT_PREROUTING"));
            let wp = self.webui_port();
            self.state.lock().unwrap().web_port = wp;
            if wp != 0 {
                self.web_rules(&mut t, wp, true);
            }
            t.insert(
                "FORWARD",
                1,
                &IptSpec {
                    out_if: Some(TUN_NAME.into()),
                    proto: crate::xtables::proto::TCP,
                    tcp_flags_mask: 6,
                    tcp_flags_cmp: 2,
                    target: Target::Tcpmss,
                    mss: 1350,
                    ..IptSpec::default()
                },
            );
            self.routing_commit(t, "v4 mangle");
        }
        if let Some(mut t) = self.routing_begin(Family::V4, "filter") {
            self.forward_rules(&mut t, true);
            self.hide_rules(&mut t, true);
            self.state.lock().unwrap().allowed_uid = None;
            let self_uid = self.self_app_uid(1).map(|u| u as i64);
            self.proxy_allow_locked(Some(&mut t), self_uid);
            t.new_chain(TUN_BLOCK_CHAIN);
            let hook = IptSpec {
                out_if: Some(TUN_NAME.into()),
                ..jump(TUN_BLOCK_CHAIN)
            };
            while t.delete("OUTPUT", &hook) == 0 {}
            t.insert("OUTPUT", 1, &hook);
            self.routing_commit(t, "v4 filter");
        }
        self.dns_nat_apply(&c, &c.bypass.clone());
        if c.tether {
            if let Some(mut t) = self.routing_begin(Family::V4, "nat") {
                for p in LAN_V4 {
                    for proto in [crate::xtables::proto::UDP, crate::xtables::proto::TCP] {
                        t.insert(
                            "PREROUTING",
                            1,
                            &IptSpec {
                                in_if: Some(TUN_NAME.into()),
                                in_inv: true,
                                dst: Some((*p).to_string()),
                                proto,
                                dport_lo: 53,
                                dport_hi: 53,
                                target: Target::Dnat,
                                dnat_to: Some("1.1.1.1".into()),
                                ..IptSpec::default()
                            },
                        );
                    }
                }
                self.routing_commit(t, "v4 nat");
            }
        }
        self.ip_rule(
            AF_INET,
            FR_ACT_GOTO,
            5000,
            -1,
            Some("lo"),
            None,
            None,
            -1,
            6000,
            false,
            0,
        );
        self.ip_rule(
            AF_INET,
            0,
            5010,
            RT_TABLE_MAIN as i32,
            Some(TUN_NAME),
            None,
            None,
            0,
            0,
            false,
            0,
        );
        self.ip_rule(
            AF_INET,
            FR_ACT_GOTO,
            5020,
            -1,
            Some(TUN_NAME),
            None,
            None,
            -1,
            6000,
            false,
            0,
        );
        for s in &c.skip4 {
            self.ip_rule(
                AF_INET,
                0,
                5025,
                RT_TABLE_MAIN as i32,
                None,
                None,
                Some(s),
                -1,
                0,
                false,
                0,
            );
        }
        if c.tether {
            for p in LAN_V4 {
                self.ip_rule(AF_INET, 0, 5030, 100, None, Some(p), None, -1, 0, false, 0);
            }
        }
        self.ip_rule(
            AF_INET, FR_ACT_NOP, 6000, -1, None, None, None, -1, 0, false, 0,
        );

        // IPv6
        if c.ipv6 {
            self.install_tun_blackhole();
            self.ip_rule(
                AF_INET6, 0, 1010, 100, None, None, None, -1, 0, true, PROXY_MARK,
            );
            if let Some(mut t) = self.routing_begin(Family::V6, "mangle") {
                self.build_xray_mark(&mut t, true, &c);
                t.new_chain("HOTSPOT_PREROUTING");
                for s in &c.skip6 {
                    t.append(
                        "HOTSPOT_PREROUTING",
                        &IptSpec {
                            in_if: Some(TUN_NAME.into()),
                            in_inv: true,
                            dst: Some(s.clone()),
                            target: Target::Return,
                            ..IptSpec::default()
                        },
                    );
                }
                t.new_chain(UPSTREAM_CHAIN);
                t.append("HOTSPOT_PREROUTING", &jump(UPSTREAM_CHAIN));
                if c.tether {
                    t.append(
                        "HOTSPOT_PREROUTING",
                        &IptSpec {
                            in_if: Some(TUN_NAME.into()),
                            in_inv: true,
                            target: Target::Mark,
                            set_mark: PROXY_MARK,
                            set_mask: PROXY_MARK,
                            ..IptSpec::default()
                        },
                    );
                }
                t.insert("PREROUTING", 1, &jump("HOTSPOT_PREROUTING"));
                {
                    let mut st = self.state.lock().unwrap();
                    st.v6_rules = true;
                    st.web_port6 = self.webui_port();
                }
                let wp6 = self.state.lock().unwrap().web_port6;
                if wp6 != 0 {
                    self.web_rules(&mut t, wp6, true);
                }
                t.new_chain("HOTSPOT_FORWARD");
                t.append(
                    "HOTSPOT_FORWARD",
                    &IptSpec {
                        out_if: Some(TUN_NAME.into()),
                        proto: crate::xtables::proto::TCP,
                        tcp_flags_mask: 6,
                        tcp_flags_cmp: 2,
                        target: Target::Tcpmss,
                        mss: 1330,
                        ..IptSpec::default()
                    },
                );
                t.insert("FORWARD", 1, &jump("HOTSPOT_FORWARD"));
                self.routing_commit(t, "v6 mangle");
            }
            if let Some(mut t) = self.routing_begin(Family::V6, "filter") {
                self.forward_rules(&mut t, true);
                t.new_chain(TUN_BLOCK_CHAIN);
                let hook = IptSpec {
                    out_if: Some(TUN_NAME.into()),
                    ..jump(TUN_BLOCK_CHAIN)
                };
                while t.delete("OUTPUT", &hook) == 0 {}
                t.insert("OUTPUT", 1, &hook);
                self.routing_commit(t, "v6 filter");
            }
            for s in &c.skip6 {
                self.ip_rule(
                    AF_INET6,
                    0,
                    5025,
                    RT_TABLE_MAIN as i32,
                    None,
                    None,
                    Some(s),
                    -1,
                    0,
                    false,
                    0,
                );
            }
            if c.tether {
                for p in LAN_V6 {
                    self.ip_rule(AF_INET6, 0, 5030, 100, None, Some(p), None, -1, 0, false, 0);
                }
            }
        } else {
            if c.mode != 1 && c.mode != 2 {
                self.ip_rule(
                    AF_INET6,
                    FR_ACT_UNREACHABLE,
                    1010,
                    -1,
                    None,
                    None,
                    None,
                    -1,
                    0,
                    true,
                    PROXY_MARK,
                );
            }
            if let Some(mut t) = self.routing_begin(Family::V6, "mangle") {
                self.build_v6_block(&mut t, &c);
                t.new_chain("HOTSPOT_PREROUTING");
                // Upstream quirk kept from routing.c: only the first 4 MOBILE_IF
                // entries are returned here.
                for m in MOBILE_IF.iter().take(4) {
                    t.append(
                        "HOTSPOT_PREROUTING",
                        &IptSpec {
                            in_if: Some((*m).to_string()),
                            target: Target::Return,
                            ..IptSpec::default()
                        },
                    );
                }
                t.append(
                    "HOTSPOT_PREROUTING",
                    &IptSpec {
                        in_if: Some("lo".into()),
                        target: Target::Return,
                        ..IptSpec::default()
                    },
                );
                t.append(
                    "HOTSPOT_PREROUTING",
                    &IptSpec {
                        target: Target::Drop,
                        ..IptSpec::default()
                    },
                );
                t.insert("PREROUTING", 1, &jump("HOTSPOT_PREROUTING"));
                self.routing_commit(t, "v6 mangle");
            }
            if let Some(mut t) = self.routing_begin(Family::V6, "filter") {
                self.forward_rules(&mut t, true);
                t.new_chain("HOTSPOT_FORWARD");
                t.append(
                    "HOTSPOT_FORWARD",
                    &IptSpec {
                        target: Target::Reject,
                        reject_with: RejectWith::NoRoute,
                        ..IptSpec::default()
                    },
                );
                t.insert("FORWARD", 1, &jump("HOTSPOT_FORWARD"));
                self.routing_commit(t, "v6 filter");
            }
        }
        0
    }

    /// `apply_routing_rules`.
    pub fn apply_routing_rules(self: &Arc<Self>) -> i32 {
        let rc = self.apply_engine_rules();
        if rc != 0 {
            return rc;
        }
        if self.bpf_config_token().is_some() {
            return 0; // bpf2socks takes its lists from its own config
        }
        let mut st = self.up.lock().unwrap();
        st.on = true;
        st.tun = self.tproxy_config_port().is_none();
        st.tether = self.settings_true("allowTether");
        st.v6 = self.settings_true("enableIPv6");
        if let Some(ifn) = self.get_upstream_interface() {
            self.upstream_apply_locked(&mut st, &ifn, true);
        }
        0
    }

    fn root_direct_rules(&self, fam: Family, on: bool) {
        let Some(mut t) = IptTx::begin(self.kernel.as_ref(), fam, "mangle").ok() else {
            return;
        };
        let rt = owner_spec(0, 0, Target::Return);
        let wport = if fam == Family::V4 {
            self.state.lock().unwrap().web_port
        } else {
            self.state.lock().unwrap().web_port6
        };
        if on {
            if t.check("XRAY_MARK", &rt) != 0 {
                t.insert("XRAY_MARK", 1, &rt);
            }
            if wport != 0 {
                let rep = IptSpec {
                    proto: crate::xtables::proto::TCP,
                    sport_lo: wport,
                    sport_hi: wport,
                    target: Target::Return,
                    ..IptSpec::default()
                };
                while t.delete("XRAY_MARK", &rep) == 0 {}
                t.insert("XRAY_MARK", 1, &rep);
            }
        } else {
            while t.delete("XRAY_MARK", &rt) == 0 {}
            if wport != 0 {
                self.web_rules(&mut t, wport, true);
            }
        }
        self.routing_commit(
            t,
            if on {
                "root direct on"
            } else {
                "root direct off"
            },
        );
    }

    /// `root_direct_window`: uid 0 bypass during a soft restart.
    pub fn root_direct_window(&self, on: bool) {
        self.tproxy_root_direct(on);
        self.root_direct_rules(Family::V4, on);
        self.root_direct_rules(Family::V6, on);
        self.log_msg(&format!(
            "soft restart: uid 0 {}",
            if on {
                "uses the network directly"
            } else {
                "back under normal routing"
            }
        ));
    }

    /// `hold_traffic`: fail-closed XRAY_HOLD chains while restarting.
    pub fn hold_traffic(&self) {
        for fam in [Family::V4, Family::V6] {
            let Some(mut t) = IptTx::begin(self.kernel.as_ref(), fam, "filter").ok() else {
                continue;
            };
            t.new_chain("XRAY_HOLD");
            t.flush_chain("XRAY_HOLD");
            t.append(
                "XRAY_HOLD",
                &IptSpec {
                    out_if: Some("lo".into()),
                    target: Target::Return,
                    ..IptSpec::default()
                },
            );
            let wp = self.webui_port();
            if wp != 0 {
                t.append(
                    "XRAY_HOLD",
                    &IptSpec {
                        proto: crate::xtables::proto::TCP,
                        sport_lo: wp,
                        sport_hi: wp,
                        target: Target::Return,
                        ..IptSpec::default()
                    },
                );
            }
            t.append(
                "XRAY_HOLD",
                &IptSpec {
                    target: Target::Reject,
                    ..IptSpec::default()
                },
            );
            t.new_chain("XRAY_HOLD_OUT");
            t.flush_chain("XRAY_HOLD_OUT");
            t.append("XRAY_HOLD_OUT", &xray_self());
            t.append("XRAY_HOLD_OUT", &xray_self_gid());
            t.append("XRAY_HOLD_OUT", &jump("XRAY_HOLD"));
            let jo = jump("XRAY_HOLD_OUT");
            let j = jump("XRAY_HOLD");
            if t.check("OUTPUT", &jo) != 0 {
                t.insert("OUTPUT", 1, &jo);
            }
            if t.check("FORWARD", &j) != 0 {
                t.insert("FORWARD", 1, &j);
            }
            self.routing_commit(t, "hold");
        }
    }

    /// `release_traffic`: removes the hold gate.
    pub fn release_traffic(&self) {
        for fam in [Family::V4, Family::V6] {
            let Some(mut t) = IptTx::begin(self.kernel.as_ref(), fam, "filter").ok() else {
                continue;
            };
            let j = jump("XRAY_HOLD");
            let jo = jump("XRAY_HOLD_OUT");
            while t.delete("OUTPUT", &jo) == 0 {}
            while t.delete("OUTPUT", &j) == 0 {}
            while t.delete("FORWARD", &j) == 0 {}
            t.flush_chain("XRAY_HOLD_OUT");
            t.delete_chain("XRAY_HOLD_OUT");
            t.flush_chain("XRAY_HOLD");
            t.delete_chain("XRAY_HOLD");
            self.routing_commit(t, "release");
        }
    }

    fn drop_chain(&self, t: &mut IptTx, hook: &str, chain: &str) {
        t.delete(hook, &jump(chain));
        t.flush_chain(chain);
        t.delete_chain(chain);
    }

    fn drop_tun_block(&self, t: &mut IptTx) {
        let hook = IptSpec {
            out_if: Some(TUN_NAME.into()),
            ..jump(TUN_BLOCK_CHAIN)
        };
        while t.delete("OUTPUT", &hook) == 0 {}
        t.flush_chain(TUN_BLOCK_CHAIN);
        t.delete_chain(TUN_BLOCK_CHAIN);
    }

    /// `clear_routing_rules`.
    pub fn clear_routing_rules(self: &Arc<Self>) {
        self.bpf_stop();
        self.tproxy_clear();
        self.tether_guard(false);
        self.fake_icmp_clear();
        self.dns_nat_clear();
        if let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), Family::V4, "mangle") {
            self.drop_chain(&mut t, "OUTPUT", "XRAY_MARK");
            self.drop_chain(&mut t, "PREROUTING", "HOTSPOT_PREROUTING");
            self.state.lock().unwrap().web_port = 0;
            t.delete(
                "FORWARD",
                &IptSpec {
                    out_if: Some(TUN_NAME.into()),
                    proto: crate::xtables::proto::TCP,
                    tcp_flags_mask: 6,
                    tcp_flags_cmp: 2,
                    target: Target::Tcpmss,
                    mss: 1350,
                    ..IptSpec::default()
                },
            );
            self.routing_commit(t, "v4 mangle clear");
        }
        self.rule_del(AF_INET, 1010, true);
        if let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), Family::V4, "filter") {
            self.proxy_allow_locked(Some(&mut t), None);
            self.hide_rules(&mut t, false);
            self.forward_rules(&mut t, false);
            self.drop_tun_block(&mut t);
            self.routing_commit(t, "v4 filter clear");
        }
        self.rule_del(AF_INET, 5000, false);
        self.rule_del(AF_INET, 5010, false);
        self.rule_del(AF_INET, 5020, false);
        self.rule_del(AF_INET, 5025, true);
        self.rule_del(AF_INET, 5026, true);
        self.rule_del(AF_INET, 5030, true);
        self.rule_del(AF_INET, 5031, true);
        self.rule_del(AF_INET, 6000, false);
        if let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), Family::V4, "nat") {
            for p in LAN_V4 {
                for proto in [crate::xtables::proto::UDP, crate::xtables::proto::TCP] {
                    t.delete(
                        "PREROUTING",
                        &IptSpec {
                            in_if: Some(TUN_NAME.into()),
                            in_inv: true,
                            dst: Some((*p).to_string()),
                            proto,
                            dport_lo: 53,
                            dport_hi: 53,
                            target: Target::Dnat,
                            dnat_to: Some("1.1.1.1".into()),
                            ..IptSpec::default()
                        },
                    );
                }
            }
            self.routing_commit(t, "v4 nat clear");
        }
        if let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), Family::V6, "mangle") {
            self.drop_chain(&mut t, "OUTPUT", "XRAY_MARK");
            self.drop_chain(&mut t, "PREROUTING", "HOTSPOT_PREROUTING");
            self.drop_chain(&mut t, "FORWARD", "HOTSPOT_FORWARD");
            {
                let mut st = self.state.lock().unwrap();
                st.web_port6 = 0;
                st.v6_rules = false;
            }
            self.routing_commit(t, "v6 mangle clear");
        }
        self.rule_del(AF_INET6, 1010, true);
        self.rule_del(AF_INET6, 5025, true);
        self.rule_del(AF_INET6, 5026, true);
        self.rule_del(AF_INET6, 5030, true);
        self.rule_del(AF_INET6, 5031, true);
        if let Ok(mut t) = IptTx::begin(self.kernel.as_ref(), Family::V6, "filter") {
            self.forward_rules(&mut t, false);
            self.drop_chain(&mut t, "FORWARD", "HOTSPOT_FORWARD");
            self.drop_tun_block(&mut t);
            self.routing_commit(t, "v6 filter clear");
        }
        self.radvd_stop();
        self.ula_remove();
        self.net.route_flush_table(AF_INET, 100);
        self.net.route_flush_table(AF_INET6, 100);
        self.net.link_set_up(TUN_NAME, false);
        self.upstream_bypass_clear(); // after every chain that jumps to it is gone
        self.traffic_remove();
    }

    pub(crate) fn proxy_allow_locked(&self, t: Option<&mut IptTx>, uid: Option<i64>) {
        let cur = self.state.lock().unwrap().allowed_uid;
        if cur == uid {
            return;
        }
        let mut own = None;
        if t.is_none() {
            own = self.routing_begin(Family::V4, "filter");
            if own.is_none() {
                return;
            }
        }
        {
            let tx = match t {
                Some(x) => x,
                None => own.as_mut().unwrap(),
            };
            if let Some(old) = cur {
                tx.delete("OUTPUT", &proxy_allow_spec(old as u32));
            }
            if let Some(new) = uid {
                tx.insert("OUTPUT", 1, &proxy_allow_spec(new as u32));
            }
        }
        if let Some(o) = own {
            self.routing_commit(o, "v4 filter proxy allow");
        }
        self.state.lock().unwrap().allowed_uid = uid;
    }

    /// `proxy_allow_self`: lets the Magic V2Ray app reach the proxy inbound.
    pub fn proxy_allow_self(&self, remove: bool) {
        let uid: Option<i64> = if remove {
            None
        } else {
            match self.self_app_uid(15) {
                Some(u) => Some(u as i64),
                None => {
                    self.log_msg("proxy access: could not read uid of the app");
                    return;
                }
            }
        };
        let cur = self.state.lock().unwrap().allowed_uid;
        if uid != cur {
            let shown = if remove { cur } else { uid };
            if let Some(v) = shown {
                self.log_msg(&format!(
                    "proxy access: app uid {} {}",
                    v,
                    if remove { "removed" } else { "allowed" }
                ));
            }
        }
        self.proxy_allow_locked(None, uid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{FakeNetlink, NetlinkBackend};
    use crate::paths::TUN_NAME;
    use crate::service::iface::tests::{base64, test_daemon_with};
    use crate::service::runtime::{seed_kernel, FakeHost};
    use crate::xtables::{FakeKernel, Family, IptTx};
    use std::net::IpAddr;
    use std::sync::Arc;

    fn write_settings(d: &Daemon, json: &str) {
        util::write_file(&d.paths.settings_file(), base64(json.as_bytes()).as_bytes()).unwrap();
    }

    fn write_config(d: &Daemon, json: &str) {
        util::write_file(&d.paths.config_file(), json.as_bytes()).unwrap();
    }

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

    fn tun_base(tag: &str) -> (std::path::PathBuf, String) {
        let root = std::env::temp_dir().join(format!("mv2r_rt_{tag}_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let _ = std::fs::remove_dir_all(&root);
        (root, r)
    }

    #[test]
    fn upstream_bypass_chain_rules_and_sync() {
        let (root, r) = tun_base("up");
        let net = Arc::new(FakeNetlink::new());
        net.add_link("lo", 1, true);
        net.add_link("wlan0", 2, true);
        net.add_link(TUN_NAME, 9, false);
        net.with_state(|s| s.default_table = 1002);
        net.route_add_default(AF_INET, 1002, "wlan0", None, 0);
        net.addr_add(
            AF_INET,
            "wlan0",
            "10.108.17.100".parse::<IpAddr>().unwrap(),
            27,
            0,
            false,
        );
        net.addr_add(
            AF_INET,
            "wlan0",
            "10.108.17.101".parse::<IpAddr>().unwrap(),
            27,
            0,
            false,
        );
        net.addr_add(
            AF_INET6,
            "wlan0",
            "2001:ee0:294:157b::5".parse::<IpAddr>().unwrap(),
            64,
            0,
            false,
        );
        net.addr_add(
            AF_INET6,
            "wlan0",
            "fd00::1".parse::<IpAddr>().unwrap(),
            64,
            0,
            false,
        );
        net.addr_add(
            AF_INET6,
            "wlan0",
            "fe80::1".parse::<IpAddr>().unwrap(),
            64,
            0,
            false,
        );
        net.addr_add(
            AF_INET6,
            "wlan0",
            "2001:db8:5::1".parse::<IpAddr>().unwrap(),
            64,
            0,
            false,
        );
        let kernel = Arc::new(FakeKernel::new());
        seed_kernel(&kernel);
        let host = Arc::new(FakeHost::new());
        let (d, sink) = test_daemon_with(&r, net.clone(), kernel.clone(), host);
        write_settings(&d, r#"{"enableIPv6":true,"allowTether":true}"#);
        write_config(&d, r#"{"inbounds":[]}"#);
        d.state.lock().unwrap().real_iface = "wlan0".into();
        d.state.lock().unwrap().real_iface_at = 100_000;

        assert_eq!(d.apply_routing_rules(), 0);
        let logs = sink.text();
        assert!(
            logs.contains("upstream bypass: 10.108.17.96/27 (wlan0)"),
            "{logs}"
        );
        assert!(
            logs.contains("upstream bypass: 2001:ee0:294:157b::/64 (wlan0)"),
            "{logs}"
        );
        assert!(
            logs.contains("upstream bypass: 2001:db8:5::/64 (wlan0)"),
            "{logs}"
        );

        let accept4 = IptSpec {
            dst: Some("10.108.17.96/27".into()),
            target: Target::Accept,
            ..IptSpec::default()
        };
        let accept6 = IptSpec {
            dst: Some("2001:ee0:294:157b::/64".into()),
            target: Target::Accept,
            ..IptSpec::default()
        };
        let accept6b = IptSpec {
            dst: Some("2001:db8:5::/64".into()),
            target: Target::Accept,
            ..IptSpec::default()
        };
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", UPSTREAM_CHAIN, &accept4),
            0
        );
        assert_eq!(
            chain_check(&kernel, Family::V6, "mangle", UPSTREAM_CHAIN, &accept6),
            0
        );
        assert_eq!(
            chain_check(&kernel, Family::V6, "mangle", UPSTREAM_CHAIN, &accept6b),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                "XRAY_MARK",
                &jump(UPSTREAM_CHAIN)
            ),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                "HOTSPOT_PREROUTING",
                &jump(UPSTREAM_CHAIN)
            ),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V6,
                "mangle",
                "HOTSPOT_PREROUTING",
                &jump(UPSTREAM_CHAIN)
            ),
            0
        );
        let snap = net.snapshot();
        for (fam, is_v6, prefix, plen) in [
            (AF_INET, false, "10.108.17.96", 27u8),
            (AF_INET6, true, "2001:ee0:294:157b::", 64),
            (AF_INET6, true, "2001:db8:5::", 64),
        ] {
            let ip: IpAddr = prefix.parse().unwrap();
            assert!(snap.iter().any(|x| x.family == fam
                && x.pref == 5026
                && x.table == RT_TABLE_MAIN as i32
                && x.dst == Some(ip)
                && x.dst_len == plen));
            assert!(snap.iter().any(|x| x.family == fam
                && x.pref == 5031
                && x.table == 100
                && x.src == Some(ip)
                && x.src_len == plen));
            let _ = is_v6;
        }
        // ULA / link-local prefixes are not added to the upstream rules
        // (other IPv6 rules such as the LAN 5025 list legitimately carry them).
        assert!(!snap.iter().any(|x| (x.pref == 5026 || x.pref == 5031)
            && x.dst == Some("fd00::".parse::<IpAddr>().unwrap())));
        assert!(!snap.iter().any(|x| (x.pref == 5026 || x.pref == 5031)
            && x.dst == Some("fe80::".parse::<IpAddr>().unwrap())));

        // Network change: monitor callback replaces rules and chain entries.
        net.with_state(|s| s.addrs.retain(|a| a.dev != "wlan0"));
        net.addr_add(
            AF_INET,
            "wlan0",
            "10.20.0.5".parse::<IpAddr>().unwrap(),
            16,
            0,
            false,
        );
        net.addr_add(
            AF_INET6,
            "wlan0",
            "2001:db8:9::1".parse::<IpAddr>().unwrap(),
            64,
            0,
            false,
        );
        d.upstream_bypass_sync("wlan0");
        let logs = sink.text();
        assert!(
            logs.contains("upstream bypass: 10.20.0.0/16 (wlan0)"),
            "{logs}"
        );
        assert!(
            logs.contains("upstream bypass: 2001:db8:9::/64 (wlan0)"),
            "{logs}"
        );
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", UPSTREAM_CHAIN, &accept4),
            -2
        );
        let new4 = IptSpec {
            dst: Some("10.20.0.0/16".into()),
            target: Target::Accept,
            ..IptSpec::default()
        };
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", UPSTREAM_CHAIN, &new4),
            0
        );
        let snap = net.snapshot();
        assert!(!snap
            .iter()
            .any(|x| x.pref == 5026 && x.dst == Some("10.108.17.96".parse().unwrap())));
        assert!(!snap
            .iter()
            .any(|x| x.pref == 5031 && x.src == Some("10.108.17.96".parse().unwrap())));
        assert!(snap
            .iter()
            .any(|x| x.pref == 5026 && x.dst == Some("10.20.0.0".parse::<IpAddr>().unwrap())));
        assert!(snap
            .iter()
            .any(|x| x.pref == 5031 && x.src == Some("10.20.0.0".parse::<IpAddr>().unwrap())));

        d.clear_routing_rules();
        let snap = net.snapshot();
        for pref in [5026u32, 5031] {
            assert!(!snap.iter().any(|x| x.pref == pref), "pref {pref} left");
        }
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", UPSTREAM_CHAIN, &new4),
            -2
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                "PREROUTING",
                &jump("HOTSPOT_PREROUTING")
            ),
            -2
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn network_mode_chain_rules_and_mobile_quirk() {
        let (root, r) = tun_base("mode");
        let net = Arc::new(FakeNetlink::new());
        net.add_link("lo", 1, true);
        net.add_link("wlan0", 2, true);
        net.add_link(TUN_NAME, 9, false);
        net.with_state(|s| s.default_table = 1002);
        net.route_add_default(AF_INET, 1002, "wlan0", None, 0);
        let kernel = Arc::new(FakeKernel::new());
        seed_kernel(&kernel);
        let host = Arc::new(FakeHost::new());
        let (d, _sink) = test_daemon_with(&r, net.clone(), kernel.clone(), host);
        write_config(&d, r#"{"inbounds":[]}"#);
        d.state.lock().unwrap().real_iface = "wlan0".into();
        d.state.lock().unwrap().real_iface_at = 100_000;

        // Mode 1 (Wi-Fi/Ethernet only): all 15 mobile prefixes return before
        // DNS capture; DNS capture itself is the non-out_if form.
        write_settings(&d, r#"{"networkMode":"1","enableIPv6":false}"#);
        assert_eq!(d.apply_routing_rules(), 0);
        for m in ["rmnet+", "r_rmnet+", "ccemni+", "v4-seth+"] {
            assert_eq!(
                chain_check(
                    &kernel,
                    Family::V4,
                    "mangle",
                    "XRAY_MARK",
                    &IptSpec {
                        out_if: Some(m.into()),
                        target: Target::Return,
                        ..IptSpec::default()
                    }
                ),
                0,
                "{m} return missing"
            );
        }
        let dns_mark = IptSpec {
            proto: crate::xtables::proto::UDP,
            dport_lo: 53,
            dst: Some(ALWAYS_V4.into()),
            dst_inv: true,
            target: Target::Mark,
            set_mark: PROXY_MARK,
            set_mask: PROXY_MARK,
            ..IptSpec::default()
        };
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", "XRAY_MARK", &dns_mark),
            0
        );
        // v6 block (IPv6 off) mode 1: build_v6_block returns all mobile
        // prefixes, but HOTSPOT_PREROUTING keeps the upstream 4-entry loop.
        assert_eq!(
            chain_check(
                &kernel,
                Family::V6,
                "mangle",
                "XRAY_MARK",
                &IptSpec {
                    out_if: Some("v4-seth+".into()),
                    target: Target::Return,
                    ..IptSpec::default()
                }
            ),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V6,
                "mangle",
                "HOTSPOT_PREROUTING",
                &IptSpec {
                    in_if: Some("ccemni+".into()),
                    target: Target::Return,
                    ..IptSpec::default()
                }
            ),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V6,
                "mangle",
                "HOTSPOT_PREROUTING",
                &IptSpec {
                    in_if: Some("pdp+".into()),
                    target: Target::Return,
                    ..IptSpec::default()
                }
            ),
            -2,
            "upstream quirk: only first 4 MOBILE_IF entries are returned"
        );
        d.clear_routing_rules();

        // Mode 2 (mobile only): DNS capture only on mobile out_if, and uid
        // marking only on mobile interfaces.
        write_settings(&d, r#"{"networkMode":"2","enableIPv6":false}"#);
        assert_eq!(d.apply_routing_rules(), 0);
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                "XRAY_MARK",
                &IptSpec {
                    out_if: Some("rmnet+".into()),
                    proto: crate::xtables::proto::UDP,
                    dport_lo: 53,
                    dst: Some(ALWAYS_V4.into()),
                    dst_inv: true,
                    target: Target::Mark,
                    set_mark: PROXY_MARK,
                    set_mask: PROXY_MARK,
                    ..IptSpec::default()
                }
            ),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                "XRAY_MARK",
                &IptSpec {
                    out_if: Some("v4-wwan+".into()),
                    proto: crate::xtables::proto::TCP,
                    dport_lo: 53,
                    dst: Some(ALWAYS_V4.into()),
                    dst_inv: true,
                    target: Target::Return,
                    ..IptSpec::default()
                }
            ),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V4,
                "mangle",
                "XRAY_MARK",
                &IptSpec {
                    out_if: Some("ccemni+".into()),
                    owner: true,
                    uid_lo: 0,
                    uid_hi: 2_147_483_647,
                    target: Target::Mark,
                    set_mark: PROXY_MARK,
                    set_mask: PROXY_MARK,
                    ..IptSpec::default()
                }
            ),
            0
        );
        // v6 block mode 2: mobile out_if DROP + trailing RETURN.
        assert_eq!(
            chain_check(
                &kernel,
                Family::V6,
                "mangle",
                "XRAY_MARK",
                &IptSpec {
                    out_if: Some("v4-seth+".into()),
                    target: Target::Drop,
                    ..IptSpec::default()
                }
            ),
            0
        );
        assert_eq!(
            chain_check(
                &kernel,
                Family::V6,
                "mangle",
                "XRAY_MARK",
                &IptSpec {
                    target: Target::Return,
                    ..IptSpec::default()
                }
            ),
            0
        );
        d.clear_routing_rules();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn web_rules_only_sport_bypass_no_hotspot_dport() {
        let (root, r) = tun_base("web");
        let net = Arc::new(FakeNetlink::new());
        let kernel = Arc::new(FakeKernel::new());
        seed_kernel(&kernel);
        let host = Arc::new(FakeHost::new());
        let (d, _sink) = test_daemon_with(&r, net, kernel.clone(), host);
        let mut t = IptTx::begin(kernel.as_ref(), Family::V4, "mangle").unwrap();
        t.new_chain("XRAY_MARK");
        t.new_chain("HOTSPOT_PREROUTING");
        d.web_rules(&mut t, 8443, true);
        assert_eq!(t.commit(kernel.as_ref()), 0);
        let rep = IptSpec {
            proto: crate::xtables::proto::TCP,
            sport_lo: 8443,
            sport_hi: 8443,
            target: Target::Return,
            ..IptSpec::default()
        };
        let req = IptSpec {
            proto: crate::xtables::proto::TCP,
            dport_lo: 8443,
            dport_hi: 8443,
            target: Target::Return,
            ..IptSpec::default()
        };
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", "XRAY_MARK", &rep),
            0
        );
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", "HOTSPOT_PREROUTING", &req),
            -2
        );
        let mut t = IptTx::begin(kernel.as_ref(), Family::V4, "mangle").unwrap();
        d.web_rules(&mut t, 8443, false);
        assert_eq!(t.commit(kernel.as_ref()), 0);
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", "XRAY_MARK", &rep),
            -2
        );
        assert_eq!(
            chain_check(&kernel, Family::V4, "mangle", "HOTSPOT_PREROUTING", &req),
            -2
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn setup_ula_starts_and_stops_radvd() {
        let (root, r) = tun_base("ula_radvd");
        let net = Arc::new(FakeNetlink::new());
        let kernel = Arc::new(FakeKernel::new());
        seed_kernel(&kernel);
        let host = Arc::new(FakeHost::new());
        let (d, _sink) = test_daemon_with(&r, net.clone(), kernel, host);
        write_settings(&d, r#"{"enableIPv6ULA":true}"#);
        let c = RoutingCfg {
            ipv6: true,
            tether: true,
            bypass: vec!["tailscale0".into(), "wt0".into()],
            ..RoutingCfg::default()
        };
        d.setup_ula(&c);
        assert_eq!(
            d.radvd.lock().unwrap().bypass,
            vec!["tailscale0".to_string(), "wt0".to_string()]
        );
        assert!(util::exists(&d.paths.ula_flag()));
        assert_eq!(
            util::read_file_capped(&d.paths.ula_flag(), 16).unwrap(),
            b"64\n"
        );

        // ULA on, tether off: radvd_stop sweeps rule pref 985 and table 107.
        let mut stale = NlRule::new(AF_INET6);
        stale.pref = crate::service::radvd::RA_PREF;
        stale.table = crate::service::radvd::RA_TABLE as i32;
        net.rule_add(&stale);
        assert_eq!(
            net.route_add_net(
                AF_INET6,
                crate::service::radvd::RA_TABLE,
                "ap0",
                "2001:db8:6875:7400::".parse::<IpAddr>().unwrap(),
                56
            ),
            0
        );
        let c_no_tether = RoutingCfg {
            tether: false,
            ..c.clone()
        };
        d.setup_ula(&c_no_tether);
        assert!(!net
            .snapshot()
            .iter()
            .any(|r| r.pref == crate::service::radvd::RA_PREF));
        assert!(!net
            .state
            .lock()
            .unwrap()
            .routes
            .iter()
            .any(|r| r.table == crate::service::radvd::RA_TABLE));
        assert_eq!(
            util::read_file_capped(&d.paths.ula_flag(), 16).unwrap(),
            b"128\n"
        );

        // ULA disabled: radvd_stop then ula_remove.
        write_settings(&d, r#"{"enableIPv6ULA":false}"#);
        let mut stale = NlRule::new(AF_INET6);
        stale.pref = crate::service::radvd::RA_PREF;
        stale.table = crate::service::radvd::RA_TABLE as i32;
        net.rule_add(&stale);
        d.setup_ula(&c);
        assert!(!net
            .snapshot()
            .iter()
            .any(|r| r.pref == crate::service::radvd::RA_PREF));
        assert!(!util::exists(&d.paths.ula_flag()));

        // clear_routing_rules also stops radvd before removing the decoy.
        write_settings(&d, r#"{"enableIPv6ULA":true}"#);
        d.setup_ula(&c);
        net.rule_add(&stale);
        d.clear_routing_rules();
        assert!(!net
            .snapshot()
            .iter()
            .any(|r| r.pref == crate::service::radvd::RA_PREF));
        assert!(!util::exists(&d.paths.ula_flag()));
        let _ = std::fs::remove_dir_all(&root);
    }
}
