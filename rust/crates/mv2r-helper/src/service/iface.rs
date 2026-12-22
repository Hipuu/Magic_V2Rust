//! Interface + policy-routing helpers and the route-event monitor, ported
//! from `native/jni/service/iface.c`.

use std::sync::Arc;

use crate::netlink::{NlRule, AF_INET, AF_INET6, FR_ACT_UNREACHABLE, NL_TABLE_UNREACH};
use crate::paths::{
    MV_XRAY_LEGACY_UID, MV_XRAY_UID, RT_TABLES_PATH, RULE_BACKUP_PRIORITY, RULE_PRIORITY, TUN_NAME,
};
use crate::service::runtime::Daemon;
use crate::service::util;
use crate::service::worker::Worker;

/// `NETD_IMPLICIT_PREF`: implicit-select rules of unrestricted networks.
pub const NETD_IMPLICIT_PREF: u32 = 23000;

/// Parses `rt_tables` (`%d %127s` pairs) in file order.
pub fn parse_rt_tables(bytes: &[u8]) -> Vec<(i32, String)> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    let toks: Vec<&str> = text.split_whitespace().collect();
    let mut i = 0;
    while i + 1 < toks.len() {
        if let Ok(idx) = toks[i].parse::<i32>() {
            let name = toks[i + 1];
            if name.len() <= 127 {
                out.push((idx, name.to_string()));
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}

/// Splits a comma/space/tab/CR/LF separated bypass interface list
/// (`load_cfg` in routing.c uses `strtok_r(raw, ", \t\r\n")`), keeping at
/// most 8 names shorter than `IFNAMSIZ`.
pub fn parse_bypass_ifaces(raw: &str, max: usize) -> Vec<String> {
    raw.split([',', ' ', '\t', '\r', '\n'])
        .filter(|t| !t.is_empty() && t.len() < 16)
        .take(max)
        .map(str::to_string)
        .collect()
}

impl Daemon {
    /// `read_table_index`: routing table id for `iface` from `rt_tables`.
    pub fn read_table_index(&self, iface: &str) -> i32 {
        if iface.is_empty() {
            return -1;
        }
        let Some(b) = self.host.read_file(RT_TABLES_PATH, 1 << 16) else {
            return -1;
        };
        for (idx, name) in parse_rt_tables(&b) {
            if name == iface {
                return idx;
            }
        }
        -1
    }

    /// `table_name`: name of a table id from `rt_tables`, with builtin fallback.
    pub fn table_name(&self, id: i32) -> Option<String> {
        if let Some(b) = self.host.read_file(RT_TABLES_PATH, 1 << 16) {
            for (idx, name) in parse_rt_tables(&b) {
                if idx == id {
                    return Some(name);
                }
            }
        }
        match id {
            254 => Some("main".into()),
            255 => Some("local".into()),
            253 => Some("default".into()),
            _ => None,
        }
    }

    /// `iface_for_table`: name from `rt_tables`, else netd's `1000 + ifindex`.
    pub fn iface_for_table(&self, tbl: i32) -> Option<String> {
        if let Some(n) = self.table_name(tbl) {
            return Some(n);
        }
        if tbl > 1000 {
            if let Some(n) = self.net.if_indextoname((tbl - 1000) as u32) {
                return Some(n);
            }
        }
        None
    }

    /// `table_for_iface`: netd's routing table for an interface.
    pub fn table_for_iface(&self, iface: &str) -> i32 {
        let idx = self.read_table_index(iface);
        if idx >= 0 {
            return idx;
        }
        let ix = self.net.if_nametoindex(iface);
        if ix != 0 {
            1000 + ix as i32
        } else {
            -1
        }
    }

    /// `why`: logs a failure reason only when it changes.
    pub fn why(&self, msg: &str) {
        let mut st = self.state.lock().unwrap();
        if st.why != msg {
            st.why = msg.to_string();
            drop(st);
            self.log_msg(msg);
        }
    }

    /// `get_active_interface`: interface of netd's default-network rule.
    pub fn get_active_interface(&self) -> Option<String> {
        let tbl = self.net.default_table();
        if tbl < 0 {
            self.why("active interface: no default-network rule found");
            return None;
        }
        match self.iface_for_table(tbl) {
            Some(name) => {
                self.state.lock().unwrap().why.clear();
                Some(name)
            }
            None => {
                self.why(&format!(
                    "active interface: routing table {} has no interface name",
                    tbl
                ));
                None
            }
        }
    }

    fn remove_legacy_uid_rules(&self) {
        for pref in [RULE_PRIORITY, RULE_BACKUP_PRIORITY] {
            for fam in [AF_INET, AF_INET6] {
                let mut r = NlRule::new(fam);
                r.has_uid = true;
                r.uid_lo = MV_XRAY_LEGACY_UID;
                r.uid_hi = MV_XRAY_LEGACY_UID;
                r.pref = pref;
                self.net.rule_del_all(&r);
            }
        }
    }

    /// `remove_uid_rule`: v4 + v6 + legacy builds.
    pub fn remove_uid_rule(&self) {
        self.remove_legacy_uid_rules();
        for fam in [AF_INET, AF_INET6] {
            let mut r = NlRule::new(fam);
            r.has_uid = true;
            r.uid_lo = MV_XRAY_UID;
            r.uid_hi = MV_XRAY_UID;
            r.pref = RULE_PRIORITY;
            self.net.rule_del_all(&r);
            let mut o = NlRule::new(fam);
            o.has_mark = true;
            o.mark = 255;
            o.pref = RULE_PRIORITY;
            self.net.rule_del_all(&o);
        }
    }

    fn uid_rule_present(&self, fam: i32, table: i32) -> bool {
        self.net
            .uid_rule_exists(fam, RULE_PRIORITY, MV_XRAY_UID, table)
    }

    /// No physical network: `uidrange MV_XRAY_UID unreachable` at the same
    /// pref, so xray's sockets fail at once with ENETUNREACH instead of
    /// leaking into a VPN's table or a stale one.
    fn apply_uid_unreachable(&self) -> i32 {
        if self.uid_rule_present(AF_INET, NL_TABLE_UNREACH)
            && self.uid_rule_present(AF_INET6, NL_TABLE_UNREACH)
        {
            return 0;
        }
        self.remove_uid_rule();
        let mut r4 = NlRule::new(AF_INET);
        let mut r6 = NlRule::new(AF_INET6);
        for r in [&mut r4, &mut r6] {
            r.has_uid = true;
            r.uid_lo = MV_XRAY_UID;
            r.uid_hi = MV_XRAY_UID;
            r.pref = RULE_PRIORITY;
            r.action = FR_ACT_UNREACHABLE;
        }
        let a4 = self.net.rule_add(&r4);
        let a6 = self.net.rule_add(&r6);
        if a4 < 0 && a4 != -17 {
            self.log_msg(&format!(
                "uid rule v4 (unreachable) add failed: {}",
                util::strerror(-a4)
            ));
        }
        if a6 < 0 && a6 != -17 {
            self.log_msg(&format!(
                "uid rule v6 (unreachable) add failed: {}",
                util::strerror(-a6)
            ));
        }
        if !self.uid_rule_present(AF_INET, NL_TABLE_UNREACH) {
            self.log_msg(&format!(
                "uid {} unreachable rule NOT present in kernel after add",
                MV_XRAY_UID
            ));
            return -1;
        }
        self.log_msg(&format!("no network: uid {} -> unreachable", MV_XRAY_UID));
        0
    }

    /// `apply_uid_rule`: `uidrange 9999 lookup <iface table>`; `None`/empty
    /// applies the unreachable rule (no network).
    pub fn apply_uid_rule(&self, iface: Option<&str>) -> i32 {
        let Some(iface) = iface.filter(|s| !s.is_empty()) else {
            return self.apply_uid_unreachable();
        };
        if iface == TUN_NAME {
            self.log_msg(&format!("ignoring {TUN_NAME} as upstream interface"));
            return -1;
        }
        let idx = self.table_for_iface(iface);
        if idx < 0 {
            self.log_msg(&format!(
                "no routing table for interface {iface}; uid rule not applied"
            ));
            return -1;
        }
        self.remove_uid_rule();
        let mut rc = [(AF_INET, 0), (AF_INET6, 0)];
        for (fam, slot) in rc.iter_mut() {
            let mut r = NlRule::new(*fam);
            r.has_uid = true;
            r.uid_lo = MV_XRAY_UID;
            r.uid_hi = MV_XRAY_UID;
            r.table = idx;
            r.pref = RULE_PRIORITY;
            *slot = self.net.rule_add(&r);
        }
        for (fam, code, label) in [(AF_INET, rc[0].1, "v4"), (AF_INET6, rc[1].1, "v6")] {
            if code < 0 && code != -17 {
                self.log_msg(&format!(
                    "uid rule {} (pref {} uid {} -> table {}) add failed: {}",
                    label,
                    RULE_PRIORITY,
                    MV_XRAY_UID,
                    idx,
                    util::strerror(-code)
                ));
                let _ = fam;
            }
        }
        if !self.uid_rule_present(AF_INET, idx) {
            self.log_msg(&format!(
                "uid {} -> table {} ({}): rule NOT present in kernel after add",
                MV_XRAY_UID, idx, iface
            ));
            return -1;
        }
        self.log_msg(&format!(
            "applied uid {} -> table {} ({})",
            MV_XRAY_UID, idx, iface
        ));
        0
    }

    fn want_is_auto(&self) -> bool {
        let want = self.settings_query("upstreamIface", 64).unwrap_or_default();
        want_is_auto_str(&want)
    }

    /// `real_iface_refresh` ("auto": ask Java GetRealInterface).
    pub fn real_iface_refresh(&self) {
        if !self.want_is_auto()
            && (self.get_active_interface().is_some() || self.fallback_upstream().is_some())
        {
            return;
        }
        let Some(apk) = self.host.find_apk(&self.paths.moddir) else {
            self.log_msg("auto: GetRealInterface failed");
            self.state.lock().unwrap().real_iface.clear();
            self.state.lock().unwrap().real_iface_at = self.host.mono_ms();
            return;
        };
        let res = self.host.run_app_main(
            &apk,
            "com.huskydg.magicv2ray.GetRealInterface",
            None,
            None,
            8000,
        );
        let ok = res.is_some();
        let mut res = res.unwrap_or_default();
        res = util::trim_c(&res).to_string();
        if !ok {
            self.log_msg("auto: GetRealInterface failed");
        }
        if res.len() >= 16
            || res.starts_with("tun")
            || res == TUN_NAME
            || self.net.if_nametoindex(&res) == 0
        {
            res.clear();
        }
        let now = self.host.mono_ms();
        let mut st = self.state.lock().unwrap();
        st.real_iface = res;
        st.real_iface_at = now;
    }

    /// `auto_upstream`: cached answer if still usable, else fallback.
    pub fn auto_upstream(&self) -> Option<String> {
        let cached = self.state.lock().unwrap().real_iface.clone();
        if !cached.is_empty() && self.table_usable(self.table_for_iface(&cached)) {
            self.state.lock().unwrap().why.clear();
            return Some(cached);
        }
        let out = self.fallback_upstream()?;
        self.why(&format!(
            "no usable interface from Android, using {out} from netd's tables"
        ));
        Some(out)
    }

    /// Polls the auto interface cache (events force, idle on 5s/60s age).
    pub fn real_iface_poll(&self, event: bool) {
        let (age, has, at) = {
            let st = self.state.lock().unwrap();
            (
                self.host.mono_ms() - st.real_iface_at,
                !st.real_iface.is_empty(),
                st.real_iface_at,
            )
        };
        let stale = event || at == 0 || age > if has { 60000 } else { 5000 };
        if stale {
            self.real_iface_refresh();
        }
    }

    fn table_usable(&self, tbl: i32) -> bool {
        tbl > 0
            && (self.net.table_has_default(AF_INET, tbl as u32)
                || self.net.table_has_default(AF_INET6, tbl as u32))
    }

    fn is_mobile_name(n: &str) -> bool {
        let n = n.strip_prefix("v4-").unwrap_or(n);
        n.starts_with("rmnet")
            || n.starts_with("r_rmnet")
            || n.starts_with("ccmni")
            || n.starts_with("ccemni")
            || n.starts_with("cc2mni")
            || n.starts_with("pdp")
            || n.starts_with("wwan")
            || n.starts_with("seth")
            || n.starts_with("usb_rmnet")
    }

    fn is_iface_up(&self, n: &str) -> bool {
        self.net.link_is_up(n)
    }

    /// `fallback_upstream`: best netd network with implicit select rule +
    /// usable default route (non-mobile preferred).
    pub fn fallback_upstream(&self) -> Option<String> {
        let mut mobile: Option<String> = None;
        let mut other: Option<String> = None;
        for (name, _idx) in self.net.list_interfaces() {
            if name == "lo"
                || name == TUN_NAME
                || name.starts_with("dummy")
                || name.starts_with("tun")
            {
                continue;
            }
            if !self.is_iface_up(&name) {
                continue;
            }
            let tbl = self.table_for_iface(&name);
            if tbl < 0
                || !self
                    .net
                    .rule_exists(AF_INET, NETD_IMPLICIT_PREF, false, 0, tbl)
            {
                continue;
            }
            if !self.table_usable(tbl) {
                continue;
            }
            if Self::is_mobile_name(&name) {
                if mobile.is_none() {
                    mobile = Some(name);
                }
            } else if other.is_none() {
                other = Some(name);
            }
        }
        other.or(mobile)
    }

    fn backup_rule(fam: i32) -> NlRule {
        let mut r = NlRule::new(fam);
        r.has_uid = true;
        r.uid_lo = MV_XRAY_UID;
        r.uid_hi = MV_XRAY_UID;
        r.pref = RULE_BACKUP_PRIORITY;
        r
    }

    /// `remove_backup_rule`: pref 31500 rules + legacy uid rules.
    pub fn remove_backup_rule(&self) {
        self.remove_legacy_uid_rules();
        self.net.rule_del_all(&Self::backup_rule(AF_INET));
        self.net.rule_del_all(&Self::backup_rule(AF_INET6));
    }

    /// `apply_backup_rule`: pref 31500 uid 9999 -> active/auto table.
    pub fn apply_backup_rule(&self) {
        let ifn = match self.get_active_interface() {
            Some(s) => s,
            None => match self.auto_upstream() {
                Some(s) => s,
                None => return,
            },
        };
        let idx = if ifn == TUN_NAME {
            -1
        } else {
            self.table_for_iface(&ifn)
        };
        if idx < 0 {
            return;
        }
        for fam in [AF_INET, AF_INET6] {
            if self
                .net
                .uid_rule_exists(fam, RULE_BACKUP_PRIORITY, MV_XRAY_UID, idx)
            {
                continue;
            }
            let mut r = Self::backup_rule(fam);
            self.net.rule_del_all(&r);
            r.table = idx;
            let rc = self.net.rule_add(&r);
            if rc < 0 && rc != -17 {
                self.log_msg(&format!(
                    "backup uid rule (table {}) add failed: {}",
                    idx,
                    util::strerror(-rc)
                ));
            } else {
                self.log_msg(&format!(
                    "backup rule: pref {} uid {} -> {}",
                    RULE_BACKUP_PRIORITY, MV_XRAY_UID, ifn
                ));
            }
        }
    }

    /// `get_routed_interface`: interface xray's sockets really leave through.
    pub fn get_routed_interface(&self) -> Option<String> {
        let tbl = self.net.uid_rule_table(AF_INET, RULE_PRIORITY, MV_XRAY_UID);
        if tbl >= 0 {
            if let Some(name) = self.iface_for_table(tbl) {
                if self.net.if_nametoindex(&name) != 0 {
                    return Some(name);
                }
            }
        }
        if let Some(name) = self.get_upstream_interface() {
            if self.net.if_nametoindex(&name) != 0 {
                return Some(name);
            }
        }
        None
    }

    /// Output of `service --netinfo`.
    pub fn format_netinfo(&self) -> String {
        let Some(ifn) = self.get_routed_interface() else {
            return "interface=none\nipv4=0.0.0.0\nipv6=::\n".to_string();
        };
        let v4 = self
            .net
            .addr_first_v4(&ifn)
            .unwrap_or_else(|| "0.0.0.0".into());
        let (n6, v6s) = self.net.addr_list_v6(&ifn, 1024);
        let v6 = if n6 == 0 { "::".to_string() } else { v6s };
        format!("interface={ifn}\nipv4={v4}\nipv6={v6}\n")
    }

    /// `get_upstream_interface`: pinned valid interface or auto.
    pub fn get_upstream_interface(&self) -> Option<String> {
        let want = self.settings_query("upstreamIface", 64).unwrap_or_default();
        if want_is_auto_str(&want) {
            self.state.lock().unwrap().upstream_warned.clear();
            return self.auto_upstream();
        }
        let valid_chars = want
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-');
        if !valid_chars {
            let mut st = self.state.lock().unwrap();
            if st.upstream_warned != want {
                st.upstream_warned = want.clone();
                drop(st);
                self.log_msg("upstream interface: invalid name, using auto");
            }
            return self.auto_upstream();
        }
        let sys = format!("/sys/class/net/{want}");
        if want != TUN_NAME
            && self.host.stat_uid(&sys).is_some()
            && self.is_iface_up(&want)
            && self.table_for_iface(&want) >= 0
        {
            self.state.lock().unwrap().upstream_warned.clear();
            return Some(want);
        }
        {
            let mut st = self.state.lock().unwrap();
            if st.upstream_warned != want {
                st.upstream_warned = want.clone();
                drop(st);
                self.log_msg(&format!(
                    "upstream interface {want} unavailable, falling back to auto"
                ));
            }
        }
        self.auto_upstream()
    }

    /// `rule_target`: interface the pref-1000 uid rule should point at.
    pub fn rule_target(&self) -> Option<String> {
        let want = self.settings_query("upstreamIface", 64).unwrap_or_default();
        if !want_is_auto_str(&want) {
            if let Some(out) = self.get_upstream_interface() {
                if out == want {
                    return Some(out);
                }
            }
        }
        self.auto_upstream()
    }

    /// `refresh_uid_rule`.
    pub fn refresh_uid_rule(&self) -> i32 {
        self.apply_backup_rule();
        let up = self.rule_target().unwrap_or_default();
        self.apply_uid_rule(if up.is_empty() { None } else { Some(&up) })
    }

    /// Writes `run/addr_info` from `nl_addr_show`.
    pub fn write_addr_info(&self, iface: &str) {
        if let Some(t) = self.net.addr_show(iface) {
            self.host
                .write_file(&self.paths.addr_info_file(), t.as_bytes());
        }
    }

    /// `on_event_inner`: updates `cur_act` / `cur_up` and applies changes.
    pub fn iface_event(&self, cur_act: &mut String, cur_up: &mut String) {
        self.state.lock().unwrap().iface_retry_fast = false;
        let mut new_act = self.get_active_interface().unwrap_or_default();
        let new_up = self.rule_target().unwrap_or_default();
        if self.want_is_auto() && !new_up.is_empty() {
            new_act = new_up.clone();
        }
        if new_act == *cur_act && new_up == *cur_up {
            self.ula_apply(&cur_act.clone());
            let idx = if cur_up.is_empty() {
                NL_TABLE_UNREACH
            } else {
                self.table_for_iface(cur_up)
            };
            if idx != -1 && !self.uid_rule_present(AF_INET, idx) {
                self.log_msg(&format!(
                    "uid {} rule vanished, re-applying for {}",
                    MV_XRAY_UID,
                    if cur_up.is_empty() {
                        "unreachable"
                    } else {
                        cur_up.as_str()
                    }
                ));
                self.apply_uid_rule(if cur_up.is_empty() {
                    None
                } else {
                    Some(cur_up.as_str())
                });
            }
            return;
        }
        if new_act.is_empty() && new_up.is_empty() {
            self.log_msg("network interface disconnected");
            cur_act.clear();
            cur_up.clear();
            self.state.lock().unwrap().iface_retry_fast = true;
            self.host.remove_file(&self.paths.addr_info_file());
            self.apply_uid_rule(None);
            return;
        }
        if new_up != *cur_up {
            self.log_msg(&format!(
                "upstream interface changed: {} -> {}",
                if cur_up.is_empty() {
                    "none"
                } else {
                    cur_up.as_str()
                },
                if new_up.is_empty() {
                    "none"
                } else {
                    new_up.as_str()
                }
            ));
            if self.apply_uid_rule(Some(&new_up)) == 0 {
                *cur_up = new_up.clone();
            } else {
                self.state.lock().unwrap().iface_retry_fast = true;
            }
        }
        if new_act != *cur_act {
            self.log_msg(&format!(
                "network interface changed: {} -> {}",
                if cur_act.is_empty() {
                    "none"
                } else {
                    cur_act.as_str()
                },
                if new_act.is_empty() {
                    "none"
                } else {
                    new_act.as_str()
                }
            ));
            *cur_act = new_act.clone();
            self.ip_hunt_reset();
            if !new_act.is_empty() {
                self.ula_apply(&new_act);
                self.write_addr_info(&new_act);
                self.check_ip_hunter(&new_act);
            } else {
                self.host.remove_file(&self.paths.addr_info_file());
            }
        } else {
            self.ula_apply(&cur_act.clone());
        }
    }

    fn iface_monitor_main(self: Arc<Self>, stop: Arc<crate::service::worker::StopToken>) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let nl = match self.net.monitor_open() {
                Ok(fd) => fd,
                Err(e) => {
                    self.log_msg(&format!(
                        "interface monitor: netlink open failed ({})",
                        util::strerror(-e)
                    ));
                    return;
                }
            };
            let mut cur_act = String::new();
            let mut cur_up = String::new();
            self.real_iface_refresh();
            self.remove_legacy_uid_rules();
            self.apply_backup_rule();
            if let Some(a) = self.get_active_interface() {
                cur_act = a;
            }
            if let Some(u) = self.rule_target() {
                cur_up = u;
            }
            if self.want_is_auto() && !cur_up.is_empty() {
                cur_act = cur_up.clone();
            }
            if !cur_act.is_empty() || !cur_up.is_empty() {
                self.log_msg(&format!(
                    "initial active interface: {}, upstream: {}",
                    if cur_act.is_empty() { "none" } else { &cur_act },
                    if cur_up.is_empty() { "none" } else { &cur_up }
                ));
                if self.apply_uid_rule(if cur_up.is_empty() {
                    None
                } else {
                    Some(&cur_up)
                }) != 0
                {
                    cur_up.clear();
                }
                self.ula_apply(&cur_act);
            } else {
                self.log_msg("no active interface at startup");
                self.apply_uid_rule(None); // unreachable until a network shows up
            }
            loop {
                let retry_fast = self.state.lock().unwrap().iface_retry_fast;
                let timeout = if !cur_act.is_empty() && !retry_fast {
                    10000
                } else {
                    2000
                };
                // Poll in 100ms slices so worker stop is responsive.
                let mut waited = 0;
                let mut readable = false;
                while waited < timeout {
                    if stop.is_stopped() {
                        self.host.fd_close(nl);
                        self.log_msg("interface monitor exiting");
                        return;
                    }
                    if crate::netlink::monitor_poll(nl, 100) {
                        readable = true;
                        break;
                    }
                    waited += 100;
                }
                if readable {
                    crate::netlink::monitor_drain(nl);
                    for _ in 0..200 {
                        if stop.wait(1000) {
                            self.host.fd_close(nl);
                            self.log_msg("interface monitor exiting");
                            return;
                        }
                        if !crate::netlink::monitor_poll(nl, 0) {
                            break;
                        }
                        crate::netlink::monitor_drain(nl);
                    }
                    if stop.is_stopped() {
                        break;
                    }
                    self.real_iface_poll(true);
                } else {
                    self.real_iface_poll(false);
                }
                self.iface_event(&mut cur_act, &mut cur_up);
                self.upstream_bypass_sync(&cur_up);
                self.apply_backup_rule();
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (&self, &stop);
        }
        self.log_msg("interface monitor exiting");
    }

    /// `iface_monitor_start`.
    pub fn iface_monitor_start(self: &Arc<Self>) {
        let mut w = Worker::new();
        let me = self.clone();
        if w.start("monitor_net_interfaces", move |stop| {
            me.iface_monitor_main(stop);
        }) {
            self.log_msg("interface monitor running");
            self.workers.lock().unwrap().iface_mon = Some(w);
        }
    }

    /// `iface_monitor_stop`.
    pub fn iface_monitor_stop(&self) {
        if let Some(mut w) = self.workers.lock().unwrap().iface_mon.take() {
            w.stop();
        }
        self.log_msg("interface monitor stopped");
    }
}

/// `want_is_auto`: absent / "auto" / removed option "auto_workaround".
pub fn want_is_auto_str(want: &str) -> bool {
    want.is_empty() || want == "auto" || want == "auto_workaround"
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::netlink::{FakeNetlink, NetlinkBackend};
    use crate::service::control::SystemClock;
    use crate::service::log::ServiceLogger;
    use crate::service::proc_track::{ProcExitCb, ProcTracker, ProcessProbe, Reaper};
    use crate::service::runtime::FakeHost;
    use crate::service::xraylog::LogBuffer;
    use crate::xtables::FakeKernel;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    pub(crate) struct TestReaper {
        pub pending: Mutex<HashMap<i32, ProcExitCb>>,
    }

    impl TestReaper {
        pub fn exit(&self, pid: i32, status: i32) {
            let cb = self.pending.lock().unwrap().remove(&pid);
            if let Some(cb) = cb {
                cb(pid, status);
            }
        }
    }

    impl Reaper for TestReaper {
        fn spawn(&self, pid: i32, _name: String, on_exit: ProcExitCb) -> bool {
            self.pending.lock().unwrap().insert(pid, on_exit);
            true
        }
    }

    pub(crate) struct TestProbe;

    impl ProcessProbe for TestProbe {
        fn is_gone(&self, _pid: i32) -> bool {
            true
        }
        fn sleep_ms(&self, _ms: u64) {}
    }

    pub(crate) fn test_daemon_with_reaper(
        root: &str,
        net: Arc<FakeNetlink>,
        kernel: Arc<FakeKernel>,
        host: Arc<FakeHost>,
    ) -> (
        Arc<Daemon>,
        Arc<crate::service::log::CaptureSink>,
        Arc<TestReaper>,
    ) {
        let paths = crate::paths::MvPaths::for_test(root);
        let _ = util::mkdir_p(&paths.data_dir, 0o700);
        let _ = util::mkdir_p(&paths.stub_dir, 0o755);
        let _ = util::mkdir_p(&paths.run_dir(), 0o700);
        let _ = util::mkdir_p(&paths.log_dir(), 0o700);
        let _ = util::mkdir_p(&paths.override_dir(), 0o700);
        let (log, sink) = ServiceLogger::capture();
        let reaper = Arc::new(TestReaper::default());
        let tracker = Arc::new(ProcTracker::new(reaper.clone(), Arc::new(TestProbe)));
        let d = Daemon::new(
            paths,
            log,
            tracker,
            Arc::new(LogBuffer::new()),
            Arc::new(SystemClock),
            net,
            kernel,
            host,
            "/fake/xhuskydg_helper".into(),
        );
        (d, sink, reaper)
    }

    pub(crate) fn test_daemon_with(
        root: &str,
        net: Arc<FakeNetlink>,
        kernel: Arc<FakeKernel>,
        host: Arc<FakeHost>,
    ) -> (Arc<Daemon>, Arc<crate::service::log::CaptureSink>) {
        let (d, sink, _) = test_daemon_with_reaper(root, net, kernel, host);
        (d, sink)
    }

    #[test]
    fn parses_rt_tables_pairs() {
        let v = parse_rt_tables(b"1002 wlan0\n1003 rmnet_data0\n  1004\teth0\nbad\n");
        assert_eq!(
            v,
            vec![
                (1002, "wlan0".to_string()),
                (1003, "rmnet_data0".to_string()),
                (1004, "eth0".to_string())
            ]
        );
    }

    #[test]
    fn bypass_iface_parsing_matches_strok() {
        let v = parse_bypass_ifaces(" tailscale0, wt0\teth0\n", 8);
        assert_eq!(v, vec!["tailscale0", "wt0", "eth0"]);
        let v = parse_bypass_ifaces("a_very_long_interface_name,b", 8);
        assert_eq!(v, vec!["b"]);
        assert!(parse_bypass_ifaces("", 8).is_empty());
    }

    #[test]
    fn uid_rule_applied_checked_and_removed_with_legacy_cleanup() {
        let root = std::env::temp_dir().join(format!("mv2r_iface_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let net = Arc::new(FakeNetlink::new());
        net.add_link("wlan0", 2, true);
        net.add_link("lo", 1, true);
        net.with_state(|s| s.default_table = 1002);
        net.route_add_default(AF_INET, 1002, "wlan0", None, 0);
        let kernel = Arc::new(FakeKernel::new());
        let host = Arc::new(FakeHost::new());
        let (d, sink) = test_daemon_with(&r, net.clone(), kernel, host.clone());
        d.state.lock().unwrap().real_iface = "wlan0".to_string();
        d.state.lock().unwrap().real_iface_at = 100000;
        // seed legacy + old fwmark rules
        let mut leg = NlRule::new(AF_INET);
        leg.has_uid = true;
        leg.uid_lo = MV_XRAY_LEGACY_UID;
        leg.uid_hi = MV_XRAY_LEGACY_UID;
        leg.pref = RULE_PRIORITY;
        net.rule_add(&leg);
        let mut old = NlRule::new(AF_INET6);
        old.has_mark = true;
        old.mark = 255;
        old.pref = RULE_PRIORITY;
        net.rule_add(&old);

        assert_eq!(d.get_active_interface().as_deref(), Some("wlan0"));
        assert_eq!(d.refresh_uid_rule(), 0);
        assert_eq!(
            d.net.uid_rule_table(AF_INET, RULE_PRIORITY, MV_XRAY_UID),
            1002
        );
        assert_eq!(
            d.net.uid_rule_table(AF_INET6, RULE_PRIORITY, MV_XRAY_UID),
            1002
        );
        assert_eq!(
            d.net
                .uid_rule_table(AF_INET, RULE_BACKUP_PRIORITY, MV_XRAY_UID),
            1002
        );
        // legacy + old fwmark removed
        let snap = net.snapshot();
        assert!(!snap.iter().any(|x| x.has_mark && x.mark == 255));
        assert!(!snap
            .iter()
            .any(|x| x.has_uid && x.uid_lo == MV_XRAY_LEGACY_UID));
        let logs = sink.text();
        assert!(logs.contains("applied uid 9999 -> table 1002 (wlan0)"));
        assert!(logs.contains("backup rule: pref 31500 uid 9999 -> wlan0"));

        // removing when filtered rule disappeared
        d.net.rule_del_all(&{
            let mut x = NlRule::new(AF_INET);
            x.pref = RULE_PRIORITY;
            x
        });
        assert_ne!(d.apply_uid_rule(Some(TUN_NAME)), 0);
        assert!(sink
            .text()
            .contains("ignoring xraytun0 as upstream interface"));
        assert_eq!(d.apply_uid_rule(Some("")), 0);
        assert_eq!(
            d.net.uid_rule_table(AF_INET, RULE_PRIORITY, MV_XRAY_UID),
            -1
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn fallback_upstream_prefers_non_mobile_with_implicit_rule() {
        let root = std::env::temp_dir().join(format!("mv2r_iface2_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let net = Arc::new(FakeNetlink::new());
        net.add_link("lo", 1, true);
        net.add_link("rmnet0", 5, true);
        net.add_link("wlan0", 6, true);
        net.with_state(|s| {
            s.default_table = -1;
            s.routes.push(crate::netlink::FakeRoute {
                family: AF_INET,
                table: 1005,
                rtype: crate::netlink::RTN_UNICAST,
                scope: 0,
                dev: Some("rmnet0".into()),
                dst: None,
                plen: 0,
                prefsrc: None,
                metric: 0,
            });
            s.routes.push(crate::netlink::FakeRoute {
                family: AF_INET6,
                table: 1006,
                rtype: crate::netlink::RTN_UNICAST,
                scope: 0,
                dev: Some("wlan0".into()),
                dst: None,
                plen: 0,
                prefsrc: None,
                metric: 0,
            });
        });
        for (name, tbl) in [("rmnet0", 1005), ("wlan0", 1006)] {
            let mut r = NlRule::new(AF_INET);
            r.pref = NETD_IMPLICIT_PREF;
            r.table = tbl;
            net.rule_add(&r);
            let _ = name;
        }
        let kernel = Arc::new(FakeKernel::new());
        let host = Arc::new(FakeHost::new());
        let (d, _sink) = test_daemon_with(&r, net.clone(), kernel, host);
        assert_eq!(d.fallback_upstream().as_deref(), Some("wlan0"));
        // no default table -> why logged
        assert!(d.get_active_interface().is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn get_upstream_interface_pins_valid_and_falls_back() {
        let root = std::env::temp_dir().join(format!("mv2r_iface3_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let net = Arc::new(FakeNetlink::new());
        net.add_link("wlan0", 2, true);
        net.add_link("eth0", 3, true);
        let kernel = Arc::new(FakeKernel::new());
        let host = Arc::new(FakeHost::new());
        let (d, sink) = test_daemon_with(&r, net.clone(), kernel, host.clone());
        // fake /sys entries and settings file
        host.with_state(|s| {
            s.stat_uids.insert("/sys/class/net/eth0".into(), (true, 0));
            s.stat_uids.insert("/sys/class/net/bad!".into(), (true, 0));
        });
        let settings = r#"{"upstreamIface":"eth0"}"#;
        let enc = base64(settings.as_bytes());
        util::write_file(&d.paths.settings_file(), enc.as_bytes()).unwrap();
        assert_eq!(d.get_upstream_interface().as_deref(), Some("eth0"));
        util::write_file(
            &d.paths.settings_file(),
            base64(br#"{"upstreamIface":"bad!"}"#).as_bytes(),
        )
        .unwrap();
        assert!(d.get_upstream_interface().is_none());
        assert!(sink
            .text()
            .contains("upstream interface: invalid name, using auto"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn uid_rule_unreachable_when_no_network() {
        let root = std::env::temp_dir().join(format!("mv2r_iface4_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let _ = std::fs::remove_dir_all(&root);
        let net = Arc::new(FakeNetlink::new());
        net.add_link("lo", 1, true);
        net.add_link("wlan0", 2, true);
        let kernel = Arc::new(FakeKernel::new());
        let host = Arc::new(FakeHost::new());
        let (d, sink) = test_daemon_with(&r, net.clone(), kernel, host);

        // refresh_uid_rule with no network applies `unreachable` (v4 + v6).
        assert_eq!(d.refresh_uid_rule(), 0);
        assert!(net.uid_rule_exists(AF_INET, RULE_PRIORITY, MV_XRAY_UID, NL_TABLE_UNREACH));
        assert!(net.uid_rule_exists(AF_INET6, RULE_PRIORITY, MV_XRAY_UID, NL_TABLE_UNREACH));
        assert_eq!(net.uid_rule_table(AF_INET, RULE_PRIORITY, MV_XRAY_UID), -1);
        assert_eq!(net.snapshot().len(), 2);
        let logs = sink.text();
        assert!(
            logs.contains("no network: uid 9999 -> unreachable"),
            "{logs}"
        );
        assert!(!logs.contains("no network to apply"), "{logs}");
        // Already present: no change, no duplicate rule / log.
        let count = sink
            .text()
            .matches("no network: uid 9999 -> unreachable")
            .count();
        assert_eq!(d.apply_uid_rule(None), 0);
        assert_eq!(net.snapshot().len(), 2);
        assert_eq!(
            sink.text()
                .matches("no network: uid 9999 -> unreachable")
                .count(),
            count
        );

        // No-change event with the unreachable rule present: nothing to do.
        let mut act = String::new();
        let mut up = String::new();
        d.iface_event(&mut act, &mut up);
        assert!(!sink.text().contains("rule vanished"));

        // Rule vanished: iface_event re-applies the unreachable rule.
        let mut sel = NlRule::new(AF_INET);
        sel.pref = RULE_PRIORITY;
        assert_eq!(net.rule_del_all(&sel), 1);
        d.iface_event(&mut act, &mut up);
        assert!(net.uid_rule_exists(AF_INET, RULE_PRIORITY, MV_XRAY_UID, NL_TABLE_UNREACH));
        assert!(
            sink.text()
                .contains("uid 9999 rule vanished, re-applying for unreachable"),
            "{}",
            sink.text()
        );

        // Disconnected transition applies the unreachable rule too.
        let mut sel6 = NlRule::new(AF_INET6);
        sel6.pref = RULE_PRIORITY;
        net.rule_del_all(&sel6);
        let mut act = "wlan0".to_string();
        let mut up = "wlan0".to_string();
        d.iface_event(&mut act, &mut up);
        assert!(act.is_empty());
        assert!(up.is_empty());
        assert!(sink.text().contains("network interface disconnected"));
        assert!(net.uid_rule_exists(AF_INET, RULE_PRIORITY, MV_XRAY_UID, NL_TABLE_UNREACH));
        assert!(net.uid_rule_exists(AF_INET6, RULE_PRIORITY, MV_XRAY_UID, NL_TABLE_UNREACH));
        let _ = d.apply_uid_rule(Some(""));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn mobile_prefixes_and_interface_up_checks() {
        for n in [
            "rmnet0",
            "r_rmnet0",
            "ccmni0",
            "ccemni0",
            "cc2mni0",
            "pdp0",
            "wwan0",
            "seth0",
            "usb_rmnet0",
            "v4-rmnet0",
            "v4-r_rmnet0",
            "v4-ccmni0",
            "v4-pdp0",
            "v4-wwan0",
            "v4-seth0",
        ] {
            assert!(Daemon::is_mobile_name(n), "{n} should be mobile");
        }
        for n in ["eth0", "wlan0", "v4-eth0", "lo"] {
            assert!(!Daemon::is_mobile_name(n), "{n} should not be mobile");
        }

        let root = std::env::temp_dir().join(format!("mv2r_iface5_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let _ = std::fs::remove_dir_all(&root);
        let net = Arc::new(FakeNetlink::new());
        net.add_link("lo", 1, true);
        net.add_link("wlan0", 2, false);
        net.add_link("eth0", 3, true);
        net.add_link("r_rmnet0", 4, true);
        net.add_link("v4-rmnet1", 5, true);
        net.with_state(|s| s.default_table = -1);
        for (name, tbl) in [
            ("wlan0", 1002u32),
            ("eth0", 1003),
            ("r_rmnet0", 1004),
            ("v4-rmnet1", 1005),
        ] {
            net.route_add_default(AF_INET, tbl, name, None, 0);
            let mut r = NlRule::new(AF_INET);
            r.pref = NETD_IMPLICIT_PREF;
            r.table = tbl as i32;
            net.rule_add(&r);
        }
        let kernel = Arc::new(FakeKernel::new());
        let host = Arc::new(FakeHost::new());
        host.with_state(|s| {
            s.stat_uids.insert("/sys/class/net/eth0".into(), (true, 0));
            s.stat_uids
                .insert("/sys/class/net/v4-rmnet1".into(), (true, 0));
        });
        let (d, sink) = test_daemon_with(&r, net.clone(), kernel, host);
        // wlan0 is down => skipped; eth0 is up and non-mobile => preferred.
        assert_eq!(d.fallback_upstream().as_deref(), Some("eth0"));
        // eth0 down => picks the first mobile (new mobile name prefixes).
        assert_eq!(net.link_set_up("eth0", false), 0);
        assert_eq!(d.fallback_upstream().as_deref(), Some("r_rmnet0"));
        assert_eq!(net.link_set_up("r_rmnet0", false), 0);
        assert_eq!(d.fallback_upstream().as_deref(), Some("v4-rmnet1"));

        // Pinned upstream interface that is down falls back to auto.
        let enc = base64(br#"{"upstreamIface":"v4-rmnet1"}"#);
        util::write_file(&d.paths.settings_file(), enc.as_bytes()).unwrap();
        assert_eq!(d.get_upstream_interface().as_deref(), Some("v4-rmnet1"));
        assert_eq!(net.link_set_up("v4-rmnet1", false), 0);
        assert_eq!(d.get_upstream_interface(), None);
        assert!(
            sink.text()
                .contains("upstream interface v4-rmnet1 unavailable, falling back to auto"),
            "{}",
            sink.text()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    pub(crate) fn base64(b: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in b.chunks(3) {
            let n = c.len();
            let x = ((c[0] as u32) << 16)
                | ((*c.get(1).unwrap_or(&0) as u32) << 8)
                | (*c.get(2).unwrap_or(&0) as u32);
            out.push(T[((x >> 18) & 63) as usize] as char);
            out.push(T[((x >> 12) & 63) as usize] as char);
            out.push(if n > 1 {
                T[((x >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if n > 2 {
                T[(x & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }
}
