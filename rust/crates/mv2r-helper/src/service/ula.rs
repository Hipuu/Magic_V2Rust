//! IPv6 ULA decoy (`2001:db8:6875:736b::<suffix>`), ported from
//! `native/jni/service/ula.c`.

use std::net::Ipv6Addr;

use crate::netlink::{AF_INET6, NL_ADDR_NODAD, NL_ADDR_NOPREFIXROUTE};
use crate::paths::{TUN_NAME, ULA_PREFIX, ULA_ROUTE_METRIC};
use crate::service::runtime::Daemon;
use crate::service::util;

/// `ula_note`: logs a state only when it changes.
impl Daemon {
    pub fn ula_note(&self, msg: &str) {
        let mut st = self.state.lock().unwrap();
        if st.ula_note != msg {
            st.ula_note = msg.to_string();
            drop(st);
            self.log_msg(msg);
        }
    }

    fn ula_suffix(&self) -> Option<String> {
        let path = self.paths.ula_suffix_file();
        if let Some(b) = self.host.read_file(&path, 64) {
            if !b.is_empty() {
                let s = String::from_utf8_lossy(&b);
                let t = util::trim_c(&s).to_string();
                if !t.is_empty() {
                    return Some(t);
                }
            }
        }
        let mut r = [0u8; 4];
        if !self.host.random_bytes(&mut r) {
            return None;
        }
        let mut hi = ((r[0] as u32) << 8) | r[1] as u32;
        let lo = ((r[2] as u32) << 8) | r[3] as u32;
        if hi == 0 {
            hi = 1;
        }
        let suffix = format!("{hi:x}:{lo:x}");
        self.host.write_file(&path, suffix.as_bytes());
        Some(suffix)
    }

    fn ula_addr_del_both(&self, addr: Ipv6Addr, dev: &str) {
        self.net.addr_del(AF_INET6, dev, addr.into(), 64);
        self.net.addr_del(AF_INET6, dev, addr.into(), 128);
    }

    fn ula_route_remove(&self) {
        let tbl = self
            .host
            .read_file(&self.paths.ula_table_file(), 16)
            .map(|b| util::trim_c(&String::from_utf8_lossy(&b)).to_string())
            .unwrap_or_default();
        let ifn = self
            .host
            .read_file(&self.paths.ula_iface_file(), 64)
            .map(|b| util::trim_c(&String::from_utf8_lossy(&b)).to_string())
            .unwrap_or_default();
        let tid = util::c_atoi(&tbl);
        if !ifn.is_empty() && tid > 0 {
            self.net
                .route_del_default(AF_INET6, tid as u32, &ifn, ULA_ROUTE_METRIC);
        }
        self.host.remove_file(&self.paths.ula_table_file());
    }

    fn ula_route_apply(&self, iface: &str, addr: Ipv6Addr, fresh: bool) {
        let tbl = self.table_for_iface(iface);
        if tbl < 0 {
            self.log_msg(&format!("ULA: no routing table for {iface}"));
            return;
        }
        if fresh {
            self.net
                .route_del_default(AF_INET6, tbl as u32, iface, ULA_ROUTE_METRIC);
        }
        let rc = self.net.route_add_default(
            AF_INET6,
            tbl as u32,
            iface,
            Some(addr.into()),
            ULA_ROUTE_METRIC,
        );
        if rc < 0 && rc != -17 {
            self.log_msg(&format!(
                "ULA: route add failed on {} (table {}): {}",
                iface,
                tbl,
                util::strerror(-rc)
            ));
            return;
        }
        self.host
            .write_file(&self.paths.ula_table_file(), format!("{tbl}\n").as_bytes());
    }

    /// `ula_apply`: gives the physical interface the ULA address/route.
    pub fn ula_apply(&self, iface: &str) {
        if iface.is_empty() || iface == TUN_NAME {
            return;
        }
        if !util::exists(&self.paths.ula_flag()) {
            self.log_debug(&format!(
                "ULA: skipped, decoy not enabled (no {})",
                self.paths.ula_flag()
            ));
            return;
        }
        let Some(suffix) = self.ula_suffix() else {
            self.log_msg("ULA: could not generate address");
            return;
        };
        let text = format!("{ULA_PREFIX}{suffix}");
        let Ok(addr) = text.parse::<Ipv6Addr>() else {
            self.log_msg(&format!("ULA: bad address {text}"));
            return;
        };
        let len = match self.host.read_file(&self.paths.ula_flag(), 16) {
            Some(b) if util::c_atoi(&String::from_utf8_lossy(&b)) == 64 => 64u8,
            _ => 128u8,
        };
        let old = self
            .host
            .read_file(&self.paths.ula_iface_file(), 64)
            .map(|b| util::trim_c(&String::from_utf8_lossy(&b)).to_string())
            .unwrap_or_default();
        if !old.is_empty() && old != iface {
            self.ula_route_remove();
            self.ula_addr_del_both(addr, &old);
            self.log_msg(&format!("ULA: removed {text} from {old}"));
        }
        if self.net.addr_has(AF_INET6, iface, addr.into(), len) {
            self.host
                .write_file(&self.paths.ula_iface_file(), iface.as_bytes());
            self.ula_route_apply(iface, addr, false);
            return;
        }
        self.ula_addr_del_both(addr, iface);
        let added = self.net.addr_add(
            AF_INET6,
            iface,
            addr.into(),
            len,
            NL_ADDR_NODAD | NL_ADDR_NOPREFIXROUTE,
            true,
        ) == 0
            || self
                .net
                .addr_add(AF_INET6, iface, addr.into(), len, 0, true)
                == 0;
        if added {
            if len == 64 {
                if let Ok(pfx) = ULA_PREFIX.parse::<Ipv6Addr>() {
                    self.net
                        .route_del_dev(AF_INET6, Some(pfx.into()), 64, iface);
                }
            }
            self.host
                .write_file(&self.paths.ula_iface_file(), iface.as_bytes());
            let vis = if self.net.addr_has(AF_INET6, iface, addr.into(), len) {
                "visible in kernel"
            } else {
                "NOT visible right after add"
            };
            self.log_msg(&format!("ULA: added {text}/{len} to {iface} ({vis})"));
            self.ula_route_apply(iface, addr, true);
            return;
        }
        self.log_msg(&format!("ULA: failed to add {text}/{len} to {iface}"));
    }

    /// `ula_remove`: removes the decoy address/route and flag files.
    pub fn ula_remove(&self) {
        self.ula_route_remove();
        let old = self
            .host
            .read_file(&self.paths.ula_iface_file(), 64)
            .map(|b| util::trim_c(&String::from_utf8_lossy(&b)).to_string())
            .unwrap_or_default();
        if !old.is_empty() {
            if let Some(suf_b) = self.host.read_file(&self.paths.ula_suffix_file(), 64) {
                let suf = util::trim_c(&String::from_utf8_lossy(&suf_b)).to_string();
                if !suf.is_empty() {
                    let text = format!("{ULA_PREFIX}{suf}");
                    if let Ok(a) = text.parse::<Ipv6Addr>() {
                        self.ula_addr_del_both(a, &old);
                    }
                }
            }
            self.log_msg(&format!("ULA: removed from {old}"));
        }
        self.host.remove_file(&self.paths.ula_flag());
        self.host.remove_file(&self.paths.ula_iface_file());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{FakeNetlink, NetlinkBackend};
    use crate::service::iface::tests::{base64, test_daemon_with};
    use crate::service::runtime::FakeHost;
    use crate::xtables::FakeKernel;
    use std::sync::Arc;

    #[test]
    fn ula_apply_generates_suffix_adds_addr_and_route_then_removes() {
        let root = std::env::temp_dir().join(format!("mv2r_ula_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let net = Arc::new(FakeNetlink::new());
        net.add_link("wlan0", 2, true);
        let kernel = Arc::new(FakeKernel::new());
        let host = Arc::new(FakeHost::new());
        let (d, sink) = test_daemon_with(&r, net.clone(), kernel, host.clone());
        util::write_file(&d.paths.ula_flag(), b"64\n").unwrap();
        d.ula_apply("wlan0");
        let suffix = util::read_file_capped(&d.paths.ula_suffix_file(), 64).unwrap();
        assert_eq!(String::from_utf8_lossy(&suffix), "1234:5678");
        let addr = format!("{ULA_PREFIX}1234:5678")
            .parse::<Ipv6Addr>()
            .unwrap();
        assert!(net.addr_has(AF_INET6, "wlan0", addr.into(), 64));
        assert_eq!(net.addr_show("wlan0"), None);
        // table via ifindex = 1002
        let st = net.state.lock().unwrap();
        assert!(st.routes.iter().any(|x| x.family == AF_INET6
            && x.table == 1002
            && x.dev.as_deref() == Some("wlan0")
            && x.prefsrc == Some(addr.into())
            && x.metric == ULA_ROUTE_METRIC));
        drop(st);
        assert!(sink
            .text()
            .contains("ULA: added 2001:db8:6875:736b::1234:5678/64 to wlan0 (visible in kernel)"));
        // stale removed on different interface
        net.add_link("rmnet0", 5, true);
        d.ula_apply("rmnet0");
        assert!(!net.addr_has(AF_INET6, "wlan0", addr.into(), 64));
        assert!(net.addr_has(AF_INET6, "rmnet0", addr.into(), 64));
        d.ula_remove();
        assert!(!net.addr_has(AF_INET6, "rmnet0", addr.into(), 64));
        assert!(!util::exists(&d.paths.ula_flag()));
        assert!(sink.text().contains("ULA: removed from rmnet0"));
        // flag off -> skip (LOGD requires debug)
        d.log.set_debug(true);
        d.ula_apply("rmnet0");
        assert!(sink.text().contains("ULA: skipped, decoy not enabled"));
        let _ = std::fs::remove_dir_all(&root);
        let _ = base64(b"x");
    }
}
