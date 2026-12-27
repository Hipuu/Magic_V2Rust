//! Router Advertisements for hotspot clients, ported from
//! `native/jni/service/radvd.c`.
//!
//! While the IPv6 decoy is on (with tethering) and the upstream has no real
//! IPv6 of its own, every hotspot interface gets `<RA_BASE + ifindex>::1/64`
//! and RAs for that /64 with this phone as the router.  Replies find the
//! clients through rule `RA_PREF` -> table `RA_TABLE`.

#![cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]

use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use crate::netlink::{NlRule, AF_INET, AF_INET6, NL_ADDR_NODAD};
use crate::paths::TUN_NAME;
use crate::service::runtime::Daemon;
use crate::service::util;
use crate::service::worker::{StopToken, Worker};

/// /56 base: the low byte of the /64 is the interface index.
pub const RA_BASE: &str = "2001:db8:6875:7400::";
/// Text prefix of every address that is ours.
pub const RA_DECOY: &str = "2001:db8:";
/// Never reached directly: port 53 of clients is captured.
pub const RA_DNS: &str = "2606:4700:4700::1111";
pub const RA_TABLE: u32 = 107;
/// Before the tproxy mark rule (990).
pub const RA_PREF: u32 = 985;
pub const ANDROID_TABLE_BASE: u32 = 1000;
pub const MAX_IF: usize = 8;
pub const INTERVAL_S: i64 = 60;
pub const ROUTER_LIFE_S: u16 = 600;
pub const VALID_S: u32 = 3600;
pub const PREFERRED_S: u32 = 1800;
pub const RA_IF_NAME_MAX: usize = 16;

/// One served hotspot interface (`ra_if`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaIf {
    pub name: String,
    pub idx: u32,
}

/// File-scope state of radvd.c (`g_if` / `g_bypass`).
#[derive(Clone, Debug, Default)]
pub struct RadvdState {
    pub ifaces: Vec<RaIf>,
    pub bypass: Vec<String>,
}

/// Socket operations `send_ra` / `if_setup` / `if_teardown` need.
trait RaSink {
    fn send_ra(&self, ifc: &RaIf, alive: bool);
    fn join_group(&self, ifc: &RaIf);
    fn leave_group(&self, ifc: &RaIf);
}

/// `prefix_of`: base with byte[7] = low byte of `idx`.
pub fn prefix_of(idx: u32) -> Ipv6Addr {
    let mut b = RA_BASE
        .parse::<Ipv6Addr>()
        .expect("RA_BASE is a valid IPv6 literal")
        .octets();
    b[7] = idx as u8;
    Ipv6Addr::from(b)
}

/// Interface address: prefix with last byte 1 (`<pfx>::1`).
pub fn self_addr_of(idx: u32) -> Ipv6Addr {
    let mut b = prefix_of(idx).octets();
    b[15] = 1;
    Ipv6Addr::from(b)
}

/// Builds the Router Advertisement packet (`send_ra` in radvd.c), packed.
pub fn build_ra_packet(idx: u32, alive: bool, mac: Option<[u8; 6]>) -> Vec<u8> {
    let mut p = Vec::with_capacity(if mac.is_some() { 80 } else { 72 });
    // struct nd_router_advert (16 bytes)
    p.push(134); // ND_ROUTER_ADVERT
    p.push(0); // code
    p.extend_from_slice(&0u16.to_be_bytes()); // checksum (kernel fills)
    p.push(64); // cur hop limit
    p.push(0); // flags
    p.extend_from_slice(&(if alive { ROUTER_LIFE_S } else { 0 }).to_be_bytes());
    p.extend_from_slice(&0u32.to_be_bytes()); // reachable
    p.extend_from_slice(&0u32.to_be_bytes()); // retransmit
                                              // Prefix Information option (32 bytes)
    p.push(3); // ND_OPT_PREFIX_INFORMATION
    p.push(4); // length in 8-byte units
    p.push(64); // prefix length
    p.push(0x80 | 0x40); // on-link | autonomous
    p.extend_from_slice(&(if alive { VALID_S } else { 0 }).to_be_bytes());
    p.extend_from_slice(&(if alive { PREFERRED_S } else { 0 }).to_be_bytes());
    p.extend_from_slice(&0u32.to_be_bytes()); // reserved
    p.extend_from_slice(&prefix_of(idx).octets());
    // Recursive DNS Server option (24 bytes)
    p.push(25);
    p.push(3);
    p.extend_from_slice(&0u16.to_be_bytes()); // reserved
    p.extend_from_slice(&(if alive { ROUTER_LIFE_S as u32 } else { 0 }).to_be_bytes());
    let dns = RA_DNS
        .parse::<Ipv6Addr>()
        .expect("RA_DNS is a valid IPv6 literal");
    p.extend_from_slice(&dns.octets());
    // Source Link-Layer Address option (8 bytes) for Ethernet interfaces.
    if let Some(m) = mac {
        p.push(1); // ND_OPT_SOURCE_LINKADDR
        p.push(1); // length in 8-byte units
        p.extend_from_slice(&m);
    }
    p
}

/// Copies at most 8 bypass names, each truncated to IFNAMSIZ-1 bytes
/// (`snprintf(g_bypass, IF_NAMESIZE, "%.*s", IF_NAMESIZE - 1, bypass[i])`).
fn normalize_bypass(bypass: &[String]) -> Vec<String> {
    bypass
        .iter()
        .take(MAX_IF)
        .map(|b| {
            let bytes = b.as_bytes();
            let n = bytes.len().min(RA_IF_NAME_MAX - 1);
            String::from_utf8_lossy(&bytes[..n]).into_owned()
        })
        .collect()
}

impl Daemon {
    /// `radvd_stop`: stop the worker, drop the rule and flush table 107.
    pub fn radvd_stop(&self) {
        self.radvd_stop_worker();
        // Also sweeps what a crashed run left behind.
        self.radvd_rule_set(false);
        self.net.route_flush_table(AF_INET6, RA_TABLE);
    }

    fn radvd_stop_worker(&self) {
        let w = self.workers.lock().unwrap().radvd.take();
        if let Some(mut w) = w {
            w.stop();
        }
    }

    /// `radvd_start`: stop any old worker, store the bypass list and start.
    pub fn radvd_start(self: &Arc<Self>, bypass: &[String]) {
        self.radvd_stop_worker();
        let list = normalize_bypass(bypass);
        self.radvd.lock().unwrap().bypass = list;
        let mut w = Worker::new();
        let me = self.clone();
        if w.start("radvd", move |stop| {
            me.radvd_main(stop);
        }) {
            self.workers.lock().unwrap().radvd = Some(w);
        } else {
            self.log_msg("radvd: thread did not start");
        }
    }

    /// True when `dev` holds a global IPv6 address that is not one of our decoys.
    fn radvd_has_real_v6(&self, dev: &str) -> bool {
        let (n, list) = self.net.addr_list_v6(dev, 512);
        if n <= 0 {
            return false;
        }
        for a in list.split(' ').filter(|s| !s.is_empty()) {
            let b = a.as_bytes();
            if matches!(b.first(), Some(b'2') | Some(b'3'))
                && b.get(4) == Some(&b':')
                && !a.starts_with(RA_DECOY)
            {
                return true;
            }
        }
        false
    }

    /// A hotspot has a private IPv4 address of its own; a Wi-Fi Direct group
    /// owner is always 192.168.49.1.
    fn radvd_serves_ipv4(&self, dev: &str) -> bool {
        let Some(ip) = self.net.addr_first_v4(dev) else {
            return false;
        };
        if dev.starts_with("p2p") {
            return match ip.strip_prefix("192.168.49.1") {
                Some(rest) => rest.is_empty() || rest.starts_with('/'),
                None => false,
            };
        }
        true
    }

    fn radvd_is_candidate(&self, name: &str, idx: u32) -> bool {
        let selectors = self.tether_selectors();
        let matched = selectors
            .iter()
            .any(|s| crate::service::tether::sel_match(s, name));
        if !matched || name == TUN_NAME {
            return false;
        }
        {
            let st = self.radvd.lock().unwrap();
            if st.bypass.iter().any(|b| b == name) {
                return false;
            }
        }
        // A network with a default route is an upstream: RAs there would be
        // rogue ones.
        if self
            .net
            .table_has_default(AF_INET, ANDROID_TABLE_BASE + idx)
            || self
                .net
                .table_has_default(AF_INET6, ANDROID_TABLE_BASE + idx)
        {
            return false;
        }
        self.radvd_serves_ipv4(name) && !self.radvd_has_real_v6(name)
    }

    fn radvd_detect(&self) -> Vec<RaIf> {
        let up = self.get_upstream_interface();
        if let Some(up) = &up {
            if self.radvd_has_real_v6(up) {
                return Vec::new();
            }
        }
        let mut out = Vec::new();
        for (name, idx) in self.net.list_interfaces() {
            if out.len() >= MAX_IF {
                break;
            }
            if up.as_deref() == Some(name.as_str()) || !self.radvd_is_candidate(&name, idx) {
                continue;
            }
            out.push(RaIf { name, idx });
        }
        out
    }

    fn radvd_if_setup(&self, sink: Option<&dyn RaSink>, ifc: &RaIf) {
        let pfx = prefix_of(ifc.idx);
        let self_addr = self_addr_of(ifc.idx);
        if !self.net.addr_has(AF_INET6, &ifc.name, self_addr.into(), 64) {
            let rc = self.net.addr_add(
                AF_INET6,
                &ifc.name,
                self_addr.into(),
                64,
                NL_ADDR_NODAD,
                true,
            );
            if rc < 0 {
                self.log_msg(&format!(
                    "radvd: {}: address failed: {}",
                    ifc.name,
                    util::strerror(-rc)
                ));
            }
        }
        let rc = self
            .net
            .route_add_net(AF_INET6, RA_TABLE, &ifc.name, pfx.into(), 64);
        if rc < 0 {
            self.log_msg(&format!(
                "radvd: {}: route failed: {}",
                ifc.name,
                util::strerror(-rc)
            ));
        }
        if let Some(s) = sink {
            // Router Solicitations.
            s.join_group(ifc);
        }
    }

    fn radvd_if_teardown(&self, sink: Option<&dyn RaSink>, ifc: &RaIf) {
        if self.net.if_nametoindex(&ifc.name) != ifc.idx {
            // Gone: its address and route went with it.
            return;
        }
        if let Some(s) = sink {
            s.send_ra(ifc, false);
            s.leave_group(ifc);
        }
        let self_addr = self_addr_of(ifc.idx);
        self.net.addr_del(AF_INET6, &ifc.name, self_addr.into(), 64);
    }

    fn radvd_rule_set(&self, on: bool) {
        let mut d = NlRule::new(AF_INET6);
        d.pref = RA_PREF;
        self.net.rule_del_all(&d);
        if !on {
            return;
        }
        let Ok(base) = RA_BASE.parse::<Ipv6Addr>() else {
            return;
        };
        let mut r = NlRule::new(AF_INET6);
        r.pref = RA_PREF;
        r.table = RA_TABLE as i32;
        r.dst = Some(IpAddr::V6(base));
        r.dst_len = 56;
        let rc = self.net.rule_add(&r);
        if rc < 0 && rc != -17 {
            self.log_msg(&format!("radvd: ip rule failed: {}", util::strerror(-rc)));
        }
    }

    /// True when the set of served interfaces changed.
    fn radvd_sync_ifaces(&self, sink: &dyn RaSink) -> bool {
        let cur = self.radvd_detect();
        let old = self.radvd.lock().unwrap().ifaces.clone();
        let mut changed = false;
        for ifc in &old {
            let keep = cur.iter().any(|c| c.idx == ifc.idx && c.name == ifc.name);
            if !keep {
                self.radvd_if_teardown(Some(sink), ifc);
                self.log_msg(&format!("radvd: {}: IPv6 decoy withdrawn", ifc.name));
                changed = true;
            }
        }
        for c in &cur {
            let had = old.iter().any(|o| o.idx == c.idx && o.name == c.name);
            if !had {
                self.log_msg(&format!("radvd: {}: advertising the IPv6 decoy", c.name));
                changed = true;
            }
            // Every pass: netd may have flushed the address.
            self.radvd_if_setup(Some(sink), c);
        }
        self.radvd.lock().unwrap().ifaces = cur;
        if changed {
            self.radvd_rule_set(!self.radvd.lock().unwrap().ifaces.is_empty());
        }
        changed
    }

    fn radvd_main(self: Arc<Self>, stop: Arc<StopToken>) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            self.radvd_main_unix(stop);
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (&self, &stop);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn radvd_main_unix(self: Arc<Self>, stop: Arc<StopToken>) {
        const INTERVAL_MS: i64 = 5000;
        const RATE_LIMIT_MS: u64 = 500;
        let sock = match RawRaSocket::open(self.log.clone()) {
            Ok(s) => s,
            Err(e) => {
                self.log_msg(&format!("radvd: raw socket failed: {}", util::strerror(e)));
                return;
            }
        };
        let now_s = || util::mono_ms() / 1000;
        let mut next_ra: i64 = 0;
        'outer: loop {
            if self.radvd_sync_ifaces(&sock) {
                next_ra = 0;
            }
            if now_s() >= next_ra {
                let ifaces = self.radvd.lock().unwrap().ifaces.clone();
                for ifc in &ifaces {
                    sock.send_ra(ifc, true);
                }
                next_ra = now_s() + INTERVAL_S;
            }
            // poll(stop_fd, fd, 5000): the stop token has no fd, so slice the
            // wait and check it between polls.
            let start = std::time::Instant::now();
            let mut solicited = false;
            loop {
                let elapsed = start.elapsed().as_millis() as i64;
                let left = INTERVAL_MS - elapsed;
                if left <= 0 {
                    break;
                }
                if stop.is_stopped() {
                    break 'outer;
                }
                let chunk = left.min(100) as i32;
                if crate::netlink::monitor_poll(sock.fd, chunk) {
                    solicited = true;
                    break;
                }
                if stop.is_stopped() {
                    break 'outer;
                }
            }
            if solicited {
                // A solicitation: answer all interfaces at once.
                sock.drain();
                next_ra = 0;
                if crate::service::worker::worker_wait(&stop, RATE_LIMIT_MS) {
                    break;
                }
            }
        }
        let ifaces = self.radvd.lock().unwrap().ifaces.clone();
        for ifc in &ifaces {
            self.radvd_if_teardown(Some(&sock), ifc);
        }
        self.radvd.lock().unwrap().ifaces.clear();
        self.radvd_rule_set(false);
        self.net.route_flush_table(AF_INET6, RA_TABLE);
        // sock closes its fd on drop.
    }
}

// ============================================================ RawRaSocket

#[cfg(any(target_os = "linux", target_os = "android"))]
struct RawRaSocket {
    fd: i32,
    log: Arc<crate::service::log::ServiceLogger>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl RawRaSocket {
    fn open(log: Arc<crate::service::log::ServiceLogger>) -> Result<Self, i32> {
        // SAFETY: socket(2) with scalar arguments.
        let fd = unsafe {
            libc::socket(
                libc::AF_INET6,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::IPPROTO_ICMPV6,
            )
        };
        if fd < 0 {
            return Err(last_errno());
        }
        let sk = Self { fd, log };
        let hops: libc::c_int = 255; // receivers drop RAs with any other hop limit
        let off: libc::c_int = 0;
        // SAFETY: valid fd and scalar option values.
        unsafe {
            libc::setsockopt(
                sk.fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_MULTICAST_HOPS,
                (&hops as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                sk.fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_MULTICAST_LOOP,
                (&off as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        // SAFETY: icmp6_filter is POD and initialized by the libc helpers.
        let mut f: libc::icmp6_filter = unsafe { std::mem::zeroed() };
        libc::ICMP6_FILTER_SETBLOCKALL(&mut f);
        libc::ICMP6_FILTER_SETPASS(133, &mut f); // ND_ROUTER_SOLICIT
                                                 // SAFETY: valid fd and sized icmp6_filter.
        unsafe {
            libc::setsockopt(
                sk.fd,
                libc::IPPROTO_ICMPV6,
                libc::ICMP6_FILTER,
                (&f as *const libc::icmp6_filter).cast(),
                std::mem::size_of::<libc::icmp6_filter>() as libc::socklen_t,
            );
        }
        Ok(sk)
    }

    fn hwaddr(&self, name: &str) -> Option<[u8; 6]> {
        #[repr(C)]
        struct IfReq {
            name: [u8; 16],
            data: [u8; 24],
        }
        let mut ifr = IfReq {
            name: [0; 16],
            data: [0; 24],
        };
        let b = name.as_bytes();
        let n = b.len().min(15);
        ifr.name[..n].copy_from_slice(&b[..n]);
        // SAFETY: ifr is a valid ifreq for SIOCGIFHWADDR.
        let rc = unsafe { libc::ioctl(self.fd, 0x8927 as _, &mut ifr) };
        if rc != 0 {
            return None;
        }
        let family = u16::from_ne_bytes([ifr.data[0], ifr.data[1]]);
        if family != 1 {
            // ARPHRD_ETHER
            return None;
        }
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&ifr.data[2..8]);
        Some(mac)
    }

    fn drain(&self) {
        let mut buf = [0u8; 512];
        loop {
            // SAFETY: fd open and buf valid writable memory.
            let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n <= 0 {
                break;
            }
        }
    }

    fn group_op(&self, ifc: &RaIf, opt: i32) {
        #[cfg(target_os = "android")]
        let iface = ifc.idx as libc::c_int;
        #[cfg(not(target_os = "android"))]
        let iface = ifc.idx as libc::c_uint;
        let m = libc::ipv6_mreq {
            ipv6mr_multiaddr: libc::in6_addr {
                s6_addr: [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02],
            },
            ipv6mr_interface: iface,
        };
        // SAFETY: valid fd and sized ipv6_mreq.
        unsafe {
            libc::setsockopt(
                self.fd,
                libc::IPPROTO_IPV6,
                opt,
                (&m as *const libc::ipv6_mreq).cast(),
                std::mem::size_of::<libc::ipv6_mreq>() as libc::socklen_t,
            );
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl RaSink for RawRaSocket {
    fn send_ra(&self, ifc: &RaIf, alive: bool) {
        let mac = self.hwaddr(&ifc.name);
        let pkt = build_ra_packet(ifc.idx, alive, mac);
        let idx = ifc.idx as libc::c_int;
        // SAFETY: valid fd and scalar interface index.
        let rc = unsafe {
            libc::setsockopt(
                self.fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_MULTICAST_IF,
                (&idx as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            self.log.log_debug(&format!(
                "radvd: {}: {}",
                ifc.name,
                util::strerror(last_errno())
            ));
            return;
        }
        let dst = libc::sockaddr_in6 {
            sin6_family: libc::AF_INET6 as libc::sa_family_t,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr {
                s6_addr: [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01],
            },
            sin6_scope_id: ifc.idx,
        };
        // SAFETY: fd open, pkt and dst valid for the duration of the call.
        let n = unsafe {
            libc::sendto(
                self.fd,
                pkt.as_ptr().cast(),
                pkt.len(),
                0,
                (&dst as *const libc::sockaddr_in6).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        };
        if n < 0 {
            self.log.log_debug(&format!(
                "radvd: {}: {}",
                ifc.name,
                util::strerror(last_errno())
            ));
        }
    }

    fn join_group(&self, ifc: &RaIf) {
        self.group_op(ifc, 20); // IPV6_JOIN_GROUP
    }

    fn leave_group(&self, ifc: &RaIf) {
        self.group_op(ifc, 21); // IPV6_LEAVE_GROUP
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Drop for RawRaSocket {
    fn drop(&mut self) {
        // SAFETY: fd is owned by this struct and closed once.
        unsafe { libc::close(self.fd) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{FakeNetlink, NetlinkBackend};
    use crate::service::iface::tests::{base64, test_daemon_with};
    use crate::service::runtime::FakeHost;
    use crate::xtables::FakeKernel;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeSink {
        sent: Mutex<Vec<(String, bool)>>,
        joined: Mutex<Vec<String>>,
        left: Mutex<Vec<String>>,
    }

    impl RaSink for FakeSink {
        fn send_ra(&self, ifc: &RaIf, alive: bool) {
            self.sent.lock().unwrap().push((ifc.name.clone(), alive));
        }
        fn join_group(&self, ifc: &RaIf) {
            self.joined.lock().unwrap().push(ifc.name.clone());
        }
        fn leave_group(&self, ifc: &RaIf) {
            self.left.lock().unwrap().push(ifc.name.clone());
        }
    }

    fn write_settings(d: &Daemon, json: &str) {
        util::write_file(&d.paths.settings_file(), base64(json.as_bytes()).as_bytes()).unwrap();
    }

    fn test_daemon(
        tag: &str,
        net: Arc<FakeNetlink>,
    ) -> (
        std::path::PathBuf,
        Arc<Daemon>,
        Arc<crate::service::log::CaptureSink>,
    ) {
        let root = std::env::temp_dir().join(format!("mv2r_radvd_{tag}_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let _ = std::fs::remove_dir_all(&root);
        let kernel = Arc::new(FakeKernel::new());
        let host = Arc::new(FakeHost::new());
        let (d, sink) = test_daemon_with(&r, net, kernel, host);
        (root, d, sink)
    }

    #[test]
    fn prefix_and_ra_packet_layout() {
        assert_eq!(prefix_of(2).to_string(), "2001:db8:6875:7402::");
        assert_eq!(self_addr_of(2).to_string(), "2001:db8:6875:7402::1");
        // low byte only
        assert_eq!(prefix_of(0x0102), prefix_of(2));
        assert_eq!(self_addr_of(0x0102), self_addr_of(2));

        let p = build_ra_packet(2, true, None);
        assert_eq!(p.len(), 72);
        assert_eq!(p[0], 134);
        assert_eq!(p[4], 64);
        assert_eq!(u16::from_be_bytes([p[6], p[7]]), 600);
        assert_eq!(&p[16..20], &[3, 4, 64, 0xc0]);
        assert_eq!(u32::from_be_bytes([p[20], p[21], p[22], p[23]]), 3600);
        assert_eq!(u32::from_be_bytes([p[24], p[25], p[26], p[27]]), 1800);
        assert_eq!(&p[32..48], &prefix_of(2).octets());
        assert_eq!(&p[48..50], &[25, 3]);
        assert_eq!(u32::from_be_bytes([p[52], p[53], p[54], p[55]]), 600);
        assert_eq!(&p[56..72], &RA_DNS.parse::<Ipv6Addr>().unwrap().octets());

        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let w = build_ra_packet(10, false, Some(mac));
        assert_eq!(w.len(), 80);
        assert_eq!(u16::from_be_bytes([w[6], w[7]]), 0);
        assert_eq!(u32::from_be_bytes([w[20], w[21], w[22], w[23]]), 0);
        assert_eq!(u32::from_be_bytes([w[24], w[25], w[26], w[27]]), 0);
        assert_eq!(u32::from_be_bytes([w[52], w[53], w[54], w[55]]), 0);
        assert_eq!(&w[72..74], &[1, 1]);
        assert_eq!(&w[74..80], &mac);
    }

    #[test]
    fn bypass_list_is_capped_and_truncated() {
        let mut inb: Vec<String> = (0..10).map(|i| format!("if{i}")).collect();
        inb[1] = "abcdefghijklmnopqrstuvwxyz".into();
        let out = normalize_bypass(&inb);
        assert_eq!(out.len(), 8);
        assert_eq!(out[1], "abcdefghijklmno");
        assert_eq!(out[7], "if7");
    }

    #[test]
    fn detect_filters_candidates_and_caps_at_eight() {
        let net = Arc::new(FakeNetlink::new());
        net.add_link("lo", 1, true);
        net.add_link(TUN_NAME, 9, false);
        net.add_link("ap0", 10, true);
        net.add_link("p2p-wlan0-0", 11, true);
        net.add_link("p2p-wlan0-1", 12, true);
        net.add_link("wlan1", 13, true);
        net.add_link("rndis0", 14, true);
        net.add_link("swlan0", 15, true);
        net.add_link("eth0", 16, true);
        net.add_link("ap1", 17, true);
        net.add_link("ap2", 18, true);
        net.add_link("ap3", 19, true);
        net.add_link("ap4", 20, true);
        net.add_link("softap0", 21, true);
        net.add_link("softap1", 22, true);
        net.add_link("softap2", 23, true);
        net.add_link("softap3", 24, true);
        net.add_link("softap4", 25, true);
        let v4 = |s: &str| s.parse::<IpAddr>().unwrap();
        let v6 = |s: &str| s.parse::<IpAddr>().unwrap();
        let add4 = |dev: &str, ip: &str| {
            assert_eq!(net.addr_add(AF_INET, dev, v4(ip), 24, 0, false), 0);
        };
        add4("ap0", "192.168.43.1");
        add4("p2p-wlan0-0", "192.168.49.1");
        add4("p2p-wlan0-1", "192.168.50.1");
        add4("wlan1", "192.168.4.1");
        add4("rndis0", "192.168.42.129");
        add4("eth0", "10.0.0.2");
        add4("ap1", "192.168.10.1");
        add4("ap2", "192.168.11.1");
        add4("ap3", "192.168.12.1");
        add4("ap4", "192.168.13.1");
        for i in 0..5 {
            add4(&format!("softap{i}"), &format!("192.168.2{}.1", i));
        }
        assert_eq!(
            net.addr_add(AF_INET6, "wlan1", v6("2409:8a00::1"), 64, 0, false),
            0
        );
        assert_eq!(
            net.addr_add(AF_INET6, "ap3", v6("2001:ee0:1::5"), 64, 0, false),
            0
        );
        // A decoy-shaped address is not "real" IPv6.
        assert_eq!(
            net.addr_add(AF_INET6, "ap4", v6("2001:db8:6875:7414::1"), 64, 0, false),
            0
        );
        // ap1 is an upstream: its netd table has a default route.
        net.route_add_default(AF_INET, ANDROID_TABLE_BASE + 17, "ap1", None, 0);

        let (root, d, _sink) = test_daemon("detect", net.clone());
        d.radvd.lock().unwrap().bypass = vec!["ap2".into()];
        let got: Vec<String> = d.radvd_detect().into_iter().map(|i| i.name).collect();
        assert_eq!(
            got,
            vec![
                "ap0",
                "p2p-wlan0-0",
                "rndis0",
                "ap4",
                "softap0",
                "softap1",
                "softap2",
                "softap3"
            ]
        );

        // Default table IPv6 also excludes an interface.
        net.route_add_default(AF_INET6, ANDROID_TABLE_BASE + 21, "softap0", None, 0);
        let got: Vec<String> = d.radvd_detect().into_iter().map(|i| i.name).collect();
        assert!(!got.contains(&"softap0".to_string()));
        assert!(got.contains(&"softap4".to_string()));

        // Upstream with real IPv6: no interfaces at all.
        net.add_link("rmnet0", 30, true);
        add4("rmnet0", "10.0.0.5");
        assert_eq!(
            net.addr_add(AF_INET6, "rmnet0", v6("2001:ee0:294::5"), 64, 0, false),
            0
        );
        net.route_add_default(AF_INET, ANDROID_TABLE_BASE + 30, "rmnet0", None, 0);
        d.state.lock().unwrap().real_iface = "rmnet0".into();
        d.state.lock().unwrap().real_iface_at = 100_000;
        write_settings(&d, r#"{"upstreamIface":"auto"}"#);
        assert_eq!(d.get_upstream_interface().as_deref(), Some("rmnet0"));
        assert!(d.radvd_detect().is_empty());

        // Upstream without real IPv6: the decoy interfaces come back.
        net.addr_del(AF_INET6, "rmnet0", v6("2001:ee0:294::5"), 64);
        assert!(!d.radvd_detect().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_advertises_registers_withdraws_and_stop_flushes() {
        let net = Arc::new(FakeNetlink::new());
        net.add_link("lo", 1, true);
        net.add_link("ap0", 10, true);
        let ip4: IpAddr = "192.168.43.1".parse().unwrap();
        assert_eq!(net.addr_add(AF_INET, "ap0", ip4, 24, 0, false), 0);
        let (root, d, sink) = test_daemon("sync", net.clone());
        let fake = FakeSink::default();

        assert!(d.radvd_sync_ifaces(&fake));
        let logs = sink.text();
        assert!(logs.contains("radvd: ap0: advertising the IPv6 decoy"));
        let self_addr: IpAddr = "2001:db8:6875:740a::1".parse().unwrap();
        let pfx: IpAddr = "2001:db8:6875:740a::".parse().unwrap();
        assert!(net.addr_has(AF_INET6, "ap0", self_addr, 64));
        net.with_state(|s| {
            assert!(s.routes.iter().any(|r| r.family == AF_INET6
                && r.table == RA_TABLE
                && r.dev.as_deref() == Some("ap0")
                && r.dst == Some(pfx)
                && r.plen == 64));
        });
        let snap = net.snapshot();
        assert!(snap.iter().any(|r| r.family == AF_INET6
            && r.pref == RA_PREF
            && r.table == RA_TABLE as i32
            && r.dst == Some("2001:db8:6875:7400::".parse().unwrap())
            && r.dst_len == 56));
        assert_eq!(*fake.joined.lock().unwrap(), vec!["ap0".to_string()]);

        // Second pass without changes: no log spam, setup runs again.
        assert!(!d.radvd_sync_ifaces(&fake));
        assert_eq!(sink.text().matches("advertising the IPv6 decoy").count(), 1);
        assert_eq!(fake.joined.lock().unwrap().len(), 2);

        // Interface stops serving IPv4 -> withdrawal, leave, address deleted.
        net.with_state(|s| {
            s.addrs.retain(|a| a.dev != "ap0" || a.family != AF_INET);
        });
        assert!(d.radvd_sync_ifaces(&fake));
        assert!(sink.text().contains("radvd: ap0: IPv6 decoy withdrawn"));
        assert!(!net.addr_has(AF_INET6, "ap0", self_addr, 64));
        assert_eq!(*fake.sent.lock().unwrap(), vec![("ap0".to_string(), false)]);
        assert_eq!(*fake.left.lock().unwrap(), vec!["ap0".to_string()]);
        let snap = net.snapshot();
        assert!(!snap
            .iter()
            .any(|r| r.family == AF_INET6 && r.pref == RA_PREF));
        // Route stays until radvd_stop / worker exit flushes table 107.
        assert!(net
            .state
            .lock()
            .unwrap()
            .routes
            .iter()
            .any(|r| r.table == RA_TABLE));

        // radvd_stop also sweeps stale rules and routes.
        net.rule_add(&{
            let mut r = NlRule::new(AF_INET6);
            r.pref = RA_PREF;
            r.table = RA_TABLE as i32;
            r
        });
        d.radvd_stop();
        assert!(!net
            .snapshot()
            .iter()
            .any(|r| r.family == AF_INET6 && r.pref == RA_PREF));
        assert!(!net
            .state
            .lock()
            .unwrap()
            .routes
            .iter()
            .any(|r| r.table == RA_TABLE));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn vanished_interface_tears_down_without_socket_io() {
        let net = Arc::new(FakeNetlink::new());
        net.add_link("ap0", 10, true);
        assert_eq!(
            net.addr_add(
                AF_INET,
                "ap0",
                "192.168.43.1".parse().unwrap(),
                24,
                0,
                false
            ),
            0
        );
        let (root, d, _sink) = test_daemon("gone", net.clone());
        let fake = FakeSink::default();
        assert!(d.radvd_sync_ifaces(&fake));
        net.with_state(|s| {
            s.links.retain(|l| l.name != "ap0");
        });
        assert!(d.radvd_sync_ifaces(&fake));
        // if_nametoindex != idx: no withdrawal RA, no leave, no addr_del.
        assert!(fake.sent.lock().unwrap().is_empty());
        assert!(fake.left.lock().unwrap().is_empty());
        assert!(net.addr_has(
            AF_INET6,
            "ap0",
            "2001:db8:6875:740a::1".parse().unwrap(),
            64
        ));
        let _ = std::fs::remove_dir_all(&root);
    }
}
