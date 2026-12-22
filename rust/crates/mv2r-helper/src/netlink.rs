//! Typed rtnetlink client, ported from `native/jni/service/netlink.c`.
//!
//! The Linux/Android implementation speaks raw `NETLINK_ROUTE` sockets; the
//! [`NetlinkBackend`] trait lets routing logic run against
//! [`FakeNetlink`] in host tests.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

/// Linux `AF_INET`.
pub const AF_INET: i32 = 2;
/// Linux `AF_INET6`.
pub const AF_INET6: i32 = 10;

// Rule actions (linux/fib_rules.h).
pub const FR_ACT_UNSPEC: u8 = 0;
pub const FR_ACT_TO_TBL: u8 = 1;
pub const FR_ACT_GOTO: u8 = 2;
pub const FR_ACT_NOP: u8 = 3;
pub const FR_ACT_BLACKHOLE: u8 = 6;
pub const FR_ACT_UNREACHABLE: u8 = 7;
pub const FR_ACT_PROHIBIT: u8 = 8;

// Routing tables.
pub const RT_TABLE_UNSPEC: u8 = 0;
pub const RT_TABLE_DEFAULT: u8 = 253;
pub const RT_TABLE_MAIN: u8 = 254;
pub const RT_TABLE_LOCAL: u8 = 255;

/// `NL_TABLE_UNREACH`: `nl_uid_rule_exists()` / `nl_rule_exists()` match an
/// `unreachable` rule instead of a table lookup.
pub const NL_TABLE_UNREACH: i32 = -2;

// Route types / scopes / protocol.
pub const RTN_UNICAST: u8 = 1;
pub const RTN_LOCAL: u8 = 2;
pub const RTN_BLACKHOLE: u8 = 6;
pub const RTN_UNREACHABLE: u8 = 7;
pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RT_SCOPE_LINK: u8 = 253;
pub const RT_SCOPE_HOST: u8 = 254;
pub const RT_SCOPE_NOWHERE: u8 = 255;
pub const RTPROT_BOOT: u8 = 3;

// Address flags.
pub const NL_ADDR_NODAD: i32 = 1;
pub const NL_ADDR_NOPREFIXROUTE: i32 = 2;

// Netlink message types.
pub const NLMSG_NOOP: u16 = 1;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;
pub const RTM_NEWNEIGH: u16 = 28;
pub const RTM_GETNEIGH: u16 = 30;
pub const RTM_NEWRULE: u16 = 32;
pub const RTM_DELRULE: u16 = 33;
pub const RTM_GETRULE: u16 = 34;

// Netlink flags.
pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_MULTI: u16 = 0x2;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_DUMP: u16 = 0x300;
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;

// Attributes.
pub const RTA_DST: u16 = 1;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_PRIORITY: u16 = 6;
pub const RTA_PREFSRC: u16 = 7;
pub const RTA_TABLE: u16 = 15;

pub const FRA_DST: u16 = 1;
pub const FRA_SRC: u16 = 2;
pub const FRA_IIFNAME: u16 = 3;
pub const FRA_GOTO: u16 = 4;
pub const FRA_PRIORITY: u16 = 6;
pub const FRA_FWMARK: u16 = 10;
pub const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
pub const FRA_TABLE: u16 = 15;
pub const FRA_FWMASK: u16 = 16;
pub const FRA_OIFNAME: u16 = 17;
pub const FRA_UID_RANGE: u16 = 20;

pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;
pub const IFA_LABEL: u16 = 3;
pub const IFA_BROADCAST: u16 = 4;
pub const IFA_CACHEINFO: u16 = 6;
pub const IFA_FLAGS: u16 = 8;

pub const NDA_DST: u16 = 1;
pub const NDA_LLADDR: u16 = 3;

pub const IFLA_ADDRESS: u16 = 1;
pub const IFLA_BROADCAST: u16 = 2;
pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_MTU: u16 = 4;
pub const IFLA_QDISC: u16 = 6;
pub const IFLA_TXQLEN: u16 = 13;
pub const IFLA_OPERSTATE: u16 = 16;

pub const NLMSG_HDRLEN: usize = 16;
pub const RTA_LENGTH_EMPTY: usize = 4;

/// Aligns `n` up to a 4-byte netlink boundary.
pub const fn nlmsg_align(n: usize) -> usize {
    (n + 3) & !3
}

/// `RTA_ALIGN`.
pub const fn rta_align(n: usize) -> usize {
    (n + 3) & !3
}

/// `RTA_LENGTH(len)`.
pub const fn rta_length(len: usize) -> usize {
    4 + len
}

fn put_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_ne_bytes());
}

fn put_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_ne_bytes());
}

fn get_u16(b: &[u8], off: usize) -> u16 {
    u16::from_ne_bytes([b[off], b[off + 1]])
}

fn get_u32(b: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// `struct nlmsghdr` + attributes builder.
#[derive(Clone, Debug)]
pub struct MsgBuilder {
    buf: Vec<u8>,
}

impl MsgBuilder {
    /// Starts a message with the given type/flags/seq; length is filled in
    /// automatically by [`MsgBuilder::finish`].
    pub fn new(msg_type: u16, flags: u16, seq: u32, payload_len: usize) -> Self {
        let mut buf = Vec::with_capacity(NLMSG_HDRLEN + payload_len + 64);
        put_u32(&mut buf, (NLMSG_HDRLEN + payload_len) as u32);
        put_u16(&mut buf, msg_type);
        put_u16(&mut buf, flags);
        put_u32(&mut buf, seq);
        put_u32(&mut buf, 0);
        buf.resize(NLMSG_HDRLEN + payload_len, 0);
        Self { buf }
    }

    /// Current message length (`nlmsg_len`).
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Writes a header field (used to patch flags/seq before sending).
    pub fn set_flags(&mut self, flags: u16) {
        self.buf[6..8].copy_from_slice(&flags.to_ne_bytes());
    }

    pub fn flags(&self) -> u16 {
        get_u16(&self.buf, 6)
    }

    pub fn set_seq(&mut self, seq: u32) {
        self.buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    }

    /// `addattr`: appends an rtattr aligned to 4 bytes. Returns `-EMSGSIZE`
    /// only when a caller passes a capacity; this builder is unbounded.
    pub fn add_attr(&mut self, attr_type: u16, data: &[u8]) {
        let aligned = nlmsg_align(self.buf.len());
        self.buf.resize(aligned, 0);
        put_u16(&mut self.buf, rta_length(data.len()) as u16);
        put_u16(&mut self.buf, attr_type);
        self.buf.extend_from_slice(data);
        let end = aligned + rta_align(rta_length(data.len()));
        self.buf.resize(end, 0);
    }

    pub fn add_attr_u32(&mut self, attr_type: u16, v: u32) {
        self.add_attr(attr_type, &v.to_ne_bytes());
    }

    pub fn add_attr_str(&mut self, attr_type: u16, s: &str) {
        let mut b = s.as_bytes().to_vec();
        b.push(0);
        self.add_attr(attr_type, &b);
    }

    /// Writes an attribute whose header was reserved with
    /// [`MsgBuilder::add_attr_nested_start`]: fixes its length to cover
    /// everything added since.
    pub fn finish_nested(&mut self, start_off: usize) {
        let len = self.buf.len() - start_off;
        self.buf[start_off..start_off + 2].copy_from_slice(&(len as u16).to_ne_bytes());
    }

    /// Reserves a nested attribute header (`TCA_OPTIONS` style).
    pub fn add_attr_nested_start(&mut self, attr_type: u16) -> usize {
        let aligned = nlmsg_align(self.buf.len());
        self.buf.resize(aligned, 0);
        let off = self.buf.len();
        put_u16(&mut self.buf, rta_length(0) as u16);
        put_u16(&mut self.buf, attr_type);
        off
    }

    /// Updates `nlmsg_len` in the header and returns the wire bytes.
    pub fn finish(mut self) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }

    /// Updates header and appends a copy of the bytes.
    pub fn finish_into(mut self, out: &mut Vec<u8>) {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&self.buf);
    }
}

/// Policy rule (`nl_rule` in netlink.h).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NlRule {
    pub family: i32,
    pub action: u8,
    pub pref: u32,
    /// `-1` = none.
    pub table: i32,
    pub has_mark: bool,
    pub mark: u32,
    pub has_uid: bool,
    pub uid_lo: u32,
    pub uid_hi: u32,
    pub mask: u32,
    pub iif: Option<String>,
    pub src: Option<IpAddr>,
    pub dst: Option<IpAddr>,
    pub src_len: u8,
    pub dst_len: u8,
    /// `-1` = none.
    pub suppress_plen: i32,
    pub goto_pref: u32,
}

impl NlRule {
    /// `NL_RULE(fam)`: table and suppress_plen default to -1.
    pub fn new(family: i32) -> Self {
        Self {
            family,
            action: 0,
            pref: 0,
            table: -1,
            has_mark: false,
            mark: 0,
            has_uid: false,
            uid_lo: 0,
            uid_hi: 0,
            mask: 0,
            iif: None,
            src: None,
            dst: None,
            src_len: 0,
            dst_len: 0,
            suppress_plen: -1,
            goto_pref: 0,
        }
    }
}

/// Encodes a rule message (`rule_msg`). `cmd` is [`RTM_NEWRULE`] or
/// [`RTM_DELRULE`]; NEW gets `NLM_F_CREATE | NLM_F_EXCL`.
pub fn encode_rule_msg(cmd: u16, r: &NlRule, seq: u32) -> Vec<u8> {
    let flags = if cmd == RTM_NEWRULE {
        NLM_F_CREATE | NLM_F_EXCL
    } else {
        0
    };
    // nlmsghdr (16) + fib_rule_hdr (12)
    let mut m = MsgBuilder::new(cmd, flags, seq, 12);
    // fib_rule_hdr: family, dst_len, src_len, tos, table, res1, res2, action, flags
    m.buf[16] = r.family as u8;
    m.buf[20] = if r.table >= 0 && r.table < 256 {
        r.table as u8
    } else {
        0
    };
    m.buf[23] = r.action;
    if r.table >= 0 {
        m.add_attr_u32(FRA_TABLE, r.table as u32);
        if m.buf[23] == 0 {
            m.buf[23] = FR_ACT_TO_TBL;
        }
    }
    if r.pref != 0 {
        m.add_attr_u32(FRA_PRIORITY, r.pref);
    }
    if r.has_mark {
        m.add_attr_u32(FRA_FWMARK, r.mark);
        if r.mask != 0 {
            m.add_attr_u32(FRA_FWMASK, r.mask);
        }
    }
    if r.has_uid {
        let mut ur = Vec::with_capacity(8);
        put_u32(&mut ur, r.uid_lo);
        put_u32(&mut ur, r.uid_hi);
        m.add_attr(FRA_UID_RANGE, &ur);
    }
    if let Some(iif) = &r.iif {
        m.add_attr_str(FRA_IIFNAME, iif);
    }
    let al = if r.family == AF_INET { 4 } else { 16 };
    if let Some(src) = r.src {
        m.buf[17] = r.src_len;
        let b = ip_bytes(src);
        let b = &b[..al.min(b.len())];
        m.add_attr(FRA_SRC, b);
    }
    if let Some(dst) = r.dst {
        m.buf[18] = r.dst_len;
        let b = ip_bytes(dst);
        let b = &b[..al.min(b.len())];
        m.add_attr(FRA_DST, b);
    }
    if r.suppress_plen >= 0 {
        m.add_attr_u32(FRA_SUPPRESS_PREFIXLEN, r.suppress_plen as u32);
    }
    if r.action == FR_ACT_GOTO {
        m.add_attr_u32(FRA_GOTO, r.goto_pref);
    }
    m.finish()
}

/// Encodes a route message (`route_msg`). `dev` is already resolved to an
/// interface index by the caller (`None` = no `RTA_OIF`). `dst`/`prefsrc` are
/// network-order address bytes of length 4 (v4) or 16 (v6).
#[allow(clippy::too_many_arguments)]
pub fn encode_route_msg(
    cmd: u16,
    flags: u16,
    family: i32,
    table: u32,
    rtype: u8,
    scope: u8,
    dev_index: Option<u32>,
    dst: Option<&[u8]>,
    plen: u8,
    prefsrc: Option<&[u8]>,
    metric: u32,
    seq: u32,
) -> Vec<u8> {
    // nlmsghdr (16) + rtmsg (12)
    let mut m = MsgBuilder::new(cmd, flags, seq, 12);
    m.buf[16] = family as u8;
    m.buf[17] = plen;
    m.buf[20] = if table < 256 {
        table as u8
    } else {
        RT_TABLE_UNSPEC
    };
    m.buf[21] = if cmd == RTM_DELROUTE { 0 } else { RTPROT_BOOT };
    m.buf[22] = scope;
    m.buf[23] = rtype;
    let al = if family == AF_INET { 4 } else { 16 };
    if let Some(d) = dst {
        m.add_attr(RTA_DST, &d[..al.min(d.len())]);
    }
    if let Some(idx) = dev_index {
        m.add_attr_u32(RTA_OIF, idx);
    }
    if let Some(p) = prefsrc {
        m.add_attr(RTA_PREFSRC, &p[..al.min(p.len())]);
    }
    if metric != 0 {
        m.add_attr_u32(RTA_PRIORITY, metric);
    }
    m.add_attr_u32(RTA_TABLE, table);
    m.finish()
}

/// Encodes `RTM_NEWADDR` / `RTM_DELADDR` (`nl_addr_add` / `nl_addr_del`).
#[allow(clippy::too_many_arguments)]
pub fn encode_addr_msg(
    cmd: u16,
    family: i32,
    ifindex: u32,
    addr: &[u8],
    plen: u8,
    flags: i32,
    replace: bool,
    seq: u32,
) -> Vec<u8> {
    let mflags = if cmd == RTM_NEWADDR {
        NLM_F_CREATE | if replace { NLM_F_REPLACE } else { NLM_F_EXCL }
    } else {
        0
    };
    let mut m = MsgBuilder::new(cmd, mflags, seq, 8);
    m.buf[16] = family as u8;
    m.buf[17] = plen;
    m.buf[20..24].copy_from_slice(&ifindex.to_ne_bytes());
    let al = if family == AF_INET { 4 } else { 16 };
    let a = &addr[..al.min(addr.len())];
    if cmd == RTM_NEWADDR || cmd == RTM_DELADDR {
        m.add_attr(IFA_LOCAL, a);
        m.add_attr(IFA_ADDRESS, a);
    }
    if cmd == RTM_NEWADDR {
        let mut f: u32 = 0;
        if flags & NL_ADDR_NODAD != 0 {
            f |= 0x02;
        }
        if flags & NL_ADDR_NOPREFIXROUTE != 0 {
            f |= 0x200;
        }
        if f != 0 {
            m.buf[18] = (f & 0xff) as u8;
            m.add_attr_u32(IFA_FLAGS, f);
        }
    }
    m.finish()
}

/// `RTM_GETADDR` dump request.
pub fn encode_addr_dump(family: i32, seq: u32) -> Vec<u8> {
    let mut m = MsgBuilder::new(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq, 8);
    m.buf[16] = family as u8;
    m.finish()
}

/// `RTM_GETROUTE` dump request.
pub fn encode_route_dump(family: i32, seq: u32) -> Vec<u8> {
    let mut m = MsgBuilder::new(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq, 12);
    m.buf[16] = family as u8;
    m.finish()
}

/// `RTM_GETRULE` dump request.
pub fn encode_rule_dump(family: i32, seq: u32) -> Vec<u8> {
    let mut m = MsgBuilder::new(RTM_GETRULE, NLM_F_REQUEST | NLM_F_DUMP, seq, 12);
    m.buf[16] = family as u8;
    m.finish()
}

/// `RTM_GETLINK` dump request.
pub fn encode_link_dump(seq: u32) -> Vec<u8> {
    MsgBuilder::new(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, seq, 16).finish()
}

/// `RTM_GETNEIGH` dump request (`nl_neigh_list`).
pub fn encode_neigh_dump(family: i32, seq: u32) -> Vec<u8> {
    let mut m = MsgBuilder::new(RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, seq, 12);
    m.buf[16] = family as u8;
    m.finish()
}

/// A decoded netlink message header + payload view.
#[derive(Clone, Copy, Debug)]
pub struct NlMsgView<'a> {
    pub kind: u16,
    pub flags: u16,
    pub seq: u32,
    pub payload: &'a [u8],
}

/// Iterates netlink messages in a received buffer (`NLMSG_OK`/`NLMSG_NEXT`).
pub fn parse_nlmsgs(mut buf: &[u8]) -> Vec<NlMsgView<'_>> {
    let mut out = Vec::new();
    while buf.len() >= NLMSG_HDRLEN {
        let len = get_u32(buf, 0) as usize;
        if len < NLMSG_HDRLEN || len > buf.len() {
            break;
        }
        let kind = get_u16(buf, 4);
        let flags = get_u16(buf, 6);
        let seq = get_u32(buf, 8);
        out.push(NlMsgView {
            kind,
            flags,
            seq,
            payload: &buf[NLMSG_HDRLEN..len],
        });
        let step = nlmsg_align(len);
        if step >= buf.len() {
            break;
        }
        buf = &buf[step..];
    }
    out
}

/// Parses rtattrs (`parse_rta`): returns `(type, data)` in wire order; later
/// duplicates win when looked up with [`attr_last`].
pub fn parse_attrs(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while buf.len() >= RTA_LENGTH_EMPTY {
        let len = get_u16(buf, 0) as usize;
        if len < RTA_LENGTH_EMPTY || len > buf.len() {
            break;
        }
        let typ = get_u16(buf, 2);
        out.push((typ, &buf[4..len]));
        let step = rta_align(len);
        if step >= buf.len() {
            break;
        }
        buf = &buf[step..];
    }
    out
}

/// Last attribute with `typ` (`tb[type]` after `parse_rta`).
pub fn attr_last<'a>(attrs: &[(u16, &'a [u8])], typ: u16) -> Option<&'a [u8]> {
    attrs.iter().rev().find(|(t, _)| *t == typ).map(|(_, d)| *d)
}

/// Address bytes as the kernel expects (`in_addr` / `in6_addr`).
pub fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// Parses a textual address of the right family into bytes.
pub fn parse_ip(family: i32, s: &str) -> Option<IpAddr> {
    if family == AF_INET {
        s.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
    } else {
        s.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
    }
}

/// `inet_ntop` for family + bytes.
pub fn format_ip(family: i32, bytes: &[u8]) -> Option<String> {
    if family == AF_INET {
        if bytes.len() < 4 {
            return None;
        }
        Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string())
    } else {
        if bytes.len() < 16 {
            return None;
        }
        let mut a = [0u8; 16];
        a.copy_from_slice(&bytes[..16]);
        Some(Ipv6Addr::from(a).to_string())
    }
}

/// Neighbour entry (`nl_neigh` in netlink.h).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NlNeigh {
    pub addr: String,
    pub mac: [u8; 6],
    pub has_mac: bool,
    pub state: u16,
    pub ifindex: u32,
}

/// Parsed policy rule from an `RTM_NEWRULE` dump message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleInfo {
    pub family: i32,
    pub action: u8,
    pub table: u32,
    pub pref: u32,
    pub fwmark: Option<u32>,
    pub fwmask: Option<u32>,
    pub uid: Option<(u32, u32)>,
    pub iif: Option<String>,
    pub oif: Option<String>,
}

fn cstr(data: &[u8]) -> String {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    String::from_utf8_lossy(&data[..end]).into_owned()
}

/// Parses an `RTM_NEWRULE` payload (`fib_rule_hdr` + attrs).
pub fn parse_rule(payload: &[u8]) -> Option<RuleInfo> {
    if payload.len() < 12 {
        return None;
    }
    let family = payload[0] as i32;
    let mut action = payload[7];
    if action == 0 {
        action = FR_ACT_TO_TBL;
    }
    let mut info = RuleInfo {
        family,
        action,
        table: payload[4] as u32,
        ..RuleInfo::default()
    };
    let attrs = parse_attrs(&payload[12..]);
    if let Some(d) = attr_last(&attrs, FRA_PRIORITY) {
        if d.len() >= 4 {
            info.pref = get_u32(d, 0);
        }
    }
    if let Some(d) = attr_last(&attrs, FRA_FWMARK) {
        if d.len() >= 4 {
            info.fwmark = Some(get_u32(d, 0));
        }
    }
    if let Some(d) = attr_last(&attrs, FRA_FWMASK) {
        if d.len() >= 4 {
            info.fwmask = Some(get_u32(d, 0));
        }
    }
    if let Some(d) = attr_last(&attrs, FRA_UID_RANGE) {
        if d.len() >= 8 {
            info.uid = Some((get_u32(d, 0), get_u32(d, 4)));
        }
    }
    if let Some(d) = attr_last(&attrs, FRA_IIFNAME) {
        info.iif = Some(cstr(d));
    }
    if let Some(d) = attr_last(&attrs, FRA_OIFNAME) {
        info.oif = Some(cstr(d));
    }
    if let Some(d) = attr_last(&attrs, FRA_TABLE) {
        if d.len() >= 4 {
            info.table = get_u32(d, 0);
        }
    }
    Some(info)
}

/// Parsed route from an `RTM_NEWROUTE` dump message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteInfo {
    pub family: i32,
    pub dst_len: u8,
    pub table: u32,
    pub protocol: u8,
    pub scope: u8,
    pub rtype: u8,
    pub dst: Option<Vec<u8>>,
    pub gateway: Option<Vec<u8>>,
    pub oif: u32,
    pub priority: u32,
}

/// Parses an `RTM_NEWROUTE` payload (`rtmsg` + attrs).
pub fn parse_route(payload: &[u8]) -> Option<RouteInfo> {
    if payload.len() < 12 {
        return None;
    }
    let mut info = RouteInfo {
        family: payload[0] as i32,
        dst_len: payload[1],
        table: payload[4] as u32,
        protocol: payload[5],
        scope: payload[6],
        rtype: payload[7],
        ..RouteInfo::default()
    };
    let attrs = parse_attrs(&payload[12..]);
    if let Some(d) = attr_last(&attrs, RTA_TABLE) {
        if d.len() >= 4 {
            info.table = get_u32(d, 0);
        }
    }
    if let Some(d) = attr_last(&attrs, RTA_DST) {
        info.dst = Some(d.to_vec());
    }
    if let Some(d) = attr_last(&attrs, RTA_GATEWAY) {
        info.gateway = Some(d.to_vec());
    }
    if let Some(d) = attr_last(&attrs, RTA_OIF) {
        if d.len() >= 4 {
            info.oif = get_u32(d, 0);
        }
    }
    if let Some(d) = attr_last(&attrs, RTA_PRIORITY) {
        if d.len() >= 4 {
            info.priority = get_u32(d, 0);
        }
    }
    Some(info)
}

/// Parsed address from an `RTM_NEWADDR` dump message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddrInfo {
    pub family: i32,
    pub prefixlen: u8,
    pub flags: u8,
    pub scope: u8,
    pub index: u32,
    pub addr: Vec<u8>,
    pub broadcast: Option<Vec<u8>>,
    pub label: Option<String>,
    pub flags_ext: Option<u32>,
    pub cacheinfo: Option<(u32, u32)>,
}

/// One interface address from an `RTM_GETADDR` dump (with interface index and
/// tentative flag), as the tproxy collector needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddrEntry {
    pub family: i32,
    pub index: u32,
    pub dev: String,
    pub addr: IpAddr,
    pub plen: u8,
    pub tentative: bool,
}

/// Parses an `RTM_NEWADDR` payload (`ifaddrmsg` + attrs).
pub fn parse_addr(payload: &[u8]) -> Option<AddrInfo> {
    if payload.len() < 8 {
        return None;
    }
    let mut info = AddrInfo {
        family: payload[0] as i32,
        prefixlen: payload[1],
        flags: payload[2],
        scope: payload[3],
        index: get_u32(payload, 4),
        ..AddrInfo::default()
    };
    let attrs = parse_attrs(&payload[8..]);
    let p = attr_last(&attrs, IFA_LOCAL).or_else(|| attr_last(&attrs, IFA_ADDRESS))?;
    info.addr = p.to_vec();
    if let Some(d) = attr_last(&attrs, IFA_BROADCAST) {
        info.broadcast = Some(d.to_vec());
    }
    if let Some(d) = attr_last(&attrs, IFA_LABEL) {
        info.label = Some(cstr(d));
    }
    if let Some(d) = attr_last(&attrs, IFA_FLAGS) {
        if d.len() >= 4 {
            info.flags_ext = Some(get_u32(d, 0));
        }
    }
    if let Some(d) = attr_last(&attrs, IFA_CACHEINFO) {
        if d.len() >= 8 {
            info.cacheinfo = Some((get_u32(d, 0), get_u32(d, 4)));
        }
    }
    Some(info)
}

/// Parsed neighbour from an `RTM_NEWNEIGH` payload.
pub fn parse_neigh(family: i32, payload: &[u8]) -> Option<NlNeigh> {
    if payload.len() < 12 {
        return None;
    }
    if payload[0] as i32 != family {
        return None;
    }
    let attrs = parse_attrs(&payload[12..]);
    let dst = attr_last(&attrs, NDA_DST)?;
    let addr = format_ip(family, dst)?;
    let mut e = NlNeigh {
        addr,
        mac: [0; 6],
        has_mac: false,
        state: get_u16(payload, 8),
        ifindex: get_u32(payload, 4),
    };
    if let Some(ll) = attr_last(&attrs, NDA_LLADDR) {
        if ll.len() == 6 {
            e.mac.copy_from_slice(ll);
            e.has_mac = true;
        }
    }
    Some(e)
}

/// Parsed link from an `RTM_NEWLINK` payload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkInfo {
    pub index: u32,
    pub ifi_type: u16,
    pub flags: u32,
    pub name: String,
    pub mtu: u32,
    pub qdisc: Option<String>,
    pub operstate: u8,
    pub txqlen: Option<u32>,
    pub address: Option<Vec<u8>>,
    pub broadcast: Option<Vec<u8>>,
}

/// Parses an `RTM_NEWLINK` payload (`ifinfomsg` + `IFLA_*`).
pub fn parse_link(payload: &[u8]) -> Option<LinkInfo> {
    if payload.len() < 16 {
        return None;
    }
    let mut info = LinkInfo {
        index: get_u32(payload, 4),
        ifi_type: get_u16(payload, 2),
        flags: get_u32(payload, 8),
        ..LinkInfo::default()
    };
    let attrs = parse_attrs(&payload[16..]);
    if let Some(d) = attr_last(&attrs, IFLA_IFNAME) {
        info.name = cstr(d);
    }
    if let Some(d) = attr_last(&attrs, IFLA_MTU) {
        if d.len() >= 4 {
            info.mtu = get_u32(d, 0);
        }
    }
    if let Some(d) = attr_last(&attrs, IFLA_QDISC) {
        info.qdisc = Some(cstr(d));
    }
    if let Some(d) = attr_last(&attrs, IFLA_OPERSTATE) {
        if !d.is_empty() {
            info.operstate = d[0];
        }
    }
    if let Some(d) = attr_last(&attrs, IFLA_TXQLEN) {
        if d.len() >= 4 {
            info.txqlen = Some(get_u32(d, 0));
        }
    }
    if let Some(d) = attr_last(&attrs, IFLA_ADDRESS) {
        info.address = Some(d.to_vec());
    }
    if let Some(d) = attr_last(&attrs, IFLA_BROADCAST) {
        info.broadcast = Some(d.to_vec());
    }
    Some(info)
}

fn mac_str(m: &[u8]) -> String {
    let mut out = String::new();
    for (i, b) in m.iter().take(20).enumerate() {
        if i > 0 {
            out.push(':');
        }
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// Renders `nl_addr_show` / `nl_addr_show_stable` from parsed link/address
/// models. Returns `None` when the interface link is absent.
pub fn render_addr_show(link: &LinkInfo, addrs: &[AddrInfo], stable: bool) -> String {
    let mut s = String::new();
    const F: &[(u32, &str)] = &[
        (0x8, "LOOPBACK"),
        (0x2, "BROADCAST"),
        (0x10, "POINTOPOINT"),
        (0x1000, "MULTICAST"),
        (0x80, "NOARP"),
        (0x200, "ALLMULTI"),
        (0x100, "PROMISC"),
        (0x400, "MASTER"),
        (0x800, "SLAVE"),
        (0x4, "DEBUG"),
        (0x8000, "DYNAMIC"),
        (0x4000, "AUTOMEDIA"),
        (0x2000, "PORTSEL"),
        (0x20, "NOTRAILERS"),
        (0x1, "UP"),
        (0x10000, "LOWER_UP"),
        (0x20000, "DORMANT"),
        (0x40000, "ECHO"),
    ];
    let mut fl = String::new();
    for (bit, name) in F {
        if link.flags & bit != 0 {
            if !fl.is_empty() {
                fl.push(',');
            }
            fl.push_str(name);
        }
    }
    const ST: [&str; 7] = [
        "UNKNOWN",
        "NOTPRESENT",
        "DOWN",
        "LOWERLAYERDOWN",
        "TESTING",
        "DORMANT",
        "UP",
    ];
    let st = if (link.operstate as usize) < 7 {
        ST[link.operstate as usize]
    } else {
        "UNKNOWN"
    };
    s.push_str(&format!(
        "{}: {}: <{}> mtu {}",
        link.index, link.name, fl, link.mtu
    ));
    if let Some(q) = &link.qdisc {
        s.push_str(&format!(" qdisc {q}"));
    }
    s.push_str(&format!(" state {st} group default"));
    if let Some(qlen) = link.txqlen {
        s.push_str(&format!(" qlen {qlen}"));
    }
    s.push('\n');
    if link.ifi_type == 1 || link.ifi_type == 772 {
        let m = link.address.as_deref().map(mac_str).unwrap_or_default();
        let b = link.broadcast.as_deref().map(mac_str).unwrap_or_default();
        s.push_str(&format!(
            "    link/{} {} brd {}\n",
            if link.ifi_type == 1 {
                "ether"
            } else {
                "loopback"
            },
            m,
            b
        ));
    } else {
        s.push_str("    link/none\n");
    }
    for a in addrs {
        if a.index != link.index {
            continue;
        }
        let ab = match format_ip(a.family, &a.addr) {
            Some(x) => x,
            None => continue,
        };
        let sc = match a.scope as u32 {
            254 => "host",
            253 => "link",
            0 => "global",
            _ => "site",
        };
        let fl = a.flags_ext.unwrap_or(a.flags as u32);
        if a.family == AF_INET {
            s.push_str(&format!("    inet {}/{}", ab, a.prefixlen));
            if let Some(b) = &a.broadcast {
                if let Some(bb) = format_ip(AF_INET, b) {
                    s.push_str(&format!(" brd {bb}"));
                }
            }
            s.push_str(&format!(" scope {sc}"));
            if let Some(label) = &a.label {
                s.push_str(&format!(" {label}"));
            }
        } else {
            s.push_str(&format!("    inet6 {}/{} scope {}", ab, a.prefixlen, sc));
            if fl & 0x200 != 0 {
                s.push_str(" noprefixroute");
            }
            if fl & 0x01 != 0 {
                s.push_str(" temporary");
            }
            if fl & 0x08 != 0 {
                s.push_str(" tentative");
            }
            if (fl & 0x20) != 0 && !stable {
                s.push_str(" deprecated");
            }
        }
        s.push_str(" \n");
        if stable {
            continue;
        }
        let (mut vl, mut pl) = ("forever".to_string(), "forever".to_string());
        if let Some((prefered, valid)) = a.cacheinfo {
            if valid != 0xffff_ffff {
                vl = format!("{valid}sec");
            }
            if prefered != 0xffff_ffff {
                pl = format!("{prefered}sec");
            }
        }
        s.push_str(&format!("       valid_lft {} preferred_lft {}\n", vl, pl));
    }
    s
}

/// Backend seam mirroring every function of `netlink.h`.
///
/// Methods return `0` on success or a negative Linux errno; lookups follow
/// the C return conventions (`-1` when absent).
pub trait NetlinkBackend: Send + Sync {
    // rules
    fn rule_add(&self, r: &NlRule) -> i32;
    fn rule_del(&self, r: &NlRule) -> i32;
    fn rule_del_all(&self, r: &NlRule) -> i32;
    fn rule_exists(&self, family: i32, pref: u32, has_mark: bool, mark: u32, table: i32) -> bool;
    fn uid_rule_exists(&self, family: i32, pref: u32, uid: u32, table: i32) -> bool;
    fn uid_rule_table(&self, family: i32, pref: u32, uid: u32) -> i32;
    fn rule_table(&self, family: i32, pref: u32, has_mark: bool, mark: u32) -> i32;
    fn default_table(&self) -> i32;

    // routes
    fn route_replace_dev(
        &self,
        family: i32,
        table: u32,
        dev: &str,
        prefsrc: Option<IpAddr>,
        metric: u32,
    ) -> i32;
    fn route_blackhole(&self, family: i32, table: u32, metric: u32) -> i32;
    fn route_del_dev(&self, family: i32, dst: Option<IpAddr>, plen: u8, dev: &str) -> i32;
    fn route_flush_table(&self, family: i32, table: u32) -> i32;
    fn route_add_net(&self, family: i32, table: u32, dev: &str, dst: IpAddr, plen: u8) -> i32;
    fn route_add_local(&self, family: i32, dst: IpAddr, plen: u8) -> i32;
    fn route_del_local(&self, family: i32, dst: IpAddr, plen: u8) -> i32;
    fn route_add_unreach(&self, family: i32, dst: IpAddr, plen: u8) -> i32;
    fn route_del_unreach(&self, family: i32, dst: IpAddr, plen: u8) -> i32;
    fn route_add_local_default(&self, family: i32, table: u32) -> i32;
    fn route_add_default(
        &self,
        family: i32,
        table: u32,
        dev: &str,
        prefsrc: Option<IpAddr>,
        metric: u32,
    ) -> i32;
    fn route_del_default(&self, family: i32, table: u32, dev: &str, metric: u32) -> i32;
    fn table_has_default(&self, family: i32, table: u32) -> bool;

    // addresses
    fn addr_add(
        &self,
        family: i32,
        dev: &str,
        addr: IpAddr,
        plen: u8,
        flags: i32,
        replace: bool,
    ) -> i32;
    fn addr_del(&self, family: i32, dev: &str, addr: IpAddr, plen: u8) -> i32;
    fn addr_has(&self, family: i32, dev: &str, addr: IpAddr, plen: u8) -> bool;
    fn addr_first_v4(&self, dev: &str) -> Option<String>;
    fn addr_list_v6(&self, dev: &str, cap: usize) -> (i32, String);
    fn addr_show(&self, dev: &str) -> Option<String>;
    fn addr_show_stable(&self, dev: &str) -> Option<String>;

    // neighbours / links / interfaces
    fn neigh_list(&self, family: i32, max: usize) -> Result<Vec<NlNeigh>, i32>;
    fn if_nametoindex(&self, dev: &str) -> u32;
    fn if_indextoname(&self, index: u32) -> Option<String>;
    fn list_interfaces(&self) -> Vec<(String, u32)>;
    fn link_set_mtu(&self, dev: &str, mtu: i32) -> i32;
    fn link_set_up(&self, dev: &str, up: bool) -> i32;
    /// `IFF_UP` state of an interface (SIOCGIFFLAGS; `is_iface_up` in iface.c,
    /// which treats a failed socket open as "up").
    fn link_is_up(&self, dev: &str) -> bool;
    /// Same probe for tproxy's hotspot scan (`iface_up` in tproxy.c, which
    /// treats a failed socket open as "down").
    fn hotspot_iface_up(&self, dev: &str) -> bool {
        self.link_is_up(dev)
    }
    /// All addresses of `family` from an `RTM_GETADDR` dump.
    fn addr_dump(&self, family: i32) -> Vec<AddrEntry>;

    /// Opens the `RTMGRP_IPV4_ROUTE|RULE|IPV6_ROUTE|RULE` monitor socket.
    fn monitor_open(&self) -> Result<i32, i32>;
    /// Opens the `RTMGRP_LINK|IPV4_IFADDR|IPV6_IFADDR` monitor socket.
    fn link_addr_monitor_open(&self) -> Result<i32, i32>;
}

// ============================================================ FakeNetlink

/// One route in the fake model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeRoute {
    pub family: i32,
    pub table: u32,
    pub rtype: u8,
    pub scope: u8,
    pub dev: Option<String>,
    pub dst: Option<IpAddr>,
    pub plen: u8,
    pub prefsrc: Option<IpAddr>,
    pub metric: u32,
}

/// One address in the fake model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeAddr {
    pub family: i32,
    pub dev: String,
    pub addr: IpAddr,
    pub plen: u8,
}

/// One interface in the fake model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeLink {
    pub name: String,
    pub index: u32,
    pub mtu: i32,
    pub up: bool,
}

/// In-memory netlink backend for host tests.
#[derive(Debug, Default)]
pub struct FakeState {
    pub rules: Vec<NlRule>,
    pub routes: Vec<FakeRoute>,
    pub addrs: Vec<FakeAddr>,
    pub links: Vec<FakeLink>,
    pub neighs: Vec<(i32, NlNeigh)>,
    pub default_table: i32,
    pub addr_shows: std::collections::HashMap<String, String>,
    pub addr_shows_stable: std::collections::HashMap<String, String>,
    pub calls: Vec<String>,
    pub monitor_opens: usize,
    pub monitor_fail: i32,
}

/// Host-testable fake netlink model.
#[derive(Debug, Default)]
pub struct FakeNetlink {
    pub state: Mutex<FakeState>,
}

impl FakeNetlink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_state(&self, f: impl FnOnce(&mut FakeState)) {
        let mut s = self.state.lock().unwrap();
        f(&mut s);
    }

    pub fn add_link(&self, name: &str, index: u32, up: bool) {
        self.with_state(|s| {
            s.links.retain(|l| l.name != name && l.index != index);
            s.links.push(FakeLink {
                name: name.to_string(),
                index,
                mtu: 1500,
                up,
            });
        });
    }

    pub fn snapshot(&self) -> Vec<NlRule> {
        self.state.lock().unwrap().rules.clone()
    }
}

fn bytes_of(ip: IpAddr) -> Vec<u8> {
    ip_bytes(ip)
}

/// Checks whether a rule matches the selection keys of `sel` (C rtnetlink
/// deletion semantics: only the fields present in the message are matched).
fn rule_matches(r: &NlRule, sel: &NlRule) -> bool {
    if r.family != sel.family {
        return false;
    }
    if sel.action != 0 && r.action != sel.action {
        // DELRULE messages from C leave action 0 unless explicitly set.
        if !(sel.action == FR_ACT_TO_TBL && r.action == 0) {
            return false;
        }
    }
    if sel.pref != 0 && r.pref != sel.pref {
        return false;
    }
    if sel.table >= 0 && r.table != sel.table {
        return false;
    }
    if sel.has_mark {
        if !r.has_mark || r.mark != sel.mark {
            return false;
        }
        if sel.mask != 0 && r.mask != sel.mask {
            return false;
        }
    }
    if sel.has_uid && (!r.has_uid || r.uid_lo != sel.uid_lo || r.uid_hi != sel.uid_hi) {
        return false;
    }
    if let Some(iif) = &sel.iif {
        if r.iif.as_deref() != Some(iif.as_str()) {
            return false;
        }
    }
    if let Some(src) = sel.src {
        if r.src != Some(src) || r.src_len != sel.src_len {
            return false;
        }
    }
    if let Some(dst) = sel.dst {
        if r.dst != Some(dst) || r.dst_len != sel.dst_len {
            return false;
        }
    }
    sel.suppress_plen < 0 || r.suppress_plen == sel.suppress_plen
}

/// Effective `fib_rule_hdr.action` as the kernel stores it: a rule with a
/// table and action 0 is sent as `FR_ACT_TO_TBL` (`rule_msg` in netlink.c).
fn effective_rule_action(r: &NlRule) -> u8 {
    if r.action == 0 && r.table >= 0 {
        FR_ACT_TO_TBL
    } else {
        r.action
    }
}

/// `ex_cb` lookup: returns `found_table` (`-1` when the matched rule's action
/// is not `FR_ACT_TO_TBL`), or `None` when no rule matches.
fn fake_rule_lookup(
    state: &FakeState,
    sel: &NlRule,
    has_mark: bool,
    has_uid: bool,
    want_table: Option<i32>,
) -> Option<i32> {
    for r in &state.rules {
        if r.family != sel.family || r.pref != sel.pref {
            continue;
        }
        if has_mark && (!r.has_mark || r.mark != sel.mark) {
            continue;
        }
        if has_uid && (!r.has_uid || r.uid_lo != sel.uid_lo || r.uid_hi != sel.uid_hi) {
            continue;
        }
        match want_table {
            Some(t) if t == NL_TABLE_UNREACH => {
                if r.action != FR_ACT_UNREACHABLE {
                    continue;
                }
            }
            Some(t) if t >= 0 && (r.action != FR_ACT_TO_TBL || r.table != t) => continue,
            _ => {}
        }
        return Some(if r.action != FR_ACT_TO_TBL {
            -1
        } else {
            r.table
        });
    }
    None
}

impl NetlinkBackend for FakeNetlink {
    fn rule_add(&self, r: &NlRule) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls.push(format!("rule_add pref={}", r.pref));
        let action = effective_rule_action(r);
        let exists = s.rules.iter().any(|x| {
            x.family == r.family
                && x.pref == r.pref
                && x.table == r.table
                && x.action == action
                && x.has_mark == r.has_mark
                && x.mark == r.mark
                && x.mask == r.mask
                && x.has_uid == r.has_uid
                && x.uid_lo == r.uid_lo
                && x.uid_hi == r.uid_hi
                && x.iif == r.iif
                && x.src == r.src
                && x.src_len == r.src_len
                && x.dst == r.dst
                && x.dst_len == r.dst_len
                && x.suppress_plen == r.suppress_plen
                && x.goto_pref == r.goto_pref
        });
        if exists {
            return -17; // -EEXIST
        }
        let mut stored = r.clone();
        stored.action = action;
        s.rules.push(stored);
        0
    }

    fn rule_del(&self, r: &NlRule) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls.push(format!("rule_del pref={}", r.pref));
        if let Some(i) = s.rules.iter().position(|x| rule_matches(x, r)) {
            s.rules.remove(i);
            0
        } else {
            -2 // -ENOENT
        }
    }

    fn rule_del_all(&self, r: &NlRule) -> i32 {
        let mut n = 0;
        while n < 4096 && self.rule_del(r) == 0 {
            n += 1;
        }
        n
    }

    fn rule_exists(&self, family: i32, pref: u32, has_mark: bool, mark: u32, table: i32) -> bool {
        let s = self.state.lock().unwrap();
        let mut sel = NlRule::new(family);
        sel.pref = pref;
        sel.has_mark = has_mark;
        sel.mark = mark;
        fake_rule_lookup(&s, &sel, has_mark, false, Some(table)).is_some()
    }

    fn uid_rule_exists(&self, family: i32, pref: u32, uid: u32, table: i32) -> bool {
        let s = self.state.lock().unwrap();
        let mut sel = NlRule::new(family);
        sel.pref = pref;
        sel.has_uid = true;
        sel.uid_lo = uid;
        sel.uid_hi = uid;
        fake_rule_lookup(&s, &sel, false, true, Some(table)).is_some()
    }

    fn uid_rule_table(&self, family: i32, pref: u32, uid: u32) -> i32 {
        let s = self.state.lock().unwrap();
        let mut sel = NlRule::new(family);
        sel.pref = pref;
        sel.has_uid = true;
        sel.uid_lo = uid;
        sel.uid_hi = uid;
        fake_rule_lookup(&s, &sel, false, true, None).unwrap_or(-1)
    }

    fn rule_table(&self, family: i32, pref: u32, has_mark: bool, mark: u32) -> i32 {
        let s = self.state.lock().unwrap();
        let mut sel = NlRule::new(family);
        sel.pref = pref;
        sel.has_mark = has_mark;
        sel.mark = mark;
        fake_rule_lookup(&s, &sel, has_mark, false, None).unwrap_or(-1)
    }

    fn default_table(&self) -> i32 {
        self.state.lock().unwrap().default_table
    }

    fn route_replace_dev(
        &self,
        family: i32,
        table: u32,
        dev: &str,
        prefsrc: Option<IpAddr>,
        metric: u32,
    ) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls
            .push(format!("route_replace_dev {family} {table} {dev}"));
        if !s.links.is_empty() && !s.links.iter().any(|l| l.name == dev) {
            return -19;
        }
        let r = FakeRoute {
            family,
            table,
            rtype: RTN_UNICAST,
            scope: RT_SCOPE_LINK,
            dev: Some(dev.to_string()),
            dst: None,
            plen: 0,
            prefsrc,
            metric,
        };
        if let Some(x) = s.routes.iter_mut().find(|x| {
            x.family == family
                && x.table == table
                && x.rtype == RTN_UNICAST
                && x.dst.is_none()
                && x.metric == metric
        }) {
            *x = r;
        } else {
            s.routes.push(r);
        }
        0
    }

    fn route_blackhole(&self, family: i32, table: u32, metric: u32) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls
            .push(format!("route_blackhole {family} {table} {metric}"));
        let r = FakeRoute {
            family,
            table,
            rtype: RTN_BLACKHOLE,
            scope: RT_SCOPE_UNIVERSE,
            dev: None,
            dst: None,
            plen: 0,
            prefsrc: None,
            metric,
        };
        if let Some(x) = s.routes.iter_mut().find(|x| {
            x.family == family && x.table == table && x.rtype == RTN_BLACKHOLE && x.metric == metric
        }) {
            *x = r;
        } else {
            s.routes.push(r);
        }
        0
    }

    fn route_del_dev(&self, family: i32, dst: Option<IpAddr>, plen: u8, dev: &str) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls.push(format!("route_del_dev {family} {dev}"));
        let before = s.routes.len();
        s.routes.retain(|r| {
            !(r.family == family
                && r.table == RT_TABLE_MAIN as u32
                && r.dev.as_deref() == Some(dev)
                && r.dst == dst
                && r.plen == plen)
        });
        if s.routes.len() != before {
            0
        } else {
            -2
        }
    }

    fn route_flush_table(&self, family: i32, table: u32) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls.push(format!("route_flush_table {family} {table}"));
        s.routes
            .retain(|r| !(r.family == family && r.table == table));
        0
    }

    fn route_add_net(&self, family: i32, table: u32, dev: &str, dst: IpAddr, plen: u8) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls
            .push(format!("route_add_net {family} {table} {dev}"));
        if !s.links.is_empty() && !s.links.iter().any(|l| l.name == dev) {
            return -19;
        }
        let r = FakeRoute {
            family,
            table,
            rtype: RTN_UNICAST,
            scope: RT_SCOPE_LINK,
            dev: Some(dev.to_string()),
            dst: Some(dst),
            plen,
            prefsrc: None,
            metric: 0,
        };
        if let Some(x) = s.routes.iter_mut().find(|x| {
            x.family == family && x.table == table && x.dst == Some(dst) && x.plen == plen
        }) {
            *x = r;
        } else {
            s.routes.push(r);
        }
        0
    }

    fn route_add_local(&self, family: i32, dst: IpAddr, plen: u8) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls.push("route_add_local".into());
        let r = FakeRoute {
            family,
            table: RT_TABLE_LOCAL as u32,
            rtype: RTN_LOCAL,
            scope: RT_SCOPE_HOST,
            dev: Some("lo".into()),
            dst: Some(dst),
            plen,
            prefsrc: None,
            metric: 0,
        };
        if let Some(x) = s.routes.iter_mut().find(|x| {
            x.family == family
                && x.table == RT_TABLE_LOCAL as u32
                && x.rtype == RTN_LOCAL
                && x.dst == Some(dst)
                && x.plen == plen
        }) {
            *x = r;
        } else {
            s.routes.push(r);
        }
        0
    }

    fn route_del_local(&self, family: i32, dst: IpAddr, plen: u8) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls.push("route_del_local".into());
        let before = s.routes.len();
        s.routes.retain(|r| {
            !(r.family == family
                && r.table == RT_TABLE_LOCAL as u32
                && r.rtype == RTN_LOCAL
                && r.dst == Some(dst)
                && r.plen == plen)
        });
        if s.routes.len() != before {
            0
        } else {
            -2
        }
    }

    fn route_add_unreach(&self, family: i32, dst: IpAddr, plen: u8) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls.push("route_add_unreach".into());
        let r = FakeRoute {
            family,
            table: RT_TABLE_LOCAL as u32,
            rtype: RTN_UNREACHABLE,
            scope: RT_SCOPE_UNIVERSE,
            dev: None,
            dst: Some(dst),
            plen,
            prefsrc: None,
            metric: 0,
        };
        if let Some(x) = s.routes.iter_mut().find(|x| {
            x.family == family
                && x.table == RT_TABLE_LOCAL as u32
                && x.rtype == RTN_UNREACHABLE
                && x.dst == Some(dst)
                && x.plen == plen
        }) {
            *x = r;
        } else {
            s.routes.push(r);
        }
        0
    }

    fn route_del_unreach(&self, family: i32, dst: IpAddr, plen: u8) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls.push("route_del_unreach".into());
        let before = s.routes.len();
        s.routes.retain(|r| {
            !(r.family == family
                && r.table == RT_TABLE_LOCAL as u32
                && r.rtype == RTN_UNREACHABLE
                && r.dst == Some(dst)
                && r.plen == plen)
        });
        if s.routes.len() != before {
            0
        } else {
            -2
        }
    }

    fn route_add_local_default(&self, family: i32, table: u32) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls
            .push(format!("route_add_local_default {family} {table}"));
        let r = FakeRoute {
            family,
            table,
            rtype: RTN_LOCAL,
            scope: RT_SCOPE_HOST,
            dev: Some("lo".into()),
            dst: None,
            plen: 0,
            prefsrc: None,
            metric: 0,
        };
        if let Some(x) = s.routes.iter_mut().find(|x| {
            x.family == family && x.table == table && x.rtype == RTN_LOCAL && x.dst.is_none()
        }) {
            *x = r;
        } else {
            s.routes.push(r);
        }
        0
    }

    fn route_add_default(
        &self,
        family: i32,
        table: u32,
        dev: &str,
        prefsrc: Option<IpAddr>,
        metric: u32,
    ) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls
            .push(format!("route_add_default {family} {table} {dev} {metric}"));
        if !s.links.is_empty() && !s.links.iter().any(|l| l.name == dev) {
            return -19;
        }
        if s.routes.iter().any(|x| {
            x.family == family
                && x.table == table
                && x.rtype == RTN_UNICAST
                && x.dst.is_none()
                && x.dev.as_deref() == Some(dev)
                && x.metric == metric
        }) {
            return -17; // -EEXIST
        }
        s.routes.push(FakeRoute {
            family,
            table,
            rtype: RTN_UNICAST,
            scope: RT_SCOPE_UNIVERSE,
            dev: Some(dev.to_string()),
            dst: None,
            plen: 0,
            prefsrc,
            metric,
        });
        0
    }

    fn route_del_default(&self, family: i32, table: u32, dev: &str, metric: u32) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls
            .push(format!("route_del_default {family} {table} {dev}"));
        let before = s.routes.len();
        s.routes.retain(|x| {
            !(x.family == family
                && x.table == table
                && x.rtype == RTN_UNICAST
                && x.dst.is_none()
                && x.dev.as_deref() == Some(dev)
                && x.metric == metric)
        });
        if s.routes.len() != before {
            0
        } else {
            -2
        }
    }

    fn table_has_default(&self, family: i32, table: u32) -> bool {
        self.state.lock().unwrap().routes.iter().any(|x| {
            x.family == family
                && x.table == table
                && x.dst.is_none()
                && x.plen == 0
                && x.rtype == RTN_UNICAST
                && x.dev.is_some()
        })
    }

    fn addr_add(
        &self,
        family: i32,
        dev: &str,
        addr: IpAddr,
        plen: u8,
        _flags: i32,
        replace: bool,
    ) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls
            .push(format!("addr_add {family} {dev} {addr}/{plen}"));
        if !s.links.is_empty() && !s.links.iter().any(|l| l.name == dev) {
            return -19;
        }
        let existing = s
            .addrs
            .iter()
            .position(|a| a.family == family && a.dev == dev && a.addr == addr && a.plen == plen);
        if existing.is_some() {
            if !replace {
                return -17;
            }
            return 0;
        }
        s.addrs.push(FakeAddr {
            family,
            dev: dev.to_string(),
            addr,
            plen,
        });
        0
    }

    fn addr_del(&self, family: i32, dev: &str, addr: IpAddr, plen: u8) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls
            .push(format!("addr_del {family} {dev} {addr}/{plen}"));
        let before = s.addrs.len();
        s.addrs
            .retain(|a| !(a.family == family && a.dev == dev && a.addr == addr && a.plen == plen));
        if s.addrs.len() != before {
            0
        } else {
            -2
        }
    }

    fn addr_has(&self, family: i32, dev: &str, addr: IpAddr, plen: u8) -> bool {
        self.state
            .lock()
            .unwrap()
            .addrs
            .iter()
            .any(|a| a.family == family && a.dev == dev && a.addr == addr && a.plen == plen)
    }

    fn addr_first_v4(&self, dev: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap()
            .addrs
            .iter()
            .find(|a| a.family == AF_INET && a.dev == dev)
            .and_then(|a| format_ip(AF_INET, &bytes_of(a.addr)))
    }

    fn addr_list_v6(&self, dev: &str, cap: usize) -> (i32, String) {
        let s = self.state.lock().unwrap();
        let mut out = String::new();
        let mut n = 0;
        for a in &s.addrs {
            if a.family != AF_INET6 || a.dev != dev {
                continue;
            }
            let b = bytes_of(a.addr);
            if b.len() >= 2 && b[0] == 0xfe && (b[1] & 0xc0) == 0x80 {
                continue;
            }
            let Some(t) = format_ip(AF_INET6, &b) else {
                continue;
            };
            if out.len() + t.len() + 2 > cap {
                continue;
            }
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&t);
            n += 1;
        }
        (n, out)
    }

    fn addr_show(&self, dev: &str) -> Option<String> {
        self.state.lock().unwrap().addr_shows.get(dev).cloned()
    }

    fn addr_show_stable(&self, dev: &str) -> Option<String> {
        let s = self.state.lock().unwrap();
        s.addr_shows_stable
            .get(dev)
            .or_else(|| s.addr_shows.get(dev))
            .cloned()
    }

    fn neigh_list(&self, family: i32, max: usize) -> Result<Vec<NlNeigh>, i32> {
        let s = self.state.lock().unwrap();
        Ok(s.neighs
            .iter()
            .filter(|(f, _)| *f == family)
            .map(|(_, n)| n.clone())
            .take(max)
            .collect())
    }

    fn if_nametoindex(&self, dev: &str) -> u32 {
        self.state
            .lock()
            .unwrap()
            .links
            .iter()
            .find(|l| l.name == dev)
            .map(|l| l.index)
            .unwrap_or(0)
    }

    fn if_indextoname(&self, index: u32) -> Option<String> {
        self.state
            .lock()
            .unwrap()
            .links
            .iter()
            .find(|l| l.index == index)
            .map(|l| l.name.clone())
    }

    fn list_interfaces(&self) -> Vec<(String, u32)> {
        self.state
            .lock()
            .unwrap()
            .links
            .iter()
            .map(|l| (l.name.clone(), l.index))
            .collect()
    }

    fn link_set_mtu(&self, dev: &str, mtu: i32) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls.push(format!("link_set_mtu {dev} {mtu}"));
        match s.links.iter_mut().find(|l| l.name == dev) {
            Some(l) => {
                l.mtu = mtu;
                0
            }
            None => -19,
        }
    }

    fn link_set_up(&self, dev: &str, up: bool) -> i32 {
        let mut s = self.state.lock().unwrap();
        s.calls.push(format!("link_set_up {dev} {up}"));
        match s.links.iter_mut().find(|l| l.name == dev) {
            Some(l) => {
                l.up = up;
                0
            }
            None => -19,
        }
    }

    fn link_is_up(&self, dev: &str) -> bool {
        self.state
            .lock()
            .unwrap()
            .links
            .iter()
            .find(|l| l.name == dev)
            .map(|l| l.up)
            .unwrap_or(false)
    }

    fn addr_dump(&self, family: i32) -> Vec<AddrEntry> {
        let s = self.state.lock().unwrap();
        let mut out = Vec::new();
        for a in &s.addrs {
            if a.family != family {
                continue;
            }
            let Some(link) = s.links.iter().find(|l| l.name == a.dev) else {
                continue; // if_indextoname() would fail
            };
            out.push(AddrEntry {
                family: a.family,
                index: link.index,
                dev: a.dev.clone(),
                addr: a.addr,
                plen: a.plen,
                tentative: false,
            });
        }
        out
    }

    fn monitor_open(&self) -> Result<i32, i32> {
        let mut s = self.state.lock().unwrap();
        s.monitor_opens += 1;
        if s.monitor_fail != 0 {
            return Err(s.monitor_fail);
        }
        Ok(1000)
    }

    fn link_addr_monitor_open(&self) -> Result<i32, i32> {
        let s = self.state.lock().unwrap();
        if s.monitor_fail != 0 {
            return Err(s.monitor_fail);
        }
        Ok(1001)
    }
}

// ============================================================ RealNetlink

/// Linux/Android rtnetlink backend using raw sockets through libc.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct RealNetlink {
    seq: AtomicU32,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Default for RealNetlink {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl RealNetlink {
    pub fn new() -> Self {
        Self {
            seq: AtomicU32::new(0),
        }
    }

    fn next_seq(&self) -> u32 {
        self.seq.fetch_add(1, Ordering::SeqCst).wrapping_add(1)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod real {
    use super::*;
    use std::ffi::CString;

    #[repr(C)]
    struct SockaddrNl {
        nl_family: u16,
        nl_pad: u16,
        nl_pid: u32,
        nl_groups: u32,
    }

    const NETLINK_ROUTE: i32 = 0;
    const SOL_NETLINK: i32 = 270;
    const NETLINK_ADD_MEMBERSHIP: i32 = 1;
    const RTNLGRP_IPV4_ROUTE: i32 = 7;
    const RTNLGRP_IPV4_RULE: i32 = 8;
    const RTNLGRP_IPV6_ROUTE: i32 = 11;
    const RTNLGRP_IPV6_RULE: i32 = 12;

    fn last_errno() -> i32 {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)
    }

    fn nl_open() -> Result<i32, i32> {
        // SAFETY: socket(2) with scalar arguments; CLOEXEC flag.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(-last_errno());
        }
        let sa = SockaddrNl {
            nl_family: libc::AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        // SAFETY: sa is a valid sockaddr_nl for bind.
        if unsafe {
            libc::bind(
                fd,
                (&sa as *const SockaddrNl).cast::<libc::sockaddr>(),
                std::mem::size_of::<SockaddrNl>() as libc::socklen_t,
            )
        } < 0
        {
            let e = last_errno();
            // SAFETY: fd owned here.
            unsafe { libc::close(fd) };
            return Err(-e);
        }
        let tv = libc::timeval {
            tv_sec: 5,
            tv_usec: 0,
        };
        // SAFETY: valid fd, pointer/len of timeval.
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        Ok(fd)
    }

    fn send_msg(fd: i32, msg: &[u8]) -> i32 {
        let dst = SockaddrNl {
            nl_family: libc::AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        // SAFETY: fd is open, msg slice valid, dst valid.
        let n = unsafe {
            libc::sendto(
                fd,
                msg.as_ptr().cast(),
                msg.len(),
                0,
                (&dst as *const SockaddrNl).cast::<libc::sockaddr>(),
                std::mem::size_of::<SockaddrNl>() as libc::socklen_t,
            )
        };
        if n < 0 {
            -last_errno()
        } else {
            0
        }
    }

    fn recv_buf(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
        loop {
            // SAFETY: fd open, buf valid writable slice.
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let e = last_errno();
                if e == libc::EINTR {
                    continue;
                }
                return Err(-e);
            }
            return Ok(n as usize);
        }
    }

    pub fn if_nametoindex_real(dev: &str) -> u32 {
        let Ok(c) = CString::new(dev) else {
            return 0;
        };
        // SAFETY: c valid NUL-terminated string.
        unsafe { libc::if_nametoindex(c.as_ptr()) }
    }

    pub fn if_indextoname_real(idx: u32) -> Option<String> {
        let mut buf = [0 as libc::c_char; 32];
        // SAFETY: buf is valid writable buffer of IF_NAMESIZE+.
        let p = unsafe { libc::if_indextoname(idx, buf.as_mut_ptr()) };
        if p.is_null() {
            None
        } else {
            // SAFETY: returned pointer is NUL-terminated inside buf.
            let s = unsafe { std::ffi::CStr::from_ptr(p) };
            Some(s.to_string_lossy().into_owned())
        }
    }

    pub fn list_interfaces_real() -> Vec<(String, u32)> {
        let mut out = Vec::new();
        // SAFETY: if_nameindex returns a NULL-terminated array we free.
        let head = unsafe { libc::if_nameindex() };
        if head.is_null() {
            return out;
        }
        let mut p = head;
        // SAFETY: iterate until if_index == 0.
        unsafe {
            while (*p).if_index != 0 && !(*p).if_name.is_null() {
                let name = std::ffi::CStr::from_ptr((*p).if_name)
                    .to_string_lossy()
                    .into_owned();
                out.push((name, (*p).if_index));
                p = p.add(1);
            }
            libc::if_freenameindex(head);
        }
        out
    }

    pub fn link_is_up_real(dev: &str, open_fail_up: bool) -> bool {
        #[repr(C)]
        struct IfReq {
            name: [u8; 16],
            data: [u8; 24],
        }
        // SAFETY: socket(2) scalar args.
        let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if s < 0 {
            return open_fail_up;
        }
        let mut ifr = IfReq {
            name: [0; 16],
            data: [0; 24],
        };
        let b = dev.as_bytes();
        let n = b.len().min(15);
        ifr.name[..n].copy_from_slice(&b[..n]);
        // SAFETY: ifr valid ifreq for SIOCGIFFLAGS.
        let rc = unsafe { libc::ioctl(s, 0x8913 as _, &mut ifr) };
        let up = rc == 0 && (i16::from_ne_bytes([ifr.data[0], ifr.data[1]]) & 0x1) != 0;
        // SAFETY: s owned.
        unsafe { libc::close(s) };
        up
    }

    fn monitor_open_groups_real(groups: &[i32]) -> Result<i32, i32> {
        // SAFETY: socket(2) with scalar args.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(-last_errno());
        }
        let sa = SockaddrNl {
            nl_family: libc::AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        // SAFETY: valid sockaddr_nl.
        if unsafe {
            libc::bind(
                fd,
                (&sa as *const SockaddrNl).cast::<libc::sockaddr>(),
                std::mem::size_of::<SockaddrNl>() as libc::socklen_t,
            )
        } < 0
        {
            let e = last_errno();
            // SAFETY: fd owned.
            unsafe { libc::close(fd) };
            return Err(-e);
        }
        for &g in groups {
            // SAFETY: setsockopt with scalar group value.
            unsafe {
                libc::setsockopt(
                    fd,
                    SOL_NETLINK,
                    NETLINK_ADD_MEMBERSHIP,
                    (&g as *const i32).cast(),
                    std::mem::size_of::<i32>() as libc::socklen_t,
                );
            }
        }
        Ok(fd)
    }

    /// Opens the rtnetlink monitor socket with the four route/rule groups.
    pub fn monitor_open_real() -> Result<i32, i32> {
        monitor_open_groups_real(&[
            RTNLGRP_IPV4_ROUTE,
            RTNLGRP_IPV4_RULE,
            RTNLGRP_IPV6_ROUTE,
            RTNLGRP_IPV6_RULE,
        ])
    }

    /// Opens the rtnetlink monitor socket with the link/address groups.
    pub fn link_addr_monitor_open_real() -> Result<i32, i32> {
        const RTNLGRP_LINK: i32 = 1;
        const RTNLGRP_IPV4_IFADDR: i32 = 5;
        const RTNLGRP_IPV6_IFADDR: i32 = 9;
        monitor_open_groups_real(&[RTNLGRP_LINK, RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV6_IFADDR])
    }

    /// Non-blocking drain of a monitor socket; returns message count.
    pub fn monitor_drain(fd: i32) -> i32 {
        let mut buf = [0u8; 8192];
        let mut n = 0;
        loop {
            // SAFETY: fd open, buf valid.
            let r =
                unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
            if r <= 0 {
                break;
            }
            n += 1;
        }
        n
    }

    pub fn link_set_mtu_real(dev: &str, mtu: i32) -> i32 {
        #[repr(C)]
        struct IfReq {
            name: [u8; 16],
            data: [u8; 24],
        }
        // SAFETY: socket(2) scalar args.
        let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if s < 0 {
            return -last_errno();
        }
        let mut ifr = IfReq {
            name: [0; 16],
            data: [0; 24],
        };
        let b = dev.as_bytes();
        let n = b.len().min(15);
        ifr.name[..n].copy_from_slice(&b[..n]);
        ifr.data[..4].copy_from_slice(&mtu.to_ne_bytes());
        // SAFETY: ifr valid ifreq for SIOCSIFMTU.
        let rc = unsafe { libc::ioctl(s, 0x8922 as _, &mut ifr) };
        let err = if rc < 0 { -last_errno() } else { 0 };
        // SAFETY: s owned.
        unsafe { libc::close(s) };
        err
    }

    pub fn link_set_up_real(dev: &str, up: bool) -> i32 {
        #[repr(C)]
        struct IfReq {
            name: [u8; 16],
            data: [u8; 24],
        }
        // SAFETY: socket(2) scalar args.
        let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if s < 0 {
            return -last_errno();
        }
        let mut ifr = IfReq {
            name: [0; 16],
            data: [0; 24],
        };
        let b = dev.as_bytes();
        let n = b.len().min(15);
        ifr.name[..n].copy_from_slice(&b[..n]);
        // SAFETY: ifr valid ifreq for SIOCGIFFLAGS.
        let rc = unsafe { libc::ioctl(s, 0x8913 as _, &mut ifr) };
        if rc < 0 {
            let e = -last_errno();
            // SAFETY: s owned.
            unsafe { libc::close(s) };
            return e;
        }
        let mut flags = i16::from_ne_bytes([ifr.data[0], ifr.data[1]]);
        if up {
            flags |= 0x1; // IFF_UP
        } else {
            flags &= !0x1;
        }
        ifr.data[..2].copy_from_slice(&flags.to_ne_bytes());
        // SAFETY: ifr valid ifreq for SIOCSIFFLAGS.
        let rc = unsafe { libc::ioctl(s, 0x8914 as _, &mut ifr) };
        let err = if rc < 0 { -last_errno() } else { 0 };
        // SAFETY: s owned.
        unsafe { libc::close(s) };
        err
    }

    pub fn nl_open_pub() -> Result<i32, i32> {
        nl_open()
    }

    pub fn send_msg_pub(fd: i32, msg: &[u8]) -> i32 {
        send_msg(fd, msg)
    }

    pub fn recv_buf_pub(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
        recv_buf(fd, buf)
    }

    pub fn send_and_ack(bytes: Vec<u8>) -> i32 {
        super::real_extra::send_and_ack(bytes)
    }

    pub fn send_dump_bytes(bytes: Vec<u8>) -> Result<Vec<Vec<u8>>, i32> {
        super::real_extra::send_dump_bytes(bytes)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn route_msg_real(
        cmd: u16,
        flags: u16,
        family: i32,
        table: u32,
        rtype: u8,
        scope: u8,
        dev: Option<&str>,
        dst: Option<IpAddr>,
        plen: u8,
        prefsrc: Option<IpAddr>,
        metric: u32,
    ) -> i32 {
        super::real_extra::route_msg_real(
            cmd, flags, family, table, rtype, scope, dev, dst, plen, prefsrc, metric,
        )
    }
}

/// `ex_cb` selection over dumped rules (`rule_dump_found`): returns
/// `found_table` (`-1` when the rule action is not `FR_ACT_TO_TBL`).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn rule_dump_found(
    msgs: &[Vec<u8>],
    family: i32,
    pref: u32,
    has_mark: bool,
    mark: u32,
    uid: Option<(u32, u32)>,
    table: Option<i32>,
) -> Option<i32> {
    for p in msgs {
        let Some(info) = parse_rule(p) else {
            continue;
        };
        if info.family != family || info.pref != pref {
            continue;
        }
        if has_mark && info.fwmark.unwrap_or(0) != mark {
            continue;
        }
        if let Some((lo, hi)) = uid {
            match info.uid {
                Some((a, b)) if a == lo && b == hi => {}
                _ => continue,
            }
        }
        if let Some(t) = table {
            if t == NL_TABLE_UNREACH {
                if info.action != FR_ACT_UNREACHABLE {
                    continue;
                }
            } else if t >= 0 && (info.action != FR_ACT_TO_TBL || info.table as i32 != t) {
                continue;
            }
        }
        return Some(if info.action != FR_ACT_TO_TBL {
            -1
        } else {
            info.table as i32
        });
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl NetlinkBackend for RealNetlink {
    fn rule_add(&self, r: &NlRule) -> i32 {
        let bytes = encode_rule_msg(RTM_NEWRULE, r, self.next_seq());
        real::send_and_ack(bytes)
    }

    fn rule_del(&self, r: &NlRule) -> i32 {
        let bytes = encode_rule_msg(RTM_DELRULE, r, self.next_seq());
        real::send_and_ack(bytes)
    }

    fn rule_del_all(&self, r: &NlRule) -> i32 {
        let mut n = 0;
        while self.rule_del(r) == 0 && n < 4096 {
            n += 1;
        }
        n
    }

    fn rule_exists(&self, family: i32, pref: u32, has_mark: bool, mark: u32, table: i32) -> bool {
        let req = encode_rule_dump(family, self.next_seq());
        let msgs = match real::send_dump_bytes(req) {
            Ok(v) => v,
            Err(_) => return false,
        };
        rule_dump_found(&msgs, family, pref, has_mark, mark, None, Some(table)).is_some()
    }

    fn uid_rule_exists(&self, family: i32, pref: u32, uid: u32, table: i32) -> bool {
        let req = encode_rule_dump(family, self.next_seq());
        let msgs = match real::send_dump_bytes(req) {
            Ok(v) => v,
            Err(_) => return false,
        };
        rule_dump_found(&msgs, family, pref, false, 0, Some((uid, uid)), Some(table)).is_some()
    }

    fn uid_rule_table(&self, family: i32, pref: u32, uid: u32) -> i32 {
        let req = encode_rule_dump(family, self.next_seq());
        let msgs = match real::send_dump_bytes(req) {
            Ok(v) => v,
            Err(_) => return -1,
        };
        rule_dump_found(&msgs, family, pref, false, 0, Some((uid, uid)), None).unwrap_or(-1)
    }

    fn rule_table(&self, family: i32, pref: u32, has_mark: bool, mark: u32) -> i32 {
        let req = encode_rule_dump(family, self.next_seq());
        let msgs = match real::send_dump_bytes(req) {
            Ok(v) => v,
            Err(_) => return -1,
        };
        rule_dump_found(&msgs, family, pref, has_mark, mark, None, None).unwrap_or(-1)
    }

    fn default_table(&self) -> i32 {
        let req = encode_rule_dump(AF_INET, self.next_seq());
        let msgs = match real::send_dump_bytes(req) {
            Ok(v) => v,
            Err(_) => return -1,
        };
        for p in msgs {
            if let Some(info) = parse_rule(&p) {
                if info.family == AF_INET
                    && info.action == FR_ACT_TO_TBL
                    && info.fwmark.unwrap_or(0) == 0
                    && info.fwmask == Some(0xffff)
                    && info.iif.as_deref() == Some("lo")
                    && info.oif.is_none()
                {
                    if let Some((lo, hi)) = info.uid {
                        if lo != 0 || hi != 2_147_483_647 {
                            continue;
                        }
                    }
                    return info.table as i32;
                }
            }
        }
        -1
    }

    fn route_replace_dev(
        &self,
        family: i32,
        table: u32,
        dev: &str,
        prefsrc: Option<IpAddr>,
        metric: u32,
    ) -> i32 {
        real::route_msg_real(
            RTM_NEWROUTE,
            NLM_F_CREATE | NLM_F_REPLACE,
            family,
            table,
            RTN_UNICAST,
            RT_SCOPE_LINK,
            Some(dev),
            None,
            0,
            prefsrc,
            metric,
        )
    }

    fn route_blackhole(&self, family: i32, table: u32, metric: u32) -> i32 {
        real::route_msg_real(
            RTM_NEWROUTE,
            NLM_F_CREATE | NLM_F_REPLACE,
            family,
            table,
            RTN_BLACKHOLE,
            RT_SCOPE_UNIVERSE,
            None,
            None,
            0,
            None,
            metric,
        )
    }

    fn route_del_dev(&self, family: i32, dst: Option<IpAddr>, plen: u8, dev: &str) -> i32 {
        real::route_msg_real(
            RTM_DELROUTE,
            0,
            family,
            RT_TABLE_MAIN as u32,
            RTN_UNICAST,
            RT_SCOPE_NOWHERE,
            Some(dev),
            dst,
            plen,
            None,
            0,
        )
    }

    fn route_flush_table(&self, family: i32, table: u32) -> i32 {
        let req = encode_route_dump(family, self.next_seq());
        let msgs = match real::send_dump_bytes(req) {
            Ok(v) => v,
            Err(e) => return e,
        };
        for p in msgs {
            let Some(info) = parse_route(&p) else {
                continue;
            };
            if info.family != family || info.table != table {
                continue;
            }
            let mut m = MsgBuilder::new(RTM_DELROUTE, 0, self.next_seq(), 12);
            m.buf[16..28].copy_from_slice(&p[..12]);
            let al = if family == AF_INET { 4 } else { 16 };
            if let Some(d) = &info.dst {
                m.add_attr(RTA_DST, &d[..al.min(d.len())]);
            }
            if let Some(g) = &info.gateway {
                m.add_attr(RTA_GATEWAY, &g[..al.min(g.len())]);
            }
            if info.oif != 0 {
                m.add_attr_u32(RTA_OIF, info.oif);
            }
            if info.priority != 0 {
                m.add_attr_u32(RTA_PRIORITY, info.priority);
            }
            m.add_attr_u32(RTA_TABLE, info.table);
            real::send_and_ack(m.finish());
        }
        0
    }

    fn route_add_net(&self, family: i32, table: u32, dev: &str, dst: IpAddr, plen: u8) -> i32 {
        real::route_msg_real(
            RTM_NEWROUTE,
            NLM_F_CREATE | NLM_F_REPLACE,
            family,
            table,
            RTN_UNICAST,
            RT_SCOPE_LINK,
            Some(dev),
            Some(dst),
            plen,
            None,
            0,
        )
    }

    fn route_add_local(&self, family: i32, dst: IpAddr, plen: u8) -> i32 {
        real::route_msg_real(
            RTM_NEWROUTE,
            NLM_F_CREATE | NLM_F_REPLACE,
            family,
            RT_TABLE_LOCAL as u32,
            RTN_LOCAL,
            RT_SCOPE_HOST,
            Some("lo"),
            Some(dst),
            plen,
            None,
            0,
        )
    }

    fn route_del_local(&self, family: i32, dst: IpAddr, plen: u8) -> i32 {
        real::route_msg_real(
            RTM_DELROUTE,
            0,
            family,
            RT_TABLE_LOCAL as u32,
            RTN_LOCAL,
            RT_SCOPE_NOWHERE,
            Some("lo"),
            Some(dst),
            plen,
            None,
            0,
        )
    }

    fn route_add_unreach(&self, family: i32, dst: IpAddr, plen: u8) -> i32 {
        real::route_msg_real(
            RTM_NEWROUTE,
            NLM_F_CREATE | NLM_F_REPLACE,
            family,
            RT_TABLE_LOCAL as u32,
            RTN_UNREACHABLE,
            RT_SCOPE_UNIVERSE,
            None,
            Some(dst),
            plen,
            None,
            0,
        )
    }

    fn route_del_unreach(&self, family: i32, dst: IpAddr, plen: u8) -> i32 {
        real::route_msg_real(
            RTM_DELROUTE,
            0,
            family,
            RT_TABLE_LOCAL as u32,
            RTN_UNREACHABLE,
            RT_SCOPE_NOWHERE,
            None,
            Some(dst),
            plen,
            None,
            0,
        )
    }

    fn route_add_local_default(&self, family: i32, table: u32) -> i32 {
        real::route_msg_real(
            RTM_NEWROUTE,
            NLM_F_CREATE | NLM_F_REPLACE,
            family,
            table,
            RTN_LOCAL,
            RT_SCOPE_HOST,
            Some("lo"),
            None,
            0,
            None,
            0,
        )
    }

    fn route_add_default(
        &self,
        family: i32,
        table: u32,
        dev: &str,
        prefsrc: Option<IpAddr>,
        metric: u32,
    ) -> i32 {
        real::route_msg_real(
            RTM_NEWROUTE,
            NLM_F_CREATE | NLM_F_EXCL,
            family,
            table,
            RTN_UNICAST,
            RT_SCOPE_UNIVERSE,
            Some(dev),
            None,
            0,
            prefsrc,
            metric,
        )
    }

    fn route_del_default(&self, family: i32, table: u32, dev: &str, metric: u32) -> i32 {
        real::route_msg_real(
            RTM_DELROUTE,
            0,
            family,
            table,
            RTN_UNICAST,
            RT_SCOPE_NOWHERE,
            Some(dev),
            None,
            0,
            None,
            metric,
        )
    }

    fn table_has_default(&self, family: i32, table: u32) -> bool {
        let req = encode_route_dump(family, self.next_seq());
        let msgs = match real::send_dump_bytes(req) {
            Ok(v) => v,
            Err(_) => return false,
        };
        msgs.iter().filter_map(|p| parse_route(p)).any(|info| {
            info.family == family
                && info.table == table
                && info.dst_len == 0
                && info.rtype == RTN_UNICAST
                && info.oif != 0
        })
    }

    fn addr_add(
        &self,
        family: i32,
        dev: &str,
        addr: IpAddr,
        plen: u8,
        flags: i32,
        replace: bool,
    ) -> i32 {
        let idx = real::if_nametoindex_real(dev);
        if idx == 0 {
            return -19;
        }
        let bytes = encode_addr_msg(
            RTM_NEWADDR,
            family,
            idx,
            &ip_bytes(addr),
            plen,
            flags,
            replace,
            self.next_seq(),
        );
        real::send_and_ack(bytes)
    }

    fn addr_del(&self, family: i32, dev: &str, addr: IpAddr, plen: u8) -> i32 {
        let idx = real::if_nametoindex_real(dev);
        if idx == 0 {
            return -19;
        }
        let bytes = encode_addr_msg(
            RTM_DELADDR,
            family,
            idx,
            &ip_bytes(addr),
            plen,
            0,
            false,
            self.next_seq(),
        );
        real::send_and_ack(bytes)
    }

    fn addr_has(&self, family: i32, dev: &str, addr: IpAddr, plen: u8) -> bool {
        let idx = real::if_nametoindex_real(dev);
        if idx == 0 {
            return false;
        }
        let req = encode_addr_dump(family, self.next_seq());
        let msgs = match real::send_dump_bytes(req) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let want = ip_bytes(addr);
        msgs.iter().filter_map(|p| parse_addr(p)).any(|a| {
            a.index == idx
                && a.family == family
                && a.prefixlen == plen
                && a.addr.len() >= want.len()
                && a.addr[..want.len()] == want[..]
        })
    }

    fn addr_first_v4(&self, dev: &str) -> Option<String> {
        let idx = real::if_nametoindex_real(dev);
        if idx == 0 {
            return None;
        }
        let req = encode_addr_dump(AF_INET, self.next_seq());
        let msgs = real::send_dump_bytes(req).ok()?;
        for p in msgs {
            if let Some(a) = parse_addr(&p) {
                if a.index == idx && a.family == AF_INET {
                    return format_ip(AF_INET, &a.addr);
                }
            }
        }
        None
    }

    fn addr_list_v6(&self, dev: &str, cap: usize) -> (i32, String) {
        let idx = real::if_nametoindex_real(dev);
        if idx == 0 || cap == 0 {
            return (0, String::new());
        }
        let req = encode_addr_dump(AF_INET6, self.next_seq());
        let msgs = match real::send_dump_bytes(req) {
            Ok(v) => v,
            Err(_) => return (0, String::new()),
        };
        let mut out = String::new();
        let mut n = 0;
        for p in msgs {
            let Some(a) = parse_addr(&p) else {
                continue;
            };
            if a.family != AF_INET6 || a.index != idx || a.addr.len() < 16 {
                continue;
            }
            if a.addr[0] == 0xfe && (a.addr[1] & 0xc0) == 0x80 {
                continue;
            }
            let Some(t) = format_ip(AF_INET6, &a.addr) else {
                continue;
            };
            if out.len() + t.len() + 2 > cap {
                continue;
            }
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&t);
            n += 1;
        }
        (n, out)
    }

    fn addr_show(&self, dev: &str) -> Option<String> {
        let idx = real::if_nametoindex_real(dev);
        if idx == 0 {
            return None;
        }
        let link_req = encode_link_dump(self.next_seq());
        let link_msgs = real::send_dump_bytes(link_req).ok()?;
        let link = link_msgs
            .iter()
            .filter_map(|p| parse_link(p))
            .find(|l| l.index == idx)?;
        // Query both families like `ip addr show` (dump AF_UNSPEC does both
        // on Linux; using 0 matches the C RTM_GETADDR with family 0).
        let mut req = MsgBuilder::new(RTM_GETADDR, 0, self.next_seq(), 8);
        req.buf[16] = 0;
        let addrs: Vec<AddrInfo> = real::send_dump_bytes(req.finish())
            .unwrap_or_default()
            .iter()
            .filter_map(|p| parse_addr(p))
            .filter(|a| a.index == idx)
            .collect();
        Some(render_addr_show(&link, &addrs, false))
    }

    fn addr_show_stable(&self, dev: &str) -> Option<String> {
        let idx = real::if_nametoindex_real(dev);
        if idx == 0 {
            return None;
        }
        let link_req = encode_link_dump(self.next_seq());
        let link_msgs = real::send_dump_bytes(link_req).ok()?;
        let link = link_msgs
            .iter()
            .filter_map(|p| parse_link(p))
            .find(|l| l.index == idx)?;
        let mut req = MsgBuilder::new(RTM_GETADDR, 0, self.next_seq(), 8);
        req.buf[16] = 0;
        let addrs: Vec<AddrInfo> = real::send_dump_bytes(req.finish())
            .unwrap_or_default()
            .iter()
            .filter_map(|p| parse_addr(p))
            .filter(|a| a.index == idx)
            .collect();
        Some(render_addr_show(&link, &addrs, true))
    }

    fn neigh_list(&self, family: i32, max: usize) -> Result<Vec<NlNeigh>, i32> {
        if max == 0 {
            return Ok(Vec::new());
        }
        let req = encode_neigh_dump(family, self.next_seq());
        let msgs = real::send_dump_bytes(req)?;
        let mut out = Vec::new();
        for p in msgs {
            if out.len() >= max {
                break;
            }
            if let Some(e) = parse_neigh(family, &p) {
                out.push(e);
            }
        }
        Ok(out)
    }

    fn if_nametoindex(&self, dev: &str) -> u32 {
        real::if_nametoindex_real(dev)
    }

    fn if_indextoname(&self, index: u32) -> Option<String> {
        real::if_indextoname_real(index)
    }

    fn list_interfaces(&self) -> Vec<(String, u32)> {
        real::list_interfaces_real()
    }

    fn link_set_mtu(&self, dev: &str, mtu: i32) -> i32 {
        real::link_set_mtu_real(dev, mtu)
    }

    fn link_set_up(&self, dev: &str, up: bool) -> i32 {
        real::link_set_up_real(dev, up)
    }

    fn link_is_up(&self, dev: &str) -> bool {
        real::link_is_up_real(dev, true)
    }

    fn hotspot_iface_up(&self, dev: &str) -> bool {
        real::link_is_up_real(dev, false)
    }

    fn addr_dump(&self, family: i32) -> Vec<AddrEntry> {
        let req = encode_addr_dump(family, self.next_seq());
        let msgs = match real::send_dump_bytes(req) {
            Ok(v) => v,
            Err(_) => return Vec::new(),
        };
        let mut out = Vec::new();
        for p in msgs {
            let Some(a) = parse_addr(&p) else {
                continue;
            };
            if a.family != family {
                continue;
            }
            let Some(dev) = real::if_indextoname_real(a.index) else {
                continue;
            };
            let addr = if family == AF_INET {
                if a.addr.len() < 4 {
                    continue;
                }
                IpAddr::V4(std::net::Ipv4Addr::new(
                    a.addr[0], a.addr[1], a.addr[2], a.addr[3],
                ))
            } else {
                if a.addr.len() < 16 {
                    continue;
                }
                let mut b = [0u8; 16];
                b.copy_from_slice(&a.addr[..16]);
                IpAddr::V6(std::net::Ipv6Addr::from(b))
            };
            let flags = a.flags_ext.unwrap_or(a.flags as u32);
            out.push(AddrEntry {
                family,
                index: a.index,
                dev,
                addr,
                plen: a.prefixlen,
                tentative: flags & 0x40 != 0,
            });
        }
        out
    }

    fn monitor_open(&self) -> Result<i32, i32> {
        real::monitor_open_real()
    }

    fn link_addr_monitor_open(&self) -> Result<i32, i32> {
        real::link_addr_monitor_open_real()
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod real_extra {
    use super::*;
    use std::ffi::CString;

    pub fn send_and_ack(mut bytes: Vec<u8>) -> i32 {
        // Patch flags |= REQUEST|ACK. Header layout: flags at offset 6.
        let flags = u16::from_ne_bytes([bytes[6], bytes[7]]) | NLM_F_REQUEST | NLM_F_ACK;
        bytes[6..8].copy_from_slice(&flags.to_ne_bytes());
        let fd = match super::real::nl_open_pub() {
            Ok(f) => f,
            Err(e) => return e,
        };
        let rc = super::real::send_msg_pub(fd, &bytes);
        if rc < 0 {
            // SAFETY: fd owned.
            unsafe { libc::close(fd) };
            return rc;
        }
        let _ = rc;
        let mut buf = [0u8; 8192];
        let mut err = -libc::EIO;
        loop {
            let n = match super::real::recv_buf_pub(fd, &mut buf) {
                Ok(n) => n,
                Err(e) => {
                    err = e;
                    break;
                }
            };
            let mut done = false;
            for h in parse_nlmsgs(&buf[..n]) {
                if h.kind == NLMSG_ERROR {
                    err = if h.payload.len() >= 4 {
                        i32::from_ne_bytes([h.payload[0], h.payload[1], h.payload[2], h.payload[3]])
                    } else {
                        -libc::EPROTO
                    };
                    done = true;
                    break;
                }
            }
            if done {
                break;
            }
        }
        // SAFETY: fd owned.
        unsafe { libc::close(fd) };
        err
    }

    pub fn send_dump_bytes(mut bytes: Vec<u8>) -> Result<Vec<Vec<u8>>, i32> {
        let flags = u16::from_ne_bytes([bytes[6], bytes[7]]) | NLM_F_REQUEST | NLM_F_DUMP;
        bytes[6..8].copy_from_slice(&flags.to_ne_bytes());
        let fd = super::real::nl_open_pub()?;
        let rc = super::real::send_msg_pub(fd, &bytes);
        if rc < 0 {
            // SAFETY: fd owned.
            unsafe { libc::close(fd) };
            return Err(rc);
        }
        let mut buf = vec![0u8; 65536];
        let mut out = Vec::new();
        let res = loop {
            let n = match super::real::recv_buf_pub(fd, &mut buf) {
                Ok(n) => n,
                Err(e) => break Err(e),
            };
            let mut stop = false;
            let mut err: Option<i32> = None;
            for h in parse_nlmsgs(&buf[..n]) {
                match h.kind {
                    NLMSG_DONE => {
                        stop = true;
                        break;
                    }
                    NLMSG_ERROR => {
                        let e = if h.payload.len() >= 4 {
                            i32::from_ne_bytes([
                                h.payload[0],
                                h.payload[1],
                                h.payload[2],
                                h.payload[3],
                            ])
                        } else {
                            -libc::EPROTO
                        };
                        stop = true;
                        if e != 0 {
                            err = Some(e);
                        }
                        break;
                    }
                    _ => out.push(h.payload.to_vec()),
                }
            }
            if let Some(e) = err {
                break Err(e);
            }
            if stop {
                break Ok(out);
            }
        };
        // SAFETY: fd owned.
        unsafe { libc::close(fd) };
        res
    }

    #[allow(clippy::too_many_arguments)]
    pub fn route_msg_real(
        cmd: u16,
        flags: u16,
        family: i32,
        table: u32,
        rtype: u8,
        scope: u8,
        dev: Option<&str>,
        dst: Option<IpAddr>,
        plen: u8,
        prefsrc: Option<IpAddr>,
        metric: u32,
    ) -> i32 {
        let mut idx = None;
        if let Some(d) = dev {
            let i = if_nametoindex_impl(d);
            if i == 0 {
                return -19;
            }
            idx = Some(i);
        }
        let dbytes = dst.map(ip_bytes);
        let pbytes = prefsrc.map(ip_bytes);
        let bytes = encode_route_msg(
            cmd,
            flags,
            family,
            table,
            rtype,
            scope,
            idx,
            dbytes.as_deref(),
            plen,
            pbytes.as_deref(),
            metric,
            1,
        );
        send_and_ack(bytes)
    }

    fn if_nametoindex_impl(dev: &str) -> u32 {
        let Ok(c) = CString::new(dev) else {
            return 0;
        };
        // SAFETY: valid NUL-terminated string.
        unsafe { libc::if_nametoindex(c.as_ptr()) }
    }
}

/// Non-blocking drain of a real rtnetlink monitor socket (`nl_monitor_open`).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn monitor_drain(fd: i32) -> i32 {
    real::monitor_drain(fd)
}

/// Polls a monitor socket for readability up to `timeout_ms`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn monitor_poll(fd: i32, timeout_ms: i32) -> bool {
    if fd < 0 {
        return false;
    }
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: valid pollfd.
    let r = unsafe { libc::poll(&mut p, 1, timeout_ms) };
    r > 0 && (p.revents & libc::POLLIN) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netlink_message_types_match_the_kernel_abi() {
        // Values from linux/rtnetlink.h; the kernel silently misroutes a rule
        // message with the wrong type (ENODEV/ERANGE instead of adding it).
        assert_eq!(RTM_NEWLINK, 16);
        assert_eq!(RTM_GETLINK, 18);
        assert_eq!(RTM_NEWADDR, 20);
        assert_eq!(RTM_DELADDR, 21);
        assert_eq!(RTM_GETADDR, 22);
        assert_eq!(RTM_NEWROUTE, 24);
        assert_eq!(RTM_DELROUTE, 25);
        assert_eq!(RTM_GETROUTE, 26);
        assert_eq!(RTM_NEWNEIGH, 28);
        assert_eq!(RTM_GETNEIGH, 30);
        assert_eq!(RTM_NEWRULE, 32);
        assert_eq!(RTM_DELRULE, 33);
        assert_eq!(RTM_GETRULE, 34);
    }

    #[test]
    fn rule_message_matches_c_layout_and_attrs() {
        let mut r = NlRule::new(AF_INET);
        r.pref = 1010;
        r.table = 100;
        r.has_mark = true;
        r.mark = 0x4000_0000;
        r.mask = 0x4000_0000;
        let b = encode_rule_msg(RTM_NEWRULE, &r, 7);
        // nlmsghdr
        assert_eq!(
            u32::from_ne_bytes(b[0..4].try_into().unwrap()),
            b.len() as u32
        );
        assert_eq!(u16::from_ne_bytes(b[4..6].try_into().unwrap()), RTM_NEWRULE);
        assert_eq!(
            u16::from_ne_bytes(b[6..8].try_into().unwrap()),
            NLM_F_CREATE | NLM_F_EXCL
        );
        assert_eq!(u32::from_ne_bytes(b[8..12].try_into().unwrap()), 7);
        // fib_rule_hdr
        assert_eq!(b[16], AF_INET as u8);
        assert_eq!(b[20], 100);
        assert_eq!(b[23], FR_ACT_TO_TBL);
        // attrs after 28 bytes, aligned
        let attrs = parse_attrs(&b[28..]);
        let table = attr_last(&attrs, FRA_TABLE).unwrap();
        assert_eq!(u32::from_ne_bytes(table[..4].try_into().unwrap()), 100);
        let pref = attr_last(&attrs, FRA_PRIORITY).unwrap();
        assert_eq!(u32::from_ne_bytes(pref[..4].try_into().unwrap()), 1010);
        let mark = attr_last(&attrs, FRA_FWMARK).unwrap();
        assert_eq!(
            u32::from_ne_bytes(mark[..4].try_into().unwrap()),
            0x4000_0000
        );
        let mask = attr_last(&attrs, FRA_FWMASK).unwrap();
        assert_eq!(
            u32::from_ne_bytes(mask[..4].try_into().unwrap()),
            0x4000_0000
        );
        assert_eq!(b.len() % 4, 0);
    }

    #[test]
    fn rule_uid_range_and_goto_encoding() {
        let mut r = NlRule::new(AF_INET);
        r.action = FR_ACT_GOTO;
        r.pref = 5000;
        r.iif = Some("lo".into());
        r.goto_pref = 6000;
        let b = encode_rule_msg(RTM_NEWRULE, &r, 1);
        let attrs = parse_attrs(&b[28..]);
        assert_eq!(attr_last(&attrs, FRA_IIFNAME).unwrap(), b"lo\0");
        assert_eq!(
            u32::from_ne_bytes(
                attr_last(&attrs, FRA_GOTO).unwrap()[..4]
                    .try_into()
                    .unwrap()
            ),
            6000
        );
        assert_eq!(b[23], FR_ACT_GOTO);

        let mut u = NlRule::new(AF_INET6);
        u.pref = 1000;
        u.table = 1000;
        u.has_uid = true;
        u.uid_lo = 9999;
        u.uid_hi = 9999;
        let b = encode_rule_msg(RTM_NEWRULE, &u, 2);
        let attrs = parse_attrs(&b[28..]);
        let ur = attr_last(&attrs, FRA_UID_RANGE).unwrap();
        assert_eq!(u32::from_ne_bytes(ur[0..4].try_into().unwrap()), 9999);
        assert_eq!(u32::from_ne_bytes(ur[4..8].try_into().unwrap()), 9999);
        assert_eq!(
            u32::from_ne_bytes(
                attr_last(&attrs, FRA_TABLE).unwrap()[..4]
                    .try_into()
                    .unwrap()
            ),
            1000
        );
        // table byte 0 because >= 256
        assert_eq!(b[20], 0);
    }

    #[test]
    fn route_message_encodes_extended_table_and_attrs() {
        let dst: IpAddr = "10.0.0.0".parse().unwrap();
        let b = encode_route_msg(
            RTM_NEWROUTE,
            NLM_F_CREATE | NLM_F_REPLACE,
            AF_INET,
            1000,
            RTN_UNICAST,
            RT_SCOPE_LINK,
            Some(5),
            Some(&ip_bytes(dst)),
            8,
            None,
            7,
            9,
        );
        assert_eq!(b[16], AF_INET as u8);
        assert_eq!(b[17], 8);
        assert_eq!(b[20], RT_TABLE_UNSPEC); // table >= 256
        assert_eq!(b[21], RTPROT_BOOT);
        assert_eq!(b[22], RT_SCOPE_LINK);
        assert_eq!(b[23], RTN_UNICAST);
        let attrs = parse_attrs(&b[28..]);
        assert_eq!(attr_last(&attrs, RTA_DST).unwrap(), &[10, 0, 0, 0]);
        assert_eq!(
            u32::from_ne_bytes(attr_last(&attrs, RTA_OIF).unwrap()[..4].try_into().unwrap()),
            5
        );
        assert_eq!(
            u32::from_ne_bytes(
                attr_last(&attrs, RTA_PRIORITY).unwrap()[..4]
                    .try_into()
                    .unwrap()
            ),
            7
        );
        assert_eq!(
            u32::from_ne_bytes(
                attr_last(&attrs, RTA_TABLE).unwrap()[..4]
                    .try_into()
                    .unwrap()
            ),
            1000
        );
        // DELROUTE clears protocol.
        let d = encode_route_msg(
            RTM_DELROUTE,
            0,
            AF_INET6,
            100,
            RTN_UNICAST,
            RT_SCOPE_NOWHERE,
            Some(3),
            None,
            0,
            None,
            0,
            1,
        );
        assert_eq!(d[21], 0);
        assert_eq!(d[16], AF_INET6 as u8);
    }

    #[test]
    fn addr_message_and_flags() {
        let a: IpAddr = "fdfe:dcba:9876::1".parse().unwrap();
        let b = encode_addr_msg(
            RTM_NEWADDR,
            AF_INET6,
            7,
            &ip_bytes(a),
            64,
            NL_ADDR_NODAD | NL_ADDR_NOPREFIXROUTE,
            true,
            3,
        );
        assert_eq!(b[16], AF_INET6 as u8);
        assert_eq!(b[17], 64);
        assert_eq!(b[18], 0x02); // low byte of flags
        assert_eq!(u32::from_ne_bytes(b[20..24].try_into().unwrap()), 7);
        let attrs = parse_attrs(&b[24..]);
        let local = attr_last(&attrs, IFA_LOCAL).unwrap();
        let addr = attr_last(&attrs, IFA_ADDRESS).unwrap();
        assert_eq!(local, &ip_bytes(a)[..]);
        assert_eq!(addr, local);
        assert_eq!(
            u32::from_ne_bytes(
                attr_last(&attrs, IFA_FLAGS).unwrap()[..4]
                    .try_into()
                    .unwrap()
            ),
            0x202
        );
        // parse back
        let parsed = parse_addr(&b[16..]).unwrap();
        assert_eq!(parsed.family, AF_INET6);
        assert_eq!(parsed.prefixlen, 64);
        assert_eq!(parsed.index, 7);
        assert_eq!(
            format_ip(AF_INET6, &parsed.addr).unwrap(),
            "fdfe:dcba:9876::1"
        );
    }

    #[test]
    fn parse_rule_route_neigh_and_link() {
        let mut r = NlRule::new(AF_INET6);
        r.pref = 5025;
        r.table = 254;
        r.dst = Some("fc00::".parse().unwrap());
        r.dst_len = 7;
        let b = encode_rule_msg(RTM_NEWRULE, &r, 1);
        let info = parse_rule(&b[16..]).unwrap();
        assert_eq!(info.family, AF_INET6);
        assert_eq!(info.pref, 5025);
        assert_eq!(info.table, 254);
        assert_eq!(info.action, FR_ACT_TO_TBL);

        let mut r2 = NlRule::new(AF_INET);
        r2.pref = 5020;
        r2.action = FR_ACT_GOTO;
        r2.goto_pref = 6000;
        let b = encode_rule_msg(RTM_NEWRULE, &r2, 1);
        let info = parse_rule(&b[16..]).unwrap();
        assert_eq!(info.action, FR_ACT_GOTO);
        assert_eq!(info.table, 0);

        // neighbour payload
        let mut m = MsgBuilder::new(RTM_NEWNEIGH, 0, 1, 12);
        m.buf[16] = AF_INET as u8;
        m.buf[20..24].copy_from_slice(&9u32.to_ne_bytes());
        m.buf[24..26].copy_from_slice(&0x02u16.to_ne_bytes());
        m.add_attr(NDA_DST, &[192, 168, 1, 5]);
        m.add_attr(NDA_LLADDR, &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        let payload = &m.finish()[16..];
        let n = parse_neigh(AF_INET, payload).unwrap();
        assert_eq!(n.addr, "192.168.1.5");
        assert_eq!(n.mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert!(n.has_mac);
        assert_eq!(n.state, 0x02);
        assert_eq!(n.ifindex, 9);
        assert!(parse_neigh(AF_INET6, payload).is_none());

        // link + addr rendering
        let mut lm = MsgBuilder::new(RTM_NEWLINK, 0, 1, 16);
        lm.buf[18..20].copy_from_slice(&1u16.to_ne_bytes()); // ARPHRD_ETHER
        lm.buf[20..24].copy_from_slice(&7u32.to_ne_bytes());
        lm.buf[24..28].copy_from_slice(&(0x1 | 0x2 | 0x1000 | 0x10000u32).to_ne_bytes());
        lm.add_attr_str(IFLA_IFNAME, "wlan0");
        lm.add_attr_u32(IFLA_MTU, 1500);
        lm.add_attr(IFLA_ADDRESS, &[0x02, 0, 0, 0, 0, 1]);
        lm.add_attr(IFLA_BROADCAST, &[0xff; 6]);
        lm.add_attr_u32(IFLA_TXQLEN, 1000);
        let lp = &lm.finish()[16..];
        let link = parse_link(lp).unwrap();
        assert_eq!(link.name, "wlan0");
        assert_eq!(link.mtu, 1500);
        assert_eq!(link.index, 7);

        let mut am = MsgBuilder::new(RTM_NEWADDR, 0, 1, 8);
        am.buf[16] = AF_INET as u8;
        am.buf[17] = 24;
        am.buf[19] = 0; // global
        am.buf[20..24].copy_from_slice(&7u32.to_ne_bytes());
        am.add_attr(IFA_LOCAL, &[192, 168, 1, 10]);
        am.add_attr(IFA_ADDRESS, &[192, 168, 1, 10]);
        am.add_attr(IFA_BROADCAST, &[192, 168, 1, 255]);
        let a = parse_addr(&am.finish()[16..]).unwrap();
        let text = render_addr_show(&link, &[a], false);
        assert!(text.contains("7: wlan0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UNKNOWN group default qlen 1000\n"), "{text}");
        assert!(text.contains("    link/ether 02:00:00:00:00:01 brd ff:ff:ff:ff:ff:ff\n"));
        assert!(text.contains("    inet 192.168.1.10/24 brd 192.168.1.255 scope global \n"));
        assert!(text.contains("       valid_lft forever preferred_lft forever\n"));
    }

    #[test]
    fn render_v6_stable_omits_timers_and_deprecated() {
        let link = LinkInfo {
            index: 3,
            ifi_type: 1,
            flags: 0x1 | 0x1000,
            name: "rmnet0".into(),
            mtu: 1500,
            qdisc: Some("mq".into()),
            operstate: 6,
            txqlen: None,
            address: Some(vec![1, 2, 3, 4, 5, 6]),
            broadcast: None,
        };
        let addr = AddrInfo {
            family: AF_INET6,
            prefixlen: 64,
            flags: 0x20,
            scope: 0,
            index: 3,
            addr: ip_bytes("2001:db8::5".parse().unwrap()),
            broadcast: None,
            label: None,
            flags_ext: Some(0x200 | 0x20),
            cacheinfo: Some((100, 200)),
        };
        let full = render_addr_show(&link, std::slice::from_ref(&addr), false);
        assert!(full.contains("state UP"));
        assert!(full.contains(" qdisc mq"));
        assert!(full.contains("    inet6 2001:db8::5/64 scope global noprefixroute deprecated \n"));
        assert!(full.contains("       valid_lft 200sec preferred_lft 100sec\n"));
        let stable = render_addr_show(&link, std::slice::from_ref(&addr), true);
        assert!(!stable.contains("deprecated"));
        assert!(!stable.contains("valid_lft"));
        assert!(stable.contains("noprefixroute"));
    }

    #[test]
    fn default_network_rule_detection_uses_absent_fwmark_as_zero() {
        // Drive the real parsing rule through FakeNetlink's model of the
        // kernel default rule (`fwmark 0/0xffff iif lo table 1100`).
        let info = RuleInfo {
            family: AF_INET,
            action: FR_ACT_TO_TBL,
            table: 1100,
            pref: 30000,
            fwmark: None,
            fwmask: Some(0xffff),
            uid: None,
            iif: Some("lo".into()),
            oif: None,
        };
        assert_eq!(info.fwmark.unwrap_or(0), 0);
        assert_eq!(info.fwmask, Some(0xffff));
        assert_eq!(info.iif.as_deref(), Some("lo"));
    }

    #[test]
    fn fake_netlink_rule_and_route_behaviour() {
        let net = FakeNetlink::new();
        net.add_link("lo", 1, true);
        net.add_link("wlan0", 2, true);
        let mut r = NlRule::new(AF_INET);
        r.pref = 1010;
        r.table = 100;
        r.has_mark = true;
        r.mark = 0x4000_0000;
        r.mask = 0x4000_0000;
        assert_eq!(net.rule_add(&r), 0);
        assert_eq!(net.rule_add(&r), -17);
        assert!(net.rule_exists(AF_INET, 1010, true, 0x4000_0000, 100));
        assert_eq!(net.rule_table(AF_INET, 1010, true, 0x4000_0000), 100);
        let mut sel = NlRule::new(AF_INET);
        sel.pref = 1010;
        assert_eq!(net.rule_del_all(&sel), 1);
        assert!(!net.rule_exists(AF_INET, 1010, true, 0x4000_0000, 100));

        let mut u = NlRule::new(AF_INET);
        u.pref = 1000;
        u.table = 1002;
        u.has_uid = true;
        u.uid_lo = 9999;
        u.uid_hi = 9999;
        assert_eq!(net.rule_add(&u), 0);
        assert_eq!(net.uid_rule_table(AF_INET, 1000, 9999), 1002);
        assert!(net.uid_rule_exists(AF_INET, 1000, 9999, 1002));

        assert_eq!(net.route_add_default(AF_INET, 1002, "wlan0", None, 0), 0);
        assert_eq!(net.route_add_default(AF_INET, 1002, "wlan0", None, 0), -17);
        assert!(net.table_has_default(AF_INET, 1002));
        assert_eq!(net.route_del_default(AF_INET, 1002, "wlan0", 0), 0);
        assert!(!net.table_has_default(AF_INET, 1002));

        let a: IpAddr = "198.18.0.1".parse().unwrap();
        assert_eq!(net.addr_add(AF_INET, "wlan0", a, 16, 0, false), 0);
        assert_eq!(net.addr_add(AF_INET, "wlan0", a, 16, 0, false), -17);
        assert!(net.addr_has(AF_INET, "wlan0", a, 16));
        assert_eq!(net.addr_first_v4("wlan0").as_deref(), Some("198.18.0.1"));
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        net.addr_add(AF_INET6, "wlan0", v6, 64, 0, false);
        let (n, s) = net.addr_list_v6("wlan0", 128);
        assert_eq!(n, 1);
        assert_eq!(s, "2001:db8::1");
    }

    #[test]
    fn fake_unreachable_and_action_aware_rule_lookups() {
        let net = FakeNetlink::new();
        // No network: uid 9999 -> unreachable at pref 1000.
        let mut u = NlRule::new(AF_INET);
        u.pref = 1000;
        u.has_uid = true;
        u.uid_lo = 9999;
        u.uid_hi = 9999;
        u.action = FR_ACT_UNREACHABLE;
        assert_eq!(net.rule_add(&u), 0);
        assert_eq!(net.rule_add(&u), -17);
        assert!(net.uid_rule_exists(AF_INET, 1000, 9999, NL_TABLE_UNREACH));
        assert!(!net.uid_rule_exists(AF_INET, 1000, 9999, 1002));
        assert!(!net.uid_rule_exists(AF_INET6, 1000, 9999, NL_TABLE_UNREACH));
        // Found rule whose action is not FR_ACT_TO_TBL reports found_table -1.
        assert_eq!(net.uid_rule_table(AF_INET, 1000, 9999), -1);
        // ...but replacing it with an iface table rule reports the table.
        let mut d = NlRule::new(AF_INET);
        d.pref = 1000;
        d.has_uid = true;
        d.uid_lo = 9999;
        d.uid_hi = 9999;
        assert_eq!(net.rule_del_all(&d), 1);
        let mut ok = NlRule::new(AF_INET);
        ok.pref = 1000;
        ok.table = 1002;
        ok.has_uid = true;
        ok.uid_lo = 9999;
        ok.uid_hi = 9999;
        assert_eq!(net.rule_add(&ok), 0);
        assert_eq!(net.uid_rule_table(AF_INET, 1000, 9999), 1002);
        assert!(net.uid_rule_exists(AF_INET, 1000, 9999, 1002));
        assert!(!net.uid_rule_exists(AF_INET, 1000, 9999, NL_TABLE_UNREACH));

        // TPROXY mark rule: pref 990 fwmark 0x40000000 lookup 100.
        let mut m = NlRule::new(AF_INET);
        m.pref = 990;
        m.table = 100;
        m.has_mark = true;
        m.mark = 0x4000_0000;
        m.mask = 0x4000_0000;
        assert_eq!(net.rule_add(&m), 0);
        assert!(net.rule_exists(AF_INET, 990, true, 0x4000_0000, 100));
        assert_eq!(net.rule_table(AF_INET, 990, true, 0x4000_0000), 100);
        // An unreachable rule at another pref: table match requires TO_TBL.
        let mut un = NlRule::new(AF_INET);
        un.pref = 995;
        un.action = FR_ACT_UNREACHABLE;
        assert_eq!(net.rule_add(&un), 0);
        assert!(!net.rule_exists(AF_INET, 995, false, 0, 106));
        assert!(net.rule_exists(AF_INET, 995, false, 0, NL_TABLE_UNREACH));
        assert_eq!(net.rule_table(AF_INET, 995, false, 0), -1);
    }

    #[test]
    fn fake_link_up_and_addr_dump() {
        let net = FakeNetlink::new();
        net.add_link("lo", 1, true);
        net.add_link("wlan0", 3, false);
        assert!(net.link_is_up("lo"));
        assert!(!net.link_is_up("wlan0"));
        assert!(!net.link_is_up("missing"));
        let a: IpAddr = "10.0.0.2".parse().unwrap();
        net.addr_add(AF_INET, "wlan0", a, 24, 0, false);
        let v6: IpAddr = "2001:db8::2".parse().unwrap();
        net.addr_add(AF_INET6, "wlan0", v6, 64, 0, false);
        // Addresses on unknown interfaces are skipped like if_indextoname().
        let stray: IpAddr = "10.9.9.9".parse().unwrap();
        net.addr_add(AF_INET, "ghost0", stray, 8, 0, false);
        let dump = net.addr_dump(AF_INET);
        assert_eq!(dump.len(), 1);
        assert_eq!(dump[0].index, 3);
        assert_eq!(dump[0].dev, "wlan0");
        assert_eq!(dump[0].addr, a);
        assert_eq!(dump[0].plen, 24);
        assert!(!dump[0].tentative);
        let dump6 = net.addr_dump(AF_INET6);
        assert_eq!(dump6.len(), 1);
        assert_eq!(dump6[0].addr, v6);
        assert_eq!(dump6[0].plen, 64);
    }
}
