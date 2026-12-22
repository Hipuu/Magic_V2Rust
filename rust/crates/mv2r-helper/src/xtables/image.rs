//! In-memory table model: parser (`load_table`), serialiser (`serialise`),
//! rule encoder (`build_rule`) and the chain/rule mutators.
//!
//! Ported from `native/jni/service/ipt.c`.

use super::addr;
use super::errno::*;
use super::tx::IptTx;
use super::wire::{self, Layout};
use super::{proto, wire::EXT_HEADER_SIZE};
use super::{ChainStats, Family, IptSpec, Kernel, MacStat, RejectWith, RuleStat, Target};

pub(crate) const V_ACCEPT: i32 = -2;
pub(crate) const V_DROP: i32 = -1;
pub(crate) const V_RETURN: i32 = -5;
pub(crate) const XT_ERROR_TARGET: &str = "ERROR";

pub(crate) const HOOKS: [&str; 5] = ["PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"];

// Historical C line numbers reported by ipt_diagnose's src_line field.
const PERR_TRUNCATED_HEADER: i32 = 397;
const PERR_BAD_OFFSETS: i32 = 400;
const PERR_NO_CHAIN: i32 = 409;
const PERR_NO_POLICY: i32 = 421;
const PERR_EMPTY_USER_CHAIN: i32 = 422;
const PERR_UNRESOLVED_JUMP: i32 = 437;

/// Kernel table image (`ipt_image`): table geometry plus raw entry bytes and
/// the optional counter map produced when serialising a transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IptImage {
    pub valid_hooks: u32,
    pub hook_entry: [u32; 5],
    pub underflow: [u32; 5],
    pub num_entries: u32,
    pub size: u32,
    pub entries: Vec<u8>,
    /// For every entry of the new image, the ordinal of the entry it was
    /// loaded as (`-1` = brand new or zeroed). `None` in images returned by
    /// `Kernel::load`. The Linux backend hands old counters back through
    /// `IPT_SO_SET_ADD_COUNTERS` using this map.
    pub ctr_map: Option<Vec<i32>>,
}

/// One rule in a chain (`xrule`).
pub(crate) struct XRule {
    /// Wire bytes of the whole entry (header + matches + target).
    pub b: Vec<u8>,
    /// Target chain name for jump targets; `None` for other rules.
    pub jump: Option<String>,
    /// Counter-only rule encoded as a standard target whose verdict is the
    /// offset of the next entry (recomputed on write).
    pub fall: bool,
    /// Offset of the entry in the loaded image.
    pub src_off: u32,
    /// Ordinal of the entry in the loaded image, `-1` when new.
    pub src_idx: i32,
    /// Counters are dropped on the next commit.
    pub zero: bool,
}

impl XRule {
    fn len(&self) -> usize {
        self.b.len()
    }
}

/// One chain (`xchain`).
pub(crate) struct XChain {
    /// Chain name, truncated like `char name[XT_FUNCTION_MAXNAMELEN]`.
    pub name: String,
    /// `0..=4` for builtin hooks, `-1` for user chains.
    pub hook: i32,
    pub rules: Vec<XRule>,
    /// Builtin chains only: the policy entry.
    pub pol: Option<XRule>,
    /// Offset of the first rule (for user chains, right after the ERROR
    /// header entry).
    pub first_off: u32,
}

/// Which invariant failed while parsing (`g_perr_*` in `ipt.c`).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct LoadDiag {
    pub line: i32,
    pub a: u32,
    pub b: u32,
}

impl LoadDiag {
    fn set(&mut self, line: i32, a: u32, b: u32) {
        self.line = line;
        self.a = a;
        self.b = b;
    }
}

pub(crate) fn find_chain(chains: &[XChain], name: &str) -> Option<usize> {
    chains.iter().position(|chain| chain.name == name)
}

fn add_chain(chains: &mut Vec<XChain>, name: &str, hook: i32) -> usize {
    let index = chains.len();
    chains.push(XChain {
        name: addr::c_trunc(name, wire::XT_FUNCTION_MAXNAMELEN),
        hook,
        rules: Vec::new(),
        pol: None,
        first_off: 0,
    });
    index
}

fn target_name(entry: &[u8], layout: Layout) -> Option<&str> {
    if entry.len() < layout.hdr {
        return None;
    }
    let toff = wire::rd16(entry, layout.target_offset) as usize;
    if toff + EXT_HEADER_SIZE > entry.len() {
        return None;
    }
    Some(wire::read_cstr(
        &entry[toff + 2..toff + 2 + wire::XT_EXTENSION_MAXNAMELEN],
    ))
}

impl IptTx {
    /// Loads and parses the table through `kernel.load` (`load_table`).
    pub(crate) fn load_table(&mut self, kernel: &dyn Kernel, diag: &mut LoadDiag) -> i32 {
        let layout = self.family.layout();
        let mut im = IptImage::default();
        let rc = kernel.load(self.family, &self.table, &mut im);
        if rc < 0 {
            return rc;
        }
        self.valid_hooks = im.valid_hooks;
        self.old_entries = im.num_entries;
        self.chains.clear();

        let mut builtin: [Option<usize>; 5] = [None; 5];
        for (h, slot) in builtin.iter_mut().enumerate() {
            if im.valid_hooks & (1u32 << h) != 0 {
                *slot = Some(add_chain(&mut self.chains, HOOKS[h], h as i32));
            }
        }

        let size = im.size as usize;
        if im.entries.len() < size {
            diag.set(PERR_TRUNCATED_HEADER, 0, 0);
            self.chains.clear();
            return -EPROTO;
        }
        let entries = &im.entries[..size];
        let mut cur: Option<usize> = None;
        let mut off = 0usize;
        let mut eidx: i32 = 0;
        let mut failure: Option<i32> = None;

        while off < size {
            if off + layout.hdr + EXT_HEADER_SIZE > size {
                diag.set(PERR_TRUNCATED_HEADER, 0, 0);
                failure = Some(-EPROTO);
                break;
            }
            let len = wire::rd16(entries, off + layout.next_offset) as usize;
            let toff = wire::rd16(entries, off + layout.target_offset) as usize;
            if len < layout.hdr + EXT_HEADER_SIZE
                || off + len > size
                || toff < layout.hdr
                || toff >= len
                || toff + EXT_HEADER_SIZE > len
            {
                diag.set(PERR_BAD_OFFSETS, 0, 0);
                failure = Some(-EPROTO);
                break;
            }
            for h in 0..5 {
                if let Some(bi) = builtin[h] {
                    if im.hook_entry[h] as usize == off {
                        cur = Some(bi);
                    }
                }
            }
            let entry = &entries[off..off + len];
            let is_error = target_name(entry, layout) == Some(XT_ERROR_TARGET);
            if is_error {
                if off + len == size {
                    break; // table terminator
                }
                let name = if toff + EXT_HEADER_SIZE <= entry.len() {
                    wire::read_cstr(
                        &entry[toff + EXT_HEADER_SIZE
                            ..(toff + EXT_HEADER_SIZE + wire::XT_FUNCTION_MAXNAMELEN)
                                .min(entry.len())],
                    )
                } else {
                    ""
                };
                let ci = add_chain(&mut self.chains, name, -1);
                self.chains[ci].first_off = (off + len) as u32;
                cur = Some(ci);
            } else {
                let Some(ci) = cur else {
                    diag.set(PERR_NO_CHAIN, 0, 0);
                    failure = Some(-EPROTO);
                    break;
                };
                let rule = XRule {
                    b: entry.to_vec(),
                    jump: None,
                    fall: false,
                    src_off: off as u32,
                    src_idx: eidx,
                    zero: false,
                };
                let hook = self.chains[ci].hook;
                if hook >= 0 && im.underflow[hook as usize] as usize == off {
                    self.chains[ci].pol = Some(rule);
                } else {
                    self.chains[ci].rules.push(rule);
                }
            }
            off += len;
            eidx += 1;
        }

        if let Some(rc) = failure {
            self.chains.clear();
            return rc;
        }

        // User chains end with an implicit RETURN: drop it, we regenerate it.
        for chain in &mut self.chains {
            if chain.hook >= 0 {
                if chain.pol.is_none() {
                    diag.set(PERR_NO_POLICY, 0, 0);
                    self.chains.clear();
                    return -EPROTO;
                }
                continue;
            }
            if chain.rules.is_empty() {
                diag.set(PERR_EMPTY_USER_CHAIN, 0, 0);
                self.chains.clear();
                return -EPROTO;
            }
            chain.rules.pop();
        }

        // Resolve jump offsets to chain names.
        let nchains = self.chains.len();
        for i in 0..nchains {
            let nrules = self.chains[i].rules.len();
            for j in 0..nrules {
                let rule = &self.chains[i].rules[j];
                if target_name(&rule.b, layout) != Some("") {
                    continue;
                }
                let toff = wire::rd16(&rule.b, layout.target_offset) as usize;
                if toff + EXT_HEADER_SIZE + 4 > rule.b.len() {
                    diag.set(PERR_BAD_OFFSETS, 0, 0);
                    self.chains.clear();
                    return -EPROTO;
                }
                let vp = toff + EXT_HEADER_SIZE;
                let v = wire::rd32s(&rule.b, vp);
                if v < 0 {
                    continue;
                }
                let mut target: Option<String> = None;
                for chain in &self.chains {
                    if chain.hook < 0 && chain.first_off == v as u32 {
                        target = Some(chain.name.clone());
                    }
                }
                let src_off = rule.src_off;
                let len = rule.len() as u32;
                if target.is_none() {
                    if src_off.wrapping_add(len) == v as u32 {
                        let rule = &mut self.chains[i].rules[j];
                        rule.fall = true;
                        wire::wr32s(&mut rule.b, vp, 0);
                        continue;
                    }
                    diag.set(PERR_UNRESOLVED_JUMP, v as u32, i as u32);
                    self.chains.clear();
                    return -EPROTO;
                }
                let rule = &mut self.chains[i].rules[j];
                rule.jump = target;
                wire::wr32s(&mut rule.b, vp, 0);
            }
        }
        0
    }

    /// Builds the new table image (`serialise`). Does not mutate the chains;
    /// first offsets are kept in a local table.
    pub(crate) fn serialise(&self, im: &mut IptImage) -> i32 {
        let layout = self.family.layout();
        let mut ord: Vec<usize> = (0..self.chains.len()).collect();
        // Stable order: builtins by hook, user chains in creation order.
        ord.sort_by_key(|&i| {
            let hook = self.chains[i].hook;
            if hook < 0 {
                100
            } else {
                hook
            }
        });

        let mut first_offs = vec![0u32; self.chains.len()];
        let mut off: u32 = 0;
        let mut n: u32 = 0;
        *im = IptImage::default();
        im.valid_hooks = self.valid_hooks;
        for &idx in &ord {
            let chain = &self.chains[idx];
            if chain.hook < 0 {
                off += (layout.hdr + wire::ERR_TARGET_SIZE) as u32;
                n += 1;
            }
            first_offs[idx] = off;
            if chain.hook >= 0 {
                im.hook_entry[chain.hook as usize] = off;
            }
            for rule in &chain.rules {
                off += rule.len() as u32;
                n += 1;
            }
            if chain.hook >= 0 {
                let Some(pol) = &chain.pol else {
                    return -EINVAL;
                };
                im.underflow[chain.hook as usize] = off;
                off += pol.len() as u32;
            } else {
                off += (layout.hdr + wire::STD_TARGET_SIZE) as u32;
            }
            n += 1;
        }
        off += (layout.hdr + wire::ERR_TARGET_SIZE) as u32;
        n += 1;
        im.size = off;
        im.num_entries = n;

        let mut entries = vec![0u8; off as usize];
        let mut map = vec![0i32; n as usize];
        let mut p = 0usize;
        let mut mi = 0usize;

        for &idx in &ord {
            let chain = &self.chains[idx];
            if chain.hook < 0 {
                let e = wire::make_error_entry(self.family, &chain.name);
                entries[p..p + e.len()].copy_from_slice(&e);
                p += e.len();
                map[mi] = -1;
                mi += 1;
            }
            for rule in &chain.rules {
                map[mi] = if rule.zero { -1 } else { rule.src_idx };
                mi += 1;
                let len = rule.len();
                entries[p..p + len].copy_from_slice(&rule.b);
                wire::wr16(&mut entries, p + layout.next_offset, len as u16);
                let toff = wire::rd16(&entries, p + layout.target_offset) as usize;
                let vp = p + toff + EXT_HEADER_SIZE;
                if let Some(jump_name) = &rule.jump {
                    let Some(jidx) = find_chain(&self.chains, jump_name) else {
                        return -EINVAL;
                    };
                    wire::wr32s(&mut entries, vp, first_offs[jidx] as i32);
                } else if rule.fall {
                    wire::wr32s(&mut entries, vp, (p + len) as i32);
                }
                p += len;
            }
            if chain.hook >= 0 {
                let Some(pol) = &chain.pol else {
                    return -EINVAL;
                };
                let len = pol.len();
                entries[p..p + len].copy_from_slice(&pol.b);
                map[mi] = if pol.zero { -1 } else { pol.src_idx };
                mi += 1;
                p += len;
            } else {
                let e = wire::make_std_entry(self.family, V_RETURN);
                entries[p..p + e.len()].copy_from_slice(&e);
                p += e.len();
                map[mi] = -1;
                mi += 1;
            }
        }
        let e = wire::make_error_entry(self.family, XT_ERROR_TARGET);
        entries[p..p + e.len()].copy_from_slice(&e);
        map[mi] = -1;
        debug_assert_eq!(p + e.len(), off as usize);
        debug_assert_eq!(mi + 1, n as usize);

        im.entries = entries;
        im.ctr_map = Some(map);
        0
    }
}

fn fill_iface(entry: &mut [u8], name_off: usize, mask_off: usize, spec: &str) {
    let mut name = [0u8; wire::IFNAMSIZ];
    let mut mask = [0u8; wire::IFNAMSIZ];
    addr::set_iface(&mut name, &mut mask, spec);
    entry[name_off..name_off + wire::IFNAMSIZ].copy_from_slice(&name);
    entry[mask_off..mask_off + wire::IFNAMSIZ].copy_from_slice(&mask);
}

fn fill_ip(family: Family, entry: &mut [u8], spec: &IptSpec) -> i32 {
    match family {
        Family::V4 => {
            if let Some(src) = &spec.src {
                let Ok((addr, mask)) = addr::parse_cidr(Family::V4, src) else {
                    return -EINVAL;
                };
                entry[0..4].copy_from_slice(&addr);
                entry[8..12].copy_from_slice(&mask);
            }
            if let Some(dst) = &spec.dst {
                let Ok((addr, mask)) = addr::parse_cidr(Family::V4, dst) else {
                    return -EINVAL;
                };
                entry[4..8].copy_from_slice(&addr);
                entry[12..16].copy_from_slice(&mask);
            }
            if let Some(in_if) = &spec.in_if {
                fill_iface(entry, 16, 48, in_if);
            }
            if let Some(out_if) = &spec.out_if {
                fill_iface(entry, 32, 64, out_if);
            }
            wire::wr16(entry, 80, spec.proto as u16);
            let mut inv = 0u8;
            if spec.in_inv {
                inv |= 0x01;
            }
            if spec.out_inv {
                inv |= 0x02;
            }
            if spec.src_inv {
                inv |= 0x08;
            }
            if spec.dst_inv {
                inv |= 0x10;
            }
            entry[83] = inv;
        }
        Family::V6 => {
            if let Some(src) = &spec.src {
                let Ok((addr, mask)) = addr::parse_cidr(Family::V6, src) else {
                    return -EINVAL;
                };
                entry[0..16].copy_from_slice(&addr);
                entry[32..48].copy_from_slice(&mask);
            }
            if let Some(dst) = &spec.dst {
                let Ok((addr, mask)) = addr::parse_cidr(Family::V6, dst) else {
                    return -EINVAL;
                };
                entry[16..32].copy_from_slice(&addr);
                entry[48..64].copy_from_slice(&mask);
            }
            if let Some(in_if) = &spec.in_if {
                fill_iface(entry, 64, 96, in_if);
            }
            if let Some(out_if) = &spec.out_if {
                fill_iface(entry, 80, 112, out_if);
            }
            if spec.proto != 0 {
                wire::wr16(entry, 128, spec.proto as u16);
                entry[131] |= 0x01; // IP6T_F_PROTO
            }
            let mut inv = 0u8;
            if spec.in_inv {
                inv |= 0x01;
            }
            if spec.out_inv {
                inv |= 0x02;
            }
            if spec.src_inv {
                inv |= 0x08;
            }
            if spec.dst_inv {
                inv |= 0x10;
            }
            entry[132] = inv;
        }
    }
    0
}

fn add_match(buf: &mut Vec<u8>, name: &str, revision: u8, data: &[u8]) {
    buf.extend_from_slice(&wire::make_match(name, revision, data));
}

fn add_target(buf: &mut Vec<u8>, name: &str, revision: u8, data: &[u8]) {
    buf.extend_from_slice(&wire::make_target(name, revision, data));
}

/// Builds one rule's wire bytes (`build_rule` in `ipt.c`).
pub(crate) fn build_rule(tx: &IptTx, spec: &IptSpec) -> Result<XRule, i32> {
    let family = tx.family;
    let layout = family.layout();
    let mut b = vec![0u8; layout.hdr];
    let rc = fill_ip(family, &mut b, spec);
    if rc < 0 {
        return Err(rc);
    }

    if spec.dport_lo >= 0 || spec.sport_lo >= 0 || spec.tcp_flags_mask >= 0 {
        if spec.proto == proto::TCP {
            let mut d = [0u8; 12];
            wire::wr16(
                &mut d,
                0,
                if spec.sport_lo >= 0 {
                    spec.sport_lo as u16
                } else {
                    0
                },
            );
            wire::wr16(
                &mut d,
                2,
                if spec.sport_lo >= 0 {
                    if spec.sport_hi >= 0 {
                        spec.sport_hi as u16
                    } else {
                        spec.sport_lo as u16
                    }
                } else {
                    0xffff
                },
            );
            wire::wr16(
                &mut d,
                4,
                if spec.dport_lo >= 0 {
                    spec.dport_lo as u16
                } else {
                    0
                },
            );
            wire::wr16(
                &mut d,
                6,
                if spec.dport_lo >= 0 {
                    if spec.dport_hi >= 0 {
                        spec.dport_hi as u16
                    } else {
                        spec.dport_lo as u16
                    }
                } else {
                    0xffff
                },
            );
            if spec.tcp_flags_mask >= 0 {
                d[9] = spec.tcp_flags_mask as u8;
                d[10] = spec.tcp_flags_cmp as u8;
            }
            add_match(&mut b, "tcp", 0, &d);
        } else if spec.proto == proto::UDP
            && (spec.dport_lo >= 0 || spec.sport_lo >= 0)
            && spec.tcp_flags_mask < 0
        {
            let mut d = [0u8; 10];
            wire::wr16(
                &mut d,
                0,
                if spec.sport_lo >= 0 {
                    spec.sport_lo as u16
                } else {
                    0
                },
            );
            wire::wr16(
                &mut d,
                2,
                if spec.sport_lo >= 0 {
                    if spec.sport_hi >= 0 {
                        spec.sport_hi as u16
                    } else {
                        spec.sport_lo as u16
                    }
                } else {
                    0xffff
                },
            );
            wire::wr16(
                &mut d,
                4,
                if spec.dport_lo >= 0 {
                    spec.dport_lo as u16
                } else {
                    0
                },
            );
            wire::wr16(
                &mut d,
                6,
                if spec.dport_lo >= 0 {
                    if spec.dport_hi >= 0 {
                        spec.dport_hi as u16
                    } else {
                        spec.dport_lo as u16
                    }
                } else {
                    0xffff
                },
            );
            add_match(&mut b, "udp", 0, &d);
        } else {
            return Err(-EINVAL);
        }
    }

    if spec.icmp {
        let want = if family == Family::V4 {
            proto::ICMP
        } else {
            proto::ICMPV6
        };
        if spec.proto != want {
            return Err(-EINVAL);
        }
        let d = [spec.icmp_type, 0, 0xff, 0];
        add_match(
            &mut b,
            if family == Family::V4 {
                "icmp"
            } else {
                "icmp6"
            },
            0,
            &d,
        );
    }

    if spec.mark_match {
        let mut d = [0u8; 12];
        wire::wr32(&mut d, 0, spec.mark_val);
        wire::wr32(
            &mut d,
            4,
            if spec.mark_mask != 0 {
                spec.mark_mask
            } else {
                0xffff_ffff
            },
        );
        d[8] = u8::from(spec.mark_inv);
        add_match(&mut b, "mark", 1, &d);
    }

    if spec.owner || spec.gid_owner {
        let mut d = [0u8; 20];
        if spec.owner {
            wire::wr32(&mut d, 0, spec.uid_lo);
            wire::wr32(&mut d, 4, spec.uid_hi);
            d[16] |= 1; // XT_OWNER_UID
            if spec.owner_inv {
                d[17] |= 1;
            }
        }
        if spec.gid_owner {
            wire::wr32(&mut d, 8, spec.gid_lo);
            wire::wr32(&mut d, 12, spec.gid_hi);
            d[16] |= 2; // XT_OWNER_GID
            if spec.gid_inv {
                d[17] |= 2;
            }
        }
        add_match(&mut b, "owner", 1, &d);
    }

    if spec.sock_match {
        let mut d = [0u8; 8];
        if spec.sock_transparent {
            d[0] |= 1 << 0; // MV_XT_SOCKET_TRANSPARENT
        }
        if spec.sock_nowildcard {
            d[0] |= 1 << 1; // MV_XT_SOCKET_NOWILDCARD
        }
        let rev = if family == Family::V4 && d[0] == 0 {
            tx.socket_rev_plain
        } else {
            tx.socket_rev_flags
        };
        if rev < 0 {
            return Err(rev);
        }
        if rev == 0 {
            add_match(&mut b, "socket", 0, &[]);
        } else {
            add_match(&mut b, "socket", rev as u8, &d);
        }
    }

    if let Some(mac) = &spec.mac {
        let Some(parsed) = addr::parse_mac(mac) else {
            return Err(-EINVAL);
        };
        let mut d = [0u8; 12];
        d[..6].copy_from_slice(&parsed);
        wire::wr32(&mut d, 8, u32::from(spec.mac_inv));
        add_match(&mut b, "mac", 0, &d);
    }

    if spec.quota_on {
        let mut d = [0u8; 24];
        wire::wr64(&mut d, 8, spec.quota);
        add_match(&mut b, "quota", 0, &d);
    }

    let toff = b.len();
    let mut jump: Option<String> = None;
    match spec.target {
        Target::Accept | Target::Drop | Target::Return | Target::Jump => {
            let mut verdict = match spec.target {
                Target::Accept => V_ACCEPT,
                Target::Drop => V_DROP,
                _ => V_RETURN,
            };
            if spec.target == Target::Jump {
                let Some(chain_name) = &spec.jump_chain else {
                    return Err(-EINVAL);
                };
                let Some(ci) = find_chain(&tx.chains, chain_name) else {
                    return Err(-ENOENT);
                };
                if tx.chains[ci].hook >= 0 {
                    return Err(-ENOENT);
                }
                jump = Some(tx.chains[ci].name.clone());
                verdict = 0;
            }
            add_target(&mut b, "", 0, &verdict.to_le_bytes());
        }
        Target::Count => {
            add_target(&mut b, "", 0, &0i32.to_le_bytes());
        }
        Target::Mark => {
            let mut d = [0u8; 8];
            wire::wr32(&mut d, 0, spec.set_mark);
            wire::wr32(
                &mut d,
                4,
                if spec.set_mask != 0 {
                    spec.set_mask
                } else {
                    0xffff_ffff
                },
            );
            add_target(&mut b, "MARK", 2, &d);
        }
        Target::Reject => {
            let with: i32 = match family {
                Family::V4 => {
                    if spec.reject_with == RejectWith::TcpReset {
                        7 // IPT_TCP_RESET
                    } else {
                        3 // IPT_ICMP_PORT_UNREACHABLE
                    }
                }
                Family::V6 => match spec.reject_with {
                    RejectWith::NoRoute => 0,  // IP6T_ICMP6_NO_ROUTE
                    RejectWith::TcpReset => 6, // IP6T_TCP_RESET
                    RejectWith::Default => 4,  // IP6T_ICMP6_PORT_UNREACH
                },
            };
            add_target(&mut b, "REJECT", 0, &with.to_le_bytes());
        }
        Target::Tcpmss => {
            add_target(&mut b, "TCPMSS", 0, &spec.mss.to_le_bytes());
        }
        Target::Dnat => {
            if family != Family::V4 {
                return Err(-EINVAL);
            }
            let Some(dnat_to) = &spec.dnat_to else {
                return Err(-EINVAL);
            };
            let Some(ip) = addr::parse_ipv4(dnat_to) else {
                return Err(-EINVAL);
            };
            let mut d = [0u8; 24];
            wire::wr32(&mut d, 0, 1); // rangesize
            wire::wr32(&mut d, 4, 1); // NF_NAT_RANGE_MAP_IPS
            d[8..12].copy_from_slice(&ip);
            d[12..16].copy_from_slice(&ip);
            add_target(&mut b, "DNAT", 0, &d);
        }
        Target::Redirect => {
            if family != Family::V4 {
                return Err(-EINVAL);
            }
            let mut d = [0u8; 24];
            wire::wr32(&mut d, 0, 1);
            add_target(&mut b, "REDIRECT", 0, &d);
        }
        Target::Tproxy => {
            if (spec.proto != proto::TCP && spec.proto != proto::UDP) || spec.tproxy_port == 0 {
                return Err(-EINVAL);
            }
            let mask = if spec.set_mask != 0 {
                spec.set_mask
            } else if spec.set_mark != 0 {
                0xffff_ffff
            } else {
                0
            };
            let val = spec.set_mark & mask;
            let mut rev = 1;
            if family == Family::V4 {
                rev = tx.tproxy_rev;
                if rev < 0 {
                    return Err(rev);
                }
            }
            if rev == 0 {
                let mut d = [0u8; 16]; // mv_xt_tproxy_info_v0
                wire::wr32(&mut d, 0, mask);
                wire::wr32(&mut d, 4, val);
                if let Some(ip) = spec.tproxy_ip.as_deref().filter(|s| !s.is_empty()) {
                    let Some(parsed) = addr::parse_ipv4(ip) else {
                        return Err(-EINVAL);
                    };
                    d[8..12].copy_from_slice(&parsed);
                }
                d[12..14].copy_from_slice(&spec.tproxy_port.to_be_bytes());
                add_target(&mut b, "TPROXY", 0, &d);
            } else {
                let mut d = [0u8; 28]; // mv_xt_tproxy_info_v1
                wire::wr32(&mut d, 0, mask);
                wire::wr32(&mut d, 4, val);
                if let Some(ip) = spec.tproxy_ip.as_deref().filter(|s| !s.is_empty()) {
                    if family == Family::V4 {
                        let Some(parsed) = addr::parse_ipv4(ip) else {
                            return Err(-EINVAL);
                        };
                        d[8..12].copy_from_slice(&parsed);
                    } else {
                        let Some(parsed) = addr::parse_ipv6(ip) else {
                            return Err(-EINVAL);
                        };
                        d[8..24].copy_from_slice(&parsed);
                    }
                }
                d[24..26].copy_from_slice(&spec.tproxy_port.to_be_bytes());
                add_target(&mut b, "TPROXY", (rev as u8).max(1), &d);
            }
        }
        Target::Unset => return Err(-EINVAL),
    }

    let blen = b.len() as u16;
    wire::wr16(&mut b, layout.target_offset, toff as u16);
    wire::wr16(&mut b, layout.next_offset, blen);
    let fall = spec.target == Target::Count;
    Ok(XRule {
        b,
        jump,
        fall,
        src_off: 0,
        src_idx: -1,
        zero: false,
    })
}

pub(crate) fn rule_eq(family: Family, a: &XRule, b: &XRule) -> bool {
    let layout = family.layout();
    if a.len() != b.len() || a.jump != b.jump || a.fall != b.fall {
        return false;
    }
    if a.b[..layout.ip_size] != b.b[..layout.ip_size] {
        return false;
    }
    if wire::rd16(&a.b, layout.target_offset) != wire::rd16(&b.b, layout.target_offset) {
        return false;
    }
    a.b[layout.hdr..] == b.b[layout.hdr..]
}

// ================================================================ mutators

pub(crate) fn do_new(tx: &mut IptTx, name: &str) -> i32 {
    if name.len() >= wire::XT_FUNCTION_MAXNAMELEN - 1 {
        return -EINVAL;
    }
    if find_chain(&tx.chains, name).is_some() {
        return -EEXIST;
    }
    add_chain(&mut tx.chains, name, -1);
    0
}

pub(crate) fn do_flush(tx: &mut IptTx, name: &str) -> i32 {
    let Some(ci) = find_chain(&tx.chains, name) else {
        return -ENOENT;
    };
    tx.chains[ci].rules.clear();
    0
}

pub(crate) fn do_delchain(tx: &mut IptTx, name: &str) -> i32 {
    let Some(ci) = find_chain(&tx.chains, name) else {
        return -ENOENT;
    };
    if tx.chains[ci].hook >= 0 {
        return -EINVAL;
    }
    if !tx.chains[ci].rules.is_empty() {
        return -ENOTEMPTY;
    }
    let target = tx.chains[ci].name.clone();
    for chain in &tx.chains {
        for rule in &chain.rules {
            if rule.jump.as_deref() == Some(target.as_str()) {
                return -EMFILE;
            }
        }
    }
    tx.chains.remove(ci);
    0
}

pub(crate) fn do_add(tx: &mut IptTx, chain: &str, pos: i32, spec: &IptSpec) -> i32 {
    let Some(ci) = find_chain(&tx.chains, chain) else {
        return -ENOENT;
    };
    match build_rule(tx, spec) {
        Ok(rule) => {
            let nr = tx.chains[ci].rules.len();
            let at = if pos < 0 || pos as usize > nr {
                nr
            } else {
                pos as usize
            };
            tx.chains[ci].rules.insert(at, rule);
            0
        }
        Err(rc) => rc,
    }
}

pub(crate) fn do_find(tx: &IptTx, chain: &str, spec: &IptSpec) -> Result<(usize, usize), i32> {
    let ci = find_chain(&tx.chains, chain).ok_or(-ENOENT)?;
    let rule = build_rule(tx, spec)?;
    for (index, existing) in tx.chains[ci].rules.iter().enumerate() {
        if rule_eq(tx.family, existing, &rule) {
            return Ok((ci, index));
        }
    }
    Err(-ENOENT)
}

pub(crate) fn do_del(tx: &mut IptTx, chain: &str, spec: &IptSpec) -> i32 {
    match do_find(tx, chain, spec) {
        Ok((ci, index)) => {
            tx.chains[ci].rules.remove(index);
            0
        }
        Err(rc) => rc,
    }
}

fn rule_bytes(family: Family, rule: &XRule) -> u64 {
    if rule.zero {
        return 0;
    }
    wire::rd64(&rule.b, family.layout().counters_offset + 8)
}

pub(crate) fn do_dedup_chain(tx: &mut IptTx, name: &str) -> i32 {
    let Some(ci) = find_chain(&tx.chains, name) else {
        return -ENOENT;
    };
    let family = tx.family;
    let mut removed = 0;
    let mut i = 0usize;
    while i < tx.chains[ci].rules.len() {
        let mut j = i + 1;
        while j < tx.chains[ci].rules.len() {
            let equal = rule_eq(family, &tx.chains[ci].rules[i], &tx.chains[ci].rules[j]);
            if !equal {
                j += 1;
                continue;
            }
            let left = rule_bytes(family, &tx.chains[ci].rules[i]);
            let right = rule_bytes(family, &tx.chains[ci].rules[j]);
            if right > left {
                tx.chains[ci].rules.swap(i, j);
            }
            tx.chains[ci].rules.remove(j);
            removed += 1;
        }
        i += 1;
    }
    if removed > 0 {
        0
    } else {
        -ENOENT
    }
}

pub(crate) fn do_dedup_rule(tx: &mut IptTx, chain: &str, spec: &IptSpec) -> i32 {
    let Some(ci) = find_chain(&tx.chains, chain) else {
        return -ENOENT;
    };
    let rule = match build_rule(tx, spec) {
        Ok(rule) => rule,
        Err(rc) => return rc,
    };
    let family = tx.family;
    let mut removed = 0;
    let mut seen = 0;
    let mut i = 0usize;
    while i < tx.chains[ci].rules.len() {
        if !rule_eq(family, &tx.chains[ci].rules[i], &rule) {
            i += 1;
            continue;
        }
        if seen == 0 {
            seen += 1;
            i += 1;
            continue;
        }
        tx.chains[ci].rules.remove(i);
        removed += 1;
    }
    if removed > 0 {
        0
    } else {
        -ENOENT
    }
}

pub(crate) fn do_zero(tx: &mut IptTx, name: &str) -> i32 {
    let Some(ci) = find_chain(&tx.chains, name) else {
        return -ENOENT;
    };
    for rule in &mut tx.chains[ci].rules {
        rule.zero = true;
    }
    0
}

fn rule_addr(family: Family, rule: &XRule, dst: bool) -> String {
    match family {
        Family::V4 => {
            let (addr_off, mask_off) = if dst { (4, 12) } else { (0, 8) };
            if rule.b[mask_off..mask_off + 4].iter().any(|&b| b != 0) {
                addr::format_ipv4(&rule.b[addr_off..addr_off + 4])
            } else {
                String::new()
            }
        }
        Family::V6 => {
            let (addr_off, mask_off) = if dst { (16, 48) } else { (0, 32) };
            if rule.b[mask_off..mask_off + 16].iter().any(|&b| b != 0) {
                addr::format_ipv6(&rule.b[addr_off..addr_off + 16])
            } else {
                String::new()
            }
        }
    }
}

pub(crate) fn do_zero_addr(tx: &mut IptTx, name: &str, src: &str, dst: bool) -> i32 {
    let Some(ci) = find_chain(&tx.chains, name) else {
        return -ENOENT;
    };
    let Some(raw) = addr::parse_ip(tx.family, src) else {
        return -EINVAL;
    };
    let want = addr::format_ip(tx.family, &raw);
    let family = tx.family;
    let mut n = 0;
    for rule in &mut tx.chains[ci].rules {
        let have = rule_addr(family, rule, dst);
        if !have.is_empty() && have == want {
            rule.zero = true;
            n += 1;
        }
    }
    if n > 0 {
        0
    } else {
        -ENOENT
    }
}

pub(crate) fn do_purge_group(tx: &mut IptTx, name: &str, dst: bool) -> i32 {
    let Some(ci) = find_chain(&tx.chains, name) else {
        return -ENOENT;
    };
    let family = tx.family;
    let mut n = 0;
    let mut i = 0usize;
    while i < tx.chains[ci].rules.len() {
        let have = rule_addr(family, &tx.chains[ci].rules[i], dst);
        if !have.is_empty() && addr::is_group_addr(family, &have) {
            tx.chains[ci].rules.remove(i);
            n += 1;
        } else {
            i += 1;
        }
    }
    if n > 0 {
        0
    } else {
        -ENOENT
    }
}

fn rule_is_drop(family: Family, rule: &XRule) -> bool {
    if rule.fall || rule.jump.is_some() {
        return false;
    }
    let layout = family.layout();
    let Some(name) = target_name(&rule.b, layout) else {
        return false;
    };
    if !name.is_empty() {
        return false;
    }
    let toff = wire::rd16(&rule.b, layout.target_offset) as usize;
    if toff + EXT_HEADER_SIZE + 4 > rule.b.len() {
        return false;
    }
    wire::rd32s(&rule.b, toff + EXT_HEADER_SIZE) == V_DROP
}

pub(crate) fn do_del_mac(tx: &mut IptTx, name: &str, mac: &str) -> i32 {
    let Some(ci) = find_chain(&tx.chains, name) else {
        return -ENOENT;
    };
    let Some(want) = addr::parse_mac(mac) else {
        return -EINVAL;
    };
    let family = tx.family;
    let mut n = 0;
    let mut i = 0usize;
    while i < tx.chains[ci].rules.len() {
        let matched = wire::find_match(&tx.chains[ci].rules[i].b, family, "mac")
            .is_some_and(|data| data.len() >= 6 && data[..6] == want[..]);
        if matched {
            tx.chains[ci].rules.remove(i);
            n += 1;
        } else {
            i += 1;
        }
    }
    if n > 0 {
        0
    } else {
        -ENOENT
    }
}

// ========================================================== stats queries

impl IptTx {
    /// Fills up to `max` rule stats in chain order (`ipt_chain_stats`).
    ///
    /// `stats.total` is the number of rules in the chain and may exceed
    /// `stats.rules.len()`. Pass `max = 0` to just count.
    pub fn chain_stats(&self, chain: &str, max: usize) -> Result<ChainStats, i32> {
        let ci = find_chain(&self.chains, chain).ok_or(-ENOENT)?;
        let rules = &self.chains[ci].rules;
        let count = rules.len().min(max);
        let mut out = Vec::with_capacity(count);
        for rule in rules.iter().take(count) {
            let (pkts, bytes) = wire::read_counters(&rule.b, self.family);
            let mut stat = RuleStat {
                pkts,
                bytes,
                ..RuleStat::default()
            };
            match self.family {
                Family::V4 => {
                    stat.any = rule.b[8..12].iter().all(|&b| b == 0);
                    if !stat.any {
                        stat.src = addr::format_ipv4(&rule.b[0..4]);
                    }
                    stat.any_dst = rule.b[12..16].iter().all(|&b| b == 0);
                    if !stat.any_dst {
                        stat.dst = addr::format_ipv4(&rule.b[4..8]);
                    }
                }
                Family::V6 => {
                    stat.any = rule.b[32..48].iter().all(|&b| b == 0);
                    if !stat.any {
                        stat.src = addr::format_ipv6(&rule.b[0..16]);
                    }
                    stat.any_dst = rule.b[48..64].iter().all(|&b| b == 0);
                    if !stat.any_dst {
                        stat.dst = addr::format_ipv6(&rule.b[16..32]);
                    }
                }
            }
            out.push(stat);
        }
        Ok(ChainStats {
            total: rules.len(),
            rules: out,
        })
    }

    /// One entry per distinct MAC found in the chain's rules (`ipt_chain_macs`).
    pub fn chain_macs(&self, chain: &str, max: usize) -> Result<Vec<MacStat>, i32> {
        let ci = find_chain(&self.chains, chain).ok_or(-ENOENT)?;
        let mut out: Vec<MacStat> = Vec::new();
        for rule in &self.chains[ci].rules {
            let Some(data) = wire::find_match(&rule.b, self.family, "mac") else {
                continue;
            };
            if data.len() < 6 {
                continue;
            }
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&data[..6]);
            let text = addr::format_mac(&mac);
            let k = match out.iter().position(|stat| stat.mac == text) {
                Some(k) => k,
                None => {
                    if out.len() >= max {
                        continue;
                    }
                    out.push(MacStat {
                        mac: text,
                        ..MacStat::default()
                    });
                    out.len() - 1
                }
            };
            if let Some(quota) = wire::find_match(&rule.b, self.family, "quota") {
                out[k].quota = true;
                if quota.len() >= 16 {
                    out[k].quota_left = wire::rd64(quota, 8);
                }
            } else if rule_is_drop(self.family, rule) {
                out[k].drop = true;
            }
        }
        Ok(out)
    }
}
