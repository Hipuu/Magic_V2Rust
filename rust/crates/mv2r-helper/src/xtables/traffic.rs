//! Xtables-facing image building from `traffic.c`: hotspot per-client
//! counter chains, legacy hook cleanup, and per-device block/quota control.
//!
//! The traffic daemon around it (sysfs reads, netlink neighbour queries,
//! state/report files, `traffic_poll`) is not part of this unit; these
//! functions only build and edit the mangle-table chains and rules exactly as
//! `traffic.c` does.

use std::fmt::Write as _;

use super::addr;
use super::errno::*;
use super::{Family, IptSpec, IptTx, Kernel, MacStat, RuleStat, Target};

pub const TUN_NAME: &str = "xraytun0";
pub const TM_CHAIN: &str = "MV2R_HS_UP";
pub const RX_CHAIN: &str = "MV2R_HS_DN";
pub const OLD_TM_CHAIN: &str = "MV2R_TRAFFIC";
pub const OLD_RX_CHAIN: &str = "MV2R_TRAFFIC_RX";
pub const CTL_CHAIN: &str = "MV2R_TRAFFIC_CTL";
pub const CTL_MAX: usize = 64;
pub const TM_MAX_RULES: i32 = 200;
pub const NUD_INCOMPLETE: u32 = 0x01;
pub const NUD_FAILED: u32 = 0x20;

fn jump(chain: &str) -> IptSpec {
    IptSpec {
        target: Target::Jump,
        jump_chain: Some(chain.to_string()),
        ..IptSpec::default()
    }
}

/// `-j MV2R_HS_UP` hook in PREROUTING.
pub fn up_hook() -> IptSpec {
    jump(TM_CHAIN)
}

/// `-j MV2R_HS_DN` hook in POSTROUTING.
pub fn dn_hook() -> IptSpec {
    jump(RX_CHAIN)
}

/// Legacy pre-hotspot hook: `-o xraytun0 -j MV2R_TRAFFIC`.
pub fn old_up_hook() -> IptSpec {
    IptSpec {
        out_if: Some(TUN_NAME.to_string()),
        ..jump(OLD_TM_CHAIN)
    }
}

/// Legacy pre-hotspot hook: `-i xraytun0 -j MV2R_TRAFFIC_RX`.
pub fn old_rx_hook() -> IptSpec {
    IptSpec {
        in_if: Some(TUN_NAME.to_string()),
        ..jump(OLD_RX_CHAIN)
    }
}

/// `-j MV2R_TRAFFIC_CTL` hook in FORWARD.
pub fn ctl_hook() -> IptSpec {
    jump(CTL_CHAIN)
}

/// A hotspot / LAN client on one interface (`tm_client` in `traffic.c`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficClient {
    pub ip: String,
    pub iface: String,
}

/// One neighbour-table entry (`nl_neigh` in `traffic.c`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbour {
    pub addr: String,
    pub mac: Option<[u8; 6]>,
    pub state: u32,
    pub ifindex: u32,
}

/// Normalises `"AA:bb:..."` to lowercase and rejects non-unicast MACs
/// (`mac_norm` in `traffic.c`). The multicast bit is the low bit of the
/// first octet.
pub fn mac_norm(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    if bytes.len() != 17 {
        return None;
    }
    let mut out = String::with_capacity(17);
    for (i, &byte) in bytes.iter().enumerate() {
        if i % 3 == 2 {
            if byte != b':' {
                return None;
            }
            out.push(':');
        } else if byte.is_ascii_hexdigit() {
            out.push((byte as char).to_ascii_lowercase());
        } else {
            return None;
        }
    }
    let first = u8::from_str_radix(&out[..2], 16).ok()?;
    if first & 1 != 0 {
        return None;
    }
    Some(out)
}

/// Whether an address is multicast (`224.0.0.0/4`, `ff00::/8`) or the IPv4
/// limited broadcast (`is_group_addr` in `traffic.c`).
pub fn is_group_addr(family: Family, addr_text: &str) -> bool {
    addr::is_group_addr(family, addr_text)
}

fn is_link_local6(text: &str) -> bool {
    match addr::parse_ipv6(text) {
        Some(bytes) => bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80,
        None => true, // unparsable: never a source
    }
}

/// Selects client addresses from neighbour entries (`collect_clients`):
/// entries with a MAC, not INCOMPLETE/FAILED, not IPv6 link-local, not
/// multicast/broadcast, and on an interface that can hold clients (not `lo`,
/// not the tun, not the upstream).
pub fn collect_clients<F>(
    family: Family,
    neighbours: &[Neighbour],
    upstream: &str,
    mut ifname: F,
) -> Vec<TrafficClient>
where
    F: FnMut(u32) -> Option<String>,
{
    let mut out = Vec::new();
    for entry in neighbours {
        let Some(mac) = entry.mac else {
            continue;
        };
        if entry.state & (NUD_INCOMPLETE | NUD_FAILED) != 0 {
            continue;
        }
        if family == Family::V6 && is_link_local6(&entry.addr) {
            continue;
        }
        if is_group_addr(family, &entry.addr) || (mac[0] & 1) != 0 {
            continue;
        }
        let Some(ifn) = ifname(entry.ifindex) else {
            continue;
        };
        if ifn.is_empty()
            || ifn == "lo"
            || ifn == TUN_NAME
            || (!upstream.is_empty() && ifn == upstream)
        {
            continue;
        }
        out.push(TrafficClient {
            ip: entry.addr.clone(),
            iface: ifn,
        });
    }
    out
}

/// Distinct unicast MACs from the neighbour table (`known_macs` in
/// `traffic.c`), used by the default traffic limit.
pub fn known_macs(neighbours: &[Neighbour]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for entry in neighbours {
        let Some(mac) = entry.mac else {
            continue;
        };
        if entry.state & (NUD_INCOMPLETE | NUD_FAILED) != 0 {
            continue;
        }
        let zero = mac.iter().all(|&b| b == 0);
        if !zero && (mac[0] & 1) == 0 {
            let text = addr::format_mac(&mac);
            if !out.contains(&text) {
                out.push(text);
            }
        }
    }
    out
}

/// Rule counts after installing traffic chains (`nrules` / `nrx`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrafficCounts {
    pub nrules: i32,
    pub nrx: i32,
}

/// Result of one family's chain pass (`family_pass` without the file I/O).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FamilyPass {
    pub counts: TrafficCounts,
    pub upload: Vec<RuleStat>,
    pub download: Vec<RuleStat>,
}

/// Removes what pre-hotspot builds left behind (tun-based hooks and chains).
pub fn drop_legacy(tx: &mut IptTx) {
    let uh = old_up_hook();
    while tx.delete("POSTROUTING", &uh) == 0 {}
    let rh = old_rx_hook();
    while tx.delete("FORWARD", &rh) == 0 {}
    while tx.delete("INPUT", &rh) == 0 {}
    let _ = tx.flush_chain(OLD_TM_CHAIN);
    let _ = tx.delete_chain(OLD_TM_CHAIN);
    let _ = tx.flush_chain(OLD_RX_CHAIN);
    let _ = tx.delete_chain(OLD_RX_CHAIN);
}

/// Makes the chains and hooks exist, collapses duplicates, purges multicast
/// rules and adds missing per-client counter rules.
pub fn install_traffic_rules(tx: &mut IptTx, clients: &[TrafficClient]) -> TrafficCounts {
    drop_legacy(tx);
    let _ = tx.new_chain(TM_CHAIN);
    let uh = up_hook();
    if tx.check("PREROUTING", &uh) != 0 {
        let _ = tx.insert("PREROUTING", 1, &uh);
    }
    let _ = tx.new_chain(RX_CHAIN);
    let dh = dn_hook();
    if tx.check("POSTROUTING", &dh) != 0 {
        let _ = tx.insert("POSTROUTING", 1, &dh);
    }

    // Self-heal: a copy of a counter-only rule counts every packet again.
    let _ = tx.dedup_rule("PREROUTING", &uh);
    let _ = tx.dedup_rule("POSTROUTING", &dh);
    let _ = tx.dedup_chain(TM_CHAIN);
    let _ = tx.dedup_chain(RX_CHAIN);

    // Older builds installed counter rules for multicast groups too.
    let _ = tx.purge_group(TM_CHAIN, false);
    let _ = tx.purge_group(RX_CHAIN, true);

    let mut nrules = tx
        .chain_stats(TM_CHAIN, 0)
        .map(|s| s.total as i32)
        .unwrap_or(-1);
    let mut nrx = tx
        .chain_stats(RX_CHAIN, 0)
        .map(|s| s.total as i32)
        .unwrap_or(-1);
    if nrules < 0 {
        nrules = 0;
    }
    if nrx < 0 {
        nrx = 0;
    }

    for client in clients {
        let up = IptSpec {
            in_if: Some(client.iface.clone()),
            src: Some(client.ip.clone()),
            target: Target::Count,
            ..IptSpec::default()
        };
        if tx.check(TM_CHAIN, &up) != 0 && nrules < TM_MAX_RULES && tx.append(TM_CHAIN, &up) == 0 {
            nrules += 1;
        }
        let down = IptSpec {
            out_if: Some(client.iface.clone()),
            dst: Some(client.ip.clone()),
            target: Target::Count,
            ..IptSpec::default()
        };
        if tx.check(RX_CHAIN, &down) != 0 && nrx < TM_MAX_RULES && tx.append(RX_CHAIN, &down) == 0 {
            nrx += 1;
        }
    }
    TrafficCounts { nrules, nrx }
}

/// One family's chain pass: install the rules, collect used interfaces and
/// read the counters of the upload/download chains.
pub fn family_pass(
    tx: &mut IptTx,
    clients: &[TrafficClient],
    ifaces: &mut Vec<String>,
) -> FamilyPass {
    let counts = install_traffic_rules(tx, clients);
    for client in clients {
        if !ifaces.contains(&client.iface) && ifaces.len() < 8 {
            ifaces.push(client.iface.clone());
        }
    }
    let cap = (TM_MAX_RULES + 8) as usize;
    let upload = tx
        .chain_stats(TM_CHAIN, cap)
        .map(|s| s.rules)
        .unwrap_or_default();
    let download = tx
        .chain_stats(RX_CHAIN, cap)
        .map(|s| s.rules)
        .unwrap_or_default();
    FamilyPass {
        counts,
        upload,
        download,
    }
}

/// Removes our hooks, chains and legacy leftovers (`traffic_remove`).
pub fn remove_traffic_rules(tx: &mut IptTx) {
    let uh = up_hook();
    while tx.delete("PREROUTING", &uh) == 0 {}
    let dh = dn_hook();
    while tx.delete("POSTROUTING", &dh) == 0 {}
    let _ = tx.flush_chain(TM_CHAIN);
    let _ = tx.delete_chain(TM_CHAIN);
    let _ = tx.flush_chain(RX_CHAIN);
    let _ = tx.delete_chain(RX_CHAIN);
    drop_legacy(tx);
}

/// Zeroes the counters of both traffic chains (`traffic_reset`).
pub fn reset_traffic_counters(tx: &mut IptTx) {
    let _ = tx.zero_chain(TM_CHAIN);
    let _ = tx.zero_chain(RX_CHAIN);
}

// =========================================================== device control

/// Persistent block / limit state (`ctl_state` in `traffic.c`), keyed by
/// normalised MAC address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtlState {
    pub blocked: Vec<String>,
    pub limits: Vec<(String, u64)>,
    /// Limit for every known device without its own, 0 = none.
    pub all: u64,
}

/// What a MAC should be: untouched, blocked, or limited to `u64` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CtlWant {
    Untouched,
    Blocked,
    Limited(u64),
}

/// Side effect of [`ctl_cmd`] on the kernel chains.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CtlAction {
    Apply {
        refresh: Option<String>,
        refresh_default: bool,
    },
    ResetMac {
        mac: String,
    },
}

impl CtlState {
    /// Parses the `traffic_ctl` state file contents (`ctl_load`).
    pub fn load(text: &str) -> Self {
        let mut state = CtlState::default();
        for line in text.lines() {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if tokens.is_empty() {
                continue;
            }
            if tokens[0] == "B" && tokens.len() >= 2 {
                if let Some(mac) = mac_norm(tokens[1]) {
                    if state.blocked.len() < CTL_MAX {
                        state.blocked.push(mac);
                    }
                    continue;
                }
            }
            if tokens.len() >= 3 && tokens[0] == "L" {
                let mac = tokens[1];
                let Ok(value) = tokens[2].parse::<u64>() else {
                    continue;
                };
                if mac == "*" {
                    state.all = value;
                } else if let Some(normalized) = mac_norm(mac) {
                    if state.limits.len() < CTL_MAX {
                        state.limits.push((normalized, value));
                    }
                }
            }
        }
        state
    }

    /// Renders the state in the `traffic_ctl` / `ctl_print_state` format.
    pub fn save(&self) -> String {
        let mut out = String::new();
        for mac in &self.blocked {
            let _ = writeln!(out, "B {mac}");
        }
        for (mac, bytes) in &self.limits {
            let _ = writeln!(out, "L {mac} {bytes}");
        }
        if self.all != 0 {
            let _ = writeln!(out, "L * {}", self.all);
        }
        out
    }

    /// Index of a normalised MAC in `blocked`.
    pub fn blocked_idx(&self, mac: &str) -> Option<usize> {
        self.blocked.iter().position(|m| m == mac)
    }

    /// Index of a normalised MAC in `limits`.
    pub fn lim_idx(&self, mac: &str) -> Option<usize> {
        self.limits.iter().position(|(m, _)| m == mac)
    }

    /// What `mac` (normalised) should be under this state.
    pub fn want(&self, mac: &str) -> CtlWant {
        if self.blocked_idx(mac).is_some() {
            return CtlWant::Blocked;
        }
        if let Some(index) = self.lim_idx(mac) {
            return CtlWant::Limited(self.limits[index].1);
        }
        CtlWant::Untouched
    }

    /// Adds a blocked device (idempotent). Returns `0`, `-EINVAL`, `-ENOSPC`.
    pub fn block(&mut self, input: &str) -> i32 {
        let Some(mac) = mac_norm(input) else {
            return -EINVAL;
        };
        if self.blocked_idx(&mac).is_none() {
            if self.blocked.len() >= CTL_MAX {
                return -ENOSPC;
            }
            self.blocked.push(mac);
        }
        0
    }

    /// Removes a blocked device. Returns `0` or `-EINVAL`.
    pub fn unblock(&mut self, input: &str) -> i32 {
        let Some(mac) = mac_norm(input) else {
            return -EINVAL;
        };
        if let Some(index) = self.blocked_idx(&mac) {
            self.blocked.remove(index);
        }
        0
    }

    /// Sets (`bytes > 0`) or removes (`bytes == 0`) a per-device limit.
    pub fn set_limit(&mut self, input: &str, bytes: u64) -> i32 {
        let Some(mac) = mac_norm(input) else {
            return -EINVAL;
        };
        let existing = self.lim_idx(&mac);
        if bytes == 0 {
            if let Some(index) = existing {
                self.limits.remove(index);
            }
            return 0;
        }
        if let Some(index) = existing {
            self.limits[index].1 = bytes;
        } else {
            if self.limits.len() >= CTL_MAX {
                return -ENOSPC;
            }
            self.limits.push((mac, bytes));
        }
        0
    }

    /// Sets the limit for every device without its own (`0` = none).
    pub fn set_limit_all(&mut self, bytes: u64) {
        self.all = bytes;
    }
}

fn digits_only(text: &str) -> bool {
    !text.is_empty() && text.len() <= 18 && text.bytes().all(|b| b.is_ascii_digit())
}

/// Parses and applies one control command to `state`, returning the chain
/// refresh the caller must run (`traffic_ctl_cmd` without file I/O).
///
/// Verbs: `block <mac>`, `unblock <mac>`, `limit <mac> <bytes>`,
/// `limit_all <bytes>`, `reset_mac <mac>`. Bytes 0 removes a limit.
pub fn ctl_cmd(state: &mut CtlState, cmd: &str) -> Result<CtlAction, i32> {
    let mut tokens = cmd.split_whitespace();
    let Some(verb_raw) = tokens.next() else {
        return Err(-EINVAL);
    };
    let verb = addr::c_trunc(verb_raw, 24);
    let Some(a1_raw) = tokens.next() else {
        return Err(-EINVAL);
    };
    let a1 = addr::c_trunc(a1_raw, 40);
    let a2 = tokens.next().map(|s| addr::c_trunc(s, 40));
    let n = if a2.is_some() { 3 } else { 2 };

    if verb == "limit_all" {
        if n != 2 || !digits_only(&a1) {
            return Err(-EINVAL);
        }
        let bytes: u64 = a1.parse().map_err(|_| -EINVAL)?;
        state.all = bytes;
        return Ok(CtlAction::Apply {
            refresh: None,
            refresh_default: true,
        });
    }
    let Some(mac) = mac_norm(&a1) else {
        return Err(-EINVAL);
    };

    if verb == "block" {
        if n != 2 {
            return Err(-EINVAL);
        }
        if state.blocked_idx(&mac).is_none() {
            if state.blocked.len() >= CTL_MAX {
                return Err(-ENOSPC);
            }
            state.blocked.push(mac);
        }
        Ok(CtlAction::Apply {
            refresh: None,
            refresh_default: false,
        })
    } else if verb == "unblock" {
        if n != 2 {
            return Err(-EINVAL);
        }
        if let Some(index) = state.blocked_idx(&mac) {
            state.blocked.remove(index);
        }
        Ok(CtlAction::Apply {
            refresh: None,
            refresh_default: false,
        })
    } else if verb == "limit" {
        let Some(a2) = a2 else {
            return Err(-EINVAL);
        };
        if n != 3 || !digits_only(&a2) {
            return Err(-EINVAL);
        }
        let bytes: u64 = a2.parse().map_err(|_| -EINVAL)?;
        let existing = state.lim_idx(&mac);
        if bytes == 0 {
            if let Some(index) = existing {
                state.limits.remove(index);
            }
        } else if let Some(index) = existing {
            state.limits[index].1 = bytes;
        } else {
            if state.limits.len() >= CTL_MAX {
                return Err(-ENOSPC);
            }
            state.limits.push((mac.clone(), bytes));
        }
        Ok(CtlAction::Apply {
            refresh: Some(mac),
            refresh_default: false,
        })
    } else if verb == "reset_mac" {
        if n != 2 {
            return Err(-EINVAL);
        }
        Ok(CtlAction::ResetMac { mac })
    } else {
        Err(-EINVAL)
    }
}

/// One family: makes the control chain and FORWARD hook exist and brings the
/// rules in line with `state` (`ctl_family`). Returns the resulting
/// `chain_macs` snapshot (the source of the `Q` quota report lines).
///
/// `refresh`: that device's rules are rebuilt from scratch (fresh quota).
/// `refresh_default`: devices that only have the default limit are rebuilt
/// too. `known`: MACs seen on the neighbour table (the default limit applies
/// to them).
pub fn ctl_family(
    tx: &mut IptTx,
    state: &CtlState,
    known: &[String],
    refresh: Option<&str>,
    refresh_default: bool,
) -> Vec<MacStat> {
    let _ = tx.new_chain(CTL_CHAIN);
    let hook = ctl_hook();
    if tx.check("FORWARD", &hook) != 0 {
        let _ = tx.insert("FORWARD", 1, &hook);
    }
    let _ = tx.dedup_rule("FORWARD", &hook);

    if let Some(mac) = refresh {
        let _ = tx.delete_mac(CTL_CHAIN, mac);
    }
    let have = tx.chain_macs(CTL_CHAIN, CTL_MAX * 2).unwrap_or_default();

    // Wanted set: explicit blocked / limited + known devices under the default limit.
    let mut wants: Vec<(String, u8, u64)> = Vec::new();
    for mac in &state.blocked {
        if wants.len() < CTL_MAX * 2 {
            wants.push((mac.clone(), 1, 0));
        }
    }
    for (mac, bytes) in &state.limits {
        if wants.len() >= CTL_MAX * 2 {
            break;
        }
        if state.blocked_idx(mac).is_none() {
            wants.push((mac.clone(), 2, *bytes));
        }
    }
    if state.all != 0 {
        for mac in known {
            if wants.len() >= CTL_MAX * 2 {
                break;
            }
            if !wants.iter().any(|(want, _, _)| want == mac) {
                wants.push((mac.clone(), 2, state.all));
            }
        }
    }

    // Drop rules of devices that no longer match what they should be.
    for stat in &have {
        let w = wants.iter().position(|(mac, _, _)| *mac == stat.mac);
        let mut ok = match w {
            Some(j) => match wants[j].1 {
                1 => stat.drop && !stat.quota,
                2 => stat.quota,
                _ => false,
            },
            None => false,
        };
        let by_default = match w {
            Some(j) => wants[j].1 == 2 && state.lim_idx(&stat.mac).is_none(),
            None => false,
        };
        if ok && refresh_default && by_default {
            ok = false;
        }
        if !ok {
            let _ = tx.delete_mac(CTL_CHAIN, &stat.mac);
        }
    }

    let have = tx.chain_macs(CTL_CHAIN, CTL_MAX * 2).unwrap_or_default();
    for (mac, kind, limit) in &wants {
        if have.iter().any(|stat| stat.mac == *mac) {
            continue;
        }
        if *kind == 2 {
            let _ = tx.append(
                CTL_CHAIN,
                &IptSpec {
                    mac: Some(mac.clone()),
                    quota_on: true,
                    quota: *limit,
                    target: Target::Return,
                    ..IptSpec::default()
                },
            );
        }
        let _ = tx.append(
            CTL_CHAIN,
            &IptSpec {
                mac: Some(mac.clone()),
                target: Target::Drop,
                ..IptSpec::default()
            },
        );
    }
    tx.chain_macs(CTL_CHAIN, CTL_MAX * 2).unwrap_or_default()
}

/// One family's `ctl_apply` pass: begin a transaction, run [`ctl_family`] and
/// commit. Returns `(stats, commit_rc)`; on begin failure `(empty, err)`.
pub fn ctl_apply_family(
    kernel: &dyn Kernel,
    family: Family,
    state: &CtlState,
    known: &[String],
    refresh: Option<&str>,
    refresh_default: bool,
) -> (Vec<MacStat>, i32) {
    match IptTx::begin(kernel, family, "mangle") {
        Ok(mut tx) => {
            let stats = ctl_family(&mut tx, state, known, refresh, refresh_default);
            let rc = tx.commit(kernel);
            (stats, rc)
        }
        Err(rc) => (Vec::new(), rc),
    }
}

/// Removes the control hook and chain in one transaction (`traffic_ctl_remove`).
pub fn ctl_remove_tx(tx: &mut IptTx) {
    let hook = ctl_hook();
    while tx.delete("FORWARD", &hook) == 0 {}
    let _ = tx.flush_chain(CTL_CHAIN);
    let _ = tx.delete_chain(CTL_CHAIN);
}
