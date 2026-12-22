//! Userspace native xtables engine (legacy `IPT_SO_*` / `IP6T_SO_*` socket
//! interface), ported 1:1 from `native/jni/service/ipt.c` and `ipt.h`.
//!
//! The engine keeps a table in memory, lets a caller edit chains and rules
//! through an [`IptTx`] transaction, and replaces the kernel table atomically
//! with a single `store` (`IPT_SO_SET_REPLACE`). Rules are encoded with the
//! same byte layout the kernel ABI expects (little-endian, 8-byte aligned,
//! 64-bit counters).
//!
//! ```
//! use mv2r_helper::xtables::wire;
//! use mv2r_helper::xtables::{FakeKernel, Family, IptImage, IptSpec, IptTx, Target};
//!
//! // Seed a fake kernel with an empty table (just the ERROR terminator).
//! let entries = wire::make_error_entry(Family::V4, "ERROR");
//! let kernel = FakeKernel::new();
//! kernel.set_image(
//!     Family::V4,
//!     "filter",
//!     IptImage {
//!         valid_hooks: 0,
//!         num_entries: 1,
//!         size: entries.len() as u32,
//!         entries,
//!         ..IptImage::default()
//!     },
//! );
//! let mut tx = IptTx::begin(&kernel, Family::V4, "filter").unwrap();
//! assert_eq!(tx.new_chain("MY_CHAIN"), 0);
//! assert_eq!(
//!     tx.append("MY_CHAIN", &IptSpec { target: Target::Accept, ..Default::default() }),
//!     0
//! );
//! assert_eq!(tx.commit(&kernel), 0);
//! ```
//!
//! Error codes are negative Linux `errno` values (`-ENOENT`, `-EINVAL`, ...),
//! available from [`errno`].

/// `PROXY_MARK`: single dedicated fwmark bit 30 (`0x40000000`).
pub const PROXY_MARK: u32 = 0x4000_0000;

mod addr;
mod image;
mod kernel;
mod tx;

pub mod traffic;
pub mod wire;

pub use image::IptImage;
pub use kernel::{probe_match, probe_target, FakeKernel, Kernel};
pub use tx::{diagnose, IptTx};

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use kernel::LinuxKernel;

/// Negative Linux `errno` values used by the engine's return codes.
pub mod errno {
    pub const EPERM: i32 = 1;
    pub const ENOENT: i32 = 2;
    pub const EINTR: i32 = 4;
    pub const EIO: i32 = 5;
    pub const EAGAIN: i32 = 11;
    pub const ENOMEM: i32 = 12;
    pub const EACCES: i32 = 13;
    pub const EFAULT: i32 = 14;
    pub const EBUSY: i32 = 16;
    pub const EEXIST: i32 = 17;
    pub const ENODEV: i32 = 19;
    pub const EINVAL: i32 = 22;
    pub const EMFILE: i32 = 24;
    pub const ENOSPC: i32 = 28;
    pub const ENOTEMPTY: i32 = 39;
    pub const ELOOP: i32 = 40;
    pub const EPROTO: i32 = 71;
}

/// Protocol numbers accepted in [`IptSpec::proto`].
pub mod proto {
    pub const ICMP: i32 = 1;
    pub const TCP: i32 = 6;
    pub const UDP: i32 = 17;
    pub const ICMPV6: i32 = 58;
}

/// Address family of an xtables table (IPv4 or IPv6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    /// Linux `AF_INET` / `AF_INET6` numeric value.
    pub const fn raw(self) -> i32 {
        match self {
            Family::V4 => 2,
            Family::V6 => 10,
        }
    }

    /// Maps Linux `AF_INET` (2) / `AF_INET6` (10) to a family.
    pub const fn from_raw(raw: i32) -> Option<Self> {
        match raw {
            2 => Some(Family::V4),
            10 => Some(Family::V6),
            _ => None,
        }
    }
}

/// Rule target (`mv_target_t`).
///
/// [`Target::Unset`] is the zero value of the C enum (an omitted target); it
/// is rejected by rule building with `-EINVAL`, matching the C switch default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Target {
    #[default]
    Unset,
    Accept,
    Drop,
    Return,
    Jump,
    Mark,
    Reject,
    Tcpmss,
    Dnat,
    Redirect,
    /// mangle PREROUTING only (v4 + v6).
    Tproxy,
    /// No target: counter-only rule (the packet keeps walking the chain).
    Count,
}

/// `REJECT --reject-with` choice (`MVR_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RejectWith {
    /// IPv4: ICMP port unreachable; IPv6: ICMPv6 port unreachable.
    #[default]
    Default,
    TcpReset,
    /// IPv6 only: ICMPv6 no route (IPv4 falls back to port unreachable).
    NoRoute,
}

/// Rule specification (`ipt_spec`).
///
/// The defaults match the `IPT_SPEC(...)` macro: absent port ranges and TCP
/// flags are `-1`, every optional pointer is `None`, and `target` is
/// [`Target::Unset`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IptSpec {
    pub in_if: Option<String>,
    pub out_if: Option<String>,
    /// Trailing `+` in an interface name is a wildcard, as in iptables.
    pub in_inv: bool,
    pub out_inv: bool,
    /// IP protocol number, 0 = any.
    pub proto: i32,
    /// `"addr[/len]"`.
    pub src: Option<String>,
    pub dst: Option<String>,
    pub src_inv: bool,
    pub dst_inv: bool,
    /// Destination port range; `dport_lo < 0` means no port match.
    pub dport_lo: i32,
    pub dport_hi: i32,
    /// Source port range; `sport_lo < 0` means no port match.
    pub sport_lo: i32,
    pub sport_hi: i32,
    /// TCP flags match; `tcp_flags_mask < 0` means none.
    pub tcp_flags_mask: i32,
    pub tcp_flags_cmp: i32,
    /// `-m mark`.
    pub mark_match: bool,
    pub mark_inv: bool,
    pub mark_val: u32,
    /// 0 means `0xffffffff` when encoded.
    pub mark_mask: u32,
    /// `-m owner --uid-owner lo[-hi]`.
    pub owner: bool,
    pub owner_inv: bool,
    pub uid_lo: u32,
    pub uid_hi: u32,
    /// `-m owner --gid-owner lo[-hi]`.
    pub gid_owner: bool,
    pub gid_inv: bool,
    pub gid_lo: u32,
    pub gid_hi: u32,
    /// `-m socket [--transparent] [--nowildcard]`.
    pub sock_match: bool,
    pub sock_transparent: bool,
    pub sock_nowildcard: bool,
    /// `-m mac --mac-source aa:bb:cc:dd:ee:ff`.
    pub mac: Option<String>,
    pub mac_inv: bool,
    /// `-m quota --quota N`: matches while bytes are left, then stops.
    pub quota_on: bool,
    pub quota: u64,
    /// `-p icmp|ipv6-icmp --icmp(v6)-type N` (requires matching proto).
    pub icmp: bool,
    pub icmp_type: u8,
    pub target: Target,
    pub jump_chain: Option<String>,
    /// `MVT_MARK` / `MVT_TPROXY`: `--set-xmark value[/mask]` (mask 0 means
    /// `0xffffffff` when `set_mark != 0`).
    pub set_mark: u32,
    pub set_mask: u32,
    pub reject_with: RejectWith,
    /// `MVT_TCPMSS`.
    pub mss: u16,
    /// `MVT_DNAT`, IPv4 address.
    pub dnat_to: Option<String>,
    /// `MVT_TPROXY`: `--on-ip` (`None` => `0.0.0.0` / `::`).
    pub tproxy_ip: Option<String>,
    /// `MVT_TPROXY`: `--on-port` (host byte order, > 0).
    pub tproxy_port: u16,
}

impl Default for IptSpec {
    fn default() -> Self {
        Self {
            in_if: None,
            out_if: None,
            in_inv: false,
            out_inv: false,
            proto: 0,
            src: None,
            dst: None,
            src_inv: false,
            dst_inv: false,
            dport_lo: -1,
            dport_hi: -1,
            sport_lo: -1,
            sport_hi: -1,
            tcp_flags_mask: -1,
            tcp_flags_cmp: -1,
            mark_match: false,
            mark_inv: false,
            mark_val: 0,
            mark_mask: 0,
            owner: false,
            owner_inv: false,
            uid_lo: 0,
            uid_hi: 0,
            gid_owner: false,
            gid_inv: false,
            gid_lo: 0,
            gid_hi: 0,
            sock_match: false,
            sock_transparent: false,
            sock_nowildcard: false,
            mac: None,
            mac_inv: false,
            quota_on: false,
            quota: 0,
            icmp: false,
            icmp_type: 0,
            target: Target::Unset,
            jump_chain: None,
            set_mark: 0,
            set_mask: 0,
            reject_with: RejectWith::Default,
            mss: 0,
            dnat_to: None,
            tproxy_ip: None,
            tproxy_port: 0,
        }
    }
}

impl IptSpec {
    /// A spec with the given target and otherwise default fields.
    pub fn new(target: Target) -> Self {
        Self {
            target,
            ..Self::default()
        }
    }
}

/// Per-rule stats from [`IptTx::chain_stats`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleStat {
    /// Source address text, empty when `any` is true.
    pub src: String,
    /// Destination address text, empty when `any_dst` is true.
    pub dst: String,
    /// No source address match.
    pub any: bool,
    /// No destination address match.
    pub any_dst: bool,
    pub pkts: u64,
    pub bytes: u64,
}

/// Result of [`IptTx::chain_stats`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainStats {
    /// Number of rules in the chain (may exceed `rules.len()`).
    pub total: usize,
    /// Filled rules, capped by the requested maximum.
    pub rules: Vec<RuleStat>,
}

/// One distinct device MAC found in a chain (rules with a `mac` match).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacStat {
    pub mac: String,
    pub drop: bool,
    pub quota: bool,
    pub quota_left: u64,
}
