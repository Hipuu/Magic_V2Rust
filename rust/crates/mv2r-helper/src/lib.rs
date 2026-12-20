//! # mv2r-helper
//!
//! Native helper library for **Magic V2Rust**, ported from the C/C++ daemon
//! and applets of `xhuskydg_helper` (`native/jni`).
//!
//! Modules:
//! * [`xtables`] - userspace legacy xtables engine (`ipt.c`) and fake kernel;
//! * [`paths`] - runtime layout and shared constants (`paths.h`, `common.h`);
//! * [`service`] - control pipe protocol, proc tracking, log ring, settings
//!   reader, xray integrity check and the boot/stop sequencer core;
//! * [`applets`] - the multi-call applets (`proxy_control`, `openxtun`,
//!   `vpnrun`, `dnsjson`, `tcping`, `obsprobe`, `runas`, `get_randport`).

#![cfg_attr(test, allow(clippy::field_reassign_with_default))]

pub mod applets;
pub mod netlink;
pub mod paths;
pub mod service;
pub mod xtables;
