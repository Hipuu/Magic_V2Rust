//! # mv2r-helper
//!
//! Native helper library for **Magic V2Rust**, ported from the C daemon
//! `xhuskydg_helper` (`native/jni/service`). The first ported unit is the
//! userspace legacy xtables engine (`native/jni/service/ipt.c`), exposed as
//! [`xtables`].
//!
//! The engine talks to a [`xtables::Kernel`] backend (the real Linux/Android
//! kernel socket interface on device, [`xtables::FakeKernel`] in host tests).
//! Table edits are collected in an [`xtables::IptTx`] transaction and pushed
//! to the kernel atomically with one `IPT_SO_SET_REPLACE` (`store`).
//!
//! Other helper modules (routing, traffic daemon, netlink, applets, service
//! control) are not ported yet; see `src/main.rs`.

pub mod xtables;
