//! Port of the C service core (`native/jni/service`): control protocol,
//! runtime paths, settings reader, logging, process tracking, log ring,
//! worker threads, xray integrity verification and the boot/stop sequencer.

pub mod bpf;
pub mod control;
pub mod daemon;
pub mod dnsrefresh;
pub mod exclude;
pub mod iface;
pub mod iphunt;
pub mod latency;
pub mod log;
pub mod privdrop;
pub mod proc_track;
pub mod radvd;
pub mod real_ops;
pub mod routing;
pub mod runtime;
pub mod settings;
pub mod subupdate;
pub mod sysdns;
pub mod tether;
pub mod tproxy;
pub mod traffic;
pub mod ula;
pub mod util;
pub mod webui;
pub mod worker;
pub mod xray;
pub mod xray_verify;
pub mod xraylog;
