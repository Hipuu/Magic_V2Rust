//! Port of the C service core (`native/jni/service`): control protocol,
//! runtime paths, settings reader, logging, process tracking, log ring,
//! worker threads, xray integrity verification and the boot/stop sequencer.

pub mod control;
pub mod daemon;
pub mod log;
pub mod privdrop;
pub mod proc_track;
pub mod settings;
pub mod util;
pub mod worker;
pub mod xray_verify;
pub mod xraylog;
