//! # mv2r-desktop
//!
//! PC desktop edition of Magic V2Rust, ported 1:1 from the Go `desktop/`
//! program: CLI flags, the browser guard and REST API (shared contract with
//! Android's remote mode), static WebUI serving with the remote shim
//! injected, the engine supervisor, geo database helpers, observatory probe
//! and subscription auto-update. Per ADR-002 the default engine binary is
//! `xray-rs` (`--xray` overrides it).

pub mod auth;
pub mod cli;
pub mod engine;
pub mod geo;
pub mod json;
pub mod net;
pub mod obs;
pub mod paths;
pub mod protect;
pub mod ring;
pub mod server;
pub mod subupdate;
pub mod ui;
pub mod util;

pub use server::{app_router, guarded_router, inject_index_html, AppState, Hooks, MAX_BODY};
