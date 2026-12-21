//! # mv2r-core
//!
//! Shared behavioral core of **Magic V2Rust**, ported from the WebUI's
//! `helper.js` (v7.1.6). It turns node URIs plus settings into the Xray
//! `config.v3.json` document and back, and hosts the DNS / hosts / routing
//! helpers used by every front-end (desktop, helper, WebUI wasm, Android).
//!
//! Parity contract: for the same inputs, `convert_uri_to_xray_json` returns
//! the same pretty-printed JSON text as the original JavaScript. The corpus
//! in `tests/fixtures/oracle.json` is produced by `rust/tools/helper-oracle.mjs`
//! from the reference copy of `helper.js` in `rust/references/webroot/`.

pub mod chain;
pub mod config;
pub mod context;
pub mod convert;
pub mod dns;
pub mod hosts;
pub mod node_config;
pub mod profiles;
pub mod routing;
pub mod routing_ui;
pub mod settings;
pub mod settings_migrate;
pub mod uri;
pub mod urlq;
pub mod util;
pub mod webui_misc;

pub use config::{
    bpf_flow_token, convert_chain_hops_to_xray_json, convert_chain_uris_to_xray_json, convert_uri,
    convert_uri_to_xray_json, default_settings,
};

pub use context::ConvertContext;
pub use uri::convert_outbound_to_uri;
