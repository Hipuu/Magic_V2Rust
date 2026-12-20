# Magic V2Rust — Glossary

Terms from the original project and their Rust names. Add to this file as units introduce terms.

| Original term | Meaning | Rust name |
|---|---|---|
| MODDIR | `/data/adb/modules/magic_v2ray` (root) or app `files/module` (non-root). Holds binaries, geo data, APK. | `mv2r_helper::paths::moddir` |
| DATADIR | User data dir: `/data/adb/magic_v2ray` or `files/data`. Settings, profiles, `config.v3.json`, hosts. | `MvPaths::data_dir` |
| STUB_DIR | Runtime tmpfs `/mnt/runtime/magicv2ray` with `run/` and `logs/`. | `MvPaths::stub_dir` |
| `xhuskydg_helper` | Single native multi-call binary with applets. | `mv2r-helper` binary |
| `proxy_control` | Client applet / verb set that drives the engine through the FIFO or `VpnController`. | `mv2r_core::control::Verb`, `mv2r_helper::applets::proxy_control` |
| `config.v3.json` | Generated Xray config run by the engine. | `mv2r_core::config::GeneratedConfig` |
| `config.v2.json` | Legacy config; migrated once by stripping `sockopt.mark`. | migration helper in `mv2r_core::config` |
| `advSettings` | Settings object persisted in `settings.base64`. | `mv2r_core::settings::Settings` |
| Profiles | Saved nodes, categories, subscriptions stored in `profiles.base64`. | `mv2r_core::profiles::Profiles` |
| `helper.js` | WebUI config generator and helpers. | `mv2r-core` (source of truth) |
| `directSockopt()` | Domain strategy + Happy Eyeballs sockopt on dialing outbounds. | `mv2r_core::config::direct_sockopt` |
| `DEFAULT_DNS_HOSTS` | Built-in DNS host pins merged into `dns.hosts`. | `mv2r_core::hosts::DEFAULT_DNS_HOSTS` |
| `gateway.local` | Alias for `gateway.magicv2ray.huskydg.internal` (device addresses at query time). | constant in `mv2r_core::hosts` |
| FakeDNS pools | `198.18.0.0/15`-style pools for `fakeDnsLocal`; IPv6 pool must not be ULA. | `mv2r_core::config::build_fake_dns_pools` |
| XRAY UID | uid `9999` Xray runs as; exempt from tun routing. | `MV_XRAY_UID` in `mv2r-helper` |
| PROXY_MARK | fwmark bit 30 (`0x40000000`) marking packets to route into table 100 / `xraytun0`. | `PROXY_MARK` in `mv2r_helper::xtables` |
| `XRAY_MARK` / `XRAY_EXCLUDE_APP` | mangle chain / excluded-UID chain. | same names, `mv2r-helper` |
| `bpf2socks` | Experimental eBPF-to-SOCKS root engine (dropped with C tree, engine choice stays). | see ADR-002 / open |
| External session | Temporary node/settings request from another app or website (`magicv2ray://connect`). | `mv2r_android::external` |
| Remote WebUI | Plain HTTP server + REST API + PBKDF2 auth (`RemoteWebServer`/`RemoteApi`). | `mv2r_desktop::remote` shared with Android |
| ksu bridge | `window.ksu` JS object implemented by the APK host (`KsuBridge.java`). | wasm-bindgen import `ksu` in `mv2r-webui`, host side `mv2r-android` |
| PC edition | Go desktop app serving the WebUI remotely and running the core with a system TUN. | `mv2r-desktop` |
| Xray-core | Go proxy engine fork. Replaced by `xray-rs`. | `core/xray-rs` (`vincentng295/xray-rust`) |
| xray-rs | Rust client core accepting Xray-style config JSON. | submodule `core/xray-rs`, binary `xray-rs` |
