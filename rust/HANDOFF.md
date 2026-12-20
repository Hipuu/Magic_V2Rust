# Magic V2Rust — Handoff

Read `MAP.md` first, then this file. Skill for the next session: `rust-anything` (whole-app
workflow), plus `references/original-architecture.md` for the upstream layout.

## Where the port stands (updated 2026-12-20)

- Workspace: `rust/`, single Cargo workspace (see `Cargo.toml`).
- Fork: `Hipuu/Magic_V2Rust` (fork of `vincentng295/Magic_V2Ray`, branch `alpha`, base `4c566da`
  v7.1.6). Local clone: `C:\Magic_V2Rust`.
- Upstream facts discovered during setup: upstream branch `xray-rs` (PR #27) adds a Rust core
  submodule `core/xray-rs` -> `https://github.com/vincentng295/xray-rust` (branch
  `huskydg/xhuskydg`), a fork of `aimalygin/xray-rust`. ADR-002 adopts it.
- Units done: (none yet — update as gates pass).
- Claimed: **U1 config-core** in `rust/crates/mv2r-core` (session 2026-12-20 22:05).
- Next units after U1: U2 desktop, U5 helper-xtables, U3 helper-applets, then the rest of the
  helper, then WebUI (WASM), then Android.

## Tools available on this machine

- `cargo`/`rustc` 1.100, targets `x86_64-pc-windows-msvc`, `aarch64-linux-android`.
- Node 26 (oracle for `helper.js`), JDK 25, Android SDK at `C:\android-toolchain\android-sdk`
  (platforms 36/37, build-tools 35–37, emulator + android-34 x86_64 image; **no NDK installed**).
- `gh` authenticated as `Hipuu`; crates.io reachable.

## Traps found

- `vars.js` must be loaded **after** `helper.js` in the Node oracle: `vars.js` reads
  `DEFAULT_FOREIGN_DNS` / `DEFAULT_DIRECT_DNS_DOMAINS` defined at the top level of `helper.js`.
- PowerShell redirects Node's stdout as UTF-16; have Node write UTF-8 files itself when capturing.
- `git fetch origin xray-rs` in the shallow upstream clone takes minutes (large pack); the submodule
  URL and branch are already recorded in the `xray-rs` branch's `.gitmodules`.
- There is a second clone at `C:\c\Magic_V2Rust` and `C:\c\_magic_v2ray_upstream` from setup
  exploration; the canonical workspace is `C:\Magic_V2Rust`.
