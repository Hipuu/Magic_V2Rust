# mv2r-desktop (Magic V2Ray for PC, Rust)

PC edition of Magic V2Rust: WebUI host (native WebView2 window + tray on
Windows; loopback browser host on other platforms), REST API, engine
supervisor for the Rust `xray-rust` engine, geo/subscription helpers.

## Portable package

From `rust/`:

```sh
cargo run -p xtask -- desktop [--release|--debug] [--skip-engine] [--skip-webui] [--zip]
```

This builds `mv2r-desktop`, builds the host `xray-rust` engine from
`core/xray-rs` (package `xray-cli`, binary `xray-rust`; toolchain pinned to
Rust 1.96.0 by the submodule's `rust-toolchain.toml`), and runs
`cargo run -p xtask -- webui` (or reuses the existing bundle with
`--skip-webui`). It then assembles:

```
dist/magic_v2rust-pc-<host-triple>/
  magicv2ray-pc[.exe]   desktop binary (reference PC name; built as mv2r-desktop)
  xray-rust[.exe]       engine binary (xray-cli)
  xray-rs[.exe]         engine alias expected by the default engine lookup
  geoip.dat             geo database seeded into the data directory
  geosite.dat
  webroot/              index.html, login.html, loader.js, style.css,
                        remote-login.css, favicons, flag/, pkg/
  README.md             this file
  LICENSE               project license (GPL-3.0-or-later)
  LICENSE-geodata       Xray geo data license (MPL-2.0), when present
  LICENSE-xray-rs       core/xray-rs license (MPL-2.0), when present
```

With `--zip` it also writes
`dist/magic_v2rust-pc-<host-triple>.zip` with all entries under the same
top-level folder. `.exe` suffixes appear on Windows hosts only.

Notes:

- `--release` (default) builds the desktop binary and engine with cargo's
  release profile. The first release build of `xray-cli` is slow (aws-lc-rs /
  LTO) and needs the pinned toolchain (`rustup toolchain install 1.96.0`).
- `--debug` uses the dev profile for the desktop binary and the engine
  (faster first build, much larger binaries). The WebUI bundle follows
  `xtask webui`'s default release build unless `--skip-webui` is passed.
- A cached `core/xray-rs/target/<profile>/xray-rust[.exe]` is reused. Pass
  `--rebuild-engine` (or set `MV2R_REBUILD_ENGINE=1`) to force a rebuild.
- `--skip-engine` does not build the engine; it stages the cached binary if
  one exists and otherwise prints a hint and still assembles the rest.
- `--skip-webui` skips `xtask webui` and uses the existing
  `crates/mv2r-webui/pkg/` (or the staged `webroot/pkg/`).
- A failed engine build does not abort packaging: the package is written
  without the engine and a build hint is printed.

## Running

Run `magicv2ray-pc` (Windows default: native WebView2 window and tray icon,
no UI TCP port). The tray menu has Open, Start/Stop proxy, Start with Windows
and Exit; closing the window keeps the app in the tray. The Microsoft Edge
WebView2 Runtime is required and checked at startup.

Flags follow the Go PC edition: `-webroot` (default `<exe dir>/webroot`),
`-data` (default `%APPDATA%\magic_v2ray`; `~/.config/magic_v2ray` on Unix),
`-xray` (default `<exe dir>/xray-rs[.exe]`), `-port`, `-no-browser`, `-tray`,
`-version`. `-no-browser` and an explicit `-port` select the loopback HTTP
server with the browser guard on Windows.

If `-webroot` is missing the boot files (`index.html`, `loader.js`,
`pkg/mv2r-webui.js`, `pkg/mv2r-webui_bg.wasm`) the app exits with an
actionable message (MessageBox in the native Windows UI, stderr otherwise)
instead of opening a blank window.

The engine receives `XRAY_LOCATION_ASSET=<data>/location_assets`, so
`geoip.dat` and `geosite.dat` next to the executable are seeded into the data
directory on startup. A Windows installer is not built by `xtask desktop`
yet; the portable directory/zip is the shipped layout.
