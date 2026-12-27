# Magic V2Rust — Handoff

Read `MAP.md` first, then this file. Skill for the next session: `rust-anything` (whole-app
workflow), plus `references/original-architecture.md` for the upstream layout.

## Where the port stands (updated 2026-12-20 23:40)

- Workspace: `rust/`, single Cargo workspace. Members now: `mv2r-core`, `mv2r-helper`,
  `mv2r-webui`, `mv2r-desktop`.
- Fork: `Hipuu/Magic_V2Rust` (fork of `vincentng295/Magic_V2Ray`, branch `alpha`, base `4c566da`
  v7.1.6). Local clone: `C:\Magic_V2Rust`. Pushed commits: `b1e13ae` (mv2r-core first pass) and
  later checkpoints.
- Engine: git submodule `core/xray-rs` → `Hipuu/xray-rust` @ `c1b4e464` (fork of
  `vincentng295/xray-rust`, branch `huskydg/xhuskydg`); engine binary is `xray-rust`
  (package `xray-cli`). ADR-002.
- Feature parity checklist: `rust/PARITY.md` — the user explicitly asked that the fork keep **all
  features of the original**; update it whenever a unit lands.
- **U1 config-core: done.** `mv2r-core` passes 1 126 Node-oracle fixtures generated from
  browser-faithful `helper.js`; independent review findings folded in (ADR-009). `cargo test -p
  mv2r-core` / clippy clean.
- **U5 helper-xtables: done.** `mv2r-helper::xtables`: port of `ipt.c/.h` + traffic image helpers,
  37 tests ported from `test_ipt/test_counters/test_fallthrough/test_traffic`, Linux backend
  compiles for `aarch64-linux-android` (`cargo check`). `xhuskydg_helper` binary is still a
  placeholder — applets and the rest of the service are U3/U4/U6/U7.
- **U8a webui-helper-bridge: done.** `mv2r-webui` wraps every `helper.js` export with
  `wasm-bindgen` (same global names, same JS argument shapes, `window.ksu` / localStorage /
  `hostsFileText` context). `cargo check -p mv2r-webui --target wasm32-unknown-unknown` passes
  (needs `rust/.cargo/config.toml` `getrandom_backend="wasm_js"` flag), host tests + clippy pass.
  Still missing: wasm-bindgen CLI build step + page loader replacing `helper.js` in `index.html`.
- **U8b settings-profiles-core: done** (inside `mv2r-core`): `settings.rs` (advSettings defaults
  from `defaults.json`, DNS/Traffic snapshots, LAN CIDR table, base64 settings load/save) and
  `profiles.rs` (`extractUrisFromText`, `classify_import_text`, `parseSubUserinfo`,
  `buildNodeKey`, `parseProxyUri`, `cyrb53`, `hash_node_id`, `deduplicate_nodes`). 93 profile
  fixtures are extracted directly from `main.js` by `rust/tools/helper-oracle.mjs`.
- **U2 desktop: done** (`mv2r-desktop`, 99 tests, clippy clean). Default engine is `xray-rs[.exe]`
  per ADR-002. Known parity gap → **U2b**: native Windows WebView2 window, tray menu, autostart
  scheduled task, single-instance mutex and MessageBox dialogs are NOT ported yet; the Rust build
  serves the WebUI on loopback and opens the system browser instead. Unix engine stop sends kill
  rather than SIGINT. Range/conditional HTTP requests not implemented in the static server.
- Whole workspace gate at 2026-12-21 00:00: `cargo clippy --workspace --all-targets -- -D
  warnings` clean, `cargo test --workspace` = 150 tests pass (plus 1 doc test).
- **U13 android-remote core: done 2026-12-21 01:05.** `mv2r-android` now has `remote_auth`,
  `remote_config`, `remote_json` (MiniJson port), `remote_net` (HttpBridge validation),
  `remote_engine` (RemoteEngine/RemoteRootEngine/RemoteProbes + traits), `remote_api` (all
  `/api/*` routes), `remote_http` (HTTP/1.1 server, guard, static, shim injection),
  `remote_settings` — 68 tests, clippy clean. Remaining glue (RemoteWebMain/Service lifecycle,
  RemoteReflect, real HttpBridge/RemotePackages/APK asset backends) tracked in PARITY.md.
- **U2b desktop native UI: done 2026-12-21 00:25.** `mv2r_desktop::ui` (tao + wry WebView2
  window served in-process over `mv2r://` with the same router/CSRF/8 MiB cap, tray menu,
  single-instance mutex, scheduled-task autostart, WebView2 runtime detection, MessageBox
  dialogs, `-tray` startup plan). 137 desktop tests pass, clippy clean; manual smoke test done.
  Minor deviations listed in PARITY.md section 6.
- **U3 helper applets + U4 helper service core: done 2026-12-21 00:40.** `mv2r-helper` now has
  `applets/` (dispatch + proxy_control, openxtun, vpnrun, dnsjson, tcping, obsprobe, runas,
  get_randport; `curl` is a stub returning 127) and `service/` (paths, settings, util, log,
  worker, xray_verify, proc_track, xraylog, privdrop, control FIFO/queue/executor, daemon
  boot/shutdown/`--stop`/`-p` probe). 241 helper tests pass, clippy clean,
  `cargo check -p mv2r-helper --target aarch64-linux-android` clean. U7 daemon behaviour
  (routing/netlink/xray lifecycle/tether/bpf/traffic poll/latency/subupdate/sysdns/webui)
  plugs into `ServiceOps`/`DaemonEnv` and is still open — stubs reply
  `e <verb>: not implemented` while preserving framing/status words.
- **U6 netlink + U7 root daemon: done 2026-12-21 01:25.** `mv2r-helper` now ports netlink
  codec/backends, routing/firewall/DNS NAT/fake ICMP/hold-release, iface pinning, ULA, iphunt,
  exclude + inotify, xray lifecycle, traffic poll/device control, bpf/tether glue, latency,
  subupdate, sysdns, dnsrefresh, webui supervisor, and `RealOps` wired into
  `run_service_real` (`start/stop/restart/reload/reapply/status` + monitors + traffic verbs).
  277 helper tests. Whole workspace gate at 2026-12-21 01:30: clippy clean, **508 tests
  pass**, `cargo check -p mv2r-helper --target aarch64-linux-android` clean. Real-device
  syscalls (rtnetlink, tun, privdrop, TC, app_process) are compile-checked only.
  Remaining parity items: `curl` applet stub (subupdate downloads), bpf2socks eBPF programs
  (upstream forked to `Hipuu/bpf2socks`, ADR-010 — Rust eBPF rewrite queued, needs rooted-device
  validation), WebUI DOM modules + wasm-bindgen page wiring (U9), Android Java layer/JNI +
  component shim + VpnService/etc. (U10–U15), `cargo xtask` build/module scripts (U16).
- **Android Java layer batch 1: done 2026-12-21 02:00.** `mv2r-android` now also ports
  `dns_refresh`, `log_export`, `update_check`, `get_real_interface`, `net_info`,
  `latency_probe`, `external_nodes`, `nonroot_env`, `uid_lookup`, `traffic_meter`,
  `local_proxy`, `geo_assets`, `app_prefs`, `external_app_log`, `org_json`, `shell_quote`,
  plus JNI scaffolding (`android_jni` handlers + representational `jni_bridge` NativeBridge,
  cfg android). 164 tests in mv2r-android, clippy + `cargo check --target
  aarch64-linux-android` clean. Remaining Java glue is inventoried in the subagent table
  (ExternalSession, KsuBridge, MagicVpnService/VpnController, ModuleInstaller, Hotspot/ADB,
  installer/job services, generated logic-free shim + NDK build).
- **`curl` applet: done 2026-12-21 02:15.** `mv2r-helper::applets::curl` replaces the stub:
  HTTP/HTTPS (rustls + pure-Rust RustCrypto provider), SOCKS5/5h + HTTP proxy, DoH
  (`--doh-url`), redirects/timeouts/max-filesize/-f, headers/data/auth, `-o`/`-w`/`-I`/
  `--compressed`, curl exit codes. Covers subupdate direct+SOCKS argv exactly. 299 helper
  tests pass, clippy + aarch64-linux-android check clean. Also fixed a sysdns detach
  deadlock. Caveat: RustCrypto TLS provider not formally audited.
- **WebUI batch 1 + WASM pipeline: done 2026-12-21 02:40.** `wasm-bindgen` 0.2.130 CLI
  installed in `~/.cargo/bin`; `rust/xtask` (`cargo run -p xtask -- webui`) builds
  `mv2r-webui` to `pkg/mv2r-webui.js` + `pkg/mv2r-webui_bg.wasm` (loader demo in
  `mv2r-webui/demo/loader.js`, smoke test `rust/tools/webui-wasm-smoke.mjs`). Ported to Rust:
  `i18n` (`t`, detection/resolution, `data/i18n.json` via `dump-i18n.mjs`), `updatecheck`,
  `exportlogs`, `settingsio`, `theme`, `appsettings` helpers, `backnav`, `native_shim`,
  `paths`; `to_js` fixed to return plain JS objects. 49 unit + 14 Node-oracle tests pass.
  Remaining JS: `main.js`, `external.js`, `excludeapps.js`, `geoassets.js`, `helper.js` DOM
  glue, remote shims, `index.html` wiring (transitional bridges to JS globals documented in
  `mv2r-webui/README.md`).
- **main.js pure logic: done 2026-12-21 02:55** in `mv2r-core`: `settings_migrate.rs`,
  `routing_ui.rs`, `node_config.rs`, `webui_misc.rs`, `profiles.rs` additions (+ `util`
  parse_js_json/is_object_prototype_member, `hosts::compile_js_regexp`). 792 oracle fixtures
  from extracted real `main.js` functions (`rust/tools/main-logic-oracle.mjs` +
  `tests/fixtures/main_logic.json`, `tests/main_logic.rs`) + 15 unit tests. Remaining
  `main.js` work is DOM/shell orchestration + a few pure helpers (`validateCustomConfig`,
  DNS host collection, edit-form validation, reorder helpers) — list in subagent notes.
- **Android Java layer batch 2: done 2026-12-21 03:10.** New in `mv2r-android`:
  `external_session` (+ExternalAssets pure parts), `vpn_plan` (VpnSettings/TunPlan/
  VpnController state machine), `http_bridge`, `ksu_bridge` (BridgeHost dispatcher over all
  JS-interface methods), `module_installer`, `always_on`, `oom_guard`, `adb_cert` (DER cert
  builder + RSA signer), `adb_ports`, `shizuku_hotspot` (+HotspotService pure helpers),
  `apk_installer`, `system_dns`, `remote_packages`, `users_main`. 285 tests in
  mv2r-android, clippy + aarch64-linux-android check clean. Remaining: Android platform
  glue/traits→JNI, generated shim, MainActivity/WebView, root shell runner, assets staging.
- **WebUI batch 2: done 2026-12-21 03:25.** New in `mv2r-webui`: `excludeapps`, `geoassets`,
  `external`, `remote_shim`, `remote_override`, `remotewebui`, `remote_login`, `js_async`,
  `webuiInit` ordering updates; 92 unit + 21 oracle tests pass, `cargo run -p xtask -- webui`
  + `node rust/tools/webui-wasm-smoke.mjs` OK. Remaining JS: `main.js` DOM/UI flows,
  `vars.js`/`helper.js`/`i18n.js` script-tag replacement, `index.html`/`login.html`
  cut-over (loader demo exists at `mv2r-webui/demo/loader.js`).
- **Android APK pipeline: done 2026-12-21 03:45.** NDK `27.3.13750724` installed under
  `C:\android-toolchain\android-sdk\ndk\` (+ `x86_64-linux-android` rustup target).
  `cargo run -p xtask -- android [--abi arm64-v8a|x86_64|all] [--debug] [--skip-native]
  [--no-sign] [--module-zip] [--regen-shim]` generates the 20-class logic-free Java shim +
  manifest (`rust/android/shim`, Rust generator in `xtask/src/android/shim.rs`), compiles
  Java→dex with aidl/javac/d8, packs resources/assets with aapt2 + zip, builds
  `libmv2r_android.so` per ABI via cargo + NDK clang, zipaligns + signs with a debug
  keystore (`rust/android/keystore`, gitignored). Real APKs produced:
  `rust/dist/magic_v2rust-arm64-v8a.apk` (2.32 MiB) and `-x86_64.apk` (2.36 MiB), verified
  by apksigner/aapt2. 29 xtask tests pass, clippy clean. Shim is currently blank (lifecycle
  → JNI not wired), engine/helper/busybox/bpf2socks and third-party libs not bundled yet.
- **WebUI `main.js` batch 3: done 2026-12-21 04:00.** New in `mv2r-webui`: `main_logic`
  (DNS/host discovery, `validateCustomConfig`, edit-form JSON checks, routing/domain-strategy/
  reorder helpers, formatting/i18n helpers, hosts data ops), `logtab` (Xray Log tab),
  `hoststab` (Custom Hosts tab), `main_shell` (applyI18n, changeLanguage, loading/toast/
  confirm/choice, execShell/writeFileB64, switchTab dirty tracking, menus, about/domain
  strategy hooks) + `webuiInit` wiring. 105 unit + 31 oracle tests pass; `xtask webui` + wasm
  smoke OK.
- Workspace gate at 2026-12-21 04:05: clippy clean, **930 tests pass**, wasm32 +
  aarch64-linux-android checks clean, `cargo run -p xtask -- webui` + wasm smoke OK.
- **bpf2socks Rust rewrite: done (code) 2026-12-21 04:15** on fork
  `https://github.com/Hipuu/bpf2socks`, default branch `rust-rewrite` @ `01905f6`, working
  copy `C:\bpf2socks` (C upstream preserved under `reference/`): `bpf2socks-core` (55 tests),
  `bpf2socks-bpfgen` (raw eBPF emitter, 8 tests), `bpf2socks-ebpf` (Aya TC/sk_reuseport/
  UDP6-recovery; ELF linked via bpf-linker + nightly 1.103, committed object 27,536 B),
  `bpf2socks` engine (11 portable tests, bpf(2) layer, ELF loader, SOCKS bridge, CLI), xtask
  ebpf/android. 74 host tests pass; aarch64/x86_64-linux-android cargo check clean. NOT yet
  validated on a rooted device (verifier/cgroup/TC), UDP/TCP bridge simplified vs C,
  interface/network watchers unported, Android NDK build of the fork not yet run. Wiring
  the Rust-built `bpf2socks` binary into the APK/module payload remains.
- **Android JNI bridge + shim wiring: done 2026-12-21 04:35.** `mv2r-android`: `jni_bridge`
  expanded from 5 to 57 `Java_com_huskydg_magicv2ray_NativeBridge_*` exports (panic-guarded),
  `android_jni::Engine` composing the pure modules, `android_host` trait adapters over
  `PlatformOps` (Java `NativeBridge.platform()` callback / direct `su`/`sh`), `vpn_plan`
  begin/finish start split, `ksu_bridge` extra dispatch methods. Generated shim
  (`xtask/src/android/shim.rs` + `rust/android/shim/**`) now real framework glue:
  `MainActivity` WebView + local asset loader + `KsuJs` JS interface + `NativeBridge`
  plan/action runner/platform ops, `MagicVpnService` real `VpnService.Builder` tun,
  providers/receivers/tile/services forward to JNI. 314 mv2r-android + 37 xtask tests,
  clippy + linux-android checks clean; `xtask android --skip-native` APK assembly OK.
  Remaining: prompt approve/deny, asset staging, hotspot/Shizuku/ADB transports, remote
  HTTP server start, xray/helper hand-off in VpnService, update/http fetch backends, node
  profile data in provider, root shell pooling, device test.
- **WebUI `main.js` batch 4: done 2026-12-21 04:45.** New in `mv2r-webui`: `state_flow`
  (+wasm `app_state` bridge): `loadState`, `saveProfiles`, `saveActiveConfig`,
  `resolveXrayConfigChecked`, `applyActiveConfig`, `writeProConfigAndReload`, `toggleProMode`,
  selection/delete/dedup/category ops, subscriptions (`reloadCategory`, `fetchSubscription`,
  `processImport`, `importFromText/Clipboard/File`), settings form bind/save + DNS helpers,
  status/toggleService; `dashboard`: `renderProfiles`, flags, category/node menus, copy
  payload/full config; `node_modal`: add/edit modal, `_collectEditFormData`/`saveEditedNode`,
  subscription modal, proxy-chain modal, wg genkey/warp reserved. 122 unit + 38 oracle
  tests; wasm smoke OK. Remaining
  `main.js`: provider flows, Traffic/Network/Routing tabs & DNS modals, routing-rule
  modal/process picker, probe pipelines, Traffic/Latency monitors, proxy-info, Shizuku
  card, deep links, drag-sort pointer helper, then page cut-over.
- **Rust Android payload binaries: done 2026-12-21 04:55.** `cargo run -p xtask -- native
  [--release|--debug] [--abi arm64-v8a|x86_64|all] [--only helper|bpf2socks|xray]`
  (`xtask/src/native.rs`, 8 tests) builds with the NDK clang (API 26, 16 KB page flags,
  env auto-set) and stages into `rust/prebuilt/<abi>/` (gitignored, exec name +
  `lib<name>.so` alias, stripped): `xray-rust` (xray-cli, needs Rust **1.96.0** toolchain
  from `core/xray-rs/rust-toolchain.toml` + android targets added to it; 21.3 MB arm64 /
  24.7 MB x86_64), `xhuskydg_helper` (2.25 MB / 2.51 MB; embeds staged xray SHA-256 via
  `MV_XRAY_SHA256`, built after xray), `bpf2socks` (Rust fork, 0.74 MB / 0.80 MB; fork
  commit `8d2ac42` adds 16 KB page flags + full NDK env to its `xtask android`). Verified
  ELF64, LOAD 0x4000 alignment, only libc/libdl/libm deps. Not yet staged into the
  APK/module zip by `xtask android`.
- **Android glue batch 3 + payload staging: done 2026-12-21 21:50.** New in `mv2r-android`:
  `http_client` (ureq+rustls HTTP/SOCKS5 engine honoring http_bridge/remote_net plans),
  `update_runtime` (real update check + ApkInstaller download/verify/PackageInstaller flow),
  `remote_runtime` (RemotePlatform/AndroidRemoteEngine/RootAndroidEngine, ApkAssets, real
  RemoteWebServer on background Tokio runtime, run_root_main), `external_assets` (staging/
  install/discard), real nodes.list/active from profiles, prompt/access actions, hotspot
  start/stop runs, 64 JNI natives (7 new: externalPromptOnAction, externalNodeAccessOnAction,
  remoteWebMainRun, apkInstallRun/Cancel, hotspotStartRun/StopRun), HTTP/download/update.check
  executed in Rust, many new Java platform ops + generated 21-class shim (RemoteWebMain,
  styled prompt dialogs, SAF pickers, shortcut pinning, notifications, welcome screen).
  `xtask/src/android/payload.rs` stages prebuilt `libxray.so`/`libxhuskydg_helper.so`/
  `libbpf2socks.so` into APK `lib/<abi>/` and `--module-zip` `bin/<abi>/{xray,xhuskydg_helper,
  bpf2socks}` with ELF machine/ABI + SHA-256 checks. 334 mv2r-android + 44 xtask tests,
  clippy + linux-android checks clean. Signed debug APKs rebuilt with payload:
  `rust/dist/magic_v2rust-arm64-v8a.apk` 14.75 MiB, `-x86_64.apk` 15.62 MiB (apksigner
  v2+v3 verified). Still open: Shizuku binder/libadb/NsdManager/tethering transports, hotspot
  TUN fd, live notification text, applog persistence, full LogExporter, HTTP webpki roots/no
  VpnService.protect, root app_process app/icon fallbacks, MagicVpnService xray/helper
  hand-off, root-shell pooling, device/emulator run.
- **WebUI `main.js` batch 5: done 2026-12-21 22:10.** New in `mv2r-webui`: `core_exports`
  (all core helper globals), `providers`, `settings_tabs` (DNS modal, traffic/network forms,
  run mode, LAN bypass, expose socks), `dns_flow`, `routing_tab` (rules UI, process picker,
  `_startDragSort`, move node, policy group), `probes` (test slot, xray test inbound/script,
  tcping/obsprobe/real delay/IP check, flags), `monitors` (proxy info, traffic/latency
  monitors + charts + device control, IP hunter, Shizuku share, WARP account, pending
  sublist, deep links, suspend/resume), `web_common`; `fancy-regex` dep; `state_flow::init`
  now owns DOM-ready `loadState` when the reference `main.js` script tag is absent.
  **403/403 `main.js` functions exported**, all index.html inline handlers resolve.
  202 mv2r-webui tests (155 unit + 9 batch5 + 38 oracle), clippy + wasm check + `xtask webui`
  + wasm smoke OK.
- **WebUI page cut-over: done 2026-12-21 22:40.** `app/src/main/assets/webroot/index.html`
  and `login.html` now load only `loader.js` (module: `init()` → copy wasm exports onto
  `window` → `webuiInit()`); the 18 original JS files are deleted from the shipped webroot
  and frozen under `rust/references/webroot` (with reference index/login/css);
  `tools/{webui-oracle,webui-wasm-smoke,main-logic-oracle,dump-i18n,helper-oracle}.mjs`
  read the references. `xtask webui` stages `pkg/{mv2r-webui.js,mv2r-webui_bg.wasm}` into
  `app/src/main/assets/webroot/pkg/` (gitignored via root `.gitignore`).
  `webuiInit` runs only `remote_login::init` on `login.html` (guarded by `#go/#user/#pass`)
  so the main bootstrap/shim/loadState never starts there. `remote_http`: ANON allowlist now
  `/login.html`, `/loader.js`, `/pkg/mv2r-webui.js`, `/pkg/mv2r-webui_bg.wasm`,
  `/remote-login.css`, favicons; `mime()` serves `.wasm` as `application/wasm`. Desktop
  `inject_index_html` is a pass-through (Rust remote shim/override install themselves in
  `webuiInit`). Tests updated (remote_http integration, desktop api/webview/windows/bin_cli).
  Remaining: real WebView/device pass, desktop packaging ships `pkg/`, theme flash before
  wasm loads.
- **Module scripts + BusyBox in Rust: done 2026-12-22.** `xtask/src/modscripts.rs`:
  `cargo xtask module-scripts [--regen|--stub-zip]` rewrites checked-in `module/{customize,
  service,action,uninstall}.sh`, `module.prop`, `stub/action.sh` (thin platform shells;
  inventory in `module/README-RUST.md`). Logic moved to `xhuskydg_helper module
  <install|action|uninstall|restore>` (`mv2r-helper::applets::module`, zip-based install,
  fake-runner uninstall/action tests); external-session restore at daemon start. New
  `mv2r-busybox` crate (43 tests): multicall Rust BusyBox replacement (~60 native applets,
  grep/sed/awk subsets, toybox fallback), Android-built via `cargo xtask native --only
  busybox --abi all` → `rust/prebuilt/<abi>/{busybox,libbusybox.so}` (1.81/2.01 MB).
  `xtask build-all` added. Prebuilt helper rebuilt (sha changed). Still open: stage
  `libbusybox.so`/`busybox` in `xtask android` payload (Android session notified), 32-bit
  prebuilts, sed/awk gaps, device test.
- **Android glue batch 4: done 2026-12-22 01:20, emulator smoke passed.** New in
  `mv2r-android`: `vpn_runtime` (start hand-off: tun plan, UidLookup + SystemDns servers,
  helper `vpnrun` with tun/DNS fds via LocalServerSocket/SCM_RIGHTS, xray log pump,
  exit watch, reload, suspend/resume, asset copies, root scripts), `proxy_notifier`
  (live notification titles/texts/traffic), `log_export_host` (full LogExporter
  collection/redaction/ZIP), `external_app_log` prefs ops, system CA roots in
  `http_client`, `ui.palette` dynamic colors, root `app_process` apps/icons, root-shell
  pooling. 71 JNI natives, generated 25-class shim (adds ProxyNotifier/TrafficMeter/
  UidLookupServer/SystemDnsServer; fixes: proxy_control start lock-free around engine lock
  (deadlock), vpn.await_permission on UI thread, xray argv `run -config`, RemoteWebService
  startForeground ordering, aapt2 backslash asset names normalized, payload 4/4 incl.
  `libbusybox.so`, `--module-zip` geo duplicate fixed). 353 mv2r-android + 53 xtask tests,
  clippy + linux-android checks clean; x86_64 debug APK 19.4 MiB.
  Emulator (android-34 x86_64): WebUI WASM rendered; with a hand-written contract-valid
  config the non-root start established tun0, wrote config.nonroot.json, launched xray-rust
  via vpnrun, opened UID socket, posted notification; stop cleaned up.
- **CRITICAL open bug found on emulator:** WebUI-generated `config.v3.json` has
  `dns.servers[].id`/`purpose` + `inbounds[tun].settings.mtu` that `xray-rust` rejects
  (`unsupported field ...`), and `mv2r-helper` launches xray as `run -c stdin: -format json`
  while xray-rust expects `run -config <cfg>` (root mode too). Fix before real use.
- **Android glue batch 5: done 2026-12-22 02:10.** Manual Shizuku binder client in the
  generated shim (no Shizuku library): `ShizukuProviderBridge` provider + `moe.shizuku.api.
  BinderContainer`, `ShizukuBridge` (attachApplication v13/v11, IShizukuApplication,
  getVersion/getUid/checkPermission/requestPermission/addUserService/removeUserService,
  binder death), manifest Shizuku permission/provider/meta-data; real
  `shizuku.state`/`shizuku.uid`, `hotspot.request_permission`. Full reference
  `HotspotService` (tethering/TestNetworkManager) + `HotspotMain` (app_process) +
  `HotspotBinderProvider/Receiver` + `HotspotBridge`, hotspot bridge startup
  (`plan_hotspot_bridge`, `hotspot.start_bridge` TUN fd hand-over to helper vpnrun, log
  pump, 3 s poller, helper-loss teardown), root-mode `HotspotMain` launch. ADB wireless
  debugging pairing evaluated and intentionally not implemented (needs TLS-PSK/SPAKE2 +
  Conscrypt keying material + ADB auth; pairing screen states it is unavailable and
  points to Shizuku/root; `adb.paired` honest). 30-class shim; 354 mv2r-android + 60
  xtask tests; clippy + android checks clean; x86_64 APK 19.4 MiB; emulator: HotspotMain
  loads as root + delivers binder, Shizuku provider reachable, MainActivity launches.
- **Desktop packaging + U2b parity: done 2026-12-22 02:15.** `xtask/src/desktop.rs`:
  `cargo run -p xtask -- desktop [--release|--debug] [--skip-engine] [--skip-webui]
  [--zip] [--rebuild-engine] [--dist <dir>]` builds mv2r-desktop + host xray-rust (cached
  reuse, graceful hint if engine build fails), stages webroot incl. `pkg/`, geo `.dat`,
  licenses/README, `magicv2ray-pc.exe`, `xray-rust.exe` + `xray-rs.exe` alias into
  `rust/dist/magic_v2rust-pc-<triple>/` and optional `.zip` (debug package: 267 files,
  40 MB zip, smoke-checked). U2b parity: Go-exact WebView origin
  `https://magicv2ray.invalid/` (scheme `magicv2ray`), WM_ENDSESSION ends engine, physical
  1100x800, live scheduled-task test passed (ignored), Unix SIGINT-before-kill, static
  conditional/range (304/206/multipart/416/If-Range), webroot validation + clear
  startup errors, crate README. 145 desktop + 60 xtask tests, clippy clean. Remaining:
  NSIS installer for the Rust layout, `wintun.dll`, release package. Note: host
  `xray-cli` build hits a Windows dead-code lint in core/xray-rs (reported to engine
  session); a cached debug engine built with a lint workaround is in
  `core/xray-rs/target/debug/xray-rust.exe`.
- **Engine compatibility fix: done 2026-12-22 06:25.** `core/xray-rs` forked to
  `https://github.com/Hipuu/xray-rust.git` (`.gitmodules` updated), branch
  `huskydg/xhuskydg` @ `bc96ac5` "Accept Magic V2Ray fork configs and CLI compatibility":
  CLI `run -c <cfg>` + `-format json` (+ `config check -c`), DNS server `id`/`purpose`
  (`routing`/`outbound`/`hijack`) with purpose-aware resolver selection (outbound-purpose
  servers only for outbound dial/server resolution; destination/app lookups exclude them),
  `dns.useSystemHosts`, `localdns`→system-DNS transport, observatory/hysteria/serveStale/
  fakedns/socks/trojan/fakeDns-pool fork quirks, `routing.process` field, Windows host
  build fixes. Tests: xray-config 786, cli tests 26, DNS purpose tests 9; host build clean
  (`core/xray-rs/target/debug/xray-rust.exe`). Fixture sweep of 568 WebUI config candidates:
  292 accepted, 276 rejected mostly intentionally malformed oracle cases (documented in
  PARITY §7). WebUI sample config with `id`/`purpose`/`tun mtu` accepted by `config check`
  (only MTU warning). Android xray (`f2739284…` arm64 / `5c74242c…` x86_64) and helper
  (embeds new SHA: `bca02199…` / `8a83d233…`) rebuilt into `rust/prebuilt/`; APKs rebuilt
  for both ABIs (`xtask android --abi all`, payload 4/4). Remaining engine gaps:
  `MV_DNS_SYSTEM_FD` fd protocol approximated by platform resolver, `routing.process` not
  fed from Android UID yet, ECH rejected, Mux restrictions.
- **Emulator end-to-end with fixed engine: passed 2026-12-22 06:50** (AVD `morphx`,
  android-34 x86_64, rebuilt x86_64 APK 20,364,685 B, installed via adb, VPN appop
  `ACTIVATE_VPN allow` for direct service start). WebUI-schema config accepted (`xray run
  -config .../config.nonroot.json`, child PID alive, only MTU warning); `tun0` 198.18.0.1/16
  MTU 1350; notification posted; SOCKS inbound reachable (`05 00`); with `proxy` outbound
  swapped to `freedom` (tag/rest of WebUI schema unchanged): shell `nc 1.1.1.1 80` through
  tun0 returned 389-byte HTTP 301 with tun counters rising, SOCKS5 CONNECT returned 401-byte
  response, `one.one.one.one` domain resolution worked; STOP broadcast removed xray, tun0
  and notification. Notes: `vpnrun` execs into xray-rust (one child process while running);
  JSON config must be BOM-free; direct service start needs ACTIVATE_VPN appop. Emulator
  killed afterwards.
- **Old reference trees removed 2026-12-22 07:15.** Deleted: `app/src/main/java` (old Java;
  the 4 hotspot helper classes were moved to `rust/android/shim/templates/java` and are
  `include_str!`-embedded by the Rust shim generator), `native/` (C sources + submodules),
  `desktop/` (Go PC), `core/xray-core` (Go engine submodule, uninitialized), `gradle/`,
  `gradlew*`, `build.gradle`, `settings.gradle`, `gradle.properties`, `app/build.gradle`,
  `build.sh`, `stub/build-stub.sh`, `scripts/`, `.github/` (stale CI/JS/Python scripts;
  i18n completeness check ported to `rust/crates/mv2r-webui/tests/i18n_check.rs` which
  verified all index.html data-i18n keys exist in every language table with identical key
  sets). `.gitmodules` now only lists `core/xray-rs` (fork URL). Kept: `app/src/main/{aidl,
  res, assets, AndroidManifest.xml}`, `module/`, `stub/action.sh`, `docs/`, `module.yaml`,
  licenses, `core/xray-rs`, `rust/references/webroot`. Verified: shim regen idempotent
  (30 files), xtask 60 tests pass, wasm build + smoke OK, x86_64 APK rebuild OK
  (20,364,685 B), workspace gate re-run.
- **Root-mode engine fixed and verified on the emulator 2026-12-22 21:15.** Found on the
  OnePlus 13 (KernelSU, arm64) and reproduced on AVD `morphx` (android-34 x86_64, `adb
  root`): `proxy_control start` started `bin/xray`, which exited 1 with no visible log.
  Three bugs fixed: (1) helper `XrayLaunch.log_fd` now uses `self.log.log_fd()` (the
  logger's xray pipe) instead of `RealHost::log_fd()` (always None), so engine stderr
  reaches the ring / `log_read` / `xray.log`; (2) helper `XRAY_BIN_NAME = "xray"` (module
  layout installs `libxray.so` as `bin/xray`); (3) fork `core/xray-rs` commit `f1ceabb`
  (force-pushed to `Hipuu/xray-rust` `huskydg/xhuskydg`) lets the geodata asset root be a
  symlink (`os.Open` semantics) while keeping `O_NOFOLLOW` on components inside it — the
  helper passes `XRAY_LOCATION_ASSET=/proc/self/fd/N` and uid 9999 cannot traverse
  `/data/adb` by name. A fourth bug surfaced while checking routing: helper `netlink.rs`
  had `RTM_NEWRULE/DELRULE/GETRULE = 100/101/102` (wrong ABI; kernel wants 32/33/34), so
  every `ip rule add` failed with ENODEV/ERANGE and marked traffic never entered
  `xraytun0`; fixed (+ ABI regression test). Prebuilts rebuilt (`xtask native --only xray
  --abi all --release`, then `--only helper`): xray arm64 `a6d4e5e3…` / x86_64 `345a121d…`,
  helper arm64 `1976e2f9…` / x86_64 `a073a983…` (embedding the new xray SHA-256). APKs
  rebuilt with `xtask android --abi all --module-zip` (arm64 31,457,402 B, x86_64
  33,267,807 B). Emulator root-mode result: helper as root, xray uid 9999 with ambient
  caps, `xraytun0` 198.18.0.1/16 MTU 1350, ip rules 1000/1010/5000/5010/5020/6000, table
  100 default dev xraytun0; with the phone's `config.v3.json` (VINA VLESS xhttp+tls node)
  real proxy traffic works: SOCKS5 `127.17.1.3:808` and the TUN path (marked uid 0 curl)
  both exit via `171.234.89.51` (Cloudflare trace loc VN; direct `123.16.235.24`),
  speedtest.net HTTP 200; stop removes tun/rules/routes and restores direct traffic. Phone
  was not attached to adb for the final arm64 re-test (new helper+xray and module payload
  are ready in `rust/prebuilt/arm64-v8a/` and the rebuilt APK; install APK rebuild or push
  `rust/prebuilt/arm64-v8a/{xray-rust→bin/xray,xhuskydg_helper}` and restart helper).
- **Root-mode interface selection fixed 2026-12-22 21:45.** Launching the rebuilt x86_64
  APK on the emulator exposed a missing app_process entry class: `GetRealInterface`
  (the original Java helper helper calls for upstream "Auto") was not in the generated shim,
  so every 5 s refresh crashed with `ClassNotFoundException` and the daemon fell back to
  netd's tables. Added it as a framework adapter template
  (`rust/android/shim/templates/java/com/huskydg/magicv2ray/GetRealInterface.java`,
  `include_str!`-ed by `shim.rs` like the Hotspot* templates; shim is now 31 classes). While
  rebuilding, `d8.bat` hit cmd.exe's 8191-character command line at 81 class files; xtask
  now runs d8 as `java.exe -Xmx1024M -Xss1m -cp build-tools/lib/d8.jar
  com.android.tools.r8.D8 ...` on Windows (`d8_java_invocation`, tested). Emulator re-test:
  logcat shows `Calling main entry com.huskydg.magicv2ray.GetRealInterface`, service log
  `initial active interface: eth0, upstream: eth0` + `applied uid 9999 -> table 1015
  (eth0)`, engine running, traffic still proxied. Still missing from the shim (helper
  invokes them through app_process; each attempt therefore crashes with
  ClassNotFoundException in logcat, harmlessly for routing): `DnsRefreshMain` (DNS pin
  refresh before start; currently logs `no output`) and `SystemDnsMain` (persistent
  `localdns` helper; `MV_DNS_SYSTEM_FD` already approximated by platform resolver), plus
  `UsersMain` (other-users app list for Exclude apps; falls back to `pm`). These are the
  next parity items on the app_process side.
- **Remaining app_process helpers completed 2026-12-22 22:15.** Added to the generated shim
  (31 → 35 classes): `AppProcess.java` (shared startup for bare `app_process`: loads
  `libmv2r_android.so` with `System.loadLibrary`, else extracts `lib/<abi>/libmv2r_android.so`
  from the APK on `CLASSPATH` — size-cached in the config dir or APK dir — and calls
  `NativeBridge.nativeAttach` with the `ActivityThread.systemMain()` Context; env's
  `getFilesDir()/getCacheDir()` are guarded because the "android" system context throws "No
  data directory found for package android"), `DnsRefreshMain.java` (JNI
  `NativeBridge.dnsRefreshMain(config, helper)` → `dns_refresh::refresh_file` with a `DnsEnv`
  over platform ops `net.dns_servers`/`net.gateways` and helper `dnsjson` via a timed
  subprocess), `SystemDnsMain.java` (persistent stdin/stdout helper calling
  `SystemDnsServer.serveStream`, which uses `NativeBridge.systemDnsServeLine` → Rust
  `system_dns::serve_line`), and `UsersMain.java` (reflection collection of users + apps →
  `NativeBridge.usersMainReport` → new `users_main::report_from_json`). Also corrected platform
  ops `net.dns_servers` (physical network pick, filters) and `net.gateways` (own addresses,
  skip loopback/link-local/multicast/tun; previously returned route gateways). Emulator
  verification: DnsRefreshMain real config → `skipped: no dynamic DNS meta`; synthetic
  `_mv2r_dyn` → `changed` (localdns `10.0.2.3`, gateway.local own addresses) then `unchanged`;
  resolve domains pinned Cloudflare IPs through `dnsjson`; missing → `skipped: no config`;
  UsersMain → `{"users":[],"apps":[]}` and full report for a temporary `pm create-user` user 10;
  SystemDnsMain → `1 10.0.2.3` / `2 10.0.2.3`, exits on `QUIT`; root-mode daemon: service log
  now shows `dns refresh before start: skipped: no dynamic DNS meta`, `mv2r_sysdns` survives
  under the helper while xray runs and disappears on stop, zero `ClassNotFoundException` in
  logcat, SOCKS + TUN proxy traffic still passes. APKs rebuilt (`xtask android --abi all
  --module-zip`).
- **Upstream alpha sync completed 2026-12-23 (baseline `5ce42ed`, `v7.1.6-alpha`, code 252).**
  Read `rust/UPSTREAM.md` and `PARITY.md` section 8 first. Added `rust/upstream.lock`,
  `rust/upstream-map.json`, `rust/xtask/src/upstream.rs` (`cargo run -p xtask -- upstream
  status|refs|pin|check`); refreshed `rust/references/webroot` to alpha and ported:
  WebUI/core JS (DNS presets, spoof UI, maxsplit/TFO, failover policy group, firewall block,
  bound-node outbound picker, subscription IDs/dedupe/order, drag reorder, probe DNS pinning),
  static webroot/CSS/icons, launcher drawables + desktop `app.ico`, `SubUpdater.java` +
  `SubUpdateJobService` shim/JNI/platform job (`mv2r-android::sub_updater`), helper C TPROXY
  engine + routing/iface/exclude/xray deltas (subagent B), and engine fork TLS SNI spoof
  (`xray-transport::tls_spoof`) + freedom `firewall`/`reply` + `mtu` warning (subagent work
  + main). Module/APK versions bumped; shim regenerated (36 classes); prebuilts/APKs
  rebuilt. Engine fork commits `8ffc9c20` (decoy222 + desktop TLS spoofing: Linux/Android
  decoy stream, WinDivert/TransmitFile, Windows raw spoof, macOS/FreeBSD raw spoof,
  automatic low-ttl hop measurement) and `c1b4e464` (Android raw `memfd_create` syscall) are
  pushed to `fork` (`Hipuu/xray-rust` `huskydg/xhuskydg`), closing the engine gaps tracked in
  `PARITY.md` section 8. Windows host tests (48 unit tests + live raw-spoof/decoy222 tests)
  and Android NDK release rebuilds passed. **Android runtime verified on the physical OnePlus
  PJZ110 (Android 17, SDK 37, KernelSU root) on 2026-12-24** with the CI-built arm64
  `xray-rust` (`d4961e11...`) and the phone's VINA node config (`spoof=www.speedtest.net`,
  serverName `test.automationgame.fun`, xhttp+TLS+fragment, tun mtu 1350, firewall block):
  standalone SOCKS tests passed for `low-ttl` (TTL 5 and auto `spoofTTL`), `decoy222` (TTL 5
  and auto) and `wrong-md5` (gstatic 204, speedtest 200; proxy egress `116.107.109.133` vs
  the phone's direct IPv6). The upstream root helper was stopped for the test and restarted
  afterwards (status `running`, `xraytun0` mtu 1350, proxy traffic restored). macOS/FreeBSD
  runtime remains unverified here (typecheck only).
- **Physical phone app/root-mode state (2026-12-24):** the phone currently has the upstream
  `x-alpha-build-6f1efdb9` app/module installed with its root proxy running (VINA/Viettel
  low-ttl node). Our arm64 APK (`v7.1.6-alpha`) was installed, launched and switched to root
  mode on 2026-12-23, but the next time the phone connected (2026-12-24) it was back on the
  upstream build (app/module timestamps 2026-12-23 22:34), so the module-payload update and
  full Rust-app root-mode UI retest were not completed on the phone. Backups of the earlier
  upstream app data, module dirs and `/data/adb/magic_v2ray` are in
  `C:\Users\Administrator\AppData\Local\Temp\opencode\phone-backup-20261223\`; the phone's
  active data was left intact.
- **CI build workflow added 2026-12-23 (`.github/workflows/build.yml`).** Pushes to `alpha`,
  `v*` tags and manual dispatch run two jobs: `android` (Ubuntu: `xtask webui`, `xtask
  native --abi all --release`, `xtask android --abi all --module-zip`; artifacts
  `magic-v2rust-apks`, `magic-v2rust-android-prebuilt`) and `desktop` (Windows: `xtask
  desktop --zip --rebuild-engine`; artifact `magic-v2rust-desktop`); `release` attaches both
  APKs and the desktop zip to the GitHub Release on `v*` tags. Secret
  `MV2R_DEBUG_KEYSTORE_BASE64` is set to the base64 of the local
  `rust/android/keystore/debug.keystore` so CI APKs keep the same debug signature (remove it
  to fall back to a throwaway key with a workflow warning). First run (`51293261673`, commit
  `4c064fc`) passed: Android 13m01s, Windows desktop 10m20s; caches saved (~724 MB / ~549 MB).
  Local `rust/prebuilt` and `rust/dist` were replaced from its artifacts: xray prebuilts
  arm64-v8a `d4961e11...` / x86_64 `95e656dc...`, helper binaries embed that xray SHA-256,
  both APKs verify with signer SHA-256 `a7d89e...` (same as the local debug keystore), and
  the 268-entry desktop zip contains `magicv2ray-pc.exe`, `xray-rust.exe`/`xray-rs.exe` and
  the WASM pkg.
- **Release signing added 2026-12-24 (ADR-013).** `xtask android` now honors the upstream
  signing contract (`MV_KEYSTORE`, `MV_KEYSTORE_PASSWORD`, `MV_KEY_ALIAS`, `MV_KEY_PASSWORD`,
  `MV_KEYSTORE_BASE64`, or `MV2R_KEYSTORE.env` / `MV2R_KEYSTORE_ENV_FILE`; environment wins
  over the file) and falls back to the debug keystore when unset; command logging redacts
  password arguments and `apksigner verify` prints the signer certificate SHA-256. A
  dedicated RSA 4096 PKCS#12 release key was generated at
  `rust/android/keystore/release.keystore` (alias `magicv2rust`, CN `Magic V2Rust`, valid
  until 2054, SHA-256 `7645b9e7eac4c00c5efd12a0618f8e8f39d3e09690601a318e0aefeb614eedae`);
  `MV2R_KEYSTORE.env` holds it locally and both files are gitignored. GitHub repository
  secrets `MV2R_RELEASE_KEYSTORE_BASE64`, `MV2R_RELEASE_KEYSTORE_PASSWORD`,
  `MV2R_RELEASE_KEY_ALIAS` and `MV2R_RELEASE_KEY_PASSWORD` were pushed; the workflow's
  `android` job exports them to the build and verifies the APK signer digest, failing if it
  does not match. A local `xtask android --skip-native` dry run produced release-signed APKs
  (`signed, release-signed`, signer `7645b9e7...`). CI run `51522700983` on commit `ab1e40f`
  passed both jobs (release job skipped, no tag); its log shows `signing with release key
  .../target/android-build/release.keystore` and both APKs `release-signed`, and the
  `Verify APK signing certificate` step printed signer SHA-256 `7645b9e7...` for `arm64-v8a`
  and `x86_64`. The downloaded CI artifacts were verified locally (signer
  `CN=Magic V2Rust, OU=Android, O=Hipuu, C=VN`, SHA-256 `7645b9e7...`; arm64 32,190,686 B
  sha256 `7dfead6b...`, x86_64 33,996,995 B sha256 `bc5e21be...`) and installed over
  `rust/dist/magic_v2rust-*.apk`.
- **Physical phone Rust-app root-mode retest: passed 2026-12-24.** Backed up the phone's
  upstream app/module/data to `%TEMP%\opencode\phone-backup-20261224\mv2r-backup\` (old
  `upstream-base.apk` sha256 `69ce034b...`, module tar `e29cb1ef...`, data tar `4ab63f21...`,
  app-data tar `bd0248d0...`), stopped the upstream proxy/helper, uninstalled the upstream
  app, installed the release-signed arm64 APK (`rust/dist/magic_v2rust-arm64-v8a.apk`,
  sha256 `7dfead6b...`, `v7.1.6-alpha` code 252), installed the Rust module payload via
  `xhuskydg_helper module install --modpath /data/adb/modules/magic_v2ray --zipfile ...`
  and started the helper service. KernelSU root was not granted at first (app uid 10560);
  the user granted it in the KernelSU manager, and after relaunch the profiles loaded.
  Selected the VINA node (`panel.automationgame.fun:h_1xd0b75rytt`, VLESS XHTTP TLS) in the
  confirm dialog; UI showed `Status: RUNNING` + `VINA 0Đ XHTTP TLS`, `xraytun0` was up with
  MTU 1350, tunnel traffic egressed at `116.107.109.133` (Cloudflare trace `colo=HKG`), and
  `gstatic` generate_204 returned 204. Stop engine via the UI -> `stopped`, xray/tun gone;
  Start engine again -> running, gstatic 204. On-device hashes matched the local arm64
  prebuilts/app (`xray` `d4961e11...`, helper `2f06ec21...`, app `7dfead6b...`, bpf2socks
  `bbb3f936...`, busybox `cf3cf32a...`). Phone temp files were cleaned; the phone is left
  with our release-signed app + module installed, stay-awake enabled, and the VINA node
  running. Do not use the phone for further tests.
- **Rooted emulator test target instead of the phone: setup 2026-12-24 (AVD `morphx`,
  android-34 x86_64 userdebug).** Booted the AVD headless with `-no-window -no-audio
  -no-boot-anim -gpu swiftshader_indirect -no-snapshot -writable-system`, then `adb root` +
  `adb remount` (verity disabled, overlayfs on /system). The stock `/system/xbin/su`
  refuses apps (`su: not allowed`), the app-process seccomp filter kills `setgid`/`setuid`,
  and app processes have `CapBnd=0`, so a plain setuid su gets euid 0 but no capabilities
  and cannot write app-cache files. For test-only root on this emulator, `/system/xbin/su`
  is now a setuid client that proxies argv/stdin/stdout/exit status over a unix socket to a
  root daemon (`/data/local/tmp/rootemu/sud`, started from `adb root` by
  `/data/local/tmp/rootemu/start.sh`; rerun it after an emulator reboot), with SELinux
  permissive (`setenforce 0`). Installed `rust/dist/magic_v2rust-x86_64.apk` (release-signed,
  sha256 `bc5e21be...`) over the old AVD build, installed the Rust module payload via
  helper `module install --modpath /data/adb/modules/magic_v2ray --zipfile ... --arch x64
  --abi x86_64 --tmpdir /data/local/tmp`, and started the helper service. Verified the
  root-mode UI flow: profiles loaded, selected VINA (`panel.automationgame.fun:h_1xd0b75rytt`),
  Start engine -> `Status: RUNNING` + `VINA 0Đ XHTTP TLS`, helper `running`, `xraytun0`
  MTU 1350, `gstatic` generate_204 returned 204 through the tunnel (shell `nc`; tun RX/TX
  counters increasing), egress `116.107.109.133` (same as phone); Stop engine -> `stopped`,
  xray and `xraytun0` gone; Start again -> running, 204, egress `116.107.109.133`.
  On-device hashes matched local x86_64 prebuilts: `xray` `95e656dc...`, helper
  `656bf025...`, bpf2socks `05d89aff...`, busybox `cc5dd58f...`, APK `bc5e21be...`. Old
  2026-12-22 test files in `/data/local/tmp` remain; the emulator is left running with the
  VINA node active.
- **Known gap: in-app ModuleInstaller glue is still stubbed.** `NativeBridge.java` /
  `xtask/src/android/shim.rs` stub `apk.hashes` ("module payload hashes are not bundled in
  the shim") and `module.install_payload` ("module payload is not bundled in the shim");
  the MainActivity welcome flow only writes `run_mode` and loads the WebUI, and never calls
  `ensure_module` (only tests call it). `module_installer` pure logic/scripts exist. Both
  device verifications above installed the module payload manually with the helper
  (`xhuskydg_helper module install`), so in-app module update/install from the WebUI is not
  yet functional.
- **Upstream stable v8.0.1 sync completed 2026-12-25 (baseline `bc2b12f`, `v8.0.1`,
  code 255).** Read `rust/UPSTREAM.md` and `PARITY.md` section 9 first. Ported `5ce42ed ->
  bc2b12f` (16 commits): WebUI/core JS (country-aware DNS + routing presets auto/global/
  chinese/russian/iranian, donor page, Spoof SNI server-domain suggestion, real ping,
  synchronous restore, app-like shell, proxy HTTP response status, process rules without
  routeOnly, FakeDNS sniffing kept on), WebUI static (`index.html`/`style.css`), Persian RTL
  i18n (`i18n.json` 997 keys / 6 langs, `values-fa/strings.xml`), IPv6 gating in
  `mv2r-android`, shim 36 classes, workspace version `8.0.1`, module scripts/prop
  regenerated (`v8.0.1`/255), webui WASM rebuilt and smoke-tested. Engine reference moved
  `238bdaf -> 4eda90ce` (Xray-core v26.12.22 `cb0b20ee` + 19 fork commits) and ported in
  `core/xray-rs` branch `huskydg/xhuskydg` (pushed to `fork`): `f5db0cd4` FakeDNS
  persistence via `MV_FAKEDNS_MAPS_FD`, `ef61621c` flow-metadata SOCKS inbound, process
  identity routing + Windows/Android owner lookup, dynamic gateway host, `tls+local://`,
  DNS purpose wiring, two-week Chrome/Firefox versions + Edge UA, MASQUE establish retry,
  header-custom UDP size limits, Windows oversized datagram skip, mKCP empty segment skip,
  XTLS Vision record boundaries; `4a52200c` Android SocketAddrExt fix; `6fd0d317`
  masquerade oracle pinned to `vincentng295/Xray-core @ 4eda90ce`; `5188e05d` Android
  TPROXY cfg fix found on the emulator (`socks/tproxy.rs` and `UdpReply::Transparent` were
  gated on `target_os = "linux"` only; Android now included). Open Go-fork gaps are
  recorded in `PARITY.md` section 9 (finalmask TURN, Chromium h2 imitation,
  rawpacket/fakehello, `MV_DNS_SYSTEM_FD` dynamic system DNS list, reused-connection probe
  delay, XDNS DoH). Emulator-found WebUI fix: `main_shell`'s `adv_json`/`set_adv` used the
  retired lexical `advSettings`; they now delegate to `app_state::adv/set_adv`, so language
  selection (Persian RTL, `"lang":"fa"` saved, survives restart), domain strategy and
  routing-rule reorder work. Prebuilts rebuilt for both ABIs (xray `4e0ca613...` arm64 /
  `0197a9d2...` x86_64; helper `83ad8a1a...` / `2e3b5e3b...`; bpf2socks, busybox), both
  APKs rebuilt release-signed (`7645b9e7...`, v8.0.1/255); desktop zip rebuilt locally
  (`magic_v2rust-pc-x86_64-pc-windows-msvc.zip`, 29,076,031 B, 268 entries, sha256
  `b235244e...`, fresh release engine `xray-rust.exe` 28,543,488 B passes `config check`) and
  by the Build workflow's Windows job. Host checks: rust workspace fmt/clippy clean,
  `cargo test --workspace` green, engine suites green (with the same 10 environment-caused
  Windows failures listed in PARITY section 9), masquerade oracle fixtures 9/9 exact, gRPC
  fixtures JSON-equal, wasm smoke OK. Rooted emulator x86_64 pass on 2026-12-25 (release
  APK + module installed with bootstrap helper, adb root/remount, SELinux permissive, test
  root daemon): TUN running (`xraytun0` MTU 1350, gstatic 204 via tun, counters rising,
  egress `116.107.109.133` VN); TPROXY running (`xray (tproxy=:810)`, `XRAY_TP_HS/PRE/OUT`
  mangle rules with counters, gstatic 204, egress VN, no xraytun0); bpf2socks config
  generates `__asterisk_flow_v1` but the emulator kernel rejects eBPF and the helper fails
  closed (expected); `gateway.local` resolves `10.0.2.15` + `fec0::5054:ff:fe12:3456`;
  WebUI v8.0.1 pages verified (status check page with IP lookup + HTTP server response time,
  About donation page with bank/PayPal + live Donors list through the proxy, Installed
  version v8.0.1, Root engine selector, Persian RTL + persistence). Physical phone
  untouched; emulator and adb server stopped afterwards.
- **Upstream stable v8.1.3 sync completed 2026-12-28 (baseline `1968c6a`, `v8.1.3`,
  code 263).** Read `rust/UPSTREAM.md` and `PARITY.md` section 10 first. Ported `bc2b12f ->
  1968c6a` (33 commits): WebUI/core JS (centered action-menu dialog, sticky headers with
  Save/Apply actions + Exclude Apps controls, header-height ResizeObserver, server test-log
  popup (`testLog`), PC backend upstream-interface/tether rules and hidden desktop settings,
  `/api/net/ifaces`, remember-me remote login, flat SS/SOCKS/HTTP settings, Hysteria2
  `user:pass` + pin-only TLS, DNS app purposes, `settings.multiplex` for VLESS/VMess, flat
  reverse conversion), shipped webroot/CSS synced (WASM shell kept), i18n 1001 keys/6 langs,
  Android keep-Xray-on-unselected-networks (`MagicVpnService` standby tun/reload/switch,
  `NonRootEnv` flat hotspot SOCKS settings), shim 36 classes/manifest v8.1.3, helper `radvd`
  IPv6 hotspot decoy RAs + WebUI bypass changes, desktop password login/lockout (`auth.rs`),
  `-listen`/`-cert`/`-key`/`-set-password`, TLS, Linux ip-rule protection (`protect.rs`),
  upstream interface/`/api/net/ifaces` (excludes Linux `lo`), IPv6 drop, version `v8.1.3`;
  `install.sh` + `xtask desktop --linux-tar --target` + Build workflow `linux` job (amd64
  and arm64 tarballs + `.sha256`; initial CI failures fixed by installing
  `libc6-dev-arm64-cross`/`g++-aarch64-linux-gnu`, fixing the Linux-only process-finder
  let-else in engine `253c05ca`, failing packaging when the engine is missing, and verifying
  tar entries from one listing). Engine reference moved `4eda90ce -> 83710ea` and ported in
  `core/xray-rs` branch `huskydg/xhuskydg` (pushed to `fork`): `75244eb6` (SniffedFromIP
  freedom original-IP dial across SOCKS/reverse/TUN, Windows/Linux system DNS discovery for
  `localdns`, skip-list API, `settings.multiplex` validation), `0547c87b` (masquerade oracle
  pin 83710ea, 55/55 fixtures exact), `253c05ca` (Linux process-finder build fix). Open gaps
  recorded in `PARITY.md` section 10: new VLESS Multiplex runtime (`settings.multiplex`
  parsed/accepted but streams fall back to ordinary connections; legacy `outbound.mux` keeps
  old Mux.Cool), Linux TUN system-DNS skip wiring, desktop OS TUN creation (fd-only TUN;
  wintun still missing; Linux server package ships panel/auth/TLS/installer but has no OS
  tunnel for a tun inbound), plus section 9 carried gaps. Host checks: fmt/clippy clean,
  `cargo test --workspace` green; engine `xray-config`/`xray-cli` tests, `xray-transport`
  850 passed / 5 known Windows env failures, `xray-core-rs` lib 828 passed / 9 known Windows
  env failures + new sniffed-from-IP integration test; 55/55 oracle fixtures exact; WASM
  smoke OK; Windows desktop package smoke (version, password login/info/ifaces/CSRF/logout);
  rooted x86_64 emulator: release APK + module v8.1.3/263 installed, helper/engine running,
  `xraytun0` up, freedom TUN + SOCKS smoke HTTP 301 with tun counters rising, v8.1.3 WebUI
  rendered (emulator/adb stopped after); Linux amd64 release tarball smoke (version,
  `install.sh help`, login/info/ifaces excluding `lo`, TLS) + arm64 archive/checksums.
  Release `v8.1.3` published from tag commit `fcfd99d` (Build run `52183529981` green):
  `magic_v2rust-arm64-v8a.apk` 32,415,966 B sha256 `dd848651...b363fd`;
  `magic_v2rust-x86_64.apk` 34,234,563 B sha256 `8aab668a...c541050`;
  `magic_v2rust-pc-x86_64-pc-windows-msvc.zip` 29,173,870 B / 268 entries sha256
  `a74fde11...f7ef3791`; `magic_v2rust-linux-amd64.tar.gz` 28,281,890 B sha256
  `51c6a011...821b0e03`; `magic_v2rust-linux-arm64.tar.gz` 26,899,371 B sha256
  `438e4c63...1dd5db945`, each with a `.sha256` asset; both APKs apksigner-verified
  `7645b9e7...eedae`, v8.1.3/263; release notes updated. Physical phone untouched.
- Next: implement the new VLESS Multiplex runtime, desktop OS TUN creation (wintun/netlink
  TUN) so the desktop/Linux server proxy works, in-app ModuleInstaller glue (`apk.hashes`,
  `module.install_payload`, startup `ensure_module`); 32-bit prebuilts, remaining engine
  gaps (`MV_DNS_SYSTEM_FD` fd list, TURN finalmask, Chromium h2 imitation,
  rawpacket/fakehello, reused-connection probe delay, XDNS DoH, Linux TUN DNS skip), ECH,
  Shizuku/tethering live test, ADB pairing protocol, NSIS installer.

## Tools available on this machine

- `cargo`/`rustc` 1.100 (default); `rustup` toolchain **1.96.0** with
  `aarch64-linux-android` + `x86_64-linux-android` targets added (required by
  `core/xray-rs/rust-toolchain.toml`); default targets `x86_64-pc-windows-msvc`,
  `aarch64-linux-android`, `x86_64-linux-android`, `wasm32-unknown-unknown`.
- Node 26 (oracle for `helper.js`), JDK 25, Android SDK at `C:\android-toolchain\android-sdk`
  (platforms 36/37, build-tools 35–37, emulator + android-34 x86_64 image, NDK
  `27.3.13750724` installed at `<sdk>\ndk\27.3.13750724`).
- bpf-linker 0.13.0 + nightly 1.103 in `C:\bpf2socks` toolchain setup (for rebuilding the
  eBPF ELF; prebuilt object is committed in the fork).
- `gh` authenticated as `Hipuu`; crates.io reachable.

## Traps found

- `vars.js` must be loaded **after** `helper.js` in the Node oracle: `vars.js` reads
  `DEFAULT_FOREIGN_DNS` / `DEFAULT_DIRECT_DNS_DOMAINS` defined at the top level of `helper.js`.
- PowerShell redirects Node's stdout as UTF-16; have Node write UTF-8 files itself when capturing.
- `git fetch origin xray-rs` in the shallow upstream clone takes minutes (large pack); the submodule
  URL and branch are already recorded in the `xray-rs` branch's `.gitmodules`.
- There is a second clone at `C:\c\Magic_V2Rust` and `C:\c\_magic_v2ray_upstream` from setup
  exploration; the canonical workspace is `C:\Magic_V2Rust`.
