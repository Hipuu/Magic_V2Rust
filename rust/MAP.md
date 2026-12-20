# Magic V2Rust — port map

Goal: **Magic V2Rust**, a fork of [vincentng295/Magic_V2Ray](https://github.com/vincentng295/Magic_V2Ray)
(`Hipuu/Magic_V2Rust`), with every piece of project-owned code rewritten in Rust. The original
Java/C/C++/Go/JavaScript sources stay in this repository as the reference until a unit passes its
parity gate, then they are removed at cut-over (ADR-001).

All Rust lives in a single Cargo workspace under `rust/`. Decisions are in
[`DECISIONS.md`](DECISIONS.md), domain terms in [`GLOSSARY.md`](GLOSSARY.md), session state in
[`HANDOFF.md`](HANDOFF.md), and user-corrected behavior in [`RULES.md`](RULES.md).

## Units

State values: `open`, `claimed by <session> <date>`, `done` (gate + parity passed).

| Unit | Original (reference) | Rust target | State |
|---|---|---|---|
| U1 `config-core` | `app/src/main/assets/webroot/helper.js` (2 681 lines): hosts/DNS/routing helpers, `convert_uri_to_xray_json`, `convert_outbound_to_uri`; defaults from `vars.js` | `rust/crates/mv2r-core` | **claimed by session 2026-12-20 22:05** — closing: Node-oracle fixtures for every supported URI scheme and option branch |
| U2 `desktop` | `desktop/*.go` (Go PC edition: WebUI host, REST API, engine supervisor, tray) | `rust/crates/mv2r-desktop` | open |
| U3 `helper-applets` | `native/jni/{main,proxy_control,openxtun,vpnrun,dnsjson,tcping,obsprobe,randport}.cpp` | `rust/crates/mv2r-helper` (`applets`) | open |
| U4 `helper-service-core` | `native/jni/service/{paths,common,service,settings,util,log,worker,xray_verify,proc_track,service_main,control}.c/h` | `rust/crates/mv2r-helper` (`service`) | open |
| U5 `helper-xtables` | `native/jni/service/{ipt.c,ipt.h}` + `native/tests/{test_ipt,test_counters,test_fallthrough,test_traffic}.c` | `rust/crates/mv2r-helper` (`xtables`) | open |
| U6 `helper-netlink` | `native/jni/service/{netlink.c,netlink.h}` | `rust/crates/mv2r-helper` (`netlink`) | open |
| U7 `helper-routing` | `native/jni/service/{routing,iface,ula,iphunt,exclude,tether,bpf,xray,latency,traffic,subupdate,sysdns,dnsrefresh,webui,xraylog}.c` | `rust/crates/mv2r-helper` (`service`) | open |
| U8 `webui-core` | `webroot/{vars,i18n,theme,settingsio,geoassets,appsettings,backnav,updatecheck,exportlogs}.js` | `rust/crates/mv2r-webui` (wasm32) | open |
| U9 `webui-app` | `webroot/{main,external,excludeapps,helper(DOM glue),remote-*}.js`, `index.html` wiring | `rust/crates/mv2r-webui` (wasm32) | open |
| U10 `android-bridge` | `MainActivity`, `KsuBridge`, `HttpBridge`, `RootShell`, `ModuleInstaller`, `OomGuard`, `AlwaysOn`, `AppPrefs`, `MiniJson` | `rust/crates/mv2r-android` | open |
| U11 `android-vpn` | `MagicVpnService`, `VpnController`, `NonRootEnv`, `UidLookupServer`, `CoreTileService`, `ProxyNotifier`, `TrafficMeter` | `rust/crates/mv2r-android` | open |
| U12 `android-external` | `External*.java`, `ProviderBrowserActivity`, `ExternalNodeAccessActivity` | `rust/crates/mv2r-android` | open |
| U13 `android-remote` | `Remote*.java`, `RemoteWebServer`, `RemoteWebMain`, `login.html`, `remote-*.js` | `rust/crates/mv2r-android` (shared server with `mv2r-desktop`) | open |
| U14 `android-hotspot` | `Hotspot*.java`, `ShizukuHotspot`, `Adb*.java`, `IHotspotService.aidl` | `rust/crates/mv2r-android` | open |
| U15 `android-support` | `DnsRefresh*`, `GetRealInterface`, `LogExporter`, `UpdateChecker`, `UpdateJobService`, `ApkInstaller`, `GeoAssets`, `NetInfo`, `BatteryOpt`, `Terms`, `SystemUi`, `HiddenApi`, `RunMode`, `LatencyProbe`, `LocalProxy` | `rust/crates/mv2r-android` | open |
| U16 `build-module` | `build.sh`, `module/*.sh`, `stub/*`, `gradle/*`, `AndroidManifest.xml` | `rust/xtask` (`cargo xtask`) | open |

## Dependency decisions (see DECISIONS.md)

- **Proxy core**: `core/xray-rs` — Rust client core (`vincentng295/xray-rust`, fork of
  `aimalygin/xray-rust`), already used by upstream's `xray-rs` branch. Go Xray-core, bpf2socks,
  BusyBox and curl submodules are dropped.
- **Shared core**: `mv2r-core` is the single source of truth for URI parsing, Xray JSON generation,
  hosts/DNS/routing rules, subscription decoding and settings models.
- **Platform crates**: `mv2r-helper` (Linux/Android daemon + applets), `mv2r-desktop` (PC edition),
  `mv2r-webui` (wasm32 Web UI), `mv2r-android` (JNI library + generated component shim).

## Open questions

- Android framework entry points (`VpnService`, `TileService`, `ContentProvider`, receivers) cannot
  be subclasses written in Rust without a shim. ADR-007 records the chosen approach; revisit if the
  user requires zero Java/DEX even as generated output.
- End-to-end device verification needs an Android NDK toolchain and an emulator; host-side parity is
  proven with Node (helper.js), Go (desktop), C (native tests) as oracles.

## Out of scope

- Third-party upstreams are consumed, not rewritten: `xray-rust` core, `geoip.dat`/`geosite.dat`
  data, Android SDK/Gradle, Rust crates. Everything written by the Magic V2Ray project is in scope.
- Translating documentation and i18n *data* is not code; strings are carried over as data.
