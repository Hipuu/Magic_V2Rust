# Magic V2Rust — feature parity checklist

The fork must keep **every feature of the original Magic V2Ray v7.1.6** while the
implementation moves to Rust. This file is the feature-level view; `MAP.md` is the
unit-level plan. A feature is only `[x]` when its Rust code is merged and covered by
tests (host parity tests where the feature is platform-independent).
Sections 1-7 track the original v7.1.6 rewrite; **section 8 tracks the upstream `alpha`
sync to `5ce42ed` (`v7.1.6-alpha`, versionCode 252)**.

Legend: `[ ]` open · `[~]` in progress · `[x]` done (Rust, tested) · `[!]` needs a
decision because the original relies on a non-Rust third-party binary.

Repository cleanup (2026-12-22): the original implementation trees were removed after the
cut-over — `app/src/main/java` (old Java app; the 4 hotspot helper classes now live as
templates inside the Rust shim generator at `rust/android/shim/templates/java`), `native/`
(C helper/applet sources and submodules, `native/curl`, `native/busybox*`, `native/bpf2socks`),
`desktop/` (Go PC edition), `core/xray-core` (Go engine submodule), `gradle/*` +
`build.gradle`/`settings.gradle`/`gradlew*`, `build.sh`, `stub/build-stub.sh`, `scripts/`,
`.github/` (old CI + JS/Python checks; the i18n completeness check is now the Rust test
`mv2r-webui/tests/i18n_check.rs`). Kept for the build/tests: `app/src/main/{aidl,res,assets,
AndroidManifest.xml}` (IDL/resources/static webroot), `module/` (generated module scripts,
geo data, `module.prop`, META-INF), `stub/action.sh` (generated), `docs/` (upstream docs),
`core/xray-rs` (our engine fork), `rust/references/webroot` (frozen JS oracle references).

## 1. Config generation & node model (U1, `mv2r-core`)

- [x] Node URI parsing for all schemes: `vless://` (TLS/REALITY/Vision/encryption,
      tcp/ws/httpupgrade/xhttp/h2/grpc/kcp/xdrive, tcp-http header), `trojan://`,
      `vmess://` (all transports, ECH/VCN/pinning), `ss://`/`shadowsocks://`
      (SIP002, legacy whole-base64, plain, extended transports, v2ray-plugin),
      `wg://`/`wireguard://` (reserved, MTU, addresses), `hy2://`/`hysteria2://`
      (salamander/gecko obfs, brutal congestion, port hopping, pinSHA256),
      `masque://` (WARP + basic auth, headers, DNS), `socks://`/`socks5://`,
      `http://`/`https://`, `freedom://`, `chain://` (hopList + legacy hop1/hop2).
- [x] FinalMask (`fm` / `finalmask`) extraction, merge (tcp/udp/quicParams passthrough)
      and URI serialization.
- [x] Proxy chains (2..16 hops, dialerProxy wiring, tagged rule/policy-group chains).
- [x] Custom DNS hosts parsing (JSON / legacy text / real hosts file), validation,
      entries UI helpers, serialization, default pins (`gateway.local` alias, DoH pins).
- [x] DNS engine options, legacy vs Local DNS mode, FakeDNS pools (non-ULA v6 pool),
      outbound-resolve servers, per-upstream routing rules, query strategy migration.
- [x] Exposed SOCKS5 inbound (auth/noauth, IPv6 dual-stack bind).
- [x] Custom routing rules (domain/ip/port/source/sourcePort/network/protocol/process),
      process UID resolution (Android multi-user `pkg@user`, UID cache, unknown apps,
      PC pass-through), rule-node outbounds, ext outbounds, policy groups/balancers
      (random/roundRobin/leastPing/leastLoad + observatory), active group switch.
- [x] Root engine selection in config: `tun` vs `bpf2socks` (flow token, socks tun-in,
      IPv6-off block rule), WireGuard `noKernelTun`, mux/fragment, sniffing overrides.
- [x] Reverse conversion `convert_outbound_to_uri` for all supported outbounds.
- [x] 1 219 oracle fixtures pass byte-for-byte/structurally against `helper.js` + `main.js`
      reference functions (638 convert, 53 chain, 272 helpers, 93 profiles, 163 reverse).

## 2. Profiles, subscriptions, settings storage (WebUI logic → Rust)

- [x] `advSettings` defaults, DNS/Traffic setting key tables & reset snapshots, LAN bypass
      CIDR table, file-name constants (`mv2r-core::settings`, generated from `vars.js`).
- [x] `settings.base64` / `profiles.base64` encode/decode helpers (`utoa(JSON.stringify)` ↔
      `JSON.parse(decodeBase64)`).
- [~] Profile/node CRUD, categories/folders, active node selection (`active_config.txt`):
      parsing/dedup/stable-id logic is Rust (`profiles.rs`); UI flows still in JS.
- [~] Subscription import: URI extraction, base64 blob decoding, import text classification,
      `Subscription-Userinfo` parsing are Rust; fetch through `ksu.httpRequest`, auto-reload
      markers and the hourly hand-off files are still JS/daemon.
- [x] Migration/load routines in Rust (`mv2r-core::settings_migrate`): `migrateDnsSettings`,
      `migrateLanBypassSetting`, `parseDnsEntries`, `loadState` pure merge (profiles/settings
      parsing, legacy config carry-over, `initHostsFile` external), mark-255 helpers,
      autocheck/pending-sublist parsing, verified by 792 main.js oracle fixtures.
- [x] Routing/policy-group pure logic (`routing_ui`): node remark lookup, route-node URI
      collection, policy group collection/filtering/enabled ids, legacy migration,
      `resolve_xray_config` config assembly for chain/policy-group/external-group;
      profile append/dedup/stable-id and `_migrateNodeIds`; node details/serialize/URI
      builders (`node_config`); misc validators/formatters (`webui_misc`).
- [ ] Node probing flows (TCPing, real delay / Check HTTP, IP check) wiring (pure
      `node_probe_target` ported; shell orchestration still JS).
- [ ] Policy group & chain editing UI flows (DOM), routing tab presets/drag-drop, process
      picker, DNS modals, Traffic Monitor tab, Latency tab, IP hunter (formatters/parsers
      ported; DOM orchestration still JS).
- [~] Backup/restore by scope (`settingsio`), export logs with UUID masking (`exportlogs`),
      app settings helpers (`appsettings`), theming (`theme`: palettes/schemes/LCH), back
      navigation state (`backnav`), update check (`updatecheck`), native clipboard shim:
      ported to `mv2r-webui` with Node-oracle tests; DOM/click flows call wasm exports
      through the transitional global bridge (removed at page cut-over).
- [x] i18n: `t()`, language detection/resolution and all language tables extracted into
      `mv2r-webui/data/i18n.json` by `rust/tools/dump-i18n.mjs` (en, vi, ru, zh-CN, zh-HK,
      zh-TW), validated by Node-oracle fixtures; CI key-completeness script still applicable.
- [x] Geo asset management (`geoassets`), Exclude Apps tab (`excludeapps`) and page
      bootstrap (`loadState` DOM-ready, visibility/pagehide hooks) ported to `mv2r-webui`;
      pages still reference the old JS until the cut-over.
- [ ] CI security invariants carried over: no interpolated shell, no `escapeAttr`,
      no `curl` from WebUI, no unconditional `allowInsecureTls`.

## 3. Web UI (U8/U9, `mv2r-webui`, Rust → WebAssembly)

- [x] WebAssembly build pipeline: `cargo run -p xtask -- webui` builds `mv2r-webui` for
      wasm32-unknown-unknown with matching wasm-bindgen into `mv2r-webui/pkg/`
      (`mv2r-webui.js` + `mv2r-webui_bg.wasm`), loader demo + Node WASM smoke test.
- [~] Ported page modules (same global names, exported from wasm): all `helper.js` config
      functions, `t()`/language detection, `MVTheme`/`ThemePalette`, update check handlers,
      `exportLogs`, settings import/export handlers, `appsettings` bootstrap, `initBackNav`,
      native clipboard shim. `webuiInit` bootstrap installs them.
- [~] Ported page modules (batch 2, same global names): Exclude Apps tab logic (`excludeapps`),
      geo database manager (`geoassets`), external-connect UI + request check/resolve/overlay
      (`external`), remote-mode shims (`remote_shim`, `remote_override`, `remotewebui`,
      `remote_login`), async bridge helpers (`js_async`), `webuiInit` bootstrap ordering;
      verified by Node-oracle fixtures and WASM smoke checks. DOM-only bits (XHR execution,
      chunked geo upload picker, inline rename, modals) compile for wasm32 but need a
      WebView check.
- [~] Batch 3 `main.js` port: page shell (`applyI18n`, language switch, loading/toast/confirm/
      choice, `execShell`/`writeFileB64`, `switchTab` with dirty tracking, menus, external
      links), **Xray Log tab**, **Custom Hosts tab** (paged list, add/edit/delete, merge,
      import/export, file sync), pure helpers (DNS/host discovery, `validateCustomConfig`,
      edit-form JSON checks, routing reorder/domain strategy, usage formatting, policy group
      meta, Shizuku errors, escapeHtml).
- [~] Batch 4 `main.js` port: `state_flow` (+`app_state` bridge) — `loadState`, `saveProfiles`,
      `saveActiveConfig`, `resolveXrayConfigChecked`, `applyActiveConfig`,
      `writeProConfigAndReload`, `toggleProMode`, selection/delete/dedup/category ops,
      subscriptions (`reloadCategory`, `fetchSubscription`, `processImport`, `importFromText/
      Clipboard/File`), settings form bind/save + DNS UI helpers, status display and
      `toggleService`; `dashboard` — `renderProfiles` (categories/nodes/flags/policy groups/
      loading rows/context menus), copy payload/full config; `node_modal` — node add/edit
      modal, `_collectEditFormData`/`saveEditedNode`, subscription edit modal, proxy-chain
      modal. 122 unit + 38 oracle tests, wasm smoke OK.
- [~] Batch 5 `main.js` port: `core_exports` (all core helper globals exported),
      `providers` (provider info checks/site/shortcut), `settings_tabs` (DNS modal,
      traffic/network forms, run mode, LAN bypass, expose socks), `dns_flow`
      (`_dnsjsonQuery`, `resolveOutboundViaSystemDns`, `finalizeConfigDns`,
      `injectGatewayLocalHosts`/`injectLocalDnsHost`), `routing_tab` (rules render/modal/
      presets/process picker/`_startDragSort`/move node/policy group), `probes` (test slot,
      xray test inbound/probe script, tcping/obsprobe/real delay/IP check, flags lookup),
      `monitors` (proxy info, traffic monitor pollers/charts/device control, latency
      monitor, IP hunter, Shizuku share card, WARP account, pending sublist, deep links,
      suspend/resume), `web_common`. **403/403 `main.js` functions exported**; every
      `index.html` inline handler and transitional-bridge lookup resolves. 202 tests in
      mv2r-webui (155 unit + 9 batch5 + 38 oracle), wasm smoke OK. DOM glue is oracle/
      smoke-tested but not yet exercised in a real WebView.
- [x] Page cut-over: `index.html`/`login.html` load `loader.js` (module) which initializes
      the WASM bundle, publishes exports on `window` and calls `webuiInit`; all 18 original
      JS files removed from `app/src/main/assets/webroot` (frozen copies in
      `rust/references/webroot`; oracle/smoke tools read them there). `xtask webui` stages
      `pkg/` into the shipped webroot (gitignored); `webuiInit` runs only the login wiring on
      `login.html`; remote server serves `/loader.js` + `/pkg/` to anonymous visitors with
      `application/wasm`; desktop shim/override script injection retired (bundle installs
      them). Checked by workspace tests + wasm smoke + remote_http/desktop server tests.
- [ ] Real WebView/device pass of the cut-over pages (DOM flows, module/wasm loading from
      `https://appassets.local/webroot/`, theme application timing before wasm loads);
      desktop packaging must ship `pkg/` next to the webroot.

## 4. Native root daemon & applets (U3–U7, `mv2r-helper`)

- [x] Applets: `service`, `proxy_control` (FIFO protocol, `REQ <reply> <verb>`, all verbs
      passed through, validation, timeouts, log_read, logging), `openxtun` (TUNSETIFF, uid/gid
      drop, exec with `XRAY_TUN_FD`), `vpnrun` (abstract socket, SCM_RIGHTS, DNS fd), `dnsjson`,
      `tcping`, `obsprobe` (h2c + gRPC + protobuf), `runas`, `get_randport`. Linux/Android
      backends compile-checked; logic covered by fake-backed host tests.
- [x] `curl` applet in Rust: HTTP/HTTPS with verified TLS (rustls + pure-Rust RustCrypto
      provider), `--cacert`/`--capath`/`-k`, `--socks5`/`--socks5-hostname`/`-x` (SOCKS5/5h,
      HTTP proxy), redirects/limits, `-f`, timeouts, `--max-filesize`, `--doh-url` (RFC 8484),
      headers/UA/data/auth, `-o`, `-w`, `-I`, `--compressed`; curl-compatible exit codes.
      Covers every Magic V2Ray caller (subupdate direct + SOCKS, stub/action scripts).
      Caveats: pure-Rust TLS crypto provider is not formally audited (no C toolchain for
      ring/aws-lc on aarch64 here); non-HTTP protocols, uploads, cookies, `--retry` are
      rejected with exit 2. 22 new tests; helper total 299 tests.
- [x] `xhuskydg_helper` integrity check (`MV_XRAY_SHA256` SHA-256 against the engine binary,
      exact failure messages).
- [x] Boot sequencer, runtime dir (STUB_DIR) prep, `service --stop`, legacy path cleanup,
      mountinfo parsing, shutdown order, probe (`-p`), OOM-protect hook.
- [x] Control FIFO loop with queue + executor worker, immediate `status` /
      `latency_heartbeat` / `log_flush` replies, reply framing, timeout handling, logging to
      `proxy_control.log`; U7 verbs plug in through `ServiceOps`.
- [x] Xray lifecycle (U7): start/stop/reload/restart, root tun creation (addresses,
      MTU, ula), uid/gid drop (9999), ambient caps, in-RAM log ring buffer, proc tracking
      and reaping, exact status words (`running`/`stopped`/`crashed`). Root-mode fixes
      2026-12-22: engine binary is `<moddir>/bin/xray`; xray stdout/stderr are wired to
      the logger's xray pipe (startup errors visible in `log_read`/`xray.log`); netlink
      rule message types corrected to the kernel ABI (`RTM_NEWRULE`/`DELRULE`/`GETRULE`
      = 32/33/34 — wrong values made every `ip rule add` fail silently with ENODEV/ERANGE,
      so marked traffic was not routed to `xraytun0`).
- [x] Native xtables engine (`IPT_SO_*`), atomic table replace, counter preservation,
      mac/quota matches, fallthrough handling, xtables lock flock (U5 done, 37 tests),
      including traffic chain image helpers & device block/quota control state.
- [x] Netlink engine (U6): typed rule/route/addr/link/neighbour messages, policy-rule table
      reads, `ip monitor` stream, addr-show rendering; `NetlinkBackend` trait with fake and
      Linux/Android backends.
- [x] Routing/firewall (U7): PROXY_MARK bit 30, table 100 + blackhole metric 4000, uid 9999
      rules (pref 1000/31500), LAN bypass, bypass interfaces, network modes, hotspot
      PREROUTING/NAT DNS/MSS clamp, filter-table inbound protection, HOLD/RELEASE rules, IPv6
      handling, ULA decoy, IP hunter, DNS NAT chain, `root_direct_window`, fake-ICMP rules.
- [x] Interface selection: `GetRealInterface` bridge, caching, fallback upstream, upstream
      pinning (auto / named), netinfo formatting, interface monitor. The Java side
      (`GetRealInterface.java`, `ConnectivityManager` scoring + `app_process` entry) now
      ships in the generated shim template set (verified on the emulator 2026-12-22).
- [x] Exclude Apps chain + inotify apps monitor, app UID records, `proxy_allow_self`.
- [x] Traffic Monitor: MV2R_HS_UP/DN chains, neighbour clients, counters + sysfs, atomic
      `run/traffic` report (`T/O/E/R/D/H/M/B/L/Q`), readonly poll, reset, on/off persistence,
      device control chains (block / limit / limit_all / reset_mac, `traffic_ctl` file).
- [x] Xray lifecycle (`xray.c`): start/stop/restart/reload, root tun creation + `XRAY_TUN_FD`,
      uid/gid drop, verified `bin/xray` exec, pidfile, log ring/flush, enabled flag, hold and
      release around restarts, `ServiceOps`/`RealOps` wiring for all root-mode verbs.
      **Root-mode emulator pass 2026-12-22** (AVD morphx android-34 x86_64, `adb root`, no
      KernelSU): helper as root, `proxy_control start` → `running`; xray dropped to uid
      9999 with ambient caps; `xraytun0` up (198.18.0.1/16, MTU 1350); ip rules 1000
      (uid 9999 → eth0), 1010 (fwmark 0x40000000 → table 100), 5000/5010/5020/6000, table
      100 default dev `xraytun0`; engine reads phone config (`config.v3.json`, VINA VLESS
      xhttp+tls node) with geodata from the inherited asset fd. Real proxy traffic: SOCKS5
      `127.17.1.3:808` → Cloudflare trace exit `171.234.89.51` loc VN (direct
      `123.16.235.24`), `https://www.speedtest.net/` HTTP 200; TUN path (marked uid 0 curl)
      also exit `171.234.89.51`. `proxy_control stop` → `stopped`, tun/rules/routes removed,
      direct traffic restored; clean start/stop cycle leaves only the original empty
      `XRAY_EXCLUDE_APP` chain while the daemon runs.
- [x] Latency monitor (SOCKS5 probe, heartbeat), subscription auto-update worker (downloads
      currently via the stubbed `curl` applet), DNS refresh, remote WebUI supervisor, sysdns
      socket (`MV_DNS_SYSTEM_FD` framing + bridge), log daemon.
- [~] `bpf2socks` root engine: all Rust-side glue in `mv2r-helper` is ported (token/config
      JSON, token-prefix routes, bridge probe/spawn/stop/track, tether selectors/reply rules/
      routes/forward guard, TC clsact attach/detach, fake-ICMP rules). Upstream forked to
      `https://github.com/Hipuu/bpf2socks` and rewritten in Rust on its default branch
      `rust-rewrite` (commit `01905f6`, C kept under `reference/`): `bpf2socks-core` (config/
      ABI/SOCKS/PROXY-v2/policy/stats + 55 tests), `bpf2socks-bpfgen` (raw eBPF emitter port
      of `cgroup_prog.c`), `bpf2socks-ebpf` (Aya TC/sk_reuseport/UDP6-recovery programs, ELF
      linked with bpf-linker, committed at `resources/bpf2socks-ebpf.o`), `bpf2socks` binary
      (CLI `--probe/--start/--stop/--stats`, bpf(2) layer, ELF loader, SOCKS bridge, PID/lock/
      stats), `xtask ebpf/android`; 74 host tests pass, aarch64/x86_64-linux-android check
      clean. Still open: kernel verifier/cgroup/TC on a rooted device, simplified UDP/TCP
      bridge vs C, unported interface-policy/network-selection watchers, and bundling the
      built `bpf2socks` (now cross-built for Android by `xtask native` into
      `rust/prebuilt/<abi>/bpf2socks`) into the Magic V2Rust APK/module payload.
- [x] Module/stub scripts generated from Rust (`xtask/src/modscripts.rs`;
      `cargo xtask module-scripts [--regen|--stub-zip]`, checked-in and idempotent):
      `module/{customize,service,action,uninstall}.sh`, `module/module.prop`, `stub/action.sh`
      are thin platform-mandated shells; install/action/uninstall/restore logic lives in the
      Rust helper applet `xhuskydg_helper module <install|action|uninstall|restore>`
      (`mv2r-helper::applets::module`, host-tested with real zip fixtures + fake runner),
      external-session restore runs at daemon start. `stub/build-stub.sh` equivalent is
      `module-scripts --stub-zip` (prop parsing, version/tag, SHA-256 pinning, zip). Inventory
      + rationale in `module/README-RUST.md`.
- [x] BusyBox replaced by Rust `mv2r-busybox` crate: multicall binary dispatching by argv[0]
      or `busybox <applet>`, `--list/--help/--version`; ~60 native applets (file ops, grep/
      sed/awk subset, tr/cut/sort/uniq/head/tail/wc/seq/expr/tee/base64/od/hexdump/dd,
      sha256sum/md5sum, sleep/date/uname/id/whoami/env/test/xargs/ps/kill/pidof/pgrep/pkill/
      timeout/df/du, find, stat, cmp, mktemp, nproc, printf…), toybox delegation for
      chcon/restorecon/getprop/setprop/tar/unzip/gzip/zcat/unknown; 43 tests. Android builds
      via `cargo xtask native --only busybox --abi all` → `rust/prebuilt/<abi>/{busybox,
      libbusybox.so}` (1.81/2.01 MB, 16 KB-aligned). No `sh` (platform shell stays).
      Remaining: 32-bit ABIs have no prebuilt binaries; sed/awk gaps documented; no device
      test; `xtask android` payload staging of `libbusybox.so` pending (Android session).
- [x] `cargo xtask build-all` orchestrates webui + native + android; reference `build.sh` /
      `stub/build-stub.sh` left as comparison/CI scripts (Rust equivalents exist).

## 5. Android app (U10–U15, `mv2r-android`)

- [~] Android JNI bridge + generated Java shim: `jni_bridge` exports 71 `NativeBridge`
      natives (all `catch_unwind`-guarded); `android_jni::Engine` composes the pure modules;
      `android_host` implements the host traits over `PlatformOps`. Generated 25-class shim
      (`xtask/src/android/shim.rs`, `rust/android/shim/**`): `MainActivity` WebView + asset
      interception + welcome screen + `KsuJs`, `NativeBridge` runner, `MagicVpnService`,
      `ProxyNotifier`, `TrafficMeter`, `UidLookupServer`, `SystemDnsServer`, providers/
      receivers/tile/AIDL services, `RemoteWebMain`/`RemoteWebService`. Batch 3: real
      HTTP(S)/SOCKS5 client (`http_client`, now loading Android system CA store with webpki
      fallback), updater/ApkInstaller flow (`update_runtime`, PackageInstaller ops, SAF
      pickers, shortcut pinning), real Remote WebUI server (`remote_runtime`, Tokio runtime),
      external API `nodes.list/active` from real profiles/active config, prompt approve/trust/
      deny, node-access grants, staged-asset install/discard (`external_assets`). Batch 4:
      `vpn_runtime` + `MagicVpnService` full start hand-off (tun from Rust plan, UidLookup +
      SystemDns servers, helper `vpnrun` with tun/DNS fds over LocalServerSocket/SCM_RIGHTS,
      xray log pump/trim, exit watch, reload, foreground notification, network switch
      debounce, suspend/resume, revoke cleanup; non-root env config transform, settings/
      active-config/override resolution, asset copies, root control scripts);
      `proxy_notifier` live notification titles/texts/traffic; `external_app_log` prefs
      ops (`applog.*`); `log_export_host` full collection/redaction/ZIP (`logsBuildZip`);
      `ui.palette` dynamic colors; root `app_process` apps/icon via system Context; root
      shell pooling (3 persistent `su` shells); `hotspot.info`/Shizuku reflective state with
      honest failures. 353 mv2r-android + 53 xtask tests, clippy + Linux-Android checks
      clean. Batch 5: generated shim (now 35 classes) with manual Shizuku binder client
      (`ShizukuProviderBridge`/`ShizukuBridge`, manifest permission/provider), full reference
      `HotspotService` + `HotspotMain` + `HotspotBinderProvider/Receiver` + `HotspotBridge`,
      hotspot bridge startup/poller/teardown in Rust+shim (354 mv2r-android + 60 xtask
      tests; x86_64 APK 19.4 MiB; emulator: HotspotMain loads as root and delivers its
      binder, Shizuku provider reachable without server). Remaining: live Shizuku/tethering
      device test, ADB wireless-debugging pairing intentionally unimplemented (honest
      screen); root-mode engine CLI mismatch fixed in fork `bc96ac5` and root engine
      verified end-to-end on the emulator 2026-12-22 (see section 4).
- [ ] `MainActivity` full UI: welcome/setup screens, Terms, native UI screens (ADB pair,
      external prompt/access actions, theme/insets) — current shim shows a WebView with the
      asset-loaded webroot; prompt screens are minimal info + Close.
- [~] `KsuBridge` dispatcher over `BridgeHost` (all JS-interface methods validated, script
      building, callbacks), `HttpBridge` request planning/redirect/caps (`http_bridge`),
      `RootShell.sq` quoting, `MiniJson` (`remote_json`/`org_json`) ported with tests;
      `RootShell` runner, WebView host and Android glue open.
- [~] `ModuleInstaller` payload/stage manifests, hash-vs-version/no-downgrade rules, exact
      probe/install scripts (`module_installer`), `AlwaysOn` state/toggle rules,
      `OomGuard` watchdog, `AppPrefs`/`RunMode`/`Terms` ported with tests; Android
      file/process glue partly open: `NativeBridge` stubs `apk.hashes` and
      `module.install_payload` ("module payload is not bundled in the shim") and the
      MainActivity welcome flow never calls `ensure_module`; module payloads were installed
      manually via `xhuskydg_helper module install` for the 2026-12-24 phone/emulator passes.
- [x] Non-root VPN: `NonRootEnv`, `VpnSettings` snapshot parser, `TunPlan` (addresses, routes,
      IPv6 drop, LAN bypass excludes, disallowed apps), network-switch state machine,
      `onStartCommand` table, `proxy_control` interception (`vpn_plan`), `UidLookupServer`,
      `TrafficMeter`, `LocalProxy`, `vpn_runtime`, `ProxyNotifier`; generated
      `MagicVpnService`/`CoreTileService` wired to JNI. **Emulator smoke (android-34 x86_64,
      2026-12-22):** WebUI WASM rendered the dashboard from the APK; start with a
      contract-valid config established tun0, wrote `config.nonroot.json`, launched
      `xray-rust` via `vpnrun`, opened the UID-lookup socket and posted the live
      notification; stop killed xray and removed tun/notification.
- [~] External API (API level 1–4): `ExternalSession` core (caller identity/trust/signing
      certs, request validation, overrides whitelist/merge/fingerprint, parking/TTL,
      begin/end/abandon/sweepStale root scripts), `ExternalNodes`, `ExternalAssets` pure
      parts, `ExternalAppLog` ported with tests; `ExternalApi`, assets staging/install,
      `ExternalApiProvider`, `ExternalControlReceiver`, `ExternalHeadless[Service]`,
      `ExternalPromptActivity`, `ExternalNodeAccessActivity`, deep-link glue open.
- [x] Remote WebUI core in Rust (`mv2r-android`, 68 tests): `RemoteAuth` (sessions, CSRF,
      login backoff), `RemoteConfig` (PBKDF2-HMAC-SHA256, `webui_remote.json`), `MiniJson`
      parser/writer, `RemoteWebServer` HTTP/1.1 framing/guard/static/shim injection, the full
      `RemoteApi` `/api/*` surface (login, session, logout, info, proxy, files, log, latency,
      traffic, net/addr, tcping, resolve, http validation/plan, probes, geo list/delete/
      rename/download/install/chunk, apps, app icon, account), `RemoteRootEngine` argv/exec
      helpers, `RemoteProbes` slot management, `RemoteWebSettings` validation logic,
      `HttpBridge` URL/SSRF/SOCKS-option validation.
- [~] Remote WebUI glue on Android (U13 remainder): `RemoteWebMain`/`RemoteWebService`
      lifecycle, `RemoteReflect`/root-shell glue of `RemoteWebSettings`, real `HttpBridge`
      fetch backend (request planning ported in `http_bridge`), `RemotePackages` list/icon
      rules ported (bitmap encoding open), APK-zip `AssetSource`, login page + remote JS
      shims as Rust/WASM.
- [~] Hotspot without root (batch 5): `AdbCert` DER/X.509 + RSA signer, `AdbPorts`/pairing
      polling helpers, `ShizukuHotspot`/`HotspotService` pure protocol, manual Shizuku binder
      client in the generated shim (no Shizuku library: `ShizukuProviderBridge` provider,
      `attachApplication` v13/v11, `IShizukuApplication`, getVersion/getUid/checkPermission/
      requestPermission/addUserService/removeUserService, real `shizuku.state`/`uid`,
      permission flow), full reference `HotspotService` (TestNetworkManager/tethering) +
      `HotspotMain` (`app_process` launcher, root & Shizuku UserService nonce hand-over),
      `HotspotBinderProvider/Receiver`, hotspot bridge startup (`config.hotspot.json`,
      TUN fd hand-over to helper `vpnrun`, log pump, 3 s poller, helper-loss teardown),
      honest `adb_connect_failed` when Shizuku/root unavailable. 354 mv2r-android tests.
      Remaining: not exercised against a live Shizuku server or a tethering-capable device;
      ADB Wireless-debugging pairing protocol (mDNS + TLS-PSK/SPAKE2 + ADB auth/streams) is
      intentionally unimplemented — pairing screen says so; hotspot requires Shizuku or root.
- [~] DNS/logs/update: `DnsRefresh`, `GetRealInterface` scoring, `LogExporter` text/redaction
      builders, `UpdateChecker` parsing/decision logic, `NetInfo`, `LatencyProbe`,
      `GeoAssets` validation, `ApkInstaller` entry state machine/mirror/package-signer
      verification rules, `SystemDnsServer` framing/line loop, `UsersMain` JSON,
      `RemotePackages` list/icon rules ported with tests; `UpdateJobService`,
      `ApkInstallReceiver`, `BatteryOpt`, `SystemUi`, `HiddenApi`, `GeoAssets` I/O and
      `LogExporter` logcat/ZIP glue open.
      **2026-12-22 app_process helpers done:** the generated shim (35 classes) now contains
      `GetRealInterface` (template: ConnectivityManager scoring + `app_process` main),
      `AppProcess` (shared startup: loads `libmv2r_android.so` from the APK on CLASSPATH,
      extracting it to the config/data or module dir when `System.loadLibrary` fails, and
      attaches the `ActivityThread.systemMain()` Context via `nativeAttach`),
      `DnsRefreshMain` (JNI `dnsRefreshMain` → `dns_refresh::refresh_file` with a `DnsEnv`
      over the `net.dns_servers`/`net.gateways` platform ops and helper `dnsjson`
      subprocess, 4 s per-query timeout), `SystemDnsMain` (persistent stdin/stdout helper
      reusing `SystemDnsServer.serveStream` → Rust `system_dns::serve_line`), and
      `UsersMain` (shim collects users/apps via `ActivityThread`/`UserManager`/
      `PackageManager.getInstalledApplicationsAsUser` reflection → Rust
      `users_main::report_from_json`). The `net.dns_servers`/`net.gateways` platform ops
      now follow `NetInfo` semantics (physical non-VPN network pick + filtering;
      own usable addresses, skipping loopback/link-local/tun). Emulator verification
      (android-34 x86_64, `adb root`): `GetRealInterface` → `initial active interface:
      eth0, upstream: eth0` / `applied uid 9999 -> table 1015 (eth0)`;
      `DnsRefreshMain` on the real config → `skipped: no dynamic DNS meta`, on a synthetic
      `_mv2r_dyn` config → `changed` (localdns `10.0.2.3`, gateway.local own addresses),
      second run `unchanged`, resolve domains pins Cloudflare IPs (`dnsjson` path),
      missing file → `skipped: no config`; `UsersMain` → `{"users":[],"apps":[]}` on the
      single-user AVD and a full report for a `pm create-user` secondary user (id 10,
      name, flags, labelled apps, user-scoped uids); `SystemDnsMain` answers `get 1` →
      `1 10.0.2.3`, `get 2 extra` → `2 10.0.2.3`, quits on `QUIT`; while root xray runs
      `mv2r_sysdns` stays alive under the helper and exits on stop; logcat has zero
      `ClassNotFoundException` entries; SOCKS + TUN proxy traffic still works.
- [x] APK packaging pipeline in Rust (`cargo run -p xtask -- android`): NDK r27d
      discovery, Rust-generated 20-class logic-free Java shim + manifest from the reference
      resources/AIDL, Rust cdylib `libmv2r_android.so` for arm64-v8a/x86_64, wasm bundle
      staged into assets, `--skip-native`/`--no-sign`/`--module-zip`/`--debug`, debug-signed
      APKs produced and verified (apksigner/aapt2). Manifest keeps package, permissions,
      components, actions/schemes; ShizukuProvider omitted until the library is bundled.
- [x] Rust Android payload binaries via `cargo run -p xtask -- native`: builds `xray-rust`
      (`xray-cli`, Rust 1.96.0 toolchain), `xhuskydg_helper` (`mv2r-helper`, embeds the
      staged `xray-rust` SHA-256 via `MV_XRAY_SHA256`) and the Rust `bpf2socks` fork binary
      for arm64-v8a + x86_64 with NDK clang (API 26, 16 KB page-aligned, stripped) into
      `rust/prebuilt/<abi>/` (executable name + `lib<name>.so` alias; gitignored). 8 xtask
      tests; artifacts verified with `llvm-readelf` (ELF64, `0x4000` LOAD alignment, only
      libc/libdl/libm). `xtask android` runs d8 on Windows through `java.exe -cp
      lib/d8.jar com.android.tools.r8.D8` (`d8_java_invocation`), because the `d8.bat`
      wrapper hits cmd.exe's 8191-character limit at 81 class files.
- [x] Payload staging in `xtask android` (`payload.rs`): prebuilt `libxray.so`,
      `libxhuskydg_helper.so`, `libbpf2socks.so`, `libbusybox.so` copied into APK
      `lib/<abi>/` and (with `--module-zip`) `bin/<abi>/{xray,xhuskydg_helper,bpf2socks,
      busybox}`; ELF machine/ABI + digest checks; missing payloads skipped with hints;
      `--module-zip` geo duplicate fixed; APK entry backslashes from aapt2 normalized to
      `/` (fixed WebView asset 404 seen on the emulator). Signed debug APK with payload 4/4
      + WASM WebUI + webroot: x86_64 ~19.4 MiB (arm64 rebuild pending after config fix).
- [x] **Engine config/CLI mismatch fixed (fork `Hipuu/xray-rust` @ `bc96ac5`):** xray-rust
      now accepts `run -c <cfg>` + `-format json` (and `config check -c`), `dns.servers[].id`
      and `purpose` (`routing`/`outbound`/`hijack`) with purpose-aware resolver selection
      (outbound-purpose servers only for outbound dial/server resolution; destination/app
      lookups exclude them; routing/hijack resolvers wired), `dns.useSystemHosts`,
      `localdns`/`dns-gateway.local` as system-DNS transport, `observatory.probeUrl`,
      `hysteriaSettings.udpIdleTimeout`, `serveStale` without TTL (300 s), helper-style
      fakedns catch-all, `routing.process` field, fragment/socks/trojan warnings, fork
      FakeDNS poolSize limits, Windows host build fixes. Fixture sweep: 568 WebUI config
      candidates → 292 accepted; the 276 rejects are mostly intentionally malformed oracle
      cases (placeholder keys/pins, balancerTag wrong type, removed h2/quic, etc.). Host
      tests: xray-config 786, cli 26, dns-purpose 9; Android engine + helper rebuilt for both
      ABIs (`xray` sha `f2739284…` / `5c74242c…`), APKs rebuilt with payload 4/4.
      Remaining: `routing.process` not fed from Android UID/`/proc/net` yet;
      `MV_DNS_SYSTEM_FD` protocol approximated by platform resolver; ECH rejected; Mux still
      restricted on non-VLESS/Trojan/SS/VMess outbounds (15 fixture configs); strict
      validation kept for truly malformed configs.
- [x] **Emulator end-to-end with fixed engine (2026-12-22, AVD morphx android-34 x86_64,
      rebuilt x86_64 APK):** WebUI-schema config (`dns.servers[].id`/`purpose`/`localdns`,
      tun `mtu`, `socks-test-in`, routing rules) accepted and xray stays running
      (`xray run -config .../config.nonroot.json`, only the expected MTU warning); tun0 up
      (198.18.0.1/16, MTU 1350); live notification "Proxy is active / Node: Direct
      Routing"; SOCKS5 fingerprinted at the pinned loopback; with the proxy outbound
      switched to freedom for the test: HTTP through **tun0** (shell `nc 1.1.1.1 80` →
      389-byte HTTP 301, tun counters increasing), through the **SOCKS inbound**
      (401-byte SOCKS reply + HTTP 301) and **domain resolution** (`one.one.one.one`)
      all work; stop broadcast removes xray, tun0 and the notification. (Real remote-node
      proxy traffic through a real server was not exercised.)
- [~] Functional APK: full Rust-app root-mode UI pass done on the physical OnePlus PJZ110
      (2026-12-24, release-signed arm64 APK + Rust module payload, KernelSU root: VINA node
      selected, Start/Stop/Start, `xraytun0` MTU 1350, gstatic 204, egress `116.107.109.133`)
      and repeated on AVD `morphx` android-34 x86_64 with the release-signed x86_64 APK
      (2026-12-24, test-only root daemon `su`, same node/egress, plus Stop/Start cycle).
      Still needs: in-app ModuleInstaller glue (`apk.hashes`, `module.install_payload`,
      startup `ensure_module`; payloads were installed manually via helper `module install`),
      Shizuku/tethering live device test; ADB wireless-debugging pairing intentionally not
      bundled (requires Shizuku/root for hotspot).

## 6. PC edition (U2, `mv2r-desktop`)

- [x] CLI flags, defaults, help (Go-`flag`-compatible), version, engine default `xray-rs`.
- [x] Browser guard (Host/cookie/CSRF/body limits), static WebUI serving + shim injection.
- [x] REST API routes and JSON shapes identical to `desktop/api.go` (99 tests, clippy clean).
- [x] Engine supervisor (start/stop/restart/status/log ring, early exit, crash state),
      config building/patching, geo seeding, subscription loop, observatory/SOCKS probes,
      interface detection, loopback browser launch.
- [x] **U2b:** native Windows WebView2 window (in-process `mv2r://` bridge, no UI TCP port),
      tray icon/menu (Open, Start/Stop proxy, Start with Windows, Exit), close-to-tray,
      single-instance mutex + window restore, Go-exact scheduled-task autostart, WebView2
      runtime check, MessageBox dialogs, `-tray` hidden start + autoconnect marker.
      Manual smoke test passed (window, tray, no listening UI port, second instance restores).
- [x] U2b parity items closed: WebView origin is Go's `https://magicv2ray.invalid/`
      (`magicv2ray://invalid/index.html` via wry), WM_ENDSESSION stops the engine before exit,
      physical 1100×800 window, scheduled-task registration verified live against Windows
      Task Scheduler (ignored test, passed), Unix SIGINT-before-kill graceful engine stop,
      conditional/range static requests (304/206/multipart/416/If-Range), startup webroot
      validation (`index.html`, `loader.js`, `pkg/` wasm bundle) with actionable errors,
      engine spawn errors name the path/flag; crate README.
- [x] PC packaging in Rust: `cargo xtask desktop [--release|--debug] [--skip-engine]
      [--skip-webui] [--zip] [--rebuild-engine]` builds the desktop app + host `xray-rust`
      (reusing cached engine; `--skip-engine` or build failure packages without it with a
      hint), stages the webroot incl. `pkg/`, geo `.dat`, licenses/README and both engine
      names (`xray-rust.exe` + `xray-rs.exe` alias) into
      `rust/dist/magic_v2rust-pc-<triple>/` (+ `.zip`). Debug package built: 267 files,
      ~40 MB zip, smoke-checked `--version/--help` and engine `config contract`. 145 desktop
      tests + 60 xtask tests. Remaining: NSIS installer for the Rust layout, `wintun.dll`
      staging/release package (only debug engine package built here).
- [x] Engine host build fixed in the fork (`bc96ac5`: Windows dead-code lint in
      `tun_fd.rs` `MAX_IP_PACKET_SIZE`); desktop package built with it.

## 7. Engine (`core/xray-rs`)

- [x] Submodule `core/xray-rs` forked to `https://github.com/Hipuu/xray-rust.git`
      (branch `huskydg/xhuskydg`, base `cc0eb98` + fork commit `bc96ac5` "Accept Magic
      V2Ray fork configs and CLI compatibility"); binary name/output wired into helper,
      desktop and Android packaging; `XRAY_LOCATION_ASSET` handling; helper embeds the
      engine SHA-256; host build works under the pinned Rust 1.96.0 toolchain.
- [x] Fork compatibility implemented in `bc96ac5`: CLI `run -c`/`-format json`,
      `dns.servers[].id`/`purpose` semantics (routing/outbound/hijack resolvers),
      `dns.useSystemHosts`, `localdns` mapping, observatory/hysteria/serveStale/fakedns/
      socks/trojan/fakeDns-pool fork quirks, `routing.process` field. Tests: xray-config
      786, cli 26, DNS purpose 9 (xray-transport/core).
- [x] Fork commit `f1ceabb` "Allow symlinked geodata asset roots (Magic V2Ray helper fd
      paths)": `geodata::open_file_beneath` opens the configured asset **root** like Go's
      `os.Open` (no `O_NOFOLLOW`, so `/proc/self/fd/<n>` and symlinked ancestors resolve),
      while every component inside the root still uses `openat(..., O_NOFOLLOW)` and cannot
      escape it. Needed because the helper hands the engine its asset dir as the inherited
      fd `/proc/self/fd/N`; after the drop to uid 9999, `/data/adb` (0700 root) is not
      traversable by name. Android xray prebuilts `a6d4e5e3…` (arm64) / `345a121d…`
      (x86_64), helper prebuilts `1976e2f9…` / `a073a983…` (embed the new SHA-256), APKs
      rebuilt (`xtask android --abi all --module-zip`, 31.46/33.27 MB).
- [ ] Remaining engine gaps vs the Go fork: `MV_DNS_SYSTEM_FD` inherited DNS fd protocol
      (currently resolved through the platform resolver), `routing.process` needs an
      Android UID / `/proc/net` supplier in `RouteContext`, ECH (`echConfigList`) rejected,
      Mux restricted to VLESS/Trojan/SS/VMess, some fork/malformed config combinations
      still rejected (see fixture sweep above).

## 8. Upstream alpha sync (`5ce42ed`, `v7.1.6-alpha`, 2026-12-23)

Baseline pinned in `rust/upstream.lock`: upstream `alpha` @ `5ce42ed99d5e6ef0a8bf94cccc2bb91e72c50be9`
(27 commits after `4c566da`), module `v7.1.6-alpha` / `versionCode 252`, Go engine reference
`vincentng295/Xray-core` @ `238bdaf4982bcd97e969b449cf40980ef09a9dc2`, engine fork
`Hipuu/xray-rust` branch `huskydg/xhuskydg`. Sync tooling: `rust/UPSTREAM.md`,
`rust/upstream-map.json`, `cargo run -p xtask -- upstream status|refs|pin|check`.

- [x] **WebUI/core JS port:** DNS presets (`global`/`chinese`/`russian`/`custom`, inference,
      save/migrate), spoof SNI node fields + `updateSpoofUi`, auto-spoof-SNI setting, fragment
      `maxsplit` + `1-3` target, TCP Fast Open, policy group `failover` (balancers, loopback,
      observatory/burst), freedom `firewall` block outbound, bound-node routing picker
      (`<details id="rule-outbound">`, route sync/resolution), stable subscription IDs/manual
      order/URL dedupe/confirm refresh, node drag reorder (`400 ms`/`10 px`), probe DNS pinning
      (`/api/resolve`, per-domain deadline), override DNS presets, alpha `customConfigTemplate`.
      Node oracles regenerated and all core/webui oracle tests pass (`helper-oracle` 1224 convert,
      53 chain, 305 helpers, 93 profiles, 187 reverse; `main-logic-oracle`; `webui-oracle`;
      i18n 5 x 979 keys).
- [x] **WebUI static:** `favicon.png`, `favicon.svg`, new `apple-touch-icon.png`, `style.css`
      alpha delta, `index.html` DOM (auto spoof, fragment packets `1-3`, max split, TFO, DNS preset
      select + `btn-dns-configure`, TPROXY root-engine option, spoof fields, outbound picker,
      failover option) while keeping the WASM `loader.js`/`pkg/` shell; `login.html` touch icon.
- [x] **Android app:** new `sub_updater` (pure `SubUpdater.java` port: dirty cache/pending,
      lenient base64 node extraction, MD5 keys) + `SubUpdateJobService` generated shim + platform
      op `subupdate.sync_job` (job id `0x4d57`, 1 h, persisted, network any, non-root only) called
      from `activity_on_create` and `vpn_set_service_state("running")`; JNI
      `subUpdateJobOnStart/Run/OnStop` (direct HTTP then loopback SOCKS when running; stop flag
      lock-free); `ExternalNodes.POLICY_TYPES` adds `failover`; `ExternalSession` traffic keys add
      `fragment_maxsplit`, `auto_spoof_sni`, `tcpFastOpen`; `NonRootEnv.hotspot_config` block
      outbound is `freedom` + `firewall` reply; `RemoteWebServer` ANON adds `apple-touch-icon.png`;
      app manifest + generated shim manifest service; launcher drawables
      `drawable-nodpi/ic_launcher_foreground.webp` + `logo_badge.png` (XML versions removed);
      desktop `app.ico` updated.
- [x] **Helper C port:** full `tproxy.c` (`tproxy` inbound/engine, TPROXY xtables target and
      probes, routing/rule split, upstream bypass, fake ICMP, `root_direct_window`/hold traffic,
      BPF cap), netlink/iface/exclude/xray/runtime/module applet alpha changes (prefs
      990/995/5031, tables 100/105/106, TPROXY teardown in uninstall), tests ported
      (`xtables_engine` tproxy v4/v6 + probe, `xtables_wire` target payloads).
- [x] **Engine (fork):** TLS `tlsSettings.spoof/spoofMethod/spoofCount/spoofTTL` config validation
      and surface docs; raw-socket fake-ClientHello spoofing for `wrong-sequence`,
      `wrong-checksum`, `wrong-ack`, `wrong-md5`, `wrong-timestamp`, `low-ttl` on
      Linux/Android (TCP_REPAIR, confirm dup-ACK, rearm, time budget); freedom `firewall` list
      (deprecated `finalRules` warning, `firewall` wins) and `reply` (`none`/`http` 403/custom
      base64) writing reply bytes before block delay; tun `settings.mtu` accepted with warning;
      config contract/fixtures updated; policy-group `failover` already supported by xray-rs.
- [x] **Engine alpha gaps closed in fork (`8ffc9c20`, `c1b4e464`):**
      - `spoofMethod: decoy222`: shared decoy hello plans, hop search/cache and platform rules
        (Go's `Decoy222 works only on Linux, Android and Windows`, `Decoy222 needs the TCP
        connection itself`, `Decoy222 can't be combined with tcpFastOpen`/`tcpMptcp`, rejects
        `embed` and bad spoof names); Linux/Android decoy stream via `memfd`/`sendfile` or
        anonymous `mmap` + `pipe2`/`vmsplice`/`splice`; Windows `TransmitFile` decoys over
        WinDivert. `c1b4e464` calls `memfd_create` through the raw kernel syscall on Android so
        API 26 links without a libc wrapper.
      - `low-ttl` with empty `spoofTTL`: Go's `AutoLowTTL` hop measurement ported for
        Linux/Android (`decoy::auto_low_ttl`); every other platform returns `(0, None)` and
        uses `DefaultLowTTL` = 3, matching Go `lowttl_other.go`. Windows rejects `low-ttl` with
        `tls_spoof: low-ttl is not supported on Windows`.
      - Raw SNI spoofing on every Go-supported platform: Linux/Android (`TCP_REPAIR`), Windows
        amd64/x86 via WinDivert (`tls_spoof/windows.rs`), macOS/FreeBSD raw sockets with kernel
        TCP state (`tls_spoof/bsd.rs`, rejects `wrong-timestamp`), and Go's
        `tls_spoof: unsupported platform` elsewhere.
      - Verification: Windows host `cargo test -p xray-transport --lib -- tls_spoof:: decoy::
        windivert::` = 48 passed, 3 ignored; ignored live tests passed against `1.1.1.1:443`
        for `wrong-sequence`, `wrong-checksum`, `wrong-ack`, `wrong-md5`, `wrong-timestamp`,
        `decoy222` (WinDivert) and the WinDivert driver test; Android release xray prebuilts
        rebuilt with the NDK locally and by CI (`arm64-v8a` `d4961e11...`, `x86_64`
        `95e656dc...`) and cross clippy clean. Android runtime verified on the physical OnePlus
        PJZ110 (Android 17, SDK 37, KernelSU root) on 2026-12-24 with the CI-built arm64
        `xray-rust` (`d4961e11...`) and the phone's VINA node config (`spoof=www.speedtest.net`,
        `serverName=test.automationgame.fun`, xhttp+TLS+fragment, tun mtu 1350, firewall
        block): `low-ttl` with `spoofTTL=5`, `low-ttl` auto (`spoofTTL` omitted / `AutoLowTTL`),
        `decoy222` with `spoofTTL=5`, `decoy222` auto and `wrong-md5` each carried real traffic
        (gstatic 204, speedtest 200; Cloudflare trace egress `116.107.109.133` via the proxy vs
        the phone's direct IPv6). Full Rust-app root-mode UI flow was verified on the physical
        phone and repeated on the rooted AVD emulator on 2026-12-24 (section 4); macOS/FreeBSD
        `bsd.rs` is typechecked for both targets only (host cannot run them).
- [x] **CI build workflow:** `.github/workflows/build.yml` runs on pushes to `alpha`, `v*`
      tags and manual dispatch. The `android` job (Ubuntu, JDK 17, pinned SDK platform 37.0 /
      build-tools 37.0.0 / NDK 27.3.13750724, stable + engine 1.96.0 toolchains, wasm-bindgen
      0.2.130) runs `xtask webui`, `xtask native --abi all --release`, `xtask android --abi all
      --module-zip` and uploads `magic-v2rust-apks` and `magic-v2rust-android-prebuilt`; the
      `desktop` job (Windows) runs `xtask desktop --zip --rebuild-engine` and uploads
      `magic-v2rust-desktop`; the `release` job attaches both APKs and the desktop zip to the
      GitHub Release on `v*` tags. Android signing restores the optional
      `MV2R_DEBUG_KEYSTORE_BASE64` repository secret (the local debug key); without it xtask
      generates a throwaway key and the workflow logs a warning. First run on `4c064fc`
      (run 51293261673) passed both jobs (Android 13m01s, Windows desktop 10m20s); the
      downloaded APK signer SHA-256 `a7d89e...` matches the local debug keystore and the
      helper binaries embed the CI-built xray SHA-256. **Release signing (ADR-013):**
      `xtask android` honors the upstream `MV_KEYSTORE*`/`MV2R_KEYSTORE.env` contract and
      falls back to the debug key when unset; the Android job signs with the
      `MV2R_RELEASE_KEYSTORE_BASE64`/`_PASSWORD`/`MV2R_RELEASE_KEY_ALIAS`/`MV2R_RELEASE_KEY_PASSWORD`
      secrets and verifies the APK signer SHA-256 is `7645b9e7...` (RSA 4096 key
      `rust/android/keystore/release.keystore`, alias `magicv2rust`, kept locally via
      gitignored `MV2R_KEYSTORE.env`). Run `51522700983` on commit `ab1e40f` passed both jobs
      with both APKs release-signed (log `Verify APK signing certificate`: `arm64-v8a` and
      `x86_64` signer SHA-256 `7645b9e7...`; downloaded artifacts verified locally and
      installed over `rust/dist`).
- [x] **Version/build:** module scripts/prop regenerated to `v7.1.6-alpha` / 252; shim regenerated
      (36 classes); WASM bundle rebuilt and staged; xray + helper prebuilts rebuilt for arm64-v8a
      and x86_64; APKs rebuilt with module zip.
- [ ] **Carried-over gaps from sections 1-7** (unchanged): 32-bit ABIs,
      NSIS installer + `wintun.dll`, Shizuku/tethering live device test, ADB wireless pairing,
      bpf2socks device validation, BusyBox applet gaps, ECH / Mux restrictions /
      `MV_DNS_SYSTEM_FD` / `routing.process` supplier in the engine.

## 9. Upstream stable sync (`bc2b12f`, `v8.0.1`, 2026-12-25)

Baseline pinned in `rust/upstream.lock`: upstream stable tag `v8.0.1` @
`bc2b12f4ec2a60f83e89922877c4afb698e9fa15` (16 commits after the alpha baseline `5ce42ed`,
including `v8.0` @ `c9034aa` and `f441837` bump alpha → v8.0.1). Module `v8.0.1` /
`versionCode 255`; Go engine reference `4eda90ce68488fe9f17dbabbd9328a923d6c6c17`
(Xray-core v26.12.22 `cb0b20ee` + 19 Magic V2Ray fork commits); our engine fork
`Hipuu/xray-rust` branch `huskydg/xhuskydg` @ `5188e05d` (tracked by `core/xray-rs`, was
`c1b4e464`).

Upstream delta `5ce42ed -> bc2b12f` (per-commit review):

- [x] `77858d4` Xray-core v26.12.22: engine reference moved `238bdaf -> 4eda90ce`.
      `upstream.lock` engine commit updated; Rust engine port below.
- [x] `938a348` process rules no longer need `routeOnly`: `mv2r-core` routing generator
      (`routing.rs`) emits `process` rules without forcing `routeOnly`; masks/config
      checks updated (`mv2r-core` tests pass).
- [x] `4850a11` Keep FakeDNS sniffing enabled when disabled: config generator keeps
      `sniffing` for the fake-DNS path (`mv2r-core` config; engine `fake_dns`/sniffing
      wiring covered by `mv2r-core` fixtures).
- [x] `077092b` WebUI behaves like an app: shipped `webroot/index.html` + `main_shell.rs`
      (standalone/overscroll/no-select CSS bits, viewport/theme meta, hardware back and
      external URL handling in `main_shell.rs`); static CSS appended to shipped
      `style.css`.
- [x] `52c2029` Show proxy HTTP server response status: `webui` settings tab
      (`monitors.rs` server response status line + i18n keys).
- [x] `5a59c2c` real ping: `monitors.rs` / node modal real latency ping (pinfo) through
      the engine probe instead of the old estimate (`mv2r-webui` tests).
- [x] `7ac9256` restore backup sync: `settingsio.rs` import is synchronous (waits for
      engine/write completion, reloads the page after import; `__mvSioPayload` flow).
- [x] `915a86d` Suggest server domain for Spoof SNI: `main_logic.rs`
      `spoof_toggle_suggestion` + `node_modal.rs` prefill when the spoof field is empty;
      node modal tests.
- [x] `932da0d` Add donation page: `main_shell.rs` About → Donors rendering from the
      remote JSON (`parse_donors` in `main_logic.rs`), external links, i18n keys.
- [x] `073cd4f` + `d4eb805` Iranian / country-aware DNS + routing presets: `settings.rs`
      (`detect_country`, `resolve_dns_preset_name`, `build_routing_preset` for
      auto/global/chinese/russian/iranian), `routing_tab.rs` + `dns.rs` preset UI hooks,
      `defaults.json`, `i18n.json` (all 6 languages, Persian RTL, `values-fa/strings.xml`).
- [x] `5af07d7` + `0541526` IPv6: don't add IPv6 route when VpnService disables IPv6;
      better block IPv6 when disabled (`mv2r-android` `vpn_plan.rs`, `vpn_runtime.rs`,
      `nonroot_env.rs`, `android_jni.rs`; engine IPv6 gating drop in `mv2r-android`).
- [x] **WebUI i18n (997 keys, 6 langs), shipped webroot and references** regenerated from
      `bc2b12f` (`rust/references/webroot/*`, `app/src/main/assets/webroot/{index.html,style.css}`,
      `rust/crates/mv2r-webui/data/i18n.json`, `values-fa/strings.xml`).
- [x] **Android shim:** 36 logic-free Java classes regenerated to v8.0.1 / 255; manifest
      + Farsi strings resource stage in `xtask`.
- [x] **Module scripts/prop:** `xtask module-scripts --regen` → `module/module.prop`
      `v8.0.1` / 255; workspace version `8.0.1` (`rust/Cargo.toml`, lockfile).
- [x] **Engine (Go fork `238bdaf -> 4eda90ce`, 29 commits) ported in `f5db0cd4`, `ef61621c`,
      `4a52200c`, `6fd0d317`, `5188e05d`:**
      - Fork `642ab069` (+ `bc96ac5c` base) FakeDNS persistence across restarts via
        inherited `MV_FAKEDNS_MAPS_FD` (`fake_dns_persist.rs`, `f5db0cd4`).
      - Fork `5a499eaa` bpf2socks flow-metadata SOCKS inbound mode (`flow_metadata.rs`,
        `socks.rs` TCP/UDP flow handling, `socks_flow_tests.rs`; `FLOW_MAX_UDP_RAYS` cap).
      - Fork `bc1171b4` + `86b5ff2d` process-identity routing (`process.rs`,
        `outbound/routing.rs`, `xray-config/src/model.rs` `RouteContext` process fields;
        Android app UID socket via `MV_UID_SOCK` / `/proc/net`, Linux `/proc/net` + fd,
        Windows `GetExtendedTcpTable`/`GetExtendedUdpTable`).
      - Fork `9b40b7a5` + `2ee9c4ac` dynamic gateway host
        `gateway.magicv2ray.huskydg.internal` (`gateway_hosts.rs`, `dns.rs`, hosts-first
        resolution + 10 s TTL, unbound-netlink interface fallback).
      - Fork `31481448` DNS-over-TLS, incl. `tls+local://` (`model.rs`, parser, transport
        `TlsLocal`, `exchange_tls` local dispatch, `tun_dns.rs`).
      - Fork `4d57080c` DNS lookup purpose routing (already in `5ce42ed` port;
        re-verified; compiled policy set test extended with `TlsLocal`).
      - Upstream `765ab5aa` MASQUE establish retry (5 attempts, 100 ms exponential
        backoff; `outbound/masque.rs` + tests).
      - Upstream `d92b9efd` two-week Chrome/Firefox version cadence + Edge UA fix
        (`stream/masquerade.rs`, oracle transcription, regenerated fixtures).
      - Upstream `0e7cdd03` header-custom UDP drop of oversize packets / read clamp
        (Rust already matched; Go size tests ported to `header_custom/udp/tests.rs`).
      - Upstream `a9f182b3` Windows `ListenSystemUDP` skip too-large datagrams
        (`WSAEMSGSIZE` 10040 loop in SOCKS UDP listeners).
      - Upstream `9729c7bb` mKCP skip empty data segments (Rust already skipped; Go
        `TestConnectionEmptySegment` ported to `kcp/engine/tests.rs`).
      - Upstream `3f47266d` XTLS Vision TLS record boundary tracking across writes
        (`vision_stream.rs` `tls_record_end` + `pending_rest`; Go `TestTlsRecordEnd` and
        back-to-back record switch test ported).
      - Fork `e4db5fb2` allow VLESS/Trojan without transport security (Rust parser
        already allowed; re-verified).
      - Fork `41c7a00f` + `4f51dbfe` + `4eda90ce` `spoof`/`spoofMethod`/`spoofCount`/
        `spoofTTL` and auto low-TTL measurement (already in `8ffc9c20`; re-verified).
      - Fork `f1e8894d` tlsspoof re-send spoofed ClientHello on new handshake:
        already implemented in `tls_spoof/engine.rs` (`rearm`, `is_client_hello_record`,
        `Respoof`), re-verified.
      - Fork `91d821c4` finalmask TCP masks with spoofing (fragment splits real data):
        masks wrap below the TLS spoof stream in `tls.rs`/`dialer.rs`; order verified
        (spoof wraps the masked stream; fake ClientHello goes out on a raw socket).
      - **Android TPROXY fix found on the emulator (`5188e05d`):** `socks/tproxy.rs` and the
        `UdpReply::Transparent` arm were gated on `target_os = "linux"` only, so the
        arm64/x86_64 Android engine rejected the helper's TPROXY config with `TPROXY
        inbound requires Linux` and exited 1. Both gates now include
        `any(target_os = "linux", target_os = "android")` (the Go fork runs TPROXY on
        Android); verified on the emulator with the rebuilt x86_64 engine.
- [x] **WebUI state bridge fix found on the emulator:** `main_shell`'s `adv_json`/`set_adv`
      still read/wrote the retired classic `let advSettings` lexical through indirect eval,
      which is undefined in the WASM page shell, so `changeLanguage()` never recorded
      `advSettings.lang` (language reverted to Auto on restart) and `_currentDomainStrategy`
      / routing-rule reorder read an empty object. Both now delegate to
      `app_state::adv()`/`set_adv()` (the same `__mvAdvSettings` mirror `state_flow` uses).
      Verified on the emulator: choosing فارسی sets `dir=rtl`, `lang-select=fa`, saves
      `"lang":"fa"` (55 settings keys) and stays Persian across an app force-stop/restart;
      `_currentDomainStrategy()` returns `AsIs` from the mirror.
- [ ] **Engine gaps vs the Go fork left open (recorded, not silently dropped):**
      - Fork `d936ae39` finalmask **TURN** (UDP-only, 880-line `transport/internet/finalmask/turn`
        client): not ported; config parser accepts/ignores `turn` fields? **No** — `turn`
        finalmask type is rejected/unsupported in `xray-config` (`tables`/`header-custom`/
        `sudoku`/`xmc`/`fragment`/`noise` implemented). Effect: configs using a TURN final
        mask fail to parse; no upstream WebUI preset emits it.
      - Fork `0d9a2f51` Chromium HTTP/2 imitation (custom `common/http2` fork used by XHTTP
        and h2 outbounds): Rust port uses its own HTTP/2 (h2 crate/rustls) without the
        Chromium fingerprint imitation. Effect: h2 fingerprint differs from Go; transport
        works. No new config field.
      - Fork `91710c97` + `bdd2d46b` rawpacket / fakehello transport (new finalmask/transport
        features for raw TCP fakes): not ported; configs using them are rejected. No WebUI
        emits them.
      - Fork `c61c6e69` `MV_DNS_SYSTEM_FD` dynamic system DNS name server: helper already
        implements the fd protocol (`mv2r-helper sysdns.rs`), engine `localdns` still
        resolves through the platform resolver instead of the inherited-fd list. Effect:
        `localdns`/`gateway.local` follow the device resolver but do not read the app's
        supplied list on networks where the platform resolver differs.
      - Fork `66359ea9` observatory probe delay over reused connections (2 requests on one
        keep-alive connection, keep fastest): Rust probe makes a single HTTP request per
        probe. Effect: measured latency includes handshake time (higher delay numbers, not
        a routing difference).
      - Fork `f964526e` XDNS DoH resolver h2 connection close with resolver: XDNS DoH
        (`https://` resolver addrs) is rejected at parse ("DNS over HTTPS resolvers are not
        supported by xray-rust yet"); UDP/TCP XDNS are supported. Pre-existing gap.
      - Upstream `f964526e`/`51b8d5f2` (XDNS h2 close / QUIC read deadlines) are moot for
        the same reason (no DoH XDNS).
      - Fork `c61c6e69` network-change idle UDP reset in routing: not separately ported
        (engine has `network_change.rs` socket reset; not extended to the localdns list).
      - `tools/reality-oracle/masquerade` now replaces `github.com/xtls/xray-core` with
        `github.com/vincentng295/Xray-core @ 4eda90ce` (`scripts/verify-oracle-fixtures.py`
        pins the replace version/sums; the 9 masquerade fixtures verify exactly). The gRPC
        oracle keeps the upstream `v26.11.9` pin (its wire is unchanged; the Go-Module
        replace check in `verify-oracle-fixtures.py` now expects that per module).
        Interop scripts/CI checkouts still pin `676eaf66` (XTLS upstream) and were not
        bumped: v26.12.22 changed no interop wire tested there; `xray-rs` CI (upstream) is
        not part of Magic V2Rust's build workflow.
- [x] **Verification (host):** `cargo fmt --all -- --check`, `cargo clippy --workspace
      --all-targets -- -D warnings`, `cargo test --workspace` (all green: 336+269+156+…);
      engine `xray-config` 323 parser + suites, `xray-transport` (`gateway`, `dns`,
      `header_custom`, `kcp::engine`, `stream_http_headers_tests` 23/23),
      `xray-proxy` 77, `xray-core-rs --lib` 820 passed with 10 environment-caused Windows
      failures (socket-interface binding, happy-eyeballs fast-failure, wireguard sockopt —
      same set as before the sync), `socks_flow_tests` 3/3, `core_lifecycle_tests` 27/27;
      oracle fixtures 9/9 masquerade exact + gRPC JSON-equal; wasm smoke OK.
      Prebuilts rebuilt: xray arm64 `4e0ca613…` / x86_64 `0197a9d2…`; helper arm64
      `83ad8a1a…` / x86_64 `2e3b5e3b…`; bpf2socks + busybox rebuilt; both APKs rebuilt
      release-signed (`7645b9e7…`, v8.0.1/255); desktop zip rebuilt locally
      (`rust/dist/magic_v2rust-pc-x86_64-pc-windows-msvc.zip`, 29,076,031 B, 268 entries,
      sha256 `b235244e…`, fresh release `xray-rust.exe` 28,543,488 B accepted a
      `socks-direct` example via `config check`; bundled webroot `index.html`/`style.css` and
      WASM pkg match the v8.0.1 tree) and also built by the Build workflow's Windows job.
- [x] **Rooted emulator pass 2026-12-25 (AVD `morphx`, android-34 x86_64 userdebug,
      release-signed `magic_v2rust-x86_64.apk`, module installed with the bootstrap helper):**
      TUN mode `running`, `xraytun0` MTU 1350, gstatic generate_204 → 204 through the tun,
      tun RX/TX counters increasing, proxy egress `116.107.109.133` (VN) equal to direct;
      TPROXY mode `xray (tproxy=:810)` running, no `xraytun0`, `XRAY_TP_HS/PRE/OUT` mangle
      chains with packet/byte counters, gstatic 204 and egress VN through TPROXY;
      bpf2socks mode generates the `__asterisk_flow_v1` flow-metadata config but the
      emulator kernel refuses eBPF ("this kernel cannot run it"), helper fails closed
      (`hard_restart: start failed`, status `stopped`) as upstream; `gateway.local` and
      `gateway.magicv2ray.huskydg.internal` resolve to the device's current interface
      addresses (`10.0.2.15`, `fec0::5054:ff:fe12:3456`); WebUI v8.0.1 app-like shell,
      status check page (IP lookup + HTTP server response time), About donation page (bank
      details, PayPal, live Donors list loaded through the proxy), App settings shows
      `Installed version: v8.0.1`, Network settings Root engine selector (TUN / TPROXY /
      bpf2socks) saved `rootEngine=tproxy`/`tun`, Persian (fa) RTL layout and persistence
      verified after the bridge fix. The physical phone was not touched; emulator and adb
      server were stopped afterwards.
- [x] **Release `v8.0.1` published 2026-12-25** from tag `v8.0.1` (annotated, target
      `f6c0a8f`, tree = commit `2392281` + docs): GitHub Release
      https://github.com/Hipuu/Magic_V2Rust/releases/tag/v8.0.1 with
      `magic_v2rust-arm64-v8a.apk` (32,375,006 B, sha256 `81f175e0…`),
      `magic_v2rust-x86_64.apk` (34,189,507 B, sha256 `f35aca18…`) and
      `magic_v2rust-pc-x86_64-pc-windows-msvc.zip` (29,044,578 B, 268 entries, sha256
      `937704eb…`). Build run `51705974530` (tag) succeeded all three jobs; CI checked out
      engine `5188e05d`; downloaded assets re-verified locally: both APKs release-signed
      `7645b9e7…`, package `com.huskydg.magicv2ray` versionCode 255 `v8.0.1`, module zip
      payload 4/4 files per ABI; the `alpha` push run `51704091214` also succeeded.
- [ ] **Carried-over gaps (unchanged):** 32-bit ABIs, NSIS installer + `wintun.dll`,
      Shizuku/tethering live test, ADB wireless pairing, in-app `ModuleInstaller` glue
      (`apk.hashes`, `module.install_payload`, welcome `ensure_module`) still stubbed so
      non-root clean-install start needs the manual helper install, ECH (`echConfigList`)
      rejected, Mux restricted to VLESS/Trojan/SS/VMess, some fork/malformed config
      combinations rejected, migration benchmarks/performance scripts unchanged.

## 10. Upstream stable sync (`1968c6a`, `v8.1.3`, 2026-12-28)

Baseline pinned in `rust/upstream.lock`: upstream stable tag `v8.1.3` @
`1968c6a60fc0fcb06730bd30aa935a07f3b32503` (33 commits after `v8.0.1` `bc2b12f`: v8.1.1,
v8.1.2 and v8.1.3). Module `v8.1.3` / `versionCode 263`; Go engine reference
`83710ea6b40eb8c894519e43032e5df9111c67dc` (3 fork commits on top of `4eda90ce`).

Upstream delta `bc2b12f -> 1968c6a` (per-commit review):

- [x] `d3263c2` versionCode bump: module `v8.1.3` / 263, workspace `8.1.3`.
- [x] `ceca025` direct routing dials the original IP when the domain was sniffed from it:
      engine fork `e40a5e5e` ported (`SniffedFromIP` flow flag set by sniffing when
      `OriginalTarget` is a real IP, not FakeDNS; freedom outbound dials `OriginalTarget`
      instead of re-resolving the sniffed domain).
- [x] `1a1c9dd` + `baa7eea` WebUI bypasses limited to non-loopback / removed request-port
      bypasses: helper `web_rules` only keeps `XRAY_MARK tcp sport <port>` (no
      `HOTSPOT_PREROUTING dport` rule); TPROXY `sync_out_head` adds `! -o lo` to the reply
      bypass and `fill_pre_chain` no longer adds a dport bypass; `tproxy_webui_sync` only
      updates `TP_OUT_CHAIN`.
- [x] `718960f` remember-me on the remote WebUI login page: `remote_login.rs` labels, saved
      `localStorage` `mv_login` `{u,p}`, prefill + checkbox, removal on uncheck/sign-in
      without remember; shipped `login.html`/`remote-login.css` updated.
- [x] `2bf91bd` + `5c2de7e` category/node `[⋮]` menus open centered in the
      `action-menu-overlay` dialog: `dashboard.rs` `toggle_category_menu`/`toggle_node_menu`
      + `main_shell.rs` `open_action_menu`/`close_action_menu` (title, prepend, home
      restore, click containment, Escape, rebuilt-on-render close), back-nav map entry,
      shipped `index.html`/`style.css`.
- [x] `491186f` + `5603bfb` + `13483f8` sticky section headers with Save/Apply actions,
      Exclude Apps controls moved into the header: shipped `index.html`/`style.css`
      (`.view-head`, `.view-head-save`, `.view-head-actions`), `main_shell.rs` ResizeObserver
      `--app-header-h`, `excludeapps.rs` hides the apply button when auto-apply is on.
- [x] `bb85d96` + `6611ca8` discover system DNS servers on Windows / Linux: engine fork
      `23494a12` + `83710ea6` ported (Linux `resolv.conf` order + stub skip; Windows adapters
      with gateway, metric order, site-local/skip filtering; `localdns` asks discovered
      servers through routing, first positive answer wins; `skip_dns_servers`/
      `is_skipped_dns_server` skip-list API added and used by Linux discovery). The Go
      `MV_DNS_SYSTEM_FD` client remains the carried gap: Android keeps the platform-resolver
      fallback; the Linux TUN `ConfigureSystemDNS` add/clear calls are not wired because the
      Rust engine's TUN is fd-only (see gaps).
- [x] `1b3f7dc` + `657ae21` + `64a31cc` + `f1bda07` authenticated Linux server builds, panel
      TLS, panel URLs, CLI help/reset: `mv2r-desktop` `auth.rs` (auth.json, PBKDF2 600k,
      session cookie, lockout, password guard, security headers, logout/open rules),
      `-listen`/`-cert`/`-key`/`-set-password` flags and TLS serving, panel URL prints;
      `install.sh` (install/update/reset-password/status/uninstall/help, `--tls`, `--local`,
      `--port`, `--alpha`, systemd unit, `mv2`); `xtask desktop --linux-tar --target` and
      `.github/workflows/build.yml` `linux` job for `magic_v2rust-linux-{amd64,arm64}.tar.gz`
      (+ `.sha256`), attached to the release.
- [x] `bba09d2` + `1fe0c91` hide unsupported desktop settings: `applyRunModeUi` keeps
      upstream-iface enabled on the PC backend and tethering on PC Linux;
      `remote_override.rs` injects the hide style sheet for PC (allowTether hidden unless
      Linux, plus ULA sub-fields and Android-only boxes/tabs).
- [x] `86d3fe2` desktop upstream interface and tether controls: `isIfaceName`/PC iface
      sanitize modes in `mv2r-core` + `settings_tabs.rs`/`core_exports.rs`;
      `remote_shim.rs` `/api/net/ifaces` route (PC only); desktop `/api/net/ifaces`,
      `ifaceNames`, `upstreamIface` config pin, `protect.rs` Linux ip-rule protection with
      `allowTether` forward bypass.
- [x] `bfb30e3` embed release versions in desktop builds: desktop `VERSION` `v8.1.3`
      (`-version`/`/api/info`/`/api/info.os`/`auth` fields).
- [x] `8ebbf4e` drop IPv6 when disabled in desktop TUN: `patchConfig(raw, excluded, ipv6)`
      adds `::/1`+`8000::/1` when the host has IPv6, gateway v6 addresses only when
      `enableIPv6` is on, and prepends the `drop` rule/outbound for `::/0` when IPv6 is off.
- [x] `513293d` tag DNS servers for app query routing: `_proxyDnsServer`/`APP_DNS_PURPOSE`
      in `mv2r-core` (`proxy_dns_server`, direct `purpose`, legacy + Proxy DNS + 1.1.1.1
      fallback entries carry `domains:["regexp:.+"]` and `purpose:["hijack","routing"]`).
- [x] `f7edba8` README update: docs only (upstream docs stay reference-only).
- [x] `c444508` server test log popup setting: `app-test-log` checkbox in `index.html`,
      `theme.rs` `testLog` default/sanitize, `appsettings.rs` toggle, `probes.rs`
      `runCategoryTest` shows the log only when `testLog` is true.
- [x] `bc7b79a` advertise IPv6 decoy to hotspot clients: helper `service/radvd.rs` ported
      from `radvd.c` (prefix `2001:db8:6875:74<ifindex>::/64`, RAs with PIO/RDNSS/SLLA,
      solicitation handling, rule pref 985/table 107, withdraw/teardown); `setup_ula`
      starts radvd with ULA+tether and stops it otherwise/on clear.
- [x] `4607ccf` `settings.multiplex` for VLESS and VMess (`_buildMultiplex`): WebUI/core
      converter emits `settings.multiplex` (`maxInnerConns`/`xudpMaxInnerConns`,
      `xudpProxyUDP443`, Vision UDP-only, VLESS/VMess only, not xdrive); engine parser
      accepts `settings.multiplex` for VLESS/VMess (see engine gaps below for runtime).
- [x] `dbaa708` keep Xray running on unselected networks (non-root "Apply proxy on"):
      `MagicVpnService` template keeps xray running with a route-less tun in standby,
      reload works in standby, network switches restart xray on the new fd; `mv2r-android`
      VPN plan/runtime/JNI state updated; `NonRootEnv` hotspot SOCKS outbound uses flat
      `settings`.
- [x] `37b43c0` parsing config fix: flat SS/SOCKS/HTTP settings (`address/port/user/pass` or
      `method/password` instead of `servers[0]`), Hysteria2 `auth` `user:pass`,
      `allowInsecure` removed (pin required; `insecure=1` without pin errors), reverse
      `_flatOutboundSettings` merges `servers[0].users[0]`; `NonRootEnv` flat `settings`
      (same as `dbaa708`).
- [x] WebUI static/i18n: shipped `index.html`/`style.css`/`login.html`/`remote-login.css`
      synced from `1968c6a` (WASM loader shell kept), 1001 keys in 6 languages (new
      `grp_node_test`/`lbl_test_log`/`desc_test_log`/`hint_mux`, Farsi included).
- [x] Versions: module `v8.1.3`/263, workspace `8.1.3`, shim 36 classes regenerated
      (manifest v8.1.3/263), webroot references regenerated, oracle fixtures regenerated.
- [ ] **Engine gaps vs the Go fork left open (recorded, not silently dropped):**
      - **VLESS Multiplex (`settings.multiplex`) runtime**: the engine fork `83710ea` has
        the new `proxy/vless/multiplex` protocol (VLESS/VMess `settings.multiplex` pools,
        frames on the VLESS/VMess Mux command). The Rust engine still runs its old
        Mux.Cool implementation (`outbound/mux.rs`, `v1.mux.cool:9527`); the parser accepts
        the new `settings.multiplex` object shape for VLESS/VMess but the runtime does not
        open new-multiplex pools yet. Effect: a config from the v8.1.3 WebUI with MUX on is
        accepted and proxies through ordinary per-connection streams (no muxing); the
        legacy `outbound.mux` field keeps the old Mux.Cool runtime.
      - **Linux TUN system-DNS skip wiring**: `proxy/tun/tun_linux.go` adds the TUN DNS
        address to `internet.SkipDNSServers` in `ConfigureSystemDNS` and clears it on
        rollback/revert/unset. The Rust engine is fd-only TUN (the desktop host does not
        create an OS TUN device), so there is no `ConfigureSystemDNS` counterpart to call
        `skip_dns_servers`; the discovery and skip-list logic itself are ported and tested.
      - Carried-over from section 9: finalmask TURN, Chromium h2 imitation,
        rawpacket/fakehello, `MV_DNS_SYSTEM_FD` dynamic system DNS list (now with platform
        fallback discovery on Windows/Linux desktop), reused-connection probe delay, XDNS DoH.
      - Desktop host TUN creation on Windows/Linux (upstream xray-core `tun` inbound creates
        wintun / netlink TUN, configures routes and DNS): not implemented in the Rust engine
        (fd-only TUN, `wintun.dll` gap carried from section 6/9). The Linux server tarball
        therefore ships the working panel/auth/TLS/`install.sh`/systemd service, but starting
        the proxy with a `tun` inbound has no OS tunnel to bind on Linux/Windows desktop.
- [ ] **Carried-over gaps (unchanged):** 32-bit ABIs, NSIS installer + `wintun.dll`,
      Shizuku/tethering live test, ADB wireless pairing, in-app `ModuleInstaller` glue,
      ECH (`echConfigList`) rejected, some fork/malformed config combinations rejected,
      migration benchmarks/performance scripts unchanged. `install.sh --alpha` mirrors
      upstream's `alpha-build` branch, which this fork does not publish (stable release
      assets only).
- [x] **Verification:** host `cargo fmt --all -- --check`, `cargo clippy --workspace
      --all-targets -- -D warnings` and `cargo test --workspace` green; engine `xray-config`
      and `xray-cli` tests green, `xray-transport` 850 passed / 5 known Windows environment
      failures, `xray-core-rs` lib 828 passed / 9 known Windows environment failures + new
      `socks_client_sniffed_http_domain_to_freedom_dials_original_ip` integration test;
      Linux `cargo check -p xray-cli` in WSL and CI Linux builds green; 55/55 oracle fixtures
      exact; WASM smoke OK. Windows desktop release zip (268 entries): `-version` v8.1.3,
      password set/login/wrong-password, cookie, `/api/info` os/auth/version, `/api/net/ifaces`,
      CSRF logout verified. Rooted x86_64 emulator: release APK + module v8.1.3/263 installed,
      helper/engine running, `xraytun0` up, freedom TUN + SOCKS HTTP 301 with counters rising,
      WebUI rendered. Linux amd64 release tarball extracted: binaries x86_64, `-version`,
      `install.sh help`, panel login, `/api/info` (`os:linux`, `auth:true`, `version:v8.1.3`),
      `/api/net/ifaces` (`eth0`, loopback excluded), TLS login verified; arm64 archive entries
      and `.sha256` verified.
- [x] **Release:** `v8.1.3` published at https://github.com/Hipuu/Magic_V2Rust/releases/tag/v8.1.3
      from tag commit `fcfd99d` (Build run `52183529981` green: android + desktop + linux +
      release):
      - `magic_v2rust-arm64-v8a.apk` 32,415,966 B, sha256 `dd84865140e4d05fa2dbe504fd5b8df03eda89a943996325e73fa32303b363fd`
      - `magic_v2rust-x86_64.apk` 34,234,563 B, sha256 `8aab668a36ec47e7556913f54cbb5d3a69830b036d7242dee6c6b757eb541050`
      - `magic_v2rust-pc-x86_64-pc-windows-msvc.zip` 29,173,870 B (268 entries), sha256 `a74fde1123c8dbdd8f2ebb90fab55afdcb9a2df2b6df4ece8133109fa7ef3791`
      - `magic_v2rust-linux-amd64.tar.gz` 28,281,890 B, sha256 `51c6a01167c31b51409a63afedff9e9c1262272e5ba3cfbe3cf98688821b0e03` (+ `.sha256` asset containing the same digest)
      - `magic_v2rust-linux-arm64.tar.gz` 26,899,371 B, sha256 `438e4c6320887ce7db5860a585a2148615badf27bbfd6efbf9762601dd5db945` (+ `.sha256` asset)
      Both APKs verified with apksigner: signer certificate SHA-256 `7645b9e7eac4c00c5efd12a0618f8e8f39d3e09690601a318e0aefeb614eedae`,
      `versionName v8.1.3`, `versionCode 263`.

