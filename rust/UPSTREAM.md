# Magic V2Rust — upstream baseline & sync workflow

Magic V2Rust is a Rust rewrite **of upstream** [`vincentng295/Magic_V2Ray`](https://github.com/vincentng295/Magic_V2Ray).
Upstream `alpha` is the source of truth (rules 11–14 in [`RULES.md`](RULES.md)): we keep every
feature and every quirk of upstream, add nothing user-visible, and keep the tree arranged so a new
upstream commit is a routine, mechanical update.

## Baseline (pinned)

The machine-readable pin lives in [`upstream.lock`](upstream.lock); `cargo run -p xtask -- upstream`
reads it. Current baseline:

| what | value |
|---|---|
| upstream repo | `https://github.com/vincentng295/Magic_V2Ray.git` |
| upstream branch | `alpha` (stable release tag `v8.1.3`) |
| pinned commit | `1968c6a60fc0fcb06730bd30aa935a07f3b32503` ("[release] v8.1.3", 2026-12-27) |
| module version | `v8.1.3` / `versionCode 263` |
| Go engine reference | `vincentng295/Xray-core` branch `huskydg/xhuskydg` @ `83710ea6b40eb8c894519e43032e5df9111c67dc` (Xray-core v26.12.22 `cb0b20ee` + 22 fork commits) |
| our engine fork | `Hipuu/xray-rust` branch `huskydg/xhuskydg` (submodule `core/xray-rs`; current commit `253c05ca`, includes FakeDNS persistence `f5db0cd4`, v8.0.1 engine port `ef61621c`, Android SocketAddrExt fix `4a52200c`, oracle pin `6fd0d317`, Android TPROXY fix `5188e05d`, v8.1.3 engine port `75244eb6`, oracle pin `0547c87b`, Linux process-finder build fix `253c05ca`) |
| WebUI JS reference | `rust/references/webroot/` (exported from the pinned commit) |

The `upstream` git remote is expected to exist:

```sh
git remote add upstream https://github.com/vincentng295/Magic_V2Ray.git   # once
```

## How the fork is arranged for cheap updates

1. **All our work lives under `rust/`** (single Cargo workspace) plus the files upstream never
   touches or that we overlay for the cut-over (`app/src/main/assets/webroot/{index.html,loader.js,login.html}`
   is the WASM page shell; everything upstream-owned is kept in one place per unit).
2. **Every upstream path has one Rust target** in [`upstream-map.json`](upstream-map.json):
   `pattern` → `area` / `unit` / `rust` / `how`. `cargo run -p xtask -- upstream status` groups
   changed upstream files by that map, so a sync produces a ready-made porting checklist. Unknown
   files fall through to `unmapped` — add a mapping entry when a new upstream file appears.
3. **Reference copies are regenerated from upstream, not hand-edited.**
   `rust/references/webroot/` holds the upstream JS/HTML/CSS used by the Node oracles in
   `rust/tools/`. `cargo run -p xtask -- upstream refs` overwrites them from a commit so the
   oracle tests immediately show every behavioral difference between upstream and our Rust port.
4. **Behavior is machine-checked against upstream**: the Node oracles run upstream's own JS in a VM
   and emit golden fixtures consumed by Rust tests (`mv2r-core`, `mv2r-webui`); C helper tests are
   ported scenario-by-scenario to Rust tests against the fake kernel/netlink (`mv2r-helper`);
   Java logic has parity tests in `mv2r-android` and the generated shim mirrors the manifest.
5. **The engine is a fork of the engine upstream uses** (`Hipuu/xray-rust` for the Go fork
   `vincentng295/Xray-core`): any new engine field or feature in upstream's Go fork is ported to
   `core/xray-rs` (parser/model + runtime), never worked around in the helper.
6. **`rust/PARITY.md` and `rust/MAP.md` track the port state** against the pinned baseline; nothing
   is silently dropped.

## Sync workflow (new upstream commits)

```sh
git fetch upstream alpha
cargo run -p xtask -- upstream status          # commits + files grouped by area/Rust target
```

Then, per affected area:

| changed area | what to do |
|---|---|
| `app/src/main/assets/webroot/*.js` | `cargo run -p xtask -- upstream refs` → run `node rust/tools/dump-defaults.mjs`, `dump-i18n.mjs`, `helper-oracle.mjs`, `main-logic-oracle.mjs`, `webui-oracle.mjs` → port diffs to `mv2r-core` / `mv2r-webui` / `mv2r-android` → fix tests |
| `app/src/main/assets/webroot/*` static | merge HTML/CSS/image changes into the shipped webroot (`app/src/main/assets/webroot`) and the WASM page shell; copy images |
| `app/src/main/java/**`, `AndroidManifest.xml`, `res/**`, `aidl/**` | port logic to `mv2r-android`; add logic-free shim classes/templates in `rust/xtask/src/android/shim.rs` (`rust/android/shim/templates/java`), regenerate with `cargo run -p xtask -- android --regen-shim` |
| `native/jni/**`, `native/tests/**` | port C diff to `mv2r-helper` (same module names) and port the C test changes; `cargo test -p mv2r-helper` |
| `module/*.sh`, `module/module.prop`, `stub/**` | port to `xtask/src/modscripts.rs` / `mv2r-helper` `module` applet; `cargo run -p xtask -- module-scripts --regen` |
| `core/xray-core` (submodule pointer) | fetch the Go commit in `rust/upstream.lock`'s `engine.commit` (`git -C … show`), port new config fields/features to `core/xray-rs`, rebuild engine prebuilts (`cargo run -p xtask -- native --only xray --abi all --release`) |
| `desktop/**` | port Go diff to `mv2r-desktop`; copy icon into desktop packaging |
| docs / CI / build files | review only; mirror build-relevant changes in `xtask` |

Reference reads without checking upstream out:

```sh
git show upstream/alpha:app/src/main/java/com/huskydg/magicv2ray/SubUpdater.java
git diff <pinned>..upstream/alpha -- native/jni/service
git -C C:\tmp\ref\Xray-core show 238bdaf:transport/internet/tls/tlsspoof/spoof.go   # engine reference
```

When everything is ported, tested and documented:

```sh
cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p xtask -- upstream pin             # writes commit/version/engine commit into upstream.lock
# update rust/UPSTREAM.md "Sync log", rust/PARITY.md, rust/MAP.md, rust/HANDOFF.md
git add -A && git commit -m "upstream: sync alpha to <short-sha> — <summary>"
```

`cargo run -p xtask -- upstream check` fails when `upstream/alpha` moved past the lock (useful for
a scheduled job or before starting work).

## CI builds

`.github/workflows/build.yml` builds the WebUI bundle, Android payload prebuilts, both module-zip
APKs (`arm64-v8a`, `x86_64`), the Windows desktop zip and Linux server tarballs
(`magic_v2rust-linux-{amd64,arm64}.tar.gz` + `.sha256`) on every push to `alpha` and on
`workflow_dispatch` (plus `v*` tags); the Linux job uses the Ubuntu host toolchain with
`gcc-aarch64-linux-gnu` for the arm64 cross build. It uploads them as workflow artifacts, and
attaches the APKs, desktop zip and Linux tarballs to the GitHub Release for `v*` tag pushes. The Android job restores the optional
`MV2R_DEBUG_KEYSTORE_BASE64` secret (base64 of `rust/android/keystore/debug.keystore`) so CI APKs
keep the same debug signature as local builds; when it is absent xtask generates a throwaway key
and the workflow logs a warning. The first run (`51293261673` on commit `4c064fc`) passed both
the Android and Windows desktop jobs.

Release signing (ADR-013) uses the same `MV_KEYSTORE*` / `MV2R_KEYSTORE.env` contract as
upstream's `build.sh`: `xtask android` signs with the release key when `MV_KEYSTORE`,
`MV_KEYSTORE_BASE64`, `MV_KEYSTORE_PASSWORD`, `MV_KEY_ALIAS` and `MV_KEY_PASSWORD` are set
(environment wins over `MV2R_KEYSTORE.env`; relative `MV_KEYSTORE` paths resolve from the
repository root), and otherwise falls back to the debug key. CI reads the release key from
the repository secrets `MV2R_RELEASE_KEYSTORE_BASE64`, `MV2R_RELEASE_KEYSTORE_PASSWORD`,
`MV2R_RELEASE_KEY_ALIAS` and `MV2R_RELEASE_KEY_PASSWORD` and fails the `android` job if the
APK signer SHA-256 is not
`7645b9e7eac4c00c5efd12a0618f8e8f39d3e09690601a318e0aefeb614eedae`. The debug keystore
secret is kept only as a fallback for forks/builds without the release secrets.

## Webroot references ↔ Rust targets ↔ tests

| upstream reference (in `rust/references/webroot/`) | Rust target | oracle / test |
|---|---|---|
| `helper.js`, `vars.js` | `mv2r-core` (`defaults.json`, helpers, config generator) | `node rust/tools/dump-defaults.mjs`, `node rust/tools/helper-oracle.mjs`, `cargo test -p mv2r-core` |
| `main.js` pure logic | `mv2r-core` (`settings_migrate`, `routing_ui`, `node_config`, `webui_misc`, `profiles`) | `node rust/tools/main-logic-oracle.mjs`, `cargo test -p mv2r-core` |
| `i18n.js` | `mv2r-webui/data/i18n.json` | `node rust/tools/dump-i18n.mjs`, `cargo test -p mv2r-webui` |
| `appsettings.js`, `backnav.js`, `excludeapps.js`, `exportlogs.js`, `external.js`, `geoassets.js`, `remote-*.js`, `remotewebui.js`, `settingsio.js`, `theme.js`, `updatecheck.js`, `native-shim.js` | `mv2r-webui`, `mv2r-core`, `mv2r-android` | `node rust/tools/webui-oracle.mjs`, `cargo test -p mv2r-webui --test oracle_fixtures` |
| `main.js` DOM/shell + `index.html` handlers | `mv2r-webui` (`main_shell`, `state_flow`, `dashboard`, `settings_tabs`, …) | `cargo test -p mv2r-webui`, `cargo run -p xtask -- webui`, emulator/device pass |

Other oracles kept outside the WebUI: Go desktop tests (`desktop/*_test.go`) are the reference for
`mv2r-desktop` tests; C helper tests (`native/tests/*.c`) and the C service are the reference for
`mv2r-helper` tests; the Go Xray-core fork is the reference for the `core/xray-rs` fork.

## Sync log

| date | from → to | notes |
|---|---|---|
| 2026-12-20 | base `4c566da` (v7.1.6 main) | initial Rust rewrite (U1–U17), oracle-driven |
| 2026-12-22 -> 2026-12-23 | `4c566da` -> `5ce42ed` (alpha, 27 commits) | **completed 2026-12-23**: baseline moved to alpha; ported WebUI/core JS, static webroot/HTML/CSS/icons, Java SubUpdater/SubUpdateJobService + alpha app deltas, helper C TPROXY/routing/iface/exclude/xray changes, engine TLS SNI spoof + freedom firewall/reply, module/desktop icons, version `v7.1.6-alpha` / 252. The engine gaps first tracked in `PARITY.md` section 8 were closed in fork commits `8ffc9c20` (decoy222 + desktop spoof, AutoLowTTL for Linux/Android) and `c1b4e464` (Android raw `memfd_create` syscall); verification limits are recorded there. |
| 2026-12-24 -> 2026-12-25 | `5ce42ed` -> `bc2b12f` (stable `v8.0.1`, 16 commits) | **completed 2026-12-25**: baseline moved to stable v8.0.1 / 255; ported WebUI/core JS (country-aware DNS+routing presets, donor page, spoof suggestion, real ping, sync restore, app-like shell, server response status, process rules without routeOnly, FakeDNS sniffing), Persian RTL i18n + `values-fa` strings, IPv6 route gating in `mv2r-android`, shim 36 classes, workspace version 8.0.1; engine reference moved to `4eda90ce` and ported in `Hipuu/xray-rust` `f5db0cd4` + `ef61621c` + `4a52200c` + `6fd0d317` + `5188e05d` (FakeDNS persistence, flow-metadata SOCKS inbound, process-identity routing, gateway host, `tls+local://`, DNS purpose wiring, two-week browser versions, MASQUE retry, header-custom UDP limits, Windows oversized-datagram skip, mKCP empty segments, Vision record boundaries, Android TPROXY); emulator-found WebUI state bridge fix (`main_shell` advSettings mirror); remaining Go-fork gaps recorded in `PARITY.md` section 9 (TURN finalmask, Chromium h2 imitation, rawpacket/fakehello, `MV_DNS_SYSTEM_FD`, reused-connection probe delay, XDNS DoH). |
| 2026-12-27 -> 2026-12-28 | `bc2b12f` -> `1968c6a` (stable `v8.1.3`, 33 commits) | **completed 2026-12-28**: baseline moved to stable v8.1.3 / 263; ported WebUI/core JS (centered action menus, sticky section headers with Save/Apply actions, exclude-app header controls, test-log popup setting, PC backend iface/tether rules, hide unsupported desktop settings, `/api/net/ifaces`, remember-me login, flat SS/SOCKS/HTTP outbound settings, Hysteria2 `user:pass` + pin-only TLS, DNS app purposes, `settings.multiplex`, flat `NonRootEnv` hotspot bridge), Android keep-Xray-on-unselected-networks; helper `radvd` IPv6 hotspot RAs + WebUI bypass changes; desktop password login/lockout (`auth.rs`), `-listen`/`-cert`/`-key`/`-set-password`, Linux ip-rule protection, upstream interface, desktop IPv6 drop, `/api/info` os/auth/version, `/api/net/ifaces`, `install.sh` + Linux tarball packaging; engine reference moved to `83710ea` and ported in `Hipuu/xray-rust` `75244eb6`, oracle pin `0547c87b`, Linux process-finder build fix `253c05ca` (sniffed-domain original-IP dial, system DNS discovery Windows/Linux, `settings.multiplex` parser validation); remaining gaps recorded in `PARITY.md` section 10 (new VLESS Multiplex runtime, Linux TUN system-DNS wiring, desktop OS TUN creation + section 9 gaps). |

## Alpha delta checklist (4c566da → 5ce42ed)

Per-commit / per-area status is tracked in [`PARITY.md`](PARITY.md). The `upstream status --ref 4c566da`
output is the authoritative file list; summary of areas:

- **WebUI JS** (helper.js +298, main.js +582, vars.js, i18n.js, settingsio.js, external.js,
  remote-override.js): DNS presets, SNI spoofing UI + auto spoof, fragment finalmask/maxsplit, TCP
  Fast Open, failover policy groups, firewall block outbound, probe DNS pinning, subscription IDs,
  nodes drag reorder, rounded corners.
- **WebUI static**: new logo/favicon/apple-touch-icon, CSS, HTML bits.
- **Android Java**: `SubUpdater` + `SubUpdateJobService` (hourly non-root subscription updates),
  small changes in ExternalNodes/ExternalSession/MagicVpnService/MainActivity/NonRootEnv/RemoteWebServer.
- **Helper C**: new `tproxy.c` TPROXY engine, routing.c/ipt.c/case/iface.c/exclude.c/xray.c/netlink
  changes, `test_ipt.c` additions, uninstall chain/rule cleanup (`XRAY_TP_*`, prefs 990/995/5031,
  tables 105/106).
- **Engine Go fork** (`238bdaf`): TLS spoofing (`tlsSettings.spoof/spoofMethod/spoofCount/spoofTTL`,
  methods wrong-sequence/wrong-checksum/wrong-ack/wrong-md5/wrong-timestamp/low-ttl/decoy222, auto
  low-ttl), freedom `firewall` + `reply`, policy-group failover support (loopback), etc.
- **Version**: `module/module.prop` → `v7.1.6-alpha` / 252; desktop icon.

## Stable v8.0.1 delta checklist (5ce42ed → bc2b12f)

Per-commit / per-area status is in [`PARITY.md`](PARITY.md) section 9. Summary:

- **Engine Go fork** (`238bdaf` → `4eda90ce`, Xray-core v26.12.22 + 19 fork commits):
  ported in `core/xray-rs` (`f5db0cd4`, `ef61621c`, `4a52200c`, `6fd0d317`, `5188e05d`): FakeDNS
  persistence via `MV_FAKEDNS_MAPS_FD`, bpf2socks flow-metadata SOCKS inbound, process-identity
  routing (Android/Linux/Windows owner lookup), dynamic gateway host, `tls://` + `tls+local://`,
  DNS purpose routing, MASQUE establish retry, two-week Chrome/Firefox cadence + Edge UA,
  header-custom UDP size limits, Windows oversized-datagram skip, mKCP empty segments, XTLS
  Vision record boundaries, Android TPROXY. Open gaps recorded: finalmask TURN, Chromium h2
  imitation, rawpacket/fakehello, `MV_DNS_SYSTEM_FD` dynamic system DNS list,
  reused-connection probe delay, XDNS DoH.
- **WebUI JS**: country-aware DNS/routing presets (auto/global/chinese/russian/iranian),
  donation page, Spoof SNI server-domain suggestion, real ping, synchronous backup restore,
  app-like shell (overflow/selection/back handling), proxy HTTP response status, process rules
  without routeOnly, FakeDNS sniffing kept on. Emulator-found fix: `main_shell` advSettings
  bridge now uses the app_state mirror so language choice (fa RTL), domain strategy and
  routing-rule reorder persist.
- **WebUI static/i18n**: shipped `index.html`/`style.css` synced, 997 i18n keys in 6 languages,
  Persian RTL, `values-fa/strings.xml`.
- **Android**: IPv6 route gating in `mv2r-android` (`vpn_plan`, `vpn_runtime`, `nonroot_env`,
  `android_jni`); shim 36 classes at v8.0.1/255.
- **Version/build**: workspace `8.0.1`, module `v8.0.1`/255, webui WASM rebuilt, xray + helper +
  bpf2socks + busybox prebuilts rebuilt, both APKs rebuilt release-signed; desktop zip rebuilt
  locally (268 entries, 29,076,031 B) and by the Build workflow's Windows job.
- **Verification**: host fmt/clippy/tests green; rooted emulator x86_64 pass on 2026-12-25
  (TUN + TPROXY traffic, bpf2socks fail-closed on the emulator kernel, gateway host DNS,
  v8.0.1 WebUI pages incl. donation page + donors list + real ping, Persian RTL persistence).
- **Oracles**: `tools/reality-oracle/masquerade` replaced `github.com/xtls/xray-core` with
  `github.com/vincentng295/Xray-core @ 4eda90ce`; `scripts/verify-oracle-fixtures.py` checks the
  per-module pin; fixtures regenerated and verify exactly. gRPC oracle keeps upstream v26.11.9.

## Stable v8.1.3 delta checklist (bc2b12f → 1968c6a)

Per-commit / per-area status is in [`PARITY.md`](PARITY.md) section 10. Summary:

- **Engine Go fork** (`4eda90ce` → `83710ea`, 3 commits): ported in `core/xray-rs`
  (`75244eb6`, oracle pin `0547c87b`, Linux process-finder build fix `253c05ca`): freedom dials the original IP when the target domain
  was sniffed from a real IP (not FakeDNS); system DNS discovery on Windows (adapters with
  gateway, metric order, site-local + skip filtering) and Linux desktop (`resolv.conf` order,
  stub skip), `localdns` asks discovered servers through routing; `settings.multiplex` is
  accepted and validated for VLESS/VMess; skip-list API added for the Linux TUN DNS address.
  Open engine gaps: new VLESS Multiplex runtime (`settings.multiplex` runtime still old
  Mux.Cool), Linux TUN system-DNS skip wiring and desktop OS TUN creation (fd-only TUN), plus
  the section 9 gaps (TURN finalmask, Chromium h2 imitation, rawpacket/fakehello,
  `MV_DNS_SYSTEM_FD` fd list, reused-connection probe delay, XDNS DoH).
- **WebUI JS**: centered category/node action-menu overlay (Escape + back button), sticky
  section headers with Save/Apply buttons (exclude-app controls in the header), header-height
  ResizeObserver, server-test log popup setting (`testLog`), PC backend rules (upstream
  interface/tether not greyed, unsupported settings hidden), `/api/net/ifaces` remote shim
  command, remember-me remote login, flat SS/SOCKS/HTTP outbound settings, Hysteria2
  `user:pass` auth + pin-only TLS (`insecure=1` without pin errors), DNS app purposes
  (`_proxyDnsServer`, direct `purpose`), `settings.multiplex` for VLESS/VMess (Vision
  UDP-only, no xdrive), reverse conversion merges `servers[0].users[0]`.
- **WebUI static/i18n**: shipped `index.html`/`style.css`/`login.html`/`remote-login.css`
  synced, 1001 keys in 6 languages (new server-test and MUX hint keys, Farsi included).
- **Android**: `MagicVpnService` keeps Xray running with a route-less tun on unselected
  networks (reload works, switch restarts on the new fd); `NonRootEnv` hotspot bridge uses
  flat SOCKS settings; shim regenerated at v8.1.3/263.
- **Helper C**: new `radvd` worker advertising the IPv6 decoy to hotspot clients (RA
  PIO/RDNSS/SLLA, solicitations, table 107 / pref 985, withdraw on stop), WebUI reply bypass
  limited to non-loopback (`! -o lo`) and request-port/dport bypasses removed.
- **Desktop / Linux server**: `auth.rs` password login (auth.json PBKDF2 600k, session cookie,
  lockout, guard), `-listen`/`-cert`/`-key`/`-set-password`, TLS serving, `protect.rs` Linux
  ip-rule protection with tether switch, upstream interface config pin + `/api/net/ifaces`,
  IPv6 drop in the TUN when disabled, version `v8.1.3` in `-version`/`/api/info`, `/api/info`
  `os`/`auth`; `install.sh` + `xtask desktop --linux-tar --target` + Build workflow `linux` job
  producing `magic_v2rust-linux-{amd64,arm64}.tar.gz` + `.sha256`.
- **Version/build**: workspace `8.1.3`, module `v8.1.3`/263, shim 36 classes, oracle
  fixtures/references regenerated, webui WASM rebuilt, prebuilts/APKs/desktop/Linux packages
  rebuilt.
- **Verification**: host `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets
  -- -D warnings` and `cargo test --workspace` green; engine `xray-config`/`xray-cli` tests
  green, `xray-transport` 850 passed (5 known Windows environment failures),
  `xray-core-rs` lib 828 passed (9 known Windows environment failures) + new
  sniffed-from-IP integration test; Linux `cargo check -p xray-cli` in WSL and CI Linux
  builds green; 55/55 oracle fixtures exact; WASM smoke OK. Windows desktop release zip
  password/login/info/ifaces/CSRF smoke OK; rooted x86_64 emulator release APK + module
  v8.1.3/263, helper/engine, `xraytun0`, freedom TUN + SOCKS HTTP 301 and WebUI rendered;
  Linux amd64 release tarball panel/auth/TLS smoke OK (`/api/net/ifaces` excludes `lo`) and
  arm64 archive/checksum verified. Release `v8.1.3` published from tag `fcfd99d` (run
  `52183529981`) with 2 release-signed APKs, Windows zip, Linux amd64/arm64 tarballs and
  `.sha256` assets; asset sizes/hashes in `PARITY.md` section 10.
