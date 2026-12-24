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
| upstream branch | `alpha` |
| pinned commit | `5ce42ed99d5e6ef0a8bf94cccc2bb91e72c50be9` ("rounded corners", 2026-12-22) |
| module version | `v7.1.6-alpha` / `versionCode 252` |
| Go engine reference | `vincentng295/Xray-core` branch `huskydg/xhuskydg` @ `238bdaf4982bcd97e969b449cf40980ef09a9dc2` |
| our engine fork | `Hipuu/xray-rust` branch `huskydg/xhuskydg` (submodule `core/xray-rs`; current commit `c1b4e464`, includes alpha port `49632b06` and spoof/decoy `8ffc9c20`) |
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
APKs (`arm64-v8a`, `x86_64`) and the Windows desktop zip on every push to `alpha` and on
`workflow_dispatch` (plus `v*` tags), uploads them as workflow artifacts, and attaches the APKs
and desktop zip to the GitHub Release for `v*` tag pushes. The Android job restores the optional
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
