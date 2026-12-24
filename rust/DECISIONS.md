# Magic V2Rust — Architecture Decision Records

Each decision is numbered in order and never renumbered. A changed decision gets a new ADR that
supersedes the old one.

## ADR-001: One Cargo workspace, original sources kept only as reference
Status: accepted (2026-12-20)
Context: Magic V2Ray is 74 Java files, 47 C/C++ files, 14 Go files and 19 JS files. The user asked
for a fork named `Magic_V2Rust` with everything rewritten in Rust. A big-bang deletion would leave
nothing to verify behavior against.
Decision: All Rust code lives in a single Cargo workspace rooted at `rust/` (`rust/Cargo.toml`).
The original sources remain in the tree as the behavioral oracle until each unit passes parity;
after that the old unit is removed. Fork remote: `Hipuu/Magic_V2Rust`, upstream
`vincentng295/Magic_V2Ray`.
Consequences: The repository is self-describing during the port; CI can run old and new oracles
side by side; the final cut-over tree contains only Rust, assets and documentation.

## ADR-002: Use the Rust xray core (`core/xray-rs`), drop Go Xray-core
Status: accepted (2026-12-20)
Context: Upstream carries a Go fork of Xray-core (submodule `core/xray-core`) and an open branch
`xray-rs` that adds `core/xray-rs` -> `https://github.com/vincentng295/xray-rust` (branch
`huskydg/xhuskydg`), a Rust client core compatible with Xray-style configs.
Decision: Magic V2Rust uses `xray-rs` as the proxy engine. The Go Xray-core, bpf2socks, BusyBox,
pcre, selinux and curl submodules are not carried into the Rust tree; HTTP, DNS, TLS and netlink
needs are served by Rust crates.
Consequences: One toolchain (cargo/rustc) for the whole product; the engine speaks the same
`config.v3.json`; helper integrity checks hash the `xray-rs` binary instead of `xray`.

## ADR-003: `mv2r-core` is the shared behavioral core; JSON generation matches `helper.js`
Status: accepted (2026-12-20)
Context: `helper.js` turns a node URI plus settings into the Xray `config.v3.json` document and
back. Every host (Android Java, PC Go, wasm UI) duplicates or calls into this logic.
Decision: Port `helper.js` into `mv2r-core` as typed Rust. JSON output is compared structurally
and textually (pretty-printed two-space JSON) against the original evaluated in Node on a corpus
of inputs (`rust/tools/helper-oracle.mjs`, fixtures under `rust/crates/mv2r-core/tests/fixtures`).
Key order and omitted-vs-null fields must match.
Consequences: Config parity is machine-checked on the host without Android; any behavior change
must be a separately recorded, user-approved rule.

## ADR-004: Web UI behavior is Rust compiled to WebAssembly
Status: accepted (2026-12-20)
Context: The WebUI is ~20 500 lines of hand-written JavaScript. The user asked for everything in
Rust. HTML and CSS are markup/style assets, not programming languages.
Decision: All WebUI behavior is rewritten in Rust in `mv2r-webui`, compiled for
`wasm32-unknown-unknown` and loaded by the WebView in place of the JS files. HTML/CSS remain as
presentation assets. The UI calls the host through the existing `window.ksu` contract bridged to
Rust via `wasm-bindgen`.
Consequences: No hand-written JavaScript ships; i18n data stays as translation tables consumed by
Rust; the `helper.js` config logic is reused from `mv2r-core` (single implementation).

## ADR-005: Desktop PC edition is `mv2r-desktop` (Rust), replacing `desktop/*.go`
Status: accepted (2026-12-20)
Context: The Go PC edition serves the WebUI, exposes the REST API (`RemoteApi` contract), starts
and supervises the core, and provides tray/browser launching. It is ~1 900 lines.
Decision: Rewrite it 1:1 as `mv2r-desktop` with `tokio` + `axum` (or equivalent), preserving flags,
routes, status codes and JSON shapes. The engine command defaults to the Rust `xray-rust` binary (built by `core/xray-rs` package `xray-cli`) and
is overridable with `--xray`.
Consequences: One less Go toolchain; desktop and Android remote mode share the same API handler
crate.

## ADR-006: Native daemon and applets become `mv2r-helper` (Rust), Linux/Android only
Status: accepted (2026-12-20)
Context: `xhuskydg_helper` bundles a 5.8k-line C root daemon (xtables, netlink, routing, traffic,
subscriptions, DNS) and C++ applets into one binary. Its tests already include a fake-kernel
harness for the xtables engine.
Decision: Reimplement the helper as the Rust binary `mv2r-helper` with the same command names and
contracts (`service`, `proxy_control`, `openxtun`, `vpnrun`, `dnsjson`, `tcping`, `obsprobe`,
`runas`, `get_randport`). The xtables/netlink/routing modules are `#[cfg(target_os = "linux")]`;
pure logic (settings, verify, control protocol, traffic rendering) is host-testable on Windows.
The C host tests are ported to Rust tests against the same fake-kernel model.
Consequences: `cargo test` covers what previously needed gcc + ASan. Android builds cross-compile
`aarch64-linux-android` / `x86_64-linux-android`.

## ADR-007: Android app is a Rust JNI library plus a generated, logic-free component shim
Status: accepted (2026-12-20)
Context: Android requires Java/Kotlin subclasses for `Activity`, `Service` (incl. `VpnService`),
`TileService`, `ContentProvider` and `BroadcastReceiver`; there is no pure-Rust way to declare
those framework components. All user logic (bridge, VPN controller, external API, remote server,
hotspot, update/install) can live in Rust.
Decision: Port all Android logic into `mv2r-android` (cdylib). The manifest-declared components
are a tiny generated shim whose methods only forward lifecycle/Intents to Rust JNI entry points.
The shim is produced by a Rust build tool and carries no business logic; the WebView loads the
Rust/WASM WebUI from `mv2r-webui`.
Consequences: The only non-Rust code left is generated boilerplate required by the Android
framework; app size and behavior are dominated by Rust. This is flagged in the handoff for user
confirmation.

## ADR-008: Characterize before deleting; parity bar is structural plus textual JSON
Status: accepted (2026-12-20)
Context: JavaScript object key order and omission rules are observable in the generated config
(files are written verbatim and hashed/compared by tests and users).
Decision: For `mv2r-core`, the parity bar is equal pretty-printed JSON (2-space indent) produced
by the original in Node, with documented exceptions only after user approval. For desktop, parity
is equal HTTP status/headers-that-matter/body shapes. For helper, parity is equal control-pipe
protocol, status words, exit codes and xtables image bytes in tests.
Consequences: Ports keep observable quirks first; cleanups come later as separate approved rules.

## ADR-009: Reproduce JavaScript's observable quirks exactly
Status: accepted (2026-12-20)
Context: An independent fidelity review of `mv2r-core` against `helper.js` found differences the
first fixture corpus missed: `parseInt` radix/truncation/number-to-string rules, JS property
enumeration order (integer-index keys first), plain-object `__proto__` assignment semantics,
`Object.prototype` lookups for `activeGroupId` without an own-property guard, browser `atob`
forgiveness plus helper.js's pad-before-atob behavior, `+port || default` treating port 0 as absent,
`Number([])`/`Number([443])` array coercion, `localeCompare` ordering in `parseHostsEntries`, and
regexp syntax acceptance differing between JS `RegExp` and Rust regex engines.
Decision: Keep observable behavior, quirks included, and encode each as a golden fixture. All JSON
output goes through `util::to_js_json_pretty` / `to_js_json`, which emit objects in JS enumeration
order. `decode_base64` models the WebView (browser) path: helper.js pads by string length before
`atob`; invalid characters or non-UTF-8 output are errors. Known non-contract differences are
limited to cross-engine exception *wording* for JSON.parse (Node/V8/Chrome phrase it differently)
and `Object.prototype` members on data controlled only by trusted local settings; both are
documented in tests/HANDOFF. `bpfToken` persistence requires callers to pre-seed a valid token via
`bpf_flow_token(&mut settings)` because the Rust API takes `&Value`.
Consequences: Golden corpus grew from 760 to 1 126 fixtures. Regexp-validity for `regexp:` hosts
keys uses `fancy-regex` plus a JS group-syntax scan and Annex-B sanitizer; exotic JS regex corners
may still be accepted/rejected differently.

## ADR-010: Fork bpf2socks and rewrite its eBPF half in Rust
Status: accepted (2026-12-21)
Context: `bpf2socks` is the experimental root engine. Its Rust-side glue (`bpf.c`, tether/TC
rules, fake-ICMP rules, token/config, process supervision) is already ported in `mv2r-helper`,
but the kernel eBPF programs come from the C upstream `Asterisk4Magisk/bpf2socks` submodule.
The user wants every feature kept and everything in Rust. eBPF programs are kernel-version
sensitive and cannot be executed in this Windows-only environment.
Decision: Fork the upstream under the user's account (`https://github.com/Hipuu/bpf2socks`,
2026-12-21) and rewrite its eBPF loader/programs in Rust (e.g. Aya or equivalent) to plug into
the existing `mv2r-helper` glue. The rewrite is queued after the WebUI and Android app-layer
work; it must be validated on a rooted Android device before being marked complete in
`PARITY.md`.
Consequences: The fork is the reference and, if needed, the place for upstreamable fixes. Until
the Rust eBPF port lands, the engine builds on the C bridge and `PARITY.md` marks the item
partially done rather than retired.

Status update (2026-12-21 04:15): the Rust rewrite is implemented on the fork's default branch
`rust-rewrite` (commit `01905f6`; C upstream moved to `reference/`): host-tested core and
eBPF emitter, Aya TC/UDP6 programs with a linked ELF, userspace loader/bridge/CLI, xtask
builders. Remaining before calling it done: rooted-device validation, bridge parity gaps
listed in `PARITY.md`, and bundling the Android-built binary into Magic V2Rust's payload.

## ADR-011: Track upstream alpha with a pinned lock, file map and sync tooling
Status: accepted (2026-12-22, extended 2026-12-23)
Context: rules 11-14 require easy upstream updates, bug-for-bug preservation, no dropped features
and no extra features. Upstream moved 27 commits past the original `4c566da` base while the
Rust rewrite was in progress, and future updates must not require rediscovering which Rust
target owns each upstream file.
Decision: `rust/upstream.lock` pins the upstream repo/branch/commit, version/versionCode and Go
engine reference commit; `rust/upstream-map.json` maps every upstream path pattern to its Rust
target and porting notes; `cargo run -p xtask -- upstream status|refs|pin|check` compares,
exports reference JS/HTML into `rust/references/`, updates the pin and fails when upstream
moves. `rust/UPSTREAM.md` documents the workflow and sync log; `rust/PARITY.md` records each
alpha delta including explicit engine gaps. The engine fork (`Hipuu/xray-rust`, branch
`huskydg/xhuskydg`) follows the Go fork's pinned commit and is updated by porting its config
fields/runtime behavior, never by helper-side workarounds.
Consequences: the alpha sync to `5ce42ed` is complete; the engine gaps originally tracked
(`decoy222`, low-ttl automatic TTL measurement, Windows/macOS/FreeBSD raw SNI spoof) were
closed in fork commits `8ffc9c20` and `c1b4e464` and tracked in `PARITY.md` section 8 with
their verification limits. Upstream bugs are copied rather than fixed, and no user-visible
features are added beyond upstream.

## ADR-012: GitHub Actions builds and release assets
Status: accepted (2026-12-23)
Context: the Android prebuilts/APKs (`xtask webui`/`native`/`android`) and the Windows desktop
zip (`xtask desktop`) previously had to be built on the developer's Windows machine; keeping
toolchains, NDK, bpf2socks checkout and the debug signing key consistent by hand is fragile.
Decision: one workflow `.github/workflows/build.yml` runs on pushes to `alpha`, `v*` tags and
`workflow_dispatch`: an Ubuntu job builds the WebUI, Android payloads and both APKs (`--abi all
--module-zip`) with pinned JDK 17, SDK platform 37.0, build-tools 37.0.0, NDK 27.3.13750724,
stable Rust targets plus engine Rust 1.96.0, and wasm-bindgen 0.2.130; a Windows job builds
the desktop zip via `xtask desktop --zip --rebuild-engine`; both upload artifacts (APKs,
prebuilt payloads, desktop zip) and a third job attaches the APKs and desktop zip to the
GitHub Release for `v*` tags. The bpf2socks fork is checked out at its pinned commit; the
debug keystore is restored from the optional `MV2R_DEBUG_KEYSTORE_BASE64` secret (base64 of
`rust/android/keystore/debug.keystore`); without it xtask generates a throwaway key and the
workflow warns.
## ADR-013: Release signing key for APKs
Status: accepted (2026-12-24)
Context: ADR-012 signed CI APKs with the debug key, so builds could not be distributed as
release updates and the key was not usable for Play-style signing continuity. Upstream's
`build.sh`/Gradle already define a release-signing contract: `MV_KEYSTORE`,
`MV_KEYSTORE_PASSWORD`, `MV_KEY_ALIAS`, `MV_KEY_PASSWORD` (or `MV2R_KEYSTORE.env`, with
`MV_KEYSTORE_BASE64` as an alternative to a path).
Decision: a dedicated RSA 4096 PKCS#12 release key was generated at
`rust/android/keystore/release.keystore` (alias `magicv2rust`, owner
`CN=Magic V2Rust, OU=Android, O=Hipuu, C=VN`, SHA-256
`76:45:B9:E7:EA:C4:C0:0C:5E:FD:12:A0:61:8F:8E:8F:39:D3:E0:96:90:60:1A:31:8E:0A:EF:EB:61:4E:ED:AE`).
The keystore and `MV2R_KEYSTORE.env` are gitignored. `xtask android` now follows the upstream
contract: it reads the four `MV_*` variables (environment wins over `MV2R_KEYSTORE.env` or
`MV2R_KEYSTORE_ENV_FILE`), decodes `MV_KEYSTORE_BASE64` when no path is given, and otherwise
falls back to the debug keystore. `apksigner`/`keytool` command logging redacts passwords.
GitHub Actions secrets `MV2R_RELEASE_KEYSTORE_BASE64`, `MV2R_RELEASE_KEYSTORE_PASSWORD`,
`MV2R_RELEASE_KEY_ALIAS` and `MV2R_RELEASE_KEY_PASSWORD` hold the key for the `android` job;
the debug secret remains only as a fallback. The `android` job fails if the release key
secret is present and either APK's signer SHA-256 does not match the fingerprint above.
Consequences: CI artifacts and local builds with `MV2R_KEYSTORE.env` carry the same release
signature; builds are no longer debug-signed by default when the secrets are available.
Keep the key and passwords backed up outside the repository (losing them prevents updating
installed APKs).

