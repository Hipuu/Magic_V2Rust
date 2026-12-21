# mv2r-webui

Rust → WebAssembly replacement for the Magic V2Ray WebUI scripts
(`app/src/main/assets/webroot/*.js`, ADR-004). The reference JS files stay in
the tree as the oracle until the page cut-over (ADR-001); nothing in
`app/src/main/assets/webroot/` is edited from here.

## Build pipeline (`cargo xtask webui`)

Prerequisites:

- Rust target `wasm32-unknown-unknown` (`rustup target add wasm32-unknown-unknown`).
- `wasm-bindgen` CLI **with the exact version pinned in `rust/Cargo.lock`**
  (currently `0.2.130`). Either:
  - `cargo install wasm-bindgen-cli --version 0.2.130 --locked`, or
  - download the matching prebuilt release
    (`wasm-bindgen-0.2.130-x86_64-pc-windows-msvc.tar.gz` from
    <https://github.com/wasm-bindgen/wasm-bindgen/releases/tag/0.2.130>) and put
    `wasm-bindgen.exe` on `PATH` (e.g. `~/.cargo/bin/`).

`xtask` looks for `wasm-bindgen` via `$WASM_BINDGEN`, then `PATH`, then
`~/.cargo/bin`, and refuses to run on a version mismatch. On this machine the
prebuilt `0.2.130` binary is installed at `C:\Users\Administrator\.cargo\bin\wasm-bindgen.exe`.

```powershell
cd C:\Magic_V2Rust\rust
cargo run -p xtask -- webui           # release build -> crates/mv2r-webui/pkg/
cargo run -p xtask -- webui --debug   # fast dev build (same pkg paths)
```

`xtask webui` runs:

1. `cargo build --package mv2r-webui --target wasm32-unknown-unknown --release`
   (with `--config profile.release.strip="none"` so the `target_features`
   custom section wasm-bindgen reads survives; final size comes from
   wasm-bindgen's output), then
2. `wasm-bindgen target/wasm32-unknown-unknown/release/mv2r_webui.wasm --target web --out-name mv2r-webui --out-dir crates/mv2r-webui/pkg --no-typescript`.

Artifacts (git-ignored, regenerate with the command above):

- `pkg/mv2r-webui.js` — ES module: default `init(module_or_path?)` plus one
  named export per `#[wasm_bindgen]` function/class.
- `pkg/mv2r-webui_bg.wasm` — the WebAssembly module.

The Android WebView serves `webroot/` from `https://<HOST>/webroot/...` via
`MainActivity.assetResponse`, so loading `pkg/` from a page at that origin
works as soon as the directory is copied into the APK assets
(`.wasm` is served as `application/octet-stream`; wasm-bindgen's loader falls
back to `arrayBuffer` instantiation automatically).

## Loading it (experiment)

`demo/loader.js` is the loader experiment. In a page served next to `pkg/`:

```html
<script type="module" src="demo/loader.js"></script>
```

It awaits `init()`, copies every export onto `window` under its original JS
global name (`t`, `MVTheme`, `openSettingsExport`, ...), and calls
`webuiInit()` to attach the DOM listeners of the ported modules. A module
script is deferred, so the DOM is parsed before `webuiInit()` runs; the
reference `index.html` keeps its classic script tags until each JS file is
deleted at cut-over.

Transition notes while the reference `vars.js` / `main.js` are still on the
page:

- `t()` / `resolveLanguage()` prefer the Rust language state
  (`setCurrentLang` / `resolveLanguage(explicitLang)`), and until that state is
  set they read the global lexical `currentLang` / `advSettings.lang` through a
  fixed indirect `eval` so overriding the globals from WASM does not break the
  existing language switcher.
- `exportlogs` / `settingsio` call the existing `main.js` helpers
  (`execShell`, `writeFileB64`, `loadState`, `showConfirm`, `MVTheme`,
  `_findPolicyGroup`, `_policyGroupNodes`, `_extParsePolicyGroup`, ...) through
  `window` / global scope while they exist; the same fixed-expression `eval`
  reads the lexical `advSettings` / `profiles` / `activeConfig`. Once `main.js`
  is ported these become direct Rust calls.
- `MVTheme.defaultSeed` is defined as a data property on the exported
  `MVTheme` class by `webuiInit()` (the loader must assign the class to
  `window.MVTheme` before calling `webuiInit()`).

## Ported modules (U8/U9, this pass)

| Reference file | Rust module | Exported page names (identical to JS globals) |
|---|---|---|
| `i18n.js` + `main.js` language engine | `src/i18n.rs` + `data/i18n.json` | `t`, `detectSystemLanguage`, `resolveLanguage` (plus `setCurrentLang`, `getCurrentLang`, `resetCurrentLang`) |
| `updatecheck.js` | `src/updatecheck.rs` | `mvApkInstall`, `onUpdateInfo`, `mvUpdateResult` |
| `exportlogs.js` | `src/exportlogs.rs` | `exportLogs` (click handler), `init()` from bootstrap |
| `settingsio.js` | `src/settingsio.rs` | `closeSettingsIoModal`, `sioToggleAll`, `openSettingsExport`, `openSettingsImport`, `sioImportFromFile`, `sioImportFromClipboard`, `sioSave`, `sioCopy`, `sioApply` |
| `theme.js` | `src/theme.rs` | `MVTheme` class (`get`, `set`, `apply`, `hasImage`, `getImage`, `setImage`, `clearImage`, `systemColorSupported`, `defaultSeed` property, `hexToRgb`, `rgbToHex`, `hexToLch`, `lch`, `paletteFromSeed`, `paletteFromSystem`, `buildScheme`), `ThemePalette` class, `mvThemeSystemChanged` |
| `appsettings.js` | `src/appsettings.rs` | wired from bootstrap (`init()`); pure helpers `hsv_to_hex`, `hex_to_hsv`, `dominant_color_from_rgba`, `SWATCHES` |
| `backnav.js` | `src/backnav.rs` | wrapped `window.switchTab`, `initBackNav` (bootstrap calls it; no original global) |
| `native-shim.js` | `src/native_shim.rs` | installed by bootstrap (`navigator.clipboard` via `ksu.readClipboard`/`writeClipboard`) |
| `vars.js` paths | `src/paths.rs` | `RunPaths` (`MODDIR`, `DATADIR`, `HOSTS_FILE`, `EXCLUDE_LIST_FILE`, `SETTINGS_FILE`, ...), `shQuote` |
| `helper.js` (existing U8a) | `src/lib.rs` | every `helper.js` export, unchanged |

`webuiInit()` is the only new page-facing bootstrap name; it installs the
native clipboard shim, loads/applies the theme, and initializes update check,
export logs, settings I/O, app settings and back navigation.

### Data files

- `data/i18n.json` — extracted from `i18n.js` by `node rust/tools/dump-i18n.mjs`
  (5 languages: en, zh, zh-tw, vi, ru; 959 keys each, 343 KB) and embedded with
  `include_str!`.

## Tests and oracle

- `cargo test -p mv2r-webui` runs 49 host unit tests plus 14 integration tests
  in `tests/oracle_fixtures.rs` that replay the golden fixtures under
  `tests/fixtures/` (548 KB, generated by `node rust/tools/webui-oracle.mjs`
  from the reference JS in Node).
  - `i18n.json`: translations/fallbacks, `$` replacement-pattern quirks,
    language detection/resolution.
  - `updatecheck.json`: Markdown/esc/inline renderer, safe-URL filter,
    dismissal tokens.
  - `exportlogs.json`: UUID/URI masking (chain, vmess, legacy ss, generic),
    scheme counting, session diff/summary, `buildConfigText` (active node,
    chains, policy groups, session overrides), full `buildSettingsText`
    snapshots (routing rules, raw settings, session effective lists).
  - `settingsio.json`: `classify`, `advSubset`, `themeSubset`, `mergeAdv`,
    `validProfiles`, `parseFile`.
  - `theme.json`: LCH conversion, gamut clipping, tonal palettes, system
    shade interpolation, light/dark schemes (+ rgb triplets), `sanitize`,
    `resolve` across host/ksu combinations.
  - `appsettings.json`: HSV↔hex, dominant-colour histogram.
- `node rust/tools/webui-wasm-smoke.mjs` loads `pkg/` in Node and compares the
  actual WASM exports (`t`, `MVTheme.lch/rgbToHex/hexToRgb/hexToLch`,
  `paletteFromSeed`, `paletteFromSystem`, `buildScheme`, `get`) against the
  reference `theme.js` / `i18n.js` evaluated in a vm, checks the remaining
  exports are callable without a DOM, and verifies `helper.js` object/array
  exports come back as plain JS objects/arrays (not `Map`s: `to_js` in
  `lib.rs` now goes through `JSON.parse` on wasm instead of
  serde-wasm-bindgen's default Map serialization).
- `rust/tools/dump-i18n.mjs` regenerates `data/i18n.json`;
  `rust/tools/webui-oracle.mjs` regenerates `tests/fixtures/*.json`.

## Known gaps / not done in this pass

- `main.js`, `helper.js` DOM glue, `external.js`, `excludeapps.js`,
  `geoassets.js`, remote shims and `index.html` wiring are untouched — they
  stay in JS until the DOM-heavy modules are ported and `index.html` is
  switched to the WASM loader.
- DOM-only paths (click flows, `describeTab`, modal rendering, file picker,
  canvas wallpaper pipeline) compile for wasm32 and mirror the JS logic, but
  are not exercised by host tests; they need a WebView/device smoke test.
  `describeTab` has no host oracle (the fixture pins its output through the JS
  fake-DOM run, used as input to the `buildSettingsText` comparison).
- `appsettings.js` wires the tab controls from the bootstrap rather than from a
  script-load hook; event ordering with the still-JS `main.js` should be
  checked in the WebView before cut-over.
- `paletteFromSystem` returns `undefined` (wasm-bindgen `Option<Class>`) rather
  than `null` for invalid input; both are falsy and callers treat them alike.
- `t()` with an unsupported language falls back to English instead of throwing
  like the JS would (the app never sets one); non-identifier interpolation
  variable names compile as Rust regexps (JS-valid patterns unsupported by the
  `regex` crate would error).
- Non-BMP characters cut by a 300/120 UTF-16 slice lose a split surrogate pair
  (replacement char on the Rust side).
