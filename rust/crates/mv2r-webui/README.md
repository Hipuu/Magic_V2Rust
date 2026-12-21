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

## Loading it (page cut-over)

The shipped pages (`app/src/main/assets/webroot/index.html` and
`login.html`) load the bundle through `webroot/loader.js`:

```html
<script type="module" src="loader.js"></script>
```

It awaits `init()` (importing `./pkg/mv2r-webui.js`), copies every export onto
`window` under its original JS global name (`t`, `MVTheme`,
`openSettingsExport`, ...), and calls `webuiInit()` to attach the DOM
listeners of the ported modules (or only the login form wiring on
`login.html`). A module script is deferred, so the DOM is parsed before
`webuiInit()` runs. `cargo run -p xtask -- webui` stages `pkg/` into
`app/src/main/assets/webroot/pkg/` (gitignored); the original JS files are
frozen in `rust/references/webroot` and no longer loaded by the pages.
`demo/loader.js` is the equivalent loader when serving a page next to `pkg/`
from the crate itself.

Transition notes from the port phase (the reference `vars.js` / `main.js` are
no longer on the page, so the Rust state paths are the only ones now):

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

## Ported modules (U8/U9)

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
| `helper.js` (existing U8a) | `src/lib.rs` | every `helper.js` export, unchanged (including `rememberUserUid`) |
| `excludeapps.js` | `src/excludeapps.rs` | `onExcludeTabOpened`, `loadExcludePage`, `onExcludeListScroll`, `setExcludeUserFilter`, `setExcludeFilter`, `onExcludeSearchInput`, `excludeSelectVisible`, `onExcludeEnabledChange`, `onExcludeAutoApplyChange`, `applyExcludeChanges`; pure draft state machine / parsers host-tested |
| `geoassets.js` | `src/geoassets.rs` | `geoImport`, `geoDownload`, `geoOpenDownload`, `geoCloseDownload`, `geoRefresh`; `switchTab` wrapper installed from bootstrap; pure formatting / validation / command builders / outcome classifiers |
| `external.js` | `src/external.rs` | `extState`, `checkExternalRequest`, `endExternalSession`, `extReconcile`, `renderExtBanner`, `onExtSessionChanged`, `renderAccessTab`, `openAppLog`, `openAccessHelp`, `extRefreshBase`, `_extParsePolicyGroup`; pure URI/policygroup resolution, override merge/slim/log projection, warnings, bypass/exclude content, access helpers; `checkExternalRequest`/`endExternalSession`/`extReconcile` run on the wasm async executor |
| `remote-shim.js` | `src/remote_shim.rs` | `installRemoteShim` (also called first by `webuiInit`; installs `window.ksu` + `window.MV_REMOTE` when both absent); pure route table (`route_command`), response transforms, `fileKey`, timeouts, apps helpers; wasm glue performs the XHRs, `ksu://icon/` image patch, clipboard fallback and logout link |
| `remote-override.js` | `src/remote_override.rs` | installed from bootstrap when `window.MV_REMOTE` exists: replaces `writeFileB64` with `PUT /api/files/<key>`, `_getSystemDnsServers`, `_resolveDomainViaServers`, `_startProbeXray`, `_stopProbeXray`, `_runObsProbe`; pure request/response helpers |
| `remotewebui.js` | `src/remotewebui.rs` | initialised from bootstrap when `ksu.remoteWebGet` exists; pure state/summary/status/dialog-body helpers |
| `remote-login.js` (+ `login.html` cut-over later) | `src/remote_login.rs` | initialised from `webuiInit` when `#go`, `#user`, `#pass` exist; pure labels/validation/login outcome helpers; XHR `POST /api/login` + CSRF storage + redirect |
| wasm async helper | `src/js_async.rs` (wasm32 only) | minimal future/promise executor (`spawn`, `spawn_promise`, `JsFuture`, `exec_shell_raw`, `write_file_b64`, `ksu_callback_call`, `show_confirm`) used by the DOM glue |
| `main.js` pure helpers | `src/main_logic.rs` | host-tested pure logic: `_isReservedLocalName`, `_hostOf`, `_collectOutboundDomains`, `_collectDnsServerDomains`, `_getSystemDnsServers` (parse/filter), `_getOutboundResolverServers`, `validateCustomConfig` (i18n-keyed error/warnings + mark-255 strip + pretty config), edit-form JSON minify/object checks (`edit_json_field`, `edit_form_json_error`, `hy2_obfs_cleanup`, defaults), `_ruleMayNotWork`, `_currentDomainStrategy`/`onDomainStrategyChange` mapping, `dropRoutingRule`/`dropCategory` reorder helpers, `_mergeHostsText`/`initHostsFileIfNeeded`/`saveHostEntry`/hosts filter pure parts, `_fmtBytesGB`/`_mkSubUsageRow` model, `_policyGroupMeta`, `_shizukuErrorText`, `escapeHtml`, About link checks; exported `_isReservedLocalName`, `_hostOf` |
| `main.js` bootstrap/plumbing | `src/main_shell.rs` | `applyI18n`, `changeLanguage`, `showLoading`/`asyncShowLoading`/`hideLoading`, `showToast`/`showConfirm`/`showChoice`, `execShell`/`execShellAsync`/`writeFileB64` (chunked base64 staging like the original), `switchTab`/`_switchTabNow` with unsaved-form guard (`markTabClean`, `isTabDirty`), menu open/close + keyboard nav (`closeAllMenus`, `toggleDashMenu`, `closeDashMenu`, `toggleTabMenu`, `closeTabMenu`, `toggleImportAddMenu`, `closeImportAddMenu`), About tab (`onAboutTabOpened`, `openExternalLink`), domain-strategy controls (`onDomainStrategyChange`, `syncDomainStrategyForm`, `_currentDomainStrategy`), `dropRoutingRule`, `dropCategory`, DOM-ready startup fallback when `main.js` is absent |
| Xray Log tab | `src/logtab.rs` | exported `refreshLog`, `startLogAutoRefresh`, `stopLogAutoRefresh`, `toggleLogAutoRefresh`, `updateLogRefreshInterval`, `toggleLogTail`, `changeLogFontSize`, `toggleLogWrap`, `setLogFilter`, `clearLogView`, `copyLogToClipboard`, `_logClassifyLine`, `_logSlideOffset`, `_logRenderLines`; pure helpers `log_slide_offset`, `log_classify_line`, `log_tail_count`, `log_read_cmd`, `log_flush_cmd`, `log_font_size_clamp`, `log_count_text` |
| Custom Hosts tab | `src/hoststab.rs` (pure data ops in `main_logic.rs`) | exported `initHostsFileIfNeeded`, `persistHostsEntries`, `reloadHostsFile`, `resetHostsList`, `onHostsTabOpened`, `onHostsSearchInput`, `loadHostsDomainList`, `onHostsListScroll`, `updateHostsEmptyState`, `loadHostsPage`, `renderHostsPage`, `buildHostRowEl`, `openAddHostModal`, `openEditHostModal`, `closeHostModal`, `saveHostEntry`, `deleteHostEntry`, `_mergeHostsText`, `importHostsFromFile`, `handleHostsFileImport`, `importHostsFromClipboard`, `exportHostsFile`, `clearAllHosts`; list DOM holds the paged rows (40 per page) and writes through the page's `writeFileB64` (overlay/remote wrappers preserved) |
| State / save / apply / subscriptions (`main.js`) | `src/state_flow.rs` (+ wasm-only `src/app_state.rs` bridge) | exported `loadState`, `saveProfiles`, `syncProviderNodesToNative`, `_providerNodeList`, `saveActiveConfig`, `resolveXrayConfigChecked`, `_resolveXrayConfig`, `_forceRestart`, `applyActiveConfig`, `writeProConfigAndReload`, `bindProModeToFormView`, `updateProModeVisibility`, `toggleImportCard`, `validateCustomConfigUi`, `formatCustomConfig`, `loadCustomConfigTemplate`, `applyCustomConfig`, `toggleProMode`, `selectNode`, `selectDirectNode`, `removeCategory`, `deleteNode`, `deduplicateCategory`, `_refreshIfPolicyGroupsUsed`, `_validCategoryName`, `openAddCategoryModal`, `closeAddCategoryModal`, `saveNewCategory`, `_migrateNodeIds`, `syncAutocheckList`, `reloadCategory`, `fetchSubscription`, `processImport`, `importFromText`, `importFromClipboard`, `importFromFile`, `handleFileImport`, `parseAndAppendNodes`, `getActiveNodeLabel`, `_setStatusBadge`, `updateStatusDisplay`, `_markStatusPending`, `toggleService`, `bindSettingsToFormView`, `saveAdvancedSettingsForm`, `readExposeSocksForm`, `toggleSubSettingField`, `updateDnsGroupVisibility`, `updateDnsSummary`, `syncDnsEngineOptions`, `syncQueryStrategyHint`, `updateExposeSocksVisibility`, `_bridgeHttp`, `httpRequest`, `httpDownload`; pure state helpers (import plans, active-node label, provider node list, status badge, dedup/delete/category transitions, settings-form field mapping, `resolveXrayConfigChecked`) are host/oracle tested; `state_flow::init` registers the DOM-ready `loadState()` startup + visibility/pagehide suspend/resume hooks when the reference `main.js` script tag is absent |
| Dashboard & profiles pane (`main.js`) | `src/dashboard.rs` | exported `renderProfiles`, `_mkDirectNodeItem`, `_mkCategoryLoadingRow`, `_mkButton`, `_mkDragHandle`, `toggleCategoryExpand`, `toggleCategoryMenu`, `toggleNodeMenu`, `copyNodePayloadUrl`, `copyNodeFullConfig`, `_flagCode`, `_flagSrc`, `_mkFlagImg`, `_refreshFlagImg`; pure `profiles_view`/`direct_node_model`/`node_meta_line` mirror the category/node/menu DOM of the original and are compared against fake-DOM snapshots of the real JS `renderProfiles()`; category/node context menus call the ported actions (copy URI/full config via `_resolveXrayConfig`, edit/delete/dedup/reload/chain) and fall back to the still-JS probe/drag/move/provider hooks via globals |
| Node add/edit, subscription edit & chain modals (`main.js`) | `src/node_modal.rs` | exported `openEditNodeModal`, `_populateEditCategory`, `openNewNodeModal`, `_populateEditModal`, `updateEditFormVisibility`, `closeEditNodeModal`, `_collectEditFormData`, `_updateHy2ObfsVisibility`, `saveEditedNode`, `openEditSubModal`, `closeEditSubModal`, `saveEditedSubscription`, `_getAllNodeOptions`, `_findNodeByKey`, `_findKeyByRawUri`, `_renderChainHops`, `addChainHop`, `removeChainHop`, `openProxyChainModal`, `closeProxyChainModal`, `saveProxyChain`, `openProxyChainEditModal`, `_setAlpnSelect`, `_parseXrayWgGenkey`, `_warpReservedFromClientId`; pure `collect_edit_form_data`, `edit_modal_details`/`populate_fields`, `edit_visibility`, `hy2_obfs_visibility`, `apply_node_edit`/`build_node_entry`, chain lookups; node details/serialization use `mv2r-core::node_config` |
| `main.js` core helper exports | `src/core_exports.rs` | `extractUrisFromText`, `parseSubUserinfo`, `buildNodeKey`, `parseProxyUri`, `getFullNodeDetails`, `serializeNodeDetailsToUri`, `_normalizeFinalMask`, `_nodeRemark`, `_findNodeByRemark`, `_collectRouteNodeUris`, `dnsSettingsFor`, `dnsSetting`, `_dropMark255Text`, `_stripMark255`, `_stripSockoptMarks`, `_isGroupNode`, `_toGroup`, `_allPolicyGroups`, `_findPolicyGroup`, `_policyGroupNodes`, `_enabledGroupRuleIds`, `_collectPolicyGroupsResolved`, `_activeIsGroup`, `_migrateLegacyPolicyGroups`, `_cyrb53`, `_uniqueNodeId`, `_hashNodeId`, `_ruleHasProcess`, `_summarizeRoutingRule`, `_normalizeProcessInput`, `_rtSplitCsv`, `_rtToCsv`, `sanitizeExposeSocksPort`, `parseLocalAddrs`, `sanitizeUpstreamIface`, `sanitizeBypassIfaceList`, `sanitizeIpHunterPrefixes`, `parseDnsEntries`, `_normalizeProviderUrl`, `_iconMime`, `_normGeoIpSb`, `_normGeoIpWho`, `_geoComplete`, `_parseTraceLoc`, `fmtTrafficBytes`, `fmtTrafficRate`, `_tmonParse`, `parseAddrInfo`, `_shizukuFmtBytes`, `_nodeProbeTarget`, `shQuote`; thin wasm-bindgen wrappers over `mv2r-core` (`profiles`, `routing_ui`, `node_config`, `settings`, `settings_migrate`, `webui_misc`) |
| Providers (`main.js`) | `src/providers.rs` | `openAddProviderModal`, `closeAddProviderModal`, `saveNewProvider`, `_createProvider`, `refreshProviderInfo` (DOMParser title/icon candidates + `httpRequest` through the local SOCKS hop), `checkProviderConnect`, `checkProviderInfo`, `checkProviderAdd`, `openProviderSite`, `pinProviderShortcut`, `checkProviderSync`; pure `provider_category_name`, `provider_title_clean`, `icon_link_rank`, `is_icon_rel`, `resolve_icon_candidate`, `icon_mime_from_body`, `is_valid_png_data_uri` |
| Traffic/Network settings & DNS modal (`main.js`) | `src/settings_tabs.rs` | `applyRunModeUi`, `refreshSocksLoopbackUi`, `rerollSocksLoopbackUi`, `changeRunMode`, `refreshExposeSocksInfo`, `updateExposeSocksInfo`, `migrateDnsSettings`, `_DNS_SVG`, `openDnsModal`, `closeDnsModal`, `saveDnsModal`, `_buildDnsCard`, `_buildDnsItem`, `_dnsEl`, `_dnsIconBtn`, `resetTrafficSettings`, `saveNetworkSettingsForm`, `updateTetherOffloadWarning`, `refreshUpstreamIfaceOptions`, `migrateLanBypassSetting`, `renderLanBypassList`, `setLanBypassAll`, `updateLanBypassSummary`, `collectLanProxyCidrs`, `syncBypassIfaceState`, `applyBypassIfaceForm`; pure DNS draft ops, expose-SOCKS rows/port, upstream iface cmd/parser, bypass-iface state/plan, LAN bypass HTML, run-mode wiring |
| DNS resolution & config injection (`main.js`) | `src/dns_flow.rs` | `_sleep`, `_socksIfRunning`, `_dnsjsonQuery`, `_resolveDomainViaServers`, `_resolveDomainCached`, `resolveOutboundViaSystemDns`, `finalizeConfigDns`, `getLocalAddresses`, `injectGatewayLocalHosts`, `injectLocalDnsHost`; pure `parse_dnsjson_output`, `config_host_keys`, `inject_gateway_local_hosts_pure`, `inject_local_dns_host_pure`, `apply_resolved_outbound_dns`, `finalize_dns_meta_from`, `parse_bridge_local_addresses` |
| Routing tab UI, drag sort, policy groups (`main.js`) | `src/routing_tab.rs` | `renderRoutingRules`, `moveRoutingRule`, `_populateRuleOutboundSelect`, `openAddRoutingRuleModal`, `editRoutingRule`, `closeRoutingRuleModal`, `saveRoutingRule`, `addUnknownAppsToProcess`, `openProcessPicker`, `closeProcessPicker`, `confirmProcessPicker`, `setProcessPickerFilter`, `onProcessPickerSearch`, `renderProcessPicker`, `loadProcessPickerPage`, `onProcessPickerScroll`, `_buildProcessPickerRow`, `toggleRoutingRuleEnabled`, `deleteRoutingRule`, `persistRoutingRules`, `resetRoutingRulesToDefault`, `openImportRoutingModal`, `closeImportRoutingModal`, `fetchRoutingPresetFromUrl`, `importRoutingRulesFromJson`, `exportRoutingRulesToClipboard`, `_scrollParentOf`, `_startDragSort` (pointer-event drag/reorder with auto-scroll + rAF), `openMoveNodeModal`, `closeMoveNodeModal`, `confirmMoveNode`, `openPolicyGroupModal`, `closePolicyGroupModal`, `savePolicyGroup`; pure routing view/badges/outbound options, import/export/save-rule models, process picker rows/confirm, policy-group validation, move-node mutation |
| Probe pipelines & flags (`main.js`) | `src/probes.rs` | `_acquireTestSlot`/`_releaseTestSlot` promise slot pool, `_resolveNodeConfigStr`, `_resolveDialHosts`, `_tcpPing`, `_buildXrayTestInbound`, `_pinProbeDns`, `_buildProbeScript`, `_startProbeXray`, `_stopProbeXray`, `_pingKey`, `_setPingResult`, `_restorePingResult`, `_runTcping`, `_runObsProbe`, `_runRealDelay`, `_runIpCheck`, `_execNodeProbe`, `_logDial`, `showTestLog`, `closeTestLog`, `copyTestLog`, `_pingCategory`, `runCategoryTest`, `runNodeTest`, `isAutoFlagEnabled`, `_fetchNodeLoc`, `_runFlagLookup`, `_needsFlag`, `fetchCategoryFlags`, `autoFetchFlags`, `runCategoryFlags`, `runNodeFlag`, `parallelWithLimit`; pure tcping/obsprobe parsing, probe-script/Xray probe-config builders, flag-needs-lookup, local dial-host resolution; remote overrides for `_pinProbeDns`/`_startProbeXray`/`_stopProbeXray`/`_runObsProbe` are honoured when `MV_REMOTE` is set |
| Monitors, panels, Shizuku & deep links (`main.js`) | `src/monitors.rs` | `openProxyInfo`, `_pinfoSet`, `_pinfoState`, `_fetchGeoRace` (raced api.ip.sb/ipwho.is), `refreshProxyInfo`; Traffic Monitor `_activeTrafficTab`, `_isTrafficTabActive`, `_tmonSyncSubtabs`, `switchTrafficSub`, `_tmonVerb`, `startTrafficMonitor`, `startTrafficPolling`, `stopTrafficPolling`, `pollTraffic`, `pollTrafficNonRoot`, `pollTrafficIps`, `_tmonApplyTun`, `renderTrafficChart`, `_tmonGroups`, `_tmonApplyIps`, `renderTrafficIpList`, `_tmonDevState`, `_tmonDevActions`, `_tmonCtlRun`, `trafficBlockToggle`, `trafficSetLimit`, `trafficSetLimitAll`, `trafficResetDevice`, `_tmonSyncLimitAll`, `promptTrafficLimit`, `resetTrafficCounters`, `toggleTrafficCounting`; Latency Monitor `_isLatencyTabActive`, `startLatencyMonitor`, `stopLatencyMonitor`, `syncLatencyMonitorState`, `startLatencyPolling`, `stopLatencyPolling`, `_latencyProbeKeepAlive`, `_latencyProbeFresh`, `pollLatencyNonRoot`, `pollLatency`, `renderNetworkInterfaceInfo`, `updateLatencyStats`, `renderLatencyChart`; IP Hunter `syncIpHunterState`, `toggleIpHunter`, `onIpHunterInputChange`, `saveIpHunterPrefixes`; Shizuku `initShizukuShare`, `saveShizukuShareSettings`, `refreshShizukuShare`, `adbPairAction`, `shizukuShareAction`; `generateWarpAccount`, `importPendingSublist`, `checkDeepLink`, `_suspendBackgroundWork`, `_resumeBackgroundWork`; pure tmon groups/device state, limit parsing, latency stats/chart SVG, pinfo values, Shizuku view/errors, WARP registration fields |
| wasm common helpers | `src/web_common.rs` (wasm32 only) | shared `tr/toast`, `helper_cmd`, `stub_dir`, `socks_if_running`, DOM property helpers, UTF-16 slices, `reference_main_present` (defers startup to reference `main.js` only while its classic script tag is on the page) |

`webuiInit()` is the page bootstrap: it installs the remote shim (remote mode),
remote overrides, native clipboard shim, loads/applies the theme, and
initializes update check, export logs, settings I/O, app settings, main shell
(menu keyboard/click handling, log timer visibility hooks), state flow
(DOM-ready `loadState()` startup + visibility/pagehide suspend/resume hooks
when the reference `main.js` script tag is absent), geo assets (`switchTab`
wrapper), external control (overlay write guard), back navigation, remote
WebUI settings, the remote login page and the monitors init (hide IP Hunter
in non-root mode, start the Shizuku card poller after load). Ordering matters
in remote mode: `remote-shim` → `remote-override` → `external` guard (mirrors
the original script order so the overlay guard wraps the remote
`writeFileB64`).

### Transitional bridges to still-JS `main.js`

While `main.js` / `vars.js` are still classic scripts, the U9 modules call the
existing page helpers (`execShell`, `execShellAsync`, `writeFileB64`,
`showConfirm`, `showLoading`/`hideLoading`, `showToast`, `applyActiveConfig`,
`_forceRestart`, `resolveXrayConfigChecked`, `finalizeConfigDns`,
`_acquireTestSlot`/`_buildXrayTestInbound`/`_pinProbeDns`/`_releaseTestSlot`,
`_markStatusPending`, `updateStatusDisplay`, `rememberUserUid`) via fixed global
lookups, and read/swap the lexical globals (`advSettings`, `profiles`,
`activeConfig`, `hostsFileText`, `OBS_WAIT_MS`, `OBS_SUBJECT`) through fixed
indirect-eval expressions (no untrusted text is ever evaluated; values are
passed through temporary globals). `external.rs` installs the overlay write
guard on the global `writeFileB64` at bootstrap, dropping writes to
settings/hosts/exclude/bypass/config paths while a session overlay is active,
exactly like the original script's load-time replacement.

### Data files

- `data/i18n.json` — extracted from `i18n.js` by `node rust/tools/dump-i18n.mjs`
  (5 languages: en, zh, zh-tw, vi, ru; 959 keys each, 343 KB) and embedded with
  `include_str!`.

## Tests and oracle

- `cargo test -p mv2r-webui` runs 155 host unit tests plus 38 integration tests
  in `tests/oracle_fixtures.rs` and 9 batch-5 integration tests in
  `tests/batch5_fixtures.rs` that replay the golden fixtures under
  `tests/fixtures/` (generated by `node rust/tools/webui-oracle.mjs` from the
  reference JS in Node; `TZ=UTC` is pinned in the oracle for geo `fmtDate`).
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
  - `excludeapps.json`: list parsing, instance keys/suffixes, user collection,
    filtered rows/counts, pagination, UsersMain JSON/pm fallbacks.
  - `geoassets.json`: `fmtSize`, `fmtDate` (UTC-pinned), reseed script, list
    command/rows/rendering, rename/remove/download flows (commands + toasts).
  - `external.json`: remark/display-name, local targets, exclusions,
    policygroup parse/build, `_extResolveUri` variants (node/chain/
    policygroup/nodeid/errors), settings slimming, override log masking/large
    collapse, override merge/hosts merge, bypass/exclude content, and a
    stubbed `_extHandleConnect` replay covering overrides overlay, warnings,
    auto-trust, silent/approved start, trust add, logs and ksu callbacks.
  - `remote_shim.json`: timeouts, `unq`, `fileKey`, 56 `exec` command cases
    (requests + callback results/errors/401 redirect), `httpRequest`/
    `httpDownload`, apps helpers, ksu path helpers and `MV_REMOTE.xhr`.
  - `remote_override.json`: `writeFileB64` PUT mapping + callbacks,
    `_resolveDomainViaServers` (reserved names + IP filtering), probe
    start/stop/obs requests and observatory output parsing.
  - `remotewebui.json`: `paint` state/summary/status/checked cases, dialog
    bodies/validation and toggle apply bodies captured from the JS DOM flow.
  - `remote_login.json`: labels (en/vi detection), validation, login
    success/failure/HTTP/network outcomes, CSRF storage and redirect.
  - `state_flow.json` (new batch): the oracle loads the full reference page
    (`helper.js` + `i18n.js` + `vars.js` + `main.js`) in a vm with a rich fake
    DOM and captures:
    - `renderProfiles`: fake-DOM snapshots (direct node, category groups,
      provider icon/site title, usage row, loading rows, policy-group and chain
      meta labels, flags, pin, ping span, category/node menus, integer-like
      category key order, en/vi/zh) compared to `dashboard::profiles_view`.
    - `activeLabel` / `providerNodeList`: `getActiveNodeLabel` and
      `_providerNodeList` outputs.
    - `importText` / `processImport`: real `importFromText` / `processImport`
      traces with stubbed `fetchSubscription`/`parseAndAppendNodes`/`showToast`
      (URIs, subscription URLs, base64 blobs, invalid URLs, empty input, input
      clearing) compared to `state_flow::import_text_plan` /
      `process_import_plan`.
    - `advancedForm`: real `saveAdvancedSettingsForm` runs (writes, toasts,
      `applyActiveConfig`, `markTabClean`, resulting `advSettings` JSON text)
      compared to `state_flow::apply_advanced_settings_form`.
    - `resolveChecked`: real `resolveXrayConfigChecked` over the generated
      Xray config (vless/trojan/freedom/invalid/empty/pgroup-without-members)
      compared textually to `routing_ui::resolve_xray_config` +
      `check_resolved_config` with the vars.js default settings.
    - `populateEdit`: real `_populateEditModal` DOM value/checked/display
      snapshots for vless/vmess/trojan/ss/hy2/wg/masque/socks/http + new-node
      drafts, compared to `edit_modal_details` + `populate_fields` +
      `edit_visibility` + `hy2_obfs_visibility`.
  - `main_logic.json`: reference `main.js` extracted functions — `_hostOf`,
    `_isReservedLocalName`, outbound/DNS domain collection, system DNS
    parsing, `_getOutboundResolverServers` table, `validateCustomConfig`
    (root/non-root, all error/warning branches, mark-255 stripping, pretty
    config, en/vi/zh/zh-tw/ru translations), `_collectEditFormData`
    projections (FinalMask / MASQUE headers / xdrive-extra JSON minify, hy2
    obfs cleanup, defaults), `_ruleMayNotWork` matrix, domain strategy
    current/change + hint text, `dropRoutingRule`/`dropCategory`,
    `_mergeHostsText`, `initHostsFileIfNeeded` (legacy formats, customHosts
    migration, canonical no-op), `saveHostEntry`, hosts search filter,
    `_fmtBytesGB`, `_mkSubUsageRow` model/row snapshot, `_policyGroupMeta`
    (4 languages), `_shizukuErrorText`, log classify/slide, `escapeHtml`,
    About/external URL guards, `ABOUT_LINKS`, and log tail/count/font/command
    templates.
  - `batch5.json`: reference `main.js` batch-5 flows captured from the full fake-DOM page: form/parse helpers (`sanitizeExposeSocksPort`, `sanitizeUpstreamIface`, `sanitizeBypassIfaceList`, `sanitizeIpHunterPrefixes`, `parseDnsEntries`, `parseLocalAddrs`, `parseAddrInfo`, `_normalizeProcessInput`, `_rtSplitCsv`/`_rtToCsv`, `_normalizeProviderUrl`, `_iconMime`, `_parseTraceLoc`, `fmtTrafficBytes`/`fmtTrafficRate`, `_shizukuFmtBytes`, `_summarizeRoutingRule`, `_ruleHasProcess`, `_nodeProbeTarget`, `_tmonParse`, geo normalisation), DNS icon SVG markup, LAN-bypass list HTML, `renderRoutingRules` row snapshots (disabled/warn/badge/node/group text, sdk/routeOnly matrix, en/vi), `_populateRuleOutboundSelect` option trees (integer-like categories, duplicate remarks, missing node/group), routing preset import/export JSON + `saveRoutingRule` field key order, `savePolicyGroup` edits/validation toasts, `confirmMoveNode` profiles/active/expanded transitions, latency stats + chart SVG markup, `_buildProbeScript` exact text + `_buildXrayTestInbound` socks/obs config strings, Shizuku share-card states/errors (en/vi), proxy-info panel values/states, provider category creation, and `injectGatewayLocalHosts`/`injectLocalDnsHost` config injection.
- `node rust/tools/webui-wasm-smoke.mjs` loads `pkg/` in Node and compares the
  actual WASM exports (including all U9/main.js export names, the batch-5
  provider/settings/DNS/routing/probe/monitor exports, pure batch-5 assertions,
  `parallelWithLimit` and DOM-less no-op calls of the flows), `t`,
  `MVTheme.lch/rgbToHex/hexToRgb/hexToLch`,
  `paletteFromSeed`, `paletteFromSystem`, `buildScheme`, `get`) against the
  reference `theme.js` / `i18n.js` evaluated in a vm, checks the remaining
  exports (including every U9 export name, `_extParsePolicyGroup`, `extState`
  without a bridge, and `installRemoteShim` not installing `ksu` without a
  server) are callable without a DOM, lets spawned microtasks run, and
  verifies `helper.js` object/array exports come back as plain JS
  objects/arrays (not `Map`s: `to_js` in `lib.rs` now goes through `JSON.parse`
  on wasm instead of serde-wasm-bindgen's default Map serialization).
- `rust/tools/dump-i18n.mjs` regenerates `data/i18n.json`;
  `rust/tools/webui-oracle.mjs` regenerates `tests/fixtures/*.json`.

## Known gaps / not done in this pass

- Cut-over done: `index.html`/`login.html` load `loader.js` + `pkg/`; the 18
  reference JS files are deleted from the shipped webroot (frozen copies in
  `rust/references/webroot` for the oracle tools). Every `main.js` global
  function (403 names) plus `_DNS_SVG`/`rememberUserUid` is a wasm export, and
  every inline `on*` handler identifier resolves. `webuiInit` runs only the
  login wiring on `login.html` (`#go/#user/#pass`); on the app page
  `state_flow::init` owns DOMContentLoaded → `loadState(callback)` and the
  visibility/pagehide hooks. Still open: a real WebView/device pass (including
  theme application before the wasm bundle finishes loading, and module/wasm
  loading over the Android asset origin); desktop packaging must ship `pkg/`.
- The new `state_flow`/`dashboard`/`node_modal` DOM glue compiles for wasm32
  and mirrors the reference DOM/flow, but is only covered by host/oracle tests
  on the pure state/view-model half and by DOM-less WASM smoke calls (including
  a stubbed `loadState` round-trip). A real WebView pass is still needed for
  modal layout, context-menu toggling, drag-sort pointer events, clipboard and
  `ksu.exec`/`saveTextFile` callbacks on-device. While the reference `main.js`
  is still on the page, `state_flow::init` leaves the DOM-ready
  `loadState()` sequence to `main.js`'s own listener (which calls the exported
  `loadState`) and registers it itself only when `main.js` is absent.
- `url_hostname` uses the Rust `url` crate for `new URL(...).hostname`:
  malformed inputs rejected by one parser may be accepted by the other
  (e.g. some percent-encoded hosts); the fixture corpus pins the common
  invalid/valid forms (`https://[::1`, `https://:80`, IPv6 brackets, ports).
- `resolveXrayConfigChecked` / `_resolveXrayConfig` build the `ConvertContext`
  from the current settings/hosts/ksu bridge for the ported generator;
  `extGroup` is read from the global `window._extGroup`, which `external.rs`
  sets (or clears) for an external-session policy group.
- `saveEditedSubscription` keeps the original's settings write on rename and
  updates policy-group `pg.source` references; it does not call
  `syncProviderNodesToNative` beyond what `saveProfiles` already does.
- `_populateEditModal`'s UUID-label hide for http/socks and xdrive option
  disabling rely on real DOM `closest()/querySelector()` (the fake-DOM oracle
  harness returns `null` for those two selectors, so they are not pinned by
  the snapshot fixture; the pure display model and `updateEditFormVisibility`
  xdrive reset are implemented in the wasm glue).
- The new `main_shell`/`logtab`/`hoststab` DOM glue mirrors the reference DOM
  operations and compiles for wasm32, but only the pure state/logic parts are
  covered by host/oracle tests and the WASM smoke test (DOM-less). A real
  WebView pass is still needed to validate layout, timer ids and
  `window.ksu.exec`/`saveTextFile` callbacks on-device.
- With the reference `main.js` script tag present, its DOMContentLoaded
  listener still drives `loadState()` and the visibility/pagehide hooks; the
  Rust startup (state_flow init: DOM-ready `loadState(run_post_load)`,
  visibility suspend/resume + status refresh, pagehide latency stop) takes
  over once the tag is removed. `changeLanguage` writes
  `advSettings.lang`/`currentLang` through the transitional lexical bridge and
  calls the summary/render globals (wasm exports once loaded).
- `validateCustomConfig` returns the engine-specific JSON.parse error text as
  `{reason}` (V8 vs serde_json wording); the fixture pins the structural
  branches and i18n keys, with parse-error wording excluded like ADR-009's
  documented exception. `_fmtBytesGB`/`_mkSubUsageRow` number/date formatting
  uses the page's `Intl`/`Date` on wasm32; host tests cover the unit-selection
  and model math with a deterministic formatter/clock.
- DOM-only paths (click flows, modal rendering, list rows, file picker, import
  chunk upload, clipboard dialog, image `src` patch, canvas wallpaper
  pipeline) compile for wasm32 and mirror the JS logic, but are not exercised
  by host tests; they need a WebView/device smoke test. The oracle pins
  pure/replayable logic and fake-DOM snapshots, not browser rendering.
- Browser-only plumbing of the remote shim (`XmlHttpRequest` execution,
  `/api/session` CSRF fetch, `importGeoFile` pseudo file picker + chunked
  upload, clipboard fallback, logout link, `ksu://icon/` patch) is wasm-only
  code not directly callable from the Node smoke; the pure router is covered
  against the reference JS and verified against the `mv2r-android` RemoteApi
  route contract (`/api/info`, `/api/session`, `/api/proxy/*`, `/api/traffic`,
  `/api/files/*`, `/api/log`, `/api/latency`, `/api/geo/*`, `/api/tcping`,
  `/api/net/addr`, `/api/http`, `/api/apps`, `/api/open`).
- `main.js` bridge helpers called by the ported modules are still looked up
  dynamically; once `main.js` is Rust these become direct calls. Event ordering
  between the bootstrap-installed listeners (`geoassets` `switchTab` wrapper,
  external guard, remote shim) and the still-JS `main.js` should be checked in
  the WebView before cut-over.
- Batch-5 wasm DOM glue (provider DOMParser icon scraping, DNS modal card
  listeners, drag-sort pointer capture/rAF auto-scroll, process picker paging,
  traffic chart polyline `toFixed(1)`, traffic pollers, latency counters/chart,
  proxy-info race, Shizuku callbacks, WARP form fill, pending-sublist import,
  deep links) compiles for wasm32 and is covered by host/oracle tests for the
  pure config/model/DOM-view helpers and DOM-less smoke calls; it still needs
  a real WebView/device pass (layout, timers, ksu callbacks, pointer events).
- Some batch-5 approximations: `_iconMime(null)` returns null instead of
  throwing a TypeError; policy-group filter validation uses `fancy-regex`
  with `case_insensitive(true)` rather than full JS RegExp syntax (exotic
  JS-only patterns may differ); WARP account group ids use base36 of
  `Math.random()` with the same 6-char shape (uniqueness loop preserved);
  JSON parse-error wording in `_buildXrayTestInbound` follows serde_json
  (only the error branch is tested, like ADR-009's JSON.parse wording
  exception).
- Translation/format approximations: `locale_compare_base` (exclude app sort)
  and trusted-app label sort use case-insensitive matching rather than full
  ICU `localeCompare`; `ext_display_name`/`inst_suffix` caps truncate at a
  UTF-16 boundary without emitting a lone surrogate; `fmt_size` `toFixed(1)`
  implements round-half-toward-+∞ in f64 arithmetic (fixture corpus matches).
- `geoassets` download/rename pure command builders match the reference strings
  in fixtures; the GeoAssets flow in `geoassets.rs` refuses non-array
  `bypassIfaces` overrides (JS would throw a TypeError).
- `paletteFromSystem` returns `undefined` (wasm-bindgen `Option<Class>`) rather
  than `null` for invalid input; both are falsy and callers treat them alike.
- `appsettings.js` wires the tab controls from the bootstrap rather than from a
  script-load hook.
- `t()` with an unsupported language falls back to English instead of throwing
  like the JS would (the app never sets one); non-identifier interpolation
  variable names compile as Rust regexps (JS-valid patterns unsupported by the
  `regex` crate would error).
- Non-BMP characters cut by a 300/120 UTF-16 slice lose a split surrogate pair
  (replacement char on the Rust side).
