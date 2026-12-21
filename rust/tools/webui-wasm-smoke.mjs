// Smoke test for the built WASM package: loads crates/mv2r-webui/pkg in Node
// and compares the exported WASM functions with the reference JS (theme.js,
// i18n.js) evaluated in a vm. Run after `cargo xtask webui`:
//
//   node rust/tools/webui-wasm-smoke.mjs
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '..', '..');
const webroot = path.join(repo, 'app', 'src', 'main', 'assets', 'webroot');
const pkg = path.join(repo, 'rust', 'crates', 'mv2r-webui', 'pkg');
const jsPath = path.join(pkg, 'mv2r-webui.js');
const wasmPath = path.join(pkg, 'mv2r-webui_bg.wasm');
if (!fs.existsSync(jsPath) || !fs.existsSync(wasmPath)) {
  throw new Error('pkg not built: run `cargo xtask webui` first');
}

const wasm = await import(pathToFileURL(jsPath).href);
await wasm.default({ module_or_path: fs.readFileSync(wasmPath) });

function assertEq(actual, expected, what) {
  const a = JSON.stringify(actual), e = JSON.stringify(expected);
  if (a !== e) throw new Error(`${what}: got ${a}, want ${e}`);
}
function assert(cond, what) { if (!cond) throw new Error(what); }

// ---- theme.js oracle in a vm
const style = { setProperty() {}, removeProperty() {} };
const ctx = {
  console, JSON, Math, RegExp, Object, Array, String, Number, Boolean, Error, TypeError, RangeError,
  parseInt, parseFloat, isNaN, isFinite, encodeURIComponent, decodeURIComponent,
  document: {
    documentElement: { style, classList: { toggle() {} }, setAttribute() {} },
    addEventListener() {}, hidden: false, getElementById() { return null; },
    querySelector() { return null; }, querySelectorAll() { return []; }, createElement() { return {}; }, body: {},
  },
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  addEventListener() {},
};
ctx.window = ctx; ctx.globalThis = ctx; ctx.self = ctx;
const store = {};
ctx.localStorage = { getItem: (k) => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); }, removeItem: (k) => { delete store[k]; } };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(webroot, 'theme.js'), 'utf8'), ctx);
const T = ctx.MVTheme;

// ---- MVTheme pure exports
assertEq(wasm.MVTheme.lch(40, 0, 0), T.lch(40, 0, 0), 'lch neutral');
for (const [l, c, h] of [[80, 5, 140], [80, 90, 140], [50, 48, 300], [70, 120, 30], [25, 30, 200], [100, 10, 10], [0, 10, 10]]) {
  assertEq(wasm.MVTheme.lch(l, c, h), T.lch(l, c, h), `lch(${l},${c},${h})`);
}
for (const rgb of [[0, 110, 28], [-5, 300, 15.4], [15.5, 16, 255], [127.5, 127.49999999999999, -0.4], [NaN, NaN, NaN]]) {
  assertEq(wasm.MVTheme.rgbToHex(rgb), T.rgbToHex(rgb), `rgbToHex(${rgb})`);
}
assertEq(wasm.MVTheme.hexToRgb('#006E1C'), T.hexToRgb('#006E1C'), 'hexToRgb');
const l1 = wasm.MVTheme.hexToLch('#6750A4'), l2 = T.hexToLch('#6750A4');
for (const k of ['L', 'C', 'h']) assert(Math.abs(l1[k] - l2[k]) < 1e-9, `hexToLch ${k}`);
for (const seed of ['#006E1C', '#6750A4', '#808080', '#607D8B']) {
  const wp = wasm.MVTheme.paletteFromSeed(seed), jp = T.paletteFromSeed(seed);
  for (const fn of ['a1', 'a2', 'a3', 'n1', 'n2']) {
    for (const t of [0, 6, 10, 20, 40, 50, 70, 80, 90, 98, 100]) {
      assertEq(wp[fn](t), jp[fn](t), `palette ${seed}.${fn}(${t})`);
    }
  }
  for (const dark of [false, true]) {
    assertEq(JSON.stringify(wasm.MVTheme.buildScheme(wp, dark)), JSON.stringify(T.buildScheme(jp, dark)), `scheme ${seed} dark=${dark}`);
  }
}
const sys = { a1: { 0: '#FFFFFF', 100: '#808080', 500: '#800000', 1000: '#000000' }, n1: { 0: '#FFFFFF', 1000: '#000000' } };
const wsp = wasm.MVTheme.paletteFromSystem(sys), jsp = T.paletteFromSystem(sys);
for (const fn of ['a1', 'a2', 'a3', 'n1', 'n2']) for (const t of [0, 5, 70, 90, 100]) assertEq(wsp[fn](t), jsp[fn](t), `sys.${fn}(${t})`);
assert(!wasm.MVTheme.paletteFromSystem(null), 'paletteFromSystem(null) is falsy');
assertEq(JSON.stringify(wasm.MVTheme.get()), JSON.stringify(T.get()), 'MVTheme.get() default prefs');

// ---- i18n
const i18nCtx = {};
vm.createContext(i18nCtx);
vm.runInContext(fs.readFileSync(path.join(webroot, 'i18n.js'), 'utf8') + ';this.i18n = i18n;', i18nCtx);
const table = i18nCtx.i18n;
assertEq(wasm.t('tab_dashboard'), table.en.tab_dashboard, 't en');
wasm.setCurrentLang('vi');
assertEq(wasm.t('tab_dashboard'), table.vi.tab_dashboard, 't vi');
assertEq(wasm.t('update_available', { version: '7.1.7', current: '7.1.6' }), table.vi.update_available.replace('{version}', '7.1.7').replace('{current}', '7.1.6'), 't interpolate');
assertEq(wasm.getCurrentLang(), 'vi', 'getCurrentLang');
wasm.setCurrentLang('en');
assertEq(wasm.t('update_failed', { error: 'cost $$5 $& $1 $' }), 'Could not check for updates: cost $5 {error} $1 $', 't replacement-pattern quirks');
assertEq(wasm.t('no_such_key_{v}', { v: 'X' }), 'no_such_key_X', 't missing key + interpolation');
wasm.resetCurrentLang();
assertEq(wasm.getCurrentLang(), 'en', 'resetCurrentLang');
// detectSystemLanguage: override Node's read-only navigator for the check.
const navDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
Object.defineProperty(globalThis, 'navigator', { value: { languages: ['zh-HK', 'en-US'] }, configurable: true, writable: true });
assertEq(wasm.detectSystemLanguage(), 'zh-tw', 'detectSystemLanguage zh-HK');
assertEq(wasm.resolveLanguage('vi'), 'vi', 'resolveLanguage explicit');
assertEq(wasm.resolveLanguage('de'), 'zh-tw', 'resolveLanguage unsupported explicit');
if (navDesc) Object.defineProperty(globalThis, 'navigator', navDesc); else delete globalThis.navigator;

// ---- exported globals that only touch the DOM when present: calling them
// without a document must be a harmless no-op (the loader calls them later in
// a real WebView).
wasm.mvApkInstall('{"state":"verifying"}');
wasm.mvApkInstall('not json');
wasm.exportLogs();
wasm.sioToggleAll(false);
wasm.closeSettingsIoModal();
wasm.openSettingsImport();
assert(typeof wasm.webuiInit === 'function' && typeof wasm.onUpdateInfo === 'function', 'bootstrap exports present');

// ---- U9 modules: same global names as the original JS + DOM-less no-ops
const u9Fns = [
  'onExcludeTabOpened', 'loadExcludePage', 'onExcludeListScroll', 'setExcludeUserFilter',
  'setExcludeFilter', 'onExcludeSearchInput', 'excludeSelectVisible', 'onExcludeEnabledChange',
  'onExcludeAutoApplyChange', 'applyExcludeChanges',
  'geoImport', 'geoDownload', 'geoOpenDownload', 'geoCloseDownload', 'geoRefresh',
  'extState', 'checkExternalRequest', 'endExternalSession', 'extReconcile', 'renderExtBanner',
  'onExtSessionChanged', 'renderAccessTab', 'openAppLog', 'openAccessHelp', 'extRefreshBase',
  '_extParsePolicyGroup', 'installRemoteShim',
];
for (const name of u9Fns) assert(typeof wasm[name] === 'function', `U9 export ${name} present`);
assertEq(
  wasm._extParsePolicyGroup('policygroup://localhost/?type=leastPing&members=' + encodeURIComponent(JSON.stringify(['vless://a', 'trojan://b']))),
  { type: 'leastPing', members: ['vless://a', 'trojan://b'] },
  '_extParsePolicyGroup valid group'
);
assertEq(
  wasm._extParsePolicyGroup('policygroup://localhost/?type=bad&members=%5B%22a%22%2C%22b%22%5D'),
  null,
  '_extParsePolicyGroup invalid group'
);
assertEq(wasm.extState(), { active: false }, 'extState without bridge');

wasm.setExcludeFilter('user');
wasm.setExcludeUserFilter('all');
wasm.onExcludeEnabledChange({ checked: true });
wasm.excludeSelectVisible(true);
wasm.onExcludeListScroll();
wasm.loadExcludePage();
wasm.onExcludeTabOpened();
wasm.geoOpenDownload();
wasm.geoCloseDownload();
wasm.geoRefresh();
wasm.geoDownload();
wasm.geoImport();
wasm.renderExtBanner();
wasm.renderAccessTab();
wasm.openAccessHelp();
wasm.openAppLog({});
wasm.onExtSessionChanged();
wasm.checkExternalRequest();
wasm.endExternalSession();
wasm.extReconcile();
wasm.extRefreshBase();
wasm.installRemoteShim();
assert(typeof globalThis.ksu === 'undefined', 'installRemoteShim must not install ksu without a server');
// Let the spawned microtasks run; none may throw.
await new Promise((r) => setTimeout(r, 10));

// ---- U9 main.js port: same global names as main.js + DOM-less no-ops
const mainFns = [
  'applyI18n', 'changeLanguage', 'showLoading', 'asyncShowLoading', 'hideLoading', 'showToast',
  'showConfirm', 'showChoice', 'execShell', 'execShellAsync', 'writeFileB64', 'switchTab',
  '_switchTabNow', 'markTabClean', 'isTabDirty', 'closeAllMenus', 'toggleDashMenu', 'closeDashMenu',
  'toggleTabMenu', 'closeTabMenu', 'toggleImportAddMenu', 'closeImportAddMenu', 'openExternalLink',
  'onAboutTabOpened', 'onDomainStrategyChange', 'syncDomainStrategyForm', '_currentDomainStrategy',
  'dropRoutingRule', 'dropCategory', '_hostOf', '_isReservedLocalName',
  'refreshLog', '_logRenderLines', 'startLogAutoRefresh', 'stopLogAutoRefresh',
  'toggleLogAutoRefresh', 'updateLogRefreshInterval', 'toggleLogTail', 'changeLogFontSize',
  'toggleLogWrap', 'setLogFilter', 'clearLogView', 'copyLogToClipboard', '_logClassifyLine',
  '_logSlideOffset', '_mergeHostsText', 'initHostsFileIfNeeded', 'persistHostsEntries',
  'reloadHostsFile', 'resetHostsList', 'onHostsTabOpened', 'onHostsSearchInput',
  'loadHostsDomainList', 'onHostsListScroll', 'updateHostsEmptyState', 'loadHostsPage',
  'renderHostsPage', 'buildHostRowEl', 'openAddHostModal', 'openEditHostModal', 'closeHostModal',
  'saveHostEntry', 'deleteHostEntry', 'importHostsFromFile', 'handleHostsFileImport',
  'importHostsFromClipboard', 'exportHostsFile', 'clearAllHosts',
  'escapeHtml', 'validateCustomConfig', '_fmtBytesGB', '_mkSubUsageRow',
  '_getSystemDnsServers', '_getOutboundResolverServers', '_collectOutboundDomains',
  '_collectDnsServerDomains', '_policyGroupMeta', '_shizukuErrorText', '_ruleMayNotWork',
];
for (const name of mainFns) assert(typeof wasm[name] === 'function', `main.js export ${name} present`);
assertEq(wasm._hostOf('https://Example.COM:8443/x'), 'Example.COM', '_hostOf');
assertEq(wasm._hostOf(0), '', '_hostOf falsy');
assertEq(wasm._isReservedLocalName('gateway.local.'), true, '_isReservedLocalName');
assertEq(wasm._logClassifyLine('2024 ERROR boom'), 'error', '_logClassifyLine');
assertEq(wasm._logSlideOffset(['a', 'b', 'c'], ['b', 'c', 'd']), 1, '_logSlideOffset');
assertEq(wasm._currentDomainStrategy(), 'AsIs', '_currentDomainStrategy no settings');
assertEq(wasm._mergeHostsText(''), 0, '_mergeHostsText empty');
assertEq(wasm.escapeHtml('<b>&"x"</b>'), '&lt;b&gt;&amp;&quot;x&quot;&lt;/b&gt;', 'escapeHtml');
assertEq(wasm._fmtBytesGB(1024 * 1024, { format: (x) => String(x) }), '1 MB', '_fmtBytesGB');
assertEq(
  wasm._collectOutboundDomains({ outbounds: [{ protocol: 'vless', settings: { vnext: [{ address: 'Example.COM' }] } }] }),
  ['example.com'],
  '_collectOutboundDomains'
);
assertEq(
  wasm._collectDnsServerDomains({ dns: { servers: ['tls://dns.adguard.com', '1.1.1.1'] } }),
  ['dns.adguard.com'],
  '_collectDnsServerDomains'
);
assertEq(wasm._getSystemDnsServers(), [], '_getSystemDnsServers without bridge');
assertEq(wasm._getOutboundResolverServers(), [], '_getOutboundResolverServers without bridge');
assertEq(wasm.validateCustomConfig(''), { ok: false, error: 'config is empty', warnings: [] }, 'validateCustomConfig empty');
assertEq(wasm._shizukuErrorText('sdk', 'extra'), 'Needs Android 11 or newer (extra)', '_shizukuErrorText');
assertEq(
  wasm._policyGroupMeta({ type: 'random', category: '', filter: '' }),
  '\u2696 Random (random) | All categories | 0 nodes',
  '_policyGroupMeta'
);
assertEq(wasm._mkSubUsageRow({ up: 1, down: 2, total: 100, expire: 0 }), null, '_mkSubUsageRow without DOM');
assertEq(wasm._ruleMayNotWork(null), false, '_ruleMayNotWork null');

wasm.applyI18n();
wasm.showToast('hello', 'info');
wasm.showLoading('loading_please_wait');
wasm.hideLoading();
wasm.setLogFilter('all');
wasm.toggleLogTail();
wasm.changeLogFontSize(1);
wasm.toggleLogWrap();
wasm.refreshLog();
wasm.clearLogView();
wasm.copyLogToClipboard();
wasm.startLogAutoRefresh();
wasm.stopLogAutoRefresh();
wasm.toggleLogAutoRefresh();
wasm.updateLogRefreshInterval();
wasm.closeAllMenus();
wasm.toggleDashMenu({ stopPropagation() {} });
wasm.closeDashMenu();
wasm.toggleTabMenu({ stopPropagation() {} });
wasm.closeTabMenu();
wasm.toggleImportAddMenu({ stopPropagation() {} });
wasm.closeImportAddMenu();
wasm.openExternalLink({ preventDefault() {} }, { getAttribute() { return 'https://example.com'; } });
wasm.onAboutTabOpened();
wasm.syncDomainStrategyForm();
wasm.onDomainStrategyChange({ value: 'IPOnDemand' });
wasm.markTabClean('tab-settings');
assertEq(wasm.isTabDirty('tab-settings'), false, 'isTabDirty without DOM');
wasm.dropRoutingRule(0, 1);
wasm.dropCategory([]);
wasm.resetHostsList();
wasm.onHostsTabOpened();
wasm.onHostsSearchInput();
wasm.onHostsListScroll();
wasm.updateHostsEmptyState();
wasm.loadHostsPage();
wasm.loadHostsDomainList();
wasm.openAddHostModal();
wasm.openEditHostModal('a.com', ['1.1.1.1']);
wasm.closeHostModal();
wasm.saveHostEntry();
wasm.importHostsFromFile();
wasm.handleHostsFileImport({});
wasm.exportHostsFile();
wasm.clearAllHosts();
wasm.importHostsFromClipboard();
wasm.deleteHostEntry('a.com');
wasm.buildHostRowEl('a.com', ['1.1.1.1']);
wasm.renderHostsPage([]);
wasm.initHostsFileIfNeeded('', () => {});
wasm.persistHostsEntries(() => {});
wasm.switchTab('tab-dashboard', {});
assertEq(await wasm.showConfirm('ok?'), true, 'showConfirm without DOM resolves true');
assertEq(await wasm.showChoice('pick', { okText: 'a', neutralText: 'b', cancelText: 'c' }), 'ok', 'showChoice without DOM resolves ok');
const asyncLoad = wasm.asyncShowLoading('x');
assert(asyncLoad && typeof asyncLoad.then === 'function', 'asyncShowLoading returns promise');
await asyncLoad;
const ea = await wasm.execShellAsync('echo hi');
assert(typeof ea === 'string', 'execShellAsync resolves string');
wasm.execShell('echo hi', () => {});
wasm.writeFileB64('/x', 'y', () => {});
wasm.changeLanguage('vi');
assertEq(wasm.getCurrentLang(), 'vi', 'changeLanguage vi');
wasm.changeLanguage('en');
assertEq(wasm.getCurrentLang(), 'en', 'changeLanguage en');

// ---- U9 batch 4: state/save/apply, dashboard, node modal exports ----
const u9Batch4Fns = [
  'loadState', 'saveProfiles', 'syncProviderNodesToNative', '_providerNodeList',
  'saveActiveConfig', 'resolveXrayConfigChecked', '_resolveXrayConfig', '_forceRestart',
  'applyActiveConfig', 'writeProConfigAndReload', 'bindProModeToFormView',
  'updateProModeVisibility', 'toggleImportCard', 'validateCustomConfigUi',
  'formatCustomConfig', 'loadCustomConfigTemplate', 'applyCustomConfig', 'toggleProMode',
  'selectNode', 'selectDirectNode', 'removeCategory', 'deleteNode', 'deduplicateCategory',
  '_refreshIfPolicyGroupsUsed', '_validCategoryName', 'openAddCategoryModal',
  'closeAddCategoryModal', 'saveNewCategory', '_migrateNodeIds', 'syncAutocheckList',
  'reloadCategory', 'fetchSubscription', 'processImport', 'importFromText',
  'importFromClipboard', 'importFromFile', 'handleFileImport', 'parseAndAppendNodes',
  'getActiveNodeLabel', '_setStatusBadge', 'updateStatusDisplay', '_markStatusPending',
  'toggleService', 'bindSettingsToFormView', 'saveAdvancedSettingsForm',
  'readExposeSocksForm', 'toggleSubSettingField', 'updateDnsGroupVisibility',
  'updateDnsSummary', 'syncDnsEngineOptions', 'syncQueryStrategyHint',
  'updateExposeSocksVisibility', '_bridgeHttp', 'httpRequest', 'httpDownload',
  'renderProfiles', '_mkDirectNodeItem', '_mkCategoryLoadingRow', '_mkButton', '_mkDragHandle',
  'toggleCategoryExpand', 'toggleCategoryMenu', 'toggleNodeMenu', 'copyNodePayloadUrl',
  'copyNodeFullConfig', '_flagCode', '_flagSrc', '_mkFlagImg', '_refreshFlagImg',
  'openEditNodeModal', '_populateEditCategory', 'openNewNodeModal', '_populateEditModal',
  'updateEditFormVisibility', 'closeEditNodeModal', '_collectEditFormData',
  '_updateHy2ObfsVisibility', 'saveEditedNode', 'openEditSubModal', 'closeEditSubModal',
  'saveEditedSubscription', '_getAllNodeOptions', '_findNodeByKey', '_findKeyByRawUri',
  '_renderChainHops', 'addChainHop', 'removeChainHop', 'openProxyChainModal',
  'closeProxyChainModal', 'saveProxyChain', 'openProxyChainEditModal', '_setAlpnSelect',
  '_parseXrayWgGenkey', '_warpReservedFromClientId',
];
for (const name of u9Batch4Fns) assert(typeof wasm[name] === 'function', `batch4 export ${name} present`);

assertEq(wasm._flagSrc('VN'), 'flag/flags_w40/vn.png', '_flagSrc');
assertEq(wasm._flagCode(' vn '), 'vn', '_flagCode');
assertEq(wasm._flagSrc(''), 'flag/flags_w40/unknown.png', '_flagSrc unknown');
assertEq(wasm._validCategoryName('Ok'), true, '_validCategoryName ok');
assertEq(wasm._validCategoryName('a:b'), false, '_validCategoryName colon');
assertEq(wasm._validCategoryName(''), false, '_validCategoryName empty');
assertEq(
  wasm._providerNodeList({ nodes: [{ id: 'n1', name: 'HK', protocol: 'vless', address: 'a.com', port: 443 }, { id: 'g', rawUri: 'pgroup://g', pg: { type: 'random' } }] }),
  [{ n: 'HK', i: 'n1', p: 'vless', a: 'a.com:443' }],
  '_providerNodeList'
);
assertEq(wasm._getAllNodeOptions(), [], '_getAllNodeOptions empty');
assertEq(wasm._findNodeByKey(''), null, '_findNodeByKey empty');
assertEq(wasm._findKeyByRawUri(''), '', '_findKeyByRawUri empty');
assertEq(
  wasm._parseXrayWgGenkey('x\nPrivateKey: abc\nPassword (PublicKey): def\n'),
  { privateKey: 'abc', publicKey: 'def' },
  '_parseXrayWgGenkey'
);
assertEq(wasm._warpReservedFromClientId('AQID'), '1,2,3', '_warpReservedFromClientId');
assertEq(wasm._warpReservedFromClientId('!!!'), '', '_warpReservedFromClientId invalid');

const checkedBad = wasm.resolveXrayConfigChecked('not-a-uri');
assertEq(checkedBad.ok, false, 'resolveXrayConfigChecked invalid ok');
assert(typeof checkedBad.error === 'string' && checkedBad.error.length > 0, 'resolveXrayConfigChecked invalid error');
const checkedDirect = wasm.resolveXrayConfigChecked('freedom://direct');
assertEq(checkedDirect.ok, true, 'resolveXrayConfigChecked direct ok');
assert(JSON.parse(checkedDirect.config).outbounds.length > 0, 'resolveXrayConfigChecked direct config');
const cfgDirect = JSON.parse(wasm._resolveXrayConfig('freedom://direct'));
assert(cfgDirect.outbounds.length > 0, '_resolveXrayConfig direct outbounds');
let pgThrew = false;
try { wasm._resolveXrayConfig('pgroup://missing'); } catch (e) { pgThrew = true; assert(String(e).length > 0, '_resolveXrayConfig pgroup error message'); }
assert(pgThrew, '_resolveXrayConfig pgroup empty throws');

const failHttp = await wasm.httpRequest({});
assertEq(
  failHttp,
  { ok: false, status: 0, body: '', path: '', finalUrl: '', ttfbMs: null, totalMs: null, size: 0, error: 'HTTP bridge not available' },
  'httpRequest without bridge'
);
assertEq(await wasm.httpDownload({}), failHttp, 'httpDownload without bridge');
assertEq(await wasm._bridgeHttp('httpRequest', null), failHttp, '_bridgeHttp without bridge');

assertEq(wasm.getActiveNodeLabel(), 'Direct Routing', 'getActiveNodeLabel default');
assertEq(wasm._collectEditFormData().name, 'Unnamed Node', '_collectEditFormData DOM-less name');
assertEq(wasm._collectEditFormData().port, '443', '_collectEditFormData DOM-less port');
assertEq(wasm.saveAdvancedSettingsForm(false), true, 'saveAdvancedSettingsForm DOM-less');
assertEq(wasm.saveAdvancedSettingsForm(true), true, 'saveAdvancedSettingsForm lang-only DOM-less');
assertEq(wasm.readExposeSocksForm(), true, 'readExposeSocksForm DOM-less');
assert(wasm.importFromText('') === 0, 'importFromText empty');
assert(wasm.importFromText('plain text') === 0, 'importFromText no configs');
const importUri = 'vless://11111111-2222-3333-4444-555555555555@a.example.com:443?type=tcp#A';
assert(wasm.importFromText(importUri) === 1, 'importFromText uri count');
const optsAfter = wasm._getAllNodeOptions();
assertEq(optsAfter.length, 1, '_getAllNodeOptions after import');
assertEq(optsAfter[0].label, '[Manual] A — VLESS', '_getAllNodeOptions label');
const keyAfter = wasm._findKeyByRawUri(importUri);
assert(keyAfter.startsWith('Manual:'), '_findKeyByRawUri key');
assertEq(wasm._findNodeByKey(keyAfter).name, 'A', '_findNodeByKey node');
assertEq(await wasm.selectNode('Manual', keyAfter.slice('Manual:'.length)), true, 'selectNode');
assertEq(wasm.getActiveNodeLabel(), 'A', 'getActiveNodeLabel after selectNode');
await new Promise((r) => setTimeout(r, 20));
await wasm.selectDirectNode();
assertEq(wasm.getActiveNodeLabel(), 'Direct Routing', 'getActiveNodeLabel after selectDirectNode');
assertEq(wasm.parseAndAppendNodes('Manual', [importUri], null, true, true), true, 'parseAndAppendNodes silent reload');

// DOM-less no-op calls of every other exported flow
wasm.renderProfiles();
wasm._mkDirectNodeItem();
wasm._mkCategoryLoadingRow();
wasm._mkDragHandle();
wasm._mkFlagImg({ id: 'n1', loc: 'vn' });
wasm.toggleCategoryExpand({ stopPropagation() {} }, 'Manual');
wasm.toggleCategoryMenu({ stopPropagation() {} }, {});
wasm.toggleNodeMenu({ stopPropagation() {} }, {});
wasm.copyNodePayloadUrl({ stopPropagation() {} }, 'Manual', 'missing');
wasm.copyNodeFullConfig({ stopPropagation() {} }, 'Manual', 'missing');
wasm._refreshFlagImg('Manual', { id: 'n1', loc: 'vn' });
wasm.saveProfiles();
wasm.syncProviderNodesToNative();
wasm.saveActiveConfig();
wasm._migrateNodeIds();
wasm.syncAutocheckList();
wasm.reloadCategory('Missing');
wasm.processImport();
wasm.importFromFile();
wasm.handleFileImport({});
wasm.importFromClipboard();
wasm.openAddCategoryModal();
wasm.closeAddCategoryModal();
wasm.saveNewCategory();
wasm.deleteNode({ stopPropagation() {} }, 'Manual', 'missing');
wasm.removeCategory('Missing');
wasm.deduplicateCategory('Missing');
wasm.openEditNodeModal({ stopPropagation() {} }, 'Manual', 'missing');
wasm._populateEditCategory('Manual');
wasm.openNewNodeModal('vless');
wasm._populateEditModal({ protocol: 'vless', rawUri: importUri }, false);
wasm.updateEditFormVisibility();
wasm._updateHy2ObfsVisibility();
wasm.closeEditNodeModal();
wasm.saveEditedNode();
wasm.openEditSubModal('Missing');
wasm.closeEditSubModal();
wasm.saveEditedSubscription();
wasm._renderChainHops();
wasm.openProxyChainModal();
wasm.addChainHop();
wasm.removeChainHop(0);
wasm.saveProxyChain();
wasm.closeProxyChainModal();
wasm.openProxyChainEditModal({ stopPropagation() {} }, 'Manual', 'missing');
wasm._setAlpnSelect('missing', 'h2');
wasm.bindProModeToFormView();
wasm.updateProModeVisibility();
wasm.toggleImportCard();
wasm.toggleImportCard();
wasm.validateCustomConfigUi();
wasm.formatCustomConfig();
wasm.applyCustomConfig();
wasm.toggleProMode({ checked: true });
wasm.toggleProMode({ checked: false });
wasm.toggleSubSettingField('a', 'b');
wasm.updateDnsGroupVisibility();
wasm.updateDnsSummary();
wasm.syncDnsEngineOptions();
wasm.syncQueryStrategyHint();
wasm.updateExposeSocksVisibility();
wasm.bindSettingsToFormView();
wasm._setStatusBadge('X', 'N', false);
wasm.updateStatusDisplay();
wasm._markStatusPending();
assertEq(await wasm.toggleService('bogus'), undefined, 'toggleService unknown action');
wasm.applyActiveConfig();
wasm.applyActiveConfig({ force: true, onlyIfRunning: true });
wasm.writeProConfigAndReload('', {});
wasm._forceRestart({ onlyIfRunning: true }, () => {});
await wasm.loadCustomConfigTemplate();
await wasm.fetchSubscription('Manual', 'https://none.invalid/sub');
assertEq(await wasm.removeCategory('Missing'), undefined, 'removeCategory no-op');
await new Promise((r) => setTimeout(r, 20));

// loadState with a fake execShell/writeFileB64 bridge
const loadedProfiles = { Manual: { url: null, nodes: [{ id: 'n1', name: 'Loaded Node', protocol: 'vless', address: 'a.com', port: 443, uuid: 'u', security: 'tls', rawUri: importUri }] } };
const b64Profiles = Buffer.from(JSON.stringify(loadedProfiles), 'utf8').toString('base64');
const b64Settings = Buffer.from(JSON.stringify({ lang: 'vi', localDns: true }), 'utf8').toString('base64');
globalThis.execShell = (cmd, cb) => {
  if (cmd.includes('profiles.base64')) cb(b64Profiles, '', 0);
  else if (cmd.includes('active_config.txt')) cb('Manual:n1', '', 0);
  else if (cmd.includes('settings.base64')) cb(b64Settings, '', 0);
  else if (cmd.includes('config.v3.json')) cb('V4\n{"inbounds":[],"outbounds":[]}', '', 0);
  else cb('', '', 0);
};
globalThis.writeFileB64 = (_p, _c, cb) => { if (cb) cb('', '', 0); };
await new Promise((resolve) => wasm.loadState(() => resolve()));
assertEq(wasm.getCurrentLang(), 'vi', 'loadState applies settings lang');
assertEq(wasm.getActiveNodeLabel(), 'Loaded Node', 'loadState loads profiles + active config');
assertEq(wasm._getAllNodeOptions().length, 1, 'loadState node list');
wasm.changeLanguage('en');
assertEq(wasm.getCurrentLang(), 'en', 'changeLanguage back to en');

// helper.js exports still present alongside the new ones.
assertEq(wasm.isPlainVlessUri('vless://u@h:80'), true, 'helper.js isPlainVlessUri');
assertEq(wasm.setSocksTestEndpoint('127.0.0.1:1080'), true, 'helper.js setSocksTestEndpoint');
assertEq(wasm.setSocksTestEndpoint('bad'), false, 'helper.js setSocksTestEndpoint invalid');
// helper.js object/array results must be plain JS objects/arrays, not JS Maps.
const dataLine = wasm.parseStandardHostsDataLine('1.2.3.4 a.com b.com');
assertEq(Array.isArray(dataLine.hostnames), true, 'parseStandardHostsDataLine returns plain object');
assertEq(dataLine.hostnames, ['a.com', 'b.com'], 'parseStandardHostsDataLine values');
const custom = wasm.parseCustomHosts('1.2.3.4 a.com\n!blocked.com');
assertEq(custom.hosts, { 'a.com': ['1.2.3.4'], 'blocked.com': null }, 'parseCustomHosts returns plain hosts object');
const merged = wasm.mergeDnsHosts({ a: '1.2.3.4' }, { b: '5.6.7.8' });
assertEq(merged, { a: ['1.2.3.4'], b: ['5.6.7.8'] }, 'mergeDnsHosts returns plain object');
const parsedVless = wasm.convert_uri_to_xray_json('vless://11111111-2222-3333-4444-555555555555@example.com:80?type=tcp#x', { mtu: 1400, loglevel: 'debug' }, false);
assert(JSON.parse(parsedVless).log.loglevel === 'debug', 'convert_uri_to_xray_json reads plain settings object');

console.log('webui-wasm-smoke: OK');

