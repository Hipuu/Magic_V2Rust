// Behavioral oracle for the pure-logic parts of the WebUI's main.js ported
// into mv2r-core. main.js itself is DOM-bound at top level, so individual
// top-level functions (and the constants they close over) are extracted
// verbatim from app/src/main/assets/webroot/main.js and evaluated in a vm
// context that already holds helper.js + vars.js. Fixtures are written to
// rust/crates/mv2r-core/tests/fixtures/main_logic.json.
//
// Run: node rust/tools/main-logic-oracle.mjs
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '..', '..');
const ref = path.join(repo, 'rust', 'references', 'webroot');
const webroot = path.join(repo, 'app', 'src', 'main', 'assets', 'webroot');
const outDir = path.join(repo, 'rust', 'crates', 'mv2r-core', 'tests', 'fixtures');
fs.mkdirSync(outDir, { recursive: true });

const mainSrc = fs.readFileSync(path.join(webroot, 'main.js'), 'utf8');

// Browser-faithful atob/btoa (the Android WebView runs the browser path).
function browserAtob(input) {
  let s = String(input).replace(/[\t\n\f\r ]/g, '');
  if (s.length % 4 === 0) s = s.replace(/==?$/, '');
  if (s.length % 4 === 1 || /[^A-Za-z0-9+/]/.test(s)) {
    throw new Error('InvalidCharacterError: The string to be decoded is not correctly encoded.');
  }
  let bin = '';
  for (let i = 0; i < s.length; i += 4) {
    const chunk = s.slice(i, i + 4);
    const n = chunk.length;
    const vals = [...chunk].map(c => 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'.indexOf(c));
    const b0 = (vals[0] << 2) | (vals[1] >> 4);
    bin += String.fromCharCode(b0);
    if (n >= 3) bin += String.fromCharCode(((vals[1] & 15) << 4) | (vals[2] >> 2));
    if (n >= 4) bin += String.fromCharCode(((vals[2] & 3) << 6) | vals[3]);
  }
  return bin;
}
function browserBtoa(input) {
  const s = String(input);
  for (const ch of s) {
    if (ch.codePointAt(0) > 0xff) {
      throw new Error('InvalidCharacterError: The string to be encoded contains characters outside of the Latin1 range.');
    }
  }
  return Buffer.from(s, 'latin1').toString('base64');
}

// Extracts a top-level function (or `const name = (...) => { ... };`) from
// main.js without executing the DOM-bound rest of the file.
function extractFunction(source, name) {
  let start = source.indexOf(`function ${name}(`);
  let open;
  if (start >= 0) {
    open = source.indexOf('{', start);
  } else {
    start = source.indexOf(`const ${name} = (`);
    if (start < 0) throw new Error(`function ${name} not found in main.js`);
    open = source.indexOf('=> {', start);
    open = source.indexOf('{', open);
  }
  let depth = 0, inStr = null, inRe = false, inReClass = false, inLineComment = false, inBlockComment = false;
  let prevSig = '';
  for (let i = open; i < source.length; i++) {
    const c = source[i], n = source[i + 1];
    if (inLineComment) { if (c === '\n') inLineComment = false; continue; }
    if (inBlockComment) { if (c === '*' && n === '/') { inBlockComment = false; i++; } continue; }
    if (inStr) {
      if (c === '\\') { i++; continue; }
      if (c === inStr) inStr = null;
      continue;
    }
    if (inRe) {
      if (c === '\\') { i++; continue; }
      if (c === '[') inReClass = true;
      else if (c === ']') inReClass = false;
      else if (c === '/' && !inReClass) { inRe = false; prevSig = '/'; }
      continue;
    }
    if (c === '/' && n === '/') { inLineComment = true; i++; continue; }
    if (c === '/' && n === '*') { inBlockComment = true; i++; continue; }
    if (c === '"' || c === "'" || c === '`') { inStr = c; prevSig = c; continue; }
    if (c === '/' && n !== '=' && '(,=:[!&|?{};'.includes(prevSig)) { inRe = true; inReClass = false; continue; }
    if (c === '{') depth++;
    else if (c === '}') { depth--; if (depth === 0) {
      const body = source.slice(start, i + 1);
      return body.startsWith('const ') ? body + ';' : body;
    } }
    if (!/\s/.test(c)) prevSig = c;
  }
  throw new Error(`unbalanced braces extracting ${name}`);
}

function extractConst(source, name) {
  const m = source.match(new RegExp(`^const ${name} = .*;$`, 'm'));
  if (!m) throw new Error(`const ${name} not found in main.js`);
  return m[0];
}

const MAIN_FUNCTIONS = [
  'parseProxyUri', 'extractUrisFromText', 'parseSubUserinfo', 'buildNodeKey', '_cyrb53', '_hashNodeId', '_isGroupNode',
  'shQuote', 'loadState', '_stripMark255', '_dropMark255Text', '_stripSockoptMarks',
  'migrateDnsSettings', 'migrateLanBypassSetting', 'parseDnsEntries',
  '_nodeRemark', '_findNodeByRemark', '_collectRouteNodeUris', 'dnsSettingsFor', 'dnsSetting', '_resolveXrayConfig',
  '_toGroup', '_allPolicyGroups', '_findPolicyGroup', '_policyGroupNodes', '_enabledGroupRuleIds',
  '_collectPolicyGroupsResolved', '_activeIsGroup', '_migrateLegacyPolicyGroups',
  '_normalizeFinalMask', 'getFullNodeDetails', 'serializeNodeDetailsToUri', '_parseXrayWgGenkey',
  '_warpReservedFromClientId', 'parseLocalAddrs', 'parseAddrInfo', 'sanitizeExposeSocksPort',
  'sanitizeUpstreamIface', 'sanitizeBypassIfaceList', 'sanitizeIpHunterPrefixes', '_validCategoryName',
  '_normalizeProviderUrl', '_iconMime', '_normalizeProcessInput', 'fmtTrafficBytes', 'fmtTrafficRate', '_tmonParse',
  '_shizukuFmtBytes', '_normGeoIpSb', '_normGeoIpWho', '_geoComplete', '_parseTraceLoc', '_flagCode', '_flagSrc',
  '_rtSplitCsv', '_rtToCsv', '_ruleHasProcess', '_summarizeRoutingRule', '_uniqueNodeId', '_migrateNodeIds',
  'parseAndAppendNodes', 'syncAutocheckList', 'importPendingSublist', '_nodeProbeTarget',
];
const MAIN_CONSTS = [
  'ROUTING_BUILTIN_TAGS_UI', 'HASH_ID_RE', 'AUTOCHECK_FILE', 'PENDING_FILE', 'LOCAL_ADDR_SKIP_IFACE_RE',
  'RULE_PROCESS_UNKNOWN', 'RULE_PROCESS_TOKEN_RE', 'OBS_SUBJECT', '_UDP_PROTOCOLS', '_UDP_NETWORKS',
  '_TMON_MAC_RE', '_GEO_IP_RE', 'FLAG_DIR', 'FLAG_UNKNOWN',
];

function makeBaseContext() {
  const ctx = {
    console: { log() {}, warn() {}, error() {} },
    JSON, Math, Date, RegExp, Object, Array, String, Number, Boolean, Error, TypeError, RangeError,
    parseInt, parseFloat, isNaN, isFinite, encodeURIComponent, decodeURIComponent, escape, unescape,
    atob: browserAtob,
    btoa: browserBtoa,
    TextEncoder, TextDecoder, URL, URLSearchParams, setTimeout, clearTimeout, Intl,
  };
  ctx.window = ctx; ctx.globalThis = ctx; ctx.self = ctx;
  ctx.localStorage = { _d: {}, getItem(k) { return Object.prototype.hasOwnProperty.call(this._d, k) ? this._d[k] : null; }, setItem(k, v) { this._d[k] = String(v); }, removeItem(k) { delete this._d[k]; } };
  ctx.document = { addEventListener() {}, getElementById() { return null; }, querySelector() { return null; }, querySelectorAll() { return []; }, createElement() { return {}; }, body: {} };
  ctx.navigator = { userAgent: 'node-oracle' };
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(ref, 'helper.js'), 'utf8'), ctx, { filename: 'helper.js' });
  vm.runInContext(fs.readFileSync(path.join(ref, 'vars.js'), 'utf8'), ctx, { filename: 'vars.js' });
  const extra = (MAIN_FUNCTIONS.map(n => extractFunction(mainSrc, n)).join('\n') + '\n'
    + MAIN_CONSTS.map(n => extractConst(mainSrc, n)).join('\n'));
  vm.runInContext(extra, ctx, { filename: 'main.js#extracted-functions' });
  ctx.t = (key) => key;
  ctx.showToast = () => {};
  ctx.saveProfiles = () => {};
  ctx.renderProfiles = () => {};
  ctx._refreshIfPolicyGroupsUsed = () => {};
  ctx.autoFetchFlags = () => {};
  ctx.saveActiveConfig = () => {};
  ctx.persistRoutingRules = () => {};
  ctx.syncProviderNodesToNative = () => {};
  ctx.bindSettingsToFormView = () => {};
  return ctx;
}

const ctx = makeBaseContext();
const evalIn = (code) => vm.runInContext(code, ctx);
const DEFAULT_SETTINGS = JSON.parse(evalIn('JSON.stringify(advSettings)'));
const DEFAULT_SETTINGS_TEXT = evalIn('JSON.stringify(advSettings)');

function setVars(vars) {
  for (const [k, v] of Object.entries(vars)) {
    if (v === undefined) continue;
    ctx.__tmp = JSON.stringify(v);
    evalIn(`${k} = JSON.parse(__tmp);`);
  }
  delete ctx.__tmp;
}
function cloneJson(v) { return v === undefined ? undefined : JSON.parse(JSON.stringify(v)); }
function jsonStr(v) { return JSON.stringify(v); }
function b64(s) { return Buffer.from(s, 'utf8').toString('base64'); }

const fixtures = {};
const add = (group, obj) => { (fixtures[group] ||= []).push(obj); };

// ---------------------------------------------------------------------------
// 1. Settings migrations & load helpers
// ---------------------------------------------------------------------------
{
  const cases = [
    ['empty', {}],
    ['legacy-domestic', { domesticDns: '1.1.1.1' }],
    ['wrong-types', { directDns: 123, domesticDns: '8.8.8.8', directDnsDomains: null, foreignDns: ['x'], dnsOutboundDomain: '   ' }],
    ['empty-strings-kept', { directDns: '', foreignDns: '', directDnsDomains: '', dnsOutboundDomain: 'localdns, 1.1.1.1' }],
    ['domestic-null', { domesticDns: null, foreignDns: 'x' }],
    ['existing-layout-order', { localDns: true, directDns: '9.9.9.9', domesticDns: 'old', dnsOutboundDomain: ' localdns ' }],
    ['whitespace-outbound', { dnsOutboundDomain: '  \t ', directDnsDomains: 'geosite:cn' }],
  ];
  for (const [id, input] of cases) {
    setVars({ advSettings: cloneJson(input) });
    ctx.migrateDnsSettings();
    add('migrateDnsSettings', { id, input, expectedText: evalIn('JSON.stringify(advSettings)') });
  }
  for (const [id, input] of [
    ['empty', {}],
    ['include-lan-true', { includeLan: true }],
    ['include-lan-false', { includeLan: false }],
    ['include-lan-string', { includeLan: 'true' }],
    ['kept-order', { lanProxyCidrs: '10.0.0.0/8', includeLan: true, extra: 1 }],
    ['null-cidrs', { lanProxyCidrs: null, includeLan: true }],
    ['only-include', { includeLan: true }],
  ]) {
    setVars({ advSettings: cloneJson(input) });
    ctx.migrateLanBypassSetting();
    add('migrateLanBypassSetting', { id, input, expectedText: evalIn('JSON.stringify(advSettings)') });
  }
  for (const [i, input] of [
    'a, b  c\nd', '  a , , b ,a ', '', null, 0, false, 123, ['a', 'b'], { x: 1 },
    'quic+local://223.5.5.5, https://8.8.8.8/dns-query', 'a\u00a0b\u2003c', 'a\u0085b',
    'geosite:cn,,geosite:private', 'x,\ty\nz', true,
  ].entries()) {
    add('parseDnsEntries', { id: `case-${i}`, input, expected: cloneJson(ctx.parseDnsEntries(input)) });
  }

  // loadState: run the real function with stubbed shell/file bridge.
  function runLoadState(feed) {
    const writes = [];
    let rm = [];
    ctx.execShell = (command, cb) => {
      let out = '';
      if (command.includes('echo V4')) out = feed.configOut ?? '';
      else if (command.includes('profiles.base64')) out = feed.profilesOut ?? '';
      else if (command.includes('active_config.txt')) out = feed.activeOut ?? '';
      else if (command.includes('settings.base64')) out = feed.settingsOut ?? '';
      else if (command.includes("/hosts'")) out = feed.hostsOut ?? '';
      cb(String(out).trim(), '', 0);
    };
    ctx.writeFileB64 = (p, content, cb) => { writes.push([p, content]); if (cb) cb('', '', 0); };
    ctx.initHostsFileIfNeeded = (raw, cb) => cb(raw || '');
    let done = false;
    setVars({
      profiles: {}, advSettings: cloneJson(DEFAULT_SETTINGS), activeConfig: null,
      customConfigText: '', hostsFileText: '',
    });
    ctx.loadState(() => { done = true; });
    const snap = JSON.parse(evalIn('JSON.stringify({ profiles, activeConfig, advSettings, customConfigText, hostsFileText })'));
    const cfgWrite = writes.find(w => w[0].endsWith('/config.v3.json'));
    return { done, ...snap, writtenConfig: cfgWrite ? cfgWrite[1] : null };
  }
  const validProfiles = { Manual: [{ id: 'a', rawUri: 'vless://x', protocol: 'vless' }], Sub: { url: 'https://s.example/sub', nodes: [], autoupdate: true }, Legacy: [{ id: 'b' }] };
  const validSettings = { mtu: 1400, localDns: true, directDns: '9.9.9.9' };
  const legacyCfg = JSON.stringify({
    outbounds: [
      { tag: 'proxy', protocol: 'vless', streamSettings: { sockopt: { mark: 255, domainStrategy: 'UseIP' } } },
      { tag: 'direct', protocol: 'freedom', streamSettings: { sockopt: { mark: 255 } } },
    ],
    inbounds: [{ tag: 'tun-in', protocol: 'tun', settings: { name: 'xraytun0' } }],
  }, null, 2);
  const legacyNoTrailingNewline = '{ "outbounds": [ { "tag": "proxy", "streamSettings": { "sockopt": { "mark": 255 } } } ] }\n'; // formatting kept by execShell trim? no, trimmed
  const loadFeeds = [
    ['full-v4', {
      profilesOut: b64(jsonStr(validProfiles)) + '\n', activeOut: ' Sub:id123 \n',
      settingsOut: b64(jsonStr(validSettings)) + '\n', configOut: 'V4\n{"log":{"loglevel":"info"}}\n', hostsOut: '1.2.3.4 a.example\n# c\n',
    }],
    ['legacy-v2-mark255', {
      profilesOut: 'not base64 !!!', activeOut: '', settingsOut: '%%%', configOut: `V2\n${legacyCfg}\n`, hostsOut: '',
    }],
    ['legacy-v2-no-marks-keeps-text', {
      profilesOut: '', activeOut: '   ', settingsOut: '',
      configOut: 'V2\n{ "log": {"loglevel": "warning"} }\n', hostsOut: 'hosts line',
    }],
    ['legacy-no-newline', { profilesOut: b64('{"A":[]}'), activeOut: 'A:1', settingsOut: b64('{"mtu":1300}'), configOut: 'V2', hostsOut: '' }],
    ['bad-profiles-json', { profilesOut: b64('{bad json'), activeOut: 'Cat:x', settingsOut: b64('[1,2,3]'), configOut: 'V4\n', hostsOut: '' }],
    ['profiles-array-and-null', { profilesOut: b64('[1,2]'), activeOut: '', settingsOut: b64('null'), configOut: '', hostsOut: '' }],
    ['whitespace-everything', { profilesOut: '  ', activeOut: '  ', settingsOut: '  ', configOut: '  \n  ', hostsOut: '  ' }],
    ['v2-mark-only-no-text', { profilesOut: b64(jsonStr({ X: { url: null, nodes: [] } })), activeOut: 'X:g', settingsOut: b64('{"localDns":false}'), configOut: 'V2\n\n', hostsOut: '' }],
    ['settings-corrupt-keeps-defaults', { profilesOut: b64(jsonStr({ Manual: [] })), activeOut: '', settingsOut: b64('{oops'), configOut: 'V4\n{}', hostsOut: '' }],
    ['v2-nested-marks-and-types', { profilesOut: b64('{}'), activeOut: '', settingsOut: b64('{}'),
      configOut: 'V2\n' + jsonStr({ a: [1, { sockopt: { mark: 255, other: true }, x: 'y' }, { sockopt: { mark: 1 } }, { sockopt: { mark: '255' } }], n: 1.5, m: 1.0, b: 2, '2': 3 }) + '\n', hostsOut: '' }],
    ['profiles-proto-category', { profilesOut: b64('{"__proto__":[{"id":"p"}],"Manual":[{"id":"m"}],"2":[{"id":"n"}]}'), activeOut: '', settingsOut: '', configOut: 'V4\n', hostsOut: '' }],
  ];
  for (const [id, feed] of loadFeeds) {
    add('loadState', { id, input: feed, expected: runLoadState(feed) });
  }
  // restore no-op stubs
  ctx.execShell = () => {};
  ctx.writeFileB64 = () => {};

  for (const [i, input] of [
    { outbounds: [{ streamSettings: { sockopt: { mark: 255, domainStrategy: 'UseIP' } } }, { streamSettings: { sockopt: { mark: 1 } } }] },
    [{ sockopt: { mark: 255 } }, { a: [{ sockopt: { mark: 255 } }, { sockopt: { mark: 255 } }] }],
    { a: { sockopt: null }, b: { sockopt: [] }, c: { sockopt: { mark: 255.0 } }, d: { sockopt: { mark: '255' } } },
    null, 5, 'x', [], {},
  ].entries()) {
    setVars({});
    ctx.__tmp = jsonStr(input);
    const res = evalIn('(() => { const o = JSON.parse(__tmp); const n = _stripMark255(o); return JSON.stringify({ n, o }); })()');
    add('_stripMark255', { id: `case-${i}`, input, expected: JSON.parse(res) });
  }
  for (const [i, input] of [
    legacyCfg,
    '{ "log": {"loglevel": "warning"} }',
    '{bad json',
    '{"a":[{"sockopt":{"mark":255}}],"b":2,"2":3,"c":1.0,"d":1.5}',
    '"mark 255"', '123', 'null', '[]',
  ].entries()) {
    add('_dropMark255Text', { id: `case-${i}`, input, expected: ctx._dropMark255Text(input) });
  }
  delete ctx.__tmp;
  for (const [i, input] of [
    { outbounds: [{ streamSettings: { sockopt: { mark: 255, x: 1 } } }, { streamSettings: { sockopt: { mark: 1 } } }] },
    [{ sockopt: { mark: 5 } }, { a: { sockopt: null } }],
    null, 'str', {},
  ].entries()) {
    const out = JSON.parse(evalIn(`(() => { const o = ${jsonStr(input)}; _stripSockoptMarks(o); return JSON.stringify(o); })()`));
    add('_stripSockoptMarks', { id: `case-${i}`, input, expected: out });
  }
}

// ---------------------------------------------------------------------------
// 2. Routing / policy groups / active config assembly
// ---------------------------------------------------------------------------
const UUID = '11111111-2222-3333-4444-555555555555';
const V1 = `vless://${UUID}@a.example.com:443?security=tls&sni=a.example.com#A`;
const V2 = `trojan://pw@b.example.com:443?security=tls#B`;
const V3 = `ss://${b64('aes-256-gcm:pw')}@c.example.com:8388#C`;
const V4 = `vless://${UUID}@d.example.com:8443?security=reality&pbk=PBK&sid=ab&type=grpc&serviceName=svc#D`;
const CH1 = `vless://${UUID}@h1.example.com:443?security=tls#H1`;
const CH2 = `trojan://pw@h2.example.com:443?security=tls#H2`;
const CHAIN = 'chain://localhost/?hopList=' + encodeURIComponent(JSON.stringify([CH1, CH2]));

const node = (id, name, rawUri, extra = {}) => ({ id, name, protocol: 'vless', address: 'x.example.com', port: '443', uuid: 'u', security: 'tls', rawUri, ...extra });
const groupNode = (id, name, type, source, filter) => ({
  id, name, protocol: 'policygroup', address: '', port: '', rawUri: 'pgroup://' + id,
  pg: { type, source, filter },
});

{
  // _collectRouteNodeUris
  const profiles = {
    Manual: { url: null, nodes: [
      node('n1', 'Alpha', V1),
      node('n2', 'Beta', V2, { name: '' , address: 'beta.example.com' }),
      node('g1', 'Group', 'pgroup://g1', { pg: { type: 'random', source: '', filter: '' } }),
      node('n3', 'Alpha', V3), // duplicate remark: first wins
      node('n4', 'NoUri', '', { rawUri: '' }),
      node('n5', 'toString', V4),
      node('n6', 'constructor', V4),
      node('n7', 'num', V3, { name: 123 }),
    ] },
    Sub: { url: 'https://s.example.com', nodes: [
      node('s1', 'Gamma', V4),
      node('s2', '', V1, { name: null, address: 'AddrRemark' }),
      node('s3', '123', V1),
    ] },
  };
  const rules = [
    { enabled: true, outboundTag: 'Alpha' },
    { enabled: false, outboundTag: 'Gamma' },
    { enabled: true, outboundTag: 'proxy' },
    { enabled: true, outboundTag: 'direct' },
    { enabled: true, outboundTag: 'block' },
    { enabled: true, outboundTag: 'group:g1' },
    { enabled: true, outboundTag: 'Alpha' },
    { outboundTag: 'beta.example.com' },
    { enabled: 0, outboundTag: 'Gamma' },
    { enabled: null, outboundTag: 'AddrRemark' },
    { enabled: true, outboundTag: '' },
    { enabled: true, outboundTag: 'Missing' },
    { enabled: true, outboundTag: 'toString' },
    { enabled: true, outboundTag: 'constructor' },
    { enabled: true, outboundTag: '__proto__' },
    { enabled: true, outboundTag: 'hasOwnProperty' },
    { enabled: true, outboundTag: 'NoUri' },
    { enabled: true, outboundTag: '123' },
    { enabled: true, outboundTag: 'num' },
    { enabled: 'false', outboundTag: 'Gamma' },
    null,
    { enabled: true },
  ];
  for (const [id, rl, cats] of [
    ['mixed', rules, profiles],
    ['no-rules', undefined, profiles],
    ['empty-rules', [], profiles],
    ['no-profiles', rules, {}],
    ['proto-order', [{ enabled: true, outboundTag: '10' }, { enabled: true, outboundTag: '2' }, { enabled: true, outboundTag: 'Alpha' }, { enabled: true, outboundTag: 'Beta' }], { C: { nodes: [node('a', 'Alpha', V1), node('b', 'Beta', V2), node('c', '10', V3), node('d', '2', V4)] } }],
  ]) {
    setVars({ profiles: cloneJson(cats), advSettings: { routingRules: cloneJson(rl) } });
    add('_collectRouteNodeUris', { id, profiles: cats, rules: rl, expectedText: evalIn('JSON.stringify(_collectRouteNodeUris())') });
  }

  // _nodeRemark / _findNodeByRemark
  const remarkNodes = [
    {}, { name: 'N' }, { address: 'A' }, { name: '', address: 'A' }, { name: null, address: 'A' },
    { name: 123, address: 'A' }, { name: ['x'], address: 'A' }, { name: '0', address: 'A' }, null, 'str',
  ];
  for (const [i, n] of remarkNodes.entries()) {
    setVars({});
    ctx.__tmp = jsonStr(n);
    const r = evalIn('(() => { const n = JSON.parse(__tmp); const v = _nodeRemark(n); return JSON.stringify(v === undefined ? null : v); })()');
    delete ctx.__tmp;
    add('_nodeRemark', { id: `case-${i}`, input: n, expected: JSON.parse(r) });
  }
  for (const [id, remark] of [['Alpha', 'Alpha'], ['Beta-address', 'beta.example.com'], ['123-number-node', 123], ['123-string-node', '123'], ['missing', 'Nope'], ['empty', '']]) {
    setVars({ profiles: cloneJson(profiles) });
    ctx.__tmp = jsonStr(remark);
    const r = evalIn('JSON.stringify(_findNodeByRemark(JSON.parse(__tmp)))');
    delete ctx.__tmp;
    add('_findNodeByRemark', { id, profiles, remark, expected: JSON.parse(r) });
  }

  // policy group helpers
  const pgProfiles = {
    Manual: { url: null, nodes: [
      node('n1', 'HK Node 1', V1),
      groupNode('g1', 'G1', 'leastPing', '', ''),
      node('n2', 'SG Node', V2),
      groupNode('g2', 'G2', 'random', 'Manual', '^hk'),
      node('n3', 'hk lower', V3),
      groupNode('g3', 'G3', 'roundRobin', 'MissingCat', ''),
      groupNode('g4', 'G4', 'leastLoad', 'Sub', '('),
      groupNode('g5', 'G5', 'weird', '', ' '),
      { id: 'broken1', rawUri: 'pgroup://broken1', name: 'NoPg' },
      { id: 'broken2', name: 'NoUriGroup', rawUri: 'pgroup://broken2', pg: null },
    ] },
    Sub: { url: 'https://s.example.com', nodes: [
      node('s1', 'HK Sub', V1), // same rawUri as Manual n1? no V1 same rawUri -> dedup in "all" groups
      node('s2', 'JP Node', V4),
      node('s3', 'HK Chain', CHAIN),
      { id: 's4', name: 'NullRemark', address: null, rawUri: V3 },
      { id: 's5', name: '', address: '', rawUri: V2, protocol: 'trojan' },
      { id: 's6', name: 'EmptyUri', rawUri: '' },
      groupNode('sg1', 'SG1', 'random', '', ''),
    ] },
    '10': { url: null, nodes: [node('z1', 'HK late', V3)] },
  };
  // fix: s1 duplicate rawUri V1 of n1; keep it to exercise de-dup.
  for (const [id, cats] of [['all', pgProfiles], ['empty', {}], ['no-groups', { A: { nodes: [node('x', 'X', V1)] } }]]) {
    setVars({ profiles: cloneJson(cats) });
    add('_allPolicyGroups', { id, profiles: cats, expectedText: evalIn('JSON.stringify(_allPolicyGroups())') });
  }
  for (const [id, gid, cats] of [
    ['g1', 'g1', pgProfiles], ['g2', 'g2', pgProfiles], ['missing', 'nope', pgProfiles], ['non-group-id', 'n1', pgProfiles],
    ['empty', '', pgProfiles], ['sg1-integer-cat', 'sg1', pgProfiles], ['null-id', null, pgProfiles],
  ]) {
    setVars({ profiles: cloneJson(cats) });
    ctx.__tmp = jsonStr(gid);
    const r = evalIn('JSON.stringify(_findPolicyGroup(JSON.parse(__tmp)))');
    delete ctx.__tmp;
    add('_findPolicyGroup', { id, profiles: cats, groupId: gid, expected: JSON.parse(r) });
  }

  const groupDefs = [
    ['g1', groupNode('g1', 'G1', 'leastPing', '', '')],
    ['g2', groupNode('g2', 'G2', 'random', 'Manual', '^hk')],
    ['g3', groupNode('g3', 'G3', 'roundRobin', 'MissingCat', '')],
    ['g4', groupNode('g4', 'G4', 'leastLoad', 'Sub', '(')],
    ['g5', groupNode('g5', 'G5', 'weird', '', '   ')],
    ['g-all-trim', { filter: ' hk ', category: '' }],
    ['g-address-filter', { filter: 'nullremark', category: '' }],
    ['g-anchor', { filter: '^jp', category: '' }],
    ['g-sub', { filter: '', category: 'Sub' }],
    ['g-no-pg', { filter: undefined, category: undefined }],
    ['g-regex-class', { filter: '[A-Z]{2} ', category: '' }],
    ['g-regex-bad', { filter: '(?<bad', category: '' }],
    ['g-regex-lookahead', { filter: '^(?=HK).*', category: '' }],
  ];
  for (const [id, g] of groupDefs) {
    setVars({ profiles: cloneJson(pgProfiles) });
    ctx.__tmp = jsonStr(g);
    let r;
    try { r = evalIn('JSON.stringify(_policyGroupNodes(JSON.parse(__tmp)))'); }
    catch (e) { r = JSON.stringify({ __throw: true }); }
    delete ctx.__tmp;
    add('_policyGroupNodes', { id, profiles: pgProfiles, group: g, expected: JSON.parse(r) });
  }

  const ruleSets = [
    ['mixed', [{ enabled: true, outboundTag: 'group:g2' }, { enabled: false, outboundTag: 'group:g1' }, { outboundTag: 'group:g2' }, { outboundTag: 'group:g1' }, { outboundTag: 'proxy' }, { outboundTag: 'group:' }, {}, null]],
    ['empty', []], ['none', undefined], ['no-group', [{ enabled: true, outboundTag: 'direct' }]],
  ];
  for (const [id, rl] of ruleSets) {
    setVars({ advSettings: { routingRules: cloneJson(rl) } });
    add('_enabledGroupRuleIds', { id, rules: rl, expected: JSON.parse(evalIn('JSON.stringify([..._enabledGroupRuleIds()])')) });
  }
  for (const [id, rl, also, cats] of [
    ['all-three', rules, undefined, pgProfiles],
    ['also-only', [], 'g1', pgProfiles],
    ['also-empty-string', [], '', pgProfiles],
    ['no-wanted', [], undefined, pgProfiles],
    ['wanted-not-found', [{ outboundTag: 'group:nope' }], undefined, pgProfiles],
    ['also-plus-rule', [{ outboundTag: 'group:g4' }], 'g2', pgProfiles],
    ['duplicate-order', [{ outboundTag: 'group:sg1' }, { outboundTag: 'group:g1' }, { outboundTag: 'group:sg1' }], undefined, pgProfiles],
  ]) {
    setVars({ profiles: cloneJson(cats), advSettings: { routingRules: cloneJson(rl) } });
    let r;
    if (also === undefined) r = evalIn('JSON.stringify(_collectPolicyGroupsResolved())');
    else {
      ctx.__tmp = jsonStr(also);
      r = evalIn('JSON.stringify(_collectPolicyGroupsResolved(JSON.parse(__tmp)))');
      delete ctx.__tmp;
    }
    add('_collectPolicyGroupsResolved', { id, profiles: cats, rules: rl, alsoId: also, expected: JSON.parse(r) });
  }

  const activeProfiles = {
    Cat: { nodes: [node('n1', 'N', V1), groupNode('g1', 'G', 'random', '', '')] },
    ab: { nodes: [groupNode('abc', 'Quirk', 'random', '', '')] },
    '': { nodes: [groupNode('', 'EmptyId', 'random', '', '')] },
  };
  for (const [i, ac] of [['Cat:g1'], ['Cat:n1'], ['Cat:missing'], [''], [null], ['abc'], ['Cat:'], [':'], ['Cat:g1:extra'], ['Missing:g1']].entries()) {
    const active = Array.isArray(ac) ? ac[0] : ac;
    setVars({ profiles: cloneJson(activeProfiles), activeConfig: active });
    add('_activeIsGroup', { id: `case-${i}`, profiles: activeProfiles, activeConfig: active, expected: evalIn('_activeIsGroup()') });
  }

  // _migrateLegacyPolicyGroups
  for (const [id, projs, legacy] of [
    ['no-legacy', { Manual: { url: null, nodes: [] } }, undefined],
    ['empty-legacy', { A: { nodes: [] } }, []],
    ['non-array', {}, 'x'],
    ['migrate-new-manual', {}, [
      { id: 'g1', name: 'Old 1', type: 'leastPing', category: 'Work', filter: '^HK' },
      { id: 'g2', name: 'Old 2', type: 'random' },
      null, {}, { name: 'no id' }, { id: 'g3', type: 'roundRobin', category: '', filter: '' },
    ]],
    ['migrate-existing-manual', { Manual: { url: null, nodes: [node('n1', 'N', V1)] }, B: { nodes: [] } }, [
      { id: 'gx', name: null, type: 'leastLoad', category: null, filter: 0 },
    ]],
  ]) {
    setVars({ profiles: cloneJson(projs), advSettings: legacy === undefined ? {} : { policyGroups: cloneJson(legacy), mtu: 1350 } });
    ctx._migrateLegacyPolicyGroups();
    add('_migrateLegacyPolicyGroups', { id, input: { profiles: projs, policyGroups: legacy }, expectedText: evalIn('JSON.stringify({ profiles, advSettings })') });
  }

  // _resolveXrayConfig
  const resolveProfiles = {
    Manual: { url: null, nodes: [
      { id: 'v1', name: 'Alpha', protocol: 'vless', address: 'a.example.com', port: '443', uuid: UUID, security: 'tls', rawUri: V1 },
      { id: 'v2', name: 'Beta', protocol: 'trojan', address: 'b.example.com', port: '443', uuid: 'pw', security: 'tls', rawUri: V2 },
      groupNode('g1', 'G1', 'leastPing', '', ''),
      groupNode('g2', 'G2', 'random', 'Manual', '^Beta$'),
      groupNode('g3', 'G3', 'roundRobin', '', '('),
      groupNode('g4', 'G4', 'leastLoad', 'Manual', 'Alpha'),
      node('ch', 'ChainNode', CHAIN),
    ] },
  };
  const baseSettings = { localDns: false, directDns: '9.9.9.9', dnsOutboundDomain: '1.1.1.1', mtu: 1400, loglevel: 'warning' };
  const resolveCases = [
    ['plain-subset-defaults', { localDns: false, directDns: '9.9.9.9', mtu: 1400, routingRules: [] }, {}, V1, undefined],
    ['full-settings-localdns-off', { ...baseSettings, foreignDns: '8.8.8.8', routingRules: [] }, {}, V2, undefined],
    ['localdns-on', { ...baseSettings, localDns: true, routingRules: [] }, {}, V1, undefined],
    ['route-node-rules', { ...baseSettings, routingRules: [
      { enabled: true, outboundTag: 'Beta' },
      { enabled: true, outboundTag: 'Alpha' },
      { enabled: true, outboundTag: 'group:g2' },
      { enabled: false, outboundTag: 'group:g1' },
    ] }, resolveProfiles, V1, undefined],
    ['group-filter-empty-members', { routingRules: [{ enabled: true, outboundTag: 'group:g3' }] }, resolveProfiles, V1, undefined],
    ['group-rule-all', { routingRules: [{ outboundTag: 'group:g1' }, { outboundTag: 'group:g4' }] }, resolveProfiles, V2, undefined],
    ['active-group-saved', { localDns: true, routingRules: [{ outboundTag: 'group:g2' }] }, resolveProfiles, 'pgroup://g1', undefined],
    ['active-group-filtered', {}, resolveProfiles, 'pgroup://g2', undefined],
    ['active-group-empty-error', {}, resolveProfiles, 'pgroup://g3', undefined],
    ['active-group-missing-error', {}, resolveProfiles, 'pgroup://nope', undefined],
    ['active-group-chain-member', {}, resolveProfiles, 'pgroup://g1', { id: 'g1', type: 'leastLoad', uris: [CHAIN, V1] }],
    ['active-group-external', { routingRules: [{ outboundTag: 'group:g1' }, { outboundTag: 'group:g2' }] }, resolveProfiles, 'pgroup://g1', { id: 'g1', type: 'roundRobin', uris: [V2, V4] }],
    ['active-group-external-same-id-removed', {}, resolveProfiles, 'pgroup://g1', { id: 'g1', type: 'leastPing', uris: [V3] }],
    ['active-group-external-no-type', {}, resolveProfiles, 'pgroup://ext1', { id: 'ext1', uris: [V3, V2] }],
    ['active-group-external-empty-uris-falls-back', {}, resolveProfiles, 'pgroup://g1', { id: 'g1', type: 'leastLoad', uris: [] }],
    ['active-group-external-other-id', {}, resolveProfiles, 'pgroup://g2', { id: 'other', type: 'leastLoad', uris: [V4] }],
    ['chain-raw-uri', { routingRules: [] }, {}, CHAIN, undefined],
    ['chain-invalid-hops', { routingRules: [] }, {}, 'chain://localhost/?hop1=vless%3A%2F%2Fu%40x%3A443', undefined],
    ['pgroup-missing-uri', {}, {}, 'pgroup://g1', undefined],
  ];
  for (const [id, settings, projs, rawUri, extGroup] of resolveCases) {
    setVars({ profiles: cloneJson(projs), advSettings: cloneJson(settings), hostsFileText: '', activeConfig: null });
    if (extGroup === undefined) evalIn('delete globalThis._extGroup;');
    else { ctx.__tmp = jsonStr(extGroup); evalIn('globalThis._extGroup = JSON.parse(__tmp);'); delete ctx.__tmp; }
    ctx.__tmp = jsonStr(rawUri);
    const res = evalIn(`(() => { try { return JSON.stringify({ ok: true, config: _resolveXrayConfig(JSON.parse(__tmp)) }); } catch (e) { return JSON.stringify({ ok: false, error: String(e && e.message) }); } })()`);
    delete ctx.__tmp;
    add('_resolveXrayConfig', { id, settings, profiles: projs, rawUri, extGroup: extGroup === undefined ? null : extGroup, hasExtGroup: extGroup !== undefined, expected: JSON.parse(res) });
  }
  evalIn('delete globalThis._extGroup;');
}

// ---------------------------------------------------------------------------
// 3. Node / profile editing helpers
// ---------------------------------------------------------------------------
{
  const b64u = b64;
  const vmessOf = (over = {}) => 'vmess://' + b64u(JSON.stringify({
    v: '2', ps: 'VM Node', add: 'vm.example.com', port: '443', id: UUID, aid: '0', net: 'ws',
    type: 'none', host: 'cdn.example.com', path: '/vm', tls: 'tls', sni: 'vm.example.com', ...over,
  }));
  const ssUser = (method, pw) => b64u(`${method}:${pw}`);
  const nodeUris = [
    `vless://${UUID}@example.com:443?security=tls&sni=example.com&fp=chrome&alpn=h2,http/1.1&flow=xtls-rprx-vision&encryption=mlkem768x25519plus.native.0rtt.abc#VLESS%20TLS`,
    `vless://${UUID}@1.2.3.4:443?security=reality&sni=www.example.com&fp=firefox&pbk=PUBKEY&sid=abcd&spx=%2F&pqv=verify&type=grpc&serviceName=svc&mode=multi&authority=auth.example.com#R`,
    `vless://${UUID}@example.com:80?type=ws&path=%2Fws&host=cdn.example.com#WSplain`,
    `vless://${UUID}@example.com:443?type=kcp&headerType=wechat-video&seed=seed123#kcp`,
    `vless://${UUID}@example.com:443?type=httpupgrade&path=%2Fup&host=up.example.com#hu`,
    `vless://${UUID}@example.com:443?type=xhttp&path=%2Fx&host=x.example.com&mode=packet-up&extra=${encodeURIComponent(JSON.stringify({ xmux: { maxConcurrency: 16 }, scMaxEachPostBytes: 1000000 }))}#xh`,
    `vless://${UUID}@example.com:443?type=splithttp&path=%2Fx&extra=%7Bbad#sh`,
    `vless://${UUID}@example.com:443?type=xdrive&service=google-drive&folder=f1&secrets=s3&extra=${encodeURIComponent(JSON.stringify({ a: 1 }))}#xd`,
    `vless://${UUID}@example.com:443?type=xdrive&extra=%7Bbad#xdbad`,
    `vless://${UUID}@example.com:443?type=h2&host=h2.example.com&path=%2Fh2#h2`,
    `vless://${UUID}@example.com:443?type=http&host=http2.example.com#http2`,
    `vless://${UUID}@example.com:80?type=tcp&headerType=http&host=a.com&path=%2Fa#tcphttp`,
    `vless://${UUID}@[2001:db8::1]:8443?security=tls#v6`,
    `vless://${UUID}@2001:db8::1:8443?security=tls#barev6`,
    `vless://${UUID}@example.com:443?security=tls&insecure=1&allowInsecure=1&pcs=pin&ech=echval&vcn=vc&fm=${encodeURIComponent(JSON.stringify({ tcp: [{ type: 'fragment', length: '10-20' }] }))}#fm`,
    `trojan://p%40ss@example.com:443?security=tls&sni=x&alpn=h2&fp=ios&allowInsecure=true&pcs=p&ech=e&vcn=v&fm=%7B%22udp%22%3A%5B%5D%7D#Trojan`,
    `trojan://pw@example.com:443?security=reality&pbk=k&sid=1&spx=sp&pqv=q&type=ws&path=%2Ft#trw`,
    vmessOf(),
    vmessOf({ net: 'tcp', type: 'http', host: 'th.com', path: '/tp' }),
    vmessOf({ net: 'kcp', type: 'wechat-video', host: 'kh.com', seed: 'sd', port: 8443, tls: '' }),
    vmessOf({ net: 'grpc', path: 'grpcsvc', mode: 'multi', authority: 'auth.example.com' }),
    vmessOf({ net: 'xhttp', mode: 'packet-up', host: 'xh.com', path: '/xp', extra: { a: 1 } }),
    vmessOf({ net: 'splithttp', extra: '{bad' }),
    vmessOf({ net: 'httpupgrade', host: 'uh.com', path: '/up' }),
    vmessOf({ net: 'h2', host: 'h2v.com', path: '/h2v' }),
    vmessOf({ net: 'http', host: 'httpv.com', path: '/httpv' }),
    vmessOf({ net: 'mkcp', type: 'aes-128-gcm', host: '', seed: '' }),
    vmessOf({ allowInsecure: true, pcs: 'p', ech: 'e', vcn: 'v', scy: 'aes-128-gcm' }),
    vmessOf({ allowInsecure: '1', aid: null, tls: '' }),
    vmessOf({ allowInsecure: 1, aid: 2, fm: { tcp: [] } }),
    vmessOf({ fm: 'not-json', finalmask: '{"udp":[]}', sni: '', alpn: 'h2' }),
    vmessOf({ aid: undefined, port: 443, add: 'add.example.com', ps: '' }),
    `ss://${ssUser('aes-256-gcm', 'p@ss')}@ss.example.com:8388?type=ws&security=tls&sni=s.example.com&alpn=h2&fp=chrome&pcs=p&ech=e&vcn=v&path=%2Fsp&host=sh.example.com&fm=%7B%22tcp%22%3A%5B%5D%7D#SS%20WS`,
    `ss://${ssUser('chacha20-poly1305', 'pw')}@ss.example.com:443?type=grpc&security=reality&pbk=k&sid=s&spx=x&pqv=q&serviceName=svc&mode=gun&authority=a#SSR`,
    `ss://${ssUser('aes-128-gcm', 'pw')}@ss.example.com:8388?type=tcp&headerType=http&host=h&path=%2Fp#SSTCP`,
    `ss://${ssUser('aes-128-gcm', 'pw')}@ss.example.com:8388?type=kcp&headerType=wechat-video&host=h&seed=s#SSKCP`,
    `ss://${ssUser('aes-128-gcm', 'pw')}@ss.example.com:8388?type=httpupgrade&host=h&path=%2Fu#SSHU`,
    `ss://${ssUser('aes-128-gcm', 'pw')}@ss.example.com:8388?type=xhttp&mode=auto&host=h&path=%2Fx&extra=%7B%22a%22%3A1%7D#SSXH`,
    `ss://${ssUser('aes-128-gcm', 'pw')}@ss.example.com:8388?type=h2&host=h&path=%2Fh#SSH2`,
    `ss://${b64u('aes-256-gcm:legacy@ss.example.com:8388')}#SSlegacy`,
    `ss://${ssUser('aes-256-gcm', 'pw')}@ss.example.com:8388?plugin=${encodeURIComponent('v2ray-plugin;tls;host=pl.example.com;path=/pl;mux=1')}#SSplugin`,
    `ss://${ssUser('aes-256-gcm', 'pw')}@ss.example.com:8388?plugin=${encodeURIComponent('v2ray-plugin;host=pl2.example.com')}#SSplugin2`,
    `ss://${ssUser('aes-256-gcm', 'pw')}@ss.example.com:8388?plugin=${encodeURIComponent('v2ray-plugin;tls;mode=quic;host=pl3.example.com')}#SSplugin3`,
    `ss://${ssUser('aes-256-gcm', 'pw')}@ss.example.com:8388?plugin=${encodeURIComponent('obfs-local;obfs=http;obfs-host=x.com')}#SSother`,
    `ss://plain:pass@ss.example.com:8388#SSplain`,
    `shadowsocks://${ssUser('chacha20-poly1305', 'pw')}@ss.example.com:443#SSscheme`,
    `wg://${encodeURIComponent('cHJpdmF0ZStrZXkvPQ==')}@wg.example.com:51820?publickey=pk&presharedkey=psk&reserved=1,2,3&address=10.0.0.2/32&mtu=1280#WG%20Node`,
    `wireguard://key@wg.example.com?PublicKey=PK&PreSharedKey=PSK&ip=172.16.0.9/32#WG2`,
    `wg://key@wg.example.com:51820#WG3`,
    `wg://key@[2001:db8::1]:51820?publickey=pk#WGv6`,
    `hy2://p%40ss@hy.example.com:443?sni=hy.example.com&obfs=salamander&obfs-password=obfspw&pinSHA256=pinhash&insecure=1&allowInsecure=1&down=100+mbps&up=50+mbps&mport=20000-30000&hopInterval=30&ech=echv&fm=%7B%22udp%22%3A%5B%5D%7D#HY2`,
    `hysteria2://auth@hy.example.com?obfsPassword=alt&obfs=gecko&minPacketSize=1200&maxPacketSize=1400&peer=peer.example.com&bandwidth=200&allowInsecure=1#HY2b`,
    `hysteria2://auth@hy.example.com:8443?pcs=pcsval&obfs=none#HY2c`,
    `masque://${encodeURIComponent('private-key')}@mq.example.com:443?publickey=pubkey&address=172.16.0.2/32&host=mqhost&path=%2Fmq&headers=%7B%22a%22%3A%221%22%7D&dns=1.1.1.1&sni=mq.example.com&alpn=h3&fp=firefox&pcs=p&vcn=v&ech=ignored&fm=%7B%7D#MQwarp`,
    `masque://user:pass@mq.example.com:443?sni=basic.example.com&alpn=h2#MQbasic`,
    `masque://mq.example.com:443#MQplain`,
    `masque://u@mq.example.com:443?wpk=wpkkey&wpub=wpubkey&address=10.0.0.2/32#MQwpk`,
    `socks://user:pass@1.2.3.4:1080#SOCKS`,
    `socks5://user%40x:p%3Ass@[2001:db8::7]:1080#S5v6`,
    `socks5://socks.example.com#S5def`,
    `http://user:p%40ss@proxy.example.com:8080#HTTP%20Proxy`,
    `http://proxy.example.com#HTTPdef`,
    `freedom://direct`,
  ];
  const manualNodes = [
    { rawUri: 'vless://uuid@example.com:443#bad%E0%A4%A', protocol: 'vless', name: 'BadEsc', address: 'keep.example.com', port: '8443', uuid: 'keep-uuid', security: 'tls' },
    { rawUri: 'vmess://notbase64!!', protocol: 'vmess', name: 'BadVmess', address: 'addr', port: '443', uuid: 'u', security: 'none' },
    { rawUri: 'vmess://' + b64u('{bad json'), protocol: 'vmess', name: 'BadVmessJson', address: 'addr', port: '443', uuid: 'u', security: 'none' },
    { rawUri: `ss://${ssUser('aes-256-gcm', 'pw')}@ss.example.com:8388?type=ws&security=tls#P`, protocol: 'ss', name: 'ProtoSs', address: 'ss.example.com', port: '8388', uuid: 'pw', security: 'aes-256-gcm' },
    { rawUri: `hy2://auth@hy.example.com:443?obfs=gecko&obfs-password=x#P`, protocol: 'hy2', name: 'ProtoHy2', address: 'hy.example.com', port: '443', uuid: 'auth', security: 'tls' },
    { rawUri: `wg://key@wg.example.com:51820?publickey=pk#P`, protocol: 'wg', name: 'ProtoWg', address: 'wg.example.com', port: '51820', uuid: 'key', security: 'none' },
    { rawUri: `VLESS://${UUID}@upper.example.com:443?security=tls#U`, protocol: 'vless', name: 'Upper', address: 'upper.example.com', port: '443', uuid: UUID, security: 'tls' },
  ];
  let caseNo = 0;
  const detailNodes = [];
  for (const uri of nodeUris) {
    const n = ctx.parseProxyUri(uri);
    if (n) detailNodes.push(n);
  }
  for (const n of manualNodes) detailNodes.push(n);
  for (const [i, n] of detailNodes.entries()) {
    setVars({});
    ctx.__tmp = jsonStr(n);
    const expectedText = evalIn('JSON.stringify(getFullNodeDetails(JSON.parse(__tmp)))');
    add('getFullNodeDetails', { id: `node-${i}`, input: n, expectedText });
  }
  // serializeNodeDetailsToUri: round trips from getFullNodeDetails
  for (const [i, n] of detailNodes.entries()) {
    setVars({});
    ctx.__tmp = jsonStr(n);
    const res = evalIn(`(() => { const n = JSON.parse(__tmp); const d = getFullNodeDetails(n); try { return JSON.stringify({ ok: true, uri: serializeNodeDetailsToUri(d, n.protocol), d }); } catch (e) { return JSON.stringify({ ok: false, error: String(e && e.message) }); } })()`);
    delete ctx.__tmp;
    const parsed = JSON.parse(res);
    add('serializeNodeDetailsToUri', { id: `roundtrip-${i}`, input: parsed.d || null, protocol: n.protocol, expected: parsed.ok ? parsed.uri : null, expectedError: parsed.ok ? null : parsed.error });
  }
  const partialDs = [
    [{}, 'vless'],
    [{}, 'trojan'],
    [{}, 'vmess'],
    [{}, 'shadowsocks'],
    [{}, 'wireguard'],
    [{}, 'hysteria2'],
    [{}, 'masque'],
    [{}, 'socks'],
    [{}, 'http'],
    [{ name: 'Only Name' }, 'vless'],
    [{ name: 'N', address: '2001:db8::1', port: 443, uuid: 'u', security: 'tls', network: 'ws', wsPath: '/p', wsHost: 'h', sni: 's', alpn: 'h2', fingerprint: 'chrome', pcs: 'p', ech: 'e', vcn: 'v', allowInsecure: true }, 'vless'],
    [{ name: 'N', uuid: 'u', security: 'reality', network: 'tcp', tcpHeaderType: 'http', tcpHttpHost: 'h', tcpHttpPath: '/p', publicKey: 'k', shortId: 's', spiderX: 'x', pqv: 'q', fingerprint: 'firefox' }, 'trojan'],
    [{ name: 'N', uuid: 'u', flow: 'xtls-rprx-vision', security: 'none', network: 'tcp' }, 'vless'],
    [{ name: 'N', uuid: 'u', flow: 'xtls-rprx-vision', security: 'tls', network: 'ws', wsPath: 'a b+c~d*e', wsHost: '例子.com', vlessEncryption: 'mlkem' }, 'vless'],
    [{ name: 'N', uuid: 'u', security: 'tls', network: 'kcp', kcpHeader: 'wechat-video', kcpHost: 'h', kcpSeed: 's' }, 'vless'],
    [{ name: 'N', uuid: 'u', security: 'tls', network: 'mkcp', kcpHeader: 'none', kcpHost: '', kcpSeed: '' }, 'vless'],
    [{ name: 'N', uuid: 'u', security: 'tls', network: 'httpupgrade', httpupgradeHost: 'h', httpupgradePath: '/u' }, 'vless'],
    [{ name: 'N', uuid: 'u', security: 'tls', network: 'xhttp', xhttpMode: 'auto', xhttpHost: 'h', xhttpPath: '/x', xhttpExtra: '{"a":1}', finalMask: '{"tcp":[]}' }, 'vless'],
    [{ name: 'N', uuid: 'u', security: 'tls', network: 'splithttp', xhttpMode: 'packet-up', xhttpExtra: 'not-json' }, 'vless'],
    [{ name: 'N', uuid: 'u', security: 'tls', network: 'xdrive', xdriveService: 'google-drive', xdriveFolder: 'f', xdriveSecrets: 's', xdriveExtra: '{"b":2}' }, 'vless'],
    [{ name: 'N', uuid: 'u', security: 'tls', network: 'h2', h2Host: 'h', h2Path: '/h' }, 'vless'],
    [{ name: 'N', uuid: 'u', security: 'tls', network: 'http', h2Host: 'h', h2Path: '/h' }, 'vless'],
    [{ name: 'N', uuid: 'u', security: 'tls', network: 'grpc', grpcServiceName: 'svc', grpcMode: 'multi', grpcAuth: 'a' }, 'vless'],
    [{ name: 'N', uuid: 'u', security: 'tls', network: 'grpc', grpcServiceName: '', grpcMode: '', grpcAuth: '' }, 'trojan'],
    [{ name: 'N', uuid: 'u', security: 'none', network: 'tcp', tcpHeaderType: 'none' }, 'trojan'],
    [{ name: 'N', uuid: 'u', security: 'tls', network: 'tcp', tcpHeaderType: 'http', tcpHttpHost: 'h', tcpHttpPath: '/p' }, 'vless'],
    [{ name: 'N', uuid: 'u', security: 'tls', network: 'tcp', tcpHeaderType: 'http' }, 'vless'],
    [{ name: 'N', uuid: 'u', security: 'reality', network: 'tcp', publicKey: 'pk', shortId: 'sid', spiderX: '/sp', pqv: 'pq' }, 'vless'],
    [{ name: 'N', uuid: 'u', security: 'tls', alpn: 'h2', sni: 's', fingerprint: 'chrome', allowInsecure: true, pcs: 'p', ech: 'e', vcn: 'v', finalMask: '{"x":1}' }, 'vless'],
    [{ name: 'N', uuid: 'u', security: 'tls', sni: 's', alpn: 'h2', fingerprint: 'chrome', pcs: 'p', ech: 'e', vcn: 'v' }, 'vless'],
    [{ name: 'A B/✓&=', address: '例子.com', port: '8443', uuid: 'u@x/y', security: 'tls', network: 'ws', wsPath: '/p?a=1&b=2', wsHost: 'h.example.com', sni: 's.example.com', alpn: 'h2,http/1.1' }, 'vless'],
    [{ name: 'N', ssMethod: 'aes-256-gcm', uuid: 'p@ss:word', address: '2001:db8::1', port: '8388', network: 'ws', security: 'tls', sni: 's', alpn: 'h2', fingerprint: 'chrome', pcs: 'p', ech: 'e', vcn: 'v', wsPath: '/p', wsHost: 'h' }, 'shadowsocks'],
    [{ name: 'N', ssMethod: 'chacha20-poly1305', uuid: 'pw', address: 'ss.example.com', port: '8388', network: 'grpc', security: 'reality', publicKey: 'k', shortId: 's', spiderX: 'x', pqv: 'q', grpcServiceName: 'svc', grpcMode: 'gun', grpcAuth: 'a' }, 'shadowsocks'],
    [{ name: 'N', ssMethod: '', uuid: '', address: 'a.com', port: '1', network: 'kcp', security: 'none', kcpHeader: 'wechat-video', kcpHost: 'h', kcpSeed: 's', finalMask: '{"tcp":[]}' }, 'shadowsocks'],
    [{ name: 'N', ssMethod: 'aes-128-gcm', uuid: 'pw', address: 'a.com', port: '8388' }, 'shadowsocks'],
    [{ name: 'N', wgSecretKey: 'secret/key=', wgPublicKey: 'pub', wgPresharedKey: 'psk', wgReserved: '1,2,3', wgLocalAddress: '172.16.0.2/32', wgMTU: '1280', address: '2001:db8::1', port: '51820' }, 'wireguard'],
    [{ name: 'N', wgSecretKey: '', wgPublicKey: '', wgPresharedKey: '', wgReserved: '', wgLocalAddress: '', wgMTU: 0, address: 'wg.example.com', port: '51820' }, 'wireguard'],
    [{ name: 'N', uuid: 'p@ss', address: 'hy.example.com', port: '443', allowInsecure: true, hy2ObfsType: 'gecko', hy2ObfsPassword: 'obfs', hy2MinPacket: '1200', hy2MaxPacket: '1400', pcs: 'pin', hy2Sni: 'sni.example.com', hy2BandwidthDown: '100 mbps', hy2BandwidthUp: '50', hy2PortHopping: '20000-30000', hy2HopInterval: '30', ech: 'ech', finalMask: '{"udp":[]}' }, 'hysteria2'],
    [{ name: 'N', uuid: '', address: 'hy.example.com', port: '443', allowInsecure: false, hy2ObfsType: 'salamander', hy2ObfsPassword: 'obfs', hy2MinPacket: '1200', hy2MaxPacket: '1400' }, 'hysteria2'],
    [{ name: 'N', uuid: 'u', address: 'hy.example.com', port: '443', hy2ObfsType: 'none', hy2ObfsPassword: 'obfs' }, 'hysteria2'],
    [{ name: 'N', masqueWarpPrivateKey: 'priv/key=', masqueWarpPublicKey: 'pub', masqueAddress: '172.16.0.2/32', masqueHost: 'h', masquePath: '/p', masqueHeaders: '{"a":1}', masqueDns: '1.1.1.1', address: 'mq.example.com', port: '443', sni: 's', alpn: '', fingerprint: 'chrome', pcs: 'p', vcn: 'v', finalMask: '{}' }, 'masque'],
    [{ name: 'N', masqueWarpPrivateKey: 'priv', masqueWarpPublicKey: '', masqueAddress: 'a', proxyUsername: 'ignored', proxyPassword: 'ignored', address: 'mq.example.com', port: '443' }, 'masque'],
    [{ name: 'N', proxyUsername: 'u@x', proxyPassword: 'p:ss', address: 'mq.example.com', port: '443', alpn: 'h2', fingerprint: 'firefox' }, 'masque'],
    [{ name: 'N', proxyUsername: 'user', proxyPassword: 'pass', address: '2001:db8::1', port: '1080' }, 'socks'],
    [{ name: 'N', proxyUsername: '', proxyPassword: 'ignored', address: 's.example.com', port: '1080' }, 'socks'],
    [{ name: 'N', proxyUsername: 'user', proxyPassword: '', address: 'h.example.com', port: '8080' }, 'http'],
    [{ name: 'N', proxyUsername: '', proxyPassword: 'ignored', address: 'h.example.com', port: '8080' }, 'http'],
    [{ name: 'N', uuid: 'u', address: 'a.com', port: '443', security: 'tls', network: 'ws', wsPath: '/p', wsHost: 'h', sni: 's', alpn: 'h2', pcs: 'p', ech: 'e', vcn: 'v' }, 'vless'],
    [{ name: 'N', address: 'a.com', port: '443', uuid: 'u', network: 'tcp', security: 'none', alterId: '2', encryption: 'aes-128-gcm' }, 'vmess'],
    [{ name: 'N', address: 'a.com', port: '0', uuid: 'u', alterId: 'abc', network: 'tcp', security: 'tls', pcs: 'p', ech: 'e', vcn: 'v', tcpHeaderType: 'http', tcpHttpHost: 'h', tcpHttpPath: '/p' }, 'vmess'],
    [{ name: 'N', address: 'a.com', port: '8443abc', uuid: 'u', network: 'kcp', security: 'none', kcpHeader: 'wechat-video', kcpHost: 'h', kcpSeed: 's' }, 'vmess'],
    [{ name: 'N', address: 'a.com', port: '443', uuid: 'u', network: 'ws', security: 'tls', wsPath: '/p', wsHost: 'h', sni: 's', alpn: 'h2' }, 'vmess'],
    [{ name: 'N', address: 'a.com', port: '443', uuid: 'u', network: 'httpupgrade', security: 'none', httpupgradeHost: 'h', httpupgradePath: '/u' }, 'vmess'],
    [{ name: 'N', address: 'a.com', port: '443', uuid: 'u', network: 'xhttp', security: 'tls', xhttpMode: 'auto', xhttpHost: 'h', xhttpPath: '/x', xhttpExtra: '{"a":1}', finalMask: '{"tcp":[]}' }, 'vmess'],
    [{ name: 'N', address: 'a.com', port: '443', uuid: 'u', network: 'xhttp', security: 'tls', xhttpExtra: 'bad-json', finalMask: 'bad-json' }, 'vmess'],
    [{ name: 'N', address: 'a.com', port: '443', uuid: 'u', network: 'h2', security: 'tls', h2Host: 'h', h2Path: '/h' }, 'vmess'],
    [{ name: 'N', address: 'a.com', port: '443', uuid: 'u', network: 'grpc', security: 'tls', grpcServiceName: 'svc', grpcMode: 'multi', grpcAuth: 'a' }, 'vmess'],
    [{ name: 'N', address: 'a.com', port: '443', uuid: 'u', network: 'xdrive', security: 'tls', xdriveService: 's' }, 'vmess'],
    [{ name: 'N', address: 'a.com', port: '443', uuid: 'u', network: 'tcp', security: 'tls' }, 'vmess'],
    [{ name: 'N', uuid: 'u', address: 'a.com', port: '443', security: 'none', network: 'tcp' }, 'ss'],
    [{ name: 'N', uuid: 'u', address: 'a.com', port: '443' }, 'unknownproto'],
    [{ name: 'N', ssMethod: 'aes-256-gcm', uuid: 'p@ss:word', address: 'ss.example.com', port: '8388', network: 'xhttp', xhttpMode: 'packet-up', xhttpHost: 'h', xhttpPath: '/x', xhttpExtra: '{"a":1}' }, 'shadowsocks'],
    [{ name: 'N', ssMethod: 'aes-256-gcm', uuid: 'pw', address: 'a.com', port: '8388', network: 'xdrive', xdriveService: 'google-drive', xdriveFolder: 'f', xdriveSecrets: 's', xdriveExtra: '{"b":2}' }, 'shadowsocks'],
    [{ name: 'N', ssMethod: 'aes-256-gcm', uuid: '密码', address: 'a.com', port: '8388' }, 'shadowsocks'],
    [{ name: 'N', ssMethod: 'aes-256-gcm', uuid: 'é', address: 'a.com', port: '8388' }, 'shadowsocks'],
  ];
  for (const [i, [d, protocol]] of partialDs.entries()) {
    setVars({});
    ctx.__tmp = jsonStr(d);
    ctx.__tmp2 = jsonStr(protocol);
    const res = evalIn(`(() => { try { return JSON.stringify({ ok: true, uri: serializeNodeDetailsToUri(JSON.parse(__tmp), JSON.parse(__tmp2)) }); } catch (e) { return JSON.stringify({ ok: false, error: String(e && e.message) }); } })()`);
    delete ctx.__tmp; delete ctx.__tmp2;
    const parsed = JSON.parse(res);
    add('serializeNodeDetailsToUri', { id: `partial-${i}`, input: d, protocol, expected: parsed.ok ? parsed.uri : null, expectedError: parsed.ok ? null : parsed.error });
  }

  for (const [i, input] of [
    null, '', false, 0, 'not-json', '{bad', '{"a":1}', ' { "b" : 2, "a" : [1, 2] } ', JSON.stringify({ tcp: [{ type: 'fragment' }] }),
    { b: 2, 1: 'x' }, [1, { a: 2 }], 123, true, '{"n":1.0,"m":1.5}', '"str"', '[]', 'null',
  ].entries()) {
    add('_normalizeFinalMask', { id: `case-${i}`, input, expected: ctx._normalizeFinalMask(input === null ? null : cloneJson(input)) });
  }
  for (const [i, input] of [
    'PrivateKey: abc123\nPassword (PublicKey): pub456\n',
    '  PrivateKey:   spaced  \r\n  Password (PublicKey):   pub  \r\nignored\n',
    '',
    'PrivateKey: x\nPrivateKey: y\nPassword (PublicKey): p\n',
    'Password (PublicKey): p\nPrivateKey: k\nPassword (PublicKey): p2',
    'privatekey: no\nPassword (PublicKey): yes',
    'PrivateKey:\nPassword (PublicKey):\n',
  ].entries()) {
    add('_parseXrayWgGenkey', { id: `case-${i}`, input, expected: cloneJson(ctx._parseXrayWgGenkey(input)) });
  }
  for (const [i, input] of [
    'AQID', 'AAEC', 'AAECAw==', '/w==', '', '!!!', ' AQID ', 'AQID\n', 'A', 'YWJj', 'YQ', 'YQ=', 'YQ==', '====', 'AQI', 'AQIDBA', 'AQIDBA==',
  ].entries()) {
    add('_warpReservedFromClientId', { id: `case-${i}`, input, expected: ctx._warpReservedFromClientId(input) });
  }
}

// ---------------------------------------------------------------------------
// 4. Other pure helpers
// ---------------------------------------------------------------------------
{
  const addrSamples = [
    `1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    inet 127.0.0.1/8 scope host lo
       valid_lft forever preferred_lft forever
    inet6 ::1/128 scope host
       valid_lft forever preferred_lft forever
2: wlan0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 3000
    link/ether 00:11:22:33:44:55 brd ff:ff:ff:ff:ff:ff
    inet 192.168.1.23/24 brd 192.168.1.255 scope global wlan0
       valid_lft forever preferred_lft forever
    inet6 fe80::211:22ff:fe33:4455/64 scope link
       valid_lft forever preferred_lft forever
    inet6 240e:3b0:1234:5678::1/64 scope global temporary dynamic
       valid_lft 86000sec preferred_lft 14000sec
3: ap0: <BROADCAST,MULTICAST,UP> mtu 1500 qdisc mq state UP group default qlen 1000
    inet 192.168.43.1/24 brd 192.168.43.255 scope global ap0
    inet 192.168.43.1/24 scope global secondary ap0
4: rmnet_data0: <UP> mtu 1500
    inet 10.20.30.40/30 scope global rmnet_data0
5: xraytun0: <POINTOPOINT,UP> mtu 1350
    inet 172.19.0.1/30 scope global xraytun0
    inet6 fdfe:dcba:9876::2/126 scope global xraytun0
6: tun0: <UP>
    inet 10.8.0.2/24 scope global tun0
7: xraytun12: <UP>
    inet 172.19.0.5/30 scope global xraytun12
8: eth0@if9: <UP>
    inet 172.17.0.2/16 scope global eth0
9: dummy0: <UP>
    inet 192.0.2.7/24 scope global dummy0
10: usb0: <UP>
    inet6 2001:db8::99/64 scope global
    inet6 fe80::1/64 scope link
bad line
11: wlan1: <UP> inet 10.0.0.5/24 scope global wlan1
12: wlan2: <UP>   inet 10.0.0.6/24   brd 10.0.0.255 scope global wlan2
`,
    `1: lo: <LOOPBACK> mtu 65536
    inet 127.0.0.1/8 scope host lo`,
    '',
    null,
    '1: wlan0: <UP>\r\n    inet 192.168.0.10/24 brd 192.168.0.255 scope global wlan0\r\n',
    '1: wlan0: <UP>\n    inet6 2001:db8::1/64 scope global\n    inet6 2001:db8::1/64 scope global',
  ];
  for (const [i, raw] of addrSamples.entries()) {
    add('parseLocalAddrs', { id: `case-${i}`, input: raw, expected: raw === null ? cloneJson(ctx.parseLocalAddrs(raw)) : cloneJson(ctx.parseLocalAddrs(raw)) });
  }

  const addrInfoSamples = [
    `2: wlan0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 3000
    link/ether 00:11:22:33:44:55 brd ff:ff:ff:ff:ff:ff
    inet 192.168.1.23/24 brd 192.168.1.255 scope global wlan0
       valid_lft forever preferred_lft forever
    inet6 fe80::211:22ff:fe33:4455/64 scope link
       valid_lft forever preferred_lft forever
    inet6 240e:3b0:1234:5678::1/64 scope global temporary dynamic
       valid_lft 86000sec preferred_lft 14000sec`,
    `    inet 10.0.0.2/24 scope global eth0
    inet6 2001:db8::5/64 scope global`,
    `1: lo: <LOOPBACK,UP> mtu 65536
    inet 127.0.0.1/8 scope host lo
    inet6 ::1/128 scope host`,
    `5: wlan0.100@wlan0: <UP>
    inet 10.1.2.3/24
    inet 10.9.9.9/24
    inet6 2001:db8::1/64 scope global
    inet6 2001:db8::2/64 scope global`,
    '', null, 'garbage', '1:  spaced : <UP>\n inet 1.2.3.4/32',
  ];
  for (const [i, raw] of addrInfoSamples.entries()) {
    add('parseAddrInfo', { id: `case-${i}`, input: raw, expected: cloneJson(ctx.parseAddrInfo(raw)) });
  }

  for (const [i, input] of ['10809', ' 10809 ', 10809, '1023', '1024', '65535', '65536', 'abc', '', null, '10808abc', '0x1000', '  ', '-1', '1024.9', '1e4', '65535.9', true, [10808], '010808', '  65535  ', 1024.9, null].entries()) {
    add('sanitizeExposeSocksPort', { id: `case-${i}`, input, expected: ctx.sanitizeExposeSocksPort(input) });
  }
  for (const [i, input] of ['wlan0', ' eth0 ', 'auto', 'AUTO', 'auto_workaround', 'AUTO_WORKAROUND', '', null, 'a'.repeat(15), 'a'.repeat(16), 'bad iface', 'eth-0.1_2', '123456789012345', 'a/b', 123, ['x'], true, false, 0, {}, ' auto_workaround '].entries()) {
    add('sanitizeUpstreamIface', { id: `case-${i}`, input, expected: ctx.sanitizeUpstreamIface(input) });
  }
  for (const [i, input] of ['', '  ', 'tailscale0, wt0', 'a,, b   c', 'tun+ , wlan0', 'a\nb\tc', ',,,', ' one ', 'a, a, b'].entries()) {
    add('sanitizeBypassIfaceList', { id: `case-${i}`, input, expected: ctx.sanitizeBypassIfaceList(input) });
  }
  for (const [i, input] of ['', '10.120;10.121', '10.120, 10.121  10.122', '10.120.1.1;999.999.999.999;1.2', 'bad;10.1;10.1', '10.120;;;', '  ; ', '1.2.3.4.5', '01.02.03.04', '1.2.3.4 extra', '10.1,10.2 10.3;10.4\n10.5', '1234;1.2.3.4', '1.2.3.4.5.6'].entries()) {
    add('sanitizeIpHunterPrefixes', { id: `case-${i}`, input, expected: ctx.sanitizeIpHunterPrefixes(input) });
  }
  for (const [i, input] of ['', 'Manual', 'a:b', ':', 'a b', '123', 'ünï', 'Sub #1', ':x'].entries()) {
    add('_validCategoryName', { id: `case-${i}`, input, expected: ctx._validCategoryName(input) });
  }
  for (const [i, input] of [
    'example.com', 'https://example.com', 'https://example.com/path?x=1#f', 'http://example.com',
    'https://user:pass@example.com:443/a', 'https://user@example.com', 'https://:pass@example.com',
    'https://sub.example.com:8443', 'ftp://example.com', 'https://localhost', 'https://127.0.0.1',
    'example.com:8443', '  https://Example.COM  ', 'https://example.com/a b', 'https://example.com/?q=a b&x=~',
    'https://EXAMPLE.com./', 'http://[bad', 'not a url', 'https://example.com:443', 'https://example.com/a/../b',
    'https://例子.测试/路径?q=值', 'HTTPS://Example.com/Path', 'https://example.com//double', 'https://example.com/%7E',
    'https://example.com?', 'https://example.com#', 'https://example.com:8080/x?y#z', 'https://user:p@ss@example.com',
    'javascript:alert(1)', 'https://example.com\\path',
  ].entries()) {
    add('_normalizeProviderUrl', { id: `case-${i}`, input, expected: ctx._normalizeProviderUrl(input) });
  }
  for (const [i, input] of ['iVBORw0KGgoAAA', '/9j/4AAQ', 'R0lGODlh', 'UklGRg==', 'AAABAAE', 'AAAA', '', 'iVBORw0KGgo'].entries()) {
    add('_iconMime', { id: `case-${i}`, input, expected: ctx._iconMime(input) });
  }
  for (const [i, input] of [
    '', null, '__unknown_apps__', '-1', '__unknown_app__', 'com.a, com.b com.a',
    'com.a@10, com.a@ten, bad/name, -1, __unknown_app__', 'com.a@0, com.a@01', '__proto__',
    'pkg@10@20', ' ; , ', 'com.x.y_z,  -1 , __unknown_app__s__', 'A!B com.ok com.ok',
    'com.app@1 com.app@2', ' spaced  tokens ', 123,
  ].entries()) {
    add('_normalizeProcessInput', { id: `case-${i}`, input, expected: cloneJson(ctx._normalizeProcessInput(input)) });
  }

  const tmonInputs = [
    `T 1024 2048
O 1
R 192.168.43.5 3 1000
R 192.168.43.5 2 500
R * 1 999
D 192.168.43.5 4 2000
D * 1 777
S 192.168.43.5
M 192.168.43.5 aa:bb:cc:dd:ee:ff
B aa:bb:cc:dd:ee:ff
B AA:BB:CC:DD:EE:FF
B bad
L * 1048576
L aa:bb:cc:dd:ee:ff 1.5
L aa:bb:cc:dd:ee:ff 0
L aa:bb:cc:dd:ee:ff -5
L aa:bb:cc:dd:ee:ff 0x10
L aa:bb:cc:dd:ee:ff Infinity
Q 6 aa:bb:cc:dd:ee:ff 100
Q 4 aa:bb:cc:dd:ee:ff 200
Q 4 aa:bb:cc:dd:ee:ff 300
Q 5 aa:bb:cc:dd:ee:ff 1
Q 4 bad 1
E
`,
    `T -1 -1
O 0
R * 1 -50
D * 1 -20
R 10.0.0.2 1 100
R 10.0.0.2 1 100
`,
    `S 10.0.0.9
S 10.0.0.9
M 10.0.0.9 11:22:33:44:55:66
L * 1e3
D 10.0.0.9 1 1
D 10.0.0.9 1 2
dips
`,
    '', 'T', 'R', 'Q 4 aa:bb:cc:dd:ee:ff', 'T 12abc 34abc', '  T   5   6  \n\n  O  1 ',
    `T 9007199254740992 5\nR 1.2.3.4 1 9007199254740992`,
  ];
  for (const [i, input] of tmonInputs.entries()) {
    const r = ctx._tmonParse(input);
    const projected = {
      tx: Number.isNaN(r.tx) ? null : r.tx, rx: Number.isNaN(r.rx) ? null : r.rx,
      on: r.on, err: r.err, all: r.all, ips: r.ips, self: [...r.self], mac: r.mac,
      blocked: [...r.blocked], limit: r.limit, quota: r.quota, dips: r.dips, dall: r.dall,
    };
    add('_tmonParse', { id: `case-${i}`, input, expectedText: JSON.stringify(projected) });
  }

  const fmtNums = [0, 1, 512, 1023, 1023.4, 1023.5, 1024, 1536, 10240, 102400, 1048576, 1.5 * 1048576, 1.234 * 1048576, 10.25 * 1024, 999.99 * 1024, 1024 ** 3, 1024 ** 4, 1e18, 1024 ** 5, 0.5, -1, null, '1024', 1024 * 1024 - 1];
  for (const [i, input] of fmtNums.entries()) {
    add('fmtTrafficBytes', { id: `case-${i}`, input, expected: ctx.fmtTrafficBytes(input) });
    add('fmtTrafficRate', { id: `case-${i}`, input, expected: ctx.fmtTrafficRate(input) });
  }
  for (const [i, input] of [0, 1, 1023, 1024, 1536, 10240, 1048576, 1.5 * (1024 ** 3), '2048', '', null, 'abc', -1500, -0.5, true, false, 1e25, [2048], {}, 1024 ** 4, 1.25].entries()) {
    add('_shizukuFmtBytes', { id: `case-${i}`, input, expected: ctx._shizukuFmtBytes(input) });
  }

  const geoCases = [
    { ip: '1.2.3.4', isp: 'ISP', organization: 'Org', asn: 'AS1', country: 'US', country_code: 'US', region: 'CA', region_code: 'CA', city: 'SF', timezone: 'TZ', postal_code: '94105', continent_code: 'NA', latitude: 37.7, longitude: -122.4 },
    { ip: '2001:db8::1', asn_organization: 'ASN Org', isp: '', organization: '', asn: 1234 },
    { ip: '1.2.3.4' }, { ip: 'bad' }, { ip: '' }, null, [], { ip: 123 }, { ip: '::1' },
    { ip: '1.2.3.4', isp: null, organization: null, asn: null, country: null },
  ];
  for (const [i, input] of geoCases.entries()) {
    add('_normGeoIpSb', { id: `case-${i}`, input, expected: cloneJson(ctx._normGeoIpSb(input)) });
  }
  const whoCases = [
    { ip: '1.2.3.4', success: true, connection: { isp: 'ISP', org: 'Org', asn: 123 }, timezone: { id: 'Etc/UTC' }, country: 'US', country_code: 'US', region: 'CA', region_code: 'CA', city: 'SF', postal: '94105', continent_code: 'NA', latitude: 1.5, longitude: 2.5 },
    { ip: '1.2.3.4', success: false, connection: { isp: 'X' } },
    { ip: '1.2.3.4', success: 0, connection: null, timezone: null },
    { ip: '1.2.3.4', success: 'false' }, { ip: '1.2.3.4' }, { ip: 'x' }, null, [],
  ];
  for (const [i, input] of whoCases.entries()) {
    add('_normGeoIpWho', { id: `case-${i}`, input, expected: cloneJson(ctx._normGeoIpWho(input)) });
  }
  const completeCases = [
    { ip: '1.2.3.4', country_code: 'US', isp: 'X', asn: 1, city: 'C', latitude: 0, longitude: 0 },
    { ip: '1.2.3.4', country_code: 'US', organization: 'O', asn: 1, region: 'R', latitude: '1', longitude: '2' },
    { ip: '1.2.3.4', country_code: 'US', isp: 'X', asn: 1, city: 'C', latitude: null, longitude: 0 },
    { ip: '1.2.3.4', country_code: 'US', isp: 'X', asn: 1, city: 'C', latitude: 0 },
    { ip: '1.2.3.4', country_code: 'US', isp: 'X', asn: 0, city: 'C', latitude: 0, longitude: 0 },
    { ip: '', country_code: 'US', isp: 'X', asn: 1, city: 'C', latitude: 0, longitude: 0 },
    { ip: '1.2.3.4', country_code: 'US', isp: '', organization: '', asn: 1, city: '', region: '', latitude: 0, longitude: 0 },
    null, [],
  ];
  for (const [i, input] of completeCases.entries()) {
    add('_geoComplete', { id: `case-${i}`, input, expected: ctx._geoComplete(input) });
  }

  for (const [i, input] of [
    'loc=VN\n', 'x\nloc=US\n', 'loc=vn', 'loc=XX\n', 'loc=T1\n', 'loc=t1', 'loc=USA', 'loc=V', ' loc=VN',
    'loc=VN\r\n', 'loc=VN \nloc=GB', 'loc=VN\nfoo=bar', '', null, 123, 'LOc=VN', 'a\nloc=DE',
  ].entries()) {
    add('_parseTraceLoc', { id: `case-${i}`, input, expected: ctx._parseTraceLoc(input) });
  }
  for (const [i, input] of ['VN', ' vn ', 'USA', '', null, 123, 't1', 'v1', 'ü', 'a1', '  DE\n'].entries()) {
    add('_flagCode', { id: `case-${i}`, input, expected: ctx._flagCode(input) });
    add('_flagSrc', { id: `case-${i}`, input, expected: ctx._flagSrc(input) });
  }

  for (const [i, input] of ['a, b,,c', '', ' a ', null, 123, ['a', 'b'], {}, ' x,y '].entries()) {
    add('_rtSplitCsv', { id: `case-${i}`, input, expected: ctx._rtSplitCsv(input) });
  }
  for (const [i, input] of [
    ['a', ' b ', '', 'c'], [null, 5, true, {}, ' x '], [], 'a, b', 123, null, undefined, ['  '], [0, false, ''],
  ].entries()) {
    add('_rtToCsv', { id: `case-${i}`, input: input === undefined ? null : input, expected: ctx._rtToCsv(input) });
  }
  for (const [i, input] of [
    null, {}, { process: '' }, { process: '  ' }, { process: 'com.a' }, { process: ' com.a ' },
    { process: [] }, { process: [''] }, { process: ['  '] }, { process: [null] }, { process: ['com.a'] },
    { process: ['', ' '] }, { process: [undefined] }, { process: 5 }, { process: true }, { process: ' , ' },
  ].entries()) {
    add('_ruleHasProcess', { id: `case-${i}`, input, expected: ctx._ruleHasProcess(input) });
  }
  for (const [i, input] of [
    {},
    { domain: '  geosite:google  ' },
    { domain: 'geosite:google', ip: '1.1.1.1', port: '443', sourceIP: '10.0.0.0/8', sourcePort: ' 1000 ', process: 'com.a, com.b', protocol: 'tls', network: 'tcp,udp' },
    { port: 443, sourcePort: 0, domain: '   ', ip: '', protocol: '  ', network: '' },
    { process: 123, port: 0, sourceIP: 456 },
    { domain: 'd', ip: ' 1.2.3.4 ', port: '  ', sourceIP: ' ', sourcePort: 'x', process: ' ', protocol: ' [tls] ', network: ' [ws] ' },
  ].entries()) {
    add('_summarizeRoutingRule', { id: `case-${i}`, input, expected: ctx._summarizeRoutingRule(input) });
  }
  for (const [i, [nodes, base]] of [
    [[], 'a'], [[{ id: 'a' }], 'a'], [[{ id: 'a' }, { id: 'a-2' }], 'a'], [[{ id: 'a' }, { id: 'a-2' }, { id: 'a-3' }], 'a'],
    [[{ id: 'b' }], 'a'], [[{ id: 'a-2' }], 'a-2'], [[{}], 'a'], [[{ id: 'a' }, { id: 'a' }], 'a-2'],
  ].entries()) {
    add('_uniqueNodeId', { id: `case-${i}`, nodes, base, expected: ctx._uniqueNodeId(nodes, base) });
  }

  // _migrateNodeIds
  const migCases = [
    ['basic', {
      Manual: { url: null, nodes: [
        { id: 'rand1', protocol: 'vless', address: 'a.com', port: '443', uuid: 'u', security: 'tls', rawUri: V1 },
        { id: 'h_abc', protocol: 'vless', address: 'b.com', port: '443', uuid: 'u', security: 'tls', rawUri: V2 },
        { id: 'h_abc-2', protocol: 'vless', address: 'c.com', port: '443', uuid: 'u', security: 'tls', rawUri: V3 },
        groupNode('g1', 'G', 'random', '', ''),
        { id: 'old', protocol: 'trojan', address: 'b.com', port: '443', uuid: 'u', security: 'tls', rawUri: V2 },
      ] },
      Sub: { url: 'x', nodes: [
        { protocol: 'vless', address: 'noid.com', port: '443', uuid: 'u', security: 'tls', rawUri: V4 },
      ] },
    }, 'Manual:rand1'],
    ['active-other-cat', {
      A: { nodes: [{ id: 'old', rawUri: V1 }, { id: 'old2', rawUri: V1 }] },
      B: { nodes: [{ id: 'x', rawUri: V2 }] },
    }, 'B:old'],
    ['active-missing', { A: { nodes: [{ id: 'old', rawUri: V1 }] } }, 'A:nope'],
    ['active-hash-stable', { A: { nodes: [{ id: 'h_zzz', rawUri: V1 }] } }, 'A:h_zzz'],
    ['empty', {}, null],
    ['non-string-id', { A: { nodes: [{ id: 5, rawUri: V1 }, { id: 'h_x9-3', rawUri: V2 }, { id: 'h_bad!', rawUri: V3 }] } }, 'A:5'],
    ['no-id', { A: { nodes: [{ rawUri: V1 }] } }, 'A:undefined'],
  ];
  for (const [id, projs, active] of migCases) {
    let savedP = 0, savedA = 0;
    ctx.saveProfiles = () => { savedP++; };
    ctx.saveActiveConfig = () => { savedA++; };
    setVars({ profiles: cloneJson(projs), activeConfig: active });
    ctx._migrateNodeIds();
    const snap = JSON.parse(evalIn('JSON.stringify({ profiles, activeConfig })'));
    add('_migrateNodeIds', { id, input: { profiles: projs, activeConfig: active }, expected: { ...snap, savedProfiles: savedP, savedActive: savedA } });
  }
  ctx.saveProfiles = () => {}; ctx.saveActiveConfig = () => {};

  // parseAndAppendNodes
  const b64u = s => Buffer.from(s, 'utf8').toString('base64');
  const vmUri = 'vmess://' + b64u(JSON.stringify({ v: '2', ps: 'VM', add: 'vm.example.com', port: '443', id: UUID, aid: '0', net: 'ws', type: 'none', host: 'h', path: '/p', tls: 'tls', sni: 's' }));
  const appendCases = [
    ['new-category-dedup', {}, null, 'NewCat', [V1, V2, V1, 'bad://x', V3], 'https://sub.example.com/a', false],
    ['existing-append-url', { Cat: { url: 'https://old.example.com', nodes: [node('old', 'Old', V1, { loc: 'us' })] } }, 'Cat:x', 'Cat', [V1, V2], 'https://new.example.com', false],
    ['existing-append-no-url', { Cat: { url: 'https://old.example.com', nodes: [] } }, 'Cat:x', 'Cat', [V2], null, false],
    ['existing-append-empty-url', { Cat: { url: 'https://old.example.com', nodes: [] } }, 'Cat:x', 'Cat', [V2], '', false],
    ['dedup-off', { Cat: { url: null, nodes: [{ id: 'h_old', protocol: 'vless', address: 'a.example.com', port: '443', uuid: 'u', security: 'tls', rawUri: V1 }], dedup: false } }, 'Cat:h_old', 'Cat', [V1, V1, V2], null, false],
    ['dedup-false-string', { Cat: { url: null, nodes: [], dedup: 'false' } }, null, 'Cat', [V1, V1], null, false],
    ['reload-preserves-groups-and-flags', {
      Cat: { url: 'https://s.example.com', nodes: [
        groupNode('g1', 'G', 'random', 'Cat', ''),
        { ...node('h_stale', '', V3), loc: 'jp' },
        { id: 'old2', name: 'Old 2', protocol: 'vless', address: 'a.example.com', port: '443', uuid: 'u', security: 'tls', rawUri: V1, loc: 'us' },
        { id: 'old3', name: 'Old 3', protocol: 'trojan', address: 'b.example.com', port: '443', uuid: 'pw', security: 'tls', rawUri: V2, loc: 'de', locFail: 12345 },
        { id: 'old4', name: 'Old 4', protocol: 'vless', address: 'd.example.com', port: '8443', uuid: 'u', security: 'tls', rawUri: V4, locFail: 0 },
      ] },
    }, null, 'Cat', [V2, V1, V4], 'https://s.example.com', true],
    ['reload-clears-missing-active', {
      Cat: { url: 'https://s.example.com', nodes: [node('old', 'Old', V1)] },
      Other: { url: null, nodes: [node('x', 'X', V2)] },
    }, 'Cat:old', 'Cat', [V2], null, true],
    ['reload-active-kept-by-hash', {
      Cat: { url: 'https://s.example.com', nodes: [node('old', 'Old', V1)] },
    }, null, 'Cat', [V1], null, true],
    ['reload-active-other-cat', {
      Cat: { url: 'https://s.example.com', nodes: [node('old', 'Old', V1)] },
      Other: { nodes: [node('x', 'X', V2)] },
    }, 'Other:x', 'Cat', [V2], null, true],
    ['reload-active-no-colon', {
      Cat: { url: 'https://s.example.com', nodes: [node('old', 'Old', V1)] },
    }, 'Cat', 'Cat', [V2], null, true],
    ['empty-configs', { Cat: { url: 'https://s.example.com', nodes: [node('old', 'Old', V1)] } }, 'Cat:old', 'Cat', [], 'https://new', true],
    ['all-invalid', {}, null, 'NewCat', ['not a uri', 'foo://bar'], 'https://sub.example.com', false],
    ['vmess-dedup', { Cat: { url: null, nodes: [] } }, null, 'Cat', [vmUri, vmUri, V1], null, false],
    ['existing-falsy-category', { Cat: null }, null, 'Cat', [V1], null, false],
    ['reload-no-old-flags-falsy', { Cat: { url: 'u', nodes: [{ id: 'x', name: 'X', protocol: 'trojan', address: 'b.example.com', port: '443', uuid: 'pw', security: 'tls', rawUri: V2, loc: '', locFail: false }] } }, null, 'Cat', [V2], null, true],
  ];
  for (const [id, projs, active, cat, configs, url, isReload] of appendCases) {
    ctx.showToast = () => {};
    setVars({ profiles: cloneJson(projs), activeConfig: active });
    ctx.__tmp = jsonStr({ cat, configs, url, isReload });
    const res = evalIn('(() => { const a = JSON.parse(__tmp); return JSON.stringify(parseAndAppendNodes(a.cat, a.configs, a.url, a.isReload, true)); })()');
    delete ctx.__tmp;
    const snap = JSON.parse(evalIn('JSON.stringify({ profiles, activeConfig })'));
    add('parseAndAppendNodes', { id, input: { profiles: projs, activeConfig: active, category: cat, xrayConfigs: configs, url, isReload }, expected: { result: JSON.parse(res), ...snap } });
  }

  // syncAutocheckList
  const autoCases = [
    ['mixed', {
      Manual: { url: 'https://a.example.com/sub', nodes: [], autoupdate: true },
      Sub1: { url: 'HTTP://B.example.com/x#frag', nodes: [], autoupdate: true },
      Sub2: { url: 'https://c.example.com', nodes: [], autoupdate: false },
      Sub3: { url: 'https://d.example.com', nodes: [], autoupdate: 'true' },
      Sub4: { url: 'ftp://e.example.com', nodes: [], autoupdate: true },
      Sub5: { url: 'https://f.example.com\nbad', nodes: [], autoupdate: true },
      Sub6: { url: 'https://g.example.com\rbad', nodes: [], autoupdate: true },
      'bad#cat': { url: 'https://h.example.com', nodes: [], autoupdate: true },
      'bad\ncat': { url: 'https://i.example.com', nodes: [], autoupdate: true },
      Sub7: null,
      Sub8: { url: '', nodes: [], autoupdate: true },
      Sub9: { url: ' https://space.example.com', nodes: [], autoupdate: true },
      Sub10: { url: 'https://ok.example.com#already', nodes: [], autoupdate: true },
      Sub11: { url: 'https://n1.example.com', nodes: [], autoupdate: true },
    }],
    ['empty', {}],
    ['none-enabled', { A: { url: 'https://a.com', nodes: [] } }],
    ['integer-like-cats', { B: { url: 'https://b.com', nodes: [], autoupdate: true }, 10: { url: 'https://ten.com', nodes: [], autoupdate: true }, 2: { url: 'https://two.com', nodes: [], autoupdate: true } }],
  ];
  for (const [id, projs] of autoCases) {
    let written = null, rm = false;
    ctx.execShell = (cmd, cb) => { if (cmd.startsWith('rm -f ')) rm = true; if (cb) cb('', '', 0); };
    ctx.writeFileB64 = (p, content, cb) => { written = content; if (cb) cb('', '', 0); };
    setVars({ profiles: cloneJson(projs) });
    ctx.syncAutocheckList();
    add('syncAutocheckList', { id, profiles: projs, expected: { file: written, removed: rm } });
  }
  ctx.execShell = () => {}; ctx.writeFileB64 = () => {};

  // importPendingSublist
  const pendProfiles = {
    Cat: { url: 'https://s.example.com', nodes: [node('old', 'Old', V1)] },
    EmptyUrl: { url: null, nodes: [] },
    Other: { url: 'https://o.example.com', nodes: [node('x', 'X', V3)] },
  };
  const pendLine = (cat, text) => `${cat}:${b64(text)}`;
  const pendCases = [
    ['mixed-update', pendProfiles, null, [
      pendLine('Cat', `${V2}\n${V3}`),
      pendLine('Missing', V4),
      pendLine('EmptyUrl', V2),
      pendLine('Cat', V4),
      'garbage line',
      ':nope',
      pendLine('Other', 'plain text no uris'),
    ].join('\n') + '\n'],
    ['bad-base64-line-rolls-back', pendProfiles, null, [
      pendLine('Cat', V2),
      'Cat:!!!notbase64!!!',
    ].join('\n')],
    ['decode-to-plain-text', pendProfiles, null, pendLine('Cat', 'no uri here\nfoo bar')],
    ['empty-out', pendProfiles, 'Cat:1', ''],
    ['active-cleared-on-reload', { Cat: { url: 'https://s.example.com', nodes: [node('old', 'Old', V1)] } }, 'Cat:old', pendLine('Cat', V2)],
    ['duplicate-cat-lines', pendProfiles, null, [pendLine('Cat', V2), pendLine('Cat', V2)].join('\n')],
    ['whitespace-lines', pendProfiles, null, ['  ', `  ${pendLine('Cat', V2)}  `, '\t', ''].join('\n')],
    ['cat-starting-colon', pendProfiles, null, pendLine(':x', V2)],
  ];
  for (const [id, projs, active, out] of pendCases) {
    let rmCache = false;
    ctx.execShell = (command, cb) => {
      if (command.includes('pending_sublist.txt') && command.startsWith('[ -f')) { if (cb) cb(out, '', 0); return; }
      if (command.includes('sublist_cache')) rmCache = true;
      if (cb) cb('', '', 0);
    };
    ctx.showToast = () => {};
    setVars({ profiles: cloneJson(projs), activeConfig: active });
    ctx.importPendingSublist();
    const snap = JSON.parse(evalIn('JSON.stringify({ profiles, activeConfig })'));
    add('importPendingSublist', { id, input: { profiles: projs, activeConfig: active, out }, expected: { ok: !rmCache, ...snap } });
  }
  ctx.execShell = () => {};

  // _nodeProbeTarget
  const probeCases = [
    { outbounds: [{ tag: 'proxy-hop1', protocol: 'vless', settings: { vnext: [{ address: '1.2.3.4', port: 443 }] } }, { tag: 'proxy', protocol: 'vless', settings: { vnext: [{ address: '5.6.7.8', port: 443 }] } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'vless', settings: { vnext: [{ address: '[2001:db8::1]', port: '8443' }] } }] },
    { outbounds: [{ tag: 'other', protocol: 'trojan', settings: { servers: [{ address: 's.example.com', port: 443 }] } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'wireguard', settings: { peers: [{ endpoint: 'wg.example.com:51820' }] } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'wireguard', settings: { peers: [{ endpoint: '[2001:db8::2]:51820' }] } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'wireguard', settings: { peers: [{ endpoint: 'bad-endpoint' }] } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'shadowsocks', settings: { address: 'ss.example.com', port: 8388 }, streamSettings: { network: 'tcp' } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'vless', settings: { address: 'h.example.com', port: 443 }, streamSettings: { network: 'kcp' } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'vless', settings: { address: 'h.example.com', port: 443 }, streamSettings: { network: 'quic' } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'vless', settings: { address: 'h.example.com', port: 443 }, streamSettings: { network: 'ws', tlsSettings: { alpn: ['h3', 'h3-29'] } } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'vless', settings: { address: 'h.example.com', port: 443 }, streamSettings: { tlsSettings: { alpn: ['h3', 'h2'] } } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'vless', settings: { address: 'h.example.com', port: 443 }, streamSettings: { tlsSettings: { alpn: [] } } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'vless', settings: { address: 'h.example.com', port: 443 }, streamSettings: { tlsSettings: { alpn: [' h3 '] } } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'hysteria', settings: { address: 'h.example.com', port: 443 } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'hysteria2', settings: { address: 'h.example.com', port: 443 } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'masque', settings: { address: 'h.example.com', port: 443 } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'vless', settings: { address: 'h.example.com', port: 70000 } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'vless', settings: { address: 'h.example.com', port: 0 } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'vless', settings: { address: '', port: 443 } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'vless', settings: { address: 'h.example.com', port: '443abc' } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'vless', settings: null }] },
    { outbounds: [{ tag: 'proxy', protocol: 'vless' }] },
    { outbounds: [], op: 'x' },
    { outbounds: [{ tag: 'proxy-hop1', protocol: 'vless', settings: { address: 'p1.example.com', port: 1 } }, { tag: 'proxy', protocol: 'vless', settings: { address: 'p2.example.com', port: 2 } }] },
    { outbounds: [{ tag: 'proxy', protocol: 'vless', settings: { vnext: [], servers: [{ address: 'srv', port: 1 }] } }] },
    null, {}, { outbounds: 'x' },
  ];
  for (const [i, input] of probeCases.entries()) {
    add('_nodeProbeTarget', { id: `case-${i}`, input, expected: cloneJson(ctx._nodeProbeTarget(input)) });
  }
}

fs.writeFileSync(path.join(outDir, 'main_logic.json'), JSON.stringify({ source: 'main.js@v7.1.6', fixtures }, null, 1), 'utf8');
const counts = Object.fromEntries(Object.entries(fixtures).map(([k, v]) => [k, v.length]));
console.log('wrote main_logic.json', counts, fs.statSync(path.join(outDir, 'main_logic.json')).size, 'bytes');
