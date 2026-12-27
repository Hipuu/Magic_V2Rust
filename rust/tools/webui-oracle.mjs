// Behavioral oracle for the Rust WebUI port (mv2r-webui, unit U8/U9).
//
// Evaluates the reference scripts in rust/references/webroot (the frozen copy
// of the original app/src/main/assets/webroot JS, taken before the WASM page
// cut-over) in Node vm contexts, calls the original functions on a corpus of
// inputs and writes golden fixtures consumed by
// `rust/crates/mv2r-webui/tests/oracle_fixtures.rs`.
//
// Run:  node rust/tools/webui-oracle.mjs
//       cargo test -p mv2r-webui --test oracle_fixtures
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

// Geo database fmtDate() uses the local timezone; pin it so fixtures are
// reproducible on any machine (the Rust helper takes an explicit offset).
process.env.TZ = 'UTC';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '..', '..');
const webroot = path.join(repo, 'rust', 'references', 'webroot');
const outDir = path.join(repo, 'rust', 'crates', 'mv2r-webui', 'tests', 'fixtures');
fs.mkdirSync(outDir, { recursive: true });

function writeFixture(name, data) {
  fs.writeFileSync(path.join(outDir, name), JSON.stringify(data, null, 1) + '\n', 'utf8');
  console.log('webui-oracle: wrote', name, `(${fs.statSync(path.join(outDir, name)).size} bytes)`);
}
const read = (name) => fs.readFileSync(path.join(webroot, name), 'utf8');
const clone = (x) => JSON.parse(JSON.stringify(x));

// ---------------------------------------------------------------------------
// tiny JS brace matcher (strings / comments / template literals / regexps)
// ---------------------------------------------------------------------------
function findFunction(src, name) {
  const start = src.indexOf('function ' + name + '(');
  if (start < 0) throw new Error('function not found: ' + name);
  // Skip the parameter list (it may contain default values like `variables = {}`).
  const paren = src.indexOf('(', start);
  let pd = 0, closeParen = -1;
  for (let p = paren; p < src.length; p++) {
    if (src[p] === '(') pd++;
    else if (src[p] === ')') { pd--; if (pd === 0) { closeParen = p; break; } }
  }
  if (closeParen < 0) throw new Error('unterminated parameter list: ' + name);
  const open = src.indexOf('{', closeParen);
  if (open < 0) throw new Error('function body not found: ' + name);
  let depth = 0, mode = 'code', prevSig = '{', prevprev = '', inClass = false;
  let inIdent = false, ident = '', lastWord = '';
  const regexKeywords = new Set(['return', 'typeof', 'case', 'in', 'of', 'void', 'delete', 'throw', 'new', 'else', 'do', 'yield', 'await']);
  const regexBefore = new Set(['', '(', '[', '{', ',', ';', '=', ':', '!', '&', '|', '?', '+', '-', '*', '%', '^', '~', '<', '>']);
  for (let i = open; i < src.length; i++) {
    const c = src[i], n = src[i + 1];
    if (mode === 'code') {
      if (c === '/' && n === '/') { mode = 'line'; i++; continue; }
      if (c === '/' && n === '*') { mode = 'block'; i++; continue; }
      if (inIdent && !/[A-Za-z0-9_$]/.test(c)) { lastWord = ident; inIdent = false; ident = ''; }
      if (c === "'") { mode = 'sq'; prevSig = "'"; lastWord = ''; continue; }
      if (c === '"') { mode = 'dq'; prevSig = '"'; lastWord = ''; continue; }
      if (c === '`') { mode = 'tpl'; prevSig = '`'; lastWord = ''; continue; }
      if (c === '/') {
        const allowed = regexBefore.has(prevSig) || (prevSig === 'a' && regexKeywords.has(lastWord)) ||
          (prevSig === '/' && regexBefore.has(prevprev));
        lastWord = '';
        if (allowed) { mode = 'regex'; inClass = false; continue; }
      }
      if (c === '{') depth++;
      else if (c === '}') { depth--; if (depth === 0) return src.slice(start, i + 1); }
      if (/[A-Za-z_$]/.test(c)) {
        if (!inIdent) { inIdent = true; ident = ''; }
        ident += c;
        prevprev = prevSig; prevSig = 'a';
      } else if (/[0-9]/.test(c)) {
        lastWord = '';
        prevprev = prevSig; prevSig = '0';
      } else if (/\s/.test(c)) {
        // keep lastWord for `return /re/`
      } else {
        lastWord = '';
        prevprev = prevSig; prevSig = c;
      }
    } else if (mode === 'line') {
      if (c === '\n') mode = 'code';
    } else if (mode === 'block') {
      if (c === '*' && n === '/') { mode = 'code'; i++; }
    } else if (mode === 'sq' || mode === 'dq') {
      if (c === '\\') i++;
      else if ((mode === 'sq' && c === "'") || (mode === 'dq' && c === '"')) mode = 'code';
    } else if (mode === 'tpl') {
      if (c === '\\') i++;
      else if (c === '`') mode = 'code';
    } else if (mode === 'regex') {
      if (c === '\\') i++;
      else if (c === '[') inClass = true;
      else if (c === ']') inClass = false;
      else if (c === '/' && !inClass) mode = 'code';
      else if (c === '\n') mode = 'code';
    }
  }
  throw new Error('unterminated function: ' + name);
}

// ---------------------------------------------------------------------------
// browser-ish context
// ---------------------------------------------------------------------------
function browserAtob(input) {
  let s = String(input).replace(/[\t\n\f\r ]/g, '');
  if (s.length % 4 === 0) s = s.replace(/==?$/, '');
  if (s.length % 4 === 1 || /[^A-Za-z0-9+/]/.test(s)) throw new Error('InvalidCharacterError');
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let bin = '';
  for (let i = 0; i < s.length; i += 4) {
    const chunk = s.slice(i, i + 4), n = chunk.length;
    const v = [...chunk].map((c) => alphabet.indexOf(c));
    bin += String.fromCharCode((v[0] << 2) | (v[1] >> 4));
    if (n >= 3) bin += String.fromCharCode(((v[1] & 15) << 4) | (v[2] >> 2));
    if (n >= 4) bin += String.fromCharCode(((v[2] & 3) << 6) | v[3]);
  }
  return bin;
}
function browserBtoa(input) {
  const s = String(input);
  for (const ch of s) if (ch.codePointAt(0) > 0xff) throw new Error('InvalidCharacterError');
  return Buffer.from(s, 'latin1').toString('base64');
}

// Minimal DOM element used by the exportlogs `describeTab` oracle.
function FakeEl(tag, props = {}) {
  this.tagName = (tag || 'div').toUpperCase();
  this.id = props.id || '';
  this.name = props.name || '';
  this.type = props.type || '';
  this.value = 'value' in props ? props.value : undefined;
  this.checked = !!props.checked;
  this.disabled = !!props.disabled;
  this.hidden = !!props.hidden;
  this.style = props.style || {};
  this.textContent = props.textContent || '';
  this.attrs = props.attrs || {};
  this.parentElement = props.parent || null;
  this.options = props.options || [];
  this.selectedIndex = 'selectedIndex' in props ? props.selectedIndex : -1;
  this._rows = props.rows || null;
  this._controls = props.controls || null;
  this._closestBox = props.box || null;
  this._h4 = props.h4 || null;
  this._labelSpan = props.labelSpan || null;
  this._labelI18n = props.labelI18n || null;
  this._label = props.label || null;
}
FakeEl.prototype.getAttribute = function (k) { return k in this.attrs ? this.attrs[k] : null; };
FakeEl.prototype.querySelectorAll = function (sel) {
  if (sel === '.setting-item-row') return this._rows || [];
  if (sel.indexOf('input:not') === 0) return this._controls || [];
  return [];
};
FakeEl.prototype.querySelector = function (sel) {
  if (sel === 'h4') return this._h4;
  if (sel === 'label span[data-i18n]') return this._labelSpan;
  if (sel === 'label[data-i18n]') return this._labelI18n;
  if (sel === 'label') return this._label;
  return null;
};
FakeEl.prototype.closest = function (sel) { return sel === '.settings-group-box' ? this._closestBox : null; };

function baseDocument(elements = {}) {
  return {
    readyState: 'loading',
    hidden: false,
    addEventListener() {},
    getElementById(id) { return Object.prototype.hasOwnProperty.call(elements, id) ? elements[id] : null; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    createElement() { return {}; },
    body: {},
  };
}

function makeWebContext({ elements = {}, ksu = undefined, theme = undefined, date = undefined } = {}) {
  const ctx = {
    console, JSON, Math, RegExp, Object, Array, String, Number, Boolean, Error, TypeError, RangeError,
    parseInt, parseFloat, isNaN, isFinite, encodeURIComponent, decodeURIComponent, escape, unescape,
    Date: date || Date,
    atob: (s) => decodeURIComponent(Array.from(browserAtob(s), (c) => '%' + c.charCodeAt(0).toString(16).padStart(2, '0')).join('')),
    btoa: (s) => browserBtoa(s),
    TextEncoder, TextDecoder, URL, URLSearchParams, setTimeout, clearTimeout,
  };
  ctx.window = ctx; ctx.globalThis = ctx; ctx.self = ctx;
  ctx.localStorage = {
    _d: {},
    getItem(k) { return Object.prototype.hasOwnProperty.call(this._d, k) ? this._d[k] : null; },
    setItem(k, v) { this._d[k] = String(v); },
    removeItem(k) { delete this._d[k]; },
  };
  ctx.document = baseDocument(elements);
  ctx.navigator = { userAgent: 'node-oracle' };
  if (ksu !== undefined) ctx.ksu = ksu;
  if (theme !== undefined) ctx.MVTheme = theme;
  vm.createContext(ctx);
  return ctx;
}

// Inject an export line at the end of an IIFE (before the final `})();`).
function injectIifeExports(src, line) {
  const idx = src.lastIndexOf('})();');
  if (idx < 0) throw new Error('IIFE tail not found');
  return src.slice(0, idx) + '    ' + line + '\n' + src.slice(idx);
}

// ---------------------------------------------------------------------------
// 1. i18n (t, detectSystemLanguage, resolveLanguage from main.js)
// ---------------------------------------------------------------------------
function buildI18nFixtures() {
  const main = read('main.js');
  const i18nSrc = read('i18n.js');
  const ctx = makeWebContext();
  vm.runInContext('let currentLang = "en"; let advSettings = {};', ctx);
  vm.runInContext(i18nSrc, ctx, { filename: 'i18n.js' });
  ctx.__fn_t = vm.runInContext('(' + findFunction(main, 't') + ')', ctx);
  ctx.__fn_detect = vm.runInContext('(' + findFunction(main, 'detectSystemLanguage') + ')', ctx);
  ctx.__fn_resolve = vm.runInContext('(' + findFunction(main, 'resolveLanguage') + ')', ctx);
  ctx.detectSystemLanguage = ctx.__fn_detect; // resolveLanguage() calls it by name

  function callT(lang, key, vars) {
    ctx.__lang = lang; ctx.__key = key; ctx.__vars = vars || {};
    return vm.runInContext('currentLang = __lang; __fn_t(__key, __vars)', ctx);
  }
  function callDetect(list) {
    ctx.__nav = { languages: list };
    return vm.runInContext('navigator.languages = __nav.languages; __fn_detect()', ctx);
  }
  function callResolve(explicit, list) {
    ctx.__nav = { languages: list };
    ctx.__explicit = explicit;
    return vm.runInContext('advSettings = (__explicit == null ? {} : { lang: __explicit }); navigator.languages = __nav.languages; __fn_resolve()', ctx);
  }

  const vars = [
    ['version', '7.1.7'], ['current', '7.1.6'], ['code', 177], ['count', 3], ['percent', 42],
    ['error', 'offline'], ['name', 'Node A'], ['path', '/sdcard/MagicV2Ray/x.zip'], ['reason', 'boom'],
    ['scopes', 'DNS, Hosts'], ['n', 0], ['used', '1.2 GB'], ['total', '10 GB'], ['up', '1 MB/s'],
    ['down', '2 MB/s'], ['iface', 'wlan0'], ['tag', 'proxy'], ['outbound', 'direct'],
  ];
  const translate = [];
  const keys = ['tab_dashboard', 'update_available', 'update_modal_sub', 'sio_confirm_import', 'exclude_count', 'toast_export_logs_ok', 'apk_dl_progress', 'no_such_key_{v}', '', 'warn_plain_vless'];
  // (An unsupported currentLang would throw in the JS `t`; the app never sets
  // one, and the Rust port falls back to English for that non-contract case.)
  const langs = ['en', 'zh', 'zh-tw', 'vi', 'ru'];
  for (const lang of langs) {
    for (const key of keys) {
      const v = key === 'no_such_key_{v}' ? [['v', 'X']] : key === 'warn_plain_vless' ? [['name', 'N']] :
        key === 'update_available' ? [['version', '7.1.7'], ['current', '7.1.6']] :
        key === 'update_modal_sub' ? [['version', '7.1.7'], ['code', 177]] :
        key === 'sio_confirm_import' ? [['scopes', 'DNS, Hosts']] :
        key === 'exclude_count' ? [['count', 3]] :
        key === 'toast_export_logs_ok' ? [['path', '/sdcard/x.zip']] :
        key === 'apk_dl_progress' ? [['percent', 42]] : [];
      translate.push({ lang, key, vars: v, expected: callT(lang, key, Object.fromEntries(v)) });
    }
  }
  // replace-pattern quirks, ordering, repeated placeholders, missing vars
  const quirkCases = [
    ['update_failed', [['error', 'cost $$5 $& $1 $<x> $']]],
    ['update_failed', [['error', "A$`|$'"]]],
    ['update_failed', [['error', '{error}']]],
    ['update_failed', [['error', 'first'], ['error', 'second']]], // object keys unique -> only last? built from array -> last wins
    ['warn_plain_vless', [['name', "a'b\"c"]]],
    ['exclude_count', [['count', 0]]],
    ['exclude_count', [['count', '3']]],
    ['exclude_count', [['count', null]]],
    ['exclude_count', [['count', true]]],
    ['exclude_count', [['zzz', 'x']]],
    ['toast_export_logs_ok', [['path', "a\nb\tc"]]],
  ];
  for (const [key, v] of quirkCases) {
    // build the variables object the way JS call sites do (object literal keys, last wins)
    const obj = {};
    for (const [k, val] of v) obj[k] = val;
    // Object.keys() order: integer-like keys first, then insertion order.
    const entries = Object.keys(obj).map((k) => [k, obj[k]]);
    translate.push({ lang: 'en', key, vars: entries, expected: callT('en', key, obj) });
  }
  // Every language table entry of a few keys to make sure all 5 tables are wired.
  for (const key of ['confirm_ok', 'tab_about', 'about_tagline']) {
    for (const lang of ['en', 'zh', 'zh-tw', 'vi', 'ru']) translate.push({ lang, key, vars: [], expected: callT(lang, key, {}) });
  }

  const detectCases = [
    ['vi-VN', 'en-US'], ['de-DE', 'ru-RU', 'en'], ['zh-TW', 'en'], ['zh_HK'], ['zh-MO'], ['zh-Hant-CN'],
    ['zh-CN', 'zh-TW'], ['zh-SG'], ['zh'], ['zh-Hans-TW'], ['zh-Hans-CN'], ['ja-JP', ''], [], ['EN-us'], ['ru'],
  ];
  const detect = detectCases.map((list) => {
    const explicitList = [null, 'vi', 'zh-tw', 'de', '', 'system'];
    const detected = callDetect(list);
    const resolvers = explicitList.map((explicit) => ({ explicit, resolved: callResolve(explicit, list) }));
    const explicit = null;
    return { list, detected, resolvers, resolved: callResolve(null, list), explicit };
  });

  // sanity: all tables same keys
  const table = vm.runInContext('i18n', ctx);
  const enKeys = Object.keys(table.en);
  for (const lang of Object.keys(table)) {
    if (Object.keys(table[lang]).length !== enKeys.length) throw new Error('i18n key count mismatch: ' + lang);
  }
  if (enKeys.length !== 1001) throw new Error('unexpected i18n key count ' + enKeys.length);

  writeFixture('i18n.json', { translate, detect });
}

// ---------------------------------------------------------------------------
// 2. updatecheck / 3. exportlogs / 4. settingsio
// ---------------------------------------------------------------------------
function makeVarsContext({ elements = {}, ksu = undefined, date = undefined } = {}) {
  const ctx = makeWebContext({ elements, ksu, date });
  vm.runInContext(read('helper.js'), ctx, { filename: 'helper.js' });
  vm.runInContext(read('i18n.js'), ctx, { filename: 'i18n.js' });
  vm.runInContext(read('vars.js'), ctx, { filename: 'vars.js' });
  // browser globals the reference scripts call at runtime
  ctx.__toasts = [];
  ctx.showToast = (msg, kind) => { ctx.__toasts.push({ msg, kind }); };
  return ctx;
}

function buildUpdatecheckFixtures() {
  const src = injectIifeExports(
    read('updatecheck.js'),
    'globalThis.__uc = { esc, inline, markdown, safeUrl, tok, parse, newer, loadInfoText: null };'
  );
  const ksu = { checkUpdate() {}, getUpdateInfo() { return '{}'; } };
  const ctx = makeWebContext({ ksu });
  vm.runInContext(src, ctx, { filename: 'updatecheck.js' });
  const uc = ctx.__uc;
  if (!uc) throw new Error('updatecheck exports missing');

  const markdownInputs = [
    '', 'plain text', '# Title\n\nHello **world**.\nline two', '### H3\n#### H4\n##### H5\n###### H6\n####### H7',
    '- one\n- two\n  * nested\n1. first\n2. second\n- back', 'para\n- item\npara2\n\n1. a\n\n  2. b\nend',
    'line\r\nwith crlf\r\n\r\n- item\r\n', '#NoSpace\n#\tTab\n#   \n# trail  ', '1.x\n- \n+ y',
    '## **Bold** `code` [link](https://x) ![img](https://x/i.png)',
    '<script>alert("x")</script> & <b>raw</b>', '> quote? not special\n---\n3.14 is not a list',
    '10. ten\n11. eleven\n- bullet\nno space\n*em*', '`` empty code``\n`a` `b`\n**x**__y__**z**',
    '![alt](http://a/b(c))\n[a [b]](u)\n**[l](u)**', '  indented\n\t- tab bullet\n\t\t1. tab ordered',
    'a\rb\n---\r\n- c', '|table|row|\n|--|--|', 'https://example.com/__init__/a_b_c',
  ];
  const markdown = markdownInputs.map((input) => ({ input, expected: uc.markdown(input) }));
  const inlineInputs = [
    '`code`', '`a < b` and **bold** or __bold2__', 'see [docs](https://x.y) and ![img](https://x/i.png)',
    '<script>alert(1)</script>', '**[link](https://x)**', '`**x**`', '**a*', '``', '[a](b', '**$& $1**',
    '`` empty``', '`a``b`', '__a_b__', '***triple***', '**a** **b**', 'x__y__z', '[a](b)(c)', '![]()',
    'a & b < c > d " e', "'single'", '`unclosed', '**unclosed', 'a**b**c', ' esc &amp; ',
  ];
  const inline = inlineInputs.map((input) => ({ input, expected: uc.inline(input) }));
  const escInputs = ['', 'plain', 'a&b<c>d"e', "'", '&lt;', '&', '<', '>', '"', 'a&amp;b'];
  const esc = escInputs.map((input) => ({ input, expected: uc.esc(input) }));
  const safeInputs = ['https://example.com/a.apk', 'HTTPS://EXAMPLE.COM/x', 'http://example.com', 'https://', 'https://a b',
    "https://a'b", 'https://a"b', ' https://a', 'https://a\nb', 'https://a\tb', 'javascript:alert(1)', '',
    'https://example.com/path?x=1&y=2#frag', 'https://例子.测试/路径', 'https://a\u00a0b', 'https://a\u2028b', 'ftp://x'];
  const safeUrl = safeInputs.map((input) => ({ input, expected: uc.safeUrl(input) }));
  const tokInputs = [{ versionCode: 176, version: '7.1.7' }, { versionCode: 176 }, { version: 'x' }, { versionCode: null, version: false },
    { versionCode: 1.5, version: true }, { versionCode: '176', version: 'a:b' }, {}];
  const tok = tokInputs.map((input) => ({ input, expected: uc.tok(input) }));
  writeFixture('updatecheck.json', { markdown, inline, esc, safeUrl, tok });
}

function makeTabEls() {
  const elements = {};
  const h4 = (text, attrs = {}) => new FakeEl('h4', { textContent: text, attrs });
  // ---- Traffic settings tab: two groups, several control kinds
  const box1 = new FakeEl('div', {});
  box1._h4 = h4('Traffic settings');
  const box2 = new FakeEl('div', {});
  box2._h4 = h4('custom group title', { 'data-i18n': 'lbl_loglevel' });
  const tab1 = new FakeEl('div', { id: 'tab-settings' });
  const mkRow = (tab, box, label, controls, labelKind = 'h4') => {
    const row = new FakeEl('div', {});
    row._closestBox = box;
    if (labelKind === 'h4') row._h4 = label;
    else if (labelKind === 'span') row._labelSpan = label;
    else if (labelKind === 'i18n') row._labelI18n = label;
    else if (labelKind === 'label') row._label = label;
    for (const c of controls) c.parentElement = row;
    row._controls = controls;
    row.parentElement = box;
    return row;
  };
  const h4Label = (key, fallback) => {
    const el = h4(fallback || key, { 'data-i18n': key });
    return el;
  };
  const rows1 = [];
  rows1.push(mkRow(tab1, box1, h4Label('lbl_loglevel', 'Log level'), [
    new FakeEl('select', { tagName: 'SELECT', id: 'set-loglevel', name: 'loglevel', value: 'info',
      options: [{ textContent: 'Info', value: 'info', getAttribute: () => 'opt_info' }, { textContent: 'Debug', value: 'debug', getAttribute: () => null }], selectedIndex: 0 })], 'h4'));
  rows1.push(mkRow(tab1, box1, h4Label('lbl_sniffing', 'Sniffing'), [
    new FakeEl('input', { type: 'checkbox', id: 'set-sniffing', checked: true })], 'h4'));
  rows1.push(mkRow(tab1, box1, h4Label('lbl_routeonly', 'Route only'), [
    new FakeEl('input', { type: 'checkbox', id: 'set-routeonly', checked: false, disabled: true })], 'h4'));
  rows1.push(mkRow(tab1, box1, new FakeEl('span', { textContent: 'Domain strategy', attrs: { 'data-i18n': 'lbl_domain_strategy' } }), [
    new FakeEl('select', { id: 'set-ds', value: 'AsIs', options: [{ textContent: 'AsIs (default)', value: 'AsIs', getAttribute: () => null }], selectedIndex: 0 }),
    new FakeEl('input', { type: 'radio', id: 'radio-a', name: 'r', checked: true }),
    new FakeEl('input', { type: 'radio', id: 'radio-b', name: 'r', checked: false })], 'span'));
  const hiddenRow = new FakeEl('div', {}); hiddenRow.style = { display: 'none' };
  rows1.push(mkRow(tab1, box2, new FakeEl('span', { textContent: 'Fallback label' }), [
    new FakeEl('textarea', { id: 'set-extra', name: 'extra', value: 'line1\nline2\r\nline3', hidden: false })], 'label'));
  rows1[4].parentElement = hiddenRow; // hidden ancestor
  const boxRow = mkRow(tab1, box2, h4Label('lbl_mtu', 'MTU'), [
    new FakeEl('input', { type: 'text', id: 'set-mtu', name: 'mtu', value: '' })], 'h4');
  boxRow.parentElement = box2;
  rows1.push(boxRow);
  const longRow = mkRow(tab1, box2, new FakeEl('span', { textContent: '  Long   value  ' }), [
    new FakeEl('textarea', { id: '', name: '', value: 'x'.repeat(305) + '\nsecond line' })], 'float');
  // 'float' labelKind leaves no label element -> falls back to id/name/(unnamed)
  rows1.push(longRow);
  const unnamedRow = mkRow(tab1, box2, null, [
    new FakeEl('input', { type: 'text', id: '', name: '', value: 'abc' }),
    new FakeEl('input', { type: 'text', id: 'named-2', name: 'nm', value: 'z' })], 'none');
  rows1.push(unnamedRow);
  tab1._rows = rows1;
  tab1._controls = [];
  elements['tab-settings'] = tab1;

  // ---- Network settings tab: one group without h4 -> General, hidden style & hidden attr
  const tab2 = new FakeEl('div', { id: 'tab-network' });
  const boxNoH4 = new FakeEl('div', {});
  const rows2 = [];
  const r1 = mkRow(tab2, boxNoH4, new FakeEl('label', { textContent: 'Enable IPv6', attrs: { 'data-i18n': 'lbl_enableipv6' } }), [
    new FakeEl('input', { type: 'checkbox', id: 'net-ipv6', checked: false })], 'i18n');
  rows2.push(r1);
  const r2 = new FakeEl('div', { hidden: true });
  rows2.push(mkRow(tab2, r2, new FakeEl('label', { textContent: 'MTU label' }), [
    new FakeEl('input', { type: 'text', id: 'net-mtu', value: '1350', style: { display: 'none' } })], 'label'));
  rows2[1]._closestBox = boxNoH4;
  // sibling controls in one row (multi-control name gets <id>)
  rows2.push(mkRow(tab2, boxNoH4, new FakeEl('label', { textContent: 'Ports' }), [
    new FakeEl('input', { type: 'text', id: 'p1', value: '1080' }),
    new FakeEl('input', { type: 'text', id: 'p2', value: '1081' })], 'h4'));
  tab2._rows = rows2;
  elements['tab-network'] = tab2;
  elements['about-version'] = new FakeEl('span', { textContent: '7.1.6' });
  return elements;
}

function fixedDateClass() {
  return class FakeDate {
    constructor(...args) { this.args = args; }
    toString() { return 'Mon Dec 21 2026 12:00:00 GMT+0000 (UTC)'; }
    toISOString() { return '2026-12-21T12:00:00.000Z'; }
    static now() { return 1797854400000; }
  };
}

function makeExportContext({ elements = makeTabEls(), theme = { theme: 'dark', color: 'custom', seed: '#6750A4', bgTheme: false, bgDim: 35 } } = {}) {
  const src = injectIifeExports(
    read('exportlogs.js'),
    'globalThis.__el = { maskText, maskUri, countByScheme, buildSessionText, sessionDiff, buildConfigText, buildSettingsText, describeTab, controlValue, enText, isHiddenWithin };'
  );
  const ctx = makeVarsContext({ elements, date: fixedDateClass() });
  ctx.MVTheme = { get: () => theme };
  vm.runInContext(src, ctx, { filename: 'exportlogs.js' });
  return ctx;
}

function buildExportlogsFixtures() {
  const ctx = makeExportContext();
  const el = ctx.__el;
  if (!el) throw new Error('exportlogs exports missing');

  // ---- maskText
  const maskTextInputs = [
    '', 'plain', 'id=11111111-2222-3333-4444-555555555555 ok', 'AABBCCDD-EEFF-0011-2233-445566778899',
    '1111111-2222-3333-4444-555555555555', 'zzzzzzzz-2222-3333-4444-555555555555',
    '11111111-2222-3333-4444-55555555555522222222-3333-4444-5555-666666666666',
    'aaaa1111-2222-3333-4444-55555555555g', 'x 01234567-89ab-cdef-0123-456789abcdef y 01234567-89ab-cdef-0123-456789abcdef',
  ];
  const maskText = maskTextInputs.map((input) => ({ input, expected: el.maskText(input) }));

  // ---- maskUri
  const UUID = '11111111-2222-3333-4444-555555555555';
  const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
  const maskUriInputs = [
    '', '   ', `vless://${UUID}@example.com:443?security=tls&sni=example.com&type=ws#name`,
    `trojan://p%40ss@example.com:443?security=tls&password=secret&token=abc&ok=1#T`,
    `vmess://${b64(JSON.stringify({ v: '2', ps: 'n', add: 'x.com', port: '443', id: UUID, uuid: 'abc', aid: '0', note: UUID }))}`,
    `vmess://${b64(JSON.stringify({ v: '2', ps: 'n', add: UUID }))}`,
    `vmess://${b64('[1,2,"' + UUID + '"]')}`,
    'vmess://!!!notbase64', `vmess://${b64('not json')}`, `vmess://${b64('"just a string"')}`, `vmess://${b64('null')}`,
    `ss://${b64('aes-256-gcm:pass@1.2.3.4:8388')}#My%20SS`,
    `ss://${b64('aes-256-gcm:pass@1.2.3.4:8388')}`,
    `ss://${b64('aes-256-gcm:pass@1.2.3.4:8388')}#frag#ment`,
    `ss://${b64('chacha20:secret@host:1')}?plugin=x#p`,
    `ss://${b64('no-at-sign')}#x`, 'ss://short#x',
    `vless://${UUID}@[2001:db8::1]:443?security=tls&sid=${UUID}&headerType=http#V6`,
    `vless://${UUID}@example.com:443?security=reality&pbk=PUBKEY&spx=%2F&auth-str=abc&private-key=pk&pwd=p&pass=pa&auth=a&key=k&psk=ps&secretkey=sk&secret=s&id=i&sid=s&uuid=u&PASSWORD=up&Token=tok&privateKey=cam&private_key=snake&Ok=keep&flag=1#frag`,
    'https://user:pass@example.com/path?a=1&token=x#frag',
    'HtTpS://user@host/x?id=1',
    'socks://dXNlcjpwYXNz@1.2.3.4:1080#s',
    `tuic://${UUID}:pass@host:443?congestion_control=bbr#t`,
    'vless://@host:443', 'vless://host:443', `vless://${UUID}@host:443?x=1&y=${UUID}`,
    `chain://localhost/?hopList=${encodeURIComponent(JSON.stringify([`vless://${UUID}@a.com:443?security=tls#A`, `trojan://pass@b.com:443?security=tls#B`]))}`,
    'chain://localhost/?hop1=vless%3A%2F%2Fu%40a.com%3A80&hop2=',
    'CHAIN://localhost/?hopList=' + encodeURIComponent(JSON.stringify([`vless://${UUID}@a.com:80#A`])),
    'chain://localhost/?hopList=notjson',
    'prefix chain://localhost/?hopList=[]',
    'http://h/x?token=1?b=2&ok=3', 'http://h/x?badkey%20space=1&token%0A=2',
  ];
  // helper.js functions needed by maskUri are on ctx: parseChainHops, tryDecodeBase64, etc.
  const maskUri = maskUriInputs.map((input) => ({ input, expected: el.maskUri(input) }));

  // ---- countByScheme
  const profCases = [
    null,
    {},
    { main: { nodes: [{ rawUri: 'vless://a@b:1' }, { rawUri: 'VLESS://x' }, { rawUri: 'vmess://abc' }, { rawUri: 'ss://xyz#n' }, { rawUri: 'trojan://p@h:443' }, { rawUri: '' }, { rawUri: 123 }, { name: 'no uri' }] }, empty: {}, nums: { nodes: [{ rawUri: 'hy2://x' }, { rawUri: '123://x' }, { rawUri: 'other' }, { rawUri: 'Hysteria2://y' }, { rawUri: '   ' }] } },
    { a: { nodes: [{ rawUri: 'freedom://direct' }, { rawUri: 'chain://localhost/?hopList=%5B%5D' }, { rawUri: 'pgroup://g1' }] } },
    { '10': { nodes: [{ rawUri: 'vless://x' }] }, '2': { nodes: [{ rawUri: 'trojan://x' }] }, a: { nodes: [{ rawUri: '123://x' }] }, b: { nodes: [{ rawUri: '45://x' }] } },
    [ { nodes: [{ rawUri: 'vless://x' }] }, { nodes: [{ rawUri: 'ss://y' }] } ],
    'ab', 5,
  ];
  const countByScheme = profCases.map((input) => {
    ctx.__prof = input;
    const r = vm.runInContext('__el.countByScheme(__prof)', ctx);
    return { input, expected: { cats: r.cats, nodes: r.nodes, by: Object.keys(r.by).map((k) => [k, r.by[k]]) } };
  });

  // ---- sessionDiff
  const diffCases = [
    { user: { a: 1, customHosts: 'x', 10: 'ten', 2: 'two', nested: { x: 1, b: 2 }, long: 'x', gone: true }, eff: { a: 2, customHosts: 'y', 10: 'ten', 2: 'changed', nested: { b: 2, x: 1 }, long: 'y'.repeat(400), added: [1, 2] } },
    { user: { a: 1 }, eff: null },
    { user: { a: 1 }, eff: { a: 1 } },
    { user: {}, eff: { customHosts: 'z', b: undefined } },
    { user: { arr: [1, undefined, null] }, eff: { arr: [1, null, null] } },
    { user: { s: 'héllo😀' }, eff: { s: 'héllo😀'.repeat(80) } },
  ];
  const sessionDiff = diffCases.map(({ user, eff }) => {
    ctx.__u = user; ctx.__e = eff === undefined ? undefined : eff;
    const out = vm.runInContext('__el.sessionDiff(__u, __e)', ctx);
    return { user, eff, expected: out };
  });

  // ---- buildSessionText
  const sessCases = [
    { state: { active: true, name: 'st-name', callerLabel: 'st-caller', caller: 'com.st', sections: ['a'], startedAt: 123, wasRunning: 1 }, meta: {} },
    { state: { active: true, name: '', sections: [], wasRunning: false }, meta: { callerLabel: 'App X', caller: 'com.x', source: 'deep-link', name: 'My Session', nodeFromApp: true, sections: ['dns', 'exclude'] } },
    { state: { active: true, name: 'state-name', startedAt: 123, wasRunning: true }, meta: { name: 'meta-name', nodeFromApp: false, sections: ['a', 'b'], caller: 'com.y' } },
    { state: { active: true, startedAt: 0 }, meta: { callerLabel: 'L', caller: 42, source: { weird: 1 } } },
    { state: { active: true }, meta: { sections: [null, 'x', 3] } },
  ];
  const buildSessionText = sessCases.map((session) => {
    ctx.__sess = session;
    const started = session.state.startedAt ? 'Mon Dec 21 2026 12:00:00 GMT+0000 (UTC)' : '(unknown)';
    return { session, started, expected: vm.runInContext('__el.buildSessionText(__sess)', ctx) };
  });

  // ---- buildConfigText
  const groupNodes = [
    { id: 'n1', rawUri: `vless://${UUID}@a.com:80#A`, name: 'A' },
    { id: 'n2', rawUri: `trojan://pass@b.com:80#B`, name: 'B' },
    { id: 'n3', rawUri: 'ss://' + b64('aes-256-gcm:pass@c.com:1') + '#C', name: 'C' },
  ];
  const profiles = {
    Manual: { nodes: [
      { id: 'node1', name: 'Node One', rawUri: `vless://${UUID}@example.com:80?type=tcp#One` },
      { id: 'node2', address: 'addr.example', rawUri: `trojan://pass@addr.example:80#Two` },
      { id: 'node3', name: 'Plain Trojan', rawUri: 'trojan://pass@t.example:80#T' },
      { id: 'node4', name: 'Chain', rawUri: 'chain://localhost/?hopList=' + encodeURIComponent(JSON.stringify([`vless://${UUID}@a.com:80#A`, `trojan://p@b.com:443?security=tls#B`])) },
      { id: 'node5', name: 'PG', rawUri: 'pgroup://g1' },
      { id: 'node6', name: 'Missing PG', rawUri: 'pgroup://nope' },
      { id: 7, name: 99, rawUri: 123 },
      { id: 'node8', name: '', address: '', rawUri: '' },
      { id: 'node9', name: 'VMess', rawUri: `vmess://${b64(JSON.stringify({ v: '2', ps: 'n', add: 'x.com', port: '443', id: UUID }))}` },
    ] },
    'Cat:Colon': { nodes: [{ id: 'node1', name: 'Other', rawUri: 'vless://x@y:1' }] },
  };
  const groups = {
    g1: { id: 'g1', name: 'Group One', members: ['n1', 'n2', 'n3'] },
    g2: { id: 'g2', members: ['n1', 'n2'] },
    g3: { id: 'g3' },
  };
  ctx._findPolicyGroup = (id) => groups[id] || null;
  ctx._policyGroupNodes = (g) => (g.members || []).map((id) => groupNodes.find((n) => n.id === id)).filter(Boolean);
  ctx.__extGroups = {
    'policygroup://ext1': ['vless://a@ext.example:80#E1', 'trojan://p@ext.example:443?security=tls#E2'],
    'policygroup://missing': null,
  };
  ctx._extParsePolicyGroup = (uri) => {
    const m = ctx.__extGroups[uri];
    return m ? { members: m } : null;
  };
  const configCases = [];
  for (const activeConfig of [null, '', 'Manual:node1', 'Manual:node2', 'Manual:node3', 'Manual:node4', 'Manual:node5', 'Manual:node6', 'Manual:7', 'Manual:node8', 'Manual:node9', 'Missing:node1', 'Cat:Colon:node1', 'Manual:node1:extra', 'nocolon', 'Manual:missing']) {
    configCases.push({ profiles, activeConfig, sess: null });
  }
  const cfgSessions = [
    null,
    { state: { name: 'State Name', startedAt: 123, wasRunning: true }, meta: { rawUri: `vless://${UUID}@sess.example:443?security=tls#S`, name: 'Session Node', callerLabel: 'Caller App', nodeFromApp: true, sections: ['dns'] }, settings: null, overrideExclude: [], sessionExclude: [] },
    { state: {}, meta: { rawUri: 'policygroup://ext1', callerLabel: 'X', nodeFromApp: false }, settings: null, overrideExclude: [], sessionExclude: [] },
    { state: { name: 'S' }, meta: { rawUri: 'POLICYGROUP://ext1', name: 'PG sess' }, settings: null, overrideExclude: [], sessionExclude: [] },
    { state: { name: 'S' }, meta: {}, settings: null, overrideExclude: [], sessionExclude: [] },
    { state: { name: 'S' }, meta: { rawUri: 'policygroup://missing' }, settings: null, overrideExclude: [], sessionExclude: [] },
    { state: { name: 'S' }, meta: { rawUri: '' }, settings: null, overrideExclude: [], sessionExclude: [] },
  ];
  for (const sess of cfgSessions) {
    configCases.push({ profiles, activeConfig: 'Manual:node1', sess });
    configCases.push({ profiles, activeConfig: 'Manual:node5', sess });
  }
  const buildConfigText = configCases.map(({ profiles: p, activeConfig, sess }) => {
    ctx.__p = p; ctx.__ac = activeConfig; ctx.__sess = sess;
    vm.runInContext('profiles = __p; activeConfig = __ac;', ctx);
    const expected = vm.runInContext('__el.buildConfigText(__sess)', ctx);
    return { profiles: p, activeConfig, groups, groupNodes, extPolicyGroups: ctx.__extGroups, sess, expected };
  });

  // ---- describeTab -> tab lines + buildSettingsText
  const trafficTab = vm.runInContext('__el.describeTab("tab-settings")', ctx);
  const networkTab = vm.runInContext('__el.describeTab("tab-network")', ctx);
  const missingTab = vm.runInContext('__el.describeTab("tab-missing")', ctx);
  if (JSON.stringify(missingTab) !== JSON.stringify(['(tab not found: tab-missing)'])) throw new Error('describeTab missing tab mismatch');

  const baseAdv = {
    loglevel: 'info', sniffing: true, routeOnly: false, queryStrategy: 'UseIPv4', localDns: true,
    networkMode: 0, allowTether: true, rootEngine: 'tun', mtu: 1350, lanProxyCidrs: ' 10.0.0.0/8  192.168.0.0/16 ',
    excludeApps: true, excludeAutoApply: false, proMode: false,
    routingRules: [
      { domain: 'example.com', outboundTag: 'proxy', enabled: true, remarks: 'Rule one' },
      { ip: 'geoip:private', port: '53', network: 'tcp,udp', outboundTag: 'direct', enabled: false },
      { sourceIP: '192.168.0.0/16', sourcePort: '1-65535', protocol: 'bittorrent', outboundTag: 'block', remarks: '', enabled: true },
      { domain: 'a'.repeat(130) + ',b', enabled: true },
      { enabled: true, remarks: null, outboundTag: '' },
      { domain: 'x', enabled: 0 },
      null, 'truthy-string-rule',
    ],
    policyGroups: [{ id: 'g1' }, { id: 'g2' }],
    customHosts: '1.2.3.4 a.com\n5.6.7.8 b.com\n',
    lang: 'vi', policyX: 1, flag: true, nested: { b: 2, a: [1, 2] }, 10: 'ten', 2: 'two',
  };
  const baseProfiles = {
    Manual: { nodes: [{ rawUri: 'vless://a@b:1' }, { rawUri: 'vless://x@y:2' }, { rawUri: 'trojan://p@h:3' }, { rawUri: 'trojan://q@h:4' }] },
    Sub: { nodes: [{ rawUri: 'vmess://abc' }, { rawUri: 'ss://def' }] },
  };
  const sessVariants = [
    null,
    { state: { active: true, name: 'Sess', callerLabel: 'App', caller: 'com.app', sections: ['dns', 'exclude'], startedAt: 123, wasRunning: true },
      meta: { callerLabel: 'Meta App', caller: 'com.meta', source: 'deep-link', name: 'Meta Name', nodeFromApp: true, sections: ['dns', 'exclude'] },
      settings: { ...baseAdv, mtu: 1400, loglevel: 'debug', sniffing: false, customHosts: 'different', dnsDisableCache: true },
      overrideExclude: ['com.override.one'], sessionExclude: ['com.session.two', 'com.override.one'] },
    { state: { active: true, name: 'Sess2', startedAt: 0, wasRunning: false },
      meta: { sections: ['exclude'] },
      settings: { ...baseAdv, excludeAutoApply: true, lanProxyCidrs: '' },
      overrideExclude: [], sessionExclude: ['com.session.three'] },
    { state: { active: true, name: 'Sess3' }, meta: {}, settings: null, overrideExclude: ['com.o'], sessionExclude: [] },
    { state: { active: true, name: 'Sess4' }, meta: {}, settings: { ...baseAdv, routingRules: [], policyGroups: [] }, overrideExclude: [], sessionExclude: [] },
    { state: { active: true, name: 'Sess5' }, meta: {}, settings: null, overrideExclude: [], sessionExclude: [] },
  ];
  const themeVariants = [
    { theme: 'dark', color: 'custom', seed: '#6750A4', bgDim: 35 },
    { theme: 'light', color: 'default' },
    { theme: 'system', color: 'system', seed: '#006E1C' },
    {},
  ];
  const advVariants = [
    baseAdv,
    { ...baseAdv, lanProxyCidrs: '', customHosts: '', routingRules: [], policyGroups: [], excludeApps: false, excludeAutoApply: true, proMode: true },
    { ...baseAdv, lanProxyCidrs: 123, customHosts: 456, routingRules: 'not-array', policyGroups: {}, lang: 'en' },
  ];
  const settingsCases = [];
  for (let i = 0; i < advVariants.length; i++) {
    for (let j = 0; j < sessVariants.length; j++) {
      if (i > 0 && j > 0) continue; // keep the corpus focused
      const adv = advVariants[i], sess = sessVariants[j], theme = themeVariants[(i + j) % themeVariants.length];
      ctx.__adv = adv; ctx.__prof = baseProfiles;
      ctx.MVTheme = { get: () => theme };
      vm.runInContext('advSettings = __adv; profiles = __prof; currentLang = "vi";', ctx);
      const engineStatus = j % 2 === 0 ? 'running (running)' : '';
      const excludeList = ['com.user.one', 'com.user.two'];
      const expected = vm.runInContext(`__el.buildSettingsText(${JSON.stringify(engineStatus)}, ${JSON.stringify(excludeList)}, ${sess === null ? 'null' : '__sess'})`.replace('__sess', (ctx.__sess = sess, '__sess')), ctx);
      const started = sess && sess.state && sess.state.startedAt ? 'Mon Dec 21 2026 12:00:00 GMT+0000 (UTC)' : '(unknown)';
      settingsCases.push({
        nonRoot: false, advSettings: adv, theme, moduleVersion: '7.1.6', uiLanguage: 'vi', profiles: baseProfiles,
        engineStatus, excludeList, sess, generatedAt: 'Mon Dec 21 2026 12:00:00 GMT+0000 (UTC)', sessionStarted: started,
        trafficTab: j === 0 ? trafficTab : undefined, networkTab: j === 0 ? networkTab : undefined, expected,
      });
    }
  }
  // Fix tab lines for all cases (they don't depend on settings).
  for (const c of settingsCases) { c.trafficTab = trafficTab; c.networkTab = networkTab; }

  writeFixture('exportlogs.json', {
    maskText, maskUri, countByScheme, sessionDiff, buildSessionText, buildConfigText, buildSettingsText: settingsCases,
    describeTab: { trafficTab, networkTab },
  });
}

function buildSettingsioFixtures() {
  const src = injectIifeExports(read('settingsio.js'), 'globalThis.__sio = { classify, advSubset, mergeAdv, validProfiles, parseFile, buildExportRaw: null, SCOPES };');
  const ctx = makeVarsContext();
  vm.runInContext(src, ctx, { filename: 'settingsio.js' });
  const sio = ctx.__sio;
  if (!sio) throw new Error('settingsio exports missing');

  const defaultKeys = Object.keys(vm.runInContext('advSettings', ctx));
  const synthetic = ['lang', 'routingRules', 'policyGroups', 'customHosts', 'excludeApps', 'excludeAutoApply',
    'networkMode', 'allowTether', 'shizuku', 'shizukuShareWifi', 'bypass', 'bypassVpnService', 'bypassVpnServiceX', 'upstreamIface', 'lanProxyCidrs', 'enableIPv6', 'enableIPv6ULA',
    'dns', 'dnsServers', 'queryStrategy', 'hijackDns', 'localDns', 'fakeDnsLocal', 'foreignDns', 'directDns', 'directDnsDomains',
    'DNS', 'NetworkMode', 'bypassX_Y', 'shizukuX_Y', 'trafficX', 'mtu', 'loglevel', '', 'constructor', '__proto__', 'toString'];
  const classify = [...new Set([...defaultKeys, ...synthetic])].map((key) => ({ key, expected: sio.classify(key) }));

  const advForSubset = { mtu: 1350, routingRules: [], customHosts: '', lang: 'vi', dnsDisableCache: true, networkMode: 0, loglevel: 'info', policyGroups: [], excludeApps: false, lang2: 'x', 2: 'two', 10: 'ten' };
  const advSubset = ['profiles', 'traffic', 'network', 'dns', 'routing', 'hosts', 'exclude', 'appearance', 'bogus'].map((scope) => {
    ctx.__adv = advForSubset;
    vm.runInContext('advSettings = JSON.parse(JSON.stringify(__adv));', ctx);
    const r = vm.runInContext(`__sio.advSubset(${JSON.stringify(scope)})`, ctx);
    return { adv: advForSubset, scope, expectedJson: JSON.stringify(r) };
  });
  const themeCases = [
    { bg: true, seed: '#112233', theme: 'dark', bgDim: 35, bgTheme: false, color: 'custom', dpi: 100, extra: 1, bgSeed: '#445566' },
    { color: null, theme: undefined, bgTheme: true },
    {},
    null,
  ];
  const themeSubset = themeCases.map((theme) => {
    ctx.__t = theme;
    // themeSubset isn't IIFE-level in settingsio; it is inline. Test via MVTheme + collect appearance is async; skip direct; use inline expression from source? provide helper replicating THEME_KEYS selection through parse of export? Instead evaluate the exact source function? There is no function. We'll build expected using THEME_KEYS semantics:
    const keys = ['theme', 'color', 'seed', 'bgTheme', 'bgDim'];
    const out = {};
    if (theme) for (const k of keys) if (theme[k] !== undefined) out[k] = theme[k];
    return { theme, expectedJson: JSON.stringify(out) };
  });

  const mergeCases = [
    { scope: 'traffic', initial: { loglevel: 'info', sniffing: true, mtu: 1350, enableIPv6: false, customHosts: '', routingRules: [], lang: 'en', onlyNull: null }, adv: { loglevel: 'debug', sniffing: 'yes', mtu: 1400, enableIPv6: 'true', customHosts: 5, routingRules: [], lang: 'vi', onlyNull: 1, newKey: { a: 1 }, __proto__: { x: 1 }, constructor: 1, prototype: 1 } },
    { scope: 'traffic', initial: { loglevel: 'info', mtu: 1350 }, adv: { mtu: 1400, fragPackets: 5, loglevel: 'warn', 2: 'two', 10: 'ten' } },
    { scope: 'routing', initial: { routingRules: [], policyGroups: 'weird' }, adv: { routingRules: { x: 1 }, policyGroups: { x: 1 } } },
    { scope: 'routing', initial: { routingRules: [], policyGroups: 'weird' }, adv: { routingRules: [{ domain: 'a' }], policyGroups: null } },
    { scope: 'dns', initial: { dnsDisableCache: false, localDns: true }, adv: { dnsDisableCache: null, localDns: 0, directDns: '1.1.1.1', queryStrategy: 'UseIP' } },
    { scope: 'network', initial: { enableIPv6: false, lanProxyCidrs: '' }, adv: { enableIPv6: true, lanProxyCidrs: '10.0.0.0/8', upstreamIface: 'wlan0' } },
    { scope: 'hosts', initial: { customHosts: '' }, adv: { customHosts: '1.2.3.4 a.com' } },
    { scope: 'appearance', initial: { lang: 'en' }, adv: { lang: 'vi', theme: 'dark', color: 'custom' } },
    { scope: 'traffic', initial: { loglevel: 'info' }, adv: null },
    { scope: 'traffic', initial: { loglevel: 'info' }, adv: [1, 2] },
    { scope: 'traffic', initial: { loglevel: 'info' }, adv: 'str' },
    { scope: 'traffic', initial: { loglevel: 'info' }, adv: {} },
  ];
  const mergeAdv = mergeCases.map(({ scope, initial, adv }) => {
    ctx.__init = clone(initial); ctx.__adv = adv;
    vm.runInContext('advSettings = JSON.parse(JSON.stringify(__init));', ctx);
    const count = vm.runInContext(`__sio.mergeAdv(${JSON.stringify(scope)}, __adv)`, ctx);
    const out = vm.runInContext('JSON.stringify(advSettings)', ctx);
    return { scope, initial, adv, expectedCount: count, expectedSettingsJson: out };
  });

  const profileCases = [
    { Manual: { url: null, nodes: [{ id: 'a' }] }, sub: { nodes: [] }, 'bad:name': { nodes: [] }, __proto__: { nodes: [] }, missing_nodes: { url: 'x' }, nodes_not_array: { nodes: 'nope' }, null_cat: null, array_cat: [1, 2], empty_obj: {} },
    {}, [], null, 'x', { a: { nodes: [{ id: 1 }], url: 'u', extra: true } },
  ];
  const validProfiles = profileCases.map((input) => {
    ctx.__p = input;
    const r = vm.runInContext('__sio.validProfiles(__p)', ctx);
    return { input, valid: r !== null, expectedJson: r === null ? null : JSON.stringify(r) };
  });

  const fileCases = [
    { format: 'magic-v2ray-settings', version: 1, exported: '2026-12-21T00:00:00.000Z', scopes: { dns: { adv: {} }, profiles: { profiles: {} }, appearance: {}, exports: [], junk: 'x', traffic: null, network: 5, routing: {} } },
    { format: 'magic-v2ray-settings', scopes: { hosts: {} } },
    { format: 'magic-v2ray-settings', scopes: { unknown: {} } },
    { format: 'magic-v2ray-settings', scopes: null },
    { format: 'magic-v2ray-settings', scopes: 'x' },
    { format: 'magic-v2ray-settings', scopes: [] },
    { format: 'magic-v2ray-settings', scopes: { dns: [] } },
    { format: 'other', scopes: { dns: {} } },
    { scopes: { dns: {} } },
    null, [], 'str', 5,
    { format: 'magic-v2ray-settings', scopes: { exclude: {}, traffic: { adv: { mtu: 1400 } } }, exported: 123 },
  ];
  const parseFile = fileCases.map((value) => {
    const text = typeof value === 'string' ? value : JSON.stringify(value);
    const r = sio.parseFile(text);
    return { text, expected: r ? { have: r.have, exported: r.exported === undefined ? null : r.exported, hasExported: 'exported' in r && r.exported !== undefined } : null };
  });
  parseFile.push({ text: '', expected: null }, { text: 'not json', expected: null });

  writeFixture('settingsio.json', { classify, advSubset, themeSubset, mergeAdv, validProfiles, parseFile });
}

// ---------------------------------------------------------------------------
// 5. theme
// ---------------------------------------------------------------------------
function makeThemeContext({ ksu, getImage = '', appSettings = null, matchMediaDark = false } = {}) {
  const style = { setProperty() {}, removeProperty() {} };
  const ctx = makeWebContext({ ksu });
  ctx.matchMedia = () => ({ matches: matchMediaDark, addEventListener() {} });
  ctx.addEventListener = () => {};
  ctx.document = {
    documentElement: { style, classList: { toggle() {} }, setAttribute() {} },
    addEventListener() {},
    hidden: false,
    getElementById() { return null; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    createElement() { return {}; },
    body: {},
  };
  if (getImage) ctx.localStorage.setItem('mv_bg_image', getImage);
  if (appSettings !== null) ctx.__host = { getAppSettings: () => JSON.stringify(appSettings), setAppSettings() {}, sdk: () => 34 };
  const src = read('theme.js');
  const marker = '    global.MVTheme = {';
  if (!src.includes(marker)) throw new Error('theme.js marker missing');
  const injected = src.replace(marker, '    globalThis.__theme = { sanitize, resolve, paletteFromSeed, paletteFromSystem, buildScheme, hexToLch, lch, rgbToHex, hexToRgb, mix };\n' + marker);
  vm.runInContext(injected, ctx, { filename: 'theme.js' });
  return ctx;
}

function buildThemeFixtures() {
  const ctx = makeThemeContext();
  const T = ctx.__theme;
  const MV = ctx.MVTheme;

  const seeds = ['#006E1C', '#808080', '#6750A4', '#BA1A1A', '#F9A825', '#607D8B', 'bad', '#abc'];
  const paletteTones = [];
  for (const seed of seeds) {
    for (const fn of ['a1', 'a2', 'a3', 'n1', 'n2']) {
      for (const t of [0, 6, 10, 20, 30, 40, 50, 60, 70, 80, 90, 95, 98, 100]) {
        const p = MV.paletteFromSeed(seed);
        paletteTones.push({ seed, fn, tone: t, expected: p[fn](t) });
      }
    }
  }
  const schemeSeeds = ['#006E1C', '#6750A4', '#808080'];
  const schemes = [];
  for (const seed of schemeSeeds) {
    for (const dark of [false, true]) {
      const p = MV.paletteFromSeed(seed);
      const s = MV.buildScheme(p, dark);
      schemes.push({ seed, dark, expectedOrder: Object.keys(s), expectedJson: JSON.stringify(s) });
    }
  }
  const lchCases = [];
  for (const [l, c, h] of [[0, 50, 100], [-3, 50, 100], [100, 50, 100], [105, 20, 300], [40, 0, 0], [80, 5, 140], [80, 90, 140], [50, 48, 300], [70, 120, 30], [25, 30, 200], [99, 5, 0], [1, 5, 0]]) {
    lchCases.push({ l, c, h, expected: T.lch(l, c, h) });
  }
  const hexToLchCases = ['#006E1C', '#808080', '#6750A4', '#FFFFFF', '#000000', '#123456', 'bad', '#abc'].map((hex) => ({ hex, expected: T.hexToLch(hex) }));
  const rgbToHexCases = [[0, 110, 28], [-5, 300, 15.4], [15.5, 16, 255], [15.4, 15.6, 0.5], [NaN, NaN, NaN], [1e9, Infinity, -Infinity], [127.5, 127.49999999999999, -0.4], [-Infinity, NaN, 255]].map((rgb) => ({
    rgb: rgb.map((v) => (Number.isFinite(v) ? v : Number.isNaN(v) ? 'NaN' : v > 0 ? 'Infinity' : '-Infinity')),
    expected: T.rgbToHex(rgb),
  }));
  const hexToRgbCases = ['#006E1C', '006E1C', '##006E1C', '#f', '#1g2', '#+f', '#0x1', '#  f', '#-1', '#FFFFFF', 'bad', ''].map((hex) => {
    const rgb = T.hexToRgb(hex);
    return { hex, expected: rgb.map((v) => (Number.isNaN(v) ? null : v)), nan: rgb.map((v) => Number.isNaN(v)) };
  });

  // system palettes
  const sysCases = [
    { a1: { 0: '#FFFFFF', 10: '#F0F0F0', 50: '#907777', 100: '#808080', 500: '#800000', 1000: '#000000' }, n1: { 0: '#FFFFFF', 50: '#AAAAAA', 100: '#999999', 500: '#444444', 1000: '#000000' } },
    { a1: { 0: '#FFFFFF', 1000: '#000000' }, n1: { 0: '#FFFFFF', 1000: '#000000' }, a2: { 0: '#FFFFFF', 1000: '#0000FF' }, n2: { 0: '#FFFFFF', 1000: '#FF0000' } },
    { a1: { 0: '#FAFAFA', 10: '', 100: '#808080', 1000: '#101010' }, n1: { 0: '#FFFFFF', 1000: '#000000' }, a3: { 0: '#00FF00', 1000: '#000000' } },
    { a1: null, n1: { 0: '#FFFFFF', 1000: '#000000' } },
    { a1: { 0: '#FFFFFF', 1000: '#000000' } },
    {},
  ];
  const sysPalettes = [];
  for (const sys of sysCases) {
    const p = MV.paletteFromSystem(sys);
    const tones = [];
    if (p) for (const fn of ['a1', 'a2', 'a3', 'n1', 'n2']) for (const t of [0, 5, 40, 70, 90, 98, 100]) tones.push({ fn, tone: t, expected: p[fn](t) });
    sysPalettes.push({ sys, valid: !!p, tones });
  }
  const sysInvalid = [{ a1: [], n1: {} }, { a1: 'x', n1: 'y' }].map((sys) => {
    const p = MV.paletteFromSystem(sys);
    return { sys, valid: !!p };
  });

  // sanitize
  const sanitizeCases = [null, undefined, {}, 'x', 5, [], { theme: 'dark' }, { color: 'custom', seed: '#a1b2c3' },
    { theme: 'dark', color: 'custom', seed: '#a1b2c3', bg: true, bgTheme: 1, bgSeed: '#d4e5f6', dpi: '140.4', bgDim: 79.5 },
    { theme: 'blue', color: 'red', seed: '#12345', bg: true, bgTheme: true, bgSeed: 'not', dpi: 59.9, bgDim: -1 },
    { dpi: 60.4 }, { dpi: 60.5 }, { dpi: 59.6 }, { dpi: 500 }, { dpi: 'abc' }, { dpi: null }, { dpi: true }, { dpi: false }, { dpi: '0x64' }, { dpi: [120] }, { dpi: '' }, { dpi: -100 }, { dpi: 199.5 }, { dpi: 200.4 },
    { bgDim: 0 }, { bgDim: 0.4 }, { bgDim: -0.4 }, { bgDim: 100 }, { bgDim: null }, { bgDim: '12.5' }, { bgDim: [7.5] }, { bgDim: true }, { bgDim: undefined }, { bgDim: 0.5 }, { bgDim: 80.5 },
    { seed: '#ABCDEF', bgSeed: '#abcdef', theme: 'light', color: 'system' }, { seed: 123456, bgSeed: 654321 }, { seed: ' #112233 ' }, { bg: 'true', bgTheme: true }];
  const sanitize = sanitizeCases.map((input) => {
    const out = input === undefined ? T.sanitize(undefined) : T.sanitize(input === null ? null : clone(input));
    return { input: input === undefined ? null : input, undefinedInput: input === undefined, expectedJson: JSON.stringify(out), expected: JSON.parse(JSON.stringify(out)) };
  });

  // resolve: fresh context per case so ksu / img / matchMedia are captured once
  const resolveCases = [
    { prefs: { theme: 'system', color: 'default', seed: '#006E1C', bg: false, bgTheme: false, bgSeed: '', dpi: 100, bgDim: 35 }, ksu: null, matchMediaDark: false, img: false },
    { prefs: { theme: 'system', color: 'default', seed: '#006E1C', bg: false, bgTheme: false, bgSeed: '', dpi: 100, bgDim: 35 }, ksu: null, matchMediaDark: true, img: false },
    { prefs: { theme: 'light', color: 'custom', seed: '#6750A4', bg: false, bgTheme: false, bgSeed: '', dpi: 100, bgDim: 35 }, ksu: null, matchMediaDark: true, img: false },
    { prefs: { theme: 'dark', color: 'custom', seed: '#6750A4', bg: false, bgTheme: false, bgSeed: '', dpi: 100, bgDim: 35 }, ksu: null, matchMediaDark: false, img: false },
    { prefs: { theme: 'system', color: 'system', seed: '#006E1C', bg: false, bgTheme: false, bgSeed: '', dpi: 100, bgDim: 35 }, ksu: { sdk: 32 }, matchMediaDark: false, img: false },
    { prefs: { theme: 'system', color: 'system', seed: '#006E1C', bg: false, bgTheme: false, bgSeed: '', dpi: 100, bgDim: 35 }, ksu: { sdk: 33 }, matchMediaDark: false, img: false },
    { prefs: { theme: 'system', color: 'system', seed: '#006E1C', bg: false, bgTheme: false, bgSeed: '', dpi: 100, bgDim: 35 }, ksu: { sdk: 33, getSystemPalette: JSON.stringify({ a1: { 0: '#FFFFFF', 1000: '#000000' }, n1: { 0: '#FFFFFF', 1000: '#000000' } }) }, matchMediaDark: true, img: false },
    { prefs: { theme: 'system', color: 'system', seed: '#006E1C', bg: false, bgTheme: false, bgSeed: '', dpi: 100, bgDim: 35 }, ksu: { sdk: 31, getSystemPalette: JSON.stringify({ a1: { 0: '#FFFFFF', 1000: '#000000' }, n1: { 0: '#FFFFFF', 1000: '#000000' } }) }, matchMediaDark: false, img: false },
    { prefs: { theme: 'system', color: 'system', seed: '#006E1C', bg: false, bgTheme: false, bgSeed: '', dpi: 100, bgDim: 35 }, ksu: { sdk: 33, isSystemNight: true }, matchMediaDark: false, img: false },
    { prefs: { theme: 'system', color: 'system', seed: '#006E1C', bg: false, bgTheme: false, bgSeed: '', dpi: 100, bgDim: 35 }, ksu: { sdk: 33, isSystemNight: false }, matchMediaDark: true, img: false },
    { prefs: { theme: 'system', color: 'default', seed: '#006E1C', bg: true, bgTheme: true, bgSeed: '#808080', dpi: 100, bgDim: 35 }, ksu: null, matchMediaDark: false, img: true },
    { prefs: { theme: 'system', color: 'default', seed: '#006E1C', bg: true, bgTheme: true, bgSeed: '#808080', dpi: 100, bgDim: 35 }, ksu: null, matchMediaDark: false, img: false },
    { prefs: { theme: 'dark', color: 'default', seed: '#006E1C', bg: true, bgTheme: false, bgSeed: '#808080', dpi: 100, bgDim: 35 }, ksu: null, matchMediaDark: false, img: true },
    { prefs: { theme: 'dark', color: 'custom', seed: '#6750A4', bg: true, bgTheme: false, bgSeed: '#808080', dpi: 100, bgDim: 35 }, ksu: null, matchMediaDark: false, img: true },
    { prefs: { theme: 'system', color: 'custom', seed: '#6750A4', bg: false, bgTheme: true, bgSeed: '#808080', dpi: 100, bgDim: 35 }, ksu: null, matchMediaDark: false, img: false },
  ];
  const resolve = resolveCases.map(({ prefs, ksu, matchMediaDark, img }) => {
    let methods = null;
    if (ksu) {
      methods = {};
      if ('sdk' in ksu) methods.sdk = () => ksu.sdk;
      if ('isSystemNight' in ksu) methods.isSystemNight = () => ksu.isSystemNight;
      if ('getSystemPalette' in ksu) methods.getSystemPalette = () => ksu.getSystemPalette;
      // also provide the other optional host methods with neutral values
      if (!('getSystemPalette' in ksu)) methods.getSystemPalette = () => '';
      if (!('isSystemNight' in ksu)) methods.isSystemNight = () => false;
    }
    const c = makeThemeContext({ ksu: methods, getImage: img ? 'data:image/jpeg;base64,AAAA' : '', matchMediaDark });
    const r = c.__theme.resolve(clone(prefs));
    return { prefs, ksu, matchMediaDark, img, expectedJson: JSON.stringify({ dark: r.dark, scheme: r.scheme }) };
  });

  // App settings defaults / MVTheme.get after load
  const defaultGet = makeThemeContext().MVTheme.get();
  writeFixture('theme.json', {
    paletteTones, schemes, lch: lchCases, hexToLch: hexToLchCases, rgbToHex: rgbToHexCases, hexToRgb: hexToRgbCases,
    sysPalettes, sysInvalid, sanitize, resolve, defaultGetJson: JSON.stringify(defaultGet),
  });
}

// ---------------------------------------------------------------------------
// 6. appsettings pure helpers
// ---------------------------------------------------------------------------
function buildAppsettingsFixtures() {
  const src = read('appsettings.js');
  const ctx = makeThemeContext();
  ctx.rgbToHex = ctx.__theme.rgbToHex;
  ctx.hexToRgb = ctx.__theme.hexToRgb;
  const helpers = [findFunction(src, 'hsvToHex'), findFunction(src, 'hexToHsv')]
    .join('\n')
    .replace(/T\.rgbToHex/g, 'rgbToHex')
    .replace(/T\.hexToRgb/g, 'hexToRgb');
  vm.runInContext(helpers + '\nthis.__hsvToHex = hsvToHex; this.__hexToHsv = hexToHsv;', ctx);
  const hsvToHex = ctx.__hsvToHex, hexToHsv = ctx.__hexToHsv;
  vm.runInContext(
    findFunction(src, 'dominantColor')
      .replace(/T\.rgbToHex/g, 'rgbToHex')
      .replace(/hexToHsv\(T\.rgbToHex\(\[r, g, b\]\)\)/g, 'hexToHsv(rgbToHex([r, g, b]))') +
      '\nthis.__dominantColor = dominantColor;',
    ctx
  );
  const dominantColor = ctx.__dominantColor;

  const hsvCases = [];
  for (const [h, s, v] of [[140, 100, 43], [0, 100, 100], [120, 100, 100], [240, 100, 100], [360, 100, 100], [60, 100, 100], [359, 99, 100], [180, 25, 75], [0, 0, 100], [0, 0, 0], [210, 50, 50], [-30, 50, 50], [420, 80, 90], [200, 150, 120], [100, 33.3, 66.7], [300, 0, 50], [NaN, 50, 50], [10, NaN, 50]]) {
    hsvCases.push({ h: Number.isNaN(h) ? null : h, s: Number.isNaN(s) ? null : s, v: Number.isNaN(v) ? null : v, nanH: Number.isNaN(h), nanS: Number.isNaN(s), nanV: Number.isNaN(v), expected: hsvToHex(h, s, v) });
  }
  const hexCases = [];
  for (const hex of ['#406080', '#006E25', '#FF0000', '#00FF00', '#0000FF', '#FFFF00', '#FF00FF', '#FF0040', '#808080', '#000000', '#FFFFFF', '#123456', '#4080BF', 'bad', '#abc', '#12345', '']) {
    const r = hexToHsv(hex);
    hexCases.push({ hex, h: Number.isFinite(r.h) ? r.h : null, s: Number.isFinite(r.s) ? r.s : null, v: Number.isFinite(r.v) ? r.v : null, nan: { h: Number.isNaN(r.h), s: Number.isNaN(r.s), v: Number.isNaN(r.v) } });
  }
  const pixels = (n, r, g, b, a = 255) => Array.from({ length: n }, () => [r, g, b, a]);
  const domCases = [
    { pixels: pixels(100, 200, 30, 30), expected: '' },
    { pixels: pixels(4, 5, 5, 5), expected: '' },
    { pixels: pixels(4, 128, 128, 128), expected: '' },
    { pixels: pixels(3, 255, 255, 255), expected: '' },
    { pixels: [...pixels(6, 20, 40, 200), ...pixels(4, 20, 200, 40)], expected: '' },
    { pixels: [...pixels(2350, 10, 20, 180), ...pixels(2200, 200, 20, 30)], expected: '' },
    { pixels: [], expected: '' },
    { pixels: [...pixels(1, 200, 30, 30), ...pixels(1, 30, 200, 30), ...pixels(1, 30, 30, 200)], expected: '' },
    { pixels: [...pixels(50, 120, 120, 120), ...pixels(50, 0, 0, 0)], expected: '' },
  ];
  for (const c of domCases) {
    const flat = c.pixels.flat();
    const fakeCtx = { getImageData: () => ({ data: flat }) };
    c.expected = dominantColor(fakeCtx, 48, 48);
  }
  writeFixture('appsettings.json', { hsvToHex: hsvCases, hexToHsv: hexCases, dominantColor: domCases });
}

// ---------------------------------------------------------------------------
// U9 shared helpers: fake DOM + base scripts
// ---------------------------------------------------------------------------
function makeFakeDom() {
  function mk(tag) {
    const el = {
      tagName: String(tag || 'div').toUpperCase(),
      style: {}, dataset: {}, attrs: {}, children: [],
      innerHTML: '', textContent: '', value: '', checked: false, disabled: false,
      scrollTop: 0, clientHeight: 600, scrollHeight: 600, _listeners: {},
      classList: {
        _s: new Set(),
        add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
        toggle(c, on) { if (on === undefined) { this._s.has(c) ? this._s.delete(c) : this._s.add(c); } else if (on) this._s.add(c); else this._s.delete(c); },
        contains(c) { return this._s.has(c); },
      },
      appendChild(c) { this.children.push(c); return c; },
      append(...cs) { for (const c of cs) this.children.push(c); },
      addEventListener(ev, fn) { (this._listeners[ev] = this._listeners[ev] || []).push(fn); },
      removeEventListener() {},
      setAttribute(k, v) { this.attrs[k] = String(v); },
      removeAttribute(k) { delete this.attrs[k]; },
      getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
      focus() { this.focused = true; }, select() { this.selected = true; }, showModal() {}, close() {},
      click() { const fns = this._listeners.click || []; if (fns.length) fns.forEach(fn => fn.call(this, { preventDefault() {}, target: this })); else if (typeof this.onclick === 'function') this.onclick({ preventDefault() {}, target: this }); },
      querySelectorAll() { return []; }, querySelector() { return null; }, closest() { return null; },
      remove() {},
    };
    return el;
  }
  const document = {
    readyState: 'complete', hidden: false,
    documentElement: mk('html'), body: mk('body'),
    _els: {},
    getElementById(id) { if (!(this._els[id])) this._els[id] = mk('div'); return this._els[id]; },
    createElement(tag) { return mk(tag); },
    createTextNode(t) { return { textContent: t }; },
    addEventListener() {}, querySelector() { return null; }, querySelectorAll() { return []; },
    execCommand() { return false; },
  };
  return document;
}

function loadBaseScripts(ctx) {
  vm.runInContext(read('helper.js'), ctx, { filename: 'helper.js' });
  vm.runInContext(read('i18n.js'), ctx, { filename: 'i18n.js' });
  vm.runInContext(read('vars.js'), ctx, { filename: 'vars.js' });
  const main = read('main.js');
  vm.runInContext('currentLang = "en";', ctx);
  ctx.t = vm.runInContext('(' + findFunction(main, 't') + ')', ctx);
  return main;
}

function projApp(a) {
  return {
    packageName: a.packageName,
    appLabel: a.appLabel,
    isSystem: !!a.isSystem,
    owner: a.owner === undefined ? null : a.owner,
    users: (a.users || []).map(u => ({ id: String(u.id), name: u.name || '' })),
  };
}

// ---------------------------------------------------------------------------
// 7. excludeapps.js
// ---------------------------------------------------------------------------
function buildExcludeappsFixtures() {
  const dom = makeFakeDom();
  const ctx = makeWebContext({});
  ctx.document = dom;
  loadBaseScripts(ctx);
  ctx.__execs = [];
  ctx.__usersJavaOut = '';
  ctx.__pmOut = '';
  ctx.__execOut = '';
  ctx.execShell = (cmd, cb) => {
    ctx.__execs.push(cmd);
    let out = ctx.__execOut;
    if (cmd.indexOf('UsersMain') >= 0) out = ctx.__usersJavaOut;
    else if (cmd.indexOf('pm list users') >= 0) out = ctx.__pmOut;
    if (cb) cb(out, '', 0);
  };
  ctx.writeFileB64 = () => {};
  ctx.applyActiveConfig = () => {};
  ctx.rememberUserUid = () => {};
  vm.runInContext(read('excludeapps.js'), ctx, { filename: 'excludeapps.js' });
  const exState = vm.runInContext('_exclude', ctx);

  const clone = (x) => JSON.parse(JSON.stringify(x));
  const parse = [
    '', '# only a comment', 'com.a\ncom.b@10\r\ncom.c@x\n  com.d # inline\n\ncom.e@0\ncom.f@\ncom.g-1\n',
    'com.a\ncom.huskydg.magicv2ray\ncom.a@12\ncom.a@12@3',
  ].map(text => ({ text, expected: ctx._parseExcludeList(text) }));

  const suffix = [
    { user: '0', name: '', key: 'com.a' },
    { user: '10', name: 'Work', key: 'com.a@10' },
    { user: '999', name: '', key: 'com.a@999' },
  ].map(inst => ({ inst, expected: ctx._instSuffix(inst), key: ctx._exKey('com.a', inst.user) }));

  const instances = [
    { packageName: 'com.a', appLabel: 'A', isSystem: false },
    { packageName: 'com.a', appLabel: 'A', isSystem: false, users: [{ id: '10', name: 'Work' }, { id: 999, name: '' }] },
    { packageName: 'com.b', appLabel: 'B', isSystem: false, owner: false, users: [{ id: '999', name: 'Dual' }] },
  ].map(app => {
    const norm = { ...app, users: (app.users || []).map(u => ({ id: String(u.id), name: u.name || '' })) };
    exState.userFilter = 'all';
    const expectedAll = ctx._visibleInstances(norm).map(i => ({ ...i }));
    exState.userFilter = '10';
    const expectedWork = ctx._visibleInstances(norm).map(i => ({ ...i }));
    exState.userFilter = '999';
    const expectedWorkers = ctx._visibleInstances(norm).map(i => ({ ...i }));
    return { app: norm, expectedAll, expectedWork, expectedWorkers };
  });

  const usersApps = [
    { packageName: 'com.a', appLabel: 'A', isSystem: false, users: [{ id: '999', name: '' }, { id: '10', name: 'Work' }] },
    { packageName: 'com.b', appLabel: 'B', isSystem: false, users: [{ id: '10', name: '' }, { id: '999', name: 'Dual' }] },
    { packageName: 'com.c', appLabel: 'C', isSystem: true, users: [{ id: '11', name: 'Clone' }] },
  ];
  const collectCases = [];
  for (const filter of ['all', '0', '10', '11', '77']) {
    exState.apps = clone(usersApps);
    exState.userFilter = filter;
    ctx._collectExcludeUsers();
    collectCases.push({ apps: usersApps, filter, expectedUsers: exState.users.map(u => ({ ...u })), expectedFilter: exState.userFilter });
  }

  const filterApps = [
    { packageName: 'com.user.b', appLabel: 'Beta', isSystem: false },
    { packageName: 'com.sys.a', appLabel: 'Alpha System', isSystem: true },
    { packageName: 'com.clone', appLabel: 'Clone', isSystem: false, owner: false, users: [{ id: '999', name: 'Dual' }] },
    { packageName: 'com.work.c', appLabel: 'Chat', isSystem: false, users: [{ id: '10', name: 'Work' }] },
  ];
  const filterInputs = [
    { filter: 'user', userFilter: 'all', query: '', set: [] },
    { filter: 'system', userFilter: 'all', query: '', set: [] },
    { filter: 'all', userFilter: '10', query: '', set: [] },
    { filter: 'all', userFilter: '999', query: '', set: [] },
    { filter: 'user', userFilter: 'all', query: 'chat', set: [] },
    { filter: 'user', userFilter: 'all', query: 'COM.SYS', set: [] },
    { filter: 'excluded', userFilter: 'all', query: '', set: ['com.user.b', 'com.work.c@10', 'com.unknown'] },
    { filter: 'all', userFilter: 'all', query: 'zzz', set: [] },
  ];
  const filterCases = filterInputs.map(c => {
    const st = exState;
    st.apps = clone(filterApps);
    st.set = new Set(c.set);
    st.filter = c.filter; st.userFilter = c.userFilter; st.query = c.query;
    ctx.renderExcludeList();
    return {
      input: c,
      expected: {
        rows: st.filtered.map(r => ({ pkg: r.app.packageName, key: r.inst.key })),
        countText: dom._els['exclude-count'].textContent,
      },
    };
  });

  // pagination (render once loads page 1, then loadExcludePage twice)
  const manyApps = Array.from({ length: 85 }, (_, i) => ({ packageName: 'com.p' + i, appLabel: 'App ' + String(i).padStart(2, '0'), isSystem: false }));
  const st = exState;
  st.apps = clone(manyApps); st.set = new Set(); st.filter = 'user'; st.userFilter = 'all'; st.query = '';
  const container = dom.getElementById('exclude-list-container');
  container.children = [];
  ctx.renderExcludeList();
  const pages = [container.children.length, st.endReached, st.loadedCount];
  ctx.loadExcludePage();
  pages.push(container.children.length, st.endReached, st.loadedCount);
  ctx.loadExcludePage();
  pages.push(container.children.length, st.endReached, st.loadedCount);
  ctx.loadExcludePage();
  pages.push(container.children.length, st.endReached, st.loadedCount);

  // _withOtherUsers (UsersMain JSON) and pm fallback
  const withOtherCases = [];
  {
    const baseApps = [{ packageName: 'com.owner', appLabel: 'Owner', isSystem: false }];
    const javaOut = 'noise line\n{"users":[{"id":10,"name":"Work"},{"id":999,"name":""}],"apps":[{"p":"com.owner","u":10,"uid":1010,"l":"Owner Work","s":true},{"p":"com.clone","u":999,"uid":10999,"l":"Clone App"},{"p":"bad pkg","u":10}]}';
    ctx.__usersJavaOut = javaOut; ctx.__pmOut = '';
    let res;
    ctx._withOtherUsers(clone(baseApps), (a) => { res = a; });
    withOtherCases.push({ kind: 'java', usersJavaOut: javaOut, pmOut: '', apps: baseApps, expected: res.map(projApp), uidCalls: [] });
    const pmOut = '#10 Work\ncom.a\ncom.b\n#999 Dual\ncom.a\n#x bad\ncom.c\n';
    ctx.__usersJavaOut = 'no users json here'; ctx.__pmOut = pmOut;
    let res2;
    ctx._withOtherUsers(clone([{ packageName: 'com.b', appLabel: 'B', isSystem: true }]), (a) => { res2 = a; });
    withOtherCases.push({ kind: 'pm', usersJavaOut: 'no users json here', pmOut, apps: [{ packageName: 'com.b', appLabel: 'B', isSystem: true }], expected: res2.map(projApp) });
    // direct pm merge
    const direct = clone([{ packageName: 'com.x', appLabel: 'X', isSystem: false }]);
    ctx.__usersJavaOut = ''; ctx.__pmOut = pmOut;
    ctx._withOtherUsersPm(direct, () => {});
    withOtherCases.push({ kind: 'pm-direct', usersJavaOut: '', pmOut, apps: [{ packageName: 'com.x', appLabel: 'X', isSystem: false }], expected: direct.map(projApp) });
  }

  const parsePmApps = ['com.user.a\ncom.user.b\n---\ncom.user.a\ncom.user.b\ncom.sys.c\ncom.sys.c\nbad pkg\n',
    'com.one\n---\n', '---\ncom.sys.only\n'].map(out => {
    // exercise the fallback branch of _loadInstalledApps by stubbing ksu.listPackages to []
    const d2 = makeFakeDom();
    const c2 = makeWebContext({});
    c2.document = d2; loadBaseScripts(c2);
    c2.ksu = { listPackages: () => [] };
    c2.__out = out;
    c2.execShell = (cmd, cb) => { if (cmd.indexOf('UsersMain') >= 0) cb('', '', 0); else if (cmd.indexOf('pm list users') >= 0) cb('', '', 0); else cb(c2.__out, '', 0); };
    vm.runInContext(read('excludeapps.js'), c2);
    let res;
    c2._loadInstalledApps((a) => { res = a; });
    return { out, expected: res.map(projApp) };
  });

  writeFixture('excludeapps.json', {
    parse, suffix, instances, collect: collectCases, filters: filterCases,
    pagination: { apps: 85, pages },
    withOther: withOtherCases, pmFallback: parsePmApps,
  });
}

// ---------------------------------------------------------------------------
// 8. geoassets.js
// ---------------------------------------------------------------------------
async function buildGeoassetsFixtures() {
  const dom = makeFakeDom();
  const ctx = makeWebContext({});
  ctx.document = dom;
  const main = loadBaseScripts(ctx);
  ctx.shQuote = vm.runInContext('(' + findFunction(main, 'shQuote') + ')', ctx);
  ctx.__toasts = [];
  ctx.showToast = (m, k) => { ctx.__toasts.push({ m, k }); };
  ctx.__confirm = true;
  ctx.showConfirm = async () => ctx.__confirm;
  ctx.showLoading = () => {};
  ctx.__forceRestart = [];
  ctx._forceRestart = (opts, cb) => { ctx.__forceRestart.push(opts); if (cb) cb(); };
  ctx.__dlResponse = { ok: true, path: '/cache/geo.dat' };
  ctx.httpDownload = async (opts) => { ctx.__dlOpts = opts; return ctx.__dlResponse; };
  ctx.__cmds = [];
  ctx.__responder = () => '';
  ctx.execShellAsync = async (cmd) => { ctx.__cmds.push(cmd); return ctx.__responder(cmd); };
  const src = injectIifeExports(read('geoassets.js'),
    'globalThis.__geo = { fmtSize, fmtDate, reseedScript, list, refresh, rename, remove, download, openDownload, closeDownload };');
  vm.runInContext(src, ctx, { filename: 'geoassets.js' });
  const g = ctx.__geo;
  const tick = () => new Promise(r => setTimeout(r, 0));

  const fmtSizeInputs = ['0', '1', '1023', '1024', '1536', '2047', '1048576', '1572864', '1048575', '2097152', '12345678', 'abc', '', ' 2048 ', '-5', 'Infinity', 'NaN'];
  const fmtSize = fmtSizeInputs.map(s => ({ input: s, expected: g.fmtSize(s) }));
  const fmtDateInputs = ['1700000000', '0', '', 'abc', 'Infinity', '-1', '1', '2147483647', '999999999999'];
  const fmtDate = fmtDateInputs.map(s => ({ input: s, expected: g.fmtDate(s) }));
  const reseed = ['geoip.dat', 'geosite.dat', 'custom.dat', ''].map(name => ({ name, expected: g.reseedScript(name) }));

  const listOut = 'geoip.dat|123|1700000000|1\r\ngeosite.dat|2048|1700000001|0\nfoo.dat.new|10|0|0\nbad name.dat|1|2|3\nshort|1\n\ngeo.dat|1572864|1700000002|0';
  ctx.__responder = () => listOut;
  const listRows = await g.list();
  const listCmd = ctx.__cmds[ctx.__cmds.length - 1];

  // refresh rendering (text / subtitle / buttons) with fake DOM
  const box = dom.getElementById('geo-assets-list');
  box.children = [];
  ctx.__responder = () => listOut;
  await g.refresh();
  const rendered = box.children.map(row => ({
    name: row.children[0] ? row.children[0].children[0].textContent : null,
    subtitle: row.children[0] ? row.children[0].children[1].textContent : null,
    buttons: row.children.slice(1).map(b => b.textContent),
  }));
  // empty list
  const box2 = dom.getElementById('geo-assets-list');
  box2.children = [];
  ctx.__responder = () => '';
  await g.refresh();
  const emptyRender = { classes: box2.children.map(c => c.className), texts: box2.children.map(c => c.textContent) };
  // listCmd captured before (clear responder must not clobber)
  const geoPaths = vm.runInContext('({ moddir: MODDIR, geoDir: GEO_ASSETS_DIR })', ctx);
  writeFixture('geoassets.json', {
    paths: geoPaths,
    fmtSize, fmtDate, reseed, listRows, listOut, listCmd, rendered, emptyRender,
    flows: [],
  });

  // ---- flows (rename / remove / download)
  const flows = [];
  const reset = () => { ctx.__toasts = []; ctx.__cmds = []; ctx.__forceRestart = []; ctx.__confirm = true; };
  const after = async () => { await tick(); await tick(); };

  // rename cases
  const renameInputs = [
    { oldName: 'geoip.dat', newName: 'my-geo', out: 'OK' },
    { oldName: 'geoip.dat', newName: 'geoip.dat', out: 'OK' },
    { oldName: 'geoip.dat', newName: 'bad name', out: 'OK' },
    { oldName: 'geoip.dat', newName: '', out: 'OK' },
    { oldName: 'geoip.dat', newName: 'exists.dat', out: 'EXISTS' },
    { oldName: 'geoip.dat', newName: 'fail.dat', out: 'FAIL' },
    { oldName: 'custom.dat', newName: 'renamed.DAT', out: 'OK' },
  ];
  for (const c of renameInputs) {
    reset();
    ctx.__responder = (cmd) => {
      if (cmd.indexOf('for f in *.dat') >= 0) return '';
      if (cmd.indexOf('proxy_control status') >= 0) return 'stopped';
      return c.out;
    };
    const ret = await g.rename(c.oldName, c.newName);
    await after();
    flows.push({ kind: 'rename', input: c, expected: { ret, toasts: ctx.__toasts, cmds: ctx.__cmds.filter(x => x.indexOf('for f in *.dat') < 0) } });
  }
  // remove cases
  for (const c of [{ name: 'geoip.dat', confirm: true, out: 'ok' }, { name: 'geoip.dat', confirm: false, out: '' }, { name: 'bad name', confirm: true, out: '' }]) {
    reset(); ctx.__confirm = c.confirm;
    ctx.__responder = (cmd) => {
      if (cmd.indexOf('for f in *.dat') >= 0) return '';
      if (cmd.indexOf('proxy_control status') >= 0) return 'stopped';
      return c.out;
    };
    await g.remove(c.name);
    await after();
    flows.push({ kind: 'remove', input: c, expected: { toasts: ctx.__toasts, cmds: ctx.__cmds.filter(x => x.indexOf('for f in *.dat') < 0) } });
  }
  // download cases
  const dlInputs = [
    { url: 'https://example.com/path/geoip.dat?sig=1#frag', dl: { ok: true, path: '/cache/dl1' }, out: 'OK' },
    { url: 'http://example.com/x.dat', dl: { ok: true, path: '/cache/dl2' }, out: 'FAIL_FORMAT' },
    { url: 'https://example.com/y.dat', dl: { ok: true, path: '/cache/dl3' }, out: 'FAIL_SIZE' },
    { url: 'https://example.com/z.dat', dl: { ok: true, path: '/cache/dl4' }, out: 'FAIL_DL' },
    { url: 'https://example.com/w.dat', dl: { ok: false, path: '' }, out: '' },
    { url: 'ftp://example.com/a.dat', dl: { ok: true, path: '/x' }, out: 'OK' },
    { url: 'https://example.com/bad name.dat', dl: { ok: true, path: '/x' }, out: 'OK' },
    { url: 'https://example.com/dir/noext', dl: { ok: true, path: '/x' }, out: 'OK' },
  ];
  for (const c of dlInputs) {
    reset();
    dom.getElementById('geo-dl-url').value = c.url;
    ctx.__dlResponse = c.dl; ctx.__dlOpts = null;
    ctx.__responder = (cmd) => {
      if (cmd.indexOf('for f in *.dat') >= 0) return '';
      if (cmd.indexOf('proxy_control status') >= 0) return 'stopped';
      return c.out;
    };
    await g.download();
    await after();
    flows.push({ kind: 'download', input: c, expected: { toasts: ctx.__toasts, cmds: ctx.__cmds.filter(x => x.indexOf('for f in *.dat') < 0), dlOpts: ctx.__dlOpts, modalDisplay: dom._els['geo-download-modal'] ? dom._els['geo-download-modal'].style.display : null } });
  }
  const fixture = JSON.parse(fs.readFileSync(path.join(outDir, 'geoassets.json'), 'utf8'));
  fixture.flows = flows;
  writeFixture('geoassets.json', fixture);
}

// ---------------------------------------------------------------------------
// 9. external.js
// ---------------------------------------------------------------------------
async function buildExternalFixtures() {
  const clone = (x) => JSON.parse(JSON.stringify(x));
  const ctx = makeWebContext({});
  const main = loadBaseScripts(ctx);
  ctx.parseProxyUri = vm.runInContext('(' + findFunction(main, 'parseProxyUri') + ')', ctx);
  ctx._isGroupNode = vm.runInContext('(' + findFunction(main, '_isGroupNode') + ')', ctx);
  ctx.shQuote = vm.runInContext('(' + findFunction(main, 'shQuote') + ')', ctx);
  ctx.sanitizeBypassIfaceList = vm.runInContext('(' + findFunction(main, 'sanitizeBypassIfaceList') + ')', ctx);
  ctx.__toasts = [];
  ctx.showToast = (m, k) => { ctx.__toasts.push({ m, k }); };
  ctx.showLoading = () => {};
  ctx.hideLoading = () => {};
  ctx._markStatusPending = () => {};
  ctx.updateStatusDisplay = () => {};
  ctx.writeFileB64 = () => {};
  vm.runInContext('advSettings = { mux: true, bypassVpnService: false }; profiles = {}; activeConfig = null; hostsFileText = "";', ctx);
  vm.runInContext(read('external.js'), ctx, { filename: 'external.js' });

  const setLex = (name, value) => {
    ctx.__v = value;
    vm.runInContext(name + ' = __v;', ctx);
  };
  const pickNode = (n) => n ? {
    protocol: n.protocol === undefined ? null : n.protocol,
    address: n.address === undefined ? null : n.address,
    port: n.port === undefined ? null : n.port,
    rawUri: n.rawUri === undefined ? null : n.rawUri,
  } : null;
  const projResolve = (r) => ({
    ok: r.ok, error: r.error === undefined ? null : r.error,
    rawUri: r.rawUri === undefined ? null : r.rawUri,
    text: r.text === undefined ? null : r.text,
    node: pickNode(r.node), entry: pickNode(r.entry),
    group: r.group === undefined ? null : r.group,
    logUri: r.logUri === undefined ? null : r.logUri,
  });

  // remark / displayName
  const nodeCases = [
    'vless://uuid@example.com:443?security=tls#My%20Node',
    'vless://uuid@example.com:443?security=tls',
    'vless://uuid@example.com:443?security=tls#SOCKS',
    'socks://127.0.0.1:1080#SOCKS',
    'socks5://127.0.0.1:1080#My%20Socks',
    'vmess://' + Buffer.from(JSON.stringify({ v: '2', ps: 'VM Node', add: 'vm.example', port: '443', id: 'uuid', tls: 'tls' })).toString('base64'),
    'vmess://' + Buffer.from(JSON.stringify({ v: '2', add: 'vm.example', port: '443', id: 'uuid' })).toString('base64'),
    'trojan://pass@t.example:443?security=tls#Trojan%20%231',
  ];
  const remarkCases = nodeCases.map(uri => {
    const n = ctx.parseProxyUri(uri);
    return { uri, expectedRemark: ctx._extRemark(n), expectedDisplay: ctx._extDisplayName({}, n) };
  });
  const displayCases = [
    { req: {}, node: null, lang: 'en' },
    { req: { name: '  spaced   out  ' }, node: null, lang: 'en' },
    { req: { name: 'x'.repeat(70) }, node: null, lang: 'en' },
    { req: { name: '', callerLabel: 'Caller', caller: 'com.c' }, node: null, lang: 'en' },
    { req: { name: 'Given' }, node: { protocol: 'freedom', address: '', port: '' }, lang: 'vi' },
    { req: {}, node: { protocol: 'freedom', address: '', port: '' }, lang: 'en' },
    { req: {}, node: { protocol: 'freedom', address: '', port: '' }, lang: 'vi' },
    { req: {}, node: null, lang: 'en' },
    { req: { name: '  ' }, node: { protocol: 'vless', address: 'a.example', port: '443', name: ' Remark ' }, lang: 'en' },
  ].map(c => {
    vm.runInContext('currentLang = __v;', Object.assign(ctx, { __v: c.lang }));
    const expected = ctx._extDisplayName(c.req, c.node);
    return { ...c, expected };
  });
  vm.runInContext('currentLang = "en";', ctx);

  ctx.__localAddrs = [];
  ctx.ksu = {
    localAddresses: () => JSON.stringify(ctx.__localAddrs || []),
    nodeAccessLevel: (c) => (ctx.__nodeAccess || []).includes(c),
  };
  const localCases = [
    { address: '127.0.0.1', localAddresses: [] },
    { address: '127.1.2.3', localAddresses: [] },
    { address: 'LOCALHOST', localAddresses: [] },
    { address: '[::1]', localAddresses: [] },
    { address: '::', localAddresses: [] },
    { address: '0.0.0.0', localAddresses: [] },
    { address: '[2001:DB8::1]', localAddresses: [{ addr: '2001:db8::1' }] },
    { address: '192.168.1.5', localAddresses: [{ addr: '192.168.1.5' }] },
    { address: '192.168.1.6', localAddresses: [{ addr: '192.168.1.5' }] },
    { address: '', localAddresses: [] },
    { address: '127.0.0.2', localAddresses: [{ addr: '127.0.0.2' }, { addr: 'x' }] },
  ].map(c => {
    ctx.__localAddrs = c.localAddresses;
    return { ...c, expected: ctx._extIsLocalTarget(c.address) };
  });

  ctx.ksu = {
    localAddresses: () => JSON.stringify(ctx.__localAddrs || []),
    nodeAccessLevel: (c) => (ctx.__nodeAccess || []).includes(c),
  };
  const excludeCases = [
    { req: {}, entry: null, localAddresses: [] },
    { req: { exclude: ['com.a', 'com.b', 'com.huskydg.magicv2ray'] }, entry: { address: 'example.com' }, localAddresses: [] },
    { req: { exclude: ['com.a', 'com.a'] }, entry: { address: '127.0.0.1' }, localAddresses: [] },
    { req: { caller: 'com.caller', browser: false }, entry: { address: '127.0.0.1' }, localAddresses: [] },
    { req: { caller: 'com.caller', browser: true }, entry: { address: '127.0.0.1' }, localAddresses: [] },
    { req: { caller: 'com.caller', browser: false, exclude: ['com.huskydg.magicv2ray'] }, entry: { address: '192.168.1.9' }, localAddresses: [{ addr: '192.168.1.9' }] },
    { req: { caller: 'com.huskydg.magicv2ray' }, entry: { address: '127.0.0.1' }, localAddresses: [] },
  ].map(c => {
    ctx.__localAddrs = c.localAddresses;
    return { ...c, expected: ctx._extExcludes(c.req, c.entry) };
  });

  // policy group
  const pgUris = [
    'policygroup://localhost/?type=roundRobin&members=' + encodeURIComponent(JSON.stringify(['vless://a', 'trojan://b'])),
    'policygroup://localhost/?members=' + encodeURIComponent(JSON.stringify(['a', 'b'])),
    'policygroup://localhost/?type=bogus&members=' + encodeURIComponent(JSON.stringify(['a', 'b'])),
    'policygroup://localhost/?members=' + encodeURIComponent(JSON.stringify(['a'])),
    'policygroup://localhost/?members=nope',
    'POLICYGROUP://localhost/?type=leastPing&members=' + encodeURIComponent(JSON.stringify([' a ', ' b '])),
    'policygroup://localhost/?type=leastLoad&members=' + encodeURIComponent(JSON.stringify(['a', 2])),
  ];
  const policyGroupParse = pgUris.map(uri => ({ uri, expected: ctx._extParsePolicyGroup(uri) }));
  const policyGroupBuild = [
    { type: 'random', uris: ['vless://a', 'trojan://b'] },
    { type: 'leastPing', uris: [] },
    { type: 'roundRobin', uris: ['a b', 'c&d'] },
  ].map(c => ({ ...c, expected: ctx._extBuildPolicyGroupUri(c.type, c.uris) }));

  // resolveUri
  const savedProfiles = {
    main: {
      nodes: [
        { id: 'n1', name: 'Saved', protocol: 'vless', address: 'saved.example', port: '443', rawUri: 'vless://uuid@saved.example:443?security=tls#Saved' },
        { id: 'g1', name: 'Group', protocol: 'vless', address: 'g.example', port: '443', rawUri: 'pgroup://x', pg: { type: 'random' } },
        { id: 'c1', name: 'Chain', protocol: 'chain', address: 'x', port: '', rawUri: '' }
      ]
    },
    other: {
      nodes: [
        { id: 'n2', name: 'Other', protocol: 'trojan', address: 'o.example', port: '8443', rawUri: 'trojan://pw@o.example:8443?security=tls#Other' }
      ]
    }
  };
  const hop1 = 'vless://uuid@a.example:443?security=tls#H1';
  const hop2 = 'trojan://pass@b.example:443?security=tls#H2';
  const localSocks = 'socks://127.0.0.1:4311#Local';
  const chainUri = ctx.buildChainUri([hop1, hop2]);
  const chainWithLocal = ctx.buildChainUri([localSocks, hop2]);
  const pgUri = ctx._extBuildPolicyGroupUri('leastPing', [hop1, localSocks]);
  const pgRemote = ctx._extBuildPolicyGroupUri('random', [hop1, hop2]);
  const resolveInputs = [
    { req: { uri: 'vless://uuid@example.com:443?security=tls#A' } },
    { req: { uri: 'trojan://pw@example.com:443?security=tls#A' } },
    { req: { uri: '  freedom://localhost  ' } },
    { req: { uri: chainUri } },
    { req: { uri: chainWithLocal } },
    { req: { uri: ctx.buildChainUri(['freedom://x', hop2]) } },
    { req: { uri: ctx.buildChainUri([hop1]) } },
    { req: { uri: pgUri } },
    { req: { uri: pgRemote } },
    { req: { uri: 'policygroup://localhost/?type=bogus&members=' + encodeURIComponent(JSON.stringify([hop1, hop2])) } },
    { req: { uri: pgUri }, browser: true },
    { req: { uri: 'nodeid://n1', caller: 'com.a', browser: false }, nodeAccess: [] },
    { req: { uri: 'nodeid://n1', caller: 'com.a', browser: false }, nodeAccess: ['com.a'] },
    { req: { uri: 'nodeid://n2', caller: 'com.a' }, nodeAccess: ['com.a'] },
    { req: { uri: 'nodeid://zz', caller: 'com.a' }, nodeAccess: ['com.a'] },
    { req: { uri: 'nodeid://g1', caller: 'com.a' }, nodeAccess: ['com.a'] },
    { req: { uri: 'nope://x' } },
    { req: { uri: '' } },
    { req: { uri: chainUri, caller: 'com.a', browser: false }, nodeAccess: ['com.a'] },
    { req: { uri: 'nodeid://n1', caller: 'com.a' }, nodeAccess: ['com.a'] },
  ];
  const resolveCases = resolveInputs.map(c => {
    setLex('profiles', clone(savedProfiles));
    ctx.__localAddrs = [];
    ctx.__nodeAccess = c.nodeAccess || [];
    const r = ctx._extResolveUri(c.req);
    return { input: c, profiles: savedProfiles, expected: projResolve(r) };
  });
  // saved chain node picked via nodeid:// (entry = first hop)
  const chainNodeProfiles = { main: { nodes: [{ id: 'ch', name: 'C', protocol: 'chain', address: '', port: '', rawUri: chainUri }] } };
  setLex('profiles', clone(chainNodeProfiles));
  ctx.__localAddrs = []; ctx.__nodeAccess = ['com.a'];
  const chainResolve = ctx._extResolveUri({ uri: 'nodeid://ch', caller: 'com.a' });
  resolveCases.push({ input: { req: { uri: 'nodeid://ch', caller: 'com.a' }, nodeAccess: ['com.a'] }, profiles: chainNodeProfiles, expected: projResolve(chainResolve) });

  // settings text
  const settingsCases = [
    { a: 1, extOutbounds: { x: 'vless://u@h:1' }, routingRules: [{ x: 1 }] },
    { mux: true, routingRules: [], nested: { a: [1, 2, 3] } },
    { extOutbounds: {}, a: 'x' },
  ].map(merged => ({ merged, expected: ctx._extSettingsText(merged) }));
  const bigRules = Array.from({ length: 40000 }, (_, i) => ({ remarks: 'rule-' + i + '-padding-padding-padding' }));
  const bigMerged = { a: 1, routingRules: bigRules, extOutbounds: { k: 'v' } };
  const settingsBigExpected = ctx._extSettingsText(bigMerged);

  // override log projection
  const ovSmall = {
    traffic: { mux: false },
    routing: {
      outbounds: [
        { name: 'out1', uri: 'vless://secret@host:443?x=1' },
        { name: 'out2', uri: 'not a uri' },
        { uri: 'trojan://pw@h:443' },
        { name: 'out4', uri: 123 },
        { name: 'out5', uri: 'http://a\nb' },
      ],
    },
    hosts: { entries: { 'a.com': ['1.1.1.1'], 'b.com': ['2.2.2.2'] } },
  };
  const ovSmallLogged = ctx._extOvForLog(ovSmall);
  const bigOv = {
    routing: { rules: Array.from({ length: 3000 }, (_, i) => ({ remarks: 'rule-' + i + '-padding-padding-padding-padding' })) },
    hosts: { entries: { 'a.com': ['1.1.1.1'], 'b.com': ['2.2.2.2'] } },
    assets: [{ name: 'geoip.dat' }],
  };
  const bigOvLogged = ctx._extOvForLog(bigOv);

  // merge settings
  const advBase = {
    mux: true, bypassIfaces: 'old', excludeApps: false,
    dnsPreset: 'chinese', directDns: 'old-direct', directDnsDomains: 'old-dom',
    foreignDns: 'old-foreign', dnsOutboundDomain: 'old-out',
    routingRules: [{ r: 'base1' }, { r: 'base2' }], domainStrategy: 'AsIs', keep: 'yes'
  };
  const mergeOvCases = [
    {
      traffic: { mux: false, sniffing: true },
      network: { bypassIfaces: 'wlan0', bypassVpnService: true, enableIPv6: false },
      exclude: { enabled: false, apps: ['com.a'] },
      routing: {
        domainStrategy: 'IPIfNonMatch', mode: 'prepend', rules: [{ r: 'new' }],
        outbounds: [{ name: 'o1', uri: 'vless://x' }, { name: '__proto__', uri: 'trojan://y' }, { name: '', uri: 'z' }, { name: 'nouri' }]
      }
    },
    { exclude: {}, routing: { rules: [{ r: 'only' }] } },
    { traffic: { a: 1 }, network: { b: 2 }, exclude: { enabled: true }, routing: { outbounds: [] } },
    { exclude: { enabled: 'false' }, routing: { rules: [], mode: 'prepend' } },
    { traffic: { directDns: '1.1.1.1' } },
    { traffic: { foreignDns: '8.8.8.8', mux: true } },
    { traffic: { dnsOutboundDomain: 'localdns' } },
    {},
  ];
  const mergeSettings = mergeOvCases.map(ov => {
    setLex('advSettings', clone(advBase));
    return { adv: advBase, ov, expectedJson: JSON.stringify(ctx._extMergeSettings(ov)) };
  });
  setLex('advSettings', { mux: true, bypassVpnService: false });

  const mergeHostsCases = [
    { ov: { hosts: { entries: { 'a.com': '1.2.3.4', 'b.com': ['5.6.7.8', '9.9.9.9'] } } }, hostsFileText: 'existing\n' },
    { ov: { hosts: { mode: 'merge', entries: { 'c.com': ['1.1.1.1'] } } }, hostsFileText: 'base\n\n' },
    { ov: { hosts: { mode: 'merge', entries: { 'c.com': [] } } }, hostsFileText: 'base' },
    { ov: { hosts: { mode: 'merge', entries: { 'c.com': ['1.1.1.1'] } } }, hostsFileText: '' },
    { ov: { hosts: { entries: null } }, hostsFileText: 'x' },
    { ov: {}, hostsFileText: 'x' },
  ].map(c => {
    setLex('hostsFileText', c.hostsFileText);
    return { ...c, expected: ctx._extMergeHostsText(c.ov) };
  });
  setLex('hostsFileText', '');

  // bypass + exclude list content
  const bypassCases = [];
  const bypassInputs = [
    { ov: {}, existing: '', vpn: false },
    { ov: { network: { bypassIfaces: ['wlan0', 'tun+'] } }, existing: '', vpn: true },
    { ov: { network: { bypassIfaces: ['wlan0', 'tun+'] } }, existing: '', vpn: false },
    { ov: { network: { bypassVpnService: false } }, existing: 'eth0, tun+ ,wlan1', vpn: true },
    { ov: { network: { bypassVpnService: true } }, existing: '', vpn: false },
    { ov: { network: {} }, existing: '', vpn: true },
    { ov: { network: { bypassIfaces: [], bypassVpnService: false } }, existing: '', vpn: true },
  ];
  ctx.__execCmds = [];
  ctx.__shellOut = '';
  ctx.execShell = (cmd, cb) => { ctx.__execCmds.push(cmd); if (cb) cb(ctx.__shellOut, '', 0); };
  for (const c of bypassInputs) {
    setLex('advSettings', { bypassVpnService: c.vpn });
    ctx.__execCmds = []; ctx.__shellOut = c.existing;
    const res = await ctx._extBypassContent(c.ov);
    bypassCases.push({ ...c, expected: res, cmds: ctx.__execCmds });
  }
  setLex('advSettings', { mux: true, bypassVpnService: false });
  const excludeListCases = [];
  const excludeListInputs = [
    { ov: {}, existing: '' },
    { ov: { exclude: { apps: ['com.a', 'com.b'] } }, existing: 'com.c' },
    { ov: { exclude: { apps: [] } }, existing: 'x' },
    { ov: { exclude: { mode: 'add', apps: ['com.b', 'com.c', 'com.c'] } }, existing: 'com.a\n\ncom.b\n' },
    { ov: { exclude: { mode: 'add', apps: [] } }, existing: 'com.a\n' },
  ];
  for (const c of excludeListInputs) {
    ctx.__execCmds = []; ctx.__shellOut = c.existing;
    const res = await ctx._extExcludeListContent(c.ov);
    excludeListCases.push({ ...c, expected: res, cmds: ctx.__execCmds });
  }

  // connect flow harness (_extHandleConnectInner with stubs)
  const ksuBase = () => ({
    localAddresses: () => JSON.stringify(ctx.__localAddrs || []),
    nodeAccessLevel: (c) => (ctx.__nodeAccess || []).includes(c),
    appLogAdd: (...a) => ctx.__ksuCalls.push({ fn: 'appLogAdd', args: a }),
    trustAdd: (c) => ctx.__ksuCalls.push({ fn: 'trustAdd', args: [c] }),
    moveToBack: () => ctx.__ksuCalls.push({ fn: 'moveToBack' }),
    toast: (t) => ctx.__ksuCalls.push({ fn: 'toast', args: [t] }),
    extDiscardStage: (id) => ctx.__ksuCalls.push({ fn: 'extDiscardStage', args: [id] }),
    headlessIdle: () => ctx.__ksuCalls.push({ fn: 'headlessIdle' }),
  });
  const handleInputs = [
    { name: 'normal-deny', req: { action: 'connect', uri: 'vless://uuid@example.com:443?security=tls#Node', name: 'My Node', caller: 'com.caller', callerLabel: 'Caller App' } },
    { name: 'plain-vless', req: { action: 'connect', uri: 'vless://uuid@example.com:80#Plain' } },
    { name: 'freedom', req: { action: 'connect', uri: 'freedom://localhost' } },
    { name: 'chain', req: { action: 'connect', uri: chainUri, caller: 'com.caller', callerLabel: 'Caller' } },
    { name: 'policygroup-local', req: { action: 'connect', uri: pgUri, caller: 'com.caller' } },
    { name: 'policygroup-local-browser', req: { action: 'connect', uri: pgUri, caller: 'com.b', browser: true } },
    { name: 'nodeid-allowed', req: { action: 'connect', uri: 'nodeid://n1', caller: 'com.a' }, profiles: savedProfiles, nodeAccess: ['com.a'] },
    { name: 'nodeid-denied', req: { action: 'connect', uri: 'nodeid://n1', caller: 'com.a' }, profiles: savedProfiles },
    { name: 'bad-uri', req: { action: 'connect', uri: 'nope://x', caller: 'com.c' } },
    { name: 'promode', req: { action: 'connect', uri: 'vless://uuid@example.com:443?security=tls#Node' }, adv: { proMode: true } },
    { name: 'build-fail', req: { action: 'connect', uri: 'vless://uuid@example.com:443?security=tls#Node' }, build: { ok: false, error: 'boom' } },
    {
      name: 'overrides-confirm', req: {
        action: 'connect', uri: 'vless://uuid@example.com:443?security=tls#Node', caller: 'com.c', callerLabel: 'C',
        overrides: { traffic: { mux: false }, hosts: { mode: 'merge', entries: { 'a.com': ['1.2.3.4'] } } }
      },
      adv: { mux: true }, hostsFileText: 'base\n'
    },
    {
      name: 'overrides-assets-warning', req: {
        action: 'connect', uri: 'vless://uuid@example.com:443?security=tls#Node', name: 'N',
        overrides: { traffic: { mux: false }, assets: [{ name: 'geoip.dat', sha256: 'abcdef0123456789' }, { name: 'x.dat' }] }
      }
    },
    { name: 'auto-trusted', req: { action: 'connect', uri: 'vless://uuid@example.com:443?security=tls#Node', caller: 'com.a', trusted: true, exclude: ['com.a'] } },
    { name: 'trusted-extra-exclude', req: { action: 'connect', uri: 'vless://uuid@example.com:443?security=tls#Node', caller: 'com.a', trusted: true, exclude: ['com.b'] } },
    { name: 'trusted-overrides', req: { action: 'connect', uri: 'vless://uuid@example.com:443?security=tls#Node', caller: 'com.a', trusted: true, exclude: ['com.a'], overrides: { traffic: { mux: false } } } },
    {
      name: 'silent-start', req: {
        action: 'connect', approved: true, uri: 'vless://uuid@example.com:443?security=tls#Node', caller: 'com.a',
        callerLabel: 'App A', cold: true, stageId: 'st1', exclude: ['com.a']
      },
      startResult: true
    },
    {
      name: 'trust-start', req: {
        action: 'connect', uri: 'vless://uuid@example.com:443?security=tls#Node', name: 'Trusted', caller: 'com.a',
        callerLabel: 'App A', trustable: true, callerIsApp: true, exclude: ['com.a'], trusted: true
      },
      confirmResult: { ok: true, trust: true }, startResult: true
    },
    {
      name: 'confirm-trust-start', req: {
        action: 'connect', uri: 'vless://uuid@example.com:443?security=tls#Node', caller: 'com.a', callerLabel: 'App A', trustable: true,
      },
      confirmResult: { ok: true, trust: true }, startResult: true
    },
    { name: 'no-uri-overrides', req: { action: 'connect', caller: 'com.a', callerLabel: 'A', overrides: { network: { bypassVpnService: true } } } },
    { name: 'no-uri-base', req: { action: 'connect', caller: 'com.a', callerLabel: 'A' }, activeConfig: 'main:x1', profiles: { main: { nodes: [{ id: 'x1', rawUri: 'trojan://pw@base.example:443?security=tls#Base' }] } } },
    { name: 'no-uri-unnamed', req: { action: 'connect' } },
  ];
  const flowCases = [];
  for (const c of handleInputs) {
    const adv = clone(c.adv || { mux: true, bypassVpnService: false });
    setLex('advSettings', clone(adv));
    setLex('profiles', clone(c.profiles || {}));
    setLex('activeConfig', c.activeConfig === undefined ? null : c.activeConfig);
    setLex('hostsFileText', c.hostsFileText || '');
    ctx.__localAddrs = c.localAddrs || [];
    ctx.__nodeAccess = c.nodeAccess || [];
    ctx.__ksuCalls = []; ctx.__logs = []; ctx.__toasts = []; ctx.__capturedConfirm = null; ctx.__capturedStart = null;
    ctx.__confirmResult = c.confirmResult || { ok: false, trust: false };
    ctx.__startResult = c.startResult === undefined ? false : c.startResult;
    ctx.__buildResult = c.build || { ok: true, config: '{"c":1}' };
    ctx.__advDuringBuild = null; ctx.__hostsDuringBuild = null; ctx.__resolvedRawUri = null;
    ctx.ksu = ksuBase();
    ctx._extLog = (req, kind, detail) => ctx.__logs.push({ kind, detail });
    ctx.showToast = (m, k) => ctx.__toasts.push({ m, k });
    ctx._extConfirm = async (info) => {
      ctx.__capturedConfirm = {
        name: info.name, excludes: info.excludes, warnings: info.warnings, nodeText: info.nodeText,
        node: info.node ? { protocol: info.node.protocol, address: info.node.address, port: info.node.port } : null,
      };
      return ctx.__confirmResult;
    };
    ctx._extStart = async (req, ov, name, excludes, configText, nodeInfo) => {
      ctx.__capturedStart = { name, excludes, configText, nodeInfo };
      return ctx.__startResult;
    };
    ctx.resolveXrayConfigChecked = (rawUri) => {
      ctx.__resolvedRawUri = rawUri;
      ctx.__advDuringBuild = vm.runInContext('JSON.stringify(advSettings)', ctx);
      ctx.__hostsDuringBuild = vm.runInContext('hostsFileText', ctx);
      return ctx.__buildResult;
    };
    ctx.finalizeConfigDns = async (cfg) => cfg;
    await ctx._extHandleConnect(clone(c.req));
    flowCases.push({
      input: c,
      expected: {
        confirm: ctx.__capturedConfirm, start: ctx.__capturedStart, logs: ctx.__logs, toasts: ctx.__toasts,
        ksuCalls: ctx.__ksuCalls, resolvedRawUri: ctx.__resolvedRawUri,
        advDuringBuild: ctx.__advDuringBuild, hostsDuringBuild: ctx.__hostsDuringBuild,
        advAfter: vm.runInContext('JSON.stringify(advSettings)', ctx),
        hostsAfter: vm.runInContext('hostsFileText', ctx),
        extGroup: ctx._extGroup === undefined ? null : ctx._extGroup,
      },
    });
  }

  writeFixture('external.json', {
    remarkCases, displayCases, localCases, excludeCases,
    policyGroupParse, policyGroupBuild, resolveCases,
    settingsCases, settingsBigExpected,
    ovSmallInput: ovSmall, ovSmallExpectedJson: JSON.stringify(ovSmallLogged),
    bigOvExpectedJson: JSON.stringify(bigOvLogged),
    mergeSettings, mergeHostsCases,
    bypassCases, excludeListCases, flowCases,
    chainUri, pgUri, pgRemote, localSocks,
  });
}

// ---------------------------------------------------------------------------
// 10. remote-shim.js
// ---------------------------------------------------------------------------
function makeShimContext() {
  const dom = makeFakeDom();
  const ctx = makeWebContext({});
  ctx.document = dom;
  ctx.__requests = [];
  ctx.__pendingAsync = [];
  ctx.__info = { ok: true, mode: 'root', moddir: '/mod', datadir: '/data/user/0/app/files', version: '7.1.6', socks: '127.17.1.3:1808', stubdir: '', platform: 'android' };
  ctx.__appsResponse = { ok: true, apps: [] };
  ctx.__responder = null;
  class FakeXHR {
    constructor() { this.status = 0; this.responseText = ''; this._headers = {}; this.timeout = 0; }
    open(method, url, async) { this._method = method; this._url = url; this._async = !!async; }
    setRequestHeader(k, v) { this._headers[k] = v; }
    send(body) {
      let parsedBody = null;
      if (body != null) { try { parsedBody = JSON.parse(body); } catch (e) { parsedBody = body; } }
      ctx.__requests.push({ method: this._method, path: this._url, body: parsedBody, headers: this._headers, async: this._async });
      const r = ctx.__xhrResponder(this._method, this._url, parsedBody);
      if (r && r.fail) {
        this.status = 0;
        if (r.fail === 'timeout') { if (this.ontimeout) this.ontimeout(); }
        else if (r.fail === 'abort') { if (this.onabort) this.onabort(); }
        else { if (this.onerror) this.onerror(); }
        return;
      }
      this.status = r ? r.status : 200;
      this.responseText = r ? (r.raw !== undefined ? r.raw : JSON.stringify(r.body)) : '{}';
      if (this.onload) this.onload();
    }
  }
  ctx.XMLHttpRequest = FakeXHR;
  ctx.sessionStorage = { _d: {}, getItem(k) { return k in this._d ? this._d[k] : null; }, setItem(k, v) { this._d[k] = String(v); }, removeItem(k) { delete this._d[k]; } };
  ctx.location = { replaced: [], replace(u) { this.replaced.push(u); } };
  ctx.navigator = { language: 'en-US', userAgent: 'node-oracle' };
  ctx.addEventListener = () => {};
  ctx.open = () => {};
  ctx.__xhrResponder = (method, path) => {
    if (path === '/api/session') return { status: 200, body: { ok: true, csrf: 'csrf-token' } };
    if (path === '/api/info') return { status: 200, body: ctx.__info };
    if (path === '/api/apps') return { status: 200, body: ctx.__appsResponse };
    if (ctx.__responder) return ctx.__responder(method, path);
    return { status: 200, body: {} };
  };
  const src = injectIifeExports(read('remote-shim.js'),
    'globalThis.__shim = { timeoutFor, unq, fileKey, xhr, listPackages, getPackagesInfo };');
  vm.runInContext(src, ctx, { filename: 'remote-shim.js' });
  return ctx;
}

function buildRemoteShimFixtures() {
  const ctx = makeShimContext();
  const shim = ctx.__shim;
  const DATA = '/data/user/0/app/files';
  const MOD = '/mod';
  const timeout = ['/api/geo/download', '/api/proxy/start', '/api/proxy/stop', '/api/proxy/restart', '/api/proxy/reload', '/api/http',
    '/api/geo', '/api/geo/install', '/api/probe/start', '/api/proxy/status', '/api/files/hosts', '/api/log?src=xray', '/api/apps'].map(p => ({ path: p, expected: shim.timeoutFor(p) }));
  const unq = ['/data/x', "'/data/x'", "'a'\\''b'", "''", "'/a b/c'", "'x' y"].map(w => ({ input: w, expected: shim.unq(w) }));
  const fk = [
    `${DATA}/profiles.base64`, `${DATA}/active_config.txt`, `${DATA}/settings.base64`, `${DATA}/config.v3.json`,
    `${DATA}/hosts`, `${DATA}/excludelist.txt`, `${DATA}/bypassIface.txt`, `${DATA}/autocheck_sublist.txt`,
    `${DATA}/pending_sublist.txt`, `${DATA}/ip_hunt.list`, `${DATA}/other.txt`, `/etc/passwd`, `${DATA}/hosts/extra`,
  ].map(p => ({ path: p, expected: shim.fileKey(p) }));

  const execCases = [];
  const runExec = (cmd, responses) => {
    ctx.__requests = [];
    ctx.location.replaced = [];
    const queues = {};
    for (const r of (responses || [])) { const k = `${r.method} ${r.path}`; (queues[k] = queues[k] || []).push(r); }
    ctx.__responder = (method, path) => {
      if (method === 'GET' && (path.startsWith('/api/log?') || path.startsWith('/api/files/') || path === '/api/geo' || path === '/api/traffic' || path === '/api/latency' || path === '/api/net/addr' || path === '/api/proxy/status' || path === '/api/traffic/host')) {
        // fall through to queue first
      }
      const q = queues[`${method} ${path}`];
      if (q && q.length) return q.shift();
      return { status: 200, body: {} };
    };
    ctx.__cb = null;
    ctx.cbtest = (code, out, err) => { ctx.__cb = { code, out, err }; };
    ctx.ksu.exec(cmd, '{}', 'cbtest');
    return {
      requests: ctx.__requests.map(r => ({ method: r.method, path: r.path, body: r.body })),
      callback: ctx.__cb,
      located: ctx.location.replaced.slice(),
      headers: ctx.__requests.map(r => r.headers),
    };
  };
  const addExec = (name, cmd, responses) => {
    const got = runExec(cmd, responses);
    execCases.push({ name, cmd, responses: responses || [], expected: got });
  };
  const helper = `${MOD}/bin/xhuskydg_helper`;
  addExec('log_read', `${helper} proxy_control log_read 200`, [{ method: 'GET', path: '/api/log?src=xray&lines=200', status: 200, body: { ok: true, text: 'line1\nline2' } }]);
  addExec('log_read_quoted', `'${helper}' proxy_control log_read 50`, [{ method: 'GET', path: '/api/log?src=xray&lines=50', status: 200, body: { ok: false, error: 'no log' } }]);
  addExec('log_read_wrong_bin', '/other/bin/xhuskydg_helper proxy_control log_read 200', []);
  addExec('tail', "tail -n 120 '/data/log/xray.log' 2>/dev/null", [{ method: 'GET', path: '/api/log?src=xray&lines=120', status: 200, body: { ok: true, text: 'tail' } }]);
  addExec('log_flush', `${helper} proxy_control log_flush`, [{ method: 'DELETE', path: '/api/log?src=xray', status: 200, body: { ok: true } }]);
  addExec('truncate_log', ": > '/data/logs/xray.log'", [{ method: 'DELETE', path: '/api/log?src=xray', status: 200, body: { ok: false, error: 'e' } }]);
  addExec('truncate_other', ": > '/data/other.log'", []);
  addExec('latency_combined', ` [ -f '/data/run/last' ] && date +%s > '/data/run/last'; cat '/data/run/last' 2>/dev/null; echo '___ADDR_INFO_SPLIT___'; `, [{ method: 'GET', path: '/api/latency', status: 200, body: { ok: true, time: '1700', addr: 'wlan0 1.2.3.4' } }]);
  addExec('latency_running', "[ -f '/data/run/time_res' ] && echo 1 || echo 0", [{ method: 'GET', path: '/api/latency', status: 200, body: { running: true } }]);
  addExec('latency_running_no', "[ -f '/data/run/time_res' ] && echo 1 || echo 0", [{ method: 'GET', path: '/api/latency', status: 200, body: { running: false } }]);
  addExec('proxy_status', `${helper} proxy_control status`, [{ method: 'GET', path: '/api/proxy/status', status: 200, body: { code: 0, out: 'running' } }]);
  addExec('proxy_status_nocode', `${helper} proxy_control status`, [{ method: 'GET', path: '/api/proxy/status', status: 200, body: { out: 'x' } }]);
  addExec('proxy_restart', `${helper} proxy_control restart`, [{ method: 'POST', path: '/api/proxy/restart', status: 200, body: { code: 0, out: 'ok' } }]);
  addExec('proxy_reapply', `${helper} proxy_control reapply`, [{ method: 'POST', path: '/api/proxy/reapply', status: 200, body: { code: 2, out: 'y', err: 'w' } }]);
  addExec('proxy_restart_status0_skip', `${helper} proxy_control bogus`, []);
  addExec('proxy_args_rejected', `${helper} proxy_control start ff:ff`, []);
  addExec('proxy_bad_bin', `/x/bin/xhuskydg_helper proxy_control status`, []);
  addExec('traffic_readonly', `${helper} proxy_control traffic_readonly`, [{ method: 'POST', path: '/api/traffic', status: 200, body: { ok: true, out: 't:0' } }]);
  addExec('traffic_block_quiet', `${helper} proxy_control traffic_block aa:bb:cc:dd:ee:ff >/dev/null 2>&1; echo $?`, [{ method: 'POST', path: '/api/traffic', status: 200, body: { ok: true, out: 'ignored' } }]);
  addExec('traffic_block_quiet_fail', `${helper} proxy_control traffic_block aa:bb:cc:dd:ee:ff >/dev/null 2>&1; echo $?`, [{ method: 'POST', path: '/api/traffic', status: 200, body: { ok: false } }]);
  addExec('traffic_poll_cat', `${helper} proxy_control traffic_poll >/dev/null 2>&1 && cat '/x'`, [{ method: 'GET', path: '/api/traffic', status: 200, body: { ok: true, text: 'T=1', err: 'warn' } }]);
  addExec('cat_hosts', `cat '${DATA}/hosts' 2>/dev/null || echo 'fb line'`, [{ method: 'GET', path: '/api/files/hosts', status: 200, body: { ok: true, exists: true, content: '1.2.3.4 a' } }]);
  addExec('cat_fallback', `cat '${DATA}/settings.base64' 2>/dev/null || echo 'fb line'`, [{ method: 'GET', path: '/api/files/settings', status: 200, body: { ok: true, exists: false, content: '' } }]);
  addExec('cat_fallback_noarg', `cat '${DATA}/hosts' 2>/dev/null || echo `, [{ method: 'GET', path: '/api/files/hosts', status: 200, body: { ok: true, exists: true, content: '' } }]);
  addExec('cat_error', `cat '${DATA}/hosts' 2>/dev/null || echo 'fb'`, [{ method: 'GET', path: '/api/files/hosts', status: 200, body: { ok: false, error: 'denied' } }]);
  addExec('cat_bad_json', `cat '${DATA}/hosts' 2>/dev/null || echo 'fb'`, [{ method: 'GET', path: '/api/files/hosts', status: 200, raw: 'not json' }]);
  addExec('cat_unknown', `cat '${DATA}/nope' 2>/dev/null || echo x`, []);
  addExec('rm_file', `rm -f '${DATA}/excludelist.txt'`, [{ method: 'DELETE', path: '/api/files/excludelist', status: 200, body: { ok: true } }]);
  addExec('rm_file_error', `rm -f '${DATA}/hosts'`, [{ method: 'DELETE', path: '/api/files/hosts', status: 200, body: { ok: false, error: 'denied' } }]);
  addExec('rm_pending_noop', `rm -f '${DATA}/pending_sublist.txt'`, []);
  addExec('rm_processing_noop', `rm -f '/data/x.processing'`, []);
  addExec('rm_unknown', `rm -f '${DATA}/nope.txt'`, []);
  addExec('pending_take', `[ -f '${DATA}/pending_sublist.txt' ] && mv -f '${DATA}/pending_sublist.txt' '${DATA}/pending_sublist.txt.processing' && cat '${DATA}/pending_sublist.txt.processing'`, [
    { method: 'GET', path: '/api/files/pending', status: 200, body: { ok: true, exists: true, content: 'cat1\ncat2' } },
    { method: 'DELETE', path: '/api/files/pending', status: 200, body: { ok: true } },
  ]);
  addExec('pending_empty', `[ -f '${DATA}/pending_sublist.txt' ] && mv -f '${DATA}/pending_sublist.txt' '${DATA}/pending_sublist.txt.processing' && cat '${DATA}/pending_sublist.txt.processing'`, [
    { method: 'GET', path: '/api/files/pending', status: 200, body: { ok: true, exists: true, content: '' } },
  ]);
  addExec('pending_bad_path', `[ -f '${DATA}/hosts' ] && mv -f a b && cat c`, []);
  addExec('rm_rf', `rm -rf '/a' '/b'`, []);
  addExec('mkdir', `mkdir -p '/data/x' && chmod 700 '/data/x'`, []);
  addExec('grep_version', `grep -m1 '^version=' '${MOD}/module.prop' | cut -d= -f2-`, []);
  const geoListCmd = `cd '${DATA}/location_assets' 2>/dev/null || exit 0\nfor f in *.dat; do\n  echo x\ndone`;
  addExec('geo_list', geoListCmd, [{ method: 'GET', path: '/api/geo', status: 200, body: { ok: true, text: 'geoip.dat|1|2|0' } }]);
  addExec('geo_list_bad_dir', `cd '/other' 2>/dev/null || exit 0\nfor f in *.dat; do\n  echo x\ndone`, []);
  addExec('geo_delete', `rm -f '${DATA}/location_assets'/'geoip.dat'\n\necho ok`, [{ method: 'POST', path: '/api/geo/delete', status: 200, body: { ok: true } }]);
  addExec('geo_delete_fail', `rm -f '${DATA}/location_assets'/'geoip.dat'\n\necho ok`, [{ method: 'POST', path: '/api/geo/delete', status: 200, body: { ok: false, error: 'bad' } }]);
  addExec('geo_rename', `cd '${DATA}/location_assets' 2>/dev/null || { echo FAIL; exit 0; }\n[ -e 'b.dat' ] || [ -L 'b.dat' ] && { echo EXISTS; exit 0; }\nmv 'a.dat' 'b.dat' && echo OK || echo FAIL\n`, [{ method: 'POST', path: '/api/geo/rename', status: 200, body: { result: 'OK' } }]);
  addExec('geo_rename_fail', `cd '${DATA}/location_assets' 2>/dev/null || { echo FAIL; exit 0; }\n[ -e 'b.dat' ] || [ -L 'b.dat' ] && { echo EXISTS; exit 0; }\nmv 'a.dat' 'b.dat' && echo OK || echo FAIL\n`, [{ method: 'POST', path: '/api/geo/rename', status: 200, body: { ok: false, result: 'EXISTS' } }]);
  const geoInstallCmd = `umask 022\nmkdir -p '${DATA}/location_assets' && chmod 755 '${DATA}/location_assets'\ncp -f '/cache/dl' '${DATA}/location_assets/geoip.dat.new' || { rm -f '/cache/dl' '${DATA}/location_assets/geoip.dat.new'; echo FAIL_DL; exit 0; }\nrm -f '/cache/dl'\n`;
  addExec('geo_install', geoInstallCmd, [{ method: 'POST', path: '/api/geo/install', status: 200, body: { result: 'OK' } }]);
  addExec('geo_install_fail', geoInstallCmd, [{ method: 'POST', path: '/api/geo/install', status: 200, body: {} }]);
  addExec('geo_install_bad_tmp', `umask 022\nmkdir -p '${DATA}/location_assets' && chmod 755 '${DATA}/location_assets'\ncp -f '/cache/dl' '/tmp/geoip.dat.new' || { x`, []);
  addExec('tcping', `timeout 30 '${MOD}/bin/xhuskydg_helper' tcping 'a.example,b.example' 443 5000 2>/dev/null`, [{ method: 'POST', path: '/api/tcping', status: 200, body: { ok: true, ms: 123 } }]);
  addExec('tcping_status0', `timeout 30 '${MOD}/bin/xhuskydg_helper' tcping 'a.example' 443 5000`, [{ method: 'POST', path: '/api/tcping', status: 0, body: { ok: false, error: 't' } }]);
  addExec('net_addr', `ip -o addr show 2>/dev/null`, [{ method: 'GET', path: '/api/net/addr', status: 200, body: { ok: true, text: '1: lo' } }]);
  addExec('file_zero', `[ -f '/data/x' ] && echo 1 || echo 0`, []);
  addExec('unknown', 'echo hello', []);
  addExec('network_error', `${helper} proxy_control status`, [{ method: 'GET', path: '/api/proxy/status', fail: 'network' }]);
  addExec('timeout_error', `${helper} proxy_control status`, [{ method: 'GET', path: '/api/proxy/status', fail: 'timeout' }]);
  addExec('abort_error', `${helper} proxy_control status`, [{ method: 'GET', path: '/api/proxy/status', fail: 'abort' }]);
  addExec('redirect_401', `${helper} proxy_control status`, [{ method: 'GET', path: '/api/proxy/status', status: 401, body: { ok: false } }]);

  // httpRequest / httpDownload
  const httpReqCases = [];
  const runHttpReq = (optsJson, responses) => {
    ctx.__requests = [];
    const q = responses.slice();
    ctx.__responder = (method, path) => {
      const hit = q.find(r => r.method === method && r.path === path);
      if (hit) { q.splice(q.indexOf(hit), 1); return hit; }
      return { status: 200, body: {} };
    };
    ctx.__cb = null; ctx.cbhttp = (code, body, meta) => { ctx.__cb = { code, body, meta }; };
    ctx.ksu.httpRequest(optsJson, 'cbhttp');
    return { requests: ctx.__requests.map(r => ({ method: r.method, path: r.path, body: r.body })), callback: ctx.__cb };
  };
  for (const c of [
    { opts: JSON.stringify({ url: 'https://example.com', method: 'GET' }), responses: [{ method: 'POST', path: '/api/http', status: 200, body: { ok: true, code: 0, body: 'hello', meta: '{"ok":true,"status":200}' } }] },
    { opts: JSON.stringify({ url: 'https://example.com' }), responses: [{ method: 'POST', path: '/api/http', status: 200, body: { ok: false, error: 'ssrf blocked' } }] },
    { opts: JSON.stringify({ url: 'https://example.com' }), responses: [{ method: 'POST', path: '/api/http', status: 200, body: { code: 7, body: 'x', meta: '' } }] },
    { opts: 'not json', responses: [] },
    { opts: '', responses: [{ method: 'POST', path: '/api/http', status: 200, body: { code: 0, body: '', meta: '{}' } }] },
  ]) {
    httpReqCases.push({ input: c.opts, responses: c.responses, expected: runHttpReq(c.opts, c.responses) });
  }
  const httpDlCases = [];
  const runHttpDl = (optsJson, responses) => {
    ctx.__requests = [];
    const q = responses.slice();
    ctx.__responder = (method, path) => {
      const hit = q.find(r => r.method === method && r.path === path);
      if (hit) { q.splice(q.indexOf(hit), 1); return hit; }
      return { status: 200, body: {} };
    };
    ctx.__cb = null; ctx.cbdl = (code, path, meta) => { ctx.__cb = { code, path, meta }; };
    ctx.ksu.httpDownload(optsJson, 'cbdl');
    return { requests: ctx.__requests.map(r => ({ method: r.method, path: r.path, body: r.body })), callback: ctx.__cb };
  };
  for (const c of [
    { opts: JSON.stringify({ url: 'https://example.com/geo.dat', maxRedirects: 4, timeoutMs: 999 }), responses: [{ method: 'POST', path: '/api/geo/download', status: 200, body: { ok: true, code: 0, path: '/tmp/dl.dat', meta: '{"ok":true}' } }] },
    { opts: JSON.stringify({ url: 'https://example.com/geo.dat' }), responses: [{ method: 'POST', path: '/api/geo/download', status: 200, body: { ok: false, error: 'too big' } }] },
    { opts: '{bad', responses: [] },
  ]) {
    httpDlCases.push({ input: c.opts, responses: c.responses, expected: runHttpDl(c.opts, c.responses) });
  }

  // apps helpers + ksu properties
  ctx.__appsResponse = { ok: true, apps: [
    { packageName: 'com.b', appLabel: 'B', isSystem: true },
    { packageName: 'com.a', appLabel: 'A', isSystem: false },
    { packageName: 'com.c', appLabel: 'C' },
  ] };
  ctx.__requests = [];
  const listAll = ctx.ksu.listPackages('all');
  const listUser = ctx.ksu.listPackages('user');
  const listSystem = ctx.ksu.listPackages('system');
  const listOther = ctx.ksu.listPackages('bogus');
  const infoA = ctx.ksu.getPackagesInfo(JSON.stringify(['com.a', 'zz']));
  const infoBad = ctx.ksu.getPackagesInfo('not json');
  const infoEmpty = ctx.ksu.getPackagesInfo('');
  const appsRequests = ctx.__requests.map(r => ({ method: r.method, path: r.path }));
  const ksuProps = {
    mode: ctx.ksu.mode(), moddir: ctx.ksu.moddir(), datadir: ctx.ksu.datadir(),
    stubdir: ctx.ksu.stubdir(), overrideDir: ctx.ksu.overrideDir(), socksLoopback: ctx.ksu.socksLoopback(),
    sdk: ctx.ksu.sdk(), hasTrafficStats: typeof ctx.ksu.trafficStats,
    hasImportGeo: typeof ctx.ksu.importGeoFile, hasHttpDownload: typeof ctx.ksu.httpDownload,
  };
  // getAppSettings / setAppSettings
  ctx.localStorage.setItem('mv_app_settings', '{"theme":"dark"}');
  const appSettings1 = ctx.ksu.getAppSettings();
  ctx.ksu.setAppSettings('abc');
  const appSettings2 = ctx.ksu.getAppSettings();
  // fallback stubdir/overrideDir with the default (empty stubdir) info
  const fallbackInfo = ctx.ksu.stubdir() + '|' + ctx.ksu.overrideDir();
  // non-root / PC info: stubdir set and trafficStats defined
  const pcInfo = { ok: true, mode: 'nonroot', moddir: '/m', datadir: '/d/f', version: '1', socks: '127.0.0.1:9', stubdir: '/stubs', platform: 'pc' };
  const pcC = makeShimContextWithInfo(pcInfo);
  pcC.__requests = [];
  pcC.__responder = () => ({ status: 200, body: { ok: true, t: 1 } });
  const pcTraffic = typeof pcC.ksu.trafficStats === 'function' ? pcC.ksu.trafficStats() : null;
  const pcTrafficRequests = pcC.__requests.slice();
  const pc = {
    mode: pcC.ksu.mode(), stubdir: pcC.ksu.stubdir(), overrideDir: pcC.ksu.overrideDir(),
    trafficType: typeof pcC.ksu.trafficStats, traffic: pcTraffic, requests: pcTrafficRequests,
  };
  // pc openUrl -> POST /api/open (http/https only), no window.open
  pcC.__requests = []; pcC.__responder = () => ({ status: 200, body: { ok: true } });
  pcC.ksu.openUrl('https://example.com/a');
  pcC.ksu.openUrl('javascript:alert(1)');
  const pcOpenReq = pcC.__requests.slice();
  // MV_REMOTE surface
  const mvKeys = Object.keys(ctx.MV_REMOTE).sort();
  const fileKey = ctx.MV_REMOTE.fileKey(`${DATA}/hosts`);
  // xhr via MV_REMOTE sync + async
  ctx.__requests = []; ctx.__responder = () => ({ status: 200, body: { ok: true, v: 1 } });
  const syncRes = ctx.MV_REMOTE.xhr('GET', '/api/test', null, false);
  ctx.__cb = null;
  ctx.MV_REMOTE.xhr('POST', '/api/test', { a: 1 }, true, (r) => { ctx.__cb = r; });
  const mvXhr = { sync: syncRes, asyncCallback: ctx.__cb, requests: ctx.__requests.map(r => ({ method: r.method, path: r.path, body: r.body })) };

  writeFixture('remote_shim.json', {
    timeout, unq, fileKey: fk, execCases, httpRequest: httpReqCases, httpDownload: httpDlCases,
    apps: { all: listAll, user: listUser, system: listSystem, other: listOther, infoA, infoBad, infoEmpty,
      requests: appsRequests },
    ksuProps, appSettings: { get1: appSettings1, getAfterSet: appSettings2 },
    fallbackInfo, pc, pcOpenReq, mvKeys, fileKeyValue: fileKey, mvXhr,
  });
}

function makeShimContextWithInfo(info) {
  const ctx = makeShimContext();
  // Rebuild the shim in a fresh context with the given info.
  const dom = makeFakeDom();
  const c = makeWebContext({});
  c.document = dom;
  c.__requests = [];
  c.__info = info;
  c.__responder = null;
  c.__appsResponse = { ok: true, apps: [] };
  class FakeXHR {
    constructor() { this.status = 0; this.responseText = ''; }
    open(m, u, a) { this._m = m; this._u = u; this._a = a; }
    setRequestHeader() {}
    send(body) {
      c.__requests.push({ method: this._m, path: this._u });
      const r = this._u === '/api/session' ? { status: 200, body: { ok: true, csrf: 't' } }
        : this._u === '/api/info' ? { status: 200, body: c.__info }
        : (c.__responder ? c.__responder(this._m, this._u) : { status: 200, body: {} });
      this.status = r.status;
      this.responseText = JSON.stringify(r.body);
      if (this.onload) this.onload();
    }
  }
  c.XMLHttpRequest = FakeXHR;
  c.sessionStorage = { getItem() { return 't'; }, setItem() {}, removeItem() {} };
  c.location = { replace() {} };
  c.navigator = { language: 'en-US' };
  c.addEventListener = () => {};
  c.open = () => {};
  vm.runInContext(read('remote-shim.js'), c, { filename: 'remote-shim.js' });
  return c;
}

// ---------------------------------------------------------------------------
// 11. remote-override.js + remotewebui.js + remote-login.js
// ---------------------------------------------------------------------------
async function buildRemoteOverrideFixtures() {
  const clone = (x) => JSON.parse(JSON.stringify(x));
  const DATA = '/data/user/0/app/files';
  const ctx = makeWebContext({});
  ctx.__xhrs = [];
  ctx.__fileKey = (p) => p.indexOf(DATA + '/') === 0 ? ({ 'hosts': 'hosts', 'settings.base64': 'settings', 'config.v3.json': 'config', 'profiles.base64': 'profiles' })[p.slice(DATA.length + 1)] || null : null;
  ctx.__xhrResponder = () => ({ ok: true });
  const fileToKey = (path) => ctx.__fileKey(path);
  ctx.MV_REMOTE = {
    info: { platform: 'android' },
    fileKey: fileToKey,
    xhr(method, path, body, async, cb) {
      ctx.__xhrs.push({ method, path, body, async: !!async });
      const r = ctx.__xhrResponder(method, path, body);
      if (cb) cb(r);
    },
  };
  ctx._isReservedLocalName = (name) => /^(localdns|gateway\.local|dns-gateway\.local)$/i.test(String(name));
  ctx.__slot = 3;
  ctx._acquireTestSlot = () => { ctx.__acquired = true; return ctx.__slot; };
  ctx._releaseTestSlot = (slot) => { ctx.__released = slot; };
  ctx._buildXrayTestInbound = (base, slot, mode, url) => {
    ctx.__buildArgs = { base, slot, mode, url };
    if (ctx.__buildThrows) throw new Error('bad config');
    return { configStr: '{"pinned":' + slot + '}' };
  };
  ctx._pinProbeDns = async (cfg) => { ctx.__pinnedArg = cfg; return '{"final":true}'; };
  ctx.utoa = (s) => Buffer.from(String(s), 'utf8').toString('base64');
  vm.runInContext('const OBS_WAIT_MS = 12000; const OBS_SUBJECT = "proxy";', ctx);
  vm.runInContext(read('remote-override.js'), ctx, { filename: 'remote-override.js' });
  // Keep the reference _pinProbeDns reachable, then restore the simple stub
  // for the _runObsProbe cases (which only check that it is called and its
  // result is used).
  ctx.__realPinProbeDns = ctx._pinProbeDns;
  ctx._pinProbeDns = async (cfg) => { ctx.__pinnedArg = cfg; return '{"final":true}'; };
  ctx._collectOutboundDomains = (cfg) => (cfg && Array.isArray(cfg.__domains)) ? cfg.__domains : [];
  const pinCases = [];
  for (const c of [
    { id: 'resolve-one', cfg: { __domains: ['a.example.com'], outbounds: [] }, resp: { '/api/resolve': { ok: true, ips: ['1.2.3.4', ''] } } },
    { id: 'existing-host-wins', cfg: { __domains: ['a.example.com'], dns: { hosts: { 'a.example.com': ['9.9.9.9'] } } }, resp: { '/api/resolve': { ok: true, ips: ['1.2.3.4'] } } },
    { id: 'reserved-skipped', cfg: { __domains: ['localdns'] }, resp: { '/api/resolve': { ok: true, ips: ['1.2.3.4'] } } },
    { id: 'no-domains', cfg: { outbounds: [] }, resp: { '/api/resolve': { ok: true, ips: ['1.2.3.4'] } } },
    { id: 'empty-answer', cfg: { __domains: ['none.example'], dns: { hosts: {} } }, resp: { '/api/resolve': { ok: false } } },
    { id: 'two-domains', cfg: { __domains: ['a.example.com', 'b.example.com'], dns: null }, resp: { '/api/resolve': { ok: true, ips: ['5.6.7.8'] } } },
  ]) {
    ctx.__xhrs = [];
    ctx.__xhrResponder = (method, path) => path === '/api/resolve' ? c.resp['/api/resolve'] || { ok: false } : { ok: true };
    let res = null, err = null;
    try { res = await ctx.__realPinProbeDns(JSON.stringify(c.cfg)); } catch (e) { err = String(e && e.message || e); }
    pinCases.push({
      input: c,
      expected: { result: res === null ? null : JSON.parse(res), error: err, xhrs: clone(ctx.__xhrs) },
    });
  }

  // writeFileB64 remote override
  const writeCases = [];
  for (const c of [
    { path: `${DATA}/hosts`, content: '1.2.3.4 a.com\n', resp: { ok: true } },
    { path: `${DATA}/settings.base64`, content: 'abc', resp: { ok: false, error: 'denied' } },
    { path: `${DATA}/config.v3.json`, content: 123, resp: { ok: false } },
    { path: `${DATA}/profiles.base64`, content: 'x', resp: { ok: true } },
    { path: '/etc/passwd', content: 'x', resp: { ok: true } },
  ]) {
    ctx.__xhrs = []; ctx.__xhrResponder = () => c.resp;
    let cbArgs = null;
    ctx.writeFileB64(c.path, c.content, (a, b, e) => { cbArgs = [a, b, e]; });
    writeCases.push({ input: c, expected: { xhrs: clone(ctx.__xhrs), cb: cbArgs } });
  }
  // no callback allowed too
  ctx.__xhrs = []; ctx.__xhrResponder = () => ({ ok: true });
  ctx.writeFileB64(`${DATA}/hosts`, 'x');
  const noCbXhrs = clone(ctx.__xhrs);

  // _getSystemDnsServers
  const dns = ctx._getSystemDnsServers();

  // _resolveDomainViaServers
  const resolveCases = [];
  for (const c of [
    { domain: 'example.com', resp: { ok: true, ips: ['1.1.1.1', '', 2, '2.2.2.2', null] } },
    { domain: 'localdns', resp: { ok: true, ips: ['1.1.1.1'] } },
    { domain: 'gateway.local', resp: { ok: true, ips: ['1.1.1.1'] } },
    { domain: 'bad.example', resp: { ok: false, error: 'x' } },
    { domain: 'bad.example', resp: { ok: true, ips: 'nope' } },
  ]) {
    ctx.__xhrs = []; ctx.__xhrResponder = () => c.resp;
    const ips = await ctx._resolveDomainViaServers(c.domain);
    resolveCases.push({ input: c, expected: { ips, xhrs: clone(ctx.__xhrs) } });
  }

  // _startProbeXray
  const probeCases = [];
  for (const c of [
    { tmpFile: '/data/run/probe/3.json', config: 'e30=', resp: { ok: true, handle: 'p-3' } },
    { tmpFile: '/data/run/probe/4.json', config: 'e30=', resp: { ok: true } },
    { tmpFile: '/data/run/probe/4.json', config: 'e30=', resp: { ok: false, handle: 'x' } },
    { tmpFile: '/data/run/probe/abc.json', config: 'e30=', resp: { ok: true, handle: 'p-1' } },
    { tmpFile: '12.json', config: 'e30=', resp: { ok: true, handle: 'p-1' } },
  ]) {
    ctx.__xhrs = []; ctx.__xhrResponder = () => c.resp;
    const handle = await ctx._startProbeXray(c.tmpFile, c.config);
    probeCases.push({ input: c, expected: { handle, xhrs: clone(ctx.__xhrs) } });
  }
  // _stopProbeXray
  const stopCases = [];
  for (const c of [{ handle: 'p-3' }, { handle: '' }, { handle: null }]) {
    ctx.__xhrs = []; ctx.__xhrResponder = () => ({ ok: true });
    await ctx._stopProbeXray(c.handle);
    stopCases.push({ input: c, expected: { xhrs: clone(ctx.__xhrs) } });
  }
  // _runObsProbe
  const obsCases = [];
  for (const c of [
    { out: 'tag\t1\t9\nproxy\t1\t123\nother\t1\t5', buildThrows: false },
    { out: 'proxy\t1\t0', buildThrows: false },
    { out: 'proxy\t0\t42', buildThrows: false },
    { out: 'proxy\t1\tabc', buildThrows: false },
    { out: '', buildThrows: false, ok: false },
    { out: 'proxy\t1\t123', buildThrows: true },
  ]) {
    ctx.__xhrs = []; ctx.__released = undefined; ctx.__acquired = false; ctx.__buildArgs = null; ctx.__pinnedArg = null;
    ctx.__buildThrows = !!c.buildThrows;
    ctx.__xhrResponder = (method, path, body) => path === '/api/probe/obs'
      ? (c.ok === false ? { ok: false, error: 'x' } : { ok: true, out: c.out })
      : { ok: true };
    const ms = await ctx._runObsProbe('{"base":1}', 'https://probe.example');
    obsCases.push({
      input: { buildThrows: !!c.buildThrows, ok: c.ok !== false, out: c.ok === false ? '' : c.out },
      expected: { ms, xhrs: clone(ctx.__xhrs), released: ctx.__released === undefined ? null : ctx.__released,
        acquired: ctx.__acquired, pinnedArg: ctx.__pinnedArg, buildArgs: ctx.__buildArgs },
    });
  }

  writeFixture('remote_override.json', {
    writeCases, noCbXhrs, dns, resolveCases, probeCases, stopCases, obsCases, pinCases,
  });
}

function buildRemotewebuiFixtures() {
  const clone = (x) => JSON.parse(JSON.stringify(x));
  const dom = makeFakeDom();
  const ctx = makeWebContext({});
  ctx.document = dom;
  vm.runInContext(read('i18n.js'), ctx, { filename: 'i18n.js' });
  ctx.window.t = (k) => vm.runInContext('i18n.en[__k] || __k', Object.assign(ctx, { __k: k }));
  ctx.__rwApplyCalls = [];
  ctx.__rwApplyResult = { ok: true };
  ctx.__rwState = { hasPassword: true, user: 'admin', bind: '0.0.0.0,::', port: 8080, enabled: false, listening: false };
  ctx.ksu = {
    remoteWebGet(id) { ctx[id](JSON.stringify(ctx.__rwState)); },
    remoteWebApply(json, id) {
      const body = JSON.parse(json);
      ctx.__rwApplyCalls.push(body);
      if (ctx.__rwApplyResult.ok) ctx.__rwState = Object.assign({}, ctx.__rwState, body);
      ctx[id](JSON.stringify(ctx.__rwApplyResult));
    },
  };
  const src = injectIifeExports(read('remotewebui.js'),
    'globalThis.__rw = { paint, openDialog, closeDialog, load, apply, getState: function(){ return state; }, tr };');
  vm.runInContext(src, ctx, { filename: 'remotewebui.js' });
  const rw = ctx.__rw;
  for (const id of ['remote-web-modal', 'rw-user', 'rw-pass', 'rw-bind', 'rw-port', 'rw-msg', 'rw-ok', 'rw-cancel', 'rw-config', 'rw-summary', 'rw-status', 'rw-enabled']) dom.getElementById(id);

  const paintCases = [];
  const states = [
    { hasPassword: false, user: '', bind: '', port: 0, enabled: false, listening: false },
    { hasPassword: true, user: 'admin', bind: '0.0.0.0,::', port: 8080, enabled: true, listening: true },
    { hasPassword: true, user: '', bind: '127.0.0.1', port: 9090, enabled: true, listening: false, log: 'bind failed' },
    { hasPassword: 1, user: 'u', defaultPort: 8181, enabled: 1, listening: 1 },
  ];
  for (const r of states) {
    rw.paint(r);
    paintCases.push({
      input: r,
      expected: {
        state: rw.getState(),
        summary: dom._els['rw-summary'].textContent,
        status: dom._els['rw-status'].textContent,
        checked: dom._els['rw-enabled'].checked,
        available: dom._els['remote-web-modal'].style.display,
      },
    });
  }
  // dialog open/close
  rw.paint({ hasPassword: true, user: 'admin', bind: '0.0.0.0,::', port: 8080, enabled: false });
  rw.openDialog(true);
  const dialogOpen = {
    user: dom._els['rw-user'].value, pass: dom._els['rw-pass'].value, bind: dom._els['rw-bind'].value,
    port: dom._els['rw-port'].value, msg: dom._els['rw-msg'].textContent, display: dom._els['remote-web-modal'].style.display,
    focused: dom._els['rw-pass'].focused === true,
  };
  rw.closeDialog();
  const dialogClosed = dom._els['remote-web-modal'].style.display;
  // dialog validation: first time (hasPassword false) empty password -> error message, no apply call
  rw.paint({ hasPassword: false, user: 'u', bind: 'b', port: 1, enabled: false });
  rw.openDialog(true);
  dom._els['rw-bind'].value = '0.0.0.0'; dom._els['rw-port'].value = '9090';
  dom._els['rw-user'].value = 'newuser'; dom._els['rw-pass'].value = '';
  ctx.__rwApplyCalls = [];
  dom._els['rw-ok'].click();
  const dialogValidation = { msg: dom._els['rw-msg'].textContent, applyCalls: clone(ctx.__rwApplyCalls) };
  // dialog ok with password -> apply called with body
  dom._els['rw-pass'].value = 'secret';
  dom._els['rw-ok'].click();
  const dialogOk = { applyCalls: clone(ctx.__rwApplyCalls), modalDisplay: dom._els['remote-web-modal'].style.display };
  // toggle when no password -> opens dialog and reverts checkbox
  rw.paint({ hasPassword: false, user: 'u', bind: 'b', port: 1, enabled: false });
  dom._els['rw-enabled'].checked = true;
  dom._els['rw-ok'].value = '';
  ctx.__rwApplyCalls = [];
  (dom._els['rw-enabled']._listeners.change || []).forEach(fn => fn.call(dom._els['rw-enabled'], {}));
  const toggleNoPass = { checked: dom._els['rw-enabled'].checked, modalDisplay: dom._els['remote-web-modal'].style.display, applyCalls: clone(ctx.__rwApplyCalls) };
  // toggle apply failure -> status error + checked reverted
  rw.paint({ hasPassword: true, user: 'u', bind: 'b', port: 1, enabled: false });
  ctx.__rwApplyResult = { ok: false, error: 'port busy' };
  ctx.__rwApplyCalls = [];
  dom._els['rw-enabled'].checked = true;
  (dom._els['rw-enabled']._listeners.change || []).forEach(fn => fn.call(dom._els['rw-enabled'], {}));
  const toggleFail = { checked: dom._els['rw-enabled'].checked, status: dom._els['rw-status'].textContent, applyCalls: clone(ctx.__rwApplyCalls) };
  // toggle success -> enabled state updated
  rw.paint({ hasPassword: true, user: 'u', bind: 'b', port: 1, enabled: false });
  ctx.__rwApplyResult = { ok: true };
  ctx.__rwApplyCalls = [];
  dom._els['rw-enabled'].checked = true;
  (dom._els['rw-enabled']._listeners.change || []).forEach(fn => fn.call(dom._els['rw-enabled'], {}));
  const toggleOk = { state: rw.getState(), applyCalls: clone(ctx.__rwApplyCalls) };

  writeFixture('remotewebui.json', { paintCases, dialogOpen, dialogClosed, dialogValidation, dialogOk, toggleNoPass, toggleFail, toggleOk });
}

function buildRemoteLoginFixtures() {
  const clone = (x) => JSON.parse(JSON.stringify(x));
  const setup = (navigatorLanguage) => {
    const dom = makeFakeDom();
    const ctx = makeWebContext({});
    ctx.document = dom;
    ctx.navigator = { language: navigatorLanguage };
    ctx.__xhrs = [];
    ctx.__xhrResponse = { status: 200, body: '{"ok":true,"csrf":"tok"}' };
    ctx.__session = {};
    ctx.sessionStorage = { setItem(k, v) { ctx.__session[k] = String(v); }, getItem(k) { return ctx.__session[k] ?? null; } };
    ctx.locations = [];
    ctx.location = { replace(u) { ctx.locations.push(u); } };
    class FakeXHR {
      constructor() { this.status = 0; this.responseText = ''; this._headers = {}; }
      open(m, u) { this._m = m; this._u = u; }
      setRequestHeader(k, v) { this._headers[k] = v; }
      send(body) {
        ctx.__xhrs.push({ method: this._m, url: this._u, body: JSON.parse(body), headers: this._headers });
        const r = ctx.__xhrResponse;
        if (r.networkError) { this.status = 0; if (this.onerror) this.onerror(); return; }
        this.status = r.status; this.responseText = r.body; if (this.onload) this.onload();
      }
    }
    ctx.XMLHttpRequest = FakeXHR;
    vm.runInContext(read('remote-login.js'), ctx, { filename: 'remote-login.js' });
    return ctx;
  };
  // labels per language
  const labelCases = ['vi-VN', 'en-US', 'VI', 'fr-FR'].map(lang => {
    const c = setup(lang);
    return {
      lang,
      expected: {
        htmlLang: c.document.documentElement.lang,
        sub: c.document._els['sub'].textContent, user: c.document._els['l-user'].textContent,
        pass: c.document._els['l-pass'].textContent, go: c.document._els['go'].textContent,
      },
    };
  });
  const submitCases = [];
  const runSubmit = (user, pass, xhrResponse) => {
    const ctx = setup('en-US');
    ctx.__xhrResponse = xhrResponse;
    ctx.document._els['user'].value = user;
    ctx.document._els['pass'].value = pass;
    (ctx.document._els['go']._listeners.click || []).forEach(fn => fn.call(ctx.document._els['go'], {}));
    return {
      xhrs: clone(ctx.__xhrs), msg: ctx.document._els['msg'].textContent,
      passValue: ctx.document._els['pass'].value, goDisabled: ctx.document._els['go'].disabled,
      session: clone(ctx.__session), locations: ctx.locations.slice(),
    };
  };
  for (const c of [
    { user: '  admin ', pass: ' pw ', resp: { status: 200, body: '{"ok":true,"csrf":"csrf1"}' } },
    { user: 'admin', pass: '', resp: { status: 200, body: '{}' } },
    { user: '   ', pass: 'x', resp: { status: 200, body: '{}' } },
    { user: 'admin', pass: 'bad', resp: { status: 403, body: '{"ok":false,"error":"Wrong password"}' } },
    { user: 'admin', pass: 'bad', resp: { status: 500, body: 'not json' } },
    { user: 'admin', pass: 'pw', resp: { status: 200, body: '{"ok":false}' } },
    { user: 'admin', pass: 'pw', resp: { status: 200, body: '{"ok":true}' } },
    { user: 'admin', pass: 'pw', resp: { networkError: true } },
  ]) {
    submitCases.push({ input: c, expected: runSubmit(c.user, c.pass, c.resp) });
  }
  writeFixture('remote_login.json', { labelCases, submitCases });
}

// ---------------------------------------------------------------------------
// 14. main.js remaining pure logic (U9)
// ---------------------------------------------------------------------------

function extractMainFunction(source, name) {
  const start = source.indexOf('function ' + name + '(');
  if (start < 0) throw new Error('main.js function not found: ' + name);
  const open = source.indexOf('{', start);
  if (open < 0) throw new Error('function body not found: ' + name);
  let depth = 0, inStr = null, inLine = false, inBlock = false, inRe = false, inReClass = false, prevSig = '';
  for (let i = open; i < source.length; i++) {
    const c = source[i], n = source[i + 1];
    if (inLine) { if (c === '\n') inLine = false; continue; }
    if (inBlock) { if (c === '*' && n === '/') { inBlock = false; i++; } continue; }
    if (inStr) { if (c === '\\') { i++; continue; } if (c === inStr) inStr = null; continue; }
    if (inRe) {
      if (c === '\\') { i++; continue; }
      if (c === '[') inReClass = true;
      else if (c === ']') inReClass = false;
      else if (c === '/' && !inReClass) { inRe = false; prevSig = '/'; }
      continue;
    }
    if (c === '/' && n === '/') { inLine = true; i++; continue; }
    if (c === '/' && n === '*') { inBlock = true; i++; continue; }
    if (c === '"' || c === "'" || c === '`') { inStr = c; prevSig = c; continue; }
    if (c === '/' && n !== '=' && '(,=:[!&|?{};'.includes(prevSig)) { inRe = true; inReClass = false; continue; }
    if (c === '{') depth++;
    else if (c === '}') { depth--; if (depth === 0) return source.slice(start, i + 1); }
    if (!/\s/.test(c)) prevSig = c;
  }
  throw new Error('unbalanced braces extracting ' + name);
}

function extractMainConstObj(source, name) {
  const start = source.indexOf('const ' + name + ' = ');
  if (start < 0) throw new Error('main.js const not found: ' + name);
  let open = -1;
  for (let i = start; i < source.length; i++) {
    if (source[i] === '{' || source[i] === '[') { open = i; break; }
    if (source[i] === ';' || source[i] === '\n') break;
  }
  if (open < 0) {
    const nl = source.indexOf('\n', start);
    return source.slice(start, nl < 0 ? undefined : nl).trim();
  }
  let depth = 0, inStr = null;
  for (let i = open; i < source.length; i++) {
    const c = source[i];
    if (inStr) { if (c === '\\') i++; else if (c === inStr) inStr = null; continue; }
    if (c === '"' || c === "'" || c === '`') { inStr = c; continue; }
    if (c === '{' || c === '[') depth++;
    else if (c === '}' || c === ']') {
      depth--;
      if (depth === 0) return source.slice(start, i + 1) + ';';
    }
  }
  throw new Error('unbalanced const ' + name);
}

function extractMainConstLine(source, name) {
  const m = source.match(new RegExp('^const ' + name + ' = .*;$', 'm'));
  if (!m) throw new Error('main.js const line not found: ' + name);
  return m[0];
}

function makeMainCtx({ elements = {}, ksu = undefined, fakeDom = false } = {}) {
  const ctx = makeWebContext({ elements, ksu });
  if (fakeDom) ctx.document = makeFakeDom();
  loadBaseScripts(ctx);
  return ctx;
}

function loadMainExtras(ctx, main, fns, constObjs = [], constLines = []) {
  const code = [
    ...fns.map((n) => extractMainFunction(main, n)),
    ...constObjs.map((n) => extractMainConstObj(main, n)),
    ...constLines.map((n) => extractMainConstLine(main, n)),
    'this.__mf = {' + fns.map((n) => n + ': ' + n).join(', ') + '};',
  ].join('\n');
  vm.runInContext(code, ctx, { filename: 'main.js#extracted-main-logic' });
  vm.runInContext('this.__cm = {' + constObjs.concat(constLines).map((n) => n + ': ' + n).join(', ') + '};', ctx);
  return ctx.__mf;
}

function setMainAdv(ctx, obj) {
  ctx.__adv = JSON.stringify(obj);
  vm.runInContext('advSettings = JSON.parse(__adv);', ctx);
}
function setMainProfiles(ctx, obj) {
  ctx.__profiles = JSON.stringify(obj);
  vm.runInContext('profiles = JSON.parse(__profiles);', ctx);
}
function setMainLang(ctx, lang) {
  ctx.__lang = lang;
  vm.runInContext('currentLang = __lang;', ctx);
}
const cloneJson = (x) => JSON.parse(JSON.stringify(x));

function buildMainLogicFixtures() {
  const main = read('main.js');
  const fx = {};

  // ---- A. host/DNS helpers -------------------------------------------------
  {
    const ctx = makeMainCtx();
    const fn = loadMainExtras(ctx, main, [
      '_isReservedLocalName', '_hostOf', '_collectOutboundDomains', '_collectDnsServerDomains',
      '_getSystemDnsServers', '_getOutboundResolverServers', 'dnsSettingsFor', 'dnsSetting',
    ], [], ['RESERVED_LOCAL_NAMES', 'RESERVED_LOCAL_SUFFIX_RE', 'SYSDNS_DOMAIN_RE']);
    fx.hostOf = ['example.com', 'example.com:443', '[2001:db8::1]:443', '[2001:db8::1]',
      'https://Foo.COM:8443/path?x=1#frag', 'quic+local://223.5.5.5', '  spaced  ', '',
      '2606:4700::1111', '[broken', 'host?x', 'HOST#frag', 'http://[::1]:80/x', '1.2.3.4:53',
      'a@b.example', 'tcp://host:53', 'QUIC+LOCAL://[::1]'].map((input) => ({ input, expected: fn._hostOf(input) }));

    fx.reservedLocal = ['localhost', 'LOCALHOST.', 'gateway.local', 'gateway.local.', 'a.local',
      'x.localdomain', 'foo.localhost', 'localdns', 'local', 'example.com', 'localdns.example.com',
      '.local', 'a.b.LOCAL', 'sub.local.\n', ' gateway.local ', 'notlocal'].map((input) => ({
      input, expected: fn._isReservedLocalName(input),
    }));

    const deep = (n, leaf) => (n <= 0 ? leaf : { child: deep(n - 1, leaf) });
    const outCfg = {
      outbounds: [
        { protocol: 'vless', tag: 'proxy', settings: { vnext: [{ address: 'Example.COM', port: 443, users: [] }], response: { headers: { Host: 'cdn.example.net' } } } },
        { protocol: 'freedom', tag: 'direct', settings: { vnext: [{ address: 'ignored.example.com' }] } },
        { protocol: 'blackhole', tag: 'block' },
        { protocol: 'dns', tag: 'dns-out', settings: { address: 'dns.example.com' } },
        { protocol: 'loopback', tag: 'loop', settings: { address: 'loop.example.com' } },
        { protocol: 'trojan', settings: { servers: [
          { address: 'https://srv.example.org:443/path' }, { address: '[2001:db8::1]:443' },
          { address: '1.1.1.1' }, { address: 'localhost' }, { address: 'foo.local' },
          { address: 'localdns' }, { address: 'dotless' }, { address: 'foo.localdomain' },
          { address: 'engage.cloudflareclient.com:2408' } ] } },
        { protocol: 'wireguard', settings: { peers: [{ endpoint: 'Engage.CloudflareClient.com:2408' }], address: '172.16.0.2' } },
        { protocol: 'socks', settings: { servers: [{ address: 'user.example.com?x=1' }] } },
        { protocol: 'http', settings: { host: 'h1.example.com', nested: deep(4, { address: 'deep5.example.com' }) } },
        { protocol: 'http', settings: { nested: deep(7, { address: 'deep8.example.com' }) } },
        { protocol: 'vmess', settings: null },
        null,
        { protocol: 'vless', settings: { a: [{ server: 'arr.example.com' }, 'str', 5, null, { address: 'x.example.com:443' }] } },
      ],
    };
    const outCfg2 = { outbounds: [{ protocol: 'trojan', settings: { address: 'dup.example.com', other: { endpoint: 'DUP.example.com' } } }] };
    fx.collectOutboundDomains = [outCfg, outCfg2, { outbounds: [] }, {}, { outbounds: 'nope' }, { outbounds: [null, { protocol: 'vless' }] }]
      .map((cfg) => ({ cfg, expected: fn._collectOutboundDomains(cfg) }));

    const dnsCfg = { dns: { servers: [
      'tls://dns.adguard.com', 'https://Dns.AdGuard.com/dns-query', 'quic+local://223.5.5.5',
      'tcp://host.example.com:53', '8.8.8.8', 'dns.google', 'localhost', 'fakedns', 'dotless',
      'foo.local', 'a.localhost', { address: 'https://one.one.one.one/dns-query' },
      { address: 123 }, { foo: 'x' }, null, 42, 'dns.google', 'udp://[2606:4700::1111]:53',
      'https://dns.example.org:443/q', 'tls://a.b',
    ] } };
    fx.collectDnsServerDomains = [dnsCfg, { dns: { servers: [] } }, { dns: {} }, {}, null, { dns: { servers: 'x' } }]
      .map((cfg) => ({ cfg, expected: fn._collectDnsServerDomains(cfg) }));

    ctx.console = { ...console, warn() {} };
    const sysCases = [
      { present: false },
      { present: true, ret: 'not json' },
      { present: true, ret: '{"a":1}' },
      { present: true, ret: 'null' },
      { present: true, ret: '[]' },
      { present: true, ret: '""' },
      { present: true, ret: '["1.1.1.1"," 8.8.8.8 ","8.8.8.8","0.0.0.0","::","fe80::1%wlan0","bad","1.1.1.1","",null,123," 2001:db8::1  "]' },
      { present: true, throws: true },
    ];
    fx.systemDns = sysCases.map((c) => {
      if (!c.present) delete ctx.ksu;
      else if (c.throws) ctx.ksu = { getSystemDnsServers() { throw new Error('x'); } };
      else ctx.ksu = { getSystemDnsServers() { return c.ret; } };
      return { present: c.present, ret: c.throws ? null : c.ret, throws: !!c.throws, expected: fn._getSystemDnsServers() };
    });

    const sysJson = '["1.1.1.1"," 8.8.8.8 ","8.8.8.8","0.0.0.0","::","fe80::1%wlan0","bad","2001:db8::1"]';
    ctx.ksu = { getSystemDnsServers() { return sysJson; } };
    const resolverCases = [
      { adv: { localDns: false }, sys: sysJson },
      { adv: { localDns: true, dnsSystemResolveOutbound: true, dnsOutboundDomain: 'whatever' }, sys: sysJson },
      { adv: { localDns: true, dnsSystemResolveOutbound: false, dnsOutboundDomain: 'quic+local://223.5.5.5, 1.1.1.1:53; [2606:4700::1111]\nhttps://one.one.one.one/dns-query tcp://8.8.4.4:53 0.0.0.0 :: hostname.example localdns 223.5.5.5' }, sys: sysJson },
      { adv: { localDns: true, dnsSystemResolveOutbound: false, dnsOutboundDomain: '' }, sys: sysJson },
      { adv: { localDns: true, dnsSystemResolveOutbound: false, dnsOutboundDomain: '   ' }, sys: sysJson },
      { adv: { localDns: true, dnsSystemResolveOutbound: false, dnsOutboundDomain: 123 }, sys: sysJson },
      { adv: { localDns: true, dnsSystemResolveOutbound: false, dnsOutboundDomain: '1.1.1.1, tcp://8.8.8.8:53, host.example' }, sys: sysJson },
      { adv: { localDns: false, dnsSystemResolveOutbound: false, dnsOutboundDomain: '1.2.3.4' }, sys: sysJson },
      { adv: { localDns: true, dnsSystemResolveOutbound: false, dnsOutboundDomain: 'localdns 9.9.9.9 localdns' }, sys: sysJson },
      { adv: { localDns: true, dnsSystemResolveOutbound: false, dnsOutboundDomain: 'localdns' }, sys: '[]' },
      { adv: { localDns: true, dnsSystemResolveOutbound: false, dnsOutboundDomain: 'localdns' }, sys: 'bad' },
      { adv: { localDns: true, dnsSystemResolveOutbound: 0, dnsOutboundDomain: '1.2.3.4' }, sys: sysJson },
      { adv: { localDns: true, dnsSystemResolveOutbound: null, dnsOutboundDomain: '1.2.3.4' }, sys: sysJson },
    ];
    fx.outboundResolvers = resolverCases.map((c) => {
      setMainAdv(ctx, c.adv);
      ctx.ksu = { getSystemDnsServers() { return c.sys; } };
      return { adv: c.adv, sys: c.sys, expected: fn._getOutboundResolverServers() };
    });
    setMainAdv(ctx, {});
  }

  // ---- B. validateCustomConfig --------------------------------------------
  {
    const ctxRoot = makeMainCtx();
    const ctxNR = makeMainCtx({ ksu: { mode: () => 'nonroot', moddir: () => '/m', datadir: () => '/d', stubdir: () => '/s' } });
    const fnsRoot = loadMainExtras(ctxRoot, main, ['validateCustomConfig', '_stripMark255']);
    const fnsNR = loadMainExtras(ctxNR, main, ['validateCustomConfig', '_stripMark255']);
    const socksNR = vm.runInContext('SOCKS_TEST_ADDR + ":" + SOCKS_TEST_PORT', ctxNR);
    const socksRoot = vm.runInContext('SOCKS_TEST_ADDR + ":" + SOCKS_TEST_PORT', ctxRoot);

    const base = () => ({
      log: { loglevel: 'warning' },
      inbounds: [
        { tag: 'socks-test-in', protocol: 'socks', port: 808, listen: '127.17.1.3', settings: { auth: 'noauth', udp: true } },
        { tag: 'tun-in', protocol: 'tun', settings: { name: 'xraytun0', mtu: 1350 } },
      ],
      outbounds: [
        { tag: 'proxy', protocol: 'vless', settings: { vnext: [] }, streamSettings: { network: 'tcp' } },
        { tag: 'direct', protocol: 'freedom' },
        { tag: 'block', protocol: 'blackhole', settings: { response: { type: 'http' } } },
      ],
      routing: { domainStrategy: 'IPIfNonMatch', rules: [{ type: 'field', port: 53, outboundTag: 'direct' }] },
    });
    const cases = [];
    const push = (id, text, opts = {}) => cases.push({ id, text, nonRoot: !!opts.nonRoot, lang: opts.lang || 'en', reasonAny: !!opts.reasonAny });
    push('empty', '');
    push('whitespace', '  \n\t ');
    push('invalid-json', '{bad', { reasonAny: true });
    push('root-array', '[1,2]');
    push('root-null', 'null');
    push('root-number', '5');
    push('root-string', '"x"');
    push('missing-outbounds', '{}');
    push('outbounds-object', '{"outbounds":{}}');
    push('outbounds-empty', '{"outbounds":[]}');
    {
      const c = base(); c.inbounds = [c.inbounds[0]]; push('no-tun', JSON.stringify(c));
    }
    {
      const c = base(); c.inbounds[1].settings = {}; push('tun-name-missing', JSON.stringify(c));
    }
    {
      const c = base(); c.inbounds[1].settings.name = 'tun0'; push('tun-name-wrong', JSON.stringify(c));
    }
    {
      const c = base(); c.inbounds[1].settings.name = 123; push('tun-name-number', JSON.stringify(c));
    }
    push('minimal-ok', JSON.stringify(base()));
    push('minimal-ok-pretty', JSON.stringify(base(), null, 2));
    {
      const c = base(); delete c.inbounds[1].tag; push('tun-tag-missing', JSON.stringify(c));
    }
    {
      const c = base(); c.inbounds[1].tag = 'tun-x'; push('tun-tag-other', JSON.stringify(c));
    }
    {
      const c = base(); c.inbounds[1].tag = 5; push('tun-tag-number', JSON.stringify(c));
    }
    {
      const c = base(); c.outbounds[0].streamSettings.sockopt = { mark: 255 };
      c.outbounds[1].streamSettings = { sockopt: { mark: 255 } };
      c.outbounds[2].streamSettings = { sockopt: { mark: 255 } };
      c.outbounds.push({ protocol: 'vless', streamSettings: { sockopt: { mark: 255 } } });
      c.outbounds.push({ tag: '', protocol: '', streamSettings: { sockopt: { mark: 255 } } });
      c.outbounds.push({ tag: 'keep', protocol: 'trojan', streamSettings: { sockopt: { mark: 254 } } });
      c.outbounds.push({ tag: 'strmark', protocol: 'trojan', streamSettings: { sockopt: { mark: '255' } } });
      push('marks', JSON.stringify(c));
    }
    {
      const c = base(); c.inbounds = [c.inbounds[1]]; push('socks-missing', JSON.stringify(c));
    }
    {
      const c = base(); c.inbounds[0].port = 809; push('socks-port-wrong', JSON.stringify(c));
    }
    {
      const c = base(); c.inbounds[0].port = '809'; push('socks-port-string-wrong', JSON.stringify(c));
    }
    {
      const c = base(); c.inbounds[0].port = '808'; push('socks-port-string-ok', JSON.stringify(c));
    }
    {
      const c = base(); c.inbounds[0].port = '0808'; push('socks-port-leading-zero', JSON.stringify(c));
    }
    {
      const c = base(); c.inbounds[0].listen = '0.0.0.0'; push('socks-listen-wrong', JSON.stringify(c));
    }
    {
      const c = base(); delete c.inbounds[0].port; push('socks-port-missing', JSON.stringify(c));
    }
    {
      const c = base(); c.inbounds[0].port = 1808; c.inbounds[0].listen = '127.99.1.3';
      push('socks-wrong-nonroot-ok', JSON.stringify(c), { nonRoot: true });
    }
    {
      const c = base(); c.outbounds = c.outbounds.filter((o) => o.tag !== 'direct'); push('no-direct', JSON.stringify(c));
    }
    {
      const c = base(); c.outbounds = c.outbounds.filter((o) => o.tag !== 'block'); push('no-block', JSON.stringify(c));
    }
    {
      const c = base(); delete c.routing; push('no-routing', JSON.stringify(c));
    }
    {
      const c = base(); c.routing.rules = {}; push('rules-not-array', JSON.stringify(c));
    }
    {
      const c = base(); c.routing.rules = []; push('rules-empty', JSON.stringify(c));
    }
    {
      const c = base(); c.routing.rules = [{ port: 54 }, { port: '' }]; push('rules-no-53', JSON.stringify(c));
    }
    {
      const c = base(); c.routing.rules = [{ port: '53' }, null]; push('rules-53-string', JSON.stringify(c));
    }
    {
      const c = base(); c.routing.rules = [{ type: 'field', port: 443 }]; push('rules-only-falsy', JSON.stringify(c));
    }
    {
      const c = base(); c.routing.rules = [null, false, 0, '']; push('rules-falsy-elements', JSON.stringify(c));
    }
    {
      const c = base();
      delete c.inbounds[1].tag;
      c.inbounds[0].port = 999;
      c.outbounds[0].streamSettings.sockopt = { mark: 255 };
      c.outbounds = c.outbounds.filter((o) => o.tag === 'proxy');
      c.routing.rules = [{ port: 443 }];
      push('combined', JSON.stringify(c));
      push('combined-vi', JSON.stringify(c), { lang: 'vi' });
      push('combined-zh', JSON.stringify(c), { lang: 'zh' });
      push('combined-zh-tw', JSON.stringify(c), { lang: 'zh-tw' });
      push('combined-ru', JSON.stringify(c), { lang: 'ru' });
    }
    push('root-not-object-vi', '[1]', { lang: 'vi' });
    push('empty-zh-tw', '', { lang: 'zh-tw', reasonAny: false });
    {
      const c = base(); c.extra = { list: [1.0, 1.5, 'é'], z: 1, '2': 'two', '1': 'one' };
      push('weird-keys', JSON.stringify(c));
    }

    fx.validateCustomConfig = [];
    for (const c of cases) {
      const ctx = c.nonRoot ? ctxNR : ctxRoot;
      const fn = c.nonRoot ? fnsNR : fnsRoot;
      setMainLang(ctx, c.lang);
      const res = fn.validateCustomConfig(c.text);
      const socks = c.nonRoot ? socksNR : socksRoot;
      fx.validateCustomConfig.push({
        id: c.id, text: c.text, nonRoot: c.nonRoot, lang: c.lang, reasonAny: c.reasonAny,
        socksAddr: socks.split(':')[0], socksPort: socks.slice(socks.indexOf(':') + 1),
        expected: JSON.parse(JSON.stringify(res)),
      });
    }
  }

  // ---- C. edit-form JSON fields & hy2 cleanup -----------------------------
  {
    const ctx = makeMainCtx({ fakeDom: true });
    const fn = loadMainExtras(ctx, main, ['_collectEditFormData']);
    const projKeys = ['name', 'address', 'port', 'uuid', 'vlessEncryption', 'security', 'sni',
      'fingerprint', 'spoof', 'spoofMethod', 'spoofCount', 'spoofTTL', 'alpn',
      'pcs', 'vcn', 'ech', 'allowInsecure', 'finalMask', 'masqueHeaders', 'xdriveExtra',
      'hy2ObfsType', 'hy2ObfsPassword', 'hy2MinPacket', 'hy2MaxPacket', 'wgLocalAddress', 'wgMTU',
      'alterId', 'tcpHttpPath', 'wsPath', 'httpupgradePath', 'xhttpPath', 'h2Path'];
    const collectCases = [
      { id: 'defaults', protocol: 'vless', inputs: {} },
      { id: 'finalmask-valid', protocol: 'vless', inputs: { 'edit-finalmask': ' { "a": 1, "b": [1, 2] } ' } },
      { id: 'finalmask-invalid', protocol: 'vless', inputs: { 'edit-finalmask': ' {bad ' } },
      { id: 'finalmask-blank', protocol: 'vless', inputs: { 'edit-finalmask': '   ' } },
      { id: 'finalmask-array', protocol: 'vless', inputs: { 'edit-finalmask': ' [1,2] ' } },
      { id: 'finalmask-scalar', protocol: 'vless', inputs: { 'edit-finalmask': ' 5 ' } },
      { id: 'masque-headers-valid', protocol: 'masque', inputs: { 'edit-masque-headers': ' { "Host": "x", "N": 1 } ', 'edit-masque-sni': ' masque.example ', 'edit-masque-alpn': 'h2', 'edit-masque-fp': 'chrome', 'edit-masque-pcs': ' abc ', 'edit-masque-vcn': ' v1 ' } },
      { id: 'masque-headers-invalid', protocol: 'masque', inputs: { 'edit-masque-headers': '{bad' } },
      { id: 'masque-headers-array', protocol: 'masque', inputs: { 'edit-masque-headers': '[1]' } },
      { id: 'xdrive-extra-valid', protocol: 'xhttp', inputs: { 'edit-xdrive-extra': ' { "z": 2, "a": 1 } ' } },
      { id: 'xdrive-extra-invalid', protocol: 'xhttp', inputs: { 'edit-xdrive-extra': ' nope ' } },
      { id: 'hy2-none', protocol: 'hysteria2', inputs: { 'edit-hy2-obfs-type': 'none', 'edit-hy2-obfs-password': ' pw ', 'edit-hy2-min-packet': '10', 'edit-hy2-max-packet': '20', 'edit-hy2-ech': ' ech ', 'edit-hy2-pcs': ' pcs ', 'edit-hy2-allowinsecure': true } },
      { id: 'hy2-salamander', protocol: 'hysteria2', inputs: { 'edit-hy2-obfs-type': 'salamander', 'edit-hy2-obfs-password': ' pw ', 'edit-hy2-min-packet': '10', 'edit-hy2-max-packet': '20' } },
      { id: 'hy2-gecko', protocol: 'hysteria2', inputs: { 'edit-hy2-obfs-type': 'gecko', 'edit-hy2-obfs-password': ' pw ', 'edit-hy2-min-packet': ' 10 ', 'edit-hy2-max-packet': ' 20 ' } },
      { id: 'fields-custom', protocol: 'vless', inputs: { 'edit-remarks': ' My Node ', 'edit-address': ' example.com ', 'edit-port': ' 8443 ', 'edit-uuid': ' uuid ', 'edit-vless-encryption': ' mlkem ', 'edit-wg-mtu': ' 1400 ', 'edit-wg-local-address': ' 10.0.0.2/32 ', 'edit-alterid': ' 2 ', 'edit-tcp-http-path': ' /tcp ', 'edit-ws-path': ' ', 'edit-httpupgrade-path': '/hu', 'edit-xhttp-path': '/xh', 'edit-h2-path': '/h2', 'edit-allowinsecure': true } },
      { id: 'wg-mtu-bad', protocol: 'wireguard', inputs: { 'edit-wg-mtu': ' abc ' } },
      { id: 'wg-mtu-zero', protocol: 'wireguard', inputs: { 'edit-wg-mtu': '0' } },
      { id: 'spoof-on', protocol: 'vless', inputs: { 'edit-spoof-enabled': true, 'edit-spoof': ' www.example.com ', 'edit-spoof-method': 'low-ttl', 'edit-spoof-count': ' 3 ', 'edit-spoof-ttl': ' 5 ' } },
      { id: 'spoof-off', protocol: 'vless', inputs: { 'edit-spoof': ' www.example.com ', 'edit-spoof-method': 'decoy222', 'edit-spoof-count': ' ', 'edit-spoof-ttl': ' ' } },
      { id: 'spoof-on-defaults', protocol: 'vless', inputs: { 'edit-spoof-enabled': true, 'edit-spoof': ' example.org ', 'edit-spoof-method': 'wrong-ack' } },
      { id: 'spoof-on-blank', protocol: 'vless', inputs: { 'edit-spoof-enabled': true, 'edit-spoof': '   ', 'edit-spoof-method': 'decoy222', 'edit-spoof-count': '2', 'edit-spoof-ttl': 'abc' } },
    ];
    const expectedCollect = collectCases.map((c) => {
      ctx.document._els = {};
      for (const [id, v] of Object.entries(c.inputs)) {
        if (id === 'edit-hy2-allowinsecure' || id === 'edit-spoof-enabled') ctx.document._els[id] = Object.assign(ctx.document.getElementById(id), { checked: !!v });
        else ctx.document._els[id] = Object.assign(ctx.document.getElementById(id), { value: String(v) });
      }
      setMainProfiles(ctx, {});
      ctx.__p = c.protocol;
      vm.runInContext('currentEditingProtocol = __p;', ctx);
      const d = fn._collectEditFormData();
      const proj = {};
      for (const k of projKeys) proj[k] = d[k];
      return { id: c.id, protocol: c.protocol, inputs: c.inputs, expected: proj };
    });
    fx.editCollect = expectedCollect;

    const editCheck = (protocol, finalMask, masqueHeaders) => {
      if (finalMask) {
        let fmOk = false;
        try { const parsed = JSON.parse(finalMask); fmOk = parsed && typeof parsed === 'object' && !Array.isArray(parsed); } catch (e) { fmOk = false; }
        if (!fmOk) return 'toast_finalmask_invalid';
      }
      if (protocol === 'masque' && masqueHeaders) {
        let hOk = false;
        try { const parsed = JSON.parse(masqueHeaders); hOk = parsed && typeof parsed === 'object' && !Array.isArray(parsed); } catch (e) { hOk = false; }
        if (!hOk) return 'toast_masque_headers_invalid';
      }
      return null;
    };
    fx.editValidation = [
      ['vless', '', ''], ['vless', '{}', ''], ['vless', '[]', ''], ['vless', '{bad', ''],
      ['vless', '', '[]'], ['masque', '{}', '[]'], ['masque', '{}', '{bad'], ['masque', '[]', '[]'],
      ['masque', '{}', '{"a":"b"}'], ['masque', '{bad', '[]'], ['masque', '', '"str"'], ['masque', 'null', '{}'],
      ['hysteria2', 'true', '[1]'], ['hysteria2', '"str"', ''], ['hysteria2', '{"a":1}', ''],
    ].map(([protocol, fm, mh]) => ({ protocol, finalMask: fm, masqueHeaders: mh, expected: editCheck(protocol, fm, mh) }));
  }

  // ---- D. _ruleMayNotWork --------------------------------------------------
  {
    const ctx = makeMainCtx();
    ctx.document = makeFakeDom();
    const baseGet = ctx.document.getElementById.bind(ctx.document);
    ctx.document.getElementById = (id) => {
      if (id === 'set-routeonly') return ctx.__routeEl;
      return baseGet(id);
    };
    const fn = loadMainExtras(ctx, main, ['_ruleHasProcess', '_ruleMayNotWork']);
    const rules = [
      null, {}, { process: '' }, { process: '   ' }, { process: [] }, { process: ['', ' '] },
      { process: 'com.a' }, { process: ['com.a', ''] }, { process: 123 }, { process: ['x'] },
    ];
    const sdkVariants = [
      { present: false, val: null, kind: 'none' },
      { present: true, val: 28, kind: 'num' },
      { present: true, val: 28.9, kind: 'num' },
      { present: true, val: 29, kind: 'num' },
      { present: true, val: 30, kind: 'num' },
      { present: true, val: '30', kind: 'str' },
      { present: true, val: 'abc', kind: 'str' },
      { present: true, val: null, kind: 'null' },
      { present: true, val: true, kind: 'bool' },
    ];
    const routeVariants = [
      { el: null, adv: false }, { el: null, adv: true },
      { el: false, adv: true }, { el: true, adv: false },
    ];
    const cases = [];
    for (const rule of rules) {
      for (const s of sdkVariants) {
        for (const r of routeVariants) {
          if (s.present === false && r.el !== null) continue;
          if (s.kind === 'num' && ![28, 29].includes(s.val) && r.el !== null) continue;
          ctx.document._els = {};
          if (r.el === null) ctx.__routeEl = null;
          else ctx.__routeEl = Object.assign(baseGet('set-routeonly'), { checked: r.el });
          setMainAdv(ctx, { routeOnly: r.adv });
          if (!s.present) delete ctx.ksu;
          else ctx.ksu = { sdk: () => s.val };
          cases.push({
            rule, sdkPresent: s.present, sdk: s.val, sdkKind: s.kind,
            routeOnlyEl: r.el, advRouteOnly: r.adv,
            expected: !!fn._ruleMayNotWork(rule),
          });
        }
      }
    }
    fx.ruleMayNotWork = cases;
  }

  // ---- E. domain strategy --------------------------------------------------
  {
    const ctx = makeMainCtx({ fakeDom: true });
    const fn = loadMainExtras(ctx, main, ['_currentDomainStrategy', 'syncDomainStrategyForm', 'onDomainStrategyChange'],
      ['DOMAIN_STRATEGY_VALUES', 'DOMAIN_STRATEGY_HINT_KEYS']);
    fx.domainStrategy = {
      values: vm.runInContext('JSON.stringify(DOMAIN_STRATEGY_VALUES)', ctx),
      hints: cloneJson(vm.runInContext('DOMAIN_STRATEGY_HINT_KEYS', ctx)),
      current: ['AsIs', 'IPIfNonMatch', 'IPOnDemand', 'auto', 'IPIFNONMATCH', '', null, 5, undefined].map((v) => {
        const adv = {};
        if (v !== undefined) adv.domainStrategy = v;
        setMainAdv(ctx, adv);
        return { adv, expected: fn._currentDomainStrategy() };
      }),
      changes: [],
    };
    ctx.__persistCount = 0;
    ctx.persistRoutingRules = () => { ctx.__persistCount++; };
    for (const [lang, selectValue] of [['en', 'AsIs'], ['en', 'IPIfNonMatch'], ['en', 'IPOnDemand'], ['en', 'bad'], ['en', ''], ['vi', 'IPOnDemand'], ['zh-tw', 'AsIs']]) {
      setMainLang(ctx, lang);
      setMainAdv(ctx, { domainStrategy: 'IPIfNonMatch' });
      ctx.__persistCount = 0;
      ctx.document._els = {};
      ctx.select = { value: selectValue };
      ctx.__persistCount = 0;
      fn.onDomainStrategyChange({ value: selectValue });
      const strategy = vm.runInContext('advSettings.domainStrategy', ctx);
      const hint = ctx.document.getElementById('domain-strategy-hint');
      const selectEl = ctx.document.getElementById('set-domain-strategy');
      fx.domainStrategy.changes.push({
        lang, selectValue, expected: {
          strategy,
          selectValue: selectEl.value,
          hintKey: hint.attrs['data-i18n'],
          hintHtml: hint.innerHTML,
          persistCount: ctx.__persistCount,
        },
      });
    }
  }

  // ---- F. reorder helpers --------------------------------------------------
  {
    const ctx = makeMainCtx();
    const fn = loadMainExtras(ctx, main, ['dropRoutingRule', 'dropCategory']);
    ctx.renderRoutingRules = () => { ctx.__rendered = (ctx.__rendered || 0) + 1; };
    ctx.persistRoutingRules = () => { ctx.__persisted = (ctx.__persisted || 0) + 1; };
    ctx.clearTimeout = () => {};
    ctx.setTimeout = (f, ms) => { ctx.__timerMs = ms; return 1; };
    const ruleCases = [];
    const ruleSets = [
      { id: 'array', rules: ['a', 'b', 'c', 'd'] },
      { id: 'objects', rules: [{ id: 1 }, { id: 2 }, { id: 3 }] },
      { id: 'null-element', rules: [1, null, 3] },
      { id: 'false-element', rules: [false, 1] },
      { id: 'not-array', rules: 'nope' },
      { id: 'missing', rules: undefined },
    ];
    for (const rs of ruleSets) {
      for (const [from, to] of [[0, 2], [2, 0], [3, 10], [0, 0], [5, 1], [-1, 0], [1, -1], [2, -2], [1, 1]]) {
        const adv = {};
        if (rs.rules !== undefined) adv.routingRules = cloneJson(rs.rules);
        setMainAdv(ctx, adv);
        ctx.__rendered = 0; ctx.__persisted = 0; ctx.__timerMs = null;
        fn.dropRoutingRule(from, to);
        const after = vm.runInContext('JSON.stringify(advSettings.routingRules)', ctx);
        ruleCases.push({
          id: rs.id, rules: rs.rules === undefined ? null : rs.rules, rulesMissing: rs.rules === undefined,
          from, to, expected: { rulesJson: after === undefined ? null : after, timerMs: ctx.__timerMs || 0 },
        });
      }
    }
    fx.dropRoutingRule = ruleCases;

    const profiles = () => ({
      A: { nodes: [1] }, B: { nodes: [2] }, C: { nodes: [3] }, D: { nodes: [4] },
    });
    fx.dropCategory = [
      { order: ['C', 'A', 'B', 'D'] },
      { order: ['D', 'C'] },
      { order: [] },
      { order: ['A', 'missing', 'C'] },
      { order: ['C', 'A', 'C'] },
      { order: ['B', 'B'] },
    ].map((c) => {
      ctx.saveProfiles = () => {};
      ctx.renderProfiles = () => {};
      setMainProfiles(ctx, profiles());
      fn.dropCategory(c.order);
      return { order: c.order, expectedJson: vm.runInContext('JSON.stringify(profiles)', ctx) };
    });
  }

  // ---- G. _mergeHostsText --------------------------------------------------
  {
    const ctx = makeMainCtx();
    const fn = loadMainExtras(ctx, main, ['_mergeHostsText']);
    ctx.persistHostsEntries = (cb) => { ctx.__persistedEntries = vm.runInContext('JSON.stringify(hostsEntries)', ctx); if (cb) cb(); };
    ctx.loadHostsDomainList = () => {};
    ctx.applyActiveConfig = () => {};
    ctx.__toasts = [];
    ctx.showToast = (m, k) => { ctx.__toasts.push({ m, k }); };
    const mergeCases = [
      { id: 'empty', entries: [{ domain: 'a.com', ips: ['1.1.1.1'] }], text: '' },
      { id: 'comments-only', entries: [{ domain: 'a.com', ips: ['1.1.1.1'] }], text: '# nothing\ninvalid line\n' },
      { id: 'new-domains', entries: [{ domain: 'b.com', ips: ['2.2.2.2'] }], text: '1.1.1.1 a.com c.com\n2.2.2.2 b.com\n' },
      { id: 'merge-existing', entries: [{ domain: 'a.com', ips: ['1.1.1.1'] }, { domain: 'z.com', ips: ['9.9.9.9'] }], text: '1.1.1.1 a.com\n2.2.2.2 a.com 3.3.3.3 z.com\n' },
      { id: 'sort-case', entries: [{ domain: 'z.org', ips: ['1.1.1.1'] }], text: '1.1.1.1 b.com\n1.1.1.1 a.com\n1.1.1.1 B2.com\n1.1.1.1 a-1.com\n' },
      { id: 'duplicate-hosts', entries: [], text: '1.1.1.1 a.com a.com\n2.2.2.2 a.com\n' },
    ];
    fx.mergeHostsText = mergeCases.map((c) => {
      ctx.__entries = JSON.stringify(c.entries);
      vm.runInContext('hostsEntries = JSON.parse(__entries);', ctx);
      ctx.__toasts = [];
      ctx.__persistedEntries = null;
      const ret = fn._mergeHostsText(c.text);
      return {
        id: c.id, entries: c.entries, text: c.text,
        expected: {
          ret,
          entries: JSON.parse(vm.runInContext('JSON.stringify(hostsEntries)', ctx)),
          persisted: ctx.__persistedEntries ? JSON.parse(ctx.__persistedEntries) : null,
          toasts: ctx.__toasts,
        },
      };
    });
  }

  // ---- H. initHostsFileIfNeeded -------------------------------------------
  {
    const ctx = makeMainCtx();
    const fn = loadMainExtras(ctx, main, ['initHostsFileIfNeeded']);
    const hostsFile = vm.runInContext('HOSTS_FILE', ctx);
    const settingsFile = vm.runInContext('SETTINGS_FILE', ctx);
    const header = vm.runInContext('HOSTS_HEADER_TEXT', ctx);
    let writes = [];
    ctx.writeFileB64 = (p, c, cb) => { writes.push({ path: p, text: c }); if (cb) cb('', '', 0); };
    const cases = [
      { id: 'empty', raw: '', legacy: null },
      { id: 'legacy-format', raw: 'example.com 1.2.3.4, 5.6.7.8\n# comment\nexample.com 5.6.7.8 2001:db8::1\nnotip foo\n1.2.3.4 real.com\nbad line\n', legacy: null },
      { id: 'crlf-comments', raw: 'b.com 2.2.2.2 # trailing\r\na.com 1.1.1.1\r\n\r\nA.COM 3.3.3.3\r\n', legacy: null },
      { id: 'standard-unsorted', raw: header + '\n2.2.2.2 b.com\n1.1.1.1 a.com\n1.1.1.1 a.com\n', legacy: null },
      { id: 'customhosts-string', raw: '', legacy: '1.2.3.4 c.com\n!blocked.com\n# x\n' },
      { id: 'customhosts-json', raw: '', legacy: '{"c.com":["4.4.4.4","bad"],"blocked.com":null,"d.com":"alias.com"}' },
      { id: 'customhosts-with-entries', raw: '1.1.1.1 a.com\n', legacy: '2.2.2.2 c.com' },
      { id: 'already-canonical', raw: null, legacy: null },
    ];
    const results = [];
    for (const c of cases) {
      let raw = c.raw;
      if (c.id === 'already-canonical') raw = results[3].expected.finalText;
      writes = [];
      const adv = {};
      if (c.legacy !== null) adv.customHosts = c.legacy;
      setMainAdv(ctx, adv);
      vm.runInContext('hostsEntries = [];', ctx);
      ctx.__finalText = null;
      fn.initHostsFileIfNeeded(raw, (t) => { ctx.__finalText = t; });
      const entriesJson = vm.runInContext('JSON.stringify(hostsEntries)', ctx);
      const advAfter = vm.runInContext('JSON.stringify(advSettings)', ctx);
      results.push({
        id: c.id, raw, legacy: c.legacy,
        expected: {
          entries: JSON.parse(entriesJson),
          finalText: ctx.__finalText,
          hostsWritten: writes.some((w) => w.path === hostsFile),
          settingsWritten: writes.some((w) => w.path === settingsFile),
          hostsWriteText: (writes.find((w) => w.path === hostsFile) || {}).text || null,
          settingsB64: (writes.find((w) => w.path === settingsFile) || {}).text || null,
          advAfterText: advAfter,
        },
      });
    }
    fx.hostsInit = results;
  }

  // ---- I. saveHostEntry ----------------------------------------------------
  {
    const ctx = makeMainCtx({ fakeDom: true });
    const fn = loadMainExtras(ctx, main, ['saveHostEntry']);
    ctx.persistHostsEntries = (cb) => { ctx.__persisted = vm.runInContext('JSON.stringify(hostsEntries)', ctx); if (cb) cb(); };
    ctx.closeHostModal = () => { ctx.__closed = true; };
    ctx.loadHostsDomainList = () => {};
    ctx.applyActiveConfig = () => {};
    ctx.__toasts = [];
    ctx.showToast = (m, k) => { ctx.__toasts.push({ m, k }); };
    const cases = [
      { id: 'add', entries: [], domain: ' Example.COM. ', ips: '1.1.1.1, 2.2.2.2' },
      { id: 'replace', entries: [{ domain: 'a.com', ips: ['9.9.9.9'] }, { domain: 'z.com', ips: ['1.1.1.1'] }], domain: ' a.com ', ips: ' 3.3.3.3 1.1.1.1 ' },
      { id: 'dedupe-ips', entries: [], domain: 'b.com', ips: '1.1.1.1,1.1.1.1  1.1.1.1' },
      { id: 'ipv6', entries: [], domain: 'v6.example', ips: '2001:db8::1 ::1' },
      { id: 'empty-domain', entries: [], domain: '   ', ips: '1.1.1.1' },
      { id: 'empty-ips', entries: [], domain: 'a.com', ips: '  , ' },
      { id: 'bad-ip', entries: [], domain: 'a.com', ips: '1.1.1.1 nope' },
      { id: 'domain-prefix', entries: [], domain: 'domain:Example.com', ips: '1.1.1.1' },
    ];
    fx.saveHostEntry = cases.map((c) => {
      ctx.document._els = {};
      ctx.document.getElementById('host-domain-input').value = c.domain;
      ctx.document.getElementById('host-ips-input').value = c.ips;
      ctx.__entries = JSON.stringify(c.entries);
      vm.runInContext('hostsEntries = JSON.parse(__entries);', ctx);
      ctx.__toasts = []; ctx.__persisted = null; ctx.__closed = false;
      fn.saveHostEntry();
      return {
        id: c.id, entries: c.entries, domain: c.domain, ips: c.ips,
        expected: {
          entries: JSON.parse(vm.runInContext('JSON.stringify(hostsEntries)', ctx)),
          toasts: ctx.__toasts, persisted: ctx.__persisted ? JSON.parse(ctx.__persisted) : null,
          closed: ctx.__closed,
        },
      };
    });
  }

  // ---- J. hosts filter -----------------------------------------------------
  {
    const filterRef = (entries, query) => {
      const q = query.toLowerCase();
      return q ? entries.filter((e) => e.domain.toLowerCase().includes(q) || e.ips.some((ip) => ip.includes(q))) : entries;
    };
    const entries = [
      { domain: 'a.com', ips: ['1.1.1.1', '2001:db8::1'] },
      { domain: 'b.example.org', ips: ['2.2.2.2'] },
      { domain: 'CDN.Example.net', ips: ['9.9.9.9', '2001:DB8::2'] },
    ];
    fx.filterHosts = ['', '  ', 'A.Co', 'example', '2001:db8', '2001:DB8', '2.2.2', 'zzz'].map((query) => ({
      entries, query, expected: cloneJson(filterRef(entries, query)),
    }));
  }

  // ---- K. _fmtBytesGB / _mkSubUsageRow -------------------------------------
  {
    const ctx = makeMainCtx({ fakeDom: true });
    const fn = loadMainExtras(ctx, main, ['_fmtBytesGB', '_mkSubUsageRow']);
    const fmtNf = { format: (x) => '\u0001' + String(x) + '\u0002' };
    const vals = [0, 1, 1024, 1048575, 1048576, 1024 ** 3 - 1, 1024 ** 3, 1.5 * 1024 ** 3,
      1024 ** 4 - 1, 1024 ** 4, 1.25 * 1024 ** 4, 1024 ** 5, -5, 123.456];
    fx.fmtBytesGB = vals.map((n) => ({ n, expected: fn._fmtBytesGB(n, fmtNf) }));

    const nfCalls = [];
    ctx.Intl = {
      NumberFormat: function (locale, opts) {
        const call = { locale, opts: cloneJson(opts), values: [] };
        nfCalls.push(call);
        return { format: (x) => { call.values.push(String(x)); return '[' + locale + '|' + opts.minimumFractionDigits + opts.maximumFractionDigits + '|' + String(x) + ']'; } };
      },
    };
    ctx.__nowMs = 1700000000000;
    class FakeDate {
      constructor(ms) { this.ms = ms; }
      toLocaleString(locale, opts) { return `DATE(${this.ms}|${locale}|${opts.dateStyle}/${opts.timeStyle})`; }
      static now() { return ctx.__nowMs; }
    }
    ctx.Date = FakeDate;
    const snap = (e) => ({
      className: e.className || '',
      textContent: e.textContent === undefined ? '' : String(e.textContent),
      style: Object.assign({}, e.style),
      children: (e.children || []).map(snap),
    });
    const usages = [
      { id: 'with-bar', usage: { up: 100, down: 200, total: 1000, expire: 0 }, nowMs: 1700000000000, lang: 'en' },
      { id: 'danger-90', usage: { up: 450, down: 450, total: 1000, expire: 0 }, nowMs: 1700000000000, lang: 'en' },
      { id: 'danger-over', usage: { up: 900, down: 300, total: 1000, expire: 0 }, nowMs: 1700000000000, lang: 'en' },
      { id: 'no-total', usage: { up: 1048576, down: 0.5 * 1048576, total: 0, expire: 0 }, nowMs: 1700000000000, lang: 'en' },
      { id: 'valid-until', usage: { up: 0, down: 0, total: 10 * 1024 ** 3, expire: 1700000100 }, nowMs: 1700000000000, lang: 'en' },
      { id: 'expired-vi', usage: { up: 100, down: 200, total: 1000, expire: 1699999999 }, nowMs: 1700000000000, lang: 'vi' },
      { id: 'zh-tw', usage: { up: 0, down: 1024 ** 4, total: 2 * 1024 ** 4, expire: 1700000100 }, nowMs: 1700000000000, lang: 'zh-tw' },
      { id: 'ru', usage: { up: 1024 ** 3, down: 0, total: 0, expire: 1699999990 }, nowMs: 1700000000000, lang: 'ru' },
      { id: 'exact-now', usage: { up: 1, down: 1, total: 100, expire: 1700000000 }, nowMs: 1700000000000, lang: 'en' },
    ];
    fx.subUsage = usages.map((c) => {
      setMainLang(ctx, c.lang);
      ctx.__nowMs = c.nowMs;
      nfCalls.length = 0;
      const row = fn._mkSubUsageRow(c.usage);
      const used = c.usage.up + c.usage.down;
      const total = c.usage.total;
      const hasBar = total > 0;
      const pct = hasBar ? Math.min(100, used / total * 100) : null;
      const expire = c.usage.expire;
      return {
        id: c.id, usage: c.usage, nowMs: c.nowMs, lang: c.lang,
        expected: {
          model: {
            hasBar, used: String(used), total: String(total),
            pct: hasBar ? String(pct) : null,
            danger: hasBar && pct >= 90,
            expire: String(expire),
            expired: expire > 0 ? expire * 1000 < c.nowMs : null,
          },
          row: snap(row),
          nf: nfCalls.length,
        },
      };
    });
  }

  // ---- L. _policyGroupMeta -------------------------------------------------
  {
    const ctx = makeMainCtx();
    const fn = loadMainExtras(ctx, main, ['_policyGroupMeta', '_policyGroupNodes', '_isGroupNode', '_nodeRemark'],
      ['POLICY_GROUP_TYPE_KEYS']);
    const profiles = {
      Manual: { nodes: [
        { id: 'n1', name: 'US Node 1', rawUri: 'vless://1' },
        { id: 'n2', name: 'SG Node 2', rawUri: 'vless://2' },
        { id: 'n3', name: 'US Node 3', rawUri: 'vless://1' },
        { id: 'g1', name: 'grp', rawUri: 'pgroup://g1', pg: { type: 'random', source: '', filter: '' } },
      ] },
      Sub: { nodes: [
        { id: 'n4', name: 'US Node 4', rawUri: 'vless://4' },
        { id: 'n5', address: 'jp.example.com', rawUri: 'vless://5' },
      ] },
    };
    const groups = [
      { type: 'random', category: '', filter: '' },
      { type: 'roundRobin', category: 'Manual', filter: 'US' },
      { type: 'leastPing', category: 'Sub', filter: ' us ' },
      { type: 'leastLoad', category: 'Nope', filter: '' },
      { type: 'unknown', category: '', filter: 'US', name: 'x' },
      { category: 'Manual' },
      { type: 'leastPing', category: '', filter: '[' },
      { type: 'leastPing', category: '', filter: '  ' },
      { type: 'random', category: 'Manual', filter: '' },
    ];
    fx.policyGroupMeta = [];
    for (const lang of ['en', 'vi', 'zh-tw', 'ru']) {
      setMainLang(ctx, lang);
      for (const g of groups) {
        setMainProfiles(ctx, profiles);
        fx.policyGroupMeta.push({
          lang, profiles, group: g, expected: fn._policyGroupMeta(g),
        });
      }
    }
    fx.policyGroupMetaCounts = groups.map((g) => {
      setMainProfiles(ctx, profiles);
      return fn._policyGroupNodes(g).length;
    });
  }

  // ---- M. _shizukuErrorText ------------------------------------------------
  {
    const ctx = makeMainCtx();
    const fn = loadMainExtras(ctx, main, ['_shizukuErrorText']);
    const codes = [undefined, null, '', 0, 'failed', 'sdk', 'engine_off', 'shizuku_permission',
      'compat_no_prefer', 'SDK', 'sdk-1', 'sdk_2', 123, true, 'bogus', 'shizuku_not_installed'];
    const details = [undefined, null, '', 'detail text', 5, 0, true, 'a b'];
    fx.shizukuError = [];
    for (const lang of ['en', 'vi', 'zh-tw', 'ru']) {
      setMainLang(ctx, lang);
      for (const code of codes) {
        for (const detail of details) {
          if (code !== 'sdk' && detail !== undefined && detail !== 'detail text' && detail !== null) continue;
          if (code === 'sdk' && detail === null) continue;
          fx.shizukuError.push({
            lang, code: code === undefined ? null : code, codeUndefined: code === undefined,
            detail: detail === undefined ? null : detail, detailUndefined: detail === undefined,
            expected: fn._shizukuErrorText(code, detail),
          });
        }
      }
    }
  }

  // ---- N. log helpers / escapeHtml / about URL checks ---------------------
  {
    const ctx = makeMainCtx();
    const fn = loadMainExtras(ctx, main, ['_logClassifyLine', '_logSlideOffset', 'escapeHtml', 'shQuote']);
    fx.logClassify = [
      '2024 ERROR boom', 'errors here', 'x_warning y', 'warning: slow', '[debug] x',
      'accepted tcp:1.2.3.4:443', 'rejected', '错误error', '错误 error', 'started', '',
      'DEBUG', 'Error: fail', 'ACCEPTED', 'accepted2 rejected?', 'debugging', 'warnings',
    ].map((input) => ({ input, expected: fn._logClassifyLine(input) }));

    const slideInputs = [
      [['a', 'b', 'c'], ['b', 'c', 'd']],
      [['a', 'b'], ['a', 'b']],
      [['a', 'b'], ['c', 'd']],
      [['a'], ['a', 'b']],
      [[], ['a']],
      [[], []],
      [['x', 'y', 'z'], ['y', 'z']],
      [['x', 'y', 'z'], ['z', 'w']],
      [['a', 'b', 'c', 'd'], ['d']],
      [['a', 'b', 'c'], []],
      [['same'], ['same', 'same']],
      [['a', 'b', 'a', 'b'], ['a', 'b', 'c']],
    ];
    fx.logSlide = slideInputs.map(([oldL, newL]) => ({ old: oldL, new: newL, expected: fn._logSlideOffset(oldL, newL) }));

    fx.escapeHtml = ['', 'plain', '<b>&"x"</b>', '&amp;', "a'b", '`tick`', 'line\nbreak', '<script>'].map((input) => ({ input, expected: fn.escapeHtml(input) }));

    const aboutCheck = (url) => /^https?:\/\/\S+$/i.test(url || '');
    const extCheck = (url) => /^https?:\/\/[^\s'"]+$/i.test(url);
    const urls = ['', 'http://a.com', 'https://a.com/x', 'HTTPS://A.COM', 'ftp://a.com', 'http://',
      'http://a b', 'http://a.com\n', ' https://a.com', 'https://a.com/qu\'ote', 'https://a.com/q"uote',
      'https://a.com/path?x=1&y=2', 'https://例子.example/路径'];
    fx.aboutUrl = {
      valid: urls.map((url) => ({ url, about: aboutCheck(url), external: extCheck(url) })),
      links: cloneJson(vm.runInContext('ABOUT_LINKS', ctx)),
    };

    const shq = fn.shQuote;
    const tailRef = (v) => {
      const tailLines = (v || 200);
      return String(Math.max(1, Math.min(5000, parseInt(tailLines, 10) || 200)));
    };
    const countRef = (total, filter, visible) => `${total} lines${filter !== 'all' ? ` (${visible} shown)` : ''}`;
    const fontRef = (cur, delta) => String(Math.min(24, Math.max(8, cur + delta)));
    const readRef = (nonroot, moddir, logFile, n) => nonroot ? `tail -n ${n} ${shq(logFile)} 2>/dev/null` : `${moddir}/bin/xhuskydg_helper proxy_control log_read ${n}`;
    const flushRef = (nonroot, moddir, logFile) => nonroot ? `: > ${shq(logFile)}` : `${moddir}/bin/xhuskydg_helper proxy_control log_flush`;
    fx.logMisc = {
      tail: ['', 'abc', '0', '12.9', '9999', '-5', ' 200 ', '1'].map((v) => ({ raw: v, expected: tailRef(v) })),
      count: [[3, 'all', 3], [10, 'error', 2], [0, 'all', 0], [5, 'debug', 0]].map(([a, b, c]) => ({ total: a, filter: b, visible: c, expected: countRef(a, b, c) })),
      font: [[12, 1], [24, 1], [8, -1], [23, 5], [10, -5], [12, 0]].map(([c, d]) => ({ cur: c, delta: d, expected: fontRef(c, d) })),
      read: [[false, '/m', '/s/logs/xray.log', 50], [true, '/m', "/a b/xray.log", 200], [false, '/mod', "/x'y.log", 1]]
        .map(([nr, md, lf, n]) => ({ nonRoot: nr, moddir: md, logFile: lf, n, expected: readRef(nr, md, lf, n) })),
      flush: [[false, '/m', '/s/logs/xray.log'], [true, '/m', "/a b/xray.log"]]
        .map(([nr, md, lf]) => ({ nonRoot: nr, moddir: md, logFile: lf, expected: flushRef(nr, md, lf) })),
    };
  }

  writeFixture('main_logic.json', fx);
}

// ---------------------------------------------------------------------------
// 15. state_flow / dashboard / node_modal (U9 batch 4) — full-page fake DOM
// ---------------------------------------------------------------------------
function makeRichEl(tag, doc) {
  const el = {
    tagName: String(tag || 'div').toUpperCase(),
    _classes: new Set(),
    _text: '',
    _html: '',
    children: [],
    parentNode: null,
    style: { setProperty(k, v) { this[k] = v; }, removeProperty(k) { delete this[k]; } },
    dataset: {},
    attrs: {},
    _listeners: {},
    value: '',
    checked: false,
    disabled: false,
    hidden: false,
    title: '',
    type: '',
    src: '',
    alt: '',
    id: '',
    focused: false,
    selected: false,
    scrollTop: 0,
    clientHeight: 600,
    scrollHeight: 600,
    get className() { return [...this._classes].join(' '); },
    set className(v) { this._classes = new Set(String(v || '').split(/\s+/).filter(Boolean)); },
    classList: {
      add(c) { el._classes.add(c); },
      remove(c) { el._classes.delete(c); },
      toggle(c, on) { if (on === undefined) { el._classes.has(c) ? el._classes.delete(c) : el._classes.add(c); } else if (on) el._classes.add(c); else el._classes.delete(c); },
      contains(c) { return el._classes.has(c); },
    },
    get textContent() {
      if (this.children.length) return this.children.map((c) => c.textContent).join('');
      return this._text;
    },
    set textContent(v) {
      this.children = [];
      this._text = (v === null || v === undefined) ? '' : String(v);
    },
    get innerHTML() { return this._html; },
    set innerHTML(v) { this.children = []; this._text = ''; this._html = String(v); },
    get nextElementSibling() {
      if (!this.parentNode) return null;
      const i = this.parentNode.children.indexOf(this);
      return this.parentNode.children[i + 1] || null;
    },
    get firstElementChild() { return this.children[0] || null; },
    get childElementCount() { return this.children.length; },
    get options() { return this.children.filter((c) => c.tagName === 'OPTION'); },
    appendChild(c) { c.parentNode = this; this.children.push(c); return c; },
    replaceChildren(...cs) { this.children = []; this._text = ''; for (const c of cs) this.appendChild(c); },
    append(...cs) { for (const c of cs) { c.parentNode = this; this.children.push(c); } },
    removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) { this.children.splice(i, 1); c.parentNode = null; } return c; },
    replaceChild(n, o) { const i = this.children.indexOf(o); if (i >= 0) { n.parentNode = this; this.children[i] = n; o.parentNode = null; } return o; },
    insertBefore(n, ref) { const i = this.children.indexOf(ref); if (i < 0) return this.appendChild(n); n.parentNode = this; this.children.splice(i, 0, n); return n; },
    addEventListener(ev, fn, opts) { (this._listeners[ev] = this._listeners[ev] || []).push({ fn, once: !!(opts && opts.once) }); },
    removeEventListener(ev, fn) { this._listeners[ev] = (this._listeners[ev] || []).filter((l) => l.fn !== fn); },
    setAttribute(k, v) { this.attrs[k] = String(v); if (k === 'id') this.id = String(v); },
    removeAttribute(k) { delete this.attrs[k]; },
    getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
    focus() { this.focused = true; },
    select() { this.selected = true; },
    scrollIntoView() {},
    click() {
      const ls = (this._listeners.click || []).slice();
      for (const l of ls) {
        l.fn.call(this, { preventDefault() {}, stopPropagation() {}, currentTarget: this, target: this });
        if (l.once) this.removeEventListener('click', l.fn);
      }
    },
    matches(sel) {
      if (sel.startsWith('.')) return this._classes.has(sel.slice(1));
      if (sel.startsWith('#')) return this.id === sel.slice(1);
      const m = sel.match(/^([a-z]+)?(?:\.([A-Za-z0-9_-]+))?(?:\[([a-z-]+)="([^"]*)"\])?$/i);
      if (!m) return false;
      if (m[1] && this.tagName !== m[1].toUpperCase()) return false;
      if (m[2] && !this._classes.has(m[2])) return false;
      if (m[3]) {
        const val = m[3] === 'value' ? this.value : (m[3] in this.attrs ? this.attrs[m[3]] : this[m[3]]);
        if (String(val) !== m[4]) return false;
      }
      return true;
    },
    closest(sel) { let p = this; while (p) { if (p.matches(sel)) return p; p = p.parentNode; } return null; },
    querySelectorAll(sel) {
      const out = [];
      const walk = (node) => { for (const c of node.children) { if (c.matches(sel)) out.push(c); walk(c); } };
      walk(this);
      return out;
    },
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
  };
  return el;
}

function makeRichDom() {
  const doc = {
    readyState: 'complete',
    hidden: false,
    _els: {},
    documentElement: null,
    body: null,
    addEventListener() {},
    createElement(tag) { return makeRichEl(tag, doc); },
    createTextNode(t) { return { textContent: String(t) }; },
    getElementById(id) {
      if (!doc._els[id]) { const e = makeRichEl('div', doc); e.id = id; doc._els[id] = e; }
      return doc._els[id];
    },
    reset() { doc._els = {}; },
    querySelector(sel) {
      const m = String(sel).match(/^#([A-Za-z0-9_-]+)$/);
      if (m) return doc.getElementById(m[1]);
      return null;
    },
    querySelectorAll() { return []; },
  };
  doc.documentElement = makeRichEl('html', doc);
  doc.body = makeRichEl('body', doc);
  doc.documentElement.appendChild(doc.body);
  return doc;
}

function makeFullPageCtx() {
  const dom = makeRichDom();
  let cryptoSeq = 0;
  const ctx = {
    console: { ...console, warn() {}, error() {}, log() {} },
    JSON, Math, RegExp, Object, Array, String, Number, Boolean, Error, TypeError, RangeError,
    Map, Set, Promise, Symbol, WeakMap, WeakSet, Reflect, Proxy, Intl,
    parseInt, parseFloat, isNaN, isFinite, encodeURIComponent, decodeURIComponent, escape, unescape,
    document: dom,
    navigator: { userAgent: 'node-oracle', language: 'en', languages: ['en'] },
    localStorage: { _d: {}, getItem(k) { return Object.prototype.hasOwnProperty.call(this._d, k) ? this._d[k] : null; }, setItem(k, v) { this._d[k] = String(v); }, removeItem(k) { delete this._d[k]; } },
    setTimeout, clearTimeout, setInterval, clearInterval,
    atob: (s) => browserAtob(s),
    btoa: (s) => browserBtoa(s),
    URL, URLSearchParams, TextEncoder, TextDecoder,
    addEventListener() {}, removeEventListener() {},
    crypto: {
      getRandomValues(arr) {
        cryptoSeq += 1;
        for (let i = 0; i < arr.length; i++) arr[i] = 0x10000000 + cryptoSeq * 0x100 + i;
        return arr;
      },
    },
    ksu: { exec(_cmd, _o, cb) { const f = ctx[cb]; if (f) f(0, '', ''); }, mode: () => 'root', storeProviderNodes() {} },
    __execs: [],
  };
  ctx.window = ctx; ctx.globalThis = ctx; ctx.self = ctx;
  vm.createContext(ctx);
  for (const f of ['helper.js', 'i18n.js', 'vars.js', 'main.js']) {
    vm.runInContext(read(f), ctx, { filename: f });
  }
  ctx.__defaultAdv = JSON.parse(vm.runInContext('JSON.stringify(advSettings)', ctx));
  // Replacements for page services / still-external modules:
  ctx.__writes = []; ctx.__toasts = []; ctx.__applied = []; ctx.__cleaned = [];
  ctx.__fetchCalls = []; ctx.__appendCalls = []; ctx.__confirmResult = true;
  ctx.writeFileB64 = (p, c, cb) => { ctx.__writes.push({ path: p, text: String(c) }); if (cb) cb('', '', 0); };
  ctx.execShell = (cmd, cb) => { ctx.__execs.push(cmd); if (cb) cb('', '', 0); };
  ctx.execShellAsync = (cmd) => { ctx.__execs.push(cmd); return Promise.resolve(''); };
  ctx.showToast = (m, k) => { ctx.__toasts.push([m, k]); };
  ctx.showConfirm = () => Promise.resolve(ctx.__confirmResult);
  ctx.markTabClean = (id) => { ctx.__cleaned.push(id); };
  ctx.applyActiveConfig = (o) => { ctx.__applied.push(true); };
  ctx.persistRoutingRules = () => {};
  ctx.autoFetchFlags = (c) => { ctx.__autoFlags = (ctx.__autoFlags || []).concat([c]); };
  ctx.extState = () => ctx.__ext || { active: false };
  ctx.extRefreshBase = () => {};
  ctx.fetchSubscription = (c, u, r) => { ctx.__fetchCalls.push([c, u, r]); };
  ctx.parseAndAppendNodes = (c, u, url, r, s) => { ctx.__appendCalls.push({ category: c, uris: u, url: url === undefined ? null : url, isReload: !!r, silent: !!s }); return true; };
  ctx.saveProfiles = () => {};
  ctx.openProviderSite = () => {};
  ctx.pinProviderShortcut = () => {};
  ctx.runCategoryTest = () => {};
  ctx.runNodeTest = () => {};
  ctx.runCategoryFlags = () => {};
  ctx.runNodeFlag = () => {};
  ctx.__realOpenMoveNodeModal = ctx.openMoveNodeModal;
  ctx.openMoveNodeModal = () => {};
  ctx.openPolicyGroupModal = () => {};
  return { ctx, dom };
}

function setPageState(ctx, { profiles, adv, active, expanded, lang }) {
  if (profiles !== undefined) { ctx.__profiles = JSON.stringify(profiles); vm.runInContext('profiles = JSON.parse(__profiles);', ctx); }
  if (adv !== undefined) { ctx.__adv = JSON.stringify(adv); vm.runInContext('advSettings = JSON.parse(__adv);', ctx); }
  if (active !== undefined) { ctx.__active = JSON.stringify(active); vm.runInContext('activeConfig = JSON.parse(__active);', ctx); }
  if (expanded !== undefined) { ctx.__expanded = JSON.stringify(expanded); vm.runInContext('categoryExpandedState = JSON.parse(__expanded);', ctx); }
  if (lang !== undefined) { ctx.__lang = lang; vm.runInContext('currentLang = __lang;', ctx); }
}

function snapText(el) { return el ? el.textContent : ''; }
function snapButtons(dropdown) {
  if (!dropdown) return [];
  return dropdown.children.filter((c) => c.tagName === 'BUTTON').map((b) => ({ label: b.textContent, class: b.className }));
}

function snapshotProfilesDom(dom) {
  const container = dom.getElementById('profiles-container');
  const kids = container.children;
  const isClass = (el, c) => el && el.classList && el.classList.contains(c);
  const directEl = kids.find((c) => isClass(c, 'builtin-node')) || null;
  const direct = directEl ? {
    label: snapText(directEl.querySelector('.config-name')),
    meta: snapText(directEl.querySelector('.config-meta')),
    selected: isClass(directEl, 'selected'),
    pinned: directEl.children.some((c) => isClass(c, 'node-actions-container') && c.children.some((s) => s.tagName === 'SPAN' && s.textContent === '📌')),
  } : null;
  const emptyP = kids.find((c) => c.tagName === 'P') || null;
  const cats = kids.filter((c) => isClass(c, 'category-group')).map((g) => {
    const header = g.children.find((c) => isClass(c, 'category-header')) || null;
    const titleEl = header ? header.querySelector('strong') : null;
    const menuWrap = header ? header.children.find((c) => isClass(c, 'category-menu-container')) || null : null;
    const dropdown = menuWrap ? menuWrap.children.find((c) => isClass(c, 'category-dropdown-menu')) || null : null;
    const loadingEl = g.children.find((c) => isClass(c, 'category-loading')) || null;
    const usageEl = g.children.find((c) => isClass(c, 'sub-usage-row')) || null;
    const img = header ? header.querySelector('img') : null;
    const small = header ? header.querySelector('small') : null;
    const hasWebsite = !!(header && header.children[0] && header.children[0].tagName === 'DIV');
    const loadingOnly = !menuWrap;
    const listNode = g.children.find((c) => isClass(c, 'nodes-list')) || null;
    const nodes = listNode ? listNode.children.filter((c) => isClass(c, 'config-item')).map((item) => {
      const flagImg = item.children.find((c) => c.tagName === 'IMG' && isClass(c, 'node-flag')) || null;
      const info = item.children.find((c) => isClass(c, 'config-info')) || null;
      const actions = item.children.find((c) => isClass(c, 'node-actions-container')) || null;
      const menuC = actions ? actions.children.find((c) => isClass(c, 'node-menu-container')) || null : null;
      const nDropdown = menuC ? menuC.children.find((c) => isClass(c, 'node-dropdown-menu')) || null : null;
      const pingSpan = menuC ? menuC.children.find((c) => c.tagName === 'SPAN' && isClass(c, 'ping-info')) || null : null;
      return {
        name: snapText(info && info.querySelector('.config-name')),
        meta: snapText(info && info.querySelector('.config-meta')),
        selected: isClass(item, 'selected'),
        pinned: !!actions && actions.children.slice(0, -1).some((s) => s.tagName === 'SPAN' && s.textContent === '📌'),
        flag: flagImg ? flagImg.src : null,
        flag_node_id: flagImg && flagImg.dataset && flagImg.dataset.nodeId !== undefined ? flagImg.dataset.nodeId : null,
        has_ping: !!pingSpan,
        ping_id: pingSpan ? (pingSpan.id || null) : null,
        menu: snapButtons(nDropdown),
      };
    }) : [];
    return {
      category: g.dataset.category,
      title: snapText(titleEl),
      expanded: listNode ? (listNode.style.display === 'block') : null,
      loading_row: !!loadingEl,
      loading_only: loadingOnly,
      website: hasWebsite ? { icon: img ? img.src : null, site_title: small ? small.textContent : null } : null,
      usage: !!usageEl,
      menu: snapButtons(dropdown),
      nodes,
    };
  });
  return { direct, empty: !!emptyP, categories: cats };
}

async function buildStateFlowFixtures() {
  const fx = {};
  {
    const { ctx, dom } = makeFullPageCtx();

    // ---- A. renderProfiles DOM snapshots ---------------------------------
    const renderCases = [
      { id: 'empty', profiles: {}, adv: {}, active: null, expanded: {}, fetching: [], lang: 'en' },
      {
        id: 'manual-basic', adv: {}, active: 'Manual:n1', expanded: { Manual: true }, fetching: [], lang: 'en',
        profiles: {
          Manual: { url: null, nodes: [
            { id: 'n1', name: 'HK 1', protocol: 'vless', address: 'a.example.com', port: 443, uuid: 'u', security: 'tls', rawUri: 'vless://u@a.example.com:443?security=tls#HK', loc: 'hk' },
            { id: 'n2', name: 'SG 2', protocol: 'trojan', address: '2001:db8::1', port: '8443', uuid: 'p', security: 'tls', rawUri: 'trojan://p@b:8443', loc: '' },
          ] },
          Unused: { url: null, nodes: [] },
          CustomEmpty: { url: null, nodes: [], custom: true },
        },
      },
      {
        id: 'collapsed-vi', adv: {}, active: 'Sub:1', expanded: {}, fetching: [], lang: 'vi',
        profiles: {
          Sub: { url: 'https://sub.example.com/x', nodes: [
            { id: '1', name: 'Node One', protocol: 'vmess', address: 'v.example.com', port: 443, rawUri: 'vmess://abc#One', loc: 'US' },
          ] },
          Manual: { url: null, nodes: [
            { id: 'c1', name: 'Chain A → B', protocol: 'chain', address: 'exit.example.com', port: 443, rawUri: 'chain://localhost/?hopList=' + encodeURIComponent(JSON.stringify(['vless://u@a:443', 'trojan://p@b:443'])), loc: 'jp' },
          ] },
        },
      },
      {
        id: 'provider-usage-routing', adv: {}, active: null, expanded: { Shop: true, Grouped: true }, fetching: [], lang: 'en',
        profiles: {
          Shop: {
            url: 'https://provider.example.com/sub', custom: true, website: 'https://provider.example.com/',
            siteTitle: 'Shop Site', icon: 'data:image/png;base64,iVBORw0KGgo=', usage: { up: 1024, down: 2048, total: 1000000, expire: 0 },
            nodes: [
              { id: 's1', name: 'Shop 1', protocol: 'vless', address: 's.example.com', port: 443, loc: 'de', rawUri: 'vless://u@s:443#S' },
            ],
          },
          Grouped: { url: null, custom: true, icon: 'data:text/html;base64,AAAA', nodes: [
            { id: 'g1', name: 'Auto Group', protocol: 'policygroup', address: '', port: '', rawUri: 'pgroup://g1', pg: { type: 'leastPing', source: 'Shop', filter: '^Shop' } },
            { id: 'p1', name: 'Plain', protocol: 'trojan', address: 'p.example.com', port: 443, rawUri: 'trojan://p@p:443#P', loc: 'fr' },
          ] },
        },
      },
      {
        id: 'fetching', adv: {}, active: 'Manual:n1', expanded: { Manual: true }, fetching: ['Manual', 'BrandNew'], lang: 'zh', 
        profiles: {
          Manual: { url: null, nodes: [
            { id: 'n1', name: '保持', protocol: 'vless', address: 'a.example.com', port: 443, rawUri: 'vless://u@a:443#K', loc: 'hk' },
          ] },
        },
      },
      {
        id: 'numeric-keys', adv: {}, active: 'Manual:x', expanded: { '2': true, Manual: true }, fetching: [], lang: 'en',
        profiles: {
          Manual: { url: null, nodes: [ { id: 'x', name: 'X', protocol: 'trojan', address: 'x.com', port: 443, security: 'tls', rawUri: 'trojan://p@x:443' } ] },
          '10': { url: null, custom: true, nodes: [] },
          '2': { url: null, nodes: [ { id: 'y', name: 'Y', protocol: 'trojan', address: 'y.com', port: 443, security: 'tls', rawUri: 'trojan://p@y:443' } ] },
        },
      },
    ];
    fx.renderProfiles = [];
    for (const c of renderCases) {
      dom.reset();
      setPageState(ctx, c);
      vm.runInContext('_subFetching.clear();', ctx);
      for (const f of c.fetching) vm.runInContext(`_subFetching.set(${JSON.stringify(f)}, ${JSON.stringify('https://' + f + '.example/sub')});`, ctx);
      vm.runInContext('renderProfiles();', ctx);
      fx.renderProfiles.push({ ...c, expected: snapshotProfilesDom(dom) });
    }

    // ---- B. getActiveNodeLabel -------------------------------------------
    const labelCases = [
      { adv: {}, active: null, profiles: {}, ext: { active: true, name: 'Ext Node' }, lang: 'en' },
      { adv: {}, active: null, profiles: {}, ext: { active: true, name: '', callerLabel: 'Caller' }, lang: 'vi' },
      { adv: {}, active: null, profiles: {}, ext: { active: true }, lang: 'zh' },
      { adv: { proMode: true }, active: 'Manual:n1', profiles: { Manual: { nodes: [{ id: 'n1', name: 'N' }] } }, ext: { active: false }, lang: 'en' },
      { adv: {}, active: null, profiles: {}, ext: { active: false }, lang: 'en' },
      { adv: {}, active: 'Manual:n1', profiles: { Manual: { nodes: [{ id: 'n1', name: 'HK 1', address: 'a' }] } }, ext: { active: false }, lang: 'en' },
      { adv: {}, active: 'Manual:n2', profiles: { Manual: { nodes: [{ id: 'n2', name: '', address: 'a.example.com' }] } }, ext: { active: false }, lang: 'en' },
      { adv: {}, active: 'Manual:n3', profiles: { Manual: { nodes: [{ id: 'n3', name: '', address: '' }] } }, ext: { active: false }, lang: 'en' },
      { adv: {}, active: 'Manual:n1:extra', profiles: { Manual: { nodes: [{ id: 'n1', name: 'SliceQuirk' }] } }, ext: { active: false }, lang: 'en' },
      { adv: {}, active: 'NoColon', profiles: { Manual: { nodes: [{ id: 'NoColon', name: 'X' }] } }, ext: { active: false }, lang: 'en' },
      { adv: {}, active: 'Manual:missing', profiles: {}, ext: { active: false }, lang: 'en' },
    ];
    fx.activeLabel = labelCases.map((c) => {
      setPageState(ctx, c);
      ctx.__ext = c.ext;
      return { ...c, expected: vm.runInContext('getActiveNodeLabel()', ctx) };
    });
    ctx.__ext = { active: false };

    // ---- C. _providerNodeList --------------------------------------------
    fx.providerNodeList = [
      { nodes: [] },
      { nodes: [
        { id: 'n1', name: 'HK 1', protocol: 'vless', address: 'a.com', port: 443 },
        { id: 'n2', address: 'b.com', port: '', protocol: '' },
        { id: 'n3', name: '', address: 'c.com', port: 8443, protocol: 'trojan' },
        { id: 'g1', rawUri: 'pgroup://g1', pg: { type: 'random' }, name: 'Group', protocol: 'policygroup' },
      ] },
    ].map((cat) => ({ cat, expected: vm.runInContext('(c) => _providerNodeList(c)', ctx)(cat) }));

    // ---- D. importFromText / processImport traces ------------------------
    const importCases = [
      '', '   \n ', 'https://sub.example.com/api?token=1', 'HTTPS://SUB.EXAMPLE.COM/x',
      'https://[::1', 'not a node', 'plain text',
      'vless://u@a.com:443#A\ntrojan://p@b.com:443#B',
      'vmess://eyJ2IjoiMiJ9 extra text',
    ];
    fx.importText = importCases.map((raw) => {
      ctx.__fetchCalls = []; ctx.__appendCalls = []; ctx.__toasts = [];
      const ret = vm.runInContext('(r) => importFromText(r)', ctx)(raw);
      return { raw, ret, fetch: cloneJson(ctx.__fetchCalls), append: cloneJson(ctx.__appendCalls), toasts: cloneJson(ctx.__toasts) };
    });
    const processCases = ['', '  ', 'https://sub.example.com/feed', 'ftp://x/y', 'https://[::1', 'vless://u@a.com:443#A', 'nothing here'];
    fx.processImport = processCases.map((input) => {
      dom.reset();
      const el = dom.getElementById('import-input'); el.value = input;
      ctx.__fetchCalls = []; ctx.__appendCalls = []; ctx.__toasts = [];
      vm.runInContext('processImport();', ctx);
      return {
        input, fetch: cloneJson(ctx.__fetchCalls), append: cloneJson(ctx.__appendCalls),
        toasts: cloneJson(ctx.__toasts), inputAfter: el.value,
      };
    });

    // ---- E. saveAdvancedSettingsForm -------------------------------------
    const CHECK_IDS = ['set-exposesocks', 'set-exposesocks-auth', 'set-sniffing', 'set-routeonly',
      'set-dnsviaproxy', 'set-hijackdns', 'set-dns-disablecache', 'set-dns-servestale',
      'set-dns-disablefallback', 'set-dns-disablefallbackifmatch', 'set-dns-parallel',
      'set-dns-systemhosts', 'set-dns-sysresolve', 'set-localdns', 'set-fakedns-local',
      'set-mux', 'set-fragment', 'set-auto-spoof', 'set-tcpfastopen'];
    const VALUE_IDS = ['set-exposesocks-port', 'set-exposesocks-user', 'set-exposesocks-pass',
      'set-loglevel', 'set-query-strategy', 'set-dns-servettl', 'set-mux-connections',
      'set-fragment-packets', 'set-fragment-length', 'set-fragment-interval', 'set-mtu',
      'set-fragment-maxsplit', 'set-dns-preset'];
    const advCases = [
      { id: 'defaults', adv: cloneJson(ctx.__defaultAdv), isLangOnly: false, inputs: {} },
      {
        id: 'full', adv: { ...cloneJson(ctx.__defaultAdv), preferIpv6: true, vpnDns: '1.1.1.1' }, isLangOnly: false,
        inputs: {
          'set-loglevel': 'debug', 'set-sniffing': true, 'set-routeonly': true,
          'set-query-strategy': 'UseIPv6', 'set-dnsviaproxy': false, 'set-hijackdns': true,
          'set-dns-disablecache': true, 'set-dns-servestale': true, 'set-dns-servettl': '300',
          'set-dns-disablefallback': true, 'set-dns-disablefallbackifmatch': true,
          'set-dns-parallel': true, 'set-dns-systemhosts': true, 'set-dns-sysresolve': false,
          'set-localdns': true, 'set-fakedns-local': true, 'set-dns-preset': 'russian',
          'set-mux': true, 'set-mux-connections': '12',
          'set-auto-spoof': true,
          'set-fragment': true, 'set-fragment-packets': '1-3', 'set-fragment-length': '100-200',
          'set-fragment-interval': '20-30', 'set-fragment-maxsplit': ' 4 ', 'set-tcpfastopen': true,
          'set-mtu': '1400',
          'set-exposesocks': true, 'set-exposesocks-port': ' 10809 ', 'set-exposesocks-auth': true,
          'set-exposesocks-user': ' user ', 'set-exposesocks-pass': 'pw',
        },
      },
      {
        id: 'numeric-edge', adv: { loglevel: 'warn' }, isLangOnly: false,
        inputs: {
          'set-query-strategy': 'Bogus', 'set-dns-servettl': '-5', 'set-mux-connections': '0x10',
          'set-mtu': '1279', 'set-fragment-length': '', 'set-fragment-interval': '', 'set-fragment-packets': '',
          'set-exposesocks': false, 'set-exposesocks-port': '1050abc',
        },
      },
      {
        id: 'bad-port', adv: cloneJson(ctx.__defaultAdv), isLangOnly: false,
        inputs: { 'set-exposesocks': true, 'set-exposesocks-port': '80' },
      },
      {
        id: 'bad-port-nan', adv: cloneJson(ctx.__defaultAdv), isLangOnly: false,
        inputs: { 'set-exposesocks': true, 'set-exposesocks-port': '12x' },
      },
      {
        id: 'auth-empty', adv: cloneJson(ctx.__defaultAdv), isLangOnly: false,
        inputs: { 'set-exposesocks': true, 'set-exposesocks-port': '10808', 'set-exposesocks-auth': true, 'set-exposesocks-user': 'u', 'set-exposesocks-pass': '   ' },
      },
      {
        id: 'lang-only', adv: { ...cloneJson(ctx.__defaultAdv), lang: 'vi', loglevel: 'warning' }, isLangOnly: true,
        inputs: { 'set-loglevel': 'debug', 'set-exposesocks': true, 'set-exposesocks-port': 'bad' },
      },
      {
        id: 'mtu-parse', adv: {}, isLangOnly: false,
        inputs: { 'set-mtu': ' 2560 ', 'set-mux-connections': 'abc', 'set-dns-servettl': ' 42 ', 'set-query-strategy': 'UseSystem', 'set-fragment-maxsplit': ' 0 ', 'set-dns-preset': 'global' },
      },
    ];
    fx.advancedForm = [];
    for (const c of advCases) {
      dom.reset();
      setPageState(ctx, { adv: c.adv, lang: 'en' });
      // build the fake form
      for (const id of CHECK_IDS) {
        const el = dom.getElementById(id);
        el.tagName = 'INPUT'; el.type = 'checkbox';
        el.checked = !!c.inputs[id]; el.value = 'on';
      }
      for (const id of VALUE_IDS) {
        const el = dom.getElementById(id);
        el.value = Object.prototype.hasOwnProperty.call(c.inputs, id) ? String(c.inputs[id]) : '';
      }
      // snapshot the form the same way the Rust DOM collector does
      const form = {};
      for (const id of CHECK_IDS) { const el = dom.getElementById(id); form[id] = { value: String(el.value), checked: !!el.checked }; }
      for (const id of VALUE_IDS) { const el = dom.getElementById(id); form[id] = { value: String(el.value), checked: !!el.checked }; }
      ctx.__writes = []; ctx.__toasts = []; ctx.__applied = []; ctx.__cleaned = [];
      const ret = vm.runInContext(`saveAdvancedSettingsForm(${c.isLangOnly ? 'true' : 'false'})`, ctx);
      fx.advancedForm.push({
        id: c.id, adv: c.adv, isLangOnly: c.isLangOnly, form,
        expected: {
          ret,
          advJson: vm.runInContext('JSON.stringify(advSettings)', ctx),
          writes: cloneJson(ctx.__writes),
          toasts: cloneJson(ctx.__toasts),
          applied: ctx.__applied.length,
          cleaned: cloneJson(ctx.__cleaned),
        },
      });
    }

    // ---- F. resolveXrayConfigChecked (real config generation) ------------
    const xrayUris = [
      'vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=tls&type=tcp&sni=example.com#T',
      'trojan://pass@t.example.com:443?security=tls&type=ws&host=cdn.example.com&path=%2Fws#W',
      'freedom://direct',
      'not-a-uri',
      '',
      'pgroup://missing',
    ];
    fx.resolveChecked = xrayUris.map((uri) => {
      setPageState(ctx, { adv: cloneJson(ctx.__defaultAdv), profiles: {}, lang: 'en' });
      const res = vm.runInContext('(u) => resolveXrayConfigChecked(u)', ctx)(uri);
      return { uri, expected: cloneJson(res) };
    });
    fx.defaultAdv = cloneJson(ctx.__defaultAdv);

    // ---- G. _populateEditModal field snapshots ---------------------------
    const seedSelect = (id, values) => {
      const sel = dom.getElementById(id);
      sel.tagName = 'SELECT';
      sel.children = [];
      for (const v of values) {
        const o = dom.createElement('option');
        o.value = v; o.textContent = v;
        sel.appendChild(o);
      }
    };
    const ns = (b64) => Buffer.from(b64, 'base64').toString();
    const vmessObj = { v: '2', ps: 'VM', add: '1.2.3.4', port: '80', id: '11111111-2222-3333-4444-555555555555', aid: '0', scy: 'auto', net: 'tcp', type: 'http', host: 'h.example.com', path: '/p', tls: '' };
    const vmessUri = 'vmess://' + Buffer.from(JSON.stringify(vmessObj), 'utf8').toString('base64');
    const editNodes = [
      { id: 'e1', name: 'vless-reality', protocol: 'vless', rawUri: 'vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=abc&sid=12&spx=%2F&type=grpc&serviceName=svc&mode=gun#R' },
      { id: 'e2', name: 'vmess-tcp', protocol: 'vmess', rawUri: vmessUri },
      { id: 'e3', name: 'trojan-ws', protocol: 'trojan', rawUri: 'trojan://pass@t.example.com:443?security=tls&type=ws&host=cdn.example.com&path=%2Fws&sni=t.example.com&alpn=h2,http%2F1.1#T' },
      { id: 'e4', name: 'ss', protocol: 'shadowsocks', rawUri: 'ss://YWVzLTI1Ni1nY206cGFzcw==@s.example.com:8388#SS' },
      { id: 'e5', name: 'hy2-gecko', protocol: 'hysteria2', rawUri: 'hysteria2://auth@hy.example.com:8443?obfs=gecko&obfs-password=op&minPacketSize=1200&maxPacketSize=1400&sni=hy.example.com&pcs=pcsval#HY2' },
      { id: 'e6', name: 'wg', protocol: 'wireguard', rawUri: 'wg://cHJpdmF0ZStrZXkvPQ%3D%3D@wg.example.com:51820?publickey=pk&presharedkey=psk&reserved=1,2,3&address=10.0.0.2/32&mtu=1280#WG' },
      { id: 'e7', name: 'masque', protocol: 'masque', rawUri: 'masque://private-key@mq.example.com:443?publickey=pubkey&address=172.16.0.2/32&host=mqhost&path=%2Fmq&headers=%7B%22a%22%3A%221%22%7D&dns=1.1.1.1&sni=mq.example.com&alpn=h3&fp=firefox&pcs=pcsval#MQ' },
      { id: 'e8', name: 'socks', protocol: 'socks', rawUri: 'socks://dXNlcjpwYXNz@127.0.0.1:1080#S5' },
      { id: 'e9', name: 'http-proxy', protocol: 'http', rawUri: 'http://dXNlcjpwYXNz@proxy.example.com:8080#HP' },
      { id: 'e10', name: 'vless-spoof', protocol: 'vless', rawUri: 'vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=tls&sni=example.com&spoof=www.example.org&spoofMethod=low-ttl&spoofCount=3&spoofTTL=7#SP' },
      { id: 'e11', name: 'trojan-spoof-decoy', protocol: 'trojan', rawUri: 'trojan://pass@t.example.com:443?security=tls&sni=t.example.com&spoof=cdn.example.net&spoofMethod=decoy222#SD' },
    ];
    const EDIT_VALUE_IDS = ['edit-remarks', 'edit-address', 'edit-port', 'edit-uuid', 'edit-encryption',
      'edit-vless-encryption', 'edit-flow', 'edit-network', 'edit-header-type', 'edit-tcp-http-host',
      'edit-tcp-http-path', 'edit-kcp-header', 'edit-kcp-host', 'edit-kcp-seed', 'edit-ws-path',
      'edit-ws-host', 'edit-httpupgrade-host', 'edit-httpupgrade-path', 'edit-xhttp-mode', 'edit-xhttp-host',
      'edit-xhttp-path', 'edit-xhttp-extra', 'edit-xdrive-service', 'edit-xdrive-folder', 'edit-xdrive-secrets',
      'edit-xdrive-extra', 'edit-finalmask', 'edit-h2-host', 'edit-h2-path', 'edit-grpc-mode', 'edit-grpc-auth',
      'edit-grpc-service', 'edit-security', 'edit-sni', 'edit-fingerprint',
      'edit-spoof', 'edit-spoof-method', 'edit-spoof-count', 'edit-spoof-ttl',
      'edit-alpn', 'edit-pcs', 'edit-ech',
      'edit-vcn', 'edit-pbk', 'edit-sid', 'edit-spx', 'edit-pqv', 'edit-alterid', 'edit-wg-secret-key',
      'edit-wg-public-key', 'edit-wg-preshared-key', 'edit-wg-reserved', 'edit-wg-local-address', 'edit-wg-mtu',
      'edit-hy2-obfs-type', 'edit-hy2-obfs-password', 'edit-hy2-min-packet', 'edit-hy2-max-packet',
      'edit-hy2-port-hopping', 'edit-hy2-hop-interval', 'edit-hy2-bandwidth-down', 'edit-hy2-bandwidth-up',
      'edit-hy2-sni', 'edit-proxy-username', 'edit-proxy-password', 'edit-ss-method', 'edit-masque-host',
      'edit-masque-path', 'edit-masque-headers', 'edit-masque-dns', 'edit-masque-wpk', 'edit-masque-wpub',
      'edit-masque-address', 'edit-masque-sni', 'edit-masque-alpn', 'edit-masque-fp', 'edit-masque-pcs',
      'edit-masque-vcn', 'edit-hy2-ech', 'edit-hy2-pcs'];
    const EDIT_DISPLAY_IDS = ['field-group-uuid', 'field-group-encryption', 'field-group-flow',
      'field-group-vless-encryption', 'field-group-alterid', 'field-group-ss-method',
      'section-transport-wrapper', 'section-security-wrapper', 'section-finalmask-wrapper',
      'subfields-wireguard', 'subfields-hysteria2', 'subfields-masque', 'subfields-proxy-auth',
      'field-hy2-obfs-password', 'field-hy2-min-packet', 'field-hy2-max-packet',
      'field-group-header-type', 'subfields-tcp-http', 'subfields-kcp', 'subfields-ws',
      'subfields-httpupgrade', 'subfields-xhttp', 'subfields-xdrive', 'subfields-h2',
      'subfields-grpc', 'subfields-tls', 'subfields-tls-only', 'subfields-reality', 'spoof-fields'];
    const EDIT_SELECT_OPTIONS = {
      'edit-encryption': ['auto', 'none', 'zero', 'aes-128-gcm', 'chacha20-poly1305'],
      'edit-spoof-method': ['wrong-sequence', 'wrong-checksum', 'wrong-ack', 'wrong-md5', 'wrong-timestamp', 'low-ttl', 'decoy222'],
      'edit-masque-fp': ['', 'chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq', 'random', 'randomized'],
      'edit-ss-method': ['aes-256-gcm', 'aes-128-gcm', 'chacha20-poly1305', 'xchacha20-poly1305',
        '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305', 'none', 'plain'],
    };
    const populateCases = editNodes.map((n) => ({ id: n.id, protocol: n.protocol, node: ctx.parseProxyUri ? null : null, rawUri: n.rawUri, isNew: false }));
    // build nodes through the real parseProxyUri so stored fields match
    for (const pc of populateCases) {
      const parsed = vm.runInContext('(u) => parseProxyUri(u)', ctx)(pc.rawUri);
      pc.node = cloneJson(parsed);
      if (!pc.node) throw new Error('parseProxyUri failed for ' + pc.id);
    }
    populateCases.push({ id: 'new-hysteria2', protocol: 'hysteria2', isNew: true, node: { id: '__new__a', name: '', protocol: 'hysteria2', address: '', port: '443', uuid: '', security: 'tls', rawUri: 'hysteria2://@:' } });
    populateCases.push({ id: 'new-vless', protocol: 'vless', isNew: true, node: { id: '__new__b', name: '', protocol: 'vless', address: '', port: '443', uuid: '', security: 'none', rawUri: 'vless://@:' } });
    fx.populateEdit = [];
    for (const pc of populateCases) {
      dom.reset();
      for (const [id, vals] of Object.entries(EDIT_SELECT_OPTIONS)) seedSelect(id, vals);
      setPageState(ctx, { adv: cloneJson(ctx.__defaultAdv), lang: 'en' });
      ctx.__node = cloneJson(pc.node);
      ctx.__proto = pc.protocol;
      ctx.__isNew = pc.isNew;
      vm.runInContext('currentEditingProtocol = __proto; _populateEditModal(__node, __isNew);', ctx);
      const fields = {};
      const extraCheckIds = ['edit-allowinsecure', 'edit-hy2-allowinsecure', 'edit-spoof-enabled'];
      for (const id of EDIT_VALUE_IDS.concat(EDIT_DISPLAY_IDS).concat(extraCheckIds)) {
        const el = dom.getElementById(id);
        fields[id] = {
          value: el.value === undefined ? '' : String(el.value),
          checked: !!el.checked,
          display: (el.style && el.style.display) || '',
        };
      }
      const titleEl = dom.getElementById('modal-edit-title-text');
      fx.populateEdit.push({
        id: pc.id, protocol: pc.protocol, isNew: pc.isNew, node: cloneJson(pc.node),
        options: cloneJson(EDIT_SELECT_OPTIONS),
        expected: { fields, titleI18n: titleEl.attrs['data-i18n'] || null },
      });
    }

    writeFixture('state_flow.json', fx);
  }
}

// ---------------------------------------------------------------------------
// 16. U9 batch 5: providers / settings tabs / routing tab / probes / monitors
// ---------------------------------------------------------------------------
async function buildBatch5Fixtures() {
  const fx = {};
  const { ctx, dom } = makeFullPageCtx();
  const clone = (x) => JSON.parse(JSON.stringify(x));

  const vmJson = (code, ...args) => {
    ctx.__b5args = JSON.stringify(args);
    const out = vm.runInContext(
      `(() => { const a = JSON.parse(__b5args); const r = (${code})(...a); return JSON.stringify(r === undefined ? {__u:1} : {v:r}); })()`,
      ctx
    );
    const p = JSON.parse(out);
    return p.__u ? undefined : p.v;
  };
  const pageState = (opts) => setPageState(ctx, opts);
  const arrCases = (name, inputs) => inputs.map((input) => {
    let expected;
    try { expected = vmJson(`(v)=>${name}(v)`, input); } catch (e) { expected = { __throw: String(e && e.message || e) }; }
    return { input, expected };
  });

  // ---- A. pure helper values ------------------------------------------------
  fx.sanitizeExposeSocksPort = arrCases('sanitizeExposeSocksPort', [
    10808, 80, 65535, 1024, 1025, "10808", " 80 ", "12x", "010808", "65536", 0, null, 10808.9, " 1024 ",
  ]);
  fx.sanitizeUpstreamIface = arrCases('sanitizeUpstreamIface', [
    "", "auto", "AUTO", "auto_workaround", "wlan0", "eth-0.1_x", "too_long_interface_name",
    "bad iface", "  eth0  ", "UPPER12", null, "a".repeat(15), "a".repeat(16),
  ]);
  fx.sanitizeBypassIfaceList = arrCases('sanitizeBypassIfaceList', [
    "", " a, b  c ", "wlan0, tun+, rmnet0", null, "a,,b\n c\t,d", "  ",
  ]);
  fx.sanitizeIpHunterPrefixes = arrCases('sanitizeIpHunterPrefixes', [
    "", "10.120; 10.121,10.122;bad;1.2.3.4.5;001.1", " 10.0.0.1 10.0.0.2 ", null, "999.999.999.999;1.2.3.4.5",
  ]);
  fx.parseDnsEntries = arrCases('parseDnsEntries', [
    "", " a, b  c ,, a ", "1.1.1.1\n8.8.8.8", null, "quic+local://223.5.5.5 geosite:cn",
  ]);
  const addrRaw1 = [
    "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever",
    "2: wlan0    inet 192.168.43.1/24 brd 192.168.43.255 scope global wlan0\\       valid_lft forever",
    "2: wlan0    inet6 fe80::1/64 scope link\\       valid_lft forever",
    "3: ap0    inet 10.0.0.5/8 scope global ap0",
    "4: xraytun0    inet 172.19.0.1/30 scope global xraytun0",
    "5: rmnet0    inet6 2001:db8::2/64 scope global",
    "6: wlan0    inet 192.168.43.1/24 scope global wlan0",
    "bad line",
  ].join('\n');
  fx.parseLocalAddrs = arrCases('parseLocalAddrs', [
    addrRaw1, "", null,
    "2: wlan0    inet 1.2.3.4/24 scope global wlan0",
    "2: wlan0    inet 1.2.3.4/24 scope host wlan0",
  ]);
  fx.parseAddrInfo = arrCases('parseAddrInfo', [
    "2: wlan0: <BROADCAST,MULTICAST,UP> mtu 1500\n    inet 192.168.1.5/24 brd 192.168.1.255 scope global wlan0\n    inet6 fe80::1/64 scope link\n    inet6 2001:db8::5/64 scope global",
    "1: lo: <LOOPBACK> mtu 65536\n    inet 127.0.0.1/8 scope host lo",
    "", null, "3: rmnet0@if2: <UP> mtu 1500\n    inet6 2001:db8::9/64 scope global temporary",
  ]);
  fx.normalizeProcess = arrCases('_normalizeProcessInput', [
    "-1, __unknown_app__ , com.a, com.a, bad-token!, pkg@10, pkg@x",
    null,
    " com.example@123 ",
    "",
    "a.b.c, com.x@0, com.y@999",
  ]);
  fx.rtSplitCsv = arrCases('_rtSplitCsv', [
    "a, b ,, c", ["a", "b"], null, "  ", "a,,b", "",
  ]);
  fx.rtToCsv = arrCases('_rtToCsv', [
    ["a", " b ", "", 3, null, false], "a,b", ["x"], null, 5, {}, ["", "  "],
  ]);
  fx.normalizeProviderUrl = arrCases('_normalizeProviderUrl', [
    "example.com", "https://example.com:8443/x?y=1", "http://example.com", "ftp://example.com",
    "https://user:pw@example.com/a", "https://localhost", "https://[::1]/", "HTTPS://Shop.Example.COM",
    "", "  https://example.com  ", "example", "https://sub.example.com/path#frag",
  ]);
  fx.iconMime = arrCases('_iconMime', [
    "iVBORw0KGgoAAA", "/9j/abc", "R0lGODlh", "UklGRabc", "AAABAAEA", "AAAA", "", null,
  ]);
  fx.parseTraceLoc = arrCases('_parseTraceLoc', [
    "loc=VN\n", "x\nloc=us", "loc=XX", "loc=T1", "nope", "", "loc=USA", "loc=vn  \n", null,
  ]);
  fx.fmtTrafficBytes = [0, 1, 1023, 1024, 1536, 1024 * 1024, 10.5 * 1024 * 1024,
    100.5 * 1024 * 1024, Math.pow(1024, 5), 1024 * 1024 * 1024 * 1023, -1, -1024].map((n) => ({
    input: n, expected: vmJson('(v)=>fmtTrafficBytes(v)', n),
  }));
  fx.fmtTrafficRate = [0, 1024, 1536, 1024 * 1024, -1, 10.25 * 1024].map((n) => ({
    input: n, expected: vmJson('(v)=>fmtTrafficRate(v)', n),
  }));
  fx.shizukuFmtBytes = arrCases('_shizukuFmtBytes', [
    0, 1023, 1024, 1536, 1048576, 10 * 1024 * 1024, "2048", "abc", null, true, -5,
  ]);
  fx.summarizeRule = [
    {}, { domain: " geosite:cn " }, { ip: "1.1.1.1", ip2: "x" }, { port: 443, sourceIP: "10.0.0.0/8" },
    { sourcePort: " 8443 ", process: "com.a,com.b", protocol: "tls", network: "tcp" },
    { domain: "a.com", ip: "2.2.2.2", port: "80", sourceIP: "1.1.1.1", sourcePort: "1", process: "p", protocol: "http", network: "udp" },
    { domain: "   ", ip: "", port: "", sourceIP: "", sourcePort: "", process: "", protocol: "", network: "" },
  ].map((rule) => ({ rule, expected: vmJson('(r)=>_summarizeRoutingRule(r)', rule) }));
  fx.ruleHasProcess = [
    null, {}, { process: "" }, { process: "  " }, { process: "com.a" },
    { process: ["", " "] }, { process: ["a", ""] }, { process: [] },
  ].map((rule) => ({ rule, expected: vmJson('(r)=>_ruleHasProcess(r)', rule) }));
  const probeCfgs = [
    { outbounds: [{ tag: "proxy", protocol: "vless", settings: { vnext: [{ address: "a.example.com", port: 443 }] }, streamSettings: { network: "ws" } }] },
    { outbounds: [{ tag: "proxy-hop1", protocol: "trojan", settings: { servers: [{ address: "b.example.com", port: "8443" }] } }, { tag: "proxy", protocol: "vless", settings: { vnext: [{ address: "x", port: 1 }] } }] },
    { outbounds: [{ tag: "proxy", protocol: "wireguard", settings: { peers: [{ endpoint: "engage.example.com:2408" }] } }] },
    { outbounds: [{ tag: "proxy", protocol: "hysteria", settings: { address: "hy.example.com", port: 8443 } }] },
    { outbounds: [{ tag: "proxy", protocol: "vless", settings: { vnext: [{ address: "[2001:db8::1]", port: 443 }] }, streamSettings: { network: "quic" } }] },
    { outbounds: [{ tag: "proxy", protocol: "vless", settings: { vnext: [{ address: "h3.example.com", port: 443 }] }, streamSettings: { network: "tcp", tlsSettings: { alpn: ["h3", "h3-29"] } } }] },
    { outbounds: [{ tag: "proxy", protocol: "vless", settings: { vnext: [{ address: "h3m.example.com", port: 443 }] }, streamSettings: { tlsSettings: { alpn: ["h2", "h3"] } } }] },
    { outbounds: [{ tag: "proxy", protocol: "freedom", settings: {} }] },
    { outbounds: [] },
    null,
  ];
  fx.nodeProbeTarget = probeCfgs.map((cfg) => ({ cfg, expected: vmJson('(c)=>_nodeProbeTarget(c)', cfg) }));

  const tmonOuts = [
    "T 1000 2000\nO 1\nR 192.168.1.2 3 100\nR * 1 50\nD 192.168.1.2 1 20\nS 172.19.0.1\nM 192.168.1.2 aa:bb:cc:dd:ee:ff\nB aa:bb:cc:dd:ee:ff\nL * 1000\nL 11:22:33:44:55:66 500\nQ 4 11:22:33:44:55:66 300\nQ 6 11:22:33:44:55:66 250",
    "T -1 -1\nO 0\nE\nR bad line\nB notamac\nL * -5\nQ 9 x 1",
    "",
    "R * 5 10\nR * 5 15\nD * 2 7\nD 10.0.0.1 1 3\nM 10.0.0.1 AA:BB:CC:DD:EE:FF",
  ];
  fx.tmonParse = tmonOuts.map((out) => {
    ctx.__tmonOut = out;
    const expected = JSON.parse(vm.runInContext(
      `(() => { const r = _tmonParse(__tmonOut); r.self = Array.from(r.self); r.blocked = Array.from(r.blocked); return JSON.stringify(r); })()`,
      ctx
    ));
    return { out, expected };
  });

  const geoCases = [
    { ip: "1.2.3.4", isp: "ISP", organization: "Org", asn: "AS1", country: "VN", country_code: "VN", region: "HN", city: "Hanoi", timezone: "Asia/Bangkok", postal_code: "100000", continent_code: "AS", latitude: 21, longitude: 105.8 },
    { ip: "1.2.3.4", asn_organization: "Org2" },
    { ip: "bad" },
    { ip: "2001:db8::1", isp: "V6" },
    null,
  ];
  fx.geoNorm = geoCases.map((d) => ({
    input: d,
    sb: vmJson('(v)=>_normGeoIpSb(v)', d),
    who: vmJson('(v)=>_normGeoIpWho(v)', d),
    complete: vmJson('(v)=>_geoComplete(v)', d),
  }));
  fx.geoWho = [
    { success: false, ip: "1.2.3.4" },
    { ip: "1.2.3.4", connection: { isp: "ISP", org: "Org", asn: 1 }, timezone: { id: "UTC" } },
    { ip: "1.2.3.4", success: true },
  ].map((d) => ({ input: d, who: vmJson('(v)=>_normGeoIpWho(v)', d) }));

  // ---- B. DNS icons ---------------------------------------------------------
  fx.dnsIcons = {
    wrapper: vm.runInContext("_DNS_SVG('X')", ctx),
    edit: vm.runInContext('DNS_ICON_EDIT', ctx),
    check: vm.runInContext('DNS_ICON_CHECK', ctx),
    plus: vm.runInContext('DNS_ICON_PLUS', ctx),
    delete: vm.runInContext('DNS_ICON_DELETE', ctx),
  };

  // ---- C. LAN bypass list HTML ---------------------------------------------
  fx.lanBypass = [];
  const lanCases = [null, "", "10.0.0.0/8", "10.0.0.0/8 fc00::/7", "not-a-cidr 192.168.0.0/16", "10.0.0.0/8 192.168.0.0/16 fc00::/7"];
  for (const cidrs of lanCases) {
    dom.reset();
    pageState({ adv: clone(ctx.__defaultAdv), lang: 'en' });
    if (cidrs === null) vm.runInContext('delete advSettings.lanProxyCidrs;', ctx);
    else { ctx.__lan = cidrs; vm.runInContext('advSettings.lanProxyCidrs = __lan;', ctx); }
    vm.runInContext('renderLanBypassList()', ctx);
    fx.lanBypass.push({ cidrs, expected: dom.getElementById('lan-bypass-list').innerHTML });
  }

  // ---- D. routing rules view ------------------------------------------------
  const routingProfiles = {
    Manual: { id: 's_man', url: null, nodes: [
      { id: 'n1', name: 'HK 1', protocol: 'vless', address: 'a.example.com', port: 443, rawUri: 'vless://u@h:443' },
      { id: 'g1', name: 'Auto', protocol: 'policygroup', address: '', port: '', rawUri: 'pgroup://g1', pg: { type: 'leastPing', source: 'Manual', filter: '^HK' } },
    ] },
    Sub: { id: 's_sub', url: 'https://sub.example.com/x', nodes: [
      { id: 's1', name: 'SG 2', protocol: 'trojan', address: 's.example.com', port: 443, rawUri: 'trojan://p@s:443' },
      { id: 's2', name: 'SG 2', protocol: 'trojan', address: 's2.example.com', port: 443, rawUri: 'trojan://p@s2:443' },
      { id: 's3', name: 'Bound Missing', protocol: 'trojan', address: 's3.example.com', port: 443, rawUri: 'trojan://p@s3:443' },
    ] },
  };
  const routingRules = [
    { remarks: '  ', domain: 'geosite:cn', ip: '1.1.1.1', outboundTag: 'HK 1', enabled: true },
    { remarks: 'Grouped', process: 'com.a', outboundTag: 'group:g1' },
    { remarks: 'Missing', network: 'tcp', outboundTag: 'Nope', enabled: false },
    { remarks: 'Block ads', domain: 'geosite:category-ads-all', sourceIP: '192.168.0.0/16', protocol: 'tls', outboundTag: 'block' },
    { remarks: 'Bound', domain: 'example.com', outboundTag: 'SG 2', subscriptionId: 's_sub', nodeId: 's2', enabled: true },
    { remarks: 'Bound gone', domain: 'example.net', outboundTag: 'SG 2', subscriptionId: 's_sub', nodeId: 'gone', enabled: true },
  ];
  function snapRouting() {
    const container = dom.getElementById('routing-rules-container');
    const emptyState = dom.getElementById('routing-empty-state');
    const rows = container.children
      .filter((c) => String(c.className || '').split(/\s+/).includes('routing-rule-row'))
      .map((row, index) => {
        const info = row.querySelector('.routing-rule-info');
        const nameEl = info ? info.querySelector('.routing-rule-name') : null;
        const metaEl = info ? info.querySelector('.routing-rule-meta') : null;
        const warnEl = info ? info.querySelector('.routing-rule-warn') : null;
        const badge = info ? info.querySelector('.routing-rule-outbound-badge') : null;
        const actions = row.querySelector('.routing-rule-actions');
        const btns = actions ? actions.children.filter((c) => c.tagName === 'BUTTON') : [];
        const toggle = actions ? actions.children.find((c) => c.tagName === 'INPUT') : null;
        return {
          index,
          disabled: row.classList.contains('rule-disabled'),
          name: nameEl ? nameEl.textContent : '',
          meta: metaEl ? metaEl.textContent : '',
          warn: !!warnEl,
          warn_text: warnEl ? warnEl.textContent : null,
          warn_hint: warnEl ? (warnEl.title || '') : null,
          badge: badge ? { class: badge.className, text: badge.textContent, title: badge.title || null } : null,
          enabled: toggle ? !!toggle.checked : null,
          edit_title: btns[0] ? btns[0].title : '',
          delete_title: btns[1] ? btns[1].title : '',
        };
      });
    return { empty_display: emptyState.style.display || '', rows };
  }
  fx.routingView = [
    { id: 'empty', rules: [], profiles: {}, sdk: null, routeOnly: false, lang: 'en' },
    { id: 'mixed-unknown-sdk', rules: routingRules, profiles: routingProfiles, sdk: null, routeOnly: false, lang: 'en' },
    { id: 'sdk28-routeonly', rules: routingRules, profiles: routingProfiles, sdk: 28, routeOnly: true, lang: 'en' },
    { id: 'sdk30-routeonly', rules: routingRules, profiles: routingProfiles, sdk: 30, routeOnly: true, lang: 'en' },
    { id: 'vi', rules: routingRules, profiles: routingProfiles, sdk: 30, routeOnly: true, lang: 'vi' },
  ].map((c) => {
    dom.reset();
    pageState({ adv: { routingRules: c.rules }, profiles: c.profiles, lang: c.lang });
    dom.getElementById('set-routeonly').checked = c.routeOnly;
    if (c.sdk === null) { delete ctx.ksu.sdk; } else { ctx.ksu.sdk = () => c.sdk; }
    vm.runInContext('renderRoutingRules()', ctx);
    return { ...c, expected: snapRouting() };
  });
  delete ctx.ksu.sdk;

  // ---- E. outbound select (alpha details picker) ----------------------------
  const selectProfiles = {
    '2': { id: 's_two', nodes: [{ id: 'b', name: 'B', rawUri: 'trojan://p@b:443' }] },
    Manual: { id: 's_manual', nodes: [
      { id: 'n1', name: 'A', rawUri: 'vless://u@a:443' },
      { id: 'n2', name: 'A', rawUri: 'vless://u@a2:443' },
      { id: 'n3', name: 'proxy', rawUri: 'vless://u@p:443' },
      { id: 'g', name: 'Group', rawUri: 'pgroup://g', pg: { type: 'random', source: '', filter: '' } },
    ] },
    Empty: { id: 's_empty', nodes: [] },
  };
  const selectRules = [
    { id: 'builtin-proxy', rule: { outboundTag: 'proxy' } },
    { id: 'builtin-direct', rule: { outboundTag: 'direct' } },
    { id: 'builtin-block', rule: { outboundTag: 'block' } },
    { id: 'group-missing', rule: { outboundTag: 'group:missing' } },
    { id: 'group-found', rule: { outboundTag: 'group:g' } },
    { id: 'node-missing', rule: { outboundTag: 'Nope' } },
    { id: 'node-legacy-unique', rule: { outboundTag: 'A' } }, // two A's -> not unique => missing
    { id: 'node-legacy-b', rule: { outboundTag: 'B' } },
    { id: 'node-bound', rule: { outboundTag: 'A', subscriptionId: 's_manual', nodeId: 'n2' } },
    { id: 'default-empty', rule: {}, profiles: {}, lang: 'vi' },
    { id: 'builtin-vi', rule: { outboundTag: 'proxy' }, lang: 'vi' },
  ];
  fx.outboundSelect = selectRules.map((sr) => {
    dom.reset();
    const profiles = sr.profiles || selectProfiles;
    pageState({ profiles, adv: {}, lang: sr.lang || 'en' });
    const picker = dom.createElement('details');
    picker.id = 'rule-outbound';
    dom._els['rule-outbound'] = picker;
    const summary = dom.createElement('summary');
    picker.appendChild(summary);
    const list = dom.createElement('div');
    list.className = 'outbound-options';
    picker.appendChild(list);
    ctx.__b5sel = JSON.stringify(sr.rule);
    vm.runInContext('_populateRuleOutboundSelect(JSON.parse(__b5sel))', ctx);
    const buttonEls = [];
    const btnSnap = (b) => ({
      tag: 'button', class: b.className, text: b.textContent, type: b.type || '',
      pressed: b.getAttribute('aria-pressed') === 'true',
    });
    const children = [];
    for (const ch of list.children) {
      if (ch.tagName === 'BUTTON') {
        children.push(btnSnap(ch));
        buttonEls.push(ch);
      } else if (ch.tagName === 'DETAILS') {
        const header = ch.children.find((c) => c.tagName === 'SUMMARY') || null;
        const initial_children = ch.children.length;
        const open = !!ch.open;
        if (!ch.open) { ch.open = true; if (typeof ch.ontoggle === 'function') ch.ontoggle(); }
        const options = [];
        for (const sub of ch.children) {
          if (sub.tagName === 'BUTTON') { options.push(btnSnap(sub)); buttonEls.push(sub); }
        }
        children.push({ tag: 'details', label: header ? header.textContent : '', open, initial_children, options });
      }
    }
    const expected = {
      summary: summary.textContent,
      open: !!picker.open,
      selected: JSON.parse(vm.runInContext('JSON.stringify(_ruleOutbound)', ctx)),
      children,
      ontoggle: typeof picker.ontoggle === 'function',
      clicks: [],
    };
    for (const b of buttonEls) {
      b.click();
      expected.clicks.push({
        value: JSON.parse(vm.runInContext('JSON.stringify(_ruleOutbound)', ctx)),
        summary: summary.textContent,
        pressed: b.getAttribute('aria-pressed') === 'true',
        open: !!picker.open,
      });
    }
    return { id: sr.id, rule: sr.rule, profiles, lang: sr.lang || 'en', expected };
  });

  // ---- F. routing rules import / export / save ------------------------------
  const importExisting = [
    { remarks: 'keep', locked: true, domain: 'a.com', outboundTag: 'direct', enabled: true },
    { remarks: 'drop', locked: false, domain: 'b.com', outboundTag: 'proxy', enabled: true },
  ];
  const importRaws = [
    JSON.stringify([
      {
        remarks: 'Preset', locked: true,
        domain: ['x.com', ' y.com ', ''], source: ['10.0.0.0/8'],
        port: 443, sourcePort: 8443, process: ['-1', 'com.app', '__unknown_app__'],
        protocol: ['tls'], network: 'tcp', outboundTag: 'HK 1',
      },
      { domain: 'z.com', enabled: false },
      { remarks: 'Bound', domain: 'b.com', outboundTag: 'SG 2', subscriptionId: 's_sub', nodeId: 's1' },
    ]),
    JSON.stringify({ a: 1 }),
    'not json',
    JSON.stringify([]),
    '   ',
  ];
  fx.importRules = importRaws.map((raw) => {
    dom.reset();
    pageState({ adv: { routingRules: clone(importExisting) }, profiles: {}, lang: 'en' });
    ctx.__toasts = [];
    dom.getElementById('import-routing-textarea').value = raw;
    vm.runInContext('importRoutingRulesFromJson()', ctx);
    return {
      existing: clone(importExisting), raw,
      expectedRules: JSON.parse(vm.runInContext('JSON.stringify(advSettings.routingRules)', ctx)),
      toasts: clone(ctx.__toasts),
    };
  });

  const exportRulesCases = [
    [
      { remarks: 'R', domain: 'a.com, b.com', port: '443', process: 'com.a,-1', outboundTag: 'direct', enabled: true },
      { remarks: '', domain: '', ip: '1.1.1.1, 9.9.9.9', network: 'tcp' },
    ],
    [
      { remarks: '  spaced  ', locked: true, sourceIP: '10.0.0.0/8, 172.16.0.0/12', sourcePort: ' 8443 ', protocol: 'tls,http', network: ' tcp ', outboundTag: 'group:g1', enabled: false },
      { domain: 'x.com', outboundTag: '' },
      { domain: 'y.com', outboundTag: 'SG 2', subscriptionId: 's_sub', nodeId: 's1' },
    ],
    [],
  ];
  fx.exportRules = [];
  for (const rules of exportRulesCases) {
    dom.reset();
    pageState({ adv: { routingRules: clone(rules) }, profiles: {}, lang: 'en' });
    ctx.__toasts = [];
    ctx.__copied = null;
    ctx.navigator.clipboard = { writeText: (t) => { ctx.__copied = String(t); return Promise.resolve(); } };
    vm.runInContext('exportRoutingRulesToClipboard()', ctx);
    await new Promise((r) => setTimeout(r, 0));
    fx.exportRules.push({ rules: clone(rules), expectedJson: ctx.__copied, toasts: clone(ctx.__toasts) });
  }

  const saveRuleFieldsBase = {
    'rule-remarks': '', 'rule-locked': false, 'rule-domain': '', 'rule-ip': '', 'rule-port': '',
    'rule-source-ip': '', 'rule-source-port': '', 'rule-process': '', 'rule-protocol': '',
    'rule-network': '', 'rule-outbound': 'proxy',
  };
  const saveRuleCases = [
    {
      id: 'add-valid', editing: null, existing: [],
      fields: { 'rule-remarks': '  New  ', 'rule-locked': true, 'rule-domain': ' geosite:cn ', 'rule-ip': ' 1.1.1.1 ',
        'rule-port': ' 443 ', 'rule-source-ip': ' 10.0.0.0/8 ', 'rule-source-port': ' 8443 ',
        'rule-process': 'com.a, -1, com.a', 'rule-protocol': ' tls ', 'rule-network': ' tcp ',
        'rule-outbound': 'HK 1' },
    },
    {
      id: 'add-invalid-process', editing: null, existing: [],
      fields: { 'rule-remarks': 'Bad', 'rule-domain': 'a.com', 'rule-process': 'com.a, bad token!' },
    },
    {
      id: 'add-no-conditions', editing: null, existing: [],
      fields: { 'rule-remarks': 'Empty', 'rule-process': '  ' },
    },
    {
      id: 'edit-keeps-disabled', editing: 1, existing: [
        { remarks: 'First', domain: 'a.com', outboundTag: 'proxy', enabled: true },
        { remarks: 'Second', domain: 'b.com', outboundTag: 'direct', enabled: false },
      ],
      fields: { 'rule-remarks': 'Edited', 'rule-domain': ' c.com ', 'rule-process': 'com.b@10', 'rule-outbound': 'proxy' },
    },
    {
      id: 'edit-enables-missing', editing: 0, existing: [
        { remarks: 'First', domain: 'a.com', outboundTag: 'proxy' },
      ],
      fields: { 'rule-remarks': 'Edited2', 'rule-network': 'tcp', 'rule-protocol': 'tls', 'rule-outbound': 'group:g1' },
    },
    {
      id: 'add-network-only-invalid', editing: null, existing: [],
      fields: { 'rule-remarks': 'Net', 'rule-network': 'tcp' },
    },
    {
      id: 'add-bound-node', editing: null, existing: [],
      outbound: { outboundTag: 'SG 2', subscriptionId: 's_sub', nodeId: 's1' },
      fields: { 'rule-remarks': 'BoundRule', 'rule-domain': ' bound.example ' },
    },
    {
      id: 'edit-bound-to-builtin', editing: 0, existing: [
        { remarks: 'Old', domain: 'a.com', outboundTag: 'SG 2', subscriptionId: 's_sub', nodeId: 's1', enabled: true },
      ],
      outbound: { outboundTag: 'direct' },
      fields: { 'rule-remarks': 'NowDirect', 'rule-domain': 'a.com' },
    },
  ];
  fx.saveRule = saveRuleCases.map((c) => {
    dom.reset();
    pageState({ adv: { routingRules: clone(c.existing) }, profiles: {}, lang: 'en' });
    ctx.__toasts = [];
    const fields = { ...saveRuleFieldsBase, ...c.fields };
    for (const [id, val] of Object.entries(fields)) {
      const el = dom.getElementById(id);
      if (typeof val === 'boolean') el.checked = val; else el.value = String(val);
    }
    const outbound = c.outbound || { outboundTag: fields['rule-outbound'] || 'proxy' };
    ctx.__b5out = JSON.stringify(outbound);
    vm.runInContext('_ruleOutbound = JSON.parse(__b5out);', ctx);
    vm.runInContext(`currentEditingRuleIndex = ${c.editing === null ? 'null' : c.editing};`, ctx);
    vm.runInContext('saveRoutingRule()', ctx);
    return {
      ...c, fields, outbound,
      expectedRules: JSON.parse(vm.runInContext('JSON.stringify(advSettings.routingRules)', ctx)),
      toasts: clone(ctx.__toasts),
    };
  });

  // ---- G. policy groups -----------------------------------------------------
  const pgProfilesBase = {
    Manual: { id: 's_man', url: null, nodes: [
      { id: 'g1', name: 'Auto', protocol: 'policygroup', address: '', port: '', rawUri: 'pgroup://g1', pg: { type: 'leastPing', source: '', filter: '' } },
      { id: 'hk', name: 'HK 1', protocol: 'vless', address: 'a.example.com', port: 443, rawUri: 'vless://u@a:443' },
    ] },
    Sub: { id: 's_sub', url: 'https://sub.example.com/x', nodes: [
      { id: 's1', name: 'SG 2', protocol: 'trojan', address: 's.example.com', port: 443, rawUri: 'trojan://p@s:443' },
      { id: 'g2', name: 'Other', protocol: 'policygroup', address: '', port: '', rawUri: 'pgroup://g2', pg: { type: 'random', source: '', filter: '' } },
    ] },
  };
  const pgCases = [
    { id: 'edit', profiles: pgProfilesBase, editing: 'g1', fields: { 'pg-name': ' Renamed ', 'pg-type': 'roundRobin', 'pg-category': 'Sub', 'pg-filter': '^HK', 'pg-container': 'Ignored' } },
    { id: 'empty-name', profiles: pgProfilesBase, editing: 'g1', fields: { 'pg-name': '  ', 'pg-type': 'leastPing', 'pg-category': '', 'pg-filter': '' } },
    { id: 'bad-regex', profiles: pgProfilesBase, editing: 'g1', fields: { 'pg-name': 'X', 'pg-type': 'leastPing', 'pg-category': '', 'pg-filter': '[' } },
    { id: 'dup-name', profiles: pgProfilesBase, editing: 'g1', fields: { 'pg-name': 'Other', 'pg-type': 'leastPing', 'pg-category': '', 'pg-filter': '' } },
    { id: 'bad-type', profiles: pgProfilesBase, editing: 'g1', fields: { 'pg-name': 'X', 'pg-type': 'bogus', 'pg-category': '', 'pg-filter': '' } },
    { id: 'failover', profiles: pgProfilesBase, editing: 'g1', fields: { 'pg-name': 'Auto', 'pg-type': 'failover', 'pg-category': '', 'pg-filter': '' } },
  ];
  fx.savePolicyGroup = pgCases.map((c) => {
    dom.reset();
    pageState({ profiles: clone(c.profiles), adv: {}, active: 'Manual:g1', expanded: { Manual: true }, lang: 'en' });
    ctx.__toasts = [];
    for (const [id, val] of Object.entries(c.fields)) dom.getElementById(id).value = String(val);
    vm.runInContext(`currentEditingGroupId = ${c.editing === null ? 'null' : JSON.stringify(c.editing)};`, ctx);
    vm.runInContext('savePolicyGroup()', ctx);
    return {
      ...c,
      expectedProfiles: JSON.parse(vm.runInContext('JSON.stringify(profiles)', ctx)),
      toasts: clone(ctx.__toasts),
    };
  });

  // ---- H. move node ---------------------------------------------------------
  const moveProfilesBase = {
    A: { id: 's_a', url: null, nodes: [
      { id: 'n1', name: 'N', protocol: 'vless', address: 'a.example.com', port: 443, rawUri: 'vless://u@a:443' },
      { id: 'g1', name: 'G', protocol: 'policygroup', address: '', port: '', rawUri: 'pgroup://g1', pg: { type: 'random', source: '', filter: '' } },
    ] },
    B: { id: 's_b', url: null, nodes: [
      { id: 'n1', name: 'Other', protocol: 'trojan', address: 'b.example.com', port: 443, rawUri: 'trojan://p@b:443' },
    ] },
  };
  const moveCases = [
    { id: 'move-collision-active', profiles: moveProfilesBase, active: 'A:n1', expanded: {}, category: 'A', nodeId: 'n1', newCat: '', target: 'B' },
    { id: 'move-new-cat', profiles: moveProfilesBase, active: 'A:g1', expanded: {}, category: 'A', nodeId: 'g1', newCat: ' C ', target: 'B' },
    { id: 'same-cat', profiles: moveProfilesBase, active: 'A:n1', expanded: {}, category: 'A', nodeId: 'n1', newCat: '', target: 'A' },
    { id: 'empty-dest', profiles: moveProfilesBase, active: 'A:n1', expanded: {}, category: 'A', nodeId: 'n1', newCat: '', target: '' },
    { id: 'bad-name', profiles: moveProfilesBase, active: 'A:n1', expanded: {}, category: 'A', nodeId: 'n1', newCat: 'bad:name', target: 'B' },
    { id: 'missing-node', profiles: moveProfilesBase, active: 'A:n1', expanded: {}, category: 'A', nodeId: 'nope', newCat: '', target: 'B' },
  ];
  fx.moveNode = moveCases.map((c) => {
    dom.reset();
    pageState({ profiles: clone(c.profiles), adv: {}, active: c.active, expanded: clone(c.expanded), lang: 'en' });
    ctx.__toasts = [];
    ctx.openMoveNodeModal = ctx.__realOpenMoveNodeModal;
    vm.runInContext('_movingNode = null;', ctx);
    ctx.__mv = JSON.stringify([c.category, c.nodeId]);
    vm.runInContext('openMoveNodeModal({ stopPropagation() {} }, ...JSON.parse(__mv));', ctx);
    dom.getElementById('move-node-newcat').value = c.newCat;
    dom.getElementById('move-node-target').value = c.target;
    vm.runInContext('confirmMoveNode()', ctx);
    return {
      ...c,
      expectedProfiles: JSON.parse(vm.runInContext('JSON.stringify(profiles)', ctx)),
      expectedActive: JSON.parse(vm.runInContext('JSON.stringify(activeConfig)', ctx)),
      expectedExpanded: JSON.parse(vm.runInContext('JSON.stringify(categoryExpandedState)', ctx)),
      toasts: clone(ctx.__toasts),
    };
  });

  // ---- I. latency stats + chart --------------------------------------------
  const latCases = [
    [], [null], [10, null, 30], [null, null], [500, 700, 900], [100, 250, 400], [4000, 5000],
    [30, 40, 50, 60, 70, 80, 90, 100, 110, 120],
  ];
  fx.latency = latCases.map((samples) => {
    dom.reset();
    pageState({ lang: 'en' });
    ctx.__lat = JSON.stringify(samples.map((ms) => ({ ms })));
    vm.runInContext('_latencySamples = JSON.parse(__lat);', ctx);
    dom.getElementById('latency-chart-wrap').clientWidth = 320;
    vm.runInContext('updateLatencyStats(); renderLatencyChart();', ctx);
    const el = (id) => dom.getElementById(id);
    const cur = el('latency-current-value');
    return {
      samples,
      expected: {
        current: cur.textContent,
        timeout_class: cur.classList.contains('latency-current-value--timeout'),
        avg: el('latency-stat-avg').textContent,
        min: el('latency-stat-min').textContent,
        max: el('latency-stat-max').textContent,
        loss: el('latency-stat-loss').textContent,
        svg: el('latency-chart-svg').innerHTML,
        empty_display: el('latency-empty-state').style.display || '',
        viewbox: el('latency-chart-svg').attrs.viewBox || '',
      },
    };
  });

  // ---- J. probe builders ----------------------------------------------------
  const scriptCases = [
    { tmp: '/tmp/x.json', b64: 'QUJD', inner: 'echo hi', settle: 0 },
    { tmp: '/tmp/y.json', b64: 'REVG', inner: 'echo bye', settle: 1 },
    { tmp: '/tmp/a b.json', b64: "QQ'==", inner: 'printf %s "$RES"', settle: 2 },
  ];
  fx.probeScripts = scriptCases.map((c) => ({
    ...c,
    expected: vmJson('(t,b,i,s)=>_buildProbeScript(t,b,i,s)', c.tmp, c.b64, c.inner, c.settle),
  }));
  const inboundBases = [
    { name: 'socks', base: JSON.stringify({ log: { loglevel: 'warning' }, inbounds: [{ tag: 'tun-in' }], dns: { servers: ['1.1.1.1'], hosts: { 'a.com': ['1.2.3.4'] } }, outbounds: [{ tag: 'proxy', protocol: 'vless', settings: { vnext: [{ address: 'a.com', port: 443 }] }, sockopt: { mark: 255 } }], burstObservatory: { x: 1 } }), slot: 3, mode: 'socks', url: 'https://www.gstatic.com/generate_204' },
    { name: 'obs', base: JSON.stringify({ log: { loglevel: 'warning' }, inbounds: [{ tag: 'tun-in' }], dns: { servers: ['1.1.1.1'] }, outbounds: [{ tag: 'proxy', protocol: 'vless', settings: { vnext: [{ address: 'a.com', port: 443 }] } }], burstObservatory: { x: 1 } }), slot: 0, mode: 'obs', url: 'https://www.google.com/generate_204' },
    { name: 'no-dns', base: JSON.stringify({ inbounds: [], outbounds: [] }), slot: 15, mode: 'socks', url: 'https://www.gstatic.com/generate_204' },
    { name: 'error', base: JSON.stringify({ error: 'boom' }), slot: 0, mode: 'socks', url: 'https://www.gstatic.com/generate_204' },
    { name: 'bad-json', base: 'not json', slot: 0, mode: 'socks', url: 'https://www.gstatic.com/generate_204' },
  ];
  fx.xrayTestInbound = inboundBases.map((c) => {
    ctx.__ib = JSON.stringify([c.base, c.slot, c.mode, c.url]);
    const res = vm.runInContext(`(() => {
      const a = JSON.parse(__ib);
      try { return JSON.stringify({ ok: true, value: _buildXrayTestInbound(a[0], a[1], a[2], a[3]) }); }
      catch (e) { return JSON.stringify({ ok: false, error: String(e && e.message || e) }); }
    })()`, ctx);
    return { ...c, expected: JSON.parse(res) };
  });

  // ---- K. shizuku share card ------------------------------------------------
  const shizukuInfos = [
    { supported: false },
    { supported: true, state: 'STARTING' },
    { supported: true, state: 'ACTIVE', clientCount: 2, bytesUp: 2048, bytesDown: 1048576 },
    { supported: true, state: 'ACTIVE', clientCount: 0 },
    { supported: true, shizuku: 'not_installed' },
    { supported: true, shizuku: 'not_installed', adbPaired: true },
    { supported: true, shizuku: 'not_running' },
    { supported: true, shizuku: 'permission' },
    { supported: true, state: 'ERROR', code: 'sdk', detail: 'x' },
    { supported: true, state: 'ERROR', code: 'weird-code!', detail: '' },
    { supported: true, state: 'STOPPED', engineRunning: false },
    { supported: true, state: 'STOPPED', engineRunning: true },
    { supported: true, state: 'STOPPED', engineRunning: true, root: true },
    { supported: true, shizuku: 'not_installed', adbPaired: true, adbTcp: true, engineRunning: true },
  ];
  fx.shizuku = shizukuInfos.map((info) => {
    dom.reset();
    pageState({ adv: clone(ctx.__defaultAdv), lang: 'en' });
    ctx.__toasts = [];
    ctx.ksu.hotspotInfo = () => JSON.stringify(info);
    ctx.ksu.hotspotOpenAdbPairing = () => {};
    vm.runInContext('refreshShizukuShare()', ctx);
    const el = (id) => dom.getElementById(id);
    const adbRow = el('adb-pair-row');
    return {
      info, lang: 'en',
      expected: {
        msg: el('shizuku-status-text').textContent,
        label: el('shizuku-action-btn').textContent,
        disabled: !!el('shizuku-action-btn').disabled,
        adb_display: adbRow.style.display || '',
        adb_status: el('adb-status-text').textContent,
        adb_btn: el('adb-pair-btn').textContent,
      },
    };
  });
  // one translated case (vi)
  {
    const info = { supported: true, state: 'ACTIVE', clientCount: 3, bytesUp: 1024, bytesDown: 2048 };
    dom.reset();
    pageState({ adv: clone(ctx.__defaultAdv), lang: 'vi' });
    ctx.ksu.hotspotInfo = () => JSON.stringify(info);
    ctx.ksu.hotspotOpenAdbPairing = () => {};
    vm.runInContext('refreshShizukuShare()', ctx);
    const el = (id) => dom.getElementById(id);
    fx.shizuku.push({
      info, lang: 'vi',
      expected: {
        msg: el('shizuku-status-text').textContent,
        label: el('shizuku-action-btn').textContent,
        disabled: !!el('shizuku-action-btn').disabled,
        adb_display: el('adb-pair-row').style.display || '',
        adb_status: el('adb-status-text').textContent,
        adb_btn: el('adb-pair-btn').textContent,
      },
    });
  }

  // ---- L. proxy info panel --------------------------------------------------
  const pinfoCases = [
    {
      id: 'full',
      d: { ip: '1.2.3.4', isp: 'ISP', organization: 'Org', asn: '64512', country: 'Vietnam', country_code: 'VN', region: 'Hanoi', region_code: 'HN', city: 'Hanoi', timezone: 'Asia/Bangkok', postal_code: '100000', continent_code: 'AS', latitude: 21, longitude: 105.8 },
      ms: 123,
    },
    { id: 'partial-no-ms', d: { ip: '5.6.7.8', asn: 99 }, ms: null },
    { id: 'only-country-code', d: { ip: '5.6.7.8', country_code: 'SG', region_code: '01' }, ms: 50 },
    { id: 'failed', d: null, ms: null },
  ];
  fx.pinfo = [];
  for (const c of pinfoCases) {
    dom.reset();
    pageState({
      adv: {}, lang: 'en',
      profiles: { Manual: { url: null, nodes: [{ id: 'n1', name: 'HK 1', protocol: 'vless', address: 'a.example.com', port: 443, rawUri: 'vless://u@a:443' }] } },
      active: 'Manual:n1',
    });
    ctx.extState = () => ({ active: false });
    ctx._fetchGeoRace = () => Promise.resolve({ d: c.d, ms: c.ms });
    ctx.__toasts = [];
    await vm.runInContext('refreshProxyInfo()', ctx);
    const el = (id) => dom.getElementById(id);
    const fields = {};
    for (const f of ['ip', 'isp', 'org', 'asn', 'node', 'latency', 'country', 'region', 'city', 'timezone', 'postal', 'continent', 'lat', 'lon']) {
      fields[f] = el('pinfo-' + f).textContent;
    }
    const st = el('pinfo-state');
    fx.pinfo.push({
      id: c.id, d: c.d, ms: c.ms,
      expected: {
        fields,
        state_text: st.textContent,
        state_class: st.className,
        state_hidden: !!st.hidden,
      },
    });
  }
  // note: node label comes from the page state above ("HK 1")

  // ---- M. provider creation -------------------------------------------------
  fx.providerCreate = [
    { id: 'wanted', profiles: {}, url: 'https://shop.example.com/x', wanted: ' Shop ' },
    { id: 'dedupe', profiles: { Shop: { url: null, nodes: [] }, 'Shop (2)': { url: null, nodes: [] } }, url: 'https://shop.example.com/x', wanted: 'Shop' },
    { id: 'host-fallback', profiles: {}, url: 'https://shop.example.com:8443/x', wanted: '   ' },
    { id: 'bad-name', profiles: {}, url: 'https://shop.example.com/x', wanted: 'a:b' },
  ].map((c) => {
    dom.reset();
    pageState({ profiles: clone(c.profiles), adv: {}, expanded: {}, lang: 'en' });
    ctx.__toasts = [];
    ctx.refreshProviderInfo = () => {};
    ctx.__pc = JSON.stringify([c.url, c.wanted]);
    const created = vm.runInContext('_createProvider(...JSON.parse(__pc))', ctx);
    return {
      ...c,
      profiles: clone(c.profiles),
      expected: {
        created,
        profiles: JSON.parse(vm.runInContext('JSON.stringify(profiles)', ctx)),
        expanded: JSON.parse(vm.runInContext('JSON.stringify(categoryExpandedState)', ctx)),
        toasts: clone(ctx.__toasts),
      },
    };
  });

  // ---- N. DNS injection -----------------------------------------------------
  const injectCases = [
    { id: 'gw-simple', cfg: JSON.stringify({ dns: { hosts: { 'a.com': ['1.2.3.4'] } }, outbounds: [] }), addrs: [{ iface: 'wlan0', addr: '192.168.1.5', v6: false }] },
    { id: 'gw-existing', cfg: JSON.stringify({ dns: { hosts: { 'gateway.local': ['10.0.0.1'] } } }), addrs: [{ iface: 'wlan0', addr: '192.168.1.5', v6: false }] },
    { id: 'gw-empty-addrs', cfg: JSON.stringify({ dns: {} }), addrs: [] },
    { id: 'gw-no-dns', cfg: JSON.stringify({ outbounds: [] }), addrs: [{ iface: 'wlan0', addr: '192.168.1.5', v6: false }] },
    { id: 'gw-bad-json', cfg: 'not json', addrs: [{ iface: 'wlan0', addr: '192.168.1.5', v6: false }] },
  ];
  fx.injectGateway = [];
  for (const c of injectCases) {
    ctx.__cfg = c.cfg;
    ctx.__addrs = JSON.stringify(c.addrs);
    vm.runInContext('getLocalAddresses = () => Promise.resolve(JSON.parse(__addrs));', ctx);
    const out = await vm.runInContext('injectGatewayLocalHosts(__cfg)', ctx);
    fx.injectGateway.push({ ...c, expected: out });
  }
  const localDnsCases = [
    { id: 'servers', cfg: JSON.stringify({ dns: {} }), servers: ['1.1.1.1', '8.8.8.8'] },
    { id: 'no-servers', cfg: JSON.stringify({ dns: {} }), servers: [] },
    { id: 'existing-localdns', cfg: JSON.stringify({ dns: { hosts: { localdns: ['9.9.9.9'] } } }), servers: ['1.1.1.1'] },
    { id: 'existing-both', cfg: JSON.stringify({ dns: { hosts: { localdns: ['9.9.9.9'], 'dns-gateway.local': ['8.8.8.8'] } } }), servers: ['1.1.1.1'] },
    { id: 'no-dns', cfg: JSON.stringify({ outbounds: [] }), servers: ['1.1.1.1'] },
  ];
  fx.injectLocalDns = [];
  for (const c of localDnsCases) {
    ctx.__cfg = c.cfg;
    ctx.__servers = JSON.stringify(c.servers);
    vm.runInContext('_getSystemDnsServers = () => JSON.parse(__servers);', ctx);
    const out = await vm.runInContext('injectLocalDnsHost(__cfg)', ctx);
    fx.injectLocalDns.push({ ...c, expected: out });
  }

  writeFixture('batch5.json', fx);
}

buildI18nFixtures();

buildI18nFixtures();
buildUpdatecheckFixtures();
buildExportlogsFixtures();
buildSettingsioFixtures();
buildThemeFixtures();
buildAppsettingsFixtures();
buildExcludeappsFixtures();
await buildGeoassetsFixtures();
await buildExternalFixtures();
buildRemoteShimFixtures();
await buildRemoteOverrideFixtures();
buildRemotewebuiFixtures();
buildRemoteLoginFixtures();
buildMainLogicFixtures();
await buildStateFlowFixtures();
await buildBatch5Fixtures();
console.log('webui-oracle: done');
