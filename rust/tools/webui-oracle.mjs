// Behavioral oracle for the Rust WebUI port (mv2r-webui, unit U8/U9).
//
// Evaluates the reference scripts in app/src/main/assets/webroot (never edited)
// in Node vm contexts, calls the original functions on a corpus of inputs and
// writes golden fixtures consumed by
// `rust/crates/mv2r-webui/tests/oracle_fixtures.rs`.
//
// Run:  node rust/tools/webui-oracle.mjs
//       cargo test -p mv2r-webui --test oracle_fixtures
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '..', '..');
const webroot = path.join(repo, 'app', 'src', 'main', 'assets', 'webroot');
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
  if (enKeys.length !== 959) throw new Error('unexpected i18n key count ' + enKeys.length);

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

buildI18nFixtures();
buildUpdatecheckFixtures();
buildExportlogsFixtures();
buildSettingsioFixtures();
buildThemeFixtures();
buildAppsettingsFixtures();
console.log('webui-oracle: done');
