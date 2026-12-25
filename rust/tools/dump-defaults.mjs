// Regenerates rust/crates/mv2r-core/src/defaults.json from the reference
// vars.js (the defaults and settings-key tables of the WebUI). Run:
//   node rust/tools/dump-defaults.mjs
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const ref = path.resolve(here, '..', 'references', 'webroot');
const out = path.resolve(here, '..', 'crates', 'mv2r-core', 'src', 'defaults.json');

const ctx = {
  console, JSON, Math, Date, RegExp, Object, Array, String, Number, Boolean, Error, TypeError,
  parseInt, parseFloat, isNaN, isFinite, encodeURIComponent, decodeURIComponent,
  atob: (s) => s, btoa: (s) => s, TextEncoder, TextDecoder, URL, URLSearchParams,
};
ctx.window = ctx; ctx.globalThis = ctx; ctx.self = ctx;
ctx.localStorage = { getItem() { return null; }, setItem() {}, removeItem() {} };
ctx.document = { addEventListener() {}, getElementById() { return null; }, querySelector() { return null; }, querySelectorAll() { return []; }, createElement() { return {}; }, body: {} };
ctx.navigator = { userAgent: 'node' };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(ref, 'helper.js'), 'utf8'), ctx, { filename: 'helper.js' });
vm.runInContext(fs.readFileSync(path.join(ref, 'vars.js'), 'utf8'), ctx, { filename: 'vars.js' });
const grab = (expr) => JSON.parse(vm.runInContext(`JSON.stringify(${expr})`, ctx));

const data = {
  advSettings: grab('advSettings'),
  dnsSettingKeys: grab('DNS_SETTING_KEYS'),
  trafficSettingKeys: grab('TRAFFIC_SETTING_KEYS'),
  dnsSettingsDefaults: grab('DNS_SETTINGS_DEFAULTS'),
  trafficSettingsDefaults: grab('TRAFFIC_SETTINGS_DEFAULTS'),
  lanBypassCidrs: grab('LAN_BYPASS_CIDRS'),
  baseRoutingRules: grab('BASE_ROUTING_RULES'),
  donatePaypalUrl: grab('DONATE_PAYPAL_URL'),
  donateBank: grab('DONATE_BANK'),
  donationListUrl: grab('DONATION_LIST_URL'),
  aboutLinks: grab('ABOUT_LINKS'),
};
fs.writeFileSync(out, JSON.stringify(data, null, 1) + '\n', 'utf8');
console.log('wrote', path.relative(process.cwd(), out), 'advSettings keys:', Object.keys(data.advSettings).length);
