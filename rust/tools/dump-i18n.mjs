// Extracts the WebUI translation table from the reference `i18n.js` into
// `rust/crates/mv2r-webui/data/i18n.json` (embedded by mv2r-webui's i18n
// module with include_str!). Run from anywhere:
//
//   node rust/tools/dump-i18n.mjs
//
// i18n.js stays the oracle until the WebUI cut-over; this script only reads it.
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..', '..');
const source = path.join(root, 'app', 'src', 'main', 'assets', 'webroot', 'i18n.js');
const out = path.join(here, '..', 'crates', 'mv2r-webui', 'data', 'i18n.json');

const code = fs.readFileSync(source, 'utf8');
const ctx = {};
vm.createContext(ctx);
vm.runInContext(code + '\n;this.__i18n = i18n;', ctx, { filename: source });
const table = ctx.__i18n;
if (!table || typeof table !== 'object') throw new Error('i18n.js did not define i18n');

const langs = Object.keys(table);
const enKeys = Object.keys(table.en || {});
for (const lang of langs) {
    const keys = Object.keys(table[lang]);
    const missing = enKeys.filter((k) => !(k in table[lang]));
    const extra = keys.filter((k) => !(k in table.en));
    if (missing.length || extra.length) {
        throw new Error(`${lang}: missing ${missing.length}, extra ${extra.length} keys`);
    }
    for (const k of keys) {
        if (typeof table[lang][k] !== 'string') throw new Error(`${lang}.${k} is not a string`);
    }
}

fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, JSON.stringify(table, null, 2) + '\n', 'utf8');
console.log(`dump-i18n: ${langs.length} languages (${langs.join(', ')}), ${enKeys.length} keys each -> ${path.relative(root, out)}`);
