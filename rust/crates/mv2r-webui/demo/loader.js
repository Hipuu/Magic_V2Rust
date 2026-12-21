// Loader experiment for the Rust WebUI WASM package (`cargo xtask webui`).
//
// This is a module script: load it with <script type="module" src="...">.
// It instantiates pkg/mv2r-webui_bg.wasm, copies every exported function /
// class onto `window` under its original JS global name (so inline handlers
// and classic scripts keep working), then lets the Rust bootstrap attach its
// DOM listeners (`webuiInit`).
//
// This is transitional bootstrap glue only; it is not part of the shipped
// page yet (index.html still loads the reference JS files).
import init, * as wasm from '../pkg/mv2r-webui.js';

await init();

for (const [name, value] of Object.entries(wasm)) {
  if (name === 'default' || name === 'initSync') continue;
  window[name] = value;
}

wasm.webuiInit();
window.dispatchEvent(new Event('mv-webui-ready'));
