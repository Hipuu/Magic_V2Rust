// Magic V2Rust WebUI bootstrap.
//
// Loads the Rust/WASM bundle (`pkg/mv2r-webui.js` + `pkg/mv2r-webui_bg.wasm`),
// publishes every exported function/class on `window` under its original
// global name (inline handlers in index.html call them directly), and then
// runs the Rust bootstrap (`webuiInit`) which attaches the DOM listeners,
// installs the remote/native shims and starts the app on `index.html` or
// wires the login form on `login.html`.
import init, * as wasm from './pkg/mv2r-webui.js';

(async () => {
  await init();
  for (const [name, value] of Object.entries(wasm)) {
    if (name === 'default' || name === 'initSync') continue;
    window[name] = value;
  }
  wasm.webuiInit();
  window.dispatchEvent(new Event('mv-webui-ready'));
})().catch((err) => {
  console.error('Magic V2Rust WebUI failed to start:', err);
});
