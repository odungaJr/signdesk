// Minimal stand-in for the browser and the Claude desktop API, enough to load src/app.js in node:vm and
// drive its controls. Unknown properties resolve to an inert stub so layout and canvas code runs as no-ops.
const vm = require('vm');
const fs = require('fs');
const path = require('path');

function stub() {
  const f = function () {};
  return new Proxy(f, {
    get(t, k) { if (k === 'then') return undefined; if (k === Symbol.toPrimitive) return () => 0; if (typeof k === 'symbol') return undefined; return stub(); },
    apply() { return stub(); }, construct() { return stub(); }, set() { return true; },
  });
}
function makeElement(id) {
  const e = {
    id, value: '', checked: false, hidden: false, disabled: false, textContent: '', innerHTML: '', className: '', style: {}, dataset: {}, files: [],
    width: 300, height: 150, listeners: {}, focused: false,
    addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }, removeEventListener() {},
    focus() { this.focused = true; }, blur() {}, scrollIntoView() {}, click() {}, remove() {}, appendChild() {}, select() {},
    setAttribute(k, v) { this[k] = v; }, getAttribute() { return null }, getBoundingClientRect() { return { left: 0, top: 0, width: 300, height: 150 }; },
    getContext() { return stub(); }, toDataURL() { return 'data:image/png;base64,'; }, setPointerCapture() {},
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    querySelectorAll() { return []; }, querySelector() { return null; }, closest() { return null; },
  };
  return new Proxy(e, { get(t, k) { if (k in t) return t[k]; if (typeof k === 'symbol') return undefined; return stub(); } });
}
// Fires a control the way a user would: the on<type> handler, then any listeners.
async function fire(el, type, event = {}) {
  const ev = { target: el, preventDefault() {}, stopPropagation() {}, ...event };
  const out = [];
  if (typeof el['on' + type] === 'function') out.push(el['on' + type](ev));
  for (const f of el.listeners[type] || []) out.push(f(ev));
  await Promise.all(out); await settle();
}
const settle = () => new Promise((r) => setTimeout(r, 20));

/* opts: { storage: {key: jsonValue}, desktop: object|null, root: SignDesk folder (defaults to this one) } → { window, el, storage, spawned } */
async function loadApp(opts = {}) {
  const root = opts.root || path.join(__dirname, '..', '..');
  const els = {}; const el = (id) => (els[id] = els[id] || makeElement(id));
  const data = new Map(Object.entries(opts.storage || {}).map(([k, v]) => ['signdesk.' + k, JSON.stringify(v)]));
  const localStorage = { getItem: (k) => (data.has(k) ? data.get(k) : null), setItem: (k, v) => data.set(k, String(v)), removeItem: (k) => data.delete(k) };
  const document = {
    getElementById: el, createElement: (t) => makeElement('new-' + t), body: makeElement('body'), fonts: { load: async () => [] },
    addEventListener() {}, querySelectorAll: () => [], querySelector: () => null, execCommand() {},
  };
  const w = {
    document, localStorage, console, setTimeout, clearTimeout, setInterval, clearInterval, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, DataView,
    crypto: globalThis.crypto, atob, btoa, URL, Blob, Promise, Date, Math, JSON, Error, Map, Set, Symbol, Object, Array, String, Number, RegExp,
    navigator: { clipboard: { writeText: async () => {} } }, location: { protocol: 'file:' }, isSecureContext: true, devicePixelRatio: 1,
    addEventListener() {}, matchMedia: () => ({ matches: false, addEventListener() {} }), requestAnimationFrame: (f) => setTimeout(f, 0),
    Image: function () { return makeElement('img'); }, fetch: async () => { throw new Error('no network in tests'); }, pdfjsLib: stub(),
    claude: opts.desktop ? { use: async (n) => (n === 'desktop' ? opts.desktop : null) } : undefined,
  };
  w.window = w; w.self = w; w.globalThis = w;
  w.PDFLib = require('pdf-lib');
  const ctx = vm.createContext(w);
  vm.runInContext(fs.readFileSync(path.join(root, 'src/core.js'), 'utf8'), ctx, { filename: 'core.js' });
  vm.runInContext(fs.readFileSync(path.join(root, 'src/app.js'), 'utf8'), ctx, { filename: 'app.js' });
  await settle();
  const storage = { get: (k) => (data.has('signdesk.' + k) ? JSON.parse(data.get('signdesk.' + k)) : null) };
  return { window: w, el, storage, fire };
}
// A desktop API double that records every program the app runs.
function fakeDesktop() {
  const spawned = []; const files = new Map();
  const proc = (code, out) => {
    const h = {}; const on = (k) => (ev, f) => { (h[k + ev] = h[k + ev] || []).push(f); };
    const p = { stdout: { on: on('out') }, stderr: { on: on('err') }, on: on('') };
    setTimeout(() => { (h.outdata || []).forEach((f) => f(out)); (h.close || []).forEach((f) => f(code)); }, 1);
    return p;
  };
  const d = {
    spawned, files,
    childProcess: {
      spawn(cmd, args) { spawned.push({ cmd, args }); if (cmd === '/usr/bin/curl') { const o = args[args.indexOf('-o') + 1]; files.set(o, new Uint8Array([1, 2, 3])); } return proc(0, ''); },
      exec() { spawned.push({ shell: true, args: [...arguments] }); throw new Error('exec must not be used'); },
    },
    permissions: { state: async () => 'granted', request: async () => ({ 'full-access': 'granted' }) },
    fs: { mkdir: async () => {}, exists: async () => false, writeFile: async (p, b) => files.set(p, b), readFile: async (p) => files.get(p), rm: async () => {} },
    os: { tmpdir: async () => '/tmp' },
    app: { dock: { setIcon: async () => {} } }, window: { setOptions: async () => {} }, Menu: { setApplicationMenu: async () => {} },
    shell: { showItemInFolder: async () => {} }, install: { state: async () => 'unavailable' },
  };
  return d;
}
module.exports = { loadApp, fakeDesktop, fire, settle };
