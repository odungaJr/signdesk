// Assembles the single offline HTML file from the template, the engine and the vendored libraries.
const fs = require('fs');
const path = require('path');
const nm = path.join(path.dirname(require.resolve('pdf-lib/package.json')), '..') + '/';
const b64 = (p) => fs.readFileSync(p).toString('base64');
const parts = {
  PDFLIB: fs.readFileSync(nm + 'pdf-lib/dist/pdf-lib.min.js', 'utf8'),
  CORE: fs.readFileSync(__dirname + '/core.js', 'utf8'),
  PDFJS: b64(nm + 'pdfjs-dist/build/pdf.min.mjs'),
  WORKER: b64(nm + 'pdfjs-dist/build/pdf.worker.min.mjs'),
  APP: fs.readFileSync(__dirname + '/app.js', 'utf8'),
};
for (const [k, v] of Object.entries(parts)) if (/<\/script/i.test(v)) throw new Error(k + ' contains </script');
const tpl = fs.readFileSync(__dirname + '/app.html', 'utf8');
// 1) single offline file
const offline = tpl.replace('%%MANIFEST%%', '').replace('%%SCRIPTS%%', () =>
  `<script>${parts.PDFLIB}</script>\n<script>${parts.CORE}</script>\n<script type="text/plain" id="b64-pdfjs">${parts.PDFJS}</script>\n<script type="text/plain" id="b64-worker">${parts.WORKER}</script>\n<script>${parts.APP}</script>`);
fs.mkdirSync(__dirname + '/../dist', { recursive: true });
fs.writeFileSync(__dirname + '/../dist/SignDesk.html', offline);
// 2) multi-file artifact for the installable Mac app
const out = __dirname + '/../dist/app'; fs.mkdirSync(out, { recursive: true });
fs.writeFileSync(out + '/index.html', tpl.replace('%%MANIFEST%%', '<script type="application/json" id="claude-artifacts-manifest">{"permissions": ["full-access"]}</script>')
  .replace('%%SCRIPTS%%', '<script src="pdf-lib.min.js"></script>\n<script src="core.js"></script>\n<script src="app.js"></script>'));
fs.copyFileSync(nm + 'pdf-lib/dist/pdf-lib.min.js', out + '/pdf-lib.min.js');
fs.copyFileSync(nm + 'pdfjs-dist/build/pdf.min.mjs', out + '/pdf.min.mjs');
fs.copyFileSync(nm + 'pdfjs-dist/build/pdf.worker.min.mjs', out + '/pdf.worker.min.mjs');
fs.writeFileSync(out + '/core.js', parts.CORE); fs.writeFileSync(out + '/app.js', parts.APP);
console.log('built offline', (offline.length / 1e6).toFixed(2), 'MB and app/');
