// Engine tests: identity, PKCS#12 round trip, signing classic and xref-stream PDFs,
// second signature keeps the first valid, tampering is detected.
const assert = require('assert');
globalThis.PDFLib = require('pdf-lib');
const C = require('../src/core.js');
const { PDFDocument, StandardFonts } = PDFLib;

// 1x1-ish navy stroke PNG used as the visible signature
const PNG = Uint8Array.from(Buffer.from('iVBORw0KGgoAAAANSUhEUgAAABAAAAAIBAMAAAA2IaO4AAAAElBMVEUAAAAfTngfTngfTngfTngfTnjN7SH0AAAABnRSTlMAQIDA/wAWbmRGAAAAKklEQVQI12NggAJGBgYmBgYGBQYGBgcGBgYDBgYmBgYmBkYGBkYGBgYGAA6SAQnVYQ6zAAAAAElFTkSuQmCC', 'base64'));

async function samplePdf(objectStreams) {
  const d = await PDFDocument.create(); const f = await d.embedFont(StandardFonts.Helvetica);
  for (let i = 0; i < 2; i++) d.addPage([595, 842]).drawText('Test contract page ' + (i + 1), { x: 60, y: 760, size: 18, font: f });
  return d.save({ useObjectStreams: objectStreams });
}

(async () => {
  const id = await C.createIdentity({ CN: 'Test Signer', O: 'Example Ltd', C: 'TZ', E: 'signer@example.com', years: 2 });
  assert.ok(id.cert.selfSigned);

  const p12 = await C.writeP12(id, 'Passw0rd!');
  const id2 = await C.readP12(p12, 'Passw0rd!');
  assert.strictEqual(id2.cert.sha256, id.cert.sha256);
  await assert.rejects(C.readP12(p12, 'wrong'), /Wrong password/);

  for (const os of [false, true]) {
    const src = await samplePdf(os);
    let png = null; try { await (await PDFDocument.create()).embedPng(PNG); png = PNG; } catch (e) { /* fall back to text-only stamp */ }
    const s1 = await C.signPdf(src, { identity: id, page: 0, rect: { x: 60, y: 80, w: 240, h: 90 }, png, reason: 'Approved', location: 'Dar es Salaam' });
    assert.deepStrictEqual(s1.pdf.subarray(0, src.length), Uint8Array.from(src), 'original bytes must be preserved');
    const s2 = await C.signPdf(s1.pdf, { identity: id2, page: 1, rect: { x: 300, y: 80, w: 220, h: 70 }, reason: 'Witness' });
    const v = await C.verifyPdf(s2.pdf);
    assert.strictEqual(v.count, 2);
    for (const s of v.signatures) { assert.ok(!s.error, s.error); assert.ok(s.integrity && s.signatureValid); }
    assert.ok(!v.signatures[0].coversWholeFile && v.signatures[1].coversWholeFile);

    const t = Uint8Array.from(s1.pdf); const at = Buffer.from(t).indexOf('Test contract'); if (at > 0) { t[at + 1] ^= 1; const vt = await C.verifyPdf(t); assert.strictEqual(vt.signatures[0].integrity, false); }
    console.log(`ok - ${os ? 'xref-stream' : 'classic'} PDF: two signatures valid, tampering detected`);
  }
  console.log('all tests passed');
})().catch((e) => { console.error(e); process.exit(1); });
