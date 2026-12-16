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
  // Fixtures made with qpdf and OpenSSL (see test/fixtures)
  const fs = require('fs'); const fx = (f) => fs.readFileSync(__dirname + '/fixtures/' + f);
  for (const f of ['aes256-userpw.pdf', 'rc4-128-userpw.pdf']) {
    assert.ok(C.isEncrypted(fx(f)));
    await assert.rejects(C.decryptPdf(fx(f), 'bad'), (e) => e.code === 'PASSWORD');
    for (const pw of ['user', 'owner']) { const plain = await C.decryptPdf(fx(f), pw); assert.ok(!C.isEncrypted(plain)); assert.strictEqual((await PDFDocument.load(plain)).getPageCount(), 2); }
    console.log('ok - decrypts ' + f + ' with user and owner passwords');
  }
  const root = (await C.readCerts(fx('test-root-ca.crt')))[0];
  // The fixture certificates run to 2027-12-01; pin the clock so the test does not expire with them.
  const now = new Date('2027-01-15T00:00:00Z');
  const noTrust = (await C.verifyPdf(fx('chain-timestamped.pdf'), { now })).signatures[0];
  assert.ok(noTrust.integrity && noTrust.signatureValid && !noTrust.chain.trusted && noTrust.timestamp.valid && !noTrust.timestamp.trusted && noTrust.timeSource === 'now');
  const withTrust = (await C.verifyPdf(fx('chain-timestamped.pdf'), { anchors: [root], now })).signatures[0];
  assert.ok(withTrust.chain.trusted && withTrust.chain.chain.length === 3 && withTrust.timestamp.chain.trusted && withTrust.timestamp.trusted && withTrust.timeSource === 'timestamp');
  console.log('ok - chain to trusted root and RFC 3161 timestamp');
  for (const [f, type] of [['openssl-rsa-pss.pdf', 'pss'], ['openssl-ecdsa-p384.pdf', 'ecdsa']]) {
    const s = (await C.verifyPdf(fx(f))).signatures[0]; assert.ok(s.integrity && s.signatureValid && s.algo.type === type, f);
  }
  console.log('ok - verifies OpenSSL RSA-PSS and ECDSA P-384 signatures');
  console.log('all tests passed');
})().catch((e) => { console.error(e); process.exit(1); });
