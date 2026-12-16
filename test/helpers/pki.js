// Test-only PKI: makes certificates, CMS signatures and RFC 3161 tokens with any dates and extensions,
// so the verifier can be fed expired, backdated, forged and badly constrained material. Uses node:crypto (EC P-256).
const crypto = require('crypto');
globalThis.PDFLib = globalThis.PDFLib || require('pdf-lib');
const C = require('../../src/core.js');
const D = C._DER;
const OID = {
  ecdsaSha256: '1.2.840.10045.4.3.2', sha256: '2.16.840.1.101.3.4.2.1', data: '1.2.840.113549.1.7.1', signedData: '1.2.840.113549.1.7.2',
  contentType: '1.2.840.113549.1.9.3', messageDigest: '1.2.840.113549.1.9.4', signingTime: '1.2.840.113549.1.9.5',
  tstInfo: '1.2.840.113549.1.9.16.1.4', tsToken: '1.2.840.113549.1.9.16.2.14', timeStamping: '1.3.6.1.5.5.7.3.8', emailProtection: '1.3.6.1.5.5.7.3.4',
};
const sha256 = (b) => new Uint8Array(crypto.createHash('sha256').update(b).digest());
const name = (cn) => D.seq(D.set(D.seq(D.oid('2.5.4.3'), D.utf8(cn))));
const genTime = (d) => D.tlv(0x18, Buffer.from(d.toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z', 'latin1'));
const DAY = 86400000;

// keyUsage: array of bit numbers (0 digitalSignature, 1 nonRepudiation, 5 keyCertSign, 6 cRLSign)
function kuBits(bits) {
  const bytes = [0, 0]; for (const b of bits) bytes[b >> 3] |= 0x80 >> (b & 7);
  const used = bytes[1] ? 2 : 1; const last = Math.max(...bits); const unused = 7 - (last & 7);
  return D.bits(bytes.slice(0, used), unused);
}
let serialN = 1000;
/* o: { cn, issuer: {cert, key} | null (self-signed), notBefore, notAfter, ca, pathLen, keyUsage, eku, ekuCritical, noBasicConstraints } */
async function makeCert(o) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const subj = name(o.cn); const iss = o.issuer ? o.issuer.cert.subjectRaw : subj;
  const ext = (oid, critical, v) => (critical ? D.seq(D.oid(oid), D.bool(true), D.octet(v)) : D.seq(D.oid(oid), D.octet(v)));
  const exts = [];
  if (!o.noBasicConstraints) exts.push(ext('2.5.29.19', true, o.ca ? D.seq(D.bool(true), ...(o.pathLen != null ? [D.int(o.pathLen)] : [])) : D.seq()));
  const ku = o.keyUsage || (o.ca ? [5, 6] : [0, 1]); if (ku.length) exts.push(ext('2.5.29.15', true, kuBits(ku)));
  if (o.eku) exts.push(ext('2.5.29.37', o.ekuCritical !== false, D.seq(...o.eku.map((x) => D.oid(x)))));
  const tbs = D.seq(D.ctx(0, D.int(2)), D.int(serialN++), D.alg(OID.ecdsaSha256, false), iss,
    D.seq(D.time(o.notBefore || new Date(Date.now() - DAY)), D.time(o.notAfter || new Date(Date.now() + 365 * DAY))), subj, spki, ...(exts.length ? [D.ctx(3, D.seq(...exts))] : []));
  const signer = o.issuer ? o.issuer.key : privateKey;
  const der = D.seq(tbs, D.alg(OID.ecdsaSha256, false), D.bits(crypto.sign('sha256', tbs, signer)));
  return { cert: await C.parseCert(der), key: privateKey };
}

// SignerInfo with signed attributes; returns the signature value too, so a timestamp can be made over it.
function signerInfo(id, attrs, unsignedFor) {
  const signedAttrs = D.setOf(attrs); const sig = crypto.sign('sha256', signedAttrs, id.key);
  const unsigned = unsignedFor ? [D.ctx(1, ...unsignedFor(sig))] : [];
  return D.seq(D.int(1), D.seq(id.cert.issuerRaw, id.cert.serialRaw), D.alg(OID.sha256), Uint8Array.from([0xa0, ...signedAttrs.subarray(1)]),
    D.alg(OID.ecdsaSha256, false), D.octet(sig), ...unsigned);
}
const signedData = (certs, eContent, eType, si) => D.seq(D.oid(OID.signedData), D.ctx(0, D.seq(D.int(eContent ? 3 : 1), D.set(D.alg(OID.sha256)),
  eContent ? D.seq(D.oid(eType), D.ctx(0, D.octet(eContent))) : D.seq(D.oid(OID.data)), D.ctx(0, ...certs.map((c) => c.der)), D.set(si))));

// RFC 3161 token over sigValue, issued by `tsa` at `time`.
function makeTst(tsa, sigValue, time, chain = []) {
  const info = D.seq(D.int(1), D.oid('1.2.3.4.1'), D.seq(D.alg(OID.sha256), D.octet(sha256(sigValue))), D.int(serialN++), genTime(time));
  const si = signerInfo(tsa, [D.seq(D.oid(OID.contentType), D.set(D.oid(OID.tstInfo))), D.seq(D.oid(OID.messageDigest), D.set(D.octet(sha256(info))))]);
  return signedData([tsa.cert, ...chain], info, OID.tstInfo, si);
}
// Detached CMS over content. opts: { signingTime, chain, tsa: {id, time, chain} }
function makeCms(id, content, opts = {}) {
  const attrs = [D.seq(D.oid(OID.contentType), D.set(D.oid(OID.data))), D.seq(D.oid(OID.messageDigest), D.set(D.octet(sha256(content))))];
  if (opts.signingTime) attrs.push(D.seq(D.oid(OID.signingTime), D.set(D.time(opts.signingTime))));
  const ts = opts.tsa && ((sig) => [D.seq(D.oid(OID.tsToken), D.set(makeTst(opts.tsa.id, sig, opts.tsa.time, opts.tsa.chain)))]);
  return signedData([id.cert, ...(opts.chain || [])], null, null, signerInfo(id, attrs, ts));
}

async function samplePdf(pages = 2) {
  const { PDFDocument, StandardFonts } = PDFLib; const d = await PDFDocument.create(); const f = await d.embedFont(StandardFonts.Helvetica);
  for (let i = 0; i < pages; i++) d.addPage([595, 842]).drawText('Test contract page ' + (i + 1), { x: 60, y: 760, size: 18, font: f });
  return d.save({ useObjectStreams: false });
}
// Signs a PDF with a CMS made here. o: { id, chain, when (/M), signingTime, tsa, reason }
async function signWith(pdf, o) {
  const identity = { cert: o.id.cert, chain: o.chain || [], kind: 'EC' };
  return (await C.signPdf(pdf, { identity, page: 0, rect: null, reason: o.reason || 'Approved', when: o.when || new Date(), timestamp: !!o.tsa,
    _cms: async (content) => makeCms(o.id, content, { signingTime: o.signingTime, chain: o.chain, tsa: o.tsa }) })).pdf;
}
module.exports = { makeCert, makeCms, makeTst, samplePdf, signWith, OID, DAY, C };
