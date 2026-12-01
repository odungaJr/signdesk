/* SignCore — local-only PDF signing engine.
   DER/ASN.1, X.509 self-signed certs, PKCS#12 read/write, CMS (adbe.pkcs7.detached),
   incremental-update PDF signing on top of pdf-lib, and signature verification.
   Runs in browsers and Node 20+ (needs globalThis.crypto.subtle and PDFLib). */
(function (root) {
  'use strict';
  const subtle = () => globalThis.crypto.subtle;
  const rand = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
  const te = new TextEncoder();

  // ---------- byte helpers ----------
  const u8 = (x) => (x instanceof Uint8Array ? x : x instanceof ArrayBuffer ? new Uint8Array(x) : Uint8Array.from(x));
  function concat(list) {
    const parts = list.flat(Infinity).map((x) => (typeof x === 'number' ? Uint8Array.of(x) : u8(x)));
    const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
    let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  }
  const hex = (b) => Array.from(u8(b), (x) => x.toString(16).padStart(2, '0')).join('');
  const unhex = (s) => { s = s.replace(/[^0-9a-f]/gi, ''); if (s.length % 2) s += '0'; const o = new Uint8Array(s.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(s.substr(i * 2, 2), 16); return o; };
  const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  const cmp = (a, b) => { for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i]; return a.length - b.length; };
  const latin1 = (b) => { let s = ''; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return s; };
  const ascii = (s) => { const o = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) o[i] = s.charCodeAt(i) & 255; return o; };
  const digest = async (alg, data) => new Uint8Array(await subtle().digest(alg, data));

  // ---------- DER encoder ----------
  const D = {
    len(n) { if (n < 128) return [n]; const b = []; while (n > 0) { b.unshift(n & 255); n = Math.floor(n / 256); } return [0x80 | b.length, ...b]; },
    tlv(tag, ...content) { const c = concat(content); return concat([[tag], D.len(c.length), c]); },
    seq: (...x) => D.tlv(0x30, ...x),
    set: (...x) => D.tlv(0x31, ...x),
    setOf: (items) => D.tlv(0x31, ...items.map(u8).sort(cmp)),
    ctx: (n, ...x) => D.tlv(0xa0 + n, ...x),
    int(v) {
      let b;
      if (typeof v === 'number') { b = []; do { b.unshift(v & 255); v = Math.floor(v / 256); } while (v > 0); b = Uint8Array.from(b); }
      else { b = u8(v); let i = 0; while (i < b.length - 1 && b[i] === 0) i++; b = b.subarray(i); }
      if (b[0] & 0x80) b = concat([[0], b]);
      return D.tlv(0x02, b);
    },
    oid(s) {
      const p = s.split('.').map(Number); const out = [40 * p[0] + p[1]];
      for (const n of p.slice(2)) { const t = []; let v = n; do { t.unshift(v & 127); v = Math.floor(v / 128); } while (v > 0); for (let i = 0; i < t.length - 1; i++) t[i] |= 128; out.push(...t); }
      return D.tlv(0x06, out);
    },
    null: () => Uint8Array.of(5, 0),
    bool: (v) => Uint8Array.of(1, 1, v ? 255 : 0),
    octet: (b) => D.tlv(0x04, b),
    bits: (b, unused = 0) => D.tlv(0x03, [unused], b),
    utf8: (s) => D.tlv(0x0c, te.encode(s)),
    printable: (s) => D.tlv(0x13, ascii(s)),
    ia5: (s) => D.tlv(0x16, ascii(s)),
    bmp(s) { const o = []; for (const ch of s) { const c = ch.charCodeAt(0); o.push(c >> 8, c & 255); } return D.tlv(0x1e, o); },
    utcTime(d) { const p = (n) => String(n).padStart(2, '0'); return D.tlv(0x17, ascii(p(d.getUTCFullYear() % 100) + p(d.getUTCMonth() + 1) + p(d.getUTCDate()) + p(d.getUTCHours()) + p(d.getUTCMinutes()) + p(d.getUTCSeconds()) + 'Z')); },
    time(d) { if (d.getUTCFullYear() < 2050) return D.utcTime(d); const p = (n) => String(n).padStart(2, '0'); return D.tlv(0x18, ascii(d.getUTCFullYear() + p(d.getUTCMonth() + 1) + p(d.getUTCDate()) + p(d.getUTCHours()) + p(d.getUTCMinutes()) + p(d.getUTCSeconds()) + 'Z')); },
    alg: (oid, withNull = true) => (withNull ? D.seq(D.oid(oid), D.null()) : D.seq(D.oid(oid))),
  };

  // ---------- DER parser ----------
  function P(buf, off = 0) {
    buf = u8(buf);
    if (off + 2 > buf.length) throw new Error('ASN.1: truncated');
    const tag = buf[off]; let l = buf[off + 1], p = off + 2;
    if (l === 0x80) throw new Error('ASN.1: indefinite length (BER) is not supported');
    if (l & 0x80) { const n = l & 0x7f; l = 0; for (let i = 0; i < n; i++) l = l * 256 + buf[p++]; }
    if (p + l > buf.length) throw new Error('ASN.1: length overflow');
    return { tag, start: off, cs: p, end: p + l, buf };
  }
  const kids = (n) => { const out = []; let p = n.cs; while (p < n.end) { const k = P(n.buf, p); out.push(k); p = k.end; } return out; };
  const raw = (n) => n.buf.subarray(n.start, n.end);
  const val = (n) => n.buf.subarray(n.cs, n.end);
  function oidOf(n) {
    const b = val(n); const out = [Math.floor(b[0] / 40), b[0] % 40]; let v = 0;
    for (let i = 1; i < b.length; i++) { v = v * 128 + (b[i] & 127); if (!(b[i] & 128)) { out.push(v); v = 0; } }
    return out.join('.');
  }
  const intOf = (n) => { let v = 0; for (const b of val(n)) v = v * 256 + b; return v; };
  function strOf(n) {
    const b = val(n);
    if (n.tag === 0x1e) { let s = ''; for (let i = 0; i + 1 < b.length; i += 2) s += String.fromCharCode((b[i] << 8) | b[i + 1]); return s; }
    return new TextDecoder().decode(b);
  }
  function timeOf(n) {
    const s = latin1(val(n));
    const m = n.tag === 0x17 ? s.match(/^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z$/) : s.match(/^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?/);
    if (!m) return null;
    let y = +m[1]; if (n.tag === 0x17) y += y < 50 ? 2000 : 1900;
    return new Date(Date.UTC(y, +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0)));
  }

  const OID = {
    data: '1.2.840.113549.1.7.1', signedData: '1.2.840.113549.1.7.2', encryptedData: '1.2.840.113549.1.7.6',
    rsa: '1.2.840.113549.1.1.1', sha256rsa: '1.2.840.113549.1.1.11', ec: '1.2.840.10045.2.1', ecdsa256: '1.2.840.10045.4.3.2',
    sha1: '1.3.14.3.2.26', sha256: '2.16.840.1.101.3.4.2.1', sha384: '2.16.840.1.101.3.4.2.2', sha512: '2.16.840.1.101.3.4.2.3',
    contentType: '1.2.840.113549.1.9.3', messageDigest: '1.2.840.113549.1.9.4', signingTime: '1.2.840.113549.1.9.5',
    signingCertV2: '1.2.840.113549.1.9.16.2.47', friendlyName: '1.2.840.113549.1.9.20', localKeyId: '1.2.840.113549.1.9.21',
    x509Cert: '1.2.840.113549.1.9.22.1', keyBag: '1.2.840.113549.1.12.10.1.1', shroudedKeyBag: '1.2.840.113549.1.12.10.1.2', certBag: '1.2.840.113549.1.12.10.1.3',
    pbes2: '1.2.840.113549.1.5.13', pbkdf2: '1.2.840.113549.1.5.12', pbe3des: '1.2.840.113549.1.12.1.3', pbe2des: '1.2.840.113549.1.12.1.4',
    hmac1: '1.2.840.113549.2.7', hmac256: '1.2.840.113549.2.9', hmac384: '1.2.840.113549.2.10', hmac512: '1.2.840.113549.2.11',
    aes128: '2.16.840.1.101.3.4.1.2', aes192: '2.16.840.1.101.3.4.1.22', aes256: '2.16.840.1.101.3.4.1.42', des3: '1.2.840.113549.3.7',
  };
  const HASH = { [OID.sha1]: 'SHA-1', [OID.sha256]: 'SHA-256', [OID.sha384]: 'SHA-384', [OID.sha512]: 'SHA-512' };
  const HMAC = { [OID.hmac1]: 'SHA-1', [OID.hmac256]: 'SHA-256', [OID.hmac384]: 'SHA-384', [OID.hmac512]: 'SHA-512' };
  const CURVE = { '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521' };
  const NAMES = { '2.5.4.3': 'CN', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '1.2.840.113549.1.9.1': 'E', '2.5.4.5': 'serialNumber' };

  // ---------- X.509 ----------
  function parseName(n) {
    const o = {};
    for (const rdn of kids(n)) for (const atv of kids(rdn)) { const [t, v] = kids(atv); const k = NAMES[oidOf(t)] || oidOf(t); o[k] = o[k] ? o[k] + ', ' + strOf(v) : strOf(v); }
    return o;
  }
  async function parseCert(der) {
    der = u8(der);
    const c = P(der); const [tbs] = kids(c); const t = kids(tbs); let i = t[0].tag === 0xa0 ? 1 : 0;
    const serial = t[i], issuer = t[i + 2], validity = kids(t[i + 3]), subject = t[i + 4], spki = t[i + 5];
    const algSeq = kids(kids(spki)[0]); const keyOid = oidOf(algSeq[0]);
    return {
      der, serial: hex(val(serial)), serialRaw: raw(serial), issuerRaw: raw(issuer), subjectRaw: raw(subject),
      subject: parseName(subject), issuer: parseName(issuer), notBefore: timeOf(validity[0]), notAfter: timeOf(validity[1]),
      spki: raw(spki), keyType: keyOid === OID.ec ? 'EC' : keyOid === OID.rsa ? 'RSA' : keyOid,
      curve: keyOid === OID.ec ? CURVE[oidOf(algSeq[1])] : null,
      selfSigned: eq(raw(issuer), raw(subject)),
      sha256: hex(await digest('SHA-256', der)).toUpperCase().match(/../g).join(':'),
    };
  }
  const label = (n) => n.CN || n.O || n.E || 'Unknown';

  function encodeName(o) {
    const rdn = (oid, enc) => D.set(D.seq(D.oid(oid), enc));
    const parts = [];
    if (o.C) parts.push(rdn('2.5.4.6', D.printable(o.C.slice(0, 2).toUpperCase())));
    if (o.L) parts.push(rdn('2.5.4.7', D.utf8(o.L)));
    if (o.O) parts.push(rdn('2.5.4.10', D.utf8(o.O)));
    if (o.OU) parts.push(rdn('2.5.4.11', D.utf8(o.OU)));
    if (o.CN) parts.push(rdn('2.5.4.3', D.utf8(o.CN)));
    if (o.E) parts.push(rdn('1.2.840.113549.1.9.1', D.ia5(o.E)));
    return D.seq(...parts);
  }

  // Creates an RSA-2048 key and a self-signed signing certificate.
  async function createIdentity({ CN, O, OU, C, L, E, years = 3 }) {
    const kp = await subtle().generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-256' }, true, ['sign', 'verify']);
    const spki = new Uint8Array(await subtle().exportKey('spki', kp.publicKey));
    const pubBits = val(kids(P(spki))[1]).subarray(1);
    const ski = await digest('SHA-1', pubBits);
    const name = encodeName({ CN, O, OU, C, L, E });
    const now = new Date(Date.now() - 5 * 60 * 1000); const end = new Date(now); end.setUTCFullYear(end.getUTCFullYear() + years);
    const serial = rand(16); serial[0] &= 0x7f; serial[0] |= 0x10;
    const ext = (oid, critical, v) => (critical ? D.seq(D.oid(oid), D.bool(true), D.octet(v)) : D.seq(D.oid(oid), D.octet(v)));
    const exts = [
      ext('2.5.29.19', true, D.seq()),
      ext('2.5.29.15', true, D.bits([0xc0], 6)), // digitalSignature + nonRepudiation
      ext('2.5.29.37', false, D.seq(D.oid('1.3.6.1.5.5.7.3.4'), D.oid('1.3.6.1.5.5.7.3.36'), D.oid('1.3.6.1.4.1.311.10.3.12'))),
      ext('2.5.29.14', false, D.octet(ski)),
    ];
    if (E) exts.push(ext('2.5.29.17', false, D.seq(D.tlv(0x81, ascii(E)))));
    const tbs = D.seq(D.ctx(0, D.int(2)), D.int(serial), D.alg(OID.sha256rsa), name, D.seq(D.time(now), D.time(end)), name, spki, D.ctx(3, D.seq(...exts)));
    const sig = new Uint8Array(await subtle().sign('RSASSA-PKCS1-v1_5', kp.privateKey, tbs));
    const certDer = D.seq(tbs, D.alg(OID.sha256rsa), D.bits(sig));
    const pkcs8 = new Uint8Array(await subtle().exportKey('pkcs8', kp.privateKey));
    return identityFrom(pkcs8, [certDer]);
  }

  // Builds an identity object; picks the certificate that matches the key.
  async function identityFrom(pkcs8, certDers) {
    const pk = kids(P(pkcs8)); const algSeq = kids(pk[1]); const algOid = oidOf(algSeq[0]);
    let key, kind;
    if (algOid === OID.rsa) { kind = 'RSA'; key = await subtle().importKey('pkcs8', pkcs8, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, true, ['sign']); }
    else if (algOid === OID.ec) { const curve = CURVE[oidOf(algSeq[1])]; if (!curve) throw new Error('Unsupported EC curve'); kind = 'EC'; key = await subtle().importKey('pkcs8', pkcs8, { name: 'ECDSA', namedCurve: curve }, true, ['sign']); }
    else throw new Error('Unsupported key type (' + algOid + '). Use an RSA or ECDSA certificate.');
    const certs = await Promise.all(certDers.map(parseCert));
    const probe = rand(32); let leaf = null;
    for (const c of certs) {
      if (c.keyType !== kind) continue;
      try {
        const pub = await importPub(c);
        const s = await rawSign(key, kind, probe);
        if (await verifyRaw(pub, c, s, probe, 'SHA-256', true)) { leaf = c; break; }
      } catch (e) { /* not this one */ }
    }
    if (!leaf) throw new Error('No certificate in the file matches the private key.');
    return { key, kind, cert: leaf, chain: certs.filter((c) => c !== leaf), pkcs8 };
  }

  async function importPub(cert) {
    if (cert.keyType === 'RSA') return subtle().importKey('spki', cert.spki, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    if (cert.keyType === 'EC') return subtle().importKey('spki', cert.spki, { name: 'ECDSA', namedCurve: cert.curve }, false, ['verify']);
    throw new Error('Unsupported public key');
  }
  // Signs data; ECDSA output is converted from r||s to DER as CMS requires.
  async function rawSign(key, kind, data) {
    if (kind === 'RSA') return new Uint8Array(await subtle().sign('RSASSA-PKCS1-v1_5', key, data));
    const rs = new Uint8Array(await subtle().sign({ name: 'ECDSA', hash: 'SHA-256' }, key, data)); const h = rs.length / 2;
    return D.seq(D.int(rs.subarray(0, h)), D.int(rs.subarray(h)));
  }
  async function verifyRaw(pubKeyOrNull, cert, sig, data, hash) {
    if (cert.keyType === 'RSA') {
      const k = await subtle().importKey('spki', cert.spki, { name: 'RSASSA-PKCS1-v1_5', hash }, false, ['verify']);
      return subtle().verify('RSASSA-PKCS1-v1_5', k, sig, data);
    }
    const k = await subtle().importKey('spki', cert.spki, { name: 'ECDSA', namedCurve: cert.curve }, false, ['verify']);
    const size = { 'P-256': 32, 'P-384': 48, 'P-521': 66 }[cert.curve];
    const [r, s] = kids(P(sig)).map((n) => { let b = val(n); while (b.length > size && b[0] === 0) b = b.subarray(1); return concat([new Uint8Array(size - b.length), b]); });
    return subtle().verify({ name: 'ECDSA', hash }, k, concat([r, s]), data);
  }

  // ---------- DES / 3DES (needed for legacy PKCS#12 files) ----------
  const DES = (() => {
    const IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7];
    const FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25];
    const E = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1];
    const PP = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25];
    const PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4];
    const PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32];
    const SH = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];
    const S = [
      [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
      [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
      [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
      [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
      [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
      [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
      [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
      [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
    ];
    const bits = (b) => { const o = []; for (const x of b) for (let i = 7; i >= 0; i--) o.push((x >> i) & 1); return o; };
    const bytes = (a) => { const o = new Uint8Array(a.length / 8); for (let i = 0; i < a.length; i++) o[i >> 3] |= a[i] << (7 - (i & 7)); return o; };
    const perm = (a, t) => t.map((i) => a[i - 1]);
    function subkeys(key) {
      const k = perm(bits(key), PC1); let c = k.slice(0, 28), d = k.slice(28); const out = [];
      for (const s of SH) { c = c.slice(s).concat(c.slice(0, s)); d = d.slice(s).concat(d.slice(0, s)); out.push(perm(c.concat(d), PC2)); }
      return out;
    }
    function block(b, ks) {
      const x = perm(bits(b), IP); let l = x.slice(0, 32), r = x.slice(32);
      for (const k of ks) {
        const e = perm(r, E).map((v, i) => v ^ k[i]); const f = [];
        for (let j = 0; j < 8; j++) { const q = e.slice(j * 6, j * 6 + 6); const v = S[j][(q[0] * 2 + q[5]) * 16 + (q[1] * 8 + q[2] * 4 + q[3] * 2 + q[4])]; f.push((v >> 3) & 1, (v >> 2) & 1, (v >> 1) & 1, v & 1); }
        const nr = perm(f, PP).map((v, i) => v ^ l[i]); l = r; r = nr;
      }
      return bytes(perm(r.concat(l), FP));
    }
    // 3DES-EDE CBC decrypt with PKCS#7 unpadding.
    function decrypt3(key, iv, data) {
      const k1 = subkeys(key.subarray(0, 8)), k2 = subkeys(key.subarray(8, 16)), k3 = subkeys(key.subarray(16, 24));
      const r1 = k1.slice().reverse(), r3 = k3.slice().reverse();
      const out = new Uint8Array(data.length); let prev = iv;
      for (let i = 0; i < data.length; i += 8) {
        const c = data.subarray(i, i + 8); const p = block(block(block(c, r3), k2), r1);
        for (let j = 0; j < 8; j++) out[i + j] = p[j] ^ prev[j]; prev = c;
      }
      const pad = out[out.length - 1]; if (pad < 1 || pad > 8) throw new Error('bad padding');
      return out.subarray(0, out.length - pad);
    }
    return { decrypt3 };
  })();

  // ---------- PKCS#12 ----------
  const bmpPass = (pw) => { const o = []; for (const ch of pw) { const c = ch.charCodeAt(0); o.push(c >> 8, c & 255); } o.push(0, 0); return Uint8Array.from(o); };
  // RFC 7292 Appendix B key derivation.
  async function p12kdf(hash, pwBmp, salt, iter, id, n) {
    const u = { 'SHA-1': 20, 'SHA-256': 32, 'SHA-384': 48, 'SHA-512': 64 }[hash], v = u > 32 ? 128 : 64;
    const fill = (src) => { if (!src.length) return new Uint8Array(0); const L = v * Math.ceil(src.length / v); const o = new Uint8Array(L); for (let i = 0; i < L; i++) o[i] = src[i % src.length]; return o; };
    const Dv = new Uint8Array(v).fill(id); const I = concat([fill(salt), fill(pwBmp)]); const out = [];
    for (let k = 0; k < Math.ceil(n / u); k++) {
      let A = await digest(hash, concat([Dv, I])); for (let r = 1; r < iter; r++) A = await digest(hash, A);
      out.push(A);
      const B = new Uint8Array(v); for (let i = 0; i < v; i++) B[i] = A[i % u];
      for (let j = 0; j < I.length; j += v) { let c = 1; for (let i = v - 1; i >= 0; i--) { c += I[j + i] + B[i]; I[j + i] = c & 255; c >>= 8; } }
    }
    return concat(out).subarray(0, n);
  }
  async function pbeDecrypt(algNode, data, pw) {
    const [o, params] = kids(algNode); const oid = oidOf(o);
    if (oid === OID.pbes2) {
      const [kdf, enc] = kids(params); const [kdfOid, kdfP] = kids(kdf);
      if (oidOf(kdfOid) !== OID.pbkdf2) throw new Error('Unsupported key derivation in .p12');
      const kp = kids(kdfP); const salt = val(kp[0]); const iter = intOf(kp[1]);
      const prfNode = kp.find((n, i) => i >= 2 && n.tag === 0x30); const prf = prfNode ? HMAC[oidOf(kids(prfNode)[0])] : 'SHA-1';
      const [encOid, ivNode] = kids(enc); const cipher = oidOf(encOid); const iv = val(ivNode);
      const klen = { [OID.aes128]: 16, [OID.aes192]: 24, [OID.aes256]: 32, [OID.des3]: 24 }[cipher];
      if (!klen) throw new Error('Unsupported cipher in .p12 (' + cipher + ')');
      const base = await subtle().importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveBits']);
      const kb = new Uint8Array(await subtle().deriveBits({ name: 'PBKDF2', salt, iterations: iter, hash: prf }, base, klen * 8));
      if (cipher === OID.des3) return DES.decrypt3(kb, iv, data);
      const k = await subtle().importKey('raw', kb, 'AES-CBC', false, ['decrypt']);
      return new Uint8Array(await subtle().decrypt({ name: 'AES-CBC', iv }, k, data));
    }
    if (oid === OID.pbe3des || oid === OID.pbe2des) {
      const [s, it] = kids(params); const pb = bmpPass(pw);
      let key = await p12kdf('SHA-1', pb, val(s), intOf(it), 1, 24); const iv = await p12kdf('SHA-1', pb, val(s), intOf(it), 2, 8);
      if (oid === OID.pbe2des) key = concat([key.subarray(0, 16), key.subarray(0, 8)]);
      return DES.decrypt3(key, iv, data);
    }
    throw new Error('This .p12 uses an outdated cipher (RC2/RC4). Re-export it with AES-256 (Windows: "AES256-SHA256"; OpenSSL 3 default).');
  }

  async function readP12(bytes, pw) {
    const pfx = kids(P(bytes)); const authSafe = kids(pfx[1]);
    if (oidOf(authSafe[0]) !== OID.data) throw new Error('Public-key-protected .p12 files are not supported');
    const asDer = val(kids(authSafe[1])[0]);
    if (pfx[2]) { // integrity check: wrong password fails here
      const md = kids(pfx[2]); const di = kids(md[0]); const hash = HASH[oidOf(kids(di[0])[0])]; const want = val(di[1]);
      const salt = val(md[1]); const iter = md[2] ? intOf(md[2]) : 1;
      if (!hash) throw new Error('Unsupported .p12 MAC');
      const mk = await p12kdf(hash, bmpPass(pw), salt, iter, 3, want.length);
      const k = await subtle().importKey('raw', mk, { name: 'HMAC', hash }, false, ['sign']);
      const got = new Uint8Array(await subtle().sign('HMAC', k, asDer));
      if (!eq(got, want)) throw new Error('Wrong password for this certificate file.');
    }
    const keys = [], certs = [];
    for (const ci of kids(P(asDer))) {
      const [t, c] = kids(ci); const type = oidOf(t); let sc;
      if (type === OID.data) sc = val(kids(c)[0]);
      else if (type === OID.encryptedData) {
        const eci = kids(kids(kids(c)[0])[1]);
        const encNode = eci[2]; let enc;
        if (encNode.tag === 0x80) enc = val(encNode); else enc = concat(kids(encNode).map(val)); // primitive or constructed [0]
        sc = await pbeDecrypt(eci[1], enc, pw);
      } else continue;
      for (const bag of kids(P(sc))) {
        const [bt, bv] = kids(bag); const kind = oidOf(bt); const inner = kids(bv)[0];
        if (kind === OID.keyBag) keys.push(raw(inner));
        else if (kind === OID.shroudedKeyBag) { const [alg, data] = kids(inner); keys.push(await pbeDecrypt(alg, val(data), pw)); }
        else if (kind === OID.certBag) { const [cid, cv] = kids(inner); if (oidOf(cid) === OID.x509Cert) certs.push(new Uint8Array(val(kids(cv)[0]))); }
      }
    }
    if (!keys.length) throw new Error('No private key found in this file.');
    if (!certs.length) throw new Error('No certificate found in this file.');
    return identityFrom(keys[0], certs);
  }

  // Writes a modern .p12 (PBES2/PBKDF2-SHA256/AES-256-CBC, SHA-256 MAC).
  async function writeP12(identity, pw, friendly) {
    const salt = rand(16), iv = rand(16), iter = 100000;
    const base = await subtle().importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveBits']);
    const kb = await subtle().deriveBits({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base, 256);
    const ak = await subtle().importKey('raw', kb, 'AES-CBC', false, ['encrypt']);
    const enc = new Uint8Array(await subtle().encrypt({ name: 'AES-CBC', iv }, ak, identity.pkcs8));
    const pbes2 = D.seq(D.oid(OID.pbes2), D.seq(D.seq(D.oid(OID.pbkdf2), D.seq(D.octet(salt), D.int(iter), D.alg(OID.hmac256))), D.seq(D.oid(OID.aes256), D.octet(iv))));
    const lkid = await digest('SHA-1', identity.cert.der);
    const attrs = D.set(D.seq(D.oid(OID.localKeyId), D.set(D.octet(lkid))), D.seq(D.oid(OID.friendlyName), D.set(D.bmp(friendly || label(identity.cert.subject)))));
    const keyBag = D.seq(D.oid(OID.shroudedKeyBag), D.ctx(0, D.seq(pbes2, D.octet(enc))), attrs);
    const certBags = [D.seq(D.oid(OID.certBag), D.ctx(0, D.seq(D.oid(OID.x509Cert), D.ctx(0, D.octet(identity.cert.der)))), attrs)];
    for (const c of identity.chain) certBags.push(D.seq(D.oid(OID.certBag), D.ctx(0, D.seq(D.oid(OID.x509Cert), D.ctx(0, D.octet(c.der))))));
    const ci = (sc) => D.seq(D.oid(OID.data), D.ctx(0, D.octet(sc)));
    const authSafe = D.seq(ci(D.seq(...certBags)), ci(D.seq(keyBag)));
    const msalt = rand(16), miter = 2048;
    const mk = await p12kdf('SHA-256', bmpPass(pw), msalt, miter, 3, 32);
    const hk = await subtle().importKey('raw', mk, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const mac = new Uint8Array(await subtle().sign('HMAC', hk, authSafe));
    return D.seq(D.int(3), ci(authSafe), D.seq(D.seq(D.alg(OID.sha256), D.octet(mac)), D.octet(msalt), D.int(miter)));
  }

  const pemCert = (der) => '-----BEGIN CERTIFICATE-----\n' + btoa(latin1(der)).match(/.{1,64}/g).join('\n') + '\n-----END CERTIFICATE-----\n';

  // ---------- CMS SignedData (detached) ----------
  async function buildCms(identity, contentDigest, when) {
    const certHash = await digest('SHA-256', identity.cert.der);
    const attrs = D.setOf([
      D.seq(D.oid(OID.contentType), D.set(D.oid(OID.data))),
      D.seq(D.oid(OID.signingTime), D.set(D.time(when))),
      D.seq(D.oid(OID.messageDigest), D.set(D.octet(contentDigest))),
      D.seq(D.oid(OID.signingCertV2), D.set(D.seq(D.seq(D.seq(D.octet(certHash)))))),
    ]);
    const sig = await rawSign(identity.key, identity.kind, attrs);
    const signedAttrs = concat([[0xa0], attrs.subarray(1)]);
    const sigAlg = identity.kind === 'RSA' ? D.alg(OID.rsa) : D.alg(OID.ecdsa256, false);
    const signerInfo = D.seq(D.int(1), D.seq(identity.cert.issuerRaw, identity.cert.serialRaw), D.alg(OID.sha256), signedAttrs, sigAlg, D.octet(sig));
    const certs = D.ctx(0, identity.cert.der, ...identity.chain.map((c) => c.der));
    const sd = D.seq(D.int(1), D.set(D.alg(OID.sha256)), D.seq(D.oid(OID.data)), certs, D.set(signerInfo));
    return D.seq(D.oid(OID.signedData), D.ctx(0, sd));
  }

  // ---------- PDF signing (incremental update) ----------
  const pad2 = (n) => String(n).padStart(2, '0');
  function localStamp(d) {
    const off = -d.getTimezoneOffset(); const s = off >= 0 ? '+' : '-'; const a = Math.abs(off);
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())} ${s}${pad2(Math.floor(a / 60))}:${pad2(a % 60)}`;
  }
  function pdfDate(d) {
    const off = -d.getTimezoneOffset(); const s = off >= 0 ? '+' : '-'; const a = Math.abs(off);
    return `D:${d.getFullYear()}${pad2(d.getMonth() + 1)}${pad2(d.getDate())}${pad2(d.getHours())}${pad2(d.getMinutes())}${pad2(d.getSeconds())}${s}${pad2(Math.floor(a / 60))}'${pad2(a % 60)}'`;
  }
  const safeText = (font, s) => Array.from(s).filter((ch) => { try { font.encodeText(ch); return true; } catch (e) { return false; } }).join('');

  /* opts: { identity, page (0-based), rect: {x,y,w,h} in PDF user space or null for invisible,
            png: Uint8Array|null, showText: bool, reason, location, contact, when: Date } */
  async function signPdf(original, opts) {
    const L = root.PDFLib || globalThis.PDFLib; const { PDFDocument, PDFName, PDFNumber, PDFHexString, PDFString, PDFArray, PDFDict, PDFRef, StandardFonts, PDFRawStream } = L;
    original = u8(original);
    const head = latin1(original.subarray(0, 1024));
    if (!head.includes('%PDF-')) throw new Error('This file is not a PDF.');
    const doc = await PDFDocument.load(original, { updateMetadata: false, ignoreEncryption: true });
    const ctx = doc.context;
    if (ctx.trailerInfo.Encrypt) throw new Error('This PDF is password-protected or encrypted. Remove the protection first, then sign.');
    // Object streams and xref streams are dropped by pdf-lib on load, so new objects must start above the original /Size.
    const origSizes = [...latin1(original.subarray(Math.max(0, original.length - 65536))).matchAll(/\/Size\s+(\d+)/g)].map((m) => +m[1]);
    ctx.largestObjectNumber = Math.max(ctx.largestObjectNumber, ...origSizes.map((n) => n - 1));
    const maxOrig = ctx.largestObjectNumber;
    const touched = new Map(); // objectNumber -> ref, for existing objects we change
    const touch = (ref) => { if (ref instanceof PDFRef && ref.objectNumber <= maxOrig) touched.set(ref.objectNumber, ref); };

    const when = opts.when || new Date(); const id = opts.identity;
    const signer = label(id.cert.subject);
    const page = doc.getPage(opts.page || 0); const pageRef = page.ref;

    // Placeholder sizes: room for the CMS plus certificates.
    const sigBytes = Math.max(8192, 4096 + id.cert.der.length + id.chain.reduce((a, c) => a + c.der.length, 0) * 1.1 | 0);
    const PH = '/**********';
    const sigDict = ctx.obj({
      Type: 'Sig', Filter: 'Adobe.PPKLite', SubFilter: 'adbe.pkcs7.detached',
      ByteRange: [0, PDFName.of('**********'), PDFName.of('**********'), PDFName.of('**********')],
      Contents: PDFHexString.of('0'.repeat(sigBytes * 2)),
      M: PDFString.of(pdfDate(when)), Name: PDFHexString.fromText(signer),
      Prop_Build: { App: { Name: PDFName.of('Moxplosion_SignDesk') } },
    });
    if (opts.reason) sigDict.set(PDFName.of('Reason'), PDFHexString.fromText(opts.reason));
    if (opts.location) sigDict.set(PDFName.of('Location'), PDFHexString.fromText(opts.location));
    if (opts.contact) sigDict.set(PDFName.of('ContactInfo'), PDFHexString.fromText(opts.contact));
    const sigRef = ctx.register(sigDict);

    // Field name unique among existing fields.
    let acro = doc.catalog.get(PDFName.of('AcroForm')); let acroDict;
    const catRef = ctx.trailerInfo.Root;
    if (!acro) { acroDict = ctx.obj({ Fields: [] }); doc.catalog.set(PDFName.of('AcroForm'), ctx.register(acroDict)); touch(catRef); }
    else if (acro instanceof PDFRef) { acroDict = ctx.lookup(acro, PDFDict); touch(acro); }
    else { acroDict = acro; touch(catRef); }
    let fields = acroDict.get(PDFName.of('Fields')); let fieldsArr;
    if (fields instanceof PDFRef) { fieldsArr = ctx.lookup(fields, PDFArray); touch(fields); }
    else if (fields instanceof PDFArray) fieldsArr = fields;
    else { fieldsArr = ctx.obj([]); acroDict.set(PDFName.of('Fields'), fieldsArr); }
    const names = new Set(); for (let i = 0; i < fieldsArr.size(); i++) { const f = ctx.lookup(fieldsArr.get(i)); const t = f instanceof PDFDict && f.lookup(PDFName.of('T')); if (t && t.decodeText) names.add(t.decodeText()); }
    let fname = 'Signature1'; for (let n = 1; names.has(fname); n++) fname = 'Signature' + (n + 1);
    acroDict.set(PDFName.of('SigFlags'), PDFNumber.of(3));

    const r = opts.rect;
    const widget = ctx.obj({ Type: 'Annot', Subtype: 'Widget', FT: 'Sig', T: PDFHexString.fromText(fname), V: sigRef, F: 132, P: pageRef, Rect: r ? [r.x, r.y, r.x + r.w, r.y + r.h] : [0, 0, 0, 0] });
    if (r) {
      // Visible appearance: signature image plus a short text block.
      const font = await doc.embedFont(StandardFonts.Helvetica);
      const img = opts.png ? await doc.embedPng(opts.png) : null;
      await doc.flush();
      const lines = opts.showText === false ? [] : [
        'Digitally signed by ' + signer,
        'Date: ' + localStamp(when),
        opts.reason ? 'Reason: ' + opts.reason : null,
        opts.location ? 'Location: ' + opts.location : null,
      ].filter(Boolean).map((s) => safeText(font, s));
      const W = r.w, H = r.h; const wide = W >= 2.2 * H;
      let ib, tb; // image box, text box
      if (!lines.length) ib = { x: 0, y: 0, w: W, h: H };
      else if (!img) tb = { x: 2, y: 2, w: W - 4, h: H - 4 };
      else if (wide) { ib = { x: 0, y: 0, w: W * 0.46, h: H }; tb = { x: W * 0.48, y: 2, w: W * 0.52 - 2, h: H - 4 }; }
      else { ib = { x: 0, y: H * 0.36, w: W, h: H * 0.64 }; tb = { x: 2, y: 1, w: W - 4, h: H * 0.36 - 2 }; }
      let ops = '';
      if (img && ib) {
        const sc = Math.min(ib.w / img.width, ib.h / img.height); const iw = img.width * sc, ih = img.height * sc;
        ops += `q ${iw.toFixed(3)} 0 0 ${ih.toFixed(3)} ${(ib.x + (ib.w - iw) / 2).toFixed(3)} ${(ib.y + (ib.h - ih) / 2).toFixed(3)} cm /Img Do Q\n`;
      }
      if (lines.length && tb) {
        let fs = Math.min(8, tb.h / (lines.length * 1.2));
        for (const ln of lines) { const w = font.widthOfTextAtSize(ln, fs); if (w > tb.w) fs = fs * tb.w / w; }
        fs = Math.max(fs, 3);
        ops += `BT /F1 ${fs.toFixed(2)} Tf 0.122 0.306 0.471 rg\n`;
        const lh = fs * 1.2; const top = tb.y + (tb.h + lh * lines.length) / 2 - fs;
        lines.forEach((ln, i) => { ops += `1 0 0 1 ${tb.x.toFixed(2)} ${(top - i * lh).toFixed(2)} Tm ${font.encodeText(ln).toString()} Tj\n`; });
        ops += 'ET\n';
      }
      const res = { Font: { F1: font.ref } }; if (img) res.XObject = { Img: img.ref };
      const ap = ctx.flateStream(ops, { Type: 'XObject', Subtype: 'Form', BBox: [0, 0, W, H], Resources: res });
      widget.set(PDFName.of('AP'), ctx.obj({ N: ctx.register(ap) }));
    }
    const widgetRef = ctx.register(widget);
    fieldsArr.push(widgetRef);
    let annots = page.node.get(PDFName.of('Annots'));
    if (annots instanceof PDFRef) { ctx.lookup(annots, PDFArray).push(widgetRef); touch(annots); }
    else if (annots instanceof PDFArray) { annots.push(widgetRef); touch(pageRef); }
    else { page.node.set(PDFName.of('Annots'), ctx.obj([widgetRef])); touch(pageRef); }

    // Serialize only new and changed objects after the original bytes.
    const entries = ctx.enumerateIndirectObjects().filter(([ref]) => ref.objectNumber > maxOrig || touched.has(ref.objectNumber));
    const tail = latin1(original.subarray(Math.max(0, original.length - 2048)));
    const sxAt = tail.lastIndexOf('startxref'); const sx = sxAt >= 0 ? tail.slice(sxAt).match(/startxref\s+(\d+)/) : null;
    const prev = sx ? +sx[1] : null;
    const sizes = [...latin1(original.subarray(Math.max(0, original.length - 65536))).matchAll(/\/Size\s+(\d+)/g)].map((m) => +m[1]);
    const isStreamXref = prev != null && prev < original.length && !latin1(original.subarray(prev, prev + 4)).startsWith('xref');

    const chunks = []; let pos = original.length; const offsets = new Map();
    const push = (b) => { chunks.push(b); pos += b.length; };
    if (original[original.length - 1] !== 0x0a && original[original.length - 1] !== 0x0d) push(ascii('\n'));
    let sigStart = -1, sigEnd = -1;
    for (const [ref, obj] of entries) {
      offsets.set(ref.objectNumber, { off: pos, gen: ref.generationNumber });
      push(ascii(`${ref.objectNumber} ${ref.generationNumber} obj\n`));
      const b = new Uint8Array(obj.sizeInBytes()); obj.copyBytesInto(b, 0);
      if (ref === sigRef) { sigStart = pos; sigEnd = pos + b.length; }
      push(b); push(ascii('\nendobj\n'));
    }
    const nums = [...offsets.keys()].sort((a, b) => a - b);
    const trailerBits = `/Root ${catRef.toString()}` + (ctx.trailerInfo.Info ? ` /Info ${ctx.trailerInfo.Info.toString()}` : '') +
      (ctx.trailerInfo.ID ? ` /ID ${ctx.trailerInfo.ID.toString()}` : ` /ID [<${hex(rand(16))}> <${hex(rand(16))}>]`) + (prev != null ? ` /Prev ${prev}` : '');
    const xrefPos = pos;
    if (isStreamXref) {
      const xnum = ctx.largestObjectNumber + 1; offsets.set(xnum, { off: xrefPos, gen: 0 }); nums.push(xnum);
      const runs = []; for (const n of nums) { const last = runs[runs.length - 1]; if (last && last[0] + last[1] === n) last[1]++; else runs.push([n, 1]); }
      const data = new Uint8Array(nums.length * 7);
      nums.forEach((n, i) => { const { off, gen } = offsets.get(n); const o = i * 7; data[o] = 1; data[o + 1] = (off >>> 24) & 255; data[o + 2] = (off >>> 16) & 255; data[o + 3] = (off >>> 8) & 255; data[o + 4] = off & 255; data[o + 5] = (gen >> 8) & 255; data[o + 6] = gen & 255; });
      const size = Math.max(xnum + 1, ...sizes);
      push(ascii(`${xnum} 0 obj\n<< /Type /XRef /Size ${size} /Index [${runs.map((x) => x.join(' ')).join(' ')}] /W [1 4 2] /Length ${data.length} ${trailerBits} >>\nstream\n`));
      push(data); push(ascii(`\nendstream\nendobj\nstartxref\n${xrefPos}\n%%EOF\n`));
    } else {
      const runs = []; for (const n of nums) { const last = runs[runs.length - 1]; if (last && last[0] + last[1] === n) last[1].push(n); else runs.push([n, [n]]); }
      let x = 'xref\n';
      for (const [start, list] of runs) { x += `${start} ${list.length}\n`; for (const n of list) { const { off, gen } = offsets.get(n); x += `${String(off).padStart(10, '0')} ${String(gen).padStart(5, '0')} n \n`; } }
      const size = Math.max(ctx.largestObjectNumber + 1, ...sizes);
      x += `trailer\n<< /Size ${size} ${trailerBits} >>\nstartxref\n${xrefPos}\n%%EOF\n`;
      push(ascii(x));
    }
    const out = concat([original, ...chunks]);

    // Patch ByteRange and Contents inside the signature dictionary.
    const sigText = latin1(out.subarray(sigStart, sigEnd));
    const phAt = sigText.indexOf(PH); const lb = sigText.lastIndexOf('[', phAt), rb = sigText.indexOf(']', phAt);
    const cAt = sigText.indexOf('<' + '0'.repeat(64)); const cEnd = sigText.indexOf('>', cAt);
    if (phAt < 0 || cAt < 0) throw new Error('Internal: signature placeholder not found');
    const a = sigStart + cAt, b = sigStart + cEnd + 1;
    const br = [0, a, b, out.length - b];
    let brText = `[${br.join(' ')}]`; const slot = rb - lb + 1;
    if (brText.length > slot) throw new Error('Internal: ByteRange too long');
    brText = brText.padEnd(slot, ' '); out.set(ascii(brText), sigStart + lb);
    const docHash = await digest('SHA-256', concat([out.subarray(0, a), out.subarray(b)]));
    const cms = await buildCms(id, docHash, when);
    const cmsHex = hex(cms).toUpperCase();
    if (cmsHex.length > sigBytes * 2) throw new Error('Internal: signature larger than reserved space');
    out.set(ascii(cmsHex), a + 1);
    return { pdf: out, field: fname, originalSha256: hex(await digest('SHA-256', original)), signedSha256: hex(await digest('SHA-256', out)), byteRange: br };
  }

  // ---------- Verification ----------
  function pdfStr(s) {
    if (!s) return '';
    if (s[0] === '<') { const b = unhex(s.slice(1, -1)); if (b[0] === 0xfe && b[1] === 0xff) { let o = ''; for (let i = 2; i + 1 < b.length; i += 2) o += String.fromCharCode((b[i] << 8) | b[i + 1]); return o; } return latin1(b); }
    let o = '', i = 1; const t = s.slice(0, -1);
    while (i < t.length) { const c = t[i++]; if (c !== '\\') { o += c; continue; } const n = t[i++]; const m = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f' }[n]; if (m) o += m; else if (/[0-7]/.test(n)) { let d = n; while (d.length < 3 && /[0-7]/.test(t[i])) d += t[i++]; o += String.fromCharCode(parseInt(d, 8)); } else if (n !== '\n') o += n; }
    if (o.charCodeAt(0) === 0xfe && o.charCodeAt(1) === 0xff) { let u = ''; for (let k = 2; k + 1 < o.length; k += 2) u += String.fromCharCode((o.charCodeAt(k) << 8) | o.charCodeAt(k + 1)); return u; }
    return o;
  }
  function dictField(text, key) {
    const m = text.match(new RegExp('/' + key + '\\s*(\\((?:\\\\.|[^\\\\)])*\\)|<[0-9A-Fa-f\\s]*>)'));
    return m ? pdfStr(m[1].replace(/\s+(?=[0-9A-Fa-f]*>$)/g, '')) : '';
  }
  function parsePdfDate(s) {
    const m = s && s.match(/D:(\d{4})(\d\d)?(\d\d)?(\d\d)?(\d\d)?(\d\d)?([Zz+\-])?(\d\d)?'?(\d\d)?/);
    if (!m) return null; let t = Date.UTC(+m[1], (+m[2] || 1) - 1, +m[3] || 1, +m[4] || 0, +m[5] || 0, +m[6] || 0);
    if (m[7] === '+' || m[7] === '-') t -= (m[7] === '+' ? 1 : -1) * ((+m[8] || 0) * 60 + (+m[9] || 0)) * 60000;
    return new Date(t);
  }

  async function verifyPdf(bytes) {
    bytes = u8(bytes); const s = latin1(bytes); const results = [];
    const re = /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g; let m;
    while ((m = re.exec(s))) {
      const br = m.slice(1, 5).map(Number);
      const objStart = s.lastIndexOf(' obj', m.index); const objEnd = s.indexOf('endobj', m.index);
      const dict = s.slice(objStart, objEnd < 0 ? m.index + 4000 : objEnd);
      const r = { byteRange: br, name: dictField(dict, 'Name'), reason: dictField(dict, 'Reason'), location: dictField(dict, 'Location'), problems: [] };
      const sub = dict.match(/\/SubFilter\s*\/([^\s/>\]]+)/); r.subFilter = sub ? sub[1] : '?';
      r.claimedTime = parsePdfDate(dictField(dict, 'M'));
      try {
        if (br[0] !== 0 || br[1] + 0 > bytes.length || br[2] + br[3] > bytes.length) throw new Error('ByteRange points outside the file');
        const cont = s.slice(br[1], br[2]);
        if (cont[0] !== '<' || cont[cont.length - 1] !== '>') throw new Error('Signature value is not where the ByteRange says');
        const cms = unhex(cont.slice(1, -1));
        r.coversWholeFile = br[2] + br[3] === bytes.length;
        r.appendedBytes = bytes.length - (br[2] + br[3]);
        if (r.subFilter === 'ETSI.RFC3161') { r.timestampOnly = true; }
        const ci = kids(P(cms)); if (oidOf(ci[0]) !== OID.signedData) throw new Error('Not a CMS SignedData signature');
        const sd = kids(kids(ci[1])[0]);
        const certNode = sd.find((n) => n.tag === 0xa0);
        const certs = certNode ? await Promise.all(kids(certNode).filter((n) => n.tag === 0x30).map((n) => parseCert(new Uint8Array(raw(n))))) : [];
        const si = kids(kids(sd[sd.length - 1])[0]);
        const sid = si[1]; let cert;
        if (sid.tag === 0x30) { const [iss, ser] = kids(sid); cert = certs.find((c) => eq(c.issuerRaw, raw(iss)) && eq(c.serialRaw, raw(ser))); }
        else cert = certs[0];
        if (!cert) throw new Error('Signer certificate is not embedded in the signature');
        const hash = HASH[oidOf(kids(si[2])[0])]; if (!hash) throw new Error('Unsupported digest algorithm');
        const content = concat([bytes.subarray(br[0], br[0] + br[1]), bytes.subarray(br[2], br[2] + br[3])]);
        const dg = await digest(hash, content);
        const hasAttrs = si[3].tag === 0xa0; const sigAlgOid = oidOf(kids(si[hasAttrs ? 4 : 3])[0]);
        if (sigAlgOid === '1.2.840.113549.1.1.10') throw new Error('RSA-PSS signatures are not supported by this verifier');
        const sigVal = val(si[hasAttrs ? 5 : 4]);
        let signedData = content;
        if (hasAttrs) {
          const attrs = kids(si[3]); let md = null;
          for (const a of attrs) { const [t, v] = kids(a); const o = oidOf(t); const x = kids(v)[0]; if (o === OID.messageDigest) md = val(x); if (o === OID.signingTime) r.signingTime = timeOf(x); }
          r.integrity = !!md && eq(md, dg);
          signedData = concat([[0x31], raw(si[3]).subarray(1)]);
        } else r.integrity = null;
        r.signatureValid = await verifyRaw(null, cert, sigVal, signedData, hash);
        if (r.integrity === null) r.integrity = r.signatureValid;
        r.cert = cert; r.signer = label(cert.subject); r.hash = hash;
        const t = r.signingTime || r.claimedTime || new Date();
        r.certValidAtSigning = cert.notBefore <= t && t <= cert.notAfter;
      } catch (e) { r.error = e.message; }
      results.push(r);
    }
    return { count: results.length, signatures: results, sha256: hex(await digest('SHA-256', bytes)) };
  }

  const api = { createIdentity, readP12, writeP12, pemCert, signPdf, verifyPdf, parseCert, label, hex, localStamp, _DER: D, _P: P };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.SignCore = api;
})(typeof window !== 'undefined' ? window : globalThis);
