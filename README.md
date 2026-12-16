# SignDesk

SignDesk signs PDFs on your own computer. Each signature has two parts:

- a **visible stamp**: your drawn, typed or uploaded signature, with signer name, date, reason and location;
- a **certificate signature**: a PKCS#7 detached signature (`adbe.pkcs7.detached`, SHA-256) that Adobe Acrobat, Foxit and Poppler can validate. Any change to the signed bytes breaks it.

Documents and keys never leave the machine. There is no server and no upload, and the app works offline.

## Use it

| Option | How |
|---|---|
| Single file | Download `SignDesk.html` from the latest [release](../../releases) and open it in Chrome or Edge. Nothing to install. Check it against the `.sha256` file next to it. |
| Mac app | Open the SignDesk artifact in the Claude desktop app and choose **Install as app**. The installed app saves straight to `~/Documents/SignDesk`, can add timestamps, and uses macOS root certificates. |
| Build from source | `npm install && npm run build`. This produces `dist/SignDesk.html` and `dist/app/`. |

## What it does

- **Certificates:** opens `.p12` / `.pfx` files, both modern AES-256 (OpenSSL 3, Windows "AES256-SHA256") and older 3DES, with RSA or ECDSA (P-256/384/521) keys. The certificate chain is embedded in each signature.
- **Creating a certificate:** generates an RSA-2048 key with a self-signed certificate, saved as a password-protected `.p12` (PBKDF2-SHA256 / AES-256-CBC, SHA-256 MAC).
- **Incremental signing:** the original bytes are kept and the signature is appended as an update, so a document can carry several signatures. This works with both classic and xref-stream PDFs. Stamps stay upright on rotated pages.
- **Timestamps:** optional RFC 3161 timestamp from DigiCert, Sectigo or FreeTSA, embedded as an unsigned attribute (PAdES B-T). Only those three servers are allowed. The installed Mac app fetches it by running `curl` with an argument list, never through a shell. Browsers usually block these servers.
- **Password-protected PDFs:** handles the Standard security handler (RC4 40/128, AES-128, AES-256 R5/R6) with a user or owner password. SignDesk signs an unprotected copy and leaves the original as it is.
- **Verify tab:**
  - checks each signature's digest and signature value (RSA PKCS#1 v1.5, RSA-PSS, ECDSA; SHA-1 to SHA-512) and any timestamp token;
  - builds the certificate chain from the embedded certificates to your trusted list, checking each link's signature, validity, CA flag, key usage and path length;
  - checks certificates at the current time, or at the time of an RFC 3161 timestamp when the timestamp authority itself chains to a trusted root and carries the timeStamping key usage. The signer's own clock (`/M`, signingTime) is shown as a claim only;
  - reads the signer's name, reason and location only from signed bytes, and warns about signature data added after signing;
  - compares the signed revision with the current file and lists what changed afterwards (pages, annotations, form fields, document settings, rewritten signature details), separately from signatures added later;
  - asks for confirmation, with the certificate's details, before adding anything to your trusted list;
  - in the Mac app, also checks against the macOS system root certificates.

## Limits

- **Revocation:** CRL/OCSP checks are not done, and no long-term validation (LTV) data is embedded. That means PAdES B-T, not B-LT. Without revocation data, a timestamp authority is also checked at the current time, so a signature whose TSA certificate has since expired shows as not confirmed.
- **Adobe trust:** Adobe's AATL trust list is not bundled. A certificate from a public CA validates in the Mac app through the macOS roots; elsewhere, add the CA to the trusted list.
- **Re-protection:** a signed copy of a password-protected PDF is not re-encrypted.
- **Certificate-encrypted PDFs** (public-key security handler) cannot be opened.

## Layout

```
src/core.js     signing engine: DER, X.509, PKCS#12, CMS, incremental PDF update, verifier
src/app.js      user interface
src/app.html    page template
src/build.js    builds dist/SignDesk.html (libraries inlined) and dist/app/ (multi-file)
test/           engine and security tests (npm test) and fixtures made with qpdf and OpenSSL
docs/           maintenance notes (pdf-lib replacement plan)
```

## Development

```
npm ci --ignore-scripts
npm test        # engine tests, then security tests for the review findings
npm run build   # writes dist/SignDesk.html and dist/app/ (not committed)
```

CI runs the tests and build on Node 20 and 22. Pushing a `v*.*.*` tag builds `SignDesk.html` and attaches it, with its SHA-256, to a GitHub release.

Dependencies: [pdf-lib](https://github.com/Hopding/pdf-lib) (MIT) for PDF objects (unmaintained since 2022; see `docs/pdf-lib-plan.md`), [PDF.js](https://github.com/mozilla/pdf.js) (Apache-2.0) for rendering. All cryptography uses the browser's Web Crypto API, plus a small built-in 3DES used only to read legacy `.p12` files.
