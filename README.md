# SignDesk

SignDesk signs PDFs on your own computer. Each signature has two parts:

- a **visible stamp**: your drawn, typed or uploaded signature, with signer name, date, reason and location;
- a **certificate signature**: a PKCS#7 detached signature (`adbe.pkcs7.detached`, SHA-256) that Adobe Acrobat, Foxit and Poppler can validate. Any change to the signed bytes breaks it.

Documents and keys never leave the machine. There is no server and no upload, and the app works offline.

## Use it

| Option | How |
|---|---|
| Single file | Open `dist/SignDesk.html` in Chrome or Edge. Nothing to install. |
| Mac app | Open the SignDesk artifact in the Claude desktop app and choose **Install as app**. The installed app saves straight to `~/Documents/SignDesk`. |
| Build from source | `npm install && npm run build`. This produces `dist/SignDesk.html` and `dist/app/`. |

## What it does

- **Certificates:** opens `.p12` / `.pfx` files. It reads both modern AES-256 files (OpenSSL 3, Windows "AES256-SHA256") and older 3DES files. It handles RSA and ECDSA (P-256, P-384, P-521) keys and includes the certificate chain in the signature.
- **Creating a certificate:** it can generate an RSA-2048 key with a self-signed certificate and save it as a password-protected `.p12`. The `.p12` uses PBKDF2-SHA256 and AES-256-CBC, with a SHA-256 MAC. The certificate has the key usages *digitalSignature* and *nonRepudiation*, and the extended key usages *documentSigning*, *emailProtection* and *MS document signing*.
- **Incremental signing:** the original bytes are kept and the signature is appended as an update. A document can collect several signatures, and earlier ones stay valid. This works on both classic xref tables and xref streams.
- **Verify tab:** checks the message digest and the signature for every signature in a file. It reports whether content was added after each one, shows the signer details and the certificate's SHA-256 fingerprint, and keeps a local list of known signers.

## Limits

- **Trust lists:** verification does not check certificates against a CA trust list. A self-signed certificate shows as "unknown" in Acrobat until the recipient trusts your `.cer`. For legally weighty signatures, use a certificate from a licensed CA.
- **Timestamps:** there is no RFC 3161 timestamp or long-term validation data yet. That means PAdES B-B level only.
- **Encrypted PDFs:** password-protected PDFs must be unlocked before signing.
- **Rotated pages:** a stamp on a rotated page may render rotated.
- **RSA-PSS:** RSA-PSS signatures from other tools are not verified.

## Layout

```
src/core.js     signing engine: DER, X.509, PKCS#12, CMS, incremental PDF update, verifier
src/app.js      user interface
src/app.html    page template
src/build.js    builds dist/SignDesk.html (libraries inlined) and dist/app/ (multi-file)
test/           engine tests (npm test)
```

Dependencies: [pdf-lib](https://github.com/Hopding/pdf-lib) (MIT) for PDF objects, [PDF.js](https://github.com/mozilla/pdf.js) (Apache-2.0) for rendering. All cryptography uses the browser's Web Crypto API, plus a small built-in 3DES used only to read legacy `.p12` files.
