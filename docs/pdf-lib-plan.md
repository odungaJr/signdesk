# Replacing pdf-lib 1.17.1

pdf-lib 1.17.1 is the last release of the original project (May 2022). It has no open security advisories today, but nothing will be fixed in it, and SignDesk feeds it untrusted PDFs in the Verify tab.

## What SignDesk uses from it

All use is in `src/core.js`:

- **Signing:** `PDFDocument.load`, `PDFName`, `PDFNumber`, `PDFString`, `PDFHexString`, `PDFArray`, `PDFDict`, `PDFRef`, `StandardFonts`, `PDFRawStream` and `doc.context` to build the signature field, widget and stamp, then serialises only the new objects into an incremental update. pdf-lib's own `save()` is not used for the signed output.
- **Decrypting:** `PDFParser`, `PDFObjectStreamParser` and `PDFRawStream` to walk and rewrite objects.
- **Verifying:** `PDFDocument.load` on the signed prefix and on the whole file, then dictionary and stream access, to compare revisions.

## Options

| Option | For | Against |
|---|---|---|
| **@cantoo/pdf-lib** (MIT, 2.11.1, updated Sept 2026) | Maintained fork with the same API. Adds encryption support and parser fixes. Likely a drop-in change of import. | Smaller team than the original. Its own encryption code overlaps with SignDesk's. |
| **@pdfme/pdf-lib** (MIT, 6.2.8, updated Dec 2026) | Maintained fork used by pdfme, frequent releases. | Version numbers diverge from upstream; check the low-level parser classes are still exported. |
| Fork pdf-lib 1.17.1 into the repo | Full control, no new code. | SignDesk would own every parser fix. |

## Recommended path

1. Swap to `@cantoo/pdf-lib` on a branch, pinned exactly, with `--ignore-scripts`.
2. Run `npm test` (engine and security tests) and re-run the PoCs in the security review. Sign a file and check it in Acrobat Reader.
3. Check that `PDFParser` and `PDFObjectStreamParser` are still exported, since the decrypt path depends on them.
4. If the fork falls behind too, fall back to `@pdfme/pdf-lib` the same way.
