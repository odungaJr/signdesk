{
  const $ = (id) => document.getElementById(id);
  const C = window.SignCore;
  const S = { id: null, idPass: null, created: false, pdf: null, pdfName: '', doc: null, page: 0, pages: 0, vp: null, rot: 0, place: null, sigPng: null, sigUrl: null, last: null, task: null };
  const store = {
    get(k) { try { return JSON.parse(localStorage.getItem('signdesk.' + k)); } catch (e) { return null; } },
    set(k, v) { try { if (v == null) localStorage.removeItem('signdesk.' + k); else localStorage.setItem('signdesk.' + k, JSON.stringify(v)); } catch (e) { /* storage unavailable */ } },
  };
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  let toastT;
  function toast(msg, err) { const t = $('toast'); t.textContent = msg; t.className = 'toast show' + (err ? ' err' : ''); clearTimeout(toastT); toastT = setTimeout(() => (t.className = 'toast'), err ? 7000 : 3500); }
  function download(bytes, name, type = 'application/pdf') {
    const url = URL.createObjectURL(new Blob([bytes], { type })); const a = document.createElement('a');
    a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 30000);
  }
  // ---------- saving (Mac app folder → artifact downloads → browser) ----------
  let desktop = null, dl = null;
  async function canWriteDisk() {
    if (!desktop?.fs) return false;
    const st = await desktop.permissions.state('full-access').catch(() => 'unavailable');
    if (st === 'granted') return true;
    if (st === 'prompt') { const r = await desktop.permissions.request(['full-access']).catch(() => null); return !!r && r['full-access'] === 'granted'; }
    return false;
  }
  async function saveFile(bytes, name, type) {
    if (await canWriteDisk()) {
      const dir = ($('saveDir').value.trim() || '~/Documents/SignDesk').replace(/\/+$/, '');
      await desktop.fs.mkdir(dir, { recursive: true });
      const dot = name.lastIndexOf('.'); let path = `${dir}/${name}`;
      for (let n = 2; await desktop.fs.exists(path); n++) path = `${dir}/${name.slice(0, dot)} (${n})${name.slice(dot)}`;
      await desktop.fs.writeFile(path, bytes);
      toast('Saved to ' + path); return path;
    }
    if (dl) {
      try { await dl.save({ filename: name, data: new Blob([bytes]) }); return null; }
      catch (e) {
        if (e && e.code === 'declined') throw new Error('Save cancelled.');
        if (e && e.code === 'rejected_extension') throw new Error('This window cannot save ' + name.split('.').pop() + ' files. Use the installed Mac app (button at the top) to save it.');
        throw new Error('Could not save: ' + ((e && e.message) || e));
      }
    }
    download(bytes, name, type); return null;
  }
  async function setupHost() {
    if (!window.claude || !window.claude.use) return;
    try { desktop = await window.claude.use('desktop'); } catch (e) { desktop = null; }
    try { dl = await window.claude.use('downloads'); } catch (e) { dl = null; }
    if (desktop?.childProcess) { $('tsHint').textContent = ''; if (store.get('ts') !== false) $('tsOn').checked = true; }
    if (desktop?.fs) {
      $('saveRow').hidden = false;
      const sd = store.get('saveDir'); if (sd) $('saveDir').value = sd;
      $('saveDir').addEventListener('change', () => store.set('saveDir', $('saveDir').value.trim()));
      desktop.app.dock.setIcon(drawIcon()).catch(() => {});
      desktop.window.setOptions({ width: 1360, height: 900, minWidth: 900, minHeight: 640 }).catch(() => {});
      desktop.Menu.setApplicationMenu([{ role: 'editMenu' }, { label: 'View', submenu: [{ label: 'Sign', accelerator: 'CmdOrCtrl+1', click: () => showTab('sign') }, { label: 'Verify', accelerator: 'CmdOrCtrl+2', click: () => showTab('verify') }] }]).catch(() => {});
    } else if (desktop?.install && (await desktop.install.state().catch(() => 'unavailable')) === 'available') {
      $('installBtn').hidden = false;
      $('installBtn').onclick = () => desktop.install.request().catch((e) => toast(e.message, true));
    }
  }
  function drawIcon() {
    const c = document.createElement('canvas'); c.width = c.height = 256; const g = c.getContext('2d');
    g.fillStyle = '#1F4E78'; g.beginPath(); g.roundRect(16, 16, 224, 224, 50); g.fill();
    g.fillStyle = '#ffffff'; g.beginPath(); g.roundRect(64, 44, 128, 168, 10); g.fill();
    g.strokeStyle = '#c9d6e2'; g.lineWidth = 6; for (const y of [78, 100, 122]) { g.beginPath(); g.moveTo(84, y); g.lineTo(172, y); g.stroke(); }
    g.fillStyle = '#c8322b'; g.beginPath(); g.arc(160, 172, 46, 0, 7); g.fill();
    g.strokeStyle = '#fff'; g.lineWidth = 7; g.lineCap = 'round'; g.beginPath(); g.moveTo(134, 180); g.bezierCurveTo(146, 146, 152, 196, 162, 168); g.bezierCurveTo(170, 150, 176, 184, 188, 162); g.stroke();
    return c.toDataURL('image/png');
  }
  const readFile = (f) => f.arrayBuffer().then((b) => new Uint8Array(b));
  const b64u8 = (s) => { const bin = atob(s.trim()); const o = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i); return o; };
  const fmtDate = (d) => (d ? d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : '—');
  const fmtTime = (d) => (d ? C.localStamp(d) : '—');
  async function busy(btn, label, fn) { const old = btn.textContent; btn.disabled = true; btn.textContent = label; try { return await fn(); } catch (e) { console.error(e); toast(e.message || String(e), true); } finally { btn.textContent = old; btn.disabled = false; refresh(); } }

  // ---------- pdf.js (inlined, loaded on first use) ----------
  let pdfjsP = null;
  function pdfjs() {
    if (!pdfjsP) pdfjsP = (async () => {
      if (!$('b64-pdfjs')) { const m = await import(new URL('pdf.min.mjs', location.href).href); m.GlobalWorkerOptions.workerSrc = new URL('pdf.worker.min.mjs', location.href).href; return m; }
      const m = await import(URL.createObjectURL(new Blob([b64u8($('b64-pdfjs').textContent)], { type: 'text/javascript' })));
      m.GlobalWorkerOptions.workerSrc = URL.createObjectURL(new Blob([b64u8($('b64-worker').textContent)], { type: 'text/javascript' }));
      return m;
    })();
    return pdfjsP;
  }

  // ---------- tabs ----------
  function showTab(v) {
    $('tab-sign').setAttribute('aria-selected', v === 'sign'); $('tab-verify').setAttribute('aria-selected', v === 'verify');
    $('view-sign').hidden = v !== 'sign'; $('view-verify').hidden = v !== 'verify';
    if (v === 'sign') renderPage();
  }
  $('tab-sign').onclick = () => showTab('sign'); $('tab-verify').onclick = () => showTab('verify');

  // ---------- identity ----------
  $('idModeOpen').onclick = () => { $('idModeOpen').setAttribute('aria-pressed', true); $('idModeNew').setAttribute('aria-pressed', false); $('idOpen').hidden = false; $('idNew').hidden = true; };
  $('idModeNew').onclick = () => { $('idModeOpen').setAttribute('aria-pressed', false); $('idModeNew').setAttribute('aria-pressed', true); $('idOpen').hidden = true; $('idNew').hidden = false; };
  $('p12Load').onclick = () => busy($('p12Load'), 'Unlocking…', async () => {
    const f = $('p12File').files[0]; if (!f) throw new Error('Choose your .p12 or .pfx file first.');
    const id = await C.readP12(await readFile(f), $('p12Pass').value);
    $('p12Pass').value = ''; setIdentity(id, false, null);
  });
  $('p12Pass').onkeydown = (e) => { if (e.key === 'Enter') $('p12Load').click(); };
  $('nGo').onclick = () => busy($('nGo'), 'Creating key…', async () => {
    const CN = $('nCN').value.trim(), pw = $('nP').value, E = $('nE').value.trim();
    if (!CN) throw new Error('Enter your full name.');
    if (pw.length < 8) throw new Error('Use a password of at least 8 characters for the key file.');
    if (E && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(E)) throw new Error('That email address does not look right.');
    const C2 = $('nC').value.trim().toUpperCase();
    const id = await C.createIdentity({ CN, O: $('nO').value.trim() || undefined, C: /^[A-Z]{2}$/.test(C2) ? C2 : undefined, E: E || undefined, years: Math.min(10, Math.max(1, +$('nY').value || 3)) });
    await saveFile(await C.writeP12(id, pw), CN.replace(/[^\w.-]+/g, '_') + '-signing-key.p12', 'application/x-pkcs12');
    $('nP').value = ''; setIdentity(id, true, pw);
    toast('Key file saved. Keep it somewhere safe and backed up.');
  });
  function setIdentity(id, created, pw) {
    S.id = id; S.created = created; S.idPass = pw;
    const c = id.cert; const now = new Date(); const days = (c.notAfter - now) / 864e5;
    $('idCN').textContent = C.label(c.subject);
    $('idOrg').textContent = [c.subject.O, c.subject.E].filter(Boolean).join(' · ') || ' ';
    const b = [];
    b.push(c.selfSigned ? '<span class="badge warn">Self-signed</span>' : `<span class="badge ok">Issued by ${esc(C.label(c.issuer))}</span>`);
    b.push(days < 0 ? '<span class="badge warn">Expired ' + esc(fmtDate(c.notAfter)) + '</span>' : `<span class="badge${days < 30 ? ' warn' : ''}">Valid to ${esc(fmtDate(c.notAfter))}</span>`);
    b.push(`<span class="badge">${esc(id.kind === 'RSA' ? 'RSA' : 'ECDSA ' + (c.curve || ''))}</span>`);
    $('idBadges').innerHTML = b.join('');
    $('idFP').textContent = 'SHA-256 ' + c.sha256;
    $('idNone').hidden = true; $('idHave').hidden = false; $('idP12').hidden = !created;
    if (!$('contact').value && c.subject.E) $('contact').value = c.subject.E;
    if (days < 0) toast('This certificate has expired. Signatures made with it will show as invalid in most readers.', true);
    refresh();
  }
  $('idSwitch').onclick = () => { S.id = null; S.idPass = null; $('idNone').hidden = false; $('idHave').hidden = true; $('p12File').value = ''; refresh(); };
  $('idCer').onclick = () => busy($('idCer'), 'Saving…', () => saveFile(new TextEncoder().encode(C.pemCert(S.id.cert.der)), C.label(S.id.cert.subject).replace(/[^\w.-]+/g, '_') + '.cer', 'application/pkix-cert'));
  $('idP12').onclick = () => busy($('idP12'), 'Saving…', async () => saveFile(await C.writeP12(S.id, S.idPass), C.label(S.id.cert.subject).replace(/[^\w.-]+/g, '_') + '-signing-key.p12', 'application/x-pkcs12'));

  // ---------- signature: shared ----------
  function trim(cv, pad = 10) {
    const g = cv.getContext('2d'); const { width: w, height: h } = cv; const d = g.getImageData(0, 0, w, h).data;
    let x0 = w, y0 = h, x1 = -1, y1 = -1;
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) if (d[(y * w + x) * 4 + 3] > 16) { if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y; }
    if (x1 < 0) return null;
    const o = document.createElement('canvas'); o.width = x1 - x0 + 1 + pad * 2; o.height = y1 - y0 + 1 + pad * 2;
    o.getContext('2d').drawImage(cv, x0, y0, x1 - x0 + 1, y1 - y0 + 1, pad, pad, x1 - x0 + 1, y1 - y0 + 1);
    return o;
  }
  async function setSignature(cv) {
    if (!cv) { S.sigPng = null; S.sigUrl = null; $('sigPrev').innerHTML = '<span class="muted">Your signature will appear here</span>'; refresh(); return; }
    S.sigUrl = cv.toDataURL('image/png');
    S.sigPng = new Uint8Array(await (await new Promise((r) => cv.toBlob(r, 'image/png'))).arrayBuffer());
    $('sigPrev').innerHTML = ''; const im = new Image(); im.src = S.sigUrl; im.alt = 'Signature preview'; $('sigPrev').appendChild(im);
    if ($('remember').checked) { store.set('sig', S.sigUrl); showForget(); }
    refresh();
  }
  const showForget = () => { $('sigForget').hidden = !store.get('sig'); };
  $('remember').onchange = () => { store.set('sig', $('remember').checked ? S.sigUrl : null); showForget(); };
  $('sigForget').onclick = () => { store.set('sig', null); $('remember').checked = false; showForget(); toast('The saved signature image was removed from this computer.'); };
  $('sigModes').onclick = (e) => {
    const m = e.target.dataset.m; if (!m) return;
    for (const b of $('sigModes').children) b.setAttribute('aria-pressed', b.dataset.m === m);
    for (const k of ['draw', 'type', 'upload']) $('m-' + k).hidden = k !== m;
    if (m === 'draw') sizePad();
  };

  // ---------- draw ----------
  const pad = $('pad'); let strokes = [], ink = '#1F4E78', cur = null;
  function sizePad() { const r = pad.getBoundingClientRect(); if (!r.width) return; const dpr = devicePixelRatio || 1; pad.width = r.width * dpr; pad.height = r.height * dpr; drawPad(); }
  function paint(g, scale, offX = 0, offY = 0, lw = 2.6) {
    g.lineCap = 'round'; g.lineJoin = 'round'; g.strokeStyle = ink; g.lineWidth = lw * scale;
    for (const s of strokes) {
      g.beginPath(); const p = (i) => [(s[i][0] - offX) * scale, (s[i][1] - offY) * scale];
      if (s.length === 1) { const [x, y] = p(0); g.arc(x, y, g.lineWidth / 2, 0, 7); g.fillStyle = ink; g.fill(); continue; }
      g.moveTo(...p(0));
      for (let i = 1; i < s.length - 1; i++) { const [x, y] = p(i), [nx, ny] = p(i + 1); g.quadraticCurveTo(x, y, (x + nx) / 2, (y + ny) / 2); }
      g.lineTo(...p(s.length - 1)); g.stroke();
    }
  }
  function drawPad() { const g = pad.getContext('2d'); g.clearRect(0, 0, pad.width, pad.height); paint(g, pad.width / pad.getBoundingClientRect().width); }
  function padExport() {
    if (!strokes.length) return setSignature(null);
    const pts = strokes.flat(); const xs = pts.map((p) => p[0]), ys = pts.map((p) => p[1]);
    const x0 = Math.min(...xs) - 4, y0 = Math.min(...ys) - 4; const sc = 4;
    const cv = document.createElement('canvas'); cv.width = (Math.max(...xs) - x0 + 4) * sc; cv.height = (Math.max(...ys) - y0 + 4) * sc;
    paint(cv.getContext('2d'), sc, x0, y0); setSignature(trim(cv, 8));
  }
  const ptOf = (e) => { const r = pad.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
  pad.onpointerdown = (e) => { pad.setPointerCapture(e.pointerId); cur = [ptOf(e)]; strokes.push(cur); drawPad(); };
  pad.onpointermove = (e) => { if (!cur) return; for (const ev of e.getCoalescedEvents ? e.getCoalescedEvents() : [e]) cur.push(ptOf(ev)); drawPad(); };
  pad.onpointerup = pad.onpointercancel = () => { if (cur) { cur = null; padExport(); } };
  $('padClear').onclick = () => { strokes = []; drawPad(); setSignature(null); };
  $('padUndo').onclick = () => { strokes.pop(); drawPad(); padExport(); };
  $('inks').onclick = (e) => { const c = e.target.dataset.c; if (!c) return; ink = c; for (const b of $('inks').children) b.setAttribute('aria-pressed', b.dataset.c === c); drawPad(); if (strokes.length) padExport(); };

  // ---------- type ----------
  const FONTS = ['Great Vibes', 'Dancing Script', 'Allura']; let font = FONTS[0];
  function fontButtons() {
    const t = $('typed').value || 'Your Name';
    $('fontList').innerHTML = FONTS.map((f) => `<button type="button" data-f="${esc(f)}" aria-pressed="${f === font}" style="font-family:'${esc(f)}',cursive">${esc(t)}</button>`).join('');
  }
  async function typeExport() {
    const t = $('typed').value.trim(); if (!t) return setSignature(null);
    try { await document.fonts.load(`120px "${font}"`); } catch (e) { /* offline: browser falls back to a cursive font */ }
    const cv = document.createElement('canvas'); const g = cv.getContext('2d'); const f = `120px "${font}", cursive`;
    g.font = f; cv.width = Math.ceil(g.measureText(t).width + 80); cv.height = 220;
    g.font = f; g.fillStyle = ink; g.textBaseline = 'middle'; g.fillText(t, 40, 110);
    setSignature(trim(cv, 8));
  }
  $('typed').oninput = () => { fontButtons(); typeExport(); };
  $('fontList').onclick = (e) => { const b = e.target.closest('button'); if (!b) return; font = b.dataset.f; fontButtons(); typeExport(); };

  // ---------- upload ----------
  async function uploadExport() {
    const f = $('upImg').files[0]; if (!f) return;
    const img = new Image(); img.src = URL.createObjectURL(f); await img.decode();
    const sc = Math.min(1, 1400 / img.width); const cv = document.createElement('canvas'); cv.width = img.width * sc; cv.height = img.height * sc;
    const g = cv.getContext('2d'); g.drawImage(img, 0, 0, cv.width, cv.height);
    if ($('upClean').checked) {
      const id = g.getImageData(0, 0, cv.width, cv.height); const d = id.data;
      for (let i = 0; i < d.length; i += 4) { const l = 0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2]; if (l > 185) d[i + 3] = 0; else if (l > 140) d[i + 3] = Math.round(d[i + 3] * (185 - l) / 45); }
      g.putImageData(id, 0, 0);
    }
    const t = trim(cv, 6); if (!t) throw new Error('No signature found in that image. Try turning off background removal.');
    setSignature(t);
  }
  $('upImg').onchange = () => uploadExport().catch((e) => toast(e.message, true));
  $('upClean').onchange = () => uploadExport().catch((e) => toast(e.message, true));

  // ---------- document ----------
  async function loadPdf(bytes, name, keepPage) {
    const lib = await pdfjs();
    if (S.doc) { try { S.doc.destroy(); } catch (e) { /* ignore */ } }
    S.doc = await lib.getDocument({ data: bytes.slice(), isEvalSupported: false }).promise;
    S.pdf = bytes; S.pdfName = name; S.pages = S.doc.numPages;
    S.page = keepPage ? Math.min(S.page, S.pages - 1) : 0; S.place = null;
    $('docName').textContent = name; $('drop').hidden = true; $('vbar').hidden = false; $('stage').hidden = false; $('vhint').hidden = false;
    await renderPage(); refresh();
  }
  async function pickPdf(f) {
    if (!f) return;
    if (!/\.pdf$/i.test(f.name) && f.type !== 'application/pdf') return toast('That is not a PDF file.', true);
    try { $('resultCard').hidden = true; await openBytes(await readFile(f), f.name); } catch (e) { console.error(e); toast('Could not open that PDF: ' + e.message, true); }
  }
  // Encrypted PDFs are decrypted to an unprotected working copy before signing.
  let pendingEnc = null;
  async function openBytes(bytes, name) {
    if (!C.isEncrypted(bytes)) return loadPdf(bytes, name);
    try { const plain = await C.decryptPdf(bytes, ''); await loadPdf(plain, name); toast('This PDF had restrictions. SignDesk opened an unrestricted copy to sign; your original is unchanged.'); }
    catch (e) { if (e.code !== 'PASSWORD') throw e; pendingEnc = { bytes, name }; showPw(true); }
  }
  function showPw(on, msg) { $('pwBox').hidden = !on; $('drop').hidden = on || !!S.pdf; if (msg) $('pwMsg').textContent = msg; if (on) { $('pdfPass').value = ''; $('pdfPass').focus(); } }
  $('pwGo').onclick = () => busy($('pwGo'), 'Unlocking…', async () => {
    try { const plain = await C.decryptPdf(pendingEnc.bytes, $('pdfPass').value); showPw(false); await loadPdf(plain, pendingEnc.name); pendingEnc = null; toast('Unlocked. The signed file will be an unprotected copy.'); }
    catch (e) { if (e.code === 'PASSWORD') { $('pwMsg').textContent = e.message; $('pdfPass').select(); } else throw e; }
  });
  $('pdfPass').onkeydown = (e) => { if (e.key === 'Enter') $('pwGo').click(); };
  $('pwCancel').onclick = () => { pendingEnc = null; showPw(false); $('pdfFile').value = ''; };
  $('pdfFile').onchange = (e) => pickPdf(e.target.files[0]);
  for (const [zone, cb] of [[$('drop'), pickPdf], [$('vdrop'), verifyFile]]) {
    zone.ondragover = (e) => { e.preventDefault(); zone.classList.add('over'); };
    zone.ondragleave = () => zone.classList.remove('over');
    zone.ondrop = (e) => { e.preventDefault(); zone.classList.remove('over'); cb(e.dataTransfer.files[0]); };
  }
  $('closeDoc').onclick = () => { S.pdf = null; S.doc = null; S.place = null; $('drop').hidden = false; $('vbar').hidden = true; $('stage').hidden = true; $('vhint').hidden = true; $('pdfFile').value = ''; refresh(); };
  $('prev').onclick = () => { if (S.page > 0) { S.page--; renderPage(); } };
  $('next').onclick = () => { if (S.page < S.pages - 1) { S.page++; renderPage(); } };

  async function renderPage() {
    if (!S.doc || $('view-sign').hidden) return;
    const page = await S.doc.getPage(S.page + 1);
    const avail = Math.max(280, $('stage').clientWidth - 40);
    const base = page.getViewport({ scale: 1 });
    const vp = page.getViewport({ scale: Math.min(1.6, avail / base.width) });
    const dpr = devicePixelRatio || 1; const cv = $('pageCanvas');
    if (S.task) { try { S.task.cancel(); } catch (e) { /* ignore */ } }
    cv.width = Math.floor(vp.width * dpr); cv.height = Math.floor(vp.height * dpr); cv.style.width = vp.width + 'px'; cv.style.height = vp.height + 'px';
    $('paper').style.width = vp.width + 'px'; $('paper').style.height = vp.height + 'px';
    S.vp = vp; S.rot = page.rotate; $('pgLbl').textContent = `${S.page + 1} / ${S.pages}`;
    $('prev').disabled = S.page === 0; $('next').disabled = S.page >= S.pages - 1;
    drawStamp();
    S.task = page.render({ canvas: cv, canvasContext: cv.getContext('2d'), viewport: vp, transform: dpr !== 1 ? [dpr, 0, 0, dpr, 0, 0] : null });
    try { await S.task.promise; } catch (e) { if (e.name !== 'RenderingCancelledException') throw e; }
  }
  let rT; addEventListener('resize', () => { clearTimeout(rT); rT = setTimeout(() => { renderPage(); sizePad(); }, 150); });

  // ---------- placement ----------
  let stamp = null;
  function cssRect(r) { const [a, b] = S.vp.convertToViewportPoint(r.x, r.y); const [c, d] = S.vp.convertToViewportPoint(r.x + r.w, r.y + r.h); return { left: Math.min(a, c), top: Math.min(b, d), w: Math.abs(c - a), h: Math.abs(d - b) }; }
  function pdfRect(c) { const [x1, y1] = S.vp.convertToPdfPoint(c.left, c.top + c.h); const [x2, y2] = S.vp.convertToPdfPoint(c.left + c.w, c.top); return { x: Math.min(x1, x2), y: Math.min(y1, y2), w: Math.abs(x2 - x1), h: Math.abs(y2 - y1) }; }
  function drawStamp() {
    if (stamp) { stamp.remove(); stamp = null; }
    if (!S.place || S.place.page !== S.page || !S.vp) return;
    const c = cssRect(S.place.rect);
    stamp = document.createElement('div'); stamp.className = 'stamp';
    Object.assign(stamp.style, { left: c.left + 'px', top: c.top + 'px', width: c.w + 'px', height: c.h + 'px' });
    const wide = c.w >= 2.2 * c.h; const showT = $('showText').checked;
    const name = S.id ? C.label(S.id.cert.subject) : 'Signer name';
    const fs = Math.max(6, Math.min(11, c.h * (wide ? 0.13 : 0.08)));
    stamp.style.flexDirection = wide ? 'row' : 'column';
    stamp.innerHTML = `<span class="tag">Signature · drag to move</span>` +
      (S.sigUrl ? `<img src="${S.sigUrl}" alt="" style="flex:1 1 0;min-height:0;${showT && wide ? 'width:46%;flex:none' : ''}">` : '') +
      (showT ? `<div style="font:${fs}px/1.2 Helvetica,Arial,sans-serif;color:#1F4E78;padding:2px 3px;${wide ? 'align-self:center' : ''};overflow:hidden">Digitally signed by ${esc(name)}<br>Date: ${esc(C.localStamp(new Date()))}${$('reason').value ? '<br>Reason: ' + esc($('reason').value) : ''}${$('loc').value.trim() ? '<br>Location: ' + esc($('loc').value.trim()) : ''}</div>` : '') +
      `<span class="grip" aria-label="Resize"></span>`;
    $('paper').appendChild(stamp);
    let mode = null, sx, sy, start;
    stamp.onpointerdown = (e) => { e.stopPropagation(); stamp.setPointerCapture(e.pointerId); mode = e.target.classList.contains('grip') ? 'size' : 'move'; sx = e.clientX; sy = e.clientY; start = cssRect(S.place.rect); };
    stamp.onpointermove = (e) => {
      if (!mode) return; const dx = e.clientX - sx, dy = e.clientY - sy; const W = S.vp.width, H = S.vp.height; const n = { ...start };
      if (mode === 'move') { n.left = Math.min(Math.max(0, start.left + dx), W - start.w); n.top = Math.min(Math.max(0, start.top + dy), H - start.h); }
      else { n.w = Math.min(Math.max(40, start.w + dx), W - start.left); n.h = Math.min(Math.max(20, start.h + dy), H - start.top); }
      S.place.rect = pdfRect(n); Object.assign(stamp.style, { left: n.left + 'px', top: n.top + 'px', width: n.w + 'px', height: n.h + 'px' });
    };
    stamp.onpointerup = stamp.onpointercancel = () => { if (mode) { mode = null; drawStamp(); } };
  }
  $('paper').onclick = (e) => {
    if (e.target.closest('.stamp') || !S.vp) return;
    const r = $('paper').getBoundingClientRect(); const cx = e.clientX - r.left, cy = e.clientY - r.top;
    const [px, py] = S.vp.convertToPdfPoint(cx, cy);
    let w = 240, h = 90;
    if (S.sigPng && !$('showText').checked) { const im = new Image(); im.src = S.sigUrl; const a = (im.naturalWidth / im.naturalHeight) || 2.5; h = Math.max(30, Math.min(90, w / a)); }
    const rect = { x: px - w / 2, y: py - h / 2, w, h };
    S.place = { page: S.page, rect };
    const c = cssRect(rect); c.left = Math.min(Math.max(0, c.left), S.vp.width - c.w); c.top = Math.min(Math.max(0, c.top), S.vp.height - c.h); S.place.rect = pdfRect(c);
    drawStamp(); refresh();
  };
  for (const id of ['showText', 'reason', 'loc']) $(id).addEventListener('change', drawStamp);

  // ---------- running programs (desktop app) ----------
  // Runs a program with an argument list and no shell, so nothing in the arguments is ever parsed as a command.
  function runFile(cmd, args) {
    return new Promise((resolve, reject) => {
      const p = desktop.childProcess.spawn(cmd, args); let stdout = '', stderr = '';
      p.stdout.on('data', (d) => { stdout += d; }); p.stderr.on('data', (d) => { stderr += d; });
      p.on('error', reject); p.on('close', (code) => resolve({ code, stdout, stderr }));
    });
  }

  // ---------- timestamps ----------
  function tsaTransport(url) {
    if (!C.isAllowedTsa(url)) throw new Error('That timestamp server is not on SignDesk\'s list.');
    return async (req) => {
      if (desktop?.childProcess && await canWriteDisk()) {
        const tmp = await desktop.os.tmpdir(); const q = `${tmp}/signdesk-${Date.now()}.tsq`; const r = q.replace(/\.tsq$/, '.tsr');
        await desktop.fs.writeFile(q, req);
        const res = await runFile('/usr/bin/curl', C.curlArgs(url, q, r));
        if (res.code !== 0) { desktop.fs.rm(q).catch(() => {}); throw new Error('The timestamp server did not answer (' + (res.stderr || 'code ' + res.code).trim() + '). Check your internet connection or pick another server.'); }
        const b = await desktop.fs.readFile(r); desktop.fs.rm(q).catch(() => {}); desktop.fs.rm(r).catch(() => {}); return b;
      }
      let resp;
      try { resp = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/timestamp-query' }, body: req }); }
      catch (e) { throw new Error('This window cannot reach timestamp servers. Use the installed Mac app, or untick "Add a trusted timestamp".'); }
      if (!resp.ok) throw new Error('Timestamp server error ' + resp.status);
      return new Uint8Array(await resp.arrayBuffer());
    };
  }
  $('tsOn').onchange = () => store.set('ts', $('tsOn').checked);
  $('tsaUrl').onchange = () => store.set('tsa', C.isAllowedTsa($('tsaUrl').value) ? $('tsaUrl').value : null);

  // ---------- sign ----------
  async function sign(visible) {
    if (visible && !S.sigPng && !$('showText').checked) throw new Error('Add a signature, or tick "Add signer name and date", before placing a visible stamp.');
    await canWriteDisk();
    const when = new Date();
    const res = await C.signPdf(S.pdf, {
      identity: S.id, page: visible ? S.place.page : 0, rect: visible ? S.place.rect : null, png: visible ? S.sigPng : null,
      showText: $('showText').checked, reason: $('reason').value, location: $('loc').value.trim(), contact: $('contact').value.trim(), when,
      timestamp: $('tsOn').checked ? tsaTransport($('tsaUrl').value) : null,
    });
    const name = S.pdfName.replace(/(-signed)?\.pdf$/i, '') + '-signed.pdf';
    const c = S.id.cert;
    S.last = { ...res, name, when, signer: C.label(c.subject), path: null };
    try { S.last.path = await saveFile(res.pdf, name); } catch (e) { toast(e.message + ' Use "Save again" to retry.', true); }
    $('showBtn').hidden = !S.last.path;
    const rows = [['File', name], ['Signed by', C.label(c.subject) + (c.subject.O ? ', ' + c.subject.O : '')], ['Time', fmtTime(when) + ($('tsOn').checked ? ' (timestamped)' : '')], ['Field', res.field], ['Original SHA-256', res.originalSha256], ['Signed SHA-256', res.signedSha256]];
    $('resultKv').innerHTML = rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd${/SHA/.test(k) ? ' class="fp"' : ''}>${esc(v)}</dd>`).join('');
    $('resultCard').hidden = false;
    await loadPdf(res.pdf, name, true);
    if (S.last.path || !desktop?.fs) toast('Signed. ' + (S.last.path ? 'Saved to ' + S.last.path + '. ' : '') + 'You can add another signature to it now.');
  }
  $('signBtn').onclick = () => busy($('signBtn'), 'Signing…', () => sign(true));
  $('invisible').onclick = () => busy($('invisible'), 'Signing…', () => sign(false));
  $('dlAgain').onclick = () => S.last && busy($('dlAgain'), 'Saving…', async () => { S.last.path = await saveFile(S.last.pdf, S.last.name) || S.last.path; $('showBtn').hidden = !S.last.path; });
  $('showBtn').onclick = () => S.last?.path && desktop?.shell.showItemInFolder(S.last.path).catch((e) => toast(e.message, true));
  $('copyAudit').onclick = async () => {
    const l = S.last, c = S.id && S.id.cert; if (!l) return;
    const txt = [`Document: ${l.name}`, `Signed by: ${l.signer}${c && c.subject.O ? ' (' + c.subject.O + ')' : ''}`, c ? `Certificate SHA-256: ${c.sha256}` : '', `Signed at: ${fmtTime(l.when)}`,
      $('reason').value ? `Reason: ${$('reason').value}` : '', $('loc').value ? `Location: ${$('loc').value}` : '', `Signature field: ${l.field}`, `Original file SHA-256: ${l.originalSha256}`, `Signed file SHA-256: ${l.signedSha256}`].filter(Boolean).join('\n');
    try { await navigator.clipboard.writeText(txt); } catch (e) { const t = document.createElement('textarea'); t.value = txt; document.body.appendChild(t); t.select(); document.execCommand('copy'); t.remove(); }
    toast('Audit record copied.');
  };
  $('goVerify').onclick = () => { showTab('verify'); if (S.last) runVerify(S.last.pdf, S.last.name); };

  // ---------- trust store ----------
  let sysRoots = null;
  const b64 = (u) => { let x = ''; for (let i = 0; i < u.length; i += 0x8000) x += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(x); };
  async function userAnchors() { return (await Promise.all((store.get('trust') || []).map((t) => C.parseCert(b64u8(t.der)).catch(() => null)))).filter(Boolean); }
  async function systemRoots() {
    if (sysRoots) return sysRoots;
    if (!desktop?.childProcess || !(await canWriteDisk())) return [];
    try {
      const res = await runFile('/usr/bin/security', ['find-certificate', '-a', '-p', '/System/Library/Keychains/SystemRootCertificates.keychain']);
      sysRoots = res.code === 0 ? await C.readCerts(new TextEncoder().encode(res.stdout)) : [];
    } catch (e) { sysRoots = []; }
    return sysRoots;
  }
  async function addTrust(certs) {
    const t = store.get('trust') || [];
    for (const c of certs) if (!t.some((x) => x.fp === c.sha256)) t.push({ fp: c.sha256, cn: C.label(c.subject), der: b64(c.der) });
    store.set('trust', t); await renderTrust();
  }
  async function renderTrust() {
    const t = store.get('trust') || [];
    $('trustSummary').textContent = `${t.length} added by you` + (sysRoots ? ` · ${sysRoots.length} macOS system roots` : desktop?.childProcess ? ' · macOS system roots load when you verify' : ' · install the Mac app to also use the macOS system roots');
    $('trustList').innerHTML = t.map((x) => `<div class="row" style="padding:6px 0;border-top:1px solid var(--line)"><div><b>${esc(x.cn)}</b><div class="fp">${esc(x.fp)}</div></div><button class="link" style="flex:none" data-rm="${esc(x.fp)}">Remove</button></div>`).join('');
  }
  $('trustList').onclick = (e) => { const b = e.target.closest('[data-rm]'); if (!b) return; store.set('trust', (store.get('trust') || []).filter((x) => x.fp !== b.dataset.rm)); renderTrust(); if (lastV) runVerify(...lastV); };
  // Nothing joins the trusted list without a look at what it is and a second click.
  let pendingTrust = null;
  function askTrust(certs) {
    pendingTrust = certs;
    const now = new Date();
    $('trustConfirmTitle').textContent = certs.length > 1 ? `Trust these ${certs.length} certificates?` : 'Trust this certificate?';
    $('trustConfirmBody').innerHTML = certs.map((c) => {
      const kind = c.ca ? (c.selfSigned ? 'Root certificate authority: everything it issues will be trusted' : 'Intermediate certificate authority: everything it issues will be trusted') : 'Signer certificate';
      const exp = c.notAfter < now ? ' <span class="badge warn">Expired</span>' : c.notBefore > now ? ' <span class="badge warn">Not valid yet</span>' : '';
      return `<dl class="kv"><dt>Name</dt><dd>${esc(C.label(c.subject))}${c.subject.O ? ', ' + esc(c.subject.O) : ''}</dd><dt>Issued by</dt><dd>${esc(C.label(c.issuer))}${c.selfSigned ? ' (self-signed)' : ''}</dd>` +
        `<dt>Type</dt><dd>${esc(kind)}</dd><dt>Valid</dt><dd>${esc(fmtDate(c.notBefore))} to ${esc(fmtDate(c.notAfter))}${exp}</dd><dt>SHA-256</dt><dd class="fp">${esc(c.sha256)}</dd></dl>`;
    }).join('');
    $('trustConfirm').hidden = false; $('trustConfirm').scrollIntoView({ block: 'nearest' }); $('trustNo').focus();
  }
  function closeTrust() { pendingTrust = null; $('trustConfirm').hidden = true; }
  $('trustNo').onclick = closeTrust;
  $('trustYes').onclick = async () => {
    const certs = pendingTrust; closeTrust(); if (!certs) return;
    await addTrust(certs); toast(certs.length > 1 ? `Added ${certs.length} certificates to your trusted list.` : `"${C.label(certs[0].subject)}" added to your trusted certificates.`);
    if (lastV) runVerify(...lastV);
  };
  $('trustFile').onchange = async (e) => {
    try { const all = []; for (const f of e.target.files) all.push(...(await C.readCerts(await readFile(f)))); if (!all.length) throw new Error('No certificate found in that file.'); askTrust(all); }
    catch (err) { toast(err.message, true); } e.target.value = '';
  };

  // ---------- verify ----------
  $('vFile').onchange = (e) => verifyFile(e.target.files[0]);
  async function verifyFile(f) { if (!f) return; try { await runVerify(await readFile(f), f.name); } catch (e) { toast(e.message, true); } }
  let lastV = null, vCerts = {};
  async function runVerify(bytes, name) {
    lastV = [bytes, name];
    $('vOut').innerHTML = '<p class="muted">Checking…</p>';
    const anchors = [...(await userAnchors()), ...(await systemRoots())]; renderTrust();
    const v = await C.verifyPdf(bytes, { anchors }); vCerts = {};
    if (!v.count) { $('vOut').innerHTML = `<div class="sig bad"><h3>${esc(name)}</h3><div class="st">No digital signatures found in this file.</div><p class="muted">A picture of a signature without a certificate is not a digital signature.</p></div>`; return; }
    const changeText = (lc) => {
      const parts = [];
      if (lc.pagesChanged.length) parts.push(`content of page${lc.pagesChanged.length > 1 ? 's' : ''} ${lc.pagesChanged.join(', ')} changed`);
      if (lc.pagesAdded) parts.push(`${lc.pagesAdded} page${lc.pagesAdded > 1 ? 's' : ''} added`);
      if (lc.pagesRemoved) parts.push(`${lc.pagesRemoved} page${lc.pagesRemoved > 1 ? 's' : ''} removed`);
      if (lc.annotationsAdded || lc.annotationsChanged || lc.annotationsRemoved) parts.push(`annotations: ${lc.annotationsAdded} added, ${lc.annotationsChanged} changed, ${lc.annotationsRemoved} removed`);
      if (lc.signaturesChanged) parts.push(`the details of ${lc.signaturesChanged} existing signature${lc.signaturesChanged > 1 ? 's were' : ' was'} rewritten`);
      if (lc.fieldsChanged.length) parts.push(`form field${lc.fieldsChanged.length > 1 ? 's' : ''} ${lc.fieldsChanged.slice(0, 5).map((f) => '"' + f + '"').join(', ')}${lc.fieldsChanged.length > 5 ? ' and more' : ''} filled in or changed`);
      if (lc.documentChanged) parts.push('document-level settings, actions or attachments changed');
      return parts.join('; ');
    };
    const banners = v.warnings.map((w) => `<div class="sig bad" role="alert"><h3>Possible forgery attempt</h3><div class="st">${esc(w)}</div></div>`);
    const lastOk = v.signatures.filter((x) => !x.error).pop();
    if (v.unsignedTail > 0 && lastOk) {
      const lc = lastOk.laterChanges; const benign = lc && lc.comparable && lc.onlySignatures;
      banners.push(`<div class="sig ${benign ? 'warn' : 'bad'}" role="alert"><h3>${v.unsignedTail} bytes after the last signature are not signed</h3><div class="st">${benign
        ? 'They add no visible change to the signed pages, annotations or form fields.'
        : 'What this file shows may not be what was signed. See the changes listed under each signature.'}</div></div>`);
    }
    const html = v.signatures.map((s, i) => {
      let cls = 'ok', st; const notes = [];
      const trusted = s.chain && s.chain.trusted;
      if (s.error) { cls = 'bad'; st = 'Could not check this signature: ' + s.error; }
      else if (!s.signatureValid || !s.integrity) { cls = 'bad'; st = 'Invalid: the signed content was changed, or the signature is damaged.'; }
      else {
        st = trusted ? 'Valid and trusted.' : 'Valid signature, but the signer is not confirmed.';
        if (!trusted) { cls = 'warn'; notes.push(...(s.chain ? s.chain.problems : [])); }
        notes.push(...(s.problems || []));
        const lc = s.laterChanges;
        if (s.coversWholeFile) notes.unshift('The document has not changed since this signature.');
        else if (lc && lc.comparable && lc.onlySignatures) notes.unshift(`Only signatures${lc.signaturesAdded ? '' : ' or validation data'} were added after this one. The signed pages, annotations and form fields are unchanged.`);
        else if (lc && lc.comparable) {
          const pagesHit = lc.pagesChanged.length || lc.pagesAdded || lc.pagesRemoved;
          cls = pagesHit ? 'bad' : 'warn';
          st = (pagesHit ? 'Signature is valid for an earlier version, but the pages were changed after signing.' : 'Signature is valid, but the document was changed after signing.') + (trusted ? ' The signer is trusted.' : '');
          notes.unshift('Changed after this signature: ' + changeText(lc) + '.');
        } else { cls = 'warn'; notes.unshift(`${s.appendedBytes} bytes were added after signing and could not be compared${lc && lc.error ? ' (' + lc.error + ')' : ''}. Open it in Acrobat to see what changed.`); }
      }
      const c = s.cert; if (c) vCerts[c.sha256] = c;
      const ts = s.timestamp;
      const tsLine = s.docTimestamp ? null : !ts ? 'None, so the certificate was checked at the current time.'
        : !ts.valid ? 'Present but invalid' + (ts.error ? ': ' + ts.error : '')
        : ts.trusted ? `${fmtTime(ts.time)} from ${ts.tsa} (trusted)`
        : `${fmtTime(ts.time)} from ${ts.tsa} (authority not trusted, so this time was not used)`;
      const top = s.chain && s.chain.chain[s.chain.chain.length - 1];
      if (top) vCerts[top.sha256] = top;
      const claimed = s.signingTime || s.claimedTime;
      const checkedAt = s.timeSource === 'timestamp' ? `${fmtTime(s.validationTime)}, the trusted timestamp time` : 'Now, because there is no trusted timestamp';
      const rows = c ? [['Signer', C.label(c.subject)], ['Organisation', c.subject.O], ['Email', c.subject.E],
        s.timeSource === 'timestamp' ? ['Signed at', fmtTime(s.validationTime)] : ['Signed at (claimed)', claimed ? fmtTime(claimed) + ', from the signer\'s own computer' : ''],
        ['Certificate checked', checkedAt], ['Timestamp', tsLine], ['Reason', s.reason], ['Location', s.location],
        ['Chain', s.chain ? s.chain.chain.map((x) => C.label(x.subject)).join(' → ') : ''], ['Certificate', `${fmtDate(c.notBefore)} to ${fmtDate(c.notAfter)}`],
        ['Algorithm', `${s.hash} with ${s.algo ? { pkcs1: 'RSA', pss: 'RSA-PSS', ecdsa: 'ECDSA' }[s.algo.type] : c.keyType}`], ['Format', s.subFilter]] : [['Signer name', s.name]];
      const yours = (store.get('trust') || []).map((x) => x.fp);
      const btns = c && !s.error ? [
        !trusted && !yours.includes(c.sha256) ? `<button class="link" data-trust="${esc(c.sha256)}">Trust this signer's certificate…</button>` : '',
        !trusted && top && top !== c && top.selfSigned ? `<button class="link" data-trust="${esc(top.sha256)}">Trust root "${esc(C.label(top.subject))}"…</button>` : '',
      ].join(' ') : '';
      const notValid = s.certValidAtValidationTime === false ? `<span class="badge warn">Certificate not valid ${s.timeSource === 'timestamp' ? 'at the timestamp time' : 'now'}</span>` : '';
      return `<div class="sig ${cls}"><h3>${esc(s.docTimestamp ? 'Document timestamp' : 'Signature ' + (i + 1))}${c ? ' — ' + esc(C.label(c.subject)) : ''}</h3><div class="st">${esc(st)}</div>
        ${notes.length ? `<ul style="margin:0 0 10px;padding-left:18px">${notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>` : ''}
        <dl class="kv">${rows.filter((r) => r[1]).map(([k, val]) => `<dt>${esc(k)}</dt><dd>${esc(val)}</dd>`).join('')}${c ? `<dt>Fingerprint</dt><dd class="fp">${esc(c.sha256)}</dd>` : ''}</dl>
        <div>${c && c.selfSigned ? '<span class="badge warn">Self-signed certificate</span>' : ''}${notValid}</div>${btns}</div>`;
    }).join('');
    $('vOut').innerHTML = `<p class="muted">${esc(name)} · ${v.count} signature${v.count > 1 ? 's' : ''} · file SHA-256 <span class="fp">${esc(v.sha256)}</span></p>` + banners.join('') + html;
  }
  $('vOut').onclick = (e) => { const b = e.target.closest('[data-trust]'); if (!b) return; const c = vCerts[b.dataset.trust]; if (c) askTrust([c]); };

  // ---------- state ----------
  function refresh() {
    const ready = !!(S.id && S.pdf);
    $('signBtn').disabled = !(ready && S.place); $('invisible').disabled = !ready;
    $('n1').className = 'n' + (S.id ? ' done' : ''); $('n2').className = 'n' + (S.sigPng ? ' done' : '');
    $('whoDot').className = 'dot' + (S.id ? ' on' : '');
    $('whoText').innerHTML = S.id ? 'Signing as <b>' + esc(C.label(S.id.cert.subject)) + '</b>' : 'No signing certificate loaded';
    $('signHint').textContent = !S.id ? 'Start by opening or creating your signing certificate.' : !S.pdf ? 'Now open the PDF you want to sign.' : !S.place ? 'Click on the page where the signature should go.' : 'Ready. Signing saves a new copy; your original file is left as it is.';
    if (stamp && S.place) drawStamp();
  }

  // ---------- start ----------
  const saved = store.get('sig');
  showForget();
  if (saved) { $('remember').checked = true; const im = new Image(); im.onload = () => { const cv = document.createElement('canvas'); cv.width = im.width; cv.height = im.height; cv.getContext('2d').drawImage(im, 0, 0); setSignature(cv); }; im.src = saved; }
  for (const k of ['loc', 'contact']) { const v = store.get(k); if (v) $(k).value = v; $(k).addEventListener('change', () => store.set(k, $(k).value)); }
  if (store.get('ts')) $('tsOn').checked = true; const tsa = store.get('tsa'); if (C.isAllowedTsa(tsa)) $('tsaUrl').value = tsa; else if (tsa) store.set('tsa', null);
  $('tsHint').textContent = '(needs the Mac app or internet access)';
  fontButtons(); sizePad(); refresh(); renderTrust(); setupHost().then(renderTrust);
  if (!window.isSecureContext && location.protocol !== 'file:') toast('Open this page over https or as a local file: browser cryptography needs a secure context.', true);
}
