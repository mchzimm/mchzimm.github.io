// EntityC: static, password-gated, client-side encrypted folder.
// Content key (CEK, random 256-bit) encrypts the manifest and every file with AES-256-GCM.
// Each password slot wraps the CEK with a key derived via PBKDF2-SHA256 (600k iterations).
// Nothing is ever written to browser storage; CEK and passwords live in memory only.

const ITER = 600000;
const MIN_PW = 16;
const IDLE_MS = 1000;
const enc = new TextEncoder();
const dec = new TextDecoder();
const app = document.getElementById('app');

const state = {
  doc: null,          // parsed keyslots.json
  cek: null,          // CryptoKey (memory only)
  admin: false,
  slotName: null,
  session: null,
  nodes: new Map(),   // id -> manifest node
  root: null,
  dirty: false,
  viewer: null,       // open viewer handle
};

// ---------- helpers ----------
function el(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k in e) e[k] = v;
    else e.setAttribute(k, v);
  }
  for (const k of kids) if (k != null) e.append(k);
  return e;
}
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
function b64(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
  return btoa(s);
}
function unb64(s) { const b = atob(s); const u = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; }
const today = () => new Date().toISOString().slice(0, 10);
const busy = (on) => { document.body.dataset.busy = on ? '1' : ''; };

async function fetchFresh(path) {
  return fetch(`${path}?t=${Date.now()}`, { cache: 'no-store', credentials: 'omit' });
}

// ---------- crypto ----------
async function deriveKek(password, salt, iterations) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    base, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
}
const slotAad = (name) => enc.encode('EntityC-slot:' + name);

async function unwrapSlot(slot, password) {
  const kek = await deriveKek(password, unb64(slot.salt), slot.iterations);
  return crypto.subtle.unwrapKey('raw', unb64(slot.wrapped), kek,
    { name: 'AES-GCM', iv: unb64(slot.iv), additionalData: slotAad(slot.name) },
    { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
}

async function makeSlot(name, password, cek, admin) {
  const salt = rand(16), iv = rand(12);
  const kek = await deriveKek(password, salt, ITER);
  const wrapped = new Uint8Array(await crypto.subtle.wrapKey('raw', cek, kek,
    { name: 'AES-GCM', iv, additionalData: slotAad(name) }));
  return { name, admin, created: today(), last_access: '-', kdf: 'PBKDF2-SHA256',
    iterations: ITER, salt: b64(salt), iv: b64(iv), wrapped: b64(wrapped) };
}

async function sealBytes(cek, bytes, aad) {
  const iv = rand(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, cek, bytes));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12);
  return out;
}
async function openBytes(cek, blob, aad) {
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: blob.subarray(0, 12), additionalData: enc.encode(aad) }, cek, blob.subarray(12)));
}

async function fingerprint(slot) {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', unb64(slot.wrapped)));
  return hex(d.subarray(0, 8));
}

function keyslotsJson() {
  return JSON.stringify({ format: 'EntityC-keyslots-1', slots: state.doc.slots }, null, 2) + '\n';
}

// ---------- hash routing ----------
function parseHash() {
  const p = new URLSearchParams(location.hash.slice(1));
  return { s: p.get('s'), p: p.get('p'), f: p.get('f') };
}
function go(p, f) {
  const q = new URLSearchParams({ s: state.session, p });
  if (f) q.set('f', f);
  location.hash = q.toString();
}

function lock() {
  closeViewer();
  state.cek = null; state.admin = false; state.slotName = null; state.session = null;
  state.nodes = new Map(); state.root = null;
  history.replaceState(null, '', location.pathname);
  showLogin();
}

async function route() {
  if (!state.doc) return;
  if (!state.cek) { if (state.doc.slots.length) showLogin(); return; }
  const h = parseHash();
  if (h.s !== state.session) { lock(); return; }
  let dir = state.nodes.get(h.p);
  if (!dir || dir.type !== 'dir') dir = state.root;
  renderDir(dir);
  const f = h.f && state.nodes.get(h.f);
  if (f && f.type === 'file') { if (!state.viewer || state.viewer.id !== f.id) openViewer(f, dir); }
  else closeViewer();
}
window.addEventListener('hashchange', route);

// ---------- boot ----------
async function boot() {
  let r;
  try { r = await fetchFresh('keyslots.json'); } catch { app.replaceChildren(el('p', { class: 'muted' }, 'offline')); return; }
  if (r.status === 404) { state.doc = { slots: [] }; showSetup(); return; }
  if (!r.ok) { app.replaceChildren(el('p', { class: 'muted' }, `unavailable (HTTP ${r.status})`)); return; }
  state.doc = await r.json();
  if (!Array.isArray(state.doc.slots) || state.doc.slots.length === 0) { state.doc = { slots: [] }; showSetup(); return; }
  for (const s of state.doc.slots) s.last_access = s.last_access || '-';
  showLogin();
}

// ---------- login ----------
function showLogin() {
  const input = el('input', { type: 'password', class: 'login', autocomplete: 'off', spellcheck: false });
  input.setAttribute('aria-label', 'password');
  let working = false;
  input.addEventListener('keydown', async (e) => {
    if (e.key !== 'Enter' || working) return;
    e.preventDefault();
    const pw = input.value;
    input.value = '';
    if (!pw) return;
    working = true; busy(true);
    try { await unlock(pw); } finally { working = false; busy(false); }
  });
  app.replaceChildren(input);
  input.focus();
}

async function unlock(pw) {
  const slots = state.doc.slots;
  const results = await Promise.allSettled(slots.map((s) => unwrapSlot(s, pw)));
  const i = results.findIndex((r) => r.status === 'fulfilled');
  if (i < 0) return false;
  const cek = results[i].value;
  let manifest;
  try {
    const r = await fetchFresh('data/manifest.bin');
    if (!r.ok) throw new Error('manifest HTTP ' + r.status);
    manifest = JSON.parse(dec.decode(await openBytes(cek, new Uint8Array(await r.arrayBuffer()), 'manifest')));
  } catch (err) {
    app.replaceChildren(el('p', { class: 'muted' }, 'content not published yet'));
    return false;
  }
  state.cek = cek;
  state.slotName = slots[i].name;
  state.admin = !!slots[i].admin;
  slots[i].last_access = today(); // in memory; persisted only when an admin saves
  state.root = manifest.root;
  state.nodes = new Map();
  (function walk(n, parent) { n.parent = parent; state.nodes.set(n.id, n); (n.children || []).forEach((c) => walk(c, n.id)); })(state.root, null);
  state.session = hex(rand(16));
  go(state.root.id);
  return true;
}

// ---------- listing ----------
function renderDir(dir) {
  const crumbs = [];
  for (let n = dir; n; n = n.parent ? state.nodes.get(n.parent) : null) crumbs.unshift(n);
  const bar = el('div', { class: 'bar' },
    state.admin ? el('button', { id: 'btn-passwords', onclick: openPasswords }, 'passwords') : null,
    el('button', { id: 'btn-lock', onclick: lock }, 'lock'),
    el('nav', { class: 'crumbs' }, ...crumbs.flatMap((n, i) => [
      i ? el('span', {}, '/') : null,
      el('button', { class: 'crumb', onclick: () => go(n.id) }, n.parent ? n.name : 'EntityC'),
    ])));
  const kids = [...(dir.children || [])].sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : a.type === 'dir' ? -1 : 1));
  const list = el('ul', { class: 'list' },
    dir.parent ? el('li', {}, el('button', { class: 'entry dir up', onclick: () => go(dir.parent) }, '..')) : null,
    ...kids.map((n) => el('li', {}, el('button', {
      class: 'entry ' + n.type, onclick: () => (n.type === 'dir' ? go(n.id) : go(dir.id, n.id)),
    }, n.type === 'dir' ? n.name + '/' : n.name))));
  if (!kids.length) list.append(el('li', { class: 'muted' }, '(empty)'));
  app.replaceChildren(bar, list);
}

// ---------- viewer ----------
function closeViewer() {
  const v = state.viewer;
  if (!v) return;
  state.viewer = null;
  v.unload();
  document.removeEventListener('keydown', v.onKey, true);
  window.removeEventListener('blur', v.hide);
  v.root.remove();
}

function openViewer(file, dir) {
  closeViewer();
  const stage = el('div', { class: 'stage' });
  const cover = el('div', { class: 'cover' }, 'move mouse to view');
  const closeBtn = el('button', { class: 'close', title: 'close', onclick: () => go(dir.id) }, 'x');
  const panel = el('div', { class: 'panel' }, closeBtn, stage, cover);
  const root = el('div', { class: 'overlay', id: 'viewer' }, panel);
  let timer = 0, pdfTask = null, pdfDoc = null, buffer = null, gen = 0;
  const urls = [];
  const hide = () => { clearTimeout(timer); stage.classList.remove('show'); cover.classList.remove('off'); };
  const show = () => {
    if (!stage.childNodes.length) return;
    stage.classList.add('show'); cover.classList.add('off');
    clearTimeout(timer); timer = setTimeout(hide, IDLE_MS);
  };
  const unload = () => {
    gen++;
    hide();
    for (const c of stage.querySelectorAll('canvas')) { c.width = 0; c.height = 0; }
    stage.replaceChildren();
    if (buffer) { buffer.fill(0); buffer = null; }
    pdfDoc = null;
    if (pdfTask) { pdfTask.destroy(); pdfTask = null; } // destroys the document and its worker-side copy
    while (urls.length) URL.revokeObjectURL(urls.pop());
    cover.textContent = 'unloaded';
  };
  const onKey = (e) => {
    e.preventDefault(); e.stopPropagation();
    if (e.key === 'Escape') { go(dir.id); return; }
    unload();
  };
  panel.addEventListener('mousemove', show);
  panel.addEventListener('mouseleave', hide);
  window.addEventListener('blur', hide);
  document.addEventListener('keydown', onKey, true);
  state.viewer = { id: file.id, root, unload, onKey, hide };
  document.body.append(root);

  const my = gen;
  (async () => {
    const r = await fetchFresh('data/' + file.blob + '.bin');
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const plain = await openBytes(state.cek, new Uint8Array(await r.arrayBuffer()), 'blob:' + file.blob);
    if (my !== gen || state.viewer?.id !== file.id) { plain.fill(0); return; }
    buffer = plain;
    if (file.mime === 'application/pdf') {
      const pdfjs = await import('./lib/pdf.min.js');
      pdfjs.GlobalWorkerOptions.workerSrc = new URL('lib/pdf.worker.min.js', location.href).href;
      pdfTask = pdfjs.getDocument({ data: buffer.slice(), isEvalSupported: false, useSystemFonts: true,
        disableAutoFetch: true, disableStream: true, enableXfa: false });
      buffer.fill(0); buffer = null;
      const doc = await pdfTask.promise;
      if (my !== gen) return; // unload() already destroyed the loading task
      pdfDoc = doc;
      for (let i = 1; i <= doc.numPages; i++) {
        const page = await doc.getPage(i);
        if (my !== gen) return;
        const vp0 = page.getViewport({ scale: 1 });
        const scale = Math.min(2, (panel.clientWidth - 40) / vp0.width) * (window.devicePixelRatio || 1);
        const vp = page.getViewport({ scale });
        const c = el('canvas', { width: Math.floor(vp.width), height: Math.floor(vp.height) });
        c.style.width = Math.floor(vp.width / (window.devicePixelRatio || 1)) + 'px';
        stage.append(c);
        await page.render({ canvas: c, canvasContext: c.getContext('2d'), viewport: vp }).promise;
        page.cleanup();
      }
      root.dataset.rendered = '1';
    } else if (file.mime === 'text/markdown') {
      const html = window.DOMPurify.sanitize(window.marked.parse(dec.decode(buffer)), { USE_PROFILES: { html: true } });
      buffer.fill(0); buffer = null;
      stage.append(el('div', { class: 'md', innerHTML: html }));
      root.dataset.rendered = '1';
    } else {
      stage.append(el('pre', {}, dec.decode(buffer)));
      buffer.fill(0); buffer = null;
      root.dataset.rendered = '1';
    }
  })().catch(() => { if (my === gen) cover.textContent = 'cannot open file'; });
}

// ---------- downloads, zip, GitHub ----------
function download(name, bytes, type = 'application/octet-stream') {
  const url = URL.createObjectURL(new Blob([bytes], { type }));
  const a = el('a', { href: url, download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

const CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
const crc32 = (u8) => { let c = 0xffffffff; for (const b of u8) c = CRC[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };

function zip(files) { // [{path, bytes}] -> Uint8Array (store, no compression)
  const parts = [], central = []; let off = 0;
  for (const f of files) {
    const name = enc.encode(f.path), crc = crc32(f.bytes), n = f.bytes.length;
    const h = new DataView(new ArrayBuffer(30));
    h.setUint32(0, 0x04034b50, true); h.setUint16(4, 20, true); h.setUint16(8, 0, true);
    h.setUint16(12, 0x21, true); h.setUint32(14, crc, true); h.setUint32(18, n, true); h.setUint32(22, n, true);
    h.setUint16(26, name.length, true);
    parts.push(new Uint8Array(h.buffer), name, f.bytes);
    const c = new DataView(new ArrayBuffer(46));
    c.setUint32(0, 0x02014b50, true); c.setUint16(4, 20, true); c.setUint16(6, 20, true);
    c.setUint16(14, 0x21, true); c.setUint32(16, crc, true); c.setUint32(20, n, true); c.setUint32(24, n, true);
    c.setUint16(28, name.length, true); c.setUint32(42, off, true);
    central.push(new Uint8Array(c.buffer), name);
    off += 30 + name.length + n;
  }
  const csize = central.reduce((a, p) => a + p.length, 0);
  const e = new DataView(new ArrayBuffer(22));
  e.setUint32(0, 0x06054b50, true); e.setUint16(8, files.length, true); e.setUint16(10, files.length, true);
  e.setUint32(12, csize, true); e.setUint32(16, off, true);
  const all = [...parts, ...central, new Uint8Array(e.buffer)];
  const out = new Uint8Array(all.reduce((a, p) => a + p.length, 0));
  let o = 0; for (const p of all) { out.set(p, o); o += p.length; }
  return out;
}

function ghDefaults() {
  const host = location.hostname;
  const seg = location.pathname.split('/').filter(Boolean)[0] || 'EntityC';
  if (host.endsWith('.github.io')) return { repo: `${host.split('.')[0]}/${host}`, dir: seg };
  return { repo: '', dir: 'EntityC' };
}

// Commit files via the GitHub Contents API. Token stays in this closure only.
function ghPanel(getFiles, message) {
  const d = ghDefaults();
  const token = el('input', { type: 'password', placeholder: 'fine-grained GitHub token (optional, memory only)', autocomplete: 'off' });
  const repo = el('input', { value: d.repo, placeholder: 'owner/repo' });
  const branch = el('input', { value: 'main', placeholder: 'branch' });
  const dir = el('input', { value: d.dir, placeholder: 'folder in repo' });
  const status = el('span', { class: 'muted gh-status' });
  const btn = el('button', { class: 'gh-commit', onclick: async () => {
    const tok = token.value.trim(); token.value = '';
    if (!tok || !repo.value.includes('/')) { status.textContent = 'token and owner/repo required'; return; }
    btn.disabled = true;
    try {
      const files = await getFiles();
      let n = 0;
      for (const f of files) { // sequential: parallel PUTs to one branch conflict
        status.textContent = `committing ${++n}/${files.length}`;
        const path = `${dir.value.replace(/^\/+|\/+$/g, '')}/${f.path}`.replace(/^\//, '');
        const url = `https://api.github.com/repos/${repo.value.trim()}/contents/${path.split('/').map(encodeURIComponent).join('/')}`;
        const hdr = { Authorization: `Bearer ${tok}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
        const g = await fetch(`${url}?ref=${encodeURIComponent(branch.value)}`, { headers: hdr, cache: 'no-store' });
        const body = { message: `${message} (${f.path})`, content: b64(f.bytes), branch: branch.value };
        if (g.ok) body.sha = (await g.json()).sha;
        else if (g.status !== 404) throw new Error(`GET ${f.path}: HTTP ${g.status}`);
        const p = await fetch(url, { method: 'PUT', headers: { ...hdr, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        if (!p.ok) throw new Error(`PUT ${f.path}: HTTP ${p.status}`);
      }
      status.textContent = `committed ${files.length} file(s)`;
    } catch (err) { status.textContent = String(err.message || err); }
    finally { btn.disabled = false; }
  } }, 'commit via GitHub');
  return el('div', { class: 'gh' }, token, repo, branch, dir, el('div', {}, btn, ' ', status));
}

// ---------- first-run setup ----------
function makePdf(lines) {
  const esc = (s) => s.replace(/[\\()]/g, (m) => '\\' + m);
  const content = 'BT /F1 16 Tf 72 720 Td 22 TL\n' + lines.map((l) => `(${esc(l)}) Tj T*`).join('\n') + '\nET';
  const objs = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    `<< /Length ${content.length} >>\nstream\n${content}\nendstream`,
  ];
  let out = '%PDF-1.4\n'; const offs = [];
  objs.forEach((o, i) => { offs.push(out.length); out += `${i + 1} 0 obj\n${o}\nendobj\n`; });
  const x = out.length;
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n` + offs.map((o) => String(o).padStart(10, '0') + ' 00000 n \n').join('');
  out += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${x}\n%%EOF\n`;
  return enc.encode(out);
}

// Dummy samples: names and a check token are random per setup, so no sample name or token exists in source.
function dummySamples() {
  const r = () => hex(rand(3));
  const token = hex(rand(12));
  const id = () => hex(rand(8));
  const mdA = `# Sample note\n\nDummy content generated during setup.\n\n- check token: \`${token}\`\n- encrypted with the folder content key\n`;
  const mdB = `## Notes in a subfolder\n\nAnother dummy markdown file.\n\ncheck token: ${token}\n`;
  const pdf = makePdf(['EntityC sample PDF', 'Dummy content generated during setup.', 'check token: ' + token]);
  const root = { id: id(), type: 'dir', name: '', children: [
    { id: id(), type: 'file', name: `sample-${r()}.md`, mime: 'text/markdown', bytes: enc.encode(mdA) },
    { id: id(), type: 'file', name: `sample-${r()}.pdf`, mime: 'application/pdf', bytes: pdf },
    { id: id(), type: 'dir', name: `folder-${r()}`, children: [
      { id: id(), type: 'file', name: `notes-${r()}.md`, mime: 'text/markdown', bytes: enc.encode(mdB) },
    ] },
  ] };
  return root;
}

function showSetup() {
  const name = el('input', { value: 'admin', placeholder: 'admin name', autocomplete: 'off' });
  const pw1 = el('input', { type: 'password', placeholder: `admin password (min ${MIN_PW} chars)`, autocomplete: 'off', id: 'setup-pw' });
  const pw2 = el('input', { type: 'password', placeholder: 'repeat password', autocomplete: 'off', id: 'setup-pw2' });
  const msg = el('div', { class: 'err setup-msg' });
  const btn = el('button', { id: 'setup-go' }, 'set up');
  const box = el('div', { class: 'setup' },
    el('h2', {}, 'EntityC setup'),
    el('p', { class: 'muted' }, 'No password exists yet. Set the admin password. A new content key is generated, the built-in dummy samples are encrypted, and the files to publish are produced here.'),
    name, pw1, pw2, btn, msg);
  btn.addEventListener('click', async () => {
    msg.textContent = '';
    const n = name.value.trim(), a = pw1.value, b = pw2.value;
    if (!/^[\w.-]{1,64}$/.test(n)) { msg.textContent = 'name: letters, digits, _ . - (max 64)'; return; }
    if (a.length < MIN_PW) { msg.textContent = `password must be at least ${MIN_PW} characters`; return; }
    if (a !== b) { msg.textContent = 'passwords differ'; return; }
    pw1.value = ''; pw2.value = '';
    btn.disabled = true; busy(true);
    try {
      const cek = await crypto.subtle.importKey('raw', rand(32), { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
      const slot = await makeSlot(n, a, cek, true);
      const root = dummySamples();
      const files = [];
      const strip = async (node) => {
        if (node.type === 'dir') return { id: node.id, type: 'dir', name: node.name, children: await Promise.all(node.children.map(strip)) };
        const blob = hex(rand(16));
        files.push({ path: `data/${blob}.bin`, bytes: await sealBytes(cek, node.bytes, 'blob:' + blob) });
        return { id: node.id, type: 'file', name: node.name, mime: node.mime, size: node.bytes.length, blob };
      };
      const manifest = { format: 'EntityC-manifest-1', root: await strip(root) };
      files.unshift({ path: 'data/manifest.bin', bytes: await sealBytes(cek, enc.encode(JSON.stringify(manifest)), 'manifest') });
      state.doc = { slots: [slot] };
      // last: commits are sequential, so a partial failure never leaves a login without its manifest and files
      files.push({ path: 'keyslots.json', bytes: enc.encode(keyslotsJson()) });
      const z = zip(files);
      box.replaceChildren(
        el('h2', {}, 'EntityC setup done'),
        el('p', {}, `${files.length} files generated (keyslots.json, data/manifest.bin, ${files.length - 2} encrypted blobs). Unzip into the EntityC folder of the repo and commit, or commit them via GitHub below. Then reload this page and log in.`),
        el('button', { id: 'setup-download', onclick: () => download('EntityC-setup.zip', z, 'application/zip') }, 'download EntityC-setup.zip'),
        ghPanel(async () => files, 'EntityC: first-run setup'),
        el('p', { class: 'muted' }, 'Add real files later with tools/entityc.mjs (node).'));
    } catch (err) { msg.textContent = 'setup failed: ' + (err.message || err); btn.disabled = false; }
    finally { busy(false); }
  });
  app.replaceChildren(box);
}

// ---------- passwords overlay (admin) ----------
async function openPasswords() {
  if (!state.admin || document.getElementById('pw-overlay')) return;
  const lines = el('div', { class: 'pw-lines' });
  const name = el('input', { placeholder: 'name', autocomplete: 'off', id: 'pw-name' });
  const pass = el('input', { type: 'password', placeholder: `password (min ${MIN_PW})`, autocomplete: 'off', id: 'pw-pass' });
  const msg = el('div', { class: 'err pw-msg' });
  const create = el('button', { id: 'pw-create' }, 'create');
  const form = el('div', { class: 'pw-form', hidden: true }, name, pass, create, msg);
  const saveState = el('span', { class: 'muted pw-dirty' });
  const close = () => { root.remove(); document.removeEventListener('keydown', onKey, true); };
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  const root = el('div', { class: 'overlay', id: 'pw-overlay' }, el('div', { class: 'panel' },
    el('button', { class: 'close', title: 'close', onclick: close }, 'x'),
    el('div', { class: 'pw-top' },
      el('button', { id: 'pw-add', onclick: () => { form.hidden = !form.hidden; if (!form.hidden) name.focus(); } }, 'add'),
      el('button', { id: 'pw-save', onclick: () => { download('keyslots.json', enc.encode(keyslotsJson()), 'application/json'); state.dirty = false; refresh(); } }, 'save keyslots.json'),
      saveState),
    el('p', { class: 'muted' }, 'Deleting a password does not revoke anyone who already has the content key.'),
    el('div', { class: 'pw-body' }, lines, form),
    ghPanel(async () => { state.dirty = false; setTimeout(refresh); return [{ path: 'keyslots.json', bytes: enc.encode(keyslotsJson()) }]; }, 'EntityC: update keyslots')));
  async function refresh() {
    const slots = state.doc.slots;
    const rows = await Promise.all(slots.map(async (s) => el('div', { class: 'pw-line' },
      el('button', { class: 'pw-del', title: 'delete', onclick: () => {
        if (s.admin && slots.filter((x) => x.admin).length === 1) { msg.textContent = 'cannot delete the last admin'; form.hidden = false; return; }
        slots.splice(slots.indexOf(s), 1); state.dirty = true; refresh();
      } }, '-'),
      el('span', { class: 'pw-text' }, `${s.name} : ${await fingerprint(s)} : ${s.created} : ${s.last_access || '-'}`))));
    lines.replaceChildren(...rows);
    saveState.textContent = state.dirty ? 'unsaved changes' : '';
  }
  create.addEventListener('click', async () => {
    msg.textContent = '';
    const n = name.value.trim(), p = pass.value;
    if (!/^[\w.-]{1,64}$/.test(n)) { msg.textContent = 'name: letters, digits, _ . - (max 64)'; return; }
    if (state.doc.slots.some((s) => s.name === n)) { msg.textContent = 'name exists'; return; }
    if (p.length < MIN_PW) { msg.textContent = `min ${MIN_PW} characters`; return; }
    pass.value = '';
    create.disabled = true; busy(true);
    try {
      state.doc.slots.push(await makeSlot(n, p, state.cek, false));
      name.value = ''; state.dirty = true; await refresh();
    } finally { create.disabled = false; busy(false); }
  });
  document.addEventListener('keydown', onKey, true);
  document.body.append(root);
  await refresh();
}

boot();
