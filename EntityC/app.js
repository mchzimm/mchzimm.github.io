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
// Admin writes go to this repo via the GitHub Contents API.
const GH_REPO = 'mchzimm/mchzimm.github.io', GH_DIR = 'EntityC', GH_BRANCH = 'main';
// "Create or update file contents" has a 100 MB file size limit
// (https://github.blog/changelog/2022-05-03-increased-file-size-limit-when-retrieving-file-contents-via-rest-api/).
// The request carries the file as base64 (4/3 inflation), so the cap is applied to the base64 length;
// the encrypted blob adds 28 bytes (12 IV + 16 tag).
const GH_MAX_B64 = 100000000;
const MAX_UPLOAD = Math.floor(GH_MAX_B64 / 4) * 3 - 28;
const UPLOAD_MIMES = { md: 'text/markdown', markdown: 'text/markdown', pdf: 'application/pdf', html: 'text/html', htm: 'text/html' };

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
  token: null,        // GitHub token (memory only, admin writes)
  local: new Map(),   // blob id -> ciphertext uploaded this session (opens before Pages deploys)
  notice: '',
  writing: false,
  logKey: null,       // admin-only key for data/log.bin (memory only)
  auditKey: null,     // v1 fallback: HKDF(CEK, 'entityc-audit-v1') for .audit/ (memory only)
  auditPub: null,     // v2: { key, kid8 } public key of keyslots.json audit_pub (write only, may be public)
  auditPrivs: [],     // v2: [{ kid, key }] audit private keys unwrapped from this admin's slot (memory only)
  policy: null,       // verified permissions policy (see loadPolicy); null = permissions not enforced
  keys: {},           // { perm|'root': { kid, key } } signing private keys opened from this slot (memory only)
  perms: new Set(),   // effective permissions of this session (see computePerms); UI only, never the enforcement
  grants: null,       // editable copy of the grants document (passwords overlay), signed on save
  rejected: 0,        // manifest changes this session refused (bad signature / chain / semantics)
  rejectedWhy: '',
  bh: new Map(),      // blob id -> signed sha256 of its ciphertext (permissions on)
  usersDirty: false, grantsDirty: false,
};

// ---------- permissions ----------
// Hiding buttons is cosmetic; enforcement is cryptographic (a static site has no server):
// - read side by key possession: view = content key (CEK), show log = audit private key.
// - write side by signatures: mkdir, upload, delete, users, perms each have their own ECDSA P-256 key pair; the
//   private key is sealed (ECDH box) ONLY into slots of users granted it. keyslots.json "perm" carries a root-signed
//   policy (vault id + public keys), a users list (slot hashes, signed by the users key or root) and grants (signed by
//   the perms key or root). Content changes are signed ops replayed over a root-signed base; honest clients skip ops
//   whose signature does not verify, so a forged write (patched page, stolen token) never shows.
// - trust root pin: a v2 slot binds the root key id into the AAD of its own password wrap; a swapped policy fails.
// - policy only (not cryptographic): download (a viewer holds the plaintext), show users (keyslots.json is public).
const PERMS = ['view', 'download', 'mkdir', 'upload', 'delete', 'log', 'show_users', 'users', 'perms', 'admin'];
const PERM_LABEL = { view: 'view files', download: 'download', mkdir: 'create folder', upload: 'upload', delete: 'delete',
  log: 'show log', show_users: 'show users', users: 'create/delete users', perms: 'manage permissions', admin: 'admin (all)' };
const SIGN_PERMS = ['mkdir', 'upload', 'delete', 'users', 'perms']; // one signing key each (plus 'root' for admin)
const KIND_PERM = { mkdir: 'mkdir', upload: 'upload', delete: 'delete' };
const DEFAULT_PERMS = ['view', 'download'];
const ECDSA = { name: 'ECDSA', namedCurve: 'P-256' }, SIG = { name: 'ECDSA', hash: 'SHA-256' };
const can = (p) => checkPerm(p);
function checkPerm(p) {
  return state.perms.has(p);
}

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
const now = () => new Date().toISOString();
// Stored full UTC timestamps show as local "YYYY-MM-DD HH:MM:SS"; old date-only values and "-" show as stored.
function fmtTime(v) {
  const d = new Date(v);
  if (!v || !v.includes('T') || Number.isNaN(d.getTime())) return v || '-';
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
const busy = (on) => { document.body.dataset.busy = on ? '1' : ''; };

async function fetchFresh(path) {
  return fetch(`${path}?t=${Date.now()}`, { cache: 'no-store', credentials: 'omit' });
}

// ---------- crypto ----------
// The KEK is the PBKDF2 output; the same output also seeds (via HKDF) the admin-only log key.
async function deriveKek(password, salt, iterations) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base, 256));
  const kek = await crypto.subtle.importKey('raw', bits, { name: 'AES-GCM' }, false, ['wrapKey', 'unwrapKey']);
  const ikm = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  bits.fill(0);
  return { kek, ikm };
}
const deriveLogKey = (ikm) => crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode('EntityC-log') },
  ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
// A permissions-era slot binds the trust root (policy root key id, "pin") into the AAD of its own password wrap:
// the pin is authentic exactly when the password opens the slot, so a swapped policy is detected at login.
const slotAad = (name, pin) => enc.encode('EntityC-slot:' + name + (pin ? '|pin:' + pin : ''));

async function unwrapSlot(slot, password) {
  const { kek, ikm } = await deriveKek(password, unb64(slot.salt), slot.iterations);
  const cek = await crypto.subtle.unwrapKey('raw', unb64(slot.wrapped), kek,
    { name: 'AES-GCM', iv: unb64(slot.iv), additionalData: slotAad(slot.name, slot.pin) },
    { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
  return { cek, ikm, auditPrivs: await unwrapAuditPrivs(ikm, slot), opened: await openSlotKeys(ikm, slot) };
}

// Audit private keys live ONLY inside admin slots: slot.audit = [{ kid, iv, wrapped }], AES-256-GCM under
// HKDF(PBKDF2 output, 'entityc-audit-wrap-v1'), AAD "EntityC-auditkey:<slot>:<kid>". Never in the clear.
const auditWrapKey = (ikm) => crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode('entityc-audit-wrap-v1') },
  ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
const auditKeyAad = (slotName, kid) => enc.encode(`EntityC-auditkey:${slotName}:${kid}`);
async function wrapAuditPriv(ikm, slotName, kid, priv) {
  const iv = rand(12), pk8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', priv));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: auditKeyAad(slotName, kid) }, await auditWrapKey(ikm), pk8));
  pk8.fill(0);
  return { kid, iv: b64(iv), wrapped: b64(ct) };
}
// Whatever unwraps is usable, whatever the slot's admin flag says: the slot content is the only authority.
async function unwrapAuditPrivs(ikm, slot) {
  const out = [];
  for (const a of Array.isArray(slot.audit) ? slot.audit : []) {
    try {
      const pk8 = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(a.iv), additionalData: auditKeyAad(slot.name, a.kid) }, await auditWrapKey(ikm), unb64(a.wrapped)));
      out.push({ kid: a.kid, key: await crypto.subtle.importKey('pkcs8', pk8, { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']) });
      pk8.fill(0);
    } catch { /* not unwrappable: skip */ }
  }
  return out;
}

async function makeSlot(name, password, cek, admin, auditPrivs = [], pin = '') {
  const salt = rand(16), iv = rand(12);
  const { kek, ikm } = await deriveKek(password, salt, ITER);
  const wrapped = new Uint8Array(await crypto.subtle.wrapKey('raw', cek, kek,
    { name: 'AES-GCM', iv, additionalData: slotAad(name, pin) }));
  const slot = { name, admin, created: now(), last_access: '-', kdf: 'PBKDF2-SHA256',
    iterations: ITER, salt: b64(salt), iv: b64(iv), wrapped: b64(wrapped) };
  if (auditPrivs.length) slot.audit = await Promise.all(auditPrivs.map((p) => wrapAuditPriv(ikm, name, p.kid, p.key)));
  if (pin) Object.assign(slot, { pin }, await makeBox(ikm, name), { keys: [] });
  return slot;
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

function keyslotsJson(doc = state.doc) {
  const d = { format: 'EntityC-keyslots-1' };
  if (doc.audit_pub) d.audit_pub = doc.audit_pub; // public key: fine in the clear; keep it on every rewrite
  if (doc.perm) d.perm = doc.perm; // signed permissions documents (public keys and signatures only)
  d.slots = doc.slots;
  return JSON.stringify(d, null, 2) + '\n';
}

// ---------- permissions: keys, signed documents, signed manifest ----------
// Signature input = 'EntityC-sig-v1|<type>|<body>': a signature made for one document type never verifies as another.
const SIG_LABEL = 'EntityC-sig-v1|', MANIFEST2 = 'EntityC-manifest-2';
const sigInput = (type, body) => enc.encode(SIG_LABEL + type + '|' + body);
async function signDoc(type, body, key) {
  return b64(new Uint8Array(await crypto.subtle.sign(SIG, key, sigInput(type, body))));
}
async function verifyDoc(type, body, sig, pub) {
  if (typeof body !== 'string' || typeof sig !== 'string' || !pub) return false;
  try {
    return await crypto.subtle.verify(SIG, pub, unb64(sig), sigInput(type, body));
  } catch { return false; }
}
async function importSignPub(rec) {
  if (!rec?.spki || !rec.kid) return null;
  const spki = unb64(rec.spki);
  if (rec.kid !== await kidOfSpki(spki)) return null;
  return crypto.subtle.importKey('spki', spki, ECDSA, true, ['verify']);
}
async function newSignPair() {
  const p = await crypto.subtle.generateKey(ECDSA, true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', p.publicKey));
  return { kid: await kidOfSpki(spki), spki: b64(spki), key: p.privateKey };
}
// true if `key` is the private half of `pub` (sign a random challenge, verify it)
async function holds(pub, key) {
  if (!pub || !key) return false;
  const m = rand(32);
  try { return await crypto.subtle.verify(SIG, pub, await crypto.subtle.sign(SIG, key, m), m); } catch { return false; }
}

// Box key per slot (ECDH P-256): box_pub is public, the private half is wrapped under the slot password
// (HKDF(PBKDF2 output, 'entityc-box-wrap-v1'), AAD "EntityC-box:<name>"). Granting a permission seals its private
// key to the box (sealPub), so a holder can hand a key to another account without knowing that account's password.
// slot.keys = [{ k: 'root' | 'sign:<perm>' | 'audit:<kid>', b: sealed pkcs8 }]; never stored in the clear.
const boxWrapKey = (ikm) => crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode('entityc-box-wrap-v1') },
  ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
async function makeBox(ikm, name) {
  const p = await crypto.subtle.generateKey(EC, true, ['deriveBits']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', p.publicKey));
  const pk8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', p.privateKey)), iv = rand(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('EntityC-box:' + name) }, await boxWrapKey(ikm), pk8));
  pk8.fill(0);
  return { box_pub: b64(spki), box: { iv: b64(iv), wrapped: b64(ct) } };
}
const keyAad = (name, k) => `EntityC-key:${name}:${k}`;
async function sealKeyTo(slot, k, key) {
  if (!slot.box_pub) throw new Error(`${slot.name}: account predates permissions; delete and re-add it to grant this`);
  const spki = unb64(slot.box_pub);
  const pub = { key: await crypto.subtle.importKey('spki', spki, EC, true, []), kid8: unhex(await kidOfSpki(spki)) };
  const pk8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', key));
  const b = b64(await sealPub(pub, pk8, keyAad(slot.name, k)));
  pk8.fill(0);
  slot.keys = [...(slot.keys || []).filter((e) => e.k !== k), { k, b }];
}
async function openSlotKeys(ikm, slot) {
  const out = { sign: {}, root: null, audit: [] };
  if (!slot.box || !slot.box_pub) return out;
  let box;
  try {
    const pk8 = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(slot.box.iv), additionalData: enc.encode('EntityC-box:' + slot.name) },
      await boxWrapKey(ikm), unb64(slot.box.wrapped)));
    box = { kid: await kidOfSpki(unb64(slot.box_pub)), key: await crypto.subtle.importKey('pkcs8', pk8, EC, false, ['deriveBits']) };
    pk8.fill(0);
  } catch { return out; }
  for (const e of Array.isArray(slot.keys) ? slot.keys : []) {
    try {
      const pk8 = await openPub([box], unb64(e.b), keyAad(slot.name, e.k));
      if (e.k.startsWith('audit:')) out.audit.push({ kid: e.k.slice(6), key: await crypto.subtle.importKey('pkcs8', pk8, EC, true, ['deriveBits']) });
      else if (e.k === 'root') out.root = await crypto.subtle.importKey('pkcs8', pk8, ECDSA, true, ['sign']);
      else if (e.k.startsWith('sign:')) out.sign[e.k.slice(5)] = await crypto.subtle.importKey('pkcs8', pk8, ECDSA, true, ['sign']);
      pk8.fill(0);
    } catch { /* not openable: skip */ }
  }
  return out;
}
// identity of a slot in the signed user list (fields a password change or key grant does not touch are left out)
const slotHash = (s) => sha256hex(JSON.stringify([s.name, s.pin || '', s.salt, s.iv, s.wrapped, s.box_pub || '', s.box?.iv || '', s.box?.wrapped || '']));
const newSlots = new WeakSet(); // slots created in this session, listed on the next signed save

// keyslots.json "perm" = { policy: {body, sig}, users: {body, kid, sig}, grants: {body, kid, sig} }.
// policy (root-signed): vault id, root and per-permission public keys, audit key id. users (users key or root):
// [{ name, h: slotHash }]. grants (perms key or root): { name: [perm] }. Returns null when permissions are off;
// throws (fail closed) when the policy is invalid, or missing / of another root for a pinned account.
async function loadPolicy(doc, pin) {
  const p = doc.perm;
  if (!p) { if (pin) throw new Error('permissions data missing'); return null; }
  let body;
  try { body = JSON.parse(p.policy.body); } catch { throw new Error('permissions policy unreadable'); }
  const root = await importSignPub(body.root).catch(() => null);
  if (!root || !await verifyDoc('policy', p.policy.body, p.policy.sig, root)) throw new Error('permissions policy signature invalid');
  if (pin && body.root.kid !== pin) throw new Error('permissions policy root does not match this account');
  const pol = { vault: body.vault, rootKid: body.root.kid, root, pubs: {}, kids: {}, auditKid: body.audit_kid || '', pinned: !!pin, users: null, grants: null, flags: [] };
  for (const perm of SIGN_PERMS) {
    const pub = await importSignPub(body.keys?.[perm]).catch(() => null);
    if (pub) { pol.pubs[perm] = pub; pol.kids[perm] = body.keys[perm].kid; }
  }
  pol.users = await signedPart(pol, p.users, 'users', 'users');
  if (!pol.users) pol.flags.push('user list signature invalid');
  else {
    const names = new Set((doc.slots || []).map((s) => s.name)), gone = (pol.users.slots || []).filter((u) => !names.has(u.name)).length;
    if (gone) pol.flags.push(`${gone} signed account(s) missing from keyslots.json`);
  }
  const g = await signedPart(pol, p.grants, 'grants', 'perms');
  if (g) pol.grants = g.grants || {}; else pol.flags.push('permission grants signature invalid');
  return pol;
}
async function signedPart(pol, part, type, perm) {
  if (!part?.body) return null;
  const pub = part.kid === pol.rootKid ? pol.root : part.kid === pol.kids[perm] ? pol.pubs[perm] : null;
  if (!await verifyDoc(type, part.body, part.sig, pub)) return null;
  try { const b = JSON.parse(part.body); return b.vault === pol.vault ? b : null; } catch { return null; }
}
async function slotListed(slot) {
  if (newSlots.has(slot)) return true;
  const h = await slotHash(slot);
  return !!state.policy?.users?.slots?.some((u) => u.name === slot.name && u.h === h);
}
// UI permissions. Write permissions and admin need the verified key, show log the audit key; download and
// show users are policy only (granted list). Invalid grants document: key-backed permissions only (fail closed).
// Off: admin flag -> everything, others view + download.
function computePerms(pol, slot, held, auditPrivs) {
  if (!pol) return new Set(slot.admin ? PERMS : DEFAULT_PERMS);
  if (held.root) return new Set(PERMS);
  const out = new Set(['view']);
  for (const p of pol.grants ? pol.grants[slot.name] || DEFAULT_PERMS : [...SIGN_PERMS, 'log']) {
    if (SIGN_PERMS.includes(p)) { if (held[p]) out.add(p); }
    else if (p === 'log') { if (auditPrivs.some((k) => k.kid === pol.auditKid)) out.add(p); }
    else if (p === 'download' || p === 'show_users') out.add(p);
  }
  return out;
}

// Signed manifest: { format: 'EntityC-manifest-2', base: { body, sig (root) }, ops: [{ body, sig }] }.
// base body = { vault, root, bh: { blob: sha256(ciphertext) } }; op body = { vault, prev, perm, kid, by, ts, kind,
// parent+node(+bh) | id }. An op counts only if signed by the registered key of its permission and chained to the
// last accepted element (prev); every other op is skipped and counted. An unsigned or badly signed base fails closed.
const chainHash = (type, body) => sha256hex(type + '|' + body);
async function replay(m, pol) {
  if (m.format !== MANIFEST2) throw new Error('manifest is not signed (permissions are on)');
  if (!await verifyDoc('base', m.base?.body, m.base?.sig, pol.root)) throw new Error('manifest base signature invalid');
  const base = JSON.parse(m.base.body);
  if (base.vault !== pol.vault) throw new Error('manifest belongs to another vault');
  const root = base.root, bh = new Map(Object.entries(base.bh || {}));
  let head = await chainHash('base', m.base.body);
  const ok = [], bad = [];
  for (const op of Array.isArray(m.ops) ? m.ops : []) {
    let reason = '';
    try {
      const b = JSON.parse(op.body), perm = KIND_PERM[b.kind];
      if (!perm || b.perm !== perm) reason = 'kind';
      else if (b.vault !== pol.vault) reason = 'vault';
      else if (b.prev !== head) reason = 'chain';
      else if (b.kid !== pol.kids[perm] || !await verifyDoc('op', op.body, op.sig, pol.pubs[perm])) reason = 'signature';
      else applyOp(root, bh, b);
    } catch (err) { reason = reason || 'invalid: ' + (err.message || err); }
    if (reason) { bad.push(reason); continue; }
    ok.push(op);
    head = await chainHash('op', op.body);
  }
  return { root, bh, head, ok, bad };
}
function applyOp(root, bh, b) {
  if (b.kind === 'delete') {
    const n = removeChild(root, b.id);
    if (!n) throw new Error('already gone');
    if (n.blob) bh.delete(n.blob);
    return;
  }
  const node = b.node || {}, dir = b.kind === 'mkdir';
  const want = dir ? ['id', 'type', 'name', 'children'] : ['id', 'type', 'name', 'mime', 'size', 'blob'];
  if (JSON.stringify(Object.keys(node)) !== JSON.stringify(want) || node.type !== (dir ? 'dir' : 'file') || !validName(node.name)) throw new Error('bad node');
  if (dir ? node.children.length : !/^[0-9a-f]{64}$/.test(b.bh || '')) throw new Error('bad node');
  const ids = new Set();
  (function w(n) { ids.add(n.id); if (n.blob) ids.add(n.blob); (n.children || []).forEach(w); })(root);
  if (ids.has(node.id) || (node.blob && ids.has(node.blob))) throw new Error('id exists');
  addChild(root, b.parent, structuredClone(node));
  if (!dir) bh.set(node.blob, b.bh);
}
async function signerKey(perm) {
  const k = state.keys[perm];
  if (!k) throw new Error(`permission missing: ${PERM_LABEL[perm]}`);
  return k;
}
async function makeOp(fields, prev) {
  const perm = KIND_PERM[fields.kind], k = await signerKey(perm);
  const body = JSON.stringify({ vault: state.policy.vault, prev, perm, kid: k.kid, by: state.slotName, ts: now(), ...fields });
  return { body, sig: await signDoc('op', body, k.key) };
}
// enforced: a file opens only if its ciphertext matches the hash its signed upload recorded
async function checkBlob(file, ct) {
  if (!state.policy) return;
  if (state.bh.get(file.blob) !== await sha256hex(ct)) throw new Error('file does not match its signed hash');
}
function walkFiles(n, out = []) {
  if (n.type === 'file') out.push(n);
  (n.children || []).forEach((c) => walkFiles(c, out));
  return out;
}

// Re-signs the user list (users key) and grants (perms key) after edits; throws if this account lacks the key.
async function signPermDocs() {
  const pol = state.policy;
  if (!pol) return;
  // no valid signed baseline: re-signing would drop or reset every account, so refuse (restore keyslots.json from git)
  const BAD = 'signature invalid: restore keyslots.json from its last good commit before saving';
  if (state.usersDirty && !pol.users) throw new Error('user list ' + BAD);
  if (state.grantsDirty && !pol.grants) throw new Error('permission grants ' + BAD);
  if (state.usersDirty) {
    const k = await signerKey('users');
    const prev = new Map((pol.users?.slots || []).map((u) => [u.name, u.h]));
    const slots = [];
    for (const s of state.doc.slots) { const h = await slotHash(s); if (newSlots.has(s) || prev.get(s.name) === h) slots.push({ name: s.name, h }); }
    const body = JSON.stringify({ vault: pol.vault, slots });
    state.doc.perm.users = { body, kid: k.kid, sig: await signDoc('users', body, k.key) };
    pol.users = JSON.parse(body); state.usersDirty = false;
  }
  if (state.grantsDirty) {
    const k = await signerKey('perms');
    const names = new Set(state.doc.slots.map((s) => s.name));
    const body = JSON.stringify({ vault: pol.vault, grants: Object.fromEntries(Object.entries(state.grants).filter(([n]) => names.has(n))) });
    state.doc.perm.grants = { body, kid: k.kid, sig: await signDoc('grants', body, k.key) };
    pol.grants = structuredClone(state.grants); state.grantsDirty = false;
  }
}

// Grants `want` to slot: seals each needed key into it (only a holder of a key can hand it over) and withdraws the
// rest. Returns the withdrawn key names: a withdrawn signing key is NOT rotated, its former holder may keep a copy.
async function setGrants(slot, want) {
  const pol = state.policy;
  if (!await slotListed(slot)) throw new Error('account is not in the signed user list');
  const has = (p) => want.includes('admin') || want.includes(p);
  const need = [...SIGN_PERMS.filter(has).map((p) => 'sign:' + p), ...(has('log') ? ['audit:' + pol.auditKid] : []), ...(want.includes('admin') ? ['root'] : [])];
  for (const k of need) {
    if ((slot.keys || []).some((e) => e.k === k)) continue;
    const key = k === 'root' ? state.keys.root?.key : k.startsWith('sign:') ? state.keys[k.slice(5)]?.key : state.auditPrivs.find((a) => 'audit:' + a.kid === k)?.key;
    if (!key) throw new Error(`you do not hold the key for ${k === 'root' ? 'admin' : PERM_LABEL[k.startsWith('sign:') ? k.slice(5) : 'log']}`);
    await sealKeyTo(slot, k, key);
  }
  const gone = (slot.keys || []).filter((e) => !need.includes(e.k)).map((e) => e.k);
  slot.keys = (slot.keys || []).filter((e) => need.includes(e.k));
  state.grants[slot.name] = want.includes('admin') ? ['admin'] : want.filter((p) => p !== 'admin');
  state.grantsDirty = true;
  return gone;
}

// Founder-run migration: root + one key pair per write permission, all sealed into this admin's rebuilt (pinned)
// slot only; policy, user list and grants signed by the root; the manifest becomes a root-signed base.
// Grants: admin-flag accounts -> admin, others -> view + download. Commits keyslots.json, then the manifest
// (keyslots.json is put back if the manifest write fails).
async function enablePermissions(pw, token, say) {
  const slot = state.doc.slots.find((x) => x.name === state.slotName);
  if (state.doc.perm || !state.admin || !slot) throw new Error('not available');
  const ap = state.doc.audit_pub, priv = ap && state.auditPrivs.find((k) => k.kid === ap.kid);
  if (!priv) throw new Error('enable the audit key first (this account must hold it)');
  try { await unwrapSlot(slot, pw); } catch { throw new Error('wrong password'); }
  say('generating keys');
  const root = await newSignPair(), keys = {};
  for (const p of SIGN_PERMS) keys[p] = await newSignPair();
  const vault = hex(rand(16));
  const policyBody = JSON.stringify({ format: 'EntityC-policy-1', vault, root: { kid: root.kid, spki: root.spki },
    keys: Object.fromEntries(SIGN_PERMS.map((p) => [p, { kid: keys[p].kid, spki: keys[p].spki }])), audit_kid: ap.kid });
  const fresh = await makeSlot(slot.name, pw, state.cek, true, [priv], root.kid);
  fresh.created = slot.created; fresh.last_access = now();
  await sealKeyTo(fresh, 'root', root.key);
  for (const p of SIGN_PERMS) await sealKeyTo(fresh, 'sign:' + p, keys[p].key);
  await sealKeyTo(fresh, 'audit:' + ap.kid, priv.key);
  say('reading manifest');
  const g = await ghReq('GET', 'data/manifest.bin', null, 'application/vnd.github.object+json', token);
  if (!g.ok) throw new Error(`manifest read failed (HTTP ${g.status})`);
  const msha = (await g.json()).sha;
  const m = JSON.parse(dec.decode(await openBytes(state.cek, await ghBlob(msha, token), 'manifest')));
  if (m.format === MANIFEST2) throw new Error('manifest already signed');
  const bh = {};
  for (const n of walkFiles(m.root)) {
    const r = await fetchFresh('data/' + n.blob + '.bin');
    if (!r.ok) throw new Error(`cannot read a file (HTTP ${r.status})`);
    bh[n.blob] = await sha256hex(new Uint8Array(await r.arrayBuffer()));
  }
  const baseBody = JSON.stringify({ vault, root: m.root, bh });
  const m2 = { format: MANIFEST2, base: { body: baseBody, sig: await signDoc('base', baseBody, root.key) }, ops: [] };
  const slots = state.doc.slots.map((s) => (s === slot ? fresh : s));
  const users = JSON.stringify({ vault, slots: await Promise.all(slots.map(async (s) => ({ name: s.name, h: await slotHash(s) }))) });
  const grants = JSON.stringify({ vault, grants: Object.fromEntries(slots.map((s) => [s.name, s.admin ? ['admin'] : DEFAULT_PERMS])) });
  const perm = { policy: { body: policyBody, sig: await signDoc('policy', policyBody, root.key) },
    users: { body: users, kid: root.kid, sig: await signDoc('users', users, root.key) },
    grants: { body: grants, kid: root.kid, sig: await signDoc('grants', grants, root.key) } };
  const doc = { ...state.doc, perm, slots };
  const ksha = async () => { const k = await ghReq('GET', 'keyslots.json', null, 'application/vnd.github.object+json', token); if (!k.ok) throw new Error(`keyslots.json read failed (HTTP ${k.status})`); return (await k.json()).sha; };
  say('committing keyslots.json');
  const p1 = await ghReq('PUT', 'keyslots.json', { content: b64(enc.encode(keyslotsJson(doc))), sha: await ksha() }, undefined, token);
  if (!p1.ok) throw new Error(`keyslots.json write failed (HTTP ${p1.status})`);
  say('committing manifest');
  const p2 = await ghReq('PUT', 'data/manifest.bin', { content: b64(await sealBytes(state.cek, enc.encode(JSON.stringify(m2)), 'manifest')), sha: msha }, undefined, token);
  if (!p2.ok) {
    await ghReq('PUT', 'keyslots.json', { content: b64(enc.encode(keyslotsJson(state.doc))), sha: await ksha() }, undefined, token).catch(() => {});
    throw new Error(`manifest write failed (HTTP ${p2.status}); keyslots.json put back`);
  }
  state.doc = doc;
  audit('permissions enable', slot.name);
  say('permissions enabled; lock, wait about a minute for Pages, log in again');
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

function lock(reason = 'user') {
  closeViewer();
  audit('lock', '', 'ok', { reason });
  auditFlush(); // best effort: captures key and token now, they are cleared below
  state.auditKey = null; state.auditPub = null; state.auditPrivs = []; auditState.lastDir = null;
  state.cek = null; state.admin = false; state.slotName = null; state.session = null;
  state.nodes = new Map(); state.root = null;
  state.token = null; state.local = new Map(); state.notice = '';
  state.logKey = null;
  state.policy = null; state.keys = {}; state.perms = new Set(); state.grants = null; state.rejected = 0; state.bh = new Map();
  state.usersDirty = false; state.grantsDirty = false;
  history.replaceState(null, '', location.pathname);
  showLogin();
}

async function route() {
  if (!state.doc) return;
  if (!state.cek) { if (state.doc.slots.length) showLogin(); return; }
  const h = parseHash();
  if (h.s !== state.session) { lock('session-mismatch'); return; }
  let dir = state.nodes.get(h.p);
  if (!dir || dir.type !== 'dir') dir = state.root;
  renderDir(dir);
  if (auditState.lastDir !== dir.id) { auditState.lastDir = dir.id; audit('folder open', tgt(dir)); }
  const f = h.f && state.nodes.get(h.f);
  if (f && f.type === 'file') { if (!state.viewer || state.viewer.id !== f.id) openViewer(f, dir); }
  else closeViewer();
}
window.addEventListener('hashchange', route);

// ---------- boot ----------
async function boot() {
  let r;
  try { r = await fetchFresh('keyslots.json'); } catch { app.replaceChildren(el('p', { class: 'muted' }, 'offline')); return; }
  if (r.status === 404) {
    state.doc = { slots: [] };
    // Pages can lag a commit: if keyslots.json already exists in the repo, never offer setup again.
    if (await keyslotsInRepo()) app.replaceChildren(el('p', { class: 'muted deploying' }, 'deploying, reload in a minute'));
    else showSetup();
    return;
  }
  if (!r.ok) { app.replaceChildren(el('p', { class: 'muted' }, `unavailable (HTTP ${r.status})`)); return; }
  state.doc = await r.json();
  audit('page load');
  if (!Array.isArray(state.doc.slots) || state.doc.slots.length === 0) { state.doc = { slots: [] }; showSetup(); return; }
  for (const s of state.doc.slots) s.last_access = s.last_access || '-';
  showLogin();
}

// Unauthenticated check; unreachable or rate-limited API falls back to the setup form.
async function keyslotsInRepo() {
  try {
    const g = await fetch(`https://api.github.com/repos/${GH_REPO}/contents/${GH_DIR}/keyslots.json?ref=${GH_BRANCH}`,
      { cache: 'no-store', credentials: 'omit', headers: { Accept: 'application/vnd.github+json' } });
    return g.ok;
  } catch { return false; }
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
  if (i < 0) { auditState.fails++; audit('unlock failure', '', 'denied', { reason: 'bad-password', count: auditState.fails }); return false; }
  const { cek, ikm, auditPrivs, opened } = results[i].value;
  const slot = slots[i];
  const refuse = (reason, text) => { audit('unlock failure', '', 'denied', { reason }); app.replaceChildren(el('p', { class: 'muted', id: 'unlock-err' }, text)); return false; };
  let policy = null;
  const held = {};
  try { policy = await loadPolicy(state.doc, slot.pin || ''); } catch (err) { return refuse('policy-invalid', 'rejected: ' + err.message); }
  if (policy) {
    const h0 = await slotHash(slot);
    if (await holds(policy.root, opened.root)) held.root = { kid: policy.rootKid, key: opened.root };
    for (const p of SIGN_PERMS) if (await holds(policy.pubs[p], opened.sign[p])) held[p] = { kid: policy.kids[p], key: opened.sign[p] };
    // an account added without the users key (not in the signed list) is refused; a root holder may still log in to repair
    if (!held.root && !policy.users?.slots?.some((u) => u.name === slot.name && u.h === h0)) return refuse('not-listed', 'rejected: this account is not in the signed user list');
  }
  let manifest, view = null;
  try {
    const r = await fetchFresh('data/manifest.bin');
    if (!r.ok) throw new Error('manifest HTTP ' + r.status);
    manifest = JSON.parse(dec.decode(await openBytes(cek, new Uint8Array(await r.arrayBuffer()), 'manifest')));
  } catch (err) {
    audit('unlock failure', '', 'error', { reason: 'manifest-unavailable' });
    app.replaceChildren(el('p', { class: 'muted' }, 'content not published yet'));
    return false;
  }
  if (policy) { try { view = await replay(manifest, policy); } catch (err) { return refuse('manifest-invalid', 'rejected: ' + err.message); } }
  else if (manifest.format === MANIFEST2) return refuse('manifest-signed', 'rejected: signed manifest without permissions data');
  state.cek = cek;
  state.slotName = slot.name;
  state.policy = policy;
  state.keys = held;
  state.auditKey = await deriveAuditKey(cek);
  state.auditPub = await importAuditPub(state.doc.audit_pub); // null until an admin enabled the audit key (v1 fallback)
  state.auditPrivs = [...auditPrivs, ...opened.audit.filter((a) => !auditPrivs.some((b) => b.kid === a.kid))];
  state.perms = computePerms(policy, slot, held, state.auditPrivs);
  state.admin = policy ? state.perms.has('admin') : !!slot.admin;
  state.grants = policy ? structuredClone(policy.grants || {}) : null;
  state.bh = view ? view.bh : new Map();
  state.rejected = view ? view.bad.length : 0;
  state.rejectedWhy = view ? [...new Set(view.bad)].join(', ') : '';
  audit('unlock', '', 'ok', { reason: `slot ${slot.name}` });
  if (state.rejected) audit('manifest verify', 'manifest', 'denied', { reason: `${state.rejected} change(s) ignored: ${[...new Set(view.bad)].join(',').slice(0, 60)}` });
  auditState.fails = 0;
  slot.last_access = now(); // in memory; persisted only when an admin saves
  if (state.admin) {
    state.logKey = await deriveLogKey(ikm);
    record('login', ''); // audit(): queued in memory until a token exists
  }
  adopt(view ? view.root : manifest.root);
  state.session = hex(rand(16));
  go(state.root.id);
  return true;
}

function adopt(root) {
  state.root = root;
  state.nodes = new Map();
  (function walk(n, parent) { n.parent = parent; state.nodes.set(n.id, n); (n.children || []).forEach((c) => walk(c, n.id)); })(root, null);
}

// ---------- listing ----------
function renderDir(dir) {
  const crumbs = [];
  for (let n = dir; n; n = n.parent ? state.nodes.get(n.parent) : null) crumbs.unshift(n);
  const adm = can('mkdir') || can('upload') || can('delete') ? adminTools(dir) : null;
  const pol = state.policy;
  const bar = el('div', { class: 'bar' },
    can('show_users') || can('users') || can('perms') ? el('button', { id: 'btn-passwords', onclick: openPasswords }, 'passwords') : null,
    can('log') ? el('button', { id: 'btn-log', onclick: openLog }, 'log') : null,
    ...(adm ? adm.buttons : []),
    el('button', { id: 'btn-lock', onclick: () => lock('user') }, 'lock'),
    pol ? null : el('span', { class: 'muted perm-note', id: 'perm-note' }, 'permissions not enforced'),
    pol && (state.rejected || pol.flags.length || !pol.pinned) ? el('span', { class: 'err perm-note', id: 'perm-flags' },
      [state.rejected ? `${state.rejected} unsigned change(s) ignored (${state.rejectedWhy})` : '', ...pol.flags, pol.pinned ? '' : 'account not pinned: re-add it'].filter(Boolean).join('; ')) : null,
    el('nav', { class: 'crumbs' }, ...crumbs.flatMap((n, i) => [
      i ? el('span', {}, '/') : null,
      el('button', { class: 'crumb', onclick: () => { audit('breadcrumb nav', tgt(n)); go(n.id); } }, n.parent ? n.name : 'EntityC'),
    ])));
  const kids = [...(dir.children || [])].sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : a.type === 'dir' ? -1 : 1));
  const list = el('ul', { class: 'list' },
    dir.parent ? el('li', {}, el('button', { class: 'entry dir up', onclick: () => { audit('navigate up', tgt(dir)); go(dir.parent); } }, '..')) : null,
    // the row opens the item (a click on .entry bubbles up to it); the delete button stops there
    ...kids.map((n) => el('li', { class: 'row', onclick: () => (n.type === 'dir' ? go(n.id) : go(dir.id, n.id)) },
      n.type === 'dir' || !can('download') ? null : el('button', { class: 'dl', 'data-id': n.id, title: 'download', onclick: (e) => { e.stopPropagation(); askDownload(n, e.currentTarget); } }, 'download'),
      el('button', { class: 'entry ' + n.type }, n.type === 'dir' ? n.name + '/' : n.name),
      adm && can('delete') ? el('button', { class: 'del', 'data-id': n.id, onclick: (e) => {
        e.stopPropagation();
        if (!can('delete')) return;
        adm.need(() => runDelete(n.id));
      } }, 'delete') : null)));
  if (!kids.length) list.append(el('li', { class: 'muted' }, '(empty)'));
  app.replaceChildren(bar, ...(adm ? [adm.row] : []), list, auditRow());
}

// ---------- admin: create folder, upload, delete ----------
function setNotice(t) {
  state.notice = t;
  const s = document.getElementById('adm-status');
  if (s) s.textContent = t;
}
const validName = (n) => !!n && n.length <= 255 && !n.includes('/') && n !== '.' && n !== '..' && n.trim() === n;
const hasName = (dir, name) => (dir.children || []).some((c) => c.name === name);

function adminTools(dir) {
  let pending = null;
  const tokenIn = el('input', { type: 'password', id: 'gh-token', class: 'gh-token', placeholder: 'fine-grained GitHub token (memory only)', autocomplete: 'off', spellcheck: false, hidden: true });
  const nameIn = el('input', { id: 'mk-name', placeholder: 'new folder name', autocomplete: 'off', spellcheck: false, hidden: true });
  const fileIn = el('input', { type: 'file', id: 'up-file', accept: '.pdf,.md,.markdown,.html,.htm', hidden: true });
  const status = el('span', { class: 'muted', id: 'adm-status' }, state.notice);
  const need = (act) => {
    if (state.writing) return;
    if (state.token) { act(); return; }
    pending = act; tokenIn.hidden = false; tokenIn.focus();
    setNotice('GitHub token needed (kept in memory only)');
  };
  tokenIn.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { tokenIn.value = ''; tokenIn.hidden = true; pending = null; setNotice(''); return; }
    if (e.key !== 'Enter') return;
    e.preventDefault();
    const t = tokenIn.value.trim(); tokenIn.value = '';
    if (!t) return;
    audit('token supplied', '', 'ok', { reason: 'admin-write' });
    state.token = t; tokenIn.hidden = true; setNotice('');
    const a = pending; pending = null; if (a) a();
  });
  nameIn.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { nameIn.value = ''; nameIn.hidden = true; return; }
    if (e.key !== 'Enter') return;
    e.preventDefault();
    if (!can('mkdir')) return;
    const n = nameIn.value.trim();
    if (!validName(n)) { audit('create folder', tgt(dir), 'denied', { reason: 'invalid-name' }); setNotice('folder name: not empty, no "/", not "." or ".."'); return; }
    if (hasName(dir, n)) { audit('create folder', { ...tgt(dir), name: n, path: pathOf(dir.id, n) }, 'denied', { reason: 'name-exists' }); setNotice('name exists in this folder'); return; }
    nameIn.value = ''; nameIn.hidden = true;
    const node = { id: hex(rand(8)), type: 'dir', name: n, children: [] };
    runChange([], (root) => addChild(root, dir.id, node), 'mkdir', pathOf(dir.id, n), { name: n, id: node.id }, { kind: 'mkdir', parent: dir.id, node });
  });
  fileIn.addEventListener('change', async () => {
    const f = fileIn.files[0];
    fileIn.value = '';
    if (!f || !can('upload')) return;
    const dn = (reason, mime) => audit('upload', { name: f.name, path: pathOf(dir.id, f.name) }, 'denied', { reason, size: f.size, mime: mime || f.type || null });
    if (!state.token) { dn('no-token'); setNotice('GitHub token needed'); return; }
    const ext = f.name.includes('.') ? f.name.split('.').pop().toLowerCase() : '';
    const mime = UPLOAD_MIMES[ext];
    if (!mime) { dn('bad-type'); setNotice('only .pdf .md .markdown .html .htm'); return; }
    if (!validName(f.name)) { dn('invalid-name', mime); setNotice('invalid file name'); return; }
    if (f.size > MAX_UPLOAD) { dn('too-large', mime); setNotice(`file too large: ${f.size} bytes, limit ${MAX_UPLOAD} bytes (GitHub API 100 MB incl. base64)`); return; }
    if (hasName(dir, f.name)) { dn('name-exists', mime); setNotice('name exists in this folder'); return; }
    let blobs = [];
    const blob = hex(rand(16));
    const node = { id: hex(rand(8)), type: 'file', name: f.name, mime, size: f.size, blob };
    try {
      const bytes = new Uint8Array(await f.arrayBuffer());
      node.size = bytes.length;
      blobs = [[blob, await sealBytes(state.cek, bytes, 'blob:' + blob)]];
      bytes.fill(0);
    } catch { dn('read-error', mime); setNotice('cannot read file'); return; }
    const op = { kind: 'upload', parent: dir.id, node, bh: await sha256hex(blobs[0][1]) };
    runChange(blobs, (root) => addChild(root, dir.id, node), 'upload', pathOf(dir.id, f.name), { name: f.name, id: node.id, size: node.size, mime }, op);
  });
  const buttons = [
    can('mkdir') ? el('button', { id: 'btn-mkdir', onclick: () => need(() => { nameIn.hidden = false; nameIn.focus(); }) }, 'create folder') : null,
    can('upload') ? el('button', { id: 'btn-upload', onclick: () => need(() => fileIn.click()) }, 'upload') : null,
  ];
  return { buttons, need, row: el('div', { class: 'adm' }, tokenIn, nameIn, fileIn, status) };
}

function addChild(root, dirId, node) {
  let dir = null;
  (function find(n) { if (n.id === dirId) dir = n; else (n.children || []).forEach(find); })(root);
  if (!dir || dir.type !== 'dir') throw new Error('folder no longer exists');
  dir.children = dir.children || [];
  if (hasName(dir, node.name)) throw new Error('name exists in this folder');
  dir.children.push(node);
}

// GitHub Contents API. Paths and commit messages carry only random ids, never file or folder names.
function ghReq(method, path, body, accept = 'application/vnd.github+json', token = state.token) {
  const headers = { Authorization: `Bearer ${token}`, Accept: accept, 'X-GitHub-Api-Version': '2022-11-28' };
  let url = `https://api.github.com/repos/${GH_REPO}/contents/${GH_DIR}/${path}`;
  const opt = { method, headers, cache: 'no-store', credentials: 'omit' };
  if (method === 'GET') url += `?ref=${GH_BRANCH}`;
  else { headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify({ ...body, message: `EntityC: ${method === 'DELETE' ? 'delete' : 'update'} (${path})`, branch: GH_BRANCH }); }
  return fetch(url, opt);
}

async function putBlobs(blobs) {
  for (const [id, bytes] of blobs) {
    const r = await ghReq('PUT', `data/${id}.bin`, { content: b64(bytes) });
    if (!r.ok) throw new Error(`blob upload failed (HTTP ${r.status})`);
  }
}

// Exact bytes of a git blob. The contents API can return transcoded bytes for binary files
// (not the stored blob), so it is only ever used for the sha.
async function ghBlob(sha, token = state.token) {
  const r = await fetch(`https://api.github.com/repos/${GH_REPO}/git/blobs/${sha}`, {
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' },
    cache: 'no-store', credentials: 'omit' });
  if (!r.ok) throw new Error(`manifest read failed (HTTP ${r.status})`);
  const j = await r.json();
  if (j.encoding !== 'base64') throw new Error('manifest read failed (encoding)');
  return unb64(j.content.replace(/\s/g, ''));
}

// Reads the manifest from the GitHub API (sha from contents, bytes from git blobs), never from the
// possibly stale Pages copy, applies the change to that fresh copy and writes it back. On 409 (changed
// meanwhile) re-reads once. apply() returning false means there is nothing to write.
// Permissions on: the fresh copy is verified (replay), invalid ops are dropped, and `op` is appended signed by
// this account's key for its permission; returns the replayed view { root, bh }.
async function putManifest(apply, op) {
  const step = (name) => (err) => { throw new Error(err.message?.startsWith('manifest ') ? err.message : `manifest ${name} failed (${err.message || err.name})`); };
  for (let attempt = 0; ; attempt++) {
    const { sha, raw } = await (async () => {
      // object media type: returns the sha up to 100 MB (the default JSON type stops at 1 MB)
      const g = await ghReq('GET', 'data/manifest.bin', null, 'application/vnd.github.object+json');
      if (!g.ok) throw new Error(`manifest read failed (HTTP ${g.status})`);
      const { sha } = await g.json();
      return { sha, raw: await ghBlob(sha) };
    })().catch(step('read'));
    const manifest = await openBytes(state.cek, raw, 'manifest').then((u) => JSON.parse(dec.decode(u))).catch(step('decrypt'));
    let out = manifest;
    if (state.policy) {
      const r = await replay(manifest, state.policy);
      if (apply(structuredClone(r.root)) === false) return { root: r.root, bh: r.bh };
      manifest.ops = [...r.ok, await makeOp(op, r.head)];
      const after = await replay(manifest, state.policy);
      if (after.bad.length) throw new Error('change rejected: ' + after.bad[0]);
      out = { root: after.root, bh: after.bh };
    } else if (manifest.format === MANIFEST2) throw new Error('manifest is signed, permissions data missing');
    else if (apply(manifest.root) === false) return manifest;
    const sealed = await sealBytes(state.cek, enc.encode(JSON.stringify(manifest)), 'manifest');
    const p = await ghReq('PUT', 'data/manifest.bin', { content: b64(sealed), sha }).catch(step('write'));
    if (p.ok) { audit('manifest write', 'manifest', 'ok', { size: sealed.length }); return out; }
    if (p.status === 409 && attempt < 1) continue;
    audit('manifest write', 'manifest', 'error', { reason: `http-${p.status}` });
    throw new Error(`manifest write failed (HTTP ${p.status})`);
  }
}

async function runChange(blobs, apply, action, path, meta = {}, op = null) {
  if (state.writing) return;
  state.writing = true; busy(true);
  setNotice('committing');
  const user = state.slotName;
  const release = await acquire();
  try {
    // blobs first, manifest last: a published manifest never points at a missing blob
    await putBlobs(blobs);
    const manifest = await putManifest(apply, op);
    release();
    for (const [id, bytes] of blobs) state.local.set(id, bytes);
    if (manifest.bh) state.bh = manifest.bh;
    adopt(manifest.root);
    audit(action === 'mkdir' ? 'create folder' : action, { id: meta.id, name: meta.name, path }, 'ok', { size: meta.size, mime: meta.mime });
    auditFlush();
    setNotice('committed; deploying, reload in a minute');
    route();
  } catch (err) {
    audit(action === 'mkdir' ? 'create folder' : action, { id: meta.id, name: meta.name, path }, 'error', { reason: String(err.message || err).slice(0, 80), size: meta.size, mime: meta.mime });
    auditFlush();
    setNotice('failed: ' + (err.message || err));
  } finally { release(); state.writing = false; busy(false); }
}

// Removes node id from a fresh manifest copy. Returns the removed node, or null if it is already gone.
function removeChild(root, id) {
  let parent = null, node = null;
  (function find(n) { for (const c of n.children || []) { if (c.id === id) { parent = n; node = c; } else find(c); } })(root);
  if (!node) return null;
  if (node.type === 'dir' && node.children?.length) throw new Error('folder not empty');
  parent.children.splice(parent.children.indexOf(node), 1);
  return node;
}

// The contents API needs the file's sha to delete it. The object media type returns it up to 100 MB
// (above 1 MB with empty content). Returns '' on success or if already gone, else a short reason.
async function deleteBlob(id) {
  const path = `data/${id}.bin`;
  try {
    const g = await ghReq('GET', path, null, 'application/vnd.github.object+json');
    if (g.status === 404) return '';
    if (!g.ok) return `HTTP ${g.status}`;
    const d = await ghReq('DELETE', path, { sha: (await g.json()).sha });
    return d.ok || d.status === 404 ? '' : `HTTP ${d.status}`;
  } catch { return 'network error'; }
}

// Manifest first, blob last: a published manifest never points at a missing blob.
async function runDelete(id) {
  if (state.writing) return;
  state.writing = true; busy(true);
  setNotice('committing');
  const user = state.slotName;
  const action = state.nodes.get(id)?.type === 'dir' ? 'delete folder' : 'delete file';
  const path = pathOf(id); // before the node is gone
  const dnode = state.nodes.get(id), dtgt = { id, name: dnode?.name, path };
  const release = await acquire();
  try {
    let blob = null; // set only if this run removed a file from the fresh manifest
    let removed = false;
    const apply = (root) => {
      const node = removeChild(root, id);
      blob = node?.blob || null;
      removed = !!node;
      return removed;
    };
    let warn = '';
    const manifest = await putManifest(apply, { kind: 'delete', id });
    if (blob) warn = await deleteBlob(blob);
    release();
    state.local.delete(state.nodes.get(id)?.blob);
    if (manifest.bh) state.bh = manifest.bh;
    adopt(manifest.root);
    if (removed) audit(action, dtgt, 'ok', { size: dnode?.size, mime: dnode?.mime });
    else audit(action, dtgt, 'denied', { reason: 'already-gone' });
    auditFlush();
    setNotice(`deleted; ${warn ? `data file not removed (${warn}); ` : ''}deploying, reload in a minute`);
    route();
  } catch (err) {
    audit(action, dtgt, 'error', { reason: String(err.message || err).slice(0, 80) });
    auditFlush();
    setNotice('failed: ' + (err.message || err));
  } finally { release(); state.writing = false; busy(false); }
}

// ---------- activity log ----------
// Legacy data/log.bin = IV || ciphertext || tag, AAD "log", sealed with the admin-only log key (not the CEK).
// Read-only now (written once by first-run setup); new events live in .audit/.
let writeChain = Promise.resolve();
// One writer to the branch at a time (parallel commits conflict). Resolves to an idempotent release().
function acquire() {
  let release;
  const prev = writeChain;
  writeChain = new Promise((res) => { release = res; });
  return prev.then(() => release);
}

// "/folder/name" of node id, or of child `name` inside it
function pathOf(id, name) {
  const parts = name === undefined ? [] : [name];
  for (let n = state.nodes.get(id); n?.parent; n = state.nodes.get(n.parent)) parts.unshift(n.name);
  return '/' + parts.join('/');
}

// Only used for the first-run setup seal of data/log.bin (see setup). All runtime events go through audit().
const logEntry = (action, input, user) => ({ id: hex(rand(8)), a: action, i: input, u: user, t: now() });
// Legacy name kept for call sites: routes to audit() (sealed .audit/ batches). Never writes data/log.bin.
function record(action, input) {
  audit(action, input ? { name: String(input), path: String(input) } : null);
  return Promise.resolve(true);
}

const openLogBytes = async (key, raw) => JSON.parse(dec.decode(await openBytes(key, raw, 'log'))).entries;
const sealLog = (key, entries) => sealBytes(key, enc.encode(JSON.stringify({ format: 'EntityC-log-1', entries })), 'log');

// Read path for the legacy data/log.bin (never written after setup). Missing file (404) = no entries.
async function readLegacyLog(key) {
  const r = await fetchFresh('data/log.bin');
  if (r.status === 404) return [];
  if (!r.ok) throw new Error('HTTP ' + r.status);
  return openLogBytes(key, new Uint8Array(await r.arrayBuffer()));
}
// Raw bytes of a .audit/ file (token: GitHub API, else the Pages copy). null if missing.
async function readAuditRaw(path) {
  if (state.token) {
    const g = await ghReq('GET', path, null, 'application/vnd.github.object+json');
    if (g.status === 404) return null;
    if (!g.ok) throw new Error('HTTP ' + g.status);
    return ghBlob((await g.json()).sha);
  }
  const r = await fetchFresh(path);
  if (r.status === 404) return null;
  if (!r.ok) throw new Error('HTTP ' + r.status);
  return new Uint8Array(await r.arrayBuffer());
}
// v1 blobs open with the CEK-derived key; v2 blobs (magic header) only with an audit private key.
async function openAuditAny(raw, aad) {
  if (hasMagic(raw, AUDIT2_MAGIC)) return JSON.parse(dec.decode(await openPub(state.auditPrivs, raw, aad)));
  return JSON.parse(dec.decode(await openBytes(state.auditKey, raw, aad)));
}
// Batches listed by index.bin (v1, sealed with the CEK key) and index2.bin (v2, append-only sealed records).
async function readAuditIndex() {
  const batches = [];
  const v1 = await readAuditRaw(`${AUDIT_DIR}/index.bin`);
  if (v1) batches.push(...((await openAuditAny(v1, 'audit-index')).batches || []));
  const v2 = await readAuditRaw(`${AUDIT_DIR}/index2.bin`);
  if (v2) for (const rec of idx2Frames(v2)) batches.push((JSON.parse(dec.decode(await openPub(state.auditPrivs, rec, 'audit-index')))).batch);
  return [...new Map(batches.map((b) => [b.name, b])).values()];
}
// Rows for the admin panel from .audit/. A bad batch gives one error row, never an exception.
async function readAuditRows() {
  const rows = [], batches = await readAuditIndex();
  for (const b of batches) {
    try {
      const raw = await readAuditRaw(`${AUDIT_DIR}/${b.name}.bin`);
      if (!raw) throw new Error('missing');
      for (const s of (await openAuditAny(raw, 'audit:' + b.name)).entries) rows.push({ ...auditToRow(s), h: null, hs: s });
    } catch (err) { rows.push({ src: 'audit', error: true, ts: b.ts || '', actor: '', action: 'unreadable batch', target: b.name, result: 'error', msg: String(err.message || err).slice(0, 40) }); }
  }
  return rows;
}
function auditToRow(s, unsaved) {
  const e = JSON.parse(s), t = e.target;
  return { src: unsaved ? 'unsaved' : 'audit', ts: e.ts_utc, seq: e.seq, actor: e.actor || '', action: e.action,
    target: typeof t === 'string' ? t : t ? (t.path || t.name || '') : '', result: e.result };
}

async function openLog() {
  if (!can('log') || document.getElementById('log-overlay')) return;
  audit('log open');
  const key = state.logKey;
  const lines = el('div', { class: 'log-lines' });
  const auditNote = !state.doc.audit_pub
    ? 'Audit key not enabled: new entries are sealed with the content key and every password holder can read or forge them. Enable the audit key under passwords.'
    : state.auditPrivs.length
      ? 'Entries are sealed to the audit public key; only admins holding the audit key can read them. If every such admin loses their password, the log is unreadable.'
      : 'This admin has no audit key: v2 entries cannot be read. An admin who holds the audit key must re-add this admin.';
  const status = el('div', { class: 'err log-err' });
  const close = () => { root.remove(); document.removeEventListener('keydown', onKey, true); };
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  const root = el('div', { class: 'overlay', id: 'log-overlay' }, el('div', { class: 'panel' },
    el('button', { class: 'close', title: 'close', onclick: close }, 'x'),
    el('p', { class: 'muted' }, 'Viewer (non-admin) activity cannot be recorded without a server.'),
    el('p', { class: 'muted', id: 'log-audit-note' }, auditNote),
    status, lines));
  const queued = () => [...auditState.queue, ...(auditState.inflight ? auditState.inflight.entries : [])].filter((x) => !x.meta)
    .map((x) => ({ ...auditToRow(x.s, true), hs: x.s }));
  // time order, newest first; the textContent of a row stays plain text (no markup from entries)
  const render = (repo) => {
    const seen = new Set(repo.filter((r) => r.hs).map((r) => r.hs));
    const all = [...repo, ...queued().filter((r) => !seen.has(r.hs))]
      .map((r, n) => ({ r, n, ms: Date.parse(r.ts) || 0 })).sort((a, b) => b.ms - a.ms || b.n - a.n).map((x) => x.r);
    lines.replaceChildren(...all.map((e) => {
      const d = new Date(e.ts), ok = !Number.isNaN(d.getTime());
      return el('div', { class: 'log-line' + (e.error ? ' log-bad' : ''), 'data-src': e.src, 'data-ts': e.ts },
        el('span', { class: 'lg-src' }, e.src),
        el('span', { class: 'lg-ts', title: ok ? d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC' : '' }, ok ? fmtTime(e.ts) : '-'),
        el('span', { class: 'lg-actor' }, e.actor || '-'), el('span', { class: 'lg-action' }, e.action),
        el('span', { class: 'lg-target' }, e.target ? `[${e.target}]` : '[]'), el('span', { class: 'lg-result' }, e.error ? `error (${e.msg})` : e.result));
    }));
  };
  document.addEventListener('keydown', onKey, true);
  document.body.append(root);
  render([]);
  const errs = [];
  let rows = [];
  try { // legacy log.bin: read only; missing is fine
    if (key) rows.push(...(await readLegacyLog(key)).map((e) => ({ src: 'legacy', ts: e.t, actor: e.u || '', action: e.a, target: e.i || '', result: '-' })));
  } catch { errs.push('legacy log read failed'); }
  try { rows.push(...await readAuditRows()); } catch (err) { errs.push(err.message === 'no-audit-key' ? 'audit entries are sealed to the audit key, which this account does not hold' : 'audit log read failed'); }
  render(rows);
  status.textContent = errs.join('; ');
  root.dataset.loaded = '1';
}

// ---------- audit log (.audit/) ----------
// Every action is recorded as a JSON entry in memory. Entries are hash-chained per page session
// (prev_hash = SHA-256 of the previous entry string), then sealed (AES-256-GCM, key = HKDF(CEK,
// 'entityc-audit-v1')) into one new random-named blob per flush batch plus a small sealed index.
// The site is static and public: only a session holding a GitHub token can write. Others keep the
// queue in memory only (lost on tab close). No token, password, key or content is ever logged.
const AUDIT_DIR = '.audit', APP_VERSION = 'entityc-app-2026-12-10b', AUDIT_FLUSH_MS = 8000, AUDIT_RETRY_MS = 60000;
const ZERO_HASH = '0'.repeat(64);
const auditState = { sid: hex(rand(8)), seq: 0, last: ZERO_HASH, chain: Promise.resolve(), queue: [], inflight: null,
  flushing: null, timer: 0, retry: 0, fails: 0, lastErr: '', lastDir: null };

const sha256hex = async (v) => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', typeof v === 'string' ? enc.encode(v) : v)));
async function deriveAuditKey(cek) {
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', cek));
  const ikm = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveKey']);
  raw.fill(0);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode('entityc-audit-v1') },
    ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
const auditSeal = (key, bytes, aad) => sealBytes(key, bytes, aad);
const sealBatch = (key, bytes, aad) => sealBytes(key, bytes, aad);
const sealPubBatch = (pub, bytes, aad) => sealPub(pub, bytes, aad);

// ----- v2: sealed box to the audit public key (ECDH P-256 + HKDF-SHA256 + AES-256-GCM) -----
// blob = 'EAB2' | kid8 | ephemeral SPKI (91) | IV (12) | ciphertext | tag. A fresh ephemeral key per blob;
// HKDF salt = ephemeral SPKI | kid8, info 'entityc-audit-v2'; AAD = label | kid8 | ephemeral SPKI.
const AUDIT2_MAGIC = enc.encode('EAB2'), IDX2_MAGIC = enc.encode('EAI2'), EC = { name: 'ECDH', namedCurve: 'P-256' };
const hasMagic = (raw, m) => raw.length > m.length && m.every((b, i) => raw[i] === b);
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
const kidOfSpki = async (spki) => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', spki))).slice(0, 16);
const unhex = (h) => Uint8Array.from(h.match(/../g) || [], (x) => parseInt(x, 16));
async function importAuditPub(p) {
  if (!p?.spki) return null;
  const spki = unb64(p.spki);
  if (p.kid !== await kidOfSpki(spki)) return null; // inconsistent pub record: do not use it
  return { key: await crypto.subtle.importKey('spki', spki, EC, true, []), kid8: unhex(p.kid) };
}
async function auditV2Key(secret, eph, kid8) {
  const ikm = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: cat(eph, kid8), info: enc.encode('entityc-audit-v2') },
    ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function sealPub(pub, bytes, aad) {
  const e = await crypto.subtle.generateKey(EC, false, ['deriveBits']);
  const eph = new Uint8Array(await crypto.subtle.exportKey('spki', e.publicKey));
  const key = await auditV2Key(new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: pub.key }, e.privateKey, 256)), eph, pub.kid8);
  const iv = rand(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: cat(enc.encode(aad), pub.kid8, eph) }, key, bytes));
  return cat(AUDIT2_MAGIC, pub.kid8, eph, iv, ct);
}
async function openPub(privs, raw, aad) {
  const kid8 = raw.subarray(4, 12), eph = raw.subarray(12, 103), kid = hex(kid8);
  const priv = privs.find((p) => p.kid === kid);
  if (!priv) throw new Error('no-audit-key');
  const peer = await crypto.subtle.importKey('spki', eph, EC, false, []);
  const key = await auditV2Key(new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, priv.key, 256)), eph, kid8);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(103, 115), additionalData: cat(enc.encode(aad), kid8, eph) }, key, raw.subarray(115)));
}
// index2.bin = 'EAI2' then records [u32 BE length | sealed record]; a writer appends one record without reading any.
function idx2Frames(raw) {
  if (!hasMagic(raw, IDX2_MAGIC)) throw new Error('index2: bad header');
  const out = [], dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  for (let p = 4; p < raw.length;) {
    const n = dv.getUint32(p); p += 4;
    if (p + n > raw.length) throw new Error('index2: truncated');
    out.push(raw.subarray(p, p + n)); p += n;
  }
  return out;
}
const idx2Frame = (rec) => { const h = new Uint8Array(4); new DataView(h.buffer).setUint32(0, rec.length); return cat(h, rec); };
const tgt = (n) => (n ? { id: n.id, name: n.parent ? n.name : '', path: pathOf(n.id) } : null);

// audit(action, target, result, extra): never throws, never blocks.
function audit(action, target = null, result = 'ok', extra = {}) {
  try {
    const A = auditState, t = new Date();
    const h = parseHash();
    const e = {
      ts_utc: t.toISOString(), client_ts_offset_min: t.getTimezoneOffset(),
      tz: Intl.DateTimeFormat().resolvedOptions().timeZone || '',
      session_id: A.sid, seq: A.seq++, prev_hash: '',
      actor: state.slotName || null, action,
      target: target || null, result, reason: extra.reason || null,
      size: extra.size ?? null, mime: extra.mime ?? null, count: extra.count ?? null,
      user_agent: navigator.userAgent, language: navigator.language,
      screen: `${screen.width}x${screen.height}`, viewport: `${innerWidth}x${innerHeight}`,
      page: location.pathname + '#' + new URLSearchParams([['p', h.p || ''], ['f', h.f || '']].filter((x) => x[1])).toString(),
      app: APP_VERSION, flush_token_holder: !!state.token, admin: state.admin,
    };
    const meta = action === 'audit flush';
    A.chain = A.chain.then(async () => {
      e.prev_hash = A.last;
      const s = JSON.stringify(e);
      A.last = await sha256hex(s);
      A.queue.push({ s, h: A.last, seq: e.seq, meta });
    }).catch(() => {});
    if (!meta) auditSchedule();
    auditStatus();
  } catch { /* logging must never break the app */ }
}
// What seals new batches, captured at flush time: the v2 public key once an admin enabled it, else the v1 CEK key.
const auditSealer = () => (state.auditPub ? { pub: state.auditPub } : state.auditKey ? { key: state.auditKey } : null);
function auditSchedule() {
  const A = auditState;
  if (!state.token || !auditSealer()) return;
  clearTimeout(A.timer);
  A.timer = setTimeout(() => { auditFlush(); }, AUDIT_FLUSH_MS);
}
const auditPending = () => auditState.queue.filter((e) => !e.meta).length + (auditState.inflight ? auditState.inflight.entries.filter((e) => !e.meta).length : 0);
function auditStatus() {
  const st = document.getElementById('audit-status');
  if (!st) return;
  const n = auditPending();
  st.textContent = !state.token
    ? `audit: ${n} event(s) queued in memory, not saved without a GitHub token (lost when this tab closes)`
    : auditState.lastErr ? `audit: ${n} unsynced, sync failed (${auditState.lastErr}), retrying`
    : n ? `audit: ${n} queued` : 'audit: synced';
}

async function auditFlush(ctx) {
  const A = auditState;
  const sealer = ctx?.sealer ?? auditSealer(), token = ctx?.token ?? state.token;
  if (!token || !sealer) { auditStatus(); return false; }
  while (A.flushing) await A.flushing;
  A.flushing = doAuditFlush(sealer, token);
  const ok = await A.flushing;
  A.flushing = null;
  return ok;
}

async function doAuditFlush(sealer, token) {
  const A = auditState;
  let batches = 0, total = 0;
  clearTimeout(A.timer); clearTimeout(A.retry);
  const release = await acquire();
  try {
    await A.chain;
    while (A.inflight || A.queue.length) {
      if (!A.inflight) {
        const entries = A.queue.splice(0), name = hex(rand(16));
        const plain = enc.encode(JSON.stringify({ format: 'EntityC-audit-1', entries: entries.map((x) => x.s) }));
        const bytes = sealer.pub ? await sealPubBatch(sealer.pub, plain, 'audit:' + name) : await sealBatch(sealer.key, plain, 'audit:' + name);
        A.inflight = { name, bytes, entries, meta: { name, session: A.sid, first: entries[0].seq, last: entries.at(-1).seq,
          n: entries.length, h: entries.at(-1).h, ts: now(), sha: await sha256hex(bytes) } };
      }
      const b = A.inflight;
      const put = await ghReq('PUT', `${AUDIT_DIR}/${b.name}.bin`, { content: b64(b.bytes) }, undefined, token);
      if (!put.ok && put.status !== 422) throw new Error(`blob http-${put.status}`); // 422: a retry of a write that landed
      for (let attempt = 0; ; attempt++) {
        const file = sealer.pub ? 'index2.bin' : 'index.bin';
        const g = await ghReq('GET', `${AUDIT_DIR}/${file}`, null, 'application/vnd.github.object+json', token);
        let sha, raw = null, idx = { format: 'EntityC-audit-index-1', batches: [] };
        if (g.status !== 404) {
          if (!g.ok) throw new Error(`index http-${g.status}`);
          sha = (await g.json()).sha;
          raw = await ghBlob(sha, token);
          if (!sealer.pub) idx = JSON.parse(dec.decode(await openBytes(sealer.key, raw, 'audit-index'))); // undecryptable: throw, never overwrite
        }
        let sealed;
        if (sealer.pub) { // v2: append one sealed record; the old records are never read or decrypted here
          if (raw) idx2Frames(raw); // framing check only: refuse to extend a damaged file
          const rec = await sealPubBatch(sealer.pub, enc.encode(JSON.stringify({ format: 'EntityC-audit-index-2', batch: b.meta })), 'audit-index');
          sealed = cat(raw || IDX2_MAGIC, idx2Frame(rec));
        } else {
          if (!idx.batches.some((x) => x.name === b.name)) idx.batches.push(b.meta);
          sealed = await auditSeal(sealer.key, enc.encode(JSON.stringify(idx)), 'audit-index');
        }
        const p = await ghReq('PUT', `${AUDIT_DIR}/${file}`, sha ? { content: b64(sealed), sha } : { content: b64(sealed) }, undefined, token);
        if (p.ok) break;
        if ((p.status === 409 || p.status === 422) && attempt < 2) continue;
        throw new Error(`index http-${p.status}`);
      }
      A.inflight = null; batches++; total += b.meta.n;
    }
    A.lastErr = '';
    if (batches) audit('audit flush', '', 'ok', { count: total });
    return true;
  } catch (err) {
    const why = String(err?.message || err).slice(0, 60);
    if (A.lastErr !== why) audit('audit flush', '', 'error', { reason: why });
    A.lastErr = why;
    A.retry = setTimeout(() => { auditFlush(); }, AUDIT_RETRY_MS);
    return false;
  } finally { release(); auditStatus(); }
}

function auditRow() {
  const tokenIn = el('input', { type: 'password', id: 'audit-token', class: 'gh-token', placeholder: 'GitHub token to sync the audit log (memory only)', autocomplete: 'off', spellcheck: false, hidden: true });
  tokenIn.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { tokenIn.value = ''; tokenIn.hidden = true; return; }
    if (e.key !== 'Enter') return;
    e.preventDefault();
    const t = tokenIn.value.trim(); tokenIn.value = '';
    if (!t) return;
    audit('token supplied', '', 'ok', { reason: 'audit-sync' }); // before the assignment: flush_token_holder = token held at event time
    state.token = t; tokenIn.hidden = true;
    auditFlush();
  });
  const btn = el('button', { id: 'btn-audit', onclick: () => { if (state.token) auditFlush(); else { tokenIn.hidden = false; tokenIn.focus(); } } }, 'sync audit log');
  const row = el('div', { class: 'audit' }, btn, tokenIn, el('span', { class: 'muted', id: 'audit-status' }));
  setTimeout(auditStatus);
  return row;
}

window.addEventListener('error', (e) => audit('error', '', 'error', { reason: String(e.message || 'error').slice(0, 80) }));
window.addEventListener('unhandledrejection', (e) => audit('error', '', 'error', { reason: String(e.reason?.message || e.reason || 'rejection').slice(0, 80) }));
window.addEventListener('pagehide', () => { audit('page hide'); auditFlush(); });

// ---------- viewer ----------
function closeViewer() {
  const v = state.viewer;
  if (!v) return;
  state.viewer = null;
  audit('file view close', tgt(v.file));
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
  let timer = 0, pdfTask = null, pdfDoc = null, buffer = null, gen = 0, msgOff = null;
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
    if (msgOff) { msgOff(); msgOff = null; }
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
  state.viewer = { id: file.id, file, root, unload, onKey, hide };
  audit('file view open', tgt(file), 'ok', { size: file.size, mime: file.mime });
  document.body.append(root);

  const my = gen;
  (async () => {
    let ct = state.local.get(file.blob); // uploaded this session: Pages may not have deployed it yet
    if (!ct) {
      const r = await fetchFresh('data/' + file.blob + '.bin');
      if (!r.ok) throw new Error('HTTP ' + r.status);
      ct = new Uint8Array(await r.arrayBuffer());
    }
    await checkBlob(file, ct);
    const plain = await openBytes(state.cek, ct, 'blob:' + file.blob);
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
    } else if (file.mime === 'text/html') {
      // sandboxed viewer: opaque origin (no allow-same-origin), own CSP, no network; plaintext goes in by postMessage only
      const html = dec.decode(buffer);
      buffer.fill(0); buffer = null;
      const fr = el('iframe', { id: 'html-frame', title: 'page', sandbox: 'allow-scripts', referrerpolicy: 'no-referrer', src: 'viewer.html' });
      const onMsg = (e) => {
        if (e.source !== fr.contentWindow) return;
        if (e.data === 'ready') { fr.contentWindow.postMessage({ html }, '*'); root.dataset.rendered = '1'; }
        else if (e.data === 'esc') go(dir.id);
        else if (e.data === 'act') show();
      };
      window.addEventListener('message', onMsg);
      msgOff = () => window.removeEventListener('message', onMsg);
      stage.append(fr);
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
  })().catch((err) => { if (my === gen) { cover.textContent = 'cannot open file'; audit('file view open', tgt(file), 'error', { reason: String(err?.message || err).slice(0, 80), size: file.size, mime: file.mime }); } });
}

// ---------- downloads, zip, GitHub ----------
// Download gate: the user re-types their own password (same PBKDF2+GCM keyslot unwrap as the login);
// only a correct password plus Enter starts the download. The password is never stored.
const DL_MAX_FAILS = 5, DL_LOCK_MS = 30000;
let dlFails = 0, dlLockUntil = 0; // memory only
function askDownload(file, opener) {
  if (!can('download')) return;
  document.getElementById('dl-overlay')?.remove();
  audit('download overlay open', tgt(file), 'ok', { size: file.size, mime: file.mime });
  let pw = null, working = false;
  const input = el('input', { type: 'password', id: 'dl-pw', autocomplete: 'off', 'aria-label': 'your password', placeholder: 'your password, then Enter' });
  const err = el('p', { class: 'err', id: 'dl-err', role: 'alert' });
  const cancel = el('button', { id: 'dl-cancel', onclick: () => close(true) }, 'cancel');
  const box = el('div', { class: 'panel dlbox', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'dl-title' },
    el('h2', { id: 'dl-title' }, 'Download warning'),
    el('p', { id: 'dl-warn' }, 'The downloaded document must be saved, and must reside at all times, in accordance with the requirements defined in any confidentiality / NDA agreements signed between Entity\u2019s CEO and the current user.'),
    el('p', { class: 'muted' }, 'Type your own password and press Enter to download.'),
    input, err, cancel);
  const root = el('div', { class: 'overlay', id: 'dl-overlay' }, box);
  const onKey = (e) => {
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close(true); return; }
    if (e.key === 'Tab') { // keep focus inside the dialog
      const f = [input, cancel], i = f.indexOf(document.activeElement);
      e.preventDefault(); f[(i + (e.shiftKey ? -1 : 1) + f.length) % f.length].focus();
    }
  };
  function close(cancelled) {
    if (cancelled === true) audit('download cancel', tgt(file));
    input.value = ''; pw = null;
    document.removeEventListener('keydown', onKey, true);
    root.remove();
    if (opener?.isConnected) opener.focus();
  }
  input.addEventListener('keydown', async (e) => {
    if (e.key !== 'Enter') return;
    e.preventDefault();
    if (working || !input.value) return;
    pw = input.value; input.value = ''; err.textContent = '';
    if (Date.now() < dlLockUntil) { pw = null; audit('download attempt', tgt(file), 'denied', { reason: 'lockout' }); err.textContent = `too many wrong tries, wait ${Math.ceil((dlLockUntil - Date.now()) / 1000)} s`; return; }
    working = true; busy(true);
    try {
      const slot = state.doc.slots.find((s) => s.name === state.slotName);
      let ok = false;
      try { await unwrapSlot(slot, pw); ok = true; } catch { ok = false; }
      pw = null;
      if (!ok) {
        audit('wrong password attempt', tgt(file), 'denied', { reason: 'download-gate', count: dlFails + 1 });
        if (++dlFails >= DL_MAX_FAILS) { dlFails = 0; dlLockUntil = Date.now() + DL_LOCK_MS; audit('lockout start', tgt(file), 'denied', { reason: 'download-gate', count: DL_MAX_FAILS }); err.textContent = 'wrong password, too many tries: locked for 30 s'; }
        else err.textContent = 'wrong password';
        input.focus();
        return;
      }
      dlFails = 0;
      let ct = state.local.get(file.blob);
      if (!ct) {
        const r = await fetchFresh('data/' + file.blob + '.bin');
        if (!r.ok) throw new Error('HTTP ' + r.status);
        ct = new Uint8Array(await r.arrayBuffer());
      }
      await checkBlob(file, ct);
      const plain = await openBytes(state.cek, ct, 'blob:' + file.blob);
      download(file.name, plain, file.mime || 'application/octet-stream');
      audit('download success', tgt(file), 'ok', { size: plain.length, mime: file.mime });
      setTimeout(() => plain.fill(0), 6000); // after the object URL is revoked
      close();
    } catch (e2) { pw = null; audit('download error', tgt(file), 'error', { reason: String(e2?.message || e2).slice(0, 80) }); err.textContent = 'cannot download file'; input.focus(); }
    finally { working = false; busy(false); }
  });
  document.addEventListener('keydown', onKey, true);
  document.body.append(root);
  input.focus();
}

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

// Commit files via the GitHub Contents API. The token stays in memory; onDone may adopt it for the session.
function ghPanel(getFiles, message, onDone) {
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
    const target = { repo: repo.value.trim(), branch: branch.value, dir: dir.value.replace(/^\/+|\/+$/g, '') };
    const release = await acquire();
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
      release();
      status.textContent = `committed ${files.length} file(s)`;
      if (onDone) onDone(tok, target);
    } catch (err) { status.textContent = String(err.message || err); }
    finally { release(); btn.disabled = false; }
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
      // the setup entry ships with the setup files: this page keeps nothing across the reload
      const logKey = await deriveLogKey((await unwrapSlot(slot, a)).ikm);
      files.push({ path: 'data/log.bin', bytes: await sealLog(logKey, [logEntry('setup', n, n)]) });
      // last: commits are sequential, so a partial failure never leaves a login without its manifest and files
      files.push({ path: 'keyslots.json', bytes: enc.encode(keyslotsJson()) });
      const z = zip(files);
      box.replaceChildren(
        el('h2', {}, 'EntityC setup done'),
        el('p', {}, `${files.length} files generated (keyslots.json, data/manifest.bin, data/log.bin, ${files.length - 3} encrypted blobs). Unzip into the EntityC folder of the repo and commit, or commit them via GitHub below. Then reload this page and log in.`),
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
  if (!(can('show_users') || can('users') || can('perms')) || document.getElementById('pw-overlay')) return;
  audit('passwords open');
  const editor = can('users') || can('perms');
  const lines = el('div', { class: 'pw-lines' });
  const name = el('input', { placeholder: 'name', autocomplete: 'off', id: 'pw-name' });
  const pass = el('input', { type: 'password', placeholder: `password (min ${MIN_PW})`, autocomplete: 'off', id: 'pw-pass' });
  const msg = el('div', { class: 'err pw-msg' });
  const create = el('button', { id: 'pw-create' }, 'create');
  const adminBox = el('input', { type: 'checkbox', id: 'pw-admin' });
  const form = el('div', { class: 'pw-form', hidden: true }, name, pass, el('label', { class: 'muted' }, adminBox, ' admin'), create, msg);
  // enable audit key: generate the pair here, wrap the private key into THIS admin's slot only (password re-entered)
  const akPass = el('input', { type: 'password', placeholder: 'your password to wrap the audit key', autocomplete: 'off', id: 'pw-audit-pass' });
  const akGo = el('button', { id: 'pw-audit-go' }, 'create audit key');
  const akForm = el('div', { class: 'pw-form', hidden: true }, akPass, akGo);
  const akBtn = el('button', { id: 'pw-audit-key', onclick: () => {
    if (state.doc.audit_pub) { msg.textContent = 'audit key already enabled'; form.hidden = false; return; }
    akForm.hidden = !akForm.hidden; if (!akForm.hidden) akPass.focus();
  } }, 'enable audit key');
  const akNote = el('p', { class: 'muted', id: 'pw-audit-note' });
  // enable permissions (founder, once): password re-entered, token for the two commits
  const peStatus = el('span', { class: 'muted', id: 'pw-perm-status' });
  const pePass = el('input', { type: 'password', placeholder: 'your password', autocomplete: 'off', id: 'pw-perm-pass' });
  const peTok = el('input', { type: 'password', placeholder: 'fine-grained GitHub token (memory only)', autocomplete: 'off', id: 'pw-perm-token' });
  const peGo = el('button', { id: 'pw-perm-go' }, 'enable permissions now');
  const peForm = el('div', { class: 'pw-form', hidden: true }, pePass, peTok, peGo, peStatus);
  const peBtn = !state.policy && state.admin ? el('button', { id: 'pw-perm-enable', onclick: () => { peForm.hidden = !peForm.hidden; if (!peForm.hidden) pePass.focus(); } }, 'enable permissions') : null;
  peGo.addEventListener('click', async () => {
    const p = pePass.value, t = peTok.value.trim(); pePass.value = ''; peTok.value = '';
    if (!p || !t) { peStatus.textContent = 'password and token required'; return; }
    peGo.disabled = true; busy(true);
    try { await enablePermissions(p, t, (x) => { peStatus.textContent = x; }); state.dirty = false; await refresh(); }
    catch (err) { peStatus.textContent = 'failed: ' + (err.message || err); audit('permissions enable', state.slotName, 'error', { reason: String(err.message || err).slice(0, 80) }); }
    finally { peGo.disabled = false; busy(false); }
  });
  akGo.addEventListener('click', async () => {
    msg.textContent = '';
    const p = akPass.value; akPass.value = '';
    const slot = state.doc.slots.find((x) => x.name === state.slotName);
    if (!p || !slot || state.doc.audit_pub) return;
    akGo.disabled = true; busy(true);
    try {
      const { ikm } = await unwrapSlot(slot, p); // wrong password throws
      const pair = await crypto.subtle.generateKey(EC, true, ['deriveBits']);
      const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey)), kid = await kidOfSpki(spki);
      slot.audit = [...(slot.audit || []), await wrapAuditPriv(ikm, slot.name, kid, pair.privateKey)];
      state.doc.audit_pub = { alg: 'ECDH-P-256', kid, spki: b64(spki) };
      state.auditPrivs = [{ kid, key: pair.privateKey }]; // so this session can add admins; v2 writing starts after the commit and a reload
      state.dirty = true; akForm.hidden = true; await refresh();
      audit('audit key enable', slot.name);
    } catch { msg.textContent = 'wrong password'; form.hidden = false; }
    finally { akGo.disabled = false; busy(false); }
  });
  const saveState = el('span', { class: 'muted pw-dirty' });
  const logErr = el('span', { class: 'err log-err' });
  const close = () => { root.remove(); document.removeEventListener('keydown', onKey, true); };
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  const root = el('div', { class: 'overlay', id: 'pw-overlay' }, el('div', { class: 'panel' },
    el('button', { class: 'close', title: 'close', onclick: close }, 'x'),
    el('div', { class: 'pw-top' },
      can('users') ? el('button', { id: 'pw-add', onclick: () => { if (!can('users')) return; form.hidden = !form.hidden; if (!form.hidden) name.focus(); } }, 'add') : null,
      editor ? el('button', { id: 'pw-save', onclick: async () => {
        try { await signPermDocs(); } catch (err) { msg.textContent = String(err.message || err); form.hidden = false; return; }
        download('keyslots.json', enc.encode(keyslotsJson()), 'application/json'); state.dirty = false; refresh(); audit('keyslots download', 'keyslots.json');
      } }, 'save keyslots.json') : null,
      state.admin ? akBtn : null, peBtn, saveState, logErr),
    akForm, peForm,
    el('p', { class: 'muted' }, 'Deleting a password does not revoke anyone who already has the content key.'),
    el('p', { class: 'muted', id: 'pw-perm-note' }, state.policy
      ? 'Permissions on: write permissions, admin and show log are keys sealed to an account; edits are signed with your keys when you commit. Removing a write permission withdraws its key from the account but does not rotate it: a former holder may have kept a copy (rotation not built).'
      : 'Permissions not enforced: every admin can do everything, others can view and download. Enabling (founder, needs the audit key) creates the signing keys, seals them into your account only and signs the content list.'),
    akNote,
    el('div', { class: 'pw-body' }, lines, form),
    editor ? ghPanel(async () => { await signPermDocs(); state.dirty = false; setTimeout(refresh); return [{ path: 'keyslots.json', bytes: enc.encode(keyslotsJson()) }]; }, 'EntityC: update keyslots', (tok, t) => {
      if (!editor) return;
      // a token that just wrote this folder also serves the other admin writes (memory only)
      if (t.repo === GH_REPO && t.branch === GH_BRANCH && t.dir === GH_DIR) { audit('token supplied', '', 'ok', { reason: 'keyslots-commit' }); state.token = tok; }
      audit('keyslots commit', 'keyslots.json');
      auditFlush();
    }) : null));
  async function refresh() {
    const slots = state.doc.slots;
    const rows = await Promise.all(slots.map(async (s) => el('div', { class: 'pw-line', 'data-name': s.name },
      can('users') ? el('button', { class: 'pw-del', title: 'delete', onclick: () => {
        if (!can('users')) return;
        if (s.admin && slots.filter((x) => x.admin).length === 1) { audit('account delete', s.name, 'denied', { reason: 'last-admin' }); msg.textContent = 'cannot delete the last admin'; form.hidden = false; return; }
        slots.splice(slots.indexOf(s), 1); state.dirty = true; if (state.policy) state.usersDirty = true; refresh(); audit('account delete', s.name);
      } }, '-') : null,
      state.policy && can('perms') ? el('button', { class: 'pw-perms', 'data-name': s.name, onclick: () => openPermissions(s, () => { state.dirty = true; refresh(); }) }, 'permissions') : null,
      el('span', { class: 'pw-text' }, `${s.name} : ${await fingerprint(s)} : ${fmtTime(s.created)} : ${fmtTime(s.last_access)}`
        + (state.policy ? ` : ${(state.grants[s.name] || (state.policy.grants ? DEFAULT_PERMS : ['?'])).join(' ')}${await slotListed(s) ? '' : ' : NOT SIGNED'}${s.box_pub ? '' : ' : legacy'}` : '')))));
    lines.replaceChildren(...rows);
    saveState.textContent = state.dirty ? 'unsaved changes' : '';
    akBtn.textContent = state.doc.audit_pub ? 'audit key on' : 'enable audit key';
    akNote.textContent = !state.doc.audit_pub
      ? 'Audit key off: audit entries are sealed with the content key, so every password holder can read or forge them. Enabling creates a key pair, wraps the private key into your admin slot only, and needs a keyslots.json commit. Other existing admins must then be re-added by an admin who holds the audit key. If every such admin loses their password, the log becomes unreadable.'
      : state.auditPrivs.length
        ? 'Audit key on: entries are sealed to the public key; only admins whose slot holds the audit key can read them. New admins you add receive it; non-admin accounts never do. Rotation: not built; a new pair would be added beside the old one.'
        : 'Audit key on, but your slot does not hold it: you cannot read audit entries or add admins. An enrolled admin must re-add you.';
  }
  create.addEventListener('click', async () => {
    msg.textContent = '';
    const n = name.value.trim(), p = pass.value;
    if (!/^[\w.-]{1,64}$/.test(n)) { msg.textContent = 'name: letters, digits, _ . - (max 64)'; return; }
    if (state.doc.slots.some((s) => s.name === n)) { msg.textContent = 'name exists'; return; }
    if (p.length < MIN_PW) { msg.textContent = `min ${MIN_PW} characters`; return; }
    const isAdmin = adminBox.checked;
    if (isAdmin && state.doc.audit_pub && !state.auditPrivs.some((k) => k.kid === state.doc.audit_pub.kid)) { msg.textContent = 'this admin does not hold the audit key; it cannot add an admin'; return; }
    if (!can('users')) return;
    pass.value = '';
    create.disabled = true; busy(true);
    try {
      if (state.policy) { // pinned slot with a box key; listed in the user list signed on save; admin = all keys sealed to it
        const slot = await makeSlot(n, p, state.cek, isAdmin, [], state.policy.rootKid);
        newSlots.add(slot); state.doc.slots.push(slot); state.usersDirty = true;
        if (isAdmin) await setGrants(slot, ['admin']);
      } else state.doc.slots.push(await makeSlot(n, p, state.cek, isAdmin, isAdmin ? state.auditPrivs : []));
      name.value = ''; adminBox.checked = false; state.dirty = true; await refresh();
      audit('account create', n, 'ok', { reason: isAdmin ? 'admin' : 'user' });
    } catch (err) { msg.textContent = String(err.message || err); }
    finally { create.disabled = false; busy(false); }
  });
  document.addEventListener('keydown', onKey, true);
  document.body.append(root);
  await refresh();
}

// ---------- permissions overlay ----------
function openPermissions(slot, onSaved) {
  if (!state.policy || !can('perms') || document.getElementById('perm-overlay')) return;
  const cur = new Set(state.grants[slot.name] || DEFAULT_PERMS), boxes = {};
  const msg = el('div', { class: 'err perm-msg' });
  const sync = () => {
    for (const p of PERMS) if (p !== 'admin') { if (boxes.admin.checked) boxes[p].checked = true; boxes[p].disabled = boxes.admin.checked || p === 'view'; }
  };
  const rows = PERMS.map((p) => {
    boxes[p] = el('input', { type: 'checkbox', 'data-perm': p, onchange: sync });
    boxes[p].checked = p === 'view' || cur.has('admin') || cur.has(p);
    return el('label', { class: 'perm-row' }, boxes[p], ' ' + PERM_LABEL[p]);
  });
  const close = () => { root.remove(); document.removeEventListener('keydown', onKey, true); };
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  const apply = el('button', { id: 'perm-apply' }, 'apply');
  apply.addEventListener('click', async () => {
    if (!can('perms')) return;
    msg.textContent = ''; apply.disabled = true; busy(true);
    try {
      const want = boxes.admin.checked ? ['admin'] : PERMS.filter((p) => boxes[p].checked);
      const gone = await setGrants(slot, want);
      audit('permissions change', slot.name, 'ok', { reason: want.join(' ').slice(0, 80) });
      close(); onSaved(gone);
    } catch (err) { msg.textContent = String(err.message || err); }
    finally { apply.disabled = false; busy(false); }
  });
  const root = el('div', { class: 'overlay', id: 'perm-overlay', 'data-name': slot.name }, el('div', { class: 'panel' },
    el('button', { class: 'close', title: 'close', onclick: close }, 'x'),
    el('p', {}, 'permissions: ' + slot.name),
    el('div', { class: 'perm-list' }, ...rows), apply, msg,
    el('p', { class: 'muted' }, 'Apply, then commit keyslots.json in the passwords panel. Granting a write permission, show log or admin seals that key to this account and needs you to hold it. Download and show users are honored by the page only: whoever can view a file holds its plaintext.')));
  document.addEventListener('keydown', onKey, true);
  document.body.append(root);
  sync();
}

boot();
