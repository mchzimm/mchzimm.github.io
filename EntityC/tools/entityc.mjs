#!/usr/bin/env node
// EntityC-tools: manage the encrypted EntityC folder from the command line (Node >= 18, no dependencies).
// Holds no secrets. The password is read with hidden input from the terminal
// (or as one line from stdin when stdin is not a terminal). It is never accepted on argv.
//
// Usage (run from anywhere; --dir defaults to the EntityC folder this script lives in):
//   node tools/entityc.mjs ls
//   node tools/entityc.mjs add <local-file.md|.pdf|.txt> [<vault folder path, e.g. a/b>]
//   node tools/entityc.mjs mkdir <vault folder path>
//   node tools/entityc.mjs rm <vault path>            (file or empty folder; deletes its blob)
//   node tools/entityc.mjs cat <vault file path>      (writes DECRYPTED bytes to stdout)
//   node tools/entityc.mjs audit [print|verify]       (decrypt .audit/, print entries, verify the hash chains; exit 1 on FAIL;
//                                                      sealed-to-audit-key entries need an admin password whose slot holds the audit key)
// Then commit the data/ changes (keyslots.json is not modified). Plaintext is never written to the EntityC folder.
//
// Format (shared with app.js): keyslots.json slots wrap the 256-bit content key (CEK) with
// AES-256-GCM under PBKDF2-SHA256(password, salt, iterations); AAD "EntityC-slot:<name>" (+ "|pin:<root kid>" on pinned slots).
// Permissions enforced (keyslots.json has "perm"): every manifest change must be signed with a permission key,
// which this tool does not do: add/mkdir/rm/ls/cat refuse (use the page); audit still works for slots with the audit key.
// data/manifest.bin and data/<blob>.bin = IV(12) || ciphertext || tag(16), AAD "manifest" / "blob:<id>".

import { pbkdf2Sync, createCipheriv, createDecipheriv, randomBytes, hkdfSync, createHash, createPrivateKey, createPublicKey, diffieHellman } from 'node:crypto';
import { readFileSync, writeFileSync, unlinkSync, existsSync, renameSync, readdirSync } from 'node:fs';
import { basename, dirname, join, extname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const args = process.argv.slice(2);
let dir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const di = args.indexOf('--dir');
if (di >= 0) { dir = resolve(args[di + 1]); args.splice(di, 2); }
const [cmd, ...rest] = args;
const MIMES = { '.md': 'text/markdown', '.markdown': 'text/markdown', '.pdf': 'application/pdf', '.txt': 'text/plain', '.html': 'text/html', '.htm': 'text/html' };

function die(msg) { process.stderr.write(msg + '\n'); process.exit(1); }
if (!cmd || cmd === '-h' || cmd === '--help') {
  process.stdout.write(readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n').slice(1, 19).map((l) => l.replace(/^\/\/ ?/, '')).join('\n') + '\n');
  process.exit(cmd ? 0 : 1);
}

function gcmOpen(key, buf, aad) {
  const d = createDecipheriv('aes-256-gcm', key, buf.subarray(0, 12));
  d.setAAD(Buffer.from(aad)); d.setAuthTag(buf.subarray(buf.length - 16));
  return Buffer.concat([d.update(buf.subarray(12, buf.length - 16)), d.final()]);
}
function gcmSeal(key, plain, aad) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(plain), c.final()]);
  return Buffer.concat([iv, ct, c.getAuthTag()]); // same layout as WebCrypto: iv || ct || tag
}

function readPassword() {
  return new Promise((res, rej) => {
    const stdin = process.stdin;
    if (!stdin.isTTY) {
      let s = '';
      stdin.setEncoding('utf8');
      stdin.on('data', (d) => { s += d; const i = s.indexOf('\n'); if (i >= 0) { stdin.pause(); res(s.slice(0, i).replace(/\r$/, '')); } });
      stdin.on('end', () => res(s.replace(/\r?\n$/, '')));
      stdin.on('error', rej);
      return;
    }
    process.stderr.write('password: ');
    let s = '';
    stdin.setRawMode(true); stdin.resume(); stdin.setEncoding('utf8');
    const done = (v) => { stdin.setRawMode(false); stdin.pause(); stdin.removeListener('data', on); process.stderr.write('\n'); v == null ? rej(new Error('aborted')) : res(v); };
    const on = (d) => {
      for (const ch of d) {
        if (ch === '\r' || ch === '\n') return done(s);
        if (ch === '\u0003' || ch === '\u0004') return done(null);
        if (ch === '\u007f' || ch === '\b') s = s.slice(0, -1); else s += ch;
      }
    };
    stdin.on('data', on);
  });
}

function unlockCek(slots, pw) {
  for (const s of slots) {
    const kek = pbkdf2Sync(pw, Buffer.from(s.salt, 'base64'), s.iterations, 32, 'sha256');
    const wrapped = Buffer.from(s.wrapped, 'base64');
    const iv = Buffer.from(s.iv, 'base64');
    try { return { cek: gcmOpen(kek, Buffer.concat([iv, wrapped]), 'EntityC-slot:' + s.name + (s.pin ? '|pin:' + s.pin : '')), slot: s, kek }; } catch { /* next slot */ }
  }
  return null;
}

// Audit private keys: slot.audit = [{ kid, iv, wrapped }], AES-256-GCM under HKDF(PBKDF2 output, 'entityc-audit-wrap-v1').
// Whatever unwraps is usable (the slot content is the only authority, not the admin flag).
function slotAuditKeys(slot, kek) {
  const wk = Buffer.from(hkdfSync('sha256', kek, Buffer.alloc(0), 'entityc-audit-wrap-v1', 32)), out = [];
  for (const a of Array.isArray(slot.audit) ? slot.audit : []) {
    try { out.push({ kid: a.kid, key: createPrivateKey({ key: gcmOpen(wk, Buffer.concat([Buffer.from(a.iv, 'base64'), Buffer.from(a.wrapped, 'base64')]), `EntityC-auditkey:${slot.name}:${a.kid}`), format: 'der', type: 'pkcs8' }) }); } catch { /* skip */ }
  }
  return out;
}
const A2 = Buffer.from('EAB2'), I2 = Buffer.from('EAI2');
const isV2 = (raw) => raw.length > 115 && raw.subarray(0, 4).equals(A2);
// v2 blob = 'EAB2' | kid8 | ephemeral SPKI (91) | IV (12) | ct | tag; see app.js (sealPub / openPub).
function openV2(privs, raw, aad) {
  const kid8 = raw.subarray(4, 12), eph = raw.subarray(12, 103), p = privs.find((k) => k.kid === kid8.toString('hex'));
  if (!p) throw new Error('no audit key for this entry');
  const secret = diffieHellman({ privateKey: p.key, publicKey: createPublicKey({ key: eph, format: 'der', type: 'spki' }) });
  const key = Buffer.from(hkdfSync('sha256', secret, Buffer.concat([eph, kid8]), 'entityc-audit-v2', 32));
  return gcmOpen(key, raw.subarray(103), Buffer.concat([Buffer.from(aad), kid8, eph]));
}
function idx2Frames(raw) {
  if (raw.length < 4 || !raw.subarray(0, 4).equals(I2)) throw new Error('index2: bad header');
  const out = [];
  for (let p = 4; p < raw.length;) { const n = raw.readUInt32BE(p); p += 4; if (p + n > raw.length) throw new Error('index2: truncated'); out.push(raw.subarray(p, p + n)); p += n; }
  return out;
}

function writeAtomic(path, bytes) { const tmp = path + '.tmp-' + randomBytes(4).toString('hex'); writeFileSync(tmp, bytes); renameSync(tmp, path); }

function findPath(root, path) {
  let n = root;
  for (const part of path.split('/').filter(Boolean)) {
    n = (n.children || []).find((c) => c.name === part);
    if (!n) return null;
  }
  return n;
}
function ensureDir(root, path) {
  let n = root;
  for (const part of path.split('/').filter(Boolean)) {
    let c = (n.children || []).find((x) => x.name === part);
    if (!c) { c = { id: randomBytes(8).toString('hex'), type: 'dir', name: part, children: [] }; n.children.push(c); }
    if (c.type !== 'dir') die(`not a folder: ${part}`);
    n = c;
  }
  return n;
}

const ksPath = join(dir, 'keyslots.json');
const mfPath = join(dir, 'data', 'manifest.bin');
if (!existsSync(ksPath) || !existsSync(mfPath)) die(`no keyslots.json / data/manifest.bin in ${dir}: run first-run setup in the page and commit its files first`);
const ksDoc = JSON.parse(readFileSync(ksPath, 'utf8')), slots = ksDoc.slots || [];
if (ksDoc.perm && cmd !== 'audit') die('permissions are enforced on this folder: changes must be signed with a permission key, which this tool does not do; use the page');
const pw = await readPassword();
const unlocked = unlockCek(slots, pw);
if (!unlocked) die('wrong password');
const cek = unlocked.cek;
const manifest = JSON.parse(gcmOpen(cek, readFileSync(mfPath), 'manifest').toString('utf8'));
const root = manifest.root;
const saveManifest = () => writeAtomic(mfPath, gcmSeal(cek, Buffer.from(JSON.stringify(manifest)), 'manifest'));

if (cmd === 'ls') {
  (function walk(n, pre) {
    for (const c of n.children || []) {
      process.stdout.write(`${pre}${c.name}${c.type === 'dir' ? '/' : `  (${c.mime}, ${c.size} B)`}\n`);
      if (c.type === 'dir') walk(c, pre + '  ');
    }
  })(root, '');
} else if (cmd === 'add') {
  const [src, dest = ''] = rest;
  if (!src) die('add <local file> [vault folder]');
  const mime = MIMES[extname(src).toLowerCase()];
  if (!mime) die('only .md .markdown .pdf .txt .html .htm');
  const folder = ensureDir(root, dest);
  const name = basename(src);
  if (folder.children.some((c) => c.name === name)) die(`exists: ${dest}/${name}`);
  const bytes = readFileSync(src);
  const blob = randomBytes(16).toString('hex');
  writeAtomic(join(dir, 'data', blob + '.bin'), gcmSeal(cek, bytes, 'blob:' + blob));
  folder.children.push({ id: randomBytes(8).toString('hex'), type: 'file', name, mime, size: bytes.length, blob });
  saveManifest();
  process.stderr.write(`added data/${blob}.bin\n`);
} else if (cmd === 'mkdir') {
  if (!rest[0]) die('mkdir <vault folder>');
  ensureDir(root, rest[0]); saveManifest();
} else if (cmd === 'rm') {
  const path = rest[0] || '';
  const n = findPath(root, path);
  if (!n || n === root) die('not found');
  if (n.type === 'dir' && n.children.length) die('folder not empty');
  const parent = findPath(root, path.split('/').filter(Boolean).slice(0, -1).join('/'));
  parent.children.splice(parent.children.indexOf(n), 1);
  saveManifest();
  if (n.type === 'file') { unlinkSync(join(dir, 'data', n.blob + '.bin')); process.stderr.write(`removed data/${n.blob}.bin\n`); }
} else if (cmd === 'cat') {
  const n = findPath(root, rest[0] || '');
  if (!n || n.type !== 'file') die('not a file');
  process.stdout.write(gcmOpen(cek, readFileSync(join(dir, 'data', n.blob + '.bin')), 'blob:' + n.blob));
} else if (cmd === 'audit') {
  // .audit/: v1 = index.bin + <32 hex>.bin sealed with HKDF-SHA256(CEK, info 'entityc-audit-v1'); AAD 'audit-index' / 'audit:<name>'.
  // v2 (audit key enabled) = index2.bin (append-only sealed records) + <32 hex>.bin sealed to the audit public key: needs an admin slot's audit private key.
  const sub = rest[0] || 'verify';
  if (sub !== 'print' && sub !== 'verify') die('audit [print|verify]');
  const key = Buffer.from(hkdfSync('sha256', cek, Buffer.alloc(0), 'entityc-audit-v1', 32));
  const privs = slotAuditKeys(unlocked.slot, unlocked.kek);
  const ad = join(dir, '.audit');
  const fails = [], warns = [];
  const fail = (m) => fails.push(m);
  const open = (raw, aad) => (isV2(raw) ? openV2(privs, raw, aad) : gcmOpen(key, raw, aad));
  const names = existsSync(ad) ? readdirSync(ad).filter((f) => /^[0-9a-f]{32}\.bin$/.test(f)).map((f) => f.slice(0, -4)) : [];
  const anyV2 = existsSync(join(ad, 'index2.bin')) || names.some((n) => isV2(readFileSync(join(ad, n + '.bin'))));
  if (anyV2 && !privs.length) die('audit: entries are sealed to the audit key and this password\'s slot holds none (an admin with an enrolled audit key is required)');
  const batches = [];
  if (existsSync(join(ad, 'index.bin'))) { try { batches.push(...JSON.parse(gcmOpen(key, readFileSync(join(ad, 'index.bin')), 'audit-index').toString('utf8')).batches); } catch { fail('index: cannot decrypt (tampered or wrong key)'); } }
  if (existsSync(join(ad, 'index2.bin'))) {
    try { for (const rec of idx2Frames(readFileSync(join(ad, 'index2.bin')))) batches.push(JSON.parse(openV2(privs, rec, 'audit-index').toString('utf8')).batch); } catch (e) { fail(`index2: cannot read (${e.message})`); }
  }
  if (!existsSync(join(ad, 'index.bin')) && !existsSync(join(ad, 'index2.bin'))) warns.push('no index');
  const idx = { batches: [...new Map(batches.map((b) => [b.name, b])).values()] };
  const indexed = new Set(idx.batches.map((b) => b.name));
  for (const b of idx.batches) if (!names.includes(b.name)) fail(`batch ${b.name}: blob missing`);
  for (const n of names) if (!indexed.has(n)) warns.push(`blob ${n} not in index (orphan; still checked)`);
  const sessions = new Map(); // session -> Map(seq -> {s, h})
  for (const n of names) {
    const raw = readFileSync(join(ad, n + '.bin'));
    const meta = idx.batches.find((b) => b.name === n);
    if (meta && createHash('sha256').update(raw).digest('hex') !== meta.sha) fail(`blob ${n}: bytes differ from index`);
    let entries;
    try { entries = JSON.parse(open(raw, 'audit:' + n).toString('utf8')).entries; } catch { fail(`blob ${n}: cannot decrypt (tampered)`); continue; }
    for (const s of entries) {
      const e = JSON.parse(s), h = createHash('sha256').update(s).digest('hex');
      if (!sessions.has(e.session_id)) sessions.set(e.session_id, new Map());
      const m = sessions.get(e.session_id);
      if (m.has(e.seq) && m.get(e.seq).s !== s) fail(`session ${e.session_id} seq ${e.seq}: conflicting duplicate`);
      m.set(e.seq, { s, h, e });
    }
    if (meta) { const last = entries.length ? createHash('sha256').update(entries.at(-1)).digest('hex') : ''; if (entries.length !== meta.n || last !== meta.h) fail(`blob ${n}: entry count/last hash differ from index`); }
  }
  const all = [];
  let total = 0;
  for (const [sid, m] of sessions) {
    let prev = '0'.repeat(64), want = 0;
    for (const seq of [...m.keys()].sort((a, b) => a - b)) {
      const { e, h } = m.get(seq);
      if (seq !== want) fail(`session ${sid}: gap, expected seq ${want} got ${seq}`);
      if (e.prev_hash !== prev) fail(`session ${sid} seq ${seq}: prev_hash does not match previous entry`);
      prev = h; want = seq + 1; total++; all.push(e);
    }
  }
  if (sub === 'print') {
    all.sort((a, b) => (a.ts_utc < b.ts_utc ? -1 : a.ts_utc > b.ts_utc ? 1 : a.seq - b.seq));
    for (const e of all) process.stdout.write(`${e.ts_utc} ${e.session_id} #${e.seq} ${e.actor ?? '-'} ${e.action} ${e.target ? (e.target.path || e.target.name || JSON.stringify(e.target)) : '-'} ${e.result}${e.reason ? ':' + e.reason : ''}${e.size != null ? ' ' + e.size + 'B' : ''}\n`);
  }
  for (const w of warns) process.stderr.write('warn: ' + w + '\n');
  if (fails.length) { for (const f of fails) process.stderr.write('FAIL: ' + f + '\n'); process.stdout.write(`audit verify FAIL: ${fails.length} problem(s), ${total} entries read\n`); process.exit(1); }
  process.stdout.write(`audit verify OK: ${total} entries, ${sessions.size} session(s), ${names.length} batch blob(s)\n`);
} else die('unknown command: ' + cmd);
