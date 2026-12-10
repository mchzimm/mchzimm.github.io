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
// Then commit the data/ changes (keyslots.json is not modified). Plaintext is never written to the EntityC folder.
//
// Format (shared with app.js): keyslots.json slots wrap the 256-bit content key (CEK) with
// AES-256-GCM under PBKDF2-SHA256(password, salt, iterations); AAD "EntityC-slot:<name>".
// data/manifest.bin and data/<blob>.bin = IV(12) || ciphertext || tag(16), AAD "manifest" / "blob:<id>".

import { pbkdf2Sync, createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync, unlinkSync, existsSync, renameSync } from 'node:fs';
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
  process.stdout.write(readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n').slice(1, 15).map((l) => l.replace(/^\/\/ ?/, '')).join('\n') + '\n');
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
    try { return gcmOpen(kek, Buffer.concat([iv, wrapped]), 'EntityC-slot:' + s.name); } catch { /* next slot */ }
  }
  return null;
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
const slots = JSON.parse(readFileSync(ksPath, 'utf8')).slots || [];
const pw = await readPassword();
const cek = unlockCek(slots, pw);
if (!cek) die('wrong password');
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
} else die('unknown command: ' + cmd);
