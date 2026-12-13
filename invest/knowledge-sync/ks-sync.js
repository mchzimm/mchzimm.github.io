// knowledge-sync team sync: acts as the logged-in harmonia webclient user (same origin).
// Secrets (ed25519 seed, wrap key, session token) stay in memory: never stored, logged or shown.
// Reads harmonia.* storage, never writes it.
import * as ed from './vendor/noble-ed25519/index.js';
import {chacha20poly1305} from './vendor/noble-ciphers/chacha.js';

const C=globalThis.KSCore, App=globalThis.KSApp;
const CHANNEL='knowledge-sync', WEB='/harmonia-webclient/';
const MAX_PAGES=5000, PARTIAL_AGE=60000, OVERLAP=2000, DEEP=6;
// the team's gateway, and the only one this page talks to. Its address rotates, its key does not.
// The key check covers the published tunnel file (same origin), not the TLS peer.
const GW_NAME='gw-c', GW_FILE='gateway-tunnel-gw-c.json';
const GW_PUB='f0ca3d1060cc4109a4879cb808f1c05b26555f2dd047614e17fe09d2629c736b';
const enc=new TextEncoder();
const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');
const unhex=s=>Uint8Array.from(s.match(/../g)||[],x=>parseInt(x,16));
const sha256=async b=>new Uint8Array(await crypto.subtle.digest('SHA-256',b));
const bytes=(a,n)=>Array.isArray(a)&&(n===undefined||a.length===n)&&a.every(x=>Number.isInteger(x)&&x>=0&&x<256)?Uint8Array.from(a):null;

class Local extends Error{constructor(why,login){super(why);this.local=why;this.login=!!login}}
const noLogin=()=>new Local('log into harmonia webclient first',true);
class Choose extends Error{}

// ---- identity
function ls(k){try{return localStorage.getItem(k)}catch(e){return null}}
// who to sync as is picked on this page: the webclient's active identity can be any local one (an agent account)
const PICK='ks.user.v1';
let picked=ls(PICK);
function candidates(){
 let users,anchors;try{users=JSON.parse(ls('harmonia.users')||'[]')}catch(e){return []}
 // hidden anchor identities are never a person's login; an unreadable marker list counts as empty, as in the webclient
 try{anchors=JSON.parse(ls('harmonia.anchor_userids')||'[]')}catch(e){}
 if(!Array.isArray(users))return [];
 return users.filter(u=>u&&typeof u.userid==='string'&&!(Array.isArray(anchors)&&(anchors.includes(u.userid)||anchors.includes(u.fingerprint_hex))))}
// the saved pick, else the only identity, else none: never a guess
function chosenRecord(users){
 return users.find(u=>u.userid===picked)||(users.length===1?users[0]:null)}
const labels=new Map();
async function label(u){
 const k=u.userid+' '+u.display_name+' '+u.fingerprint_hex;let l=labels.get(k);
 if(!l){l=Array.from(String(u.display_name||'unnamed')).slice(0,40).join('');
  if(typeof u.fingerprint_hex==='string'){const t=(await participantId(u.fingerprint_hex)).slice(-6);l+='.'+t.slice(0,3)+'-'+t.slice(3)}
  labels.set(k,l)}
 return l}
let shown='';
async function renderWho(){
 const users=candidates(),names=await Promise.all(users.map(label)),cur=chosenRecord(users),val=cur?cur.userid:'';
 who.parentElement.hidden=!users.length;
 const sig=JSON.stringify([users.map(u=>u.userid),names,val]);
 if(sig===shown)return; // rebuilding would close an open list
 shown=sig;
 const opt=(v,t)=>{const o=document.createElement('option');o.value=v;o.textContent=t;return o};
 who.replaceChildren(...(cur?[]:[opt('','choose…')]),...users.map((u,i)=>opt(u.userid,names[i])));
 who.value=val}
const req=r=>new Promise((ok,no)=>{r.onsuccess=()=>ok(r.result);r.onerror=()=>no(r.error)});
// opened without a version; a missing database is left missing (the upgrade is aborted)
function openKeystore(){return new Promise(ok=>{let r;try{r=indexedDB.open('harmonia-keystore')}catch(e){ok(null);return}
 r.onupgradeneeded=()=>{r.transaction.abort()};
 r.onerror=e=>{e.preventDefault();ok(null)};r.onblocked=()=>ok(null);
 r.onsuccess=()=>{const db=r.result;db.onversionchange=()=>db.close();if(!db.objectStoreNames.contains('device')||!db.objectStoreNames.contains('wrapkeys')){db.close();ok(null)}else ok(db)}})}
async function wrapKey(userid){
 const db=await openKeystore();if(!db)return null;
 try{const key=await req(db.transaction('device').objectStore('device').get('k'));
  const blob=await req(db.transaction('wrapkeys').objectStore('wrapkeys').get(userid));
  if(!key||!blob||!blob.iv||!blob.ct)return null;
  const w=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:blob.iv},key,blob.ct));
  return w.length===32?w:null}catch(e){return null}finally{db.close()}}
export async function loadIdentity(rec){
 let d=rec&&rec.derived_identity;if(!d)throw noLogin();
 if(d.nonce&&d.ciphertext){
  const w=await wrapKey(rec.userid),n=bytes(d.nonce,12),ct=bytes(d.ciphertext);if(!w||!n||!ct)throw noLogin();
  try{const pt=chacha20poly1305(w,n).decrypt(ct);d=JSON.parse(new TextDecoder().decode(pt));pt.fill(0)}catch(e){throw noLogin()}finally{w.fill(0)}}
 const seed=bytes(d.signing_key_bytes,32),fp=bytes(d.fingerprint,32);if(!seed||!fp)throw noLogin();
 const pk=await ed.getPublicKeyAsync(seed),fpHex=hex(await sha256(pk));
 if(fpHex!==hex(fp)||fpHex!==rec.fingerprint_hex)throw noLogin();
 return {seed,pk,fp,fpHex,pid:await participantId(fpHex)}}
export async function participantId(fpHex){
 const h=(await sha256(enc.encode('user-'+fpHex))).slice(0,16);h[6]=(h[6]&15)|64;h[8]=(h[8]&63)|128;
 const s=hex(h);return s.slice(0,8)+'-'+s.slice(8,12)+'-'+s.slice(12,16)+'-'+s.slice(16,20)+'-'+s.slice(20)}
export async function signP0(seed,fp,nonce){
 const head=enc.encode('harmonia-p0-session-v1'),m=new Uint8Array(head.length+64);m.set(head);m.set(fp,head.length);m.set(nonce,head.length+32);
 return ed.signAsync(m,seed)}

// ---- transport
let session=null,channel=null;
const GW_ID=/^[A-Za-z0-9-]{1,32}$/; // gateway ids come from the server: checked before use in a path or message
const isBound=e=>e.status===403&&e.body.error==='gateway_bound_elsewhere';
async function getJson(url){try{const r=await fetch(url+'?_='+Date.now(),{cache:'no-store',credentials:'omit'});return r.ok?await r.json():null}catch(e){return null}}
function httpBase(cfg){
 try{const u=new URL(cfg.gateway_wss_url);if(u.protocol!=='wss:'||!u.hostname.endsWith('.trycloudflare.com'))return null;return 'https://'+u.host}catch(e){return null}}
async function gatewayBase(){
 const c=await getJson(WEB+GW_FILE),base=c&&httpBase(c);
 if(!base)throw new Local('gateway '+GW_NAME+' unreachable, will retry');
 if(c.gateway_pubkey_hex!==GW_PUB)throw new Local('gateway '+GW_NAME+' key does not match, nothing sent');
 return base}
class Http extends Error{constructor(status,body){super('http '+status);this.status=status;this.body=body||{}}}
// what a request is, for the timing line: never an id, cursor, token or content
function kindOf(method,path,body){
 if(path.startsWith('/api/self/p0-nonce'))return 'nonce';if(path.startsWith('/api/self/p0-verify'))return 'verify';if(path.startsWith('/api/self'))return 'self';
 if(path==='/api/channels')return 'channels';
 if(method==='GET')return /[?&]after=/.test(path)?'list-after':/[?&]before=/.test(path)?'list-before':/[?&]from=/.test(path)?'list-origin':/[?&]limit=1(&|$)/.test(path)?'list-check':'list-newest';
 if(method==='POST')return body&&String(body.content).startsWith('KSL1|')?'post-lock':'post-data';
 return method==='DELETE'?'delete':'other'}
export const calls={n:0}; // requests sent by this page, for the per-save timing line
async function call(base,method,path,{token,fp,body}={}){
 const h={};if(token)h['x-harmonia-session']=token;if(fp)h['x-harmonia-identity-fp']=fp;if(body)h['content-type']='application/json';
 const t0=performance.now(),kind=kindOf(method,path,body);calls.n++;
 let r;try{r=await fetch(base+path,{method,headers:h,body:body&&JSON.stringify(body),cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer'})}catch(e){console.debug('ks-sync call',method,kind,'failed',Math.round(performance.now()-t0)+' ms');throw new Http(0)}
 const t=await r.text();let j=null;try{j=JSON.parse(t)}catch(e){}
 console.debug('ks-sync call',method,kind,r.status,Math.round(performance.now()-t0)+' ms',t.length+' B');
 if(!r.ok)throw new Http(r.status,j);return j}
async function prove(base,id){
 const me=await call(base,'GET','/api/self',{fp:id.fpHex}),token=me&&me.session_token;if(!token)throw new Http(0);
 const n=await call(base,'GET','/api/self/p0-nonce',{token}),nonce=unhex(String(n&&n.nonce_hex));if(nonce.length!==32)throw new Http(0);
 const sig=await signP0(id.seed,id.fp,nonce);
 const v=await call(base,'POST','/api/self/p0-verify',{token,body:{nonce_hex:n.nonce_hex,identity_pubkey_hex:hex(id.pk),sig_hex:hex(sig)}});
 if(!v||v.verified!==true)throw new Local('gateway '+GW_NAME+' did not accept your identity');
 const proven=await call(base,'GET','/api/self',{token,fp:id.fpHex});
 if(!proven||proven.participant_id!==id.pid)throw new Local('gateway '+GW_NAME+' resolved another participant');
 return {base,token,fpHex:id.fpHex,pid:id.pid}}
// the rename marker stores only this digest; the name itself is stored only on log lines (who did what)
const nameMark=async rec=>hex((await sha256(enc.encode(C.nameText(rec.display_name)))).slice(0,8));
let syncedAs='';
async function connect(){
 const users=candidates(),rec=chosenRecord(users);
 if(!rec){session=null;if(users.length)throw new Choose();throw noLogin()}
 // another identity: nothing read or prepared for the previous one is reused (pending local changes stay)
 if(syncedAs&&syncedAs!==rec.userid){session=null;channel=null;seen.clear();looked.clear();cut=0;fullScan=false;decoded.clear();chased.clear();opIds.clear();published=''}
 syncedAs=rec.userid;
 // the tunnel file is read on every sync: a moved gateway means a new session
 let base;try{base=await gatewayBase()}catch(e){session=null;throw e}
 if(session&&session.userid===rec.userid&&session.base===base){session.name=rec.display_name;session.nameMark=await nameMark(rec);return session}
 session=null;channel=null;
 const id=await loadIdentity(rec),as=await label(rec),mark=await nameMark(rec);
 try{session=await prove(base,id);session.userid=rec.userid;session.name=rec.display_name;session.nameMark=mark;session.label=as;return session}finally{id.seed.fill(0)}}
async function api(method,path,opts){return call(session.base,method,path,{...opts,token:session.token,fp:session.fpHex})}

// ---- channel
const seen=new Map();let fullScan=false,scanAt=0;
// KB-158: list reads ask the gateway to leave out rows that are deleted AND older than `cut` (gateway time:
// the newest created_at read, less TIMING.keepDeleted; never this browser's clock). A gateway without the
// option lists them anyway, so deleted rows are still handled everywhere. What depends on deleted rows:
// - `seen` deletion state: a full read lists every live row, so a row it did not list is deleted (marked so).
// - origin rows of carried tickets (column claims, lock queue places): fetched by their exact key when missing.
let cut=0; // the cutoff of the last completed full read (0: none yet)
const looked=new Set(); // origin rows already fetched by key (found or not)
const skipQ=c=>c>0?'&skip_deleted_before='+Math.floor(c):'';
async function findChannel(){
 if(channel)return channel;
 const l=await api('GET','/api/channels');
 const all=Array.isArray(l)?l:[];
 const m=all.filter(c=>c&&!c.is_dm&&typeof c.name==='string'&&c.name.trim().replace(/^#/,'').trim().toLowerCase()===CHANNEL&&/^[0-9a-f-]{36}$/.test(c.id))
  .sort((a,b)=>a.created_at-b.created_at||(a.id<b.id?-1:1))[0];
 if(!m){ // names go to the status line only: never stored or logged; DMs only as a count
  const names=all.filter(c=>c&&!c.is_dm&&typeof c.name==='string').map(c=>Array.from(c.name).slice(0,40).join(''));
  throw new Local('channel knowledge-sync not found or not permitted on gateway '+GW_NAME+' ('+all.length+' channels visible: '+names.slice(0,30).join(', ')+(names.length>30?', …':'')+'; '+all.filter(c=>c&&c.is_dm).length+' DMs; syncing as '+session.label+')')}
 seen.clear();looked.clear();cut=0;fullScan=false;return channel=m.id}
const rowsOf=w=>(Array.isArray(w)?w:(w&&Array.isArray(w.messages)?w.messages:[])).filter(m=>m&&typeof m.id==='string'&&/^[0-9a-f-]{36}$/.test(m.id));
const keep=m=>seen.set(m.id,{id:m.id,author_id:String(m.author_id),content:String(m.content),deleted:!!m.deleted,created_at:Number(m.created_at)||0});
// the newest (created_at, id) read so far: the next read asks only for what came after it
let top=null;
const later_=(a,b)=>a.created_at>b.created_at||(a.created_at===b.created_at&&a.id>b.id);
function newest(){top=null;for(const m of seen.values())if(!top||later_(m,top))top=m}
// first read (and after a failed one): every page, newest -> oldest; then only messages after the newest one read
// (a little overlap; seen drops the repeats). A gateway without windows answers its newest list either way.
async function readMessages(){
 if(fullScan&&top){
  let after=(top.created_at-OVERLAP)+'_00000000-0000-0000-0000-000000000000';
  const c=top.created_at-TIMING.keepDeleted;
  for(let p=0;p<MAX_PAGES;p++){
   const w=await api('GET','/api/channels/'+channel+'/messages?limit=50&after='+encodeURIComponent(after)+skipQ(c));
   rowsOf(w).forEach(keep);
   if(holding)await beat(holding);
   if(Array.isArray(w)||!w.has_newer||!w.newer_cursor)break;
   after=w.newer_cursor}
  newest();return Array.from(seen.values())}
 let before=null,done=false,c=0,sent=0,windowed=true,first=null;const listed=new Set();
 fullScan=false; // a scan that fails half way must be repeated in full
 for(let p=0;p<TIMING.pages&&!done;p++){
  // the first (newest) page is read whole; its newest row is the gateway's "now" for the cutoff of the rest
  const w=await api('GET','/api/channels/'+channel+'/messages?limit=50'+(before?'&before='+encodeURIComponent(before):'')+skipQ(c));
  if(c>0)sent=c; // the cutoff actually sent (never on the first page)
  const rows=rowsOf(w);rows.forEach(keep);
  for(const m of rows)listed.add(m.id);
  if(!p){for(const m of rows){const k=seen.get(m.id);if(!first||later_(k,first))first=k}
   let now=top?top.created_at:0;for(const m of rows)now=Math.max(now,Number(m.created_at)||0);c=now?now-TIMING.keepDeleted:0}
  if(holding)await beat(holding);
  if(Array.isArray(w)||!w)windowed=false;
  done=Array.isArray(w)||!w.has_older||!w.older_cursor;
  before=w&&w.older_cursor}
 // every live row is listed by a full windowed read, so one it did not list is deleted: only rows older than the
 // cutoff sent can be left out (as deleted). Nothing is concluded when the answer is incomplete: a gateway without
 // windows (newest rows only), a read cut at TIMING.pages, a newest page empty or older than the newest row read
 // before, or a missing row the cutoff could not have left out. A restarting gateway answers like that (harmonia
 // loads channels before their messages: an empty list, or only the messages posted since the restart).
 let whole=windowed&&done&&!(top&&(!first||later_(top,first)));
 if(whole)for(const m of seen.values())if(!listed.has(m.id)&&!(m.created_at<sent)){whole=false;break}
 if(whole){for(const m of seen.values())if(!listed.has(m.id))m.deleted=true;looked.clear()} // lookups not found: asked again
 if(sent)cut=sent;fullScan=true;scanAt=performance.now();newest();return Array.from(seen.values())}
// a carried ticket's origin row that the last full read may have left out (deleted, older than its cutoff):
// fetched by its exact (created_at, id) key, once per complete full read; only what the gateway lists under that key counts
async function origin(at,id){
 if(!cut||!(at<cut)||looked.has(id)||!MSG_ID.test(id))return null;
 const w=await api('GET',messages()+'?limit=1&from='+encodeURIComponent(at+'_'+id));
 const rows=rowsOf(w),m=rows.find(x=>x.id===id);if(m)keep(m);
 // an empty answer: a gateway still loading (a loaded one lists this key or the newer rows): the next sync reads in full
 if(rows.length)looked.add(id);else fullScan=false;
 return m?seen.get(id):null}
// idle poll: one request. Usually the newest message only; every DEEP-th poll the newest page, which also sees
// messages that arrived with an older time (another gateway) and deletions among the newest ones.
// Once every TIMING.rescan an idle poll is a full read instead: a late message below 50 newer ones is found there.
let ticks=0;
async function unchanged(){
 const w=await api('GET','/api/channels/'+channel+'/messages?limit='+(++ticks%DEEP?1:50));
 let changed=false;
 for(const m of rowsOf(w)){
  const o=seen.get(m.id);
  if(o&&o.deleted===!!m.deleted)continue;
  changed=true;
  if(top&&!later_(m,top))keep(m)} // older than what the next read asks for: taken from here
 return !changed}
const decoded=new Map(),chased=new Set();
async function readRemote(claimsOnly=false){
 const inc=fullScan&&top;let sets=C.assemble(await readMessages());
 // an incremental scan that leaves a set incomplete reads to the bottom, once per set
 const odd=inc?sets.filter(s=>!s.complete&&!chased.has(s.key)):[];
 if(odd.length){fullScan=false;sets=C.assemble(await readMessages());odd.forEach(s=>chased.add(s.key))}
 // doc: everything (old whole-list messages too); items: the per-item, order and log-line messages only
 let doc=C.empty(),items=C.empty();const good=[],ppl=[],logs=[];
 for(const s of sets){
  if(!s.complete||(claimsOnly&&s.kind!=='people'))continue;
  let d=decoded.get(s.key);if(d===undefined){d=await C.decode(s);decoded.set(s.key,d)}
  if(!d)continue;good.push(s);
  if(s.kind==='people'){ppl.push({author:s.author,ver:s.ver,at:s.at,id:s.ids[0],d});continue}
  const one=C.part(s.kind,d);if(one.log.l.length){logs.push(one.log.l);one.log={l:[]}} // the log is merged once, below
  doc=C.merge(doc,one);if(C.WIRE.includes(s.kind))items=C.merge(items,one)}
 doc.log.l=C.mergeLog([].concat(...logs),[]);
 // a carried ticket is proven by its origin row: same author, same time, itself a claim of that column (soft-deleted rows count)
 const origins=new Set();
 for(const x of ppl){
  const m=seen.get(x.d.i)||(x.d.s&&x.d.s<x.at?await origin(x.d.s,x.d.i):null);if(!m||m.author_id!==x.author||m.created_at!==x.d.s)continue;
  const s=C.assemble([{...m,deleted:false}])[0],d=s&&s.kind==='people'&&await C.decode(s);
  if(d&&d.c===x.d.c)origins.add(x)}
 return {doc,items,sets,good,columns:C.claims(ppl,x=>origins.has(x))}}

// ---- write lock: one publisher at a time, the others queue
// Lock messages: KSL1|<token>|0, renewed as KSL1|<token>|<first created_at>|<first id> (keeps its place in the queue).
// The ticket (first created_at, then id) orders the queue: the earliest live ticket is the head and may publish.
// An entry is live while its newest message is younger than `stale`; every age is measured on the gateway clock.
const LOCK=/^KSL1\|([0-9a-f]{32})\|(?:0|(\d{1,15})\|([0-9a-f-]{36}))$/, MSG_ID=/^[0-9a-f-]{36}$/;
// debounce: nothing is sent until this long after the last change; timer: wake-up after a change (default: the debounce)
// queued: retry while waiting in line (also in a hidden tab, which does not poll); rescan: a full read in place of an idle poll
// keepDeleted (KB-158): deleted rows younger than this (gateway time) are still listed; see `cut`
const TIMING={stale:60000,retry:15000,queued:5000,refresh:20000,debounce:5000,poll:5000,rescan:600000,pages:MAX_PAGES,keepDeleted:3600000,...globalThis.KS_TEST_TIMING};
export function setTiming(t){Object.assign(TIMING,t)} // headless tests only
const mine=new Set(); // this page's lock tokens
let held=null, holding=null; // this tab's queue entry; holding is set while publishing, so that long reads renew it
class Busy extends Error{}
const messages=()=>'/api/channels/'+channel+'/messages';
const rank=(a,b)=>a.since-b.since||(a.sid<b.sid?-1:a.sid>b.sid?1:0); // earliest wins: created_at, then id
// its own listing, back over one full stale window (a lock can sit under many data chunks); leaves `seen` alone
async function listLocks(){
 let before=null,newest=0;const locks=[],rows=new Map();
 for(let p=0;p<MAX_PAGES;p++){
  const w=await api('GET',messages()+'?limit=50'+(before?'&before='+encodeURIComponent(before):''));
  const list=Array.isArray(w)?w:(w&&Array.isArray(w.messages)?w.messages:[]);let oldest=Infinity;
  for(const m of list){if(!m||typeof m.id!=='string'||!MSG_ID.test(m.id))continue;
   const at=Number(m.created_at)||0;newest=Math.max(newest,at);oldest=Math.min(oldest,at);
   rows.set(m.id,{author_id:String(m.author_id),content:String(m.content),created_at:at});
   const x=!m.deleted&&LOCK.exec(String(m.content));
   if(x)locks.push({id:m.id,author:String(m.author_id),token:x[1],at,carried:x[2]?Number(x[2]):0,origin:x[3]})}
  if(!w||Array.isArray(w)||!w.has_older||!w.older_cursor||oldest<newest-TIMING.stale)break;
  before=w.older_cursor}
 // a carried ticket counts only if its first message is listed (here or in an earlier read), by the same author
 for(const x of locks){
  const o=x.carried&&x.carried<=x.at&&(rows.get(x.origin)||seen.get(x.origin)||await origin(x.carried,x.origin));
  const ok=!!o&&o.author_id===x.author&&o.created_at===x.carried&&o.content==='KSL1|'+x.token+'|0';
  x.since=ok?x.carried:x.at;x.sid=ok?x.origin:x.id}
 return {locks,newest}}
// the gateway's "now": its newest message, or our last lock's created_at plus the time passed since
const gatewayNow=(h,l)=>Math.max(l.newest,h.at+(performance.now()-h.perf));
// entries of other tabs that are live and before ours
function ahead(h,l){
 const now=gatewayNow(h,l);
 return new Set(l.locks.filter(x=>!mine.has(x.token)&&now-x.at<=TIMING.stale&&rank(x,h)<0).map(x=>x.token)).size}
const lapsed=(h,l)=>!l.locks.some(x=>x.token===h.token)||gatewayNow(h,l)-h.at>TIMING.stale;
async function drop(id){
 try{await api('DELETE',messages()+'/'+id,{body:{requester_id:session.pid}})}catch(e){return false} // left over: a later sync retries
 const m=seen.get(id);if(m)m.deleted=true
 return true}
async function release(h){for(const id of h.ids)await drop(id)}
async function leave(){const h=held;held=null;if(h)await release(h)}
// post a lock message (the first one, or a heartbeat with the same ticket), verify it, delete the previous one
async function stamp(h){
 const t=performance.now();
 const r=await api('POST',messages(),{body:{author_id:session.pid,content:'KSL1|'+h.token+'|'+(h.sid?h.since+'|'+h.sid:'0'),op_id:crypto.randomUUID()}});
 if(r&&typeof r.id==='string'&&MSG_ID.test(r.id))h.ids.add(r.id);
 const l=await listLocks();
 const own=l.locks.filter(x=>x.token===h.token).sort((a,b)=>b.at-a.at)[0];
 if(!own||(r&&r.id&&own.id!==r.id))throw new Http(0);
 h.ids.add(own.id);
 // a heartbeat that came too late (throttled or sleeping tab): others may have gone past, the ticket is void
 if(h.sid&&own.at-h.at>TIMING.stale)return null;
 if(!h.sid){h.since=own.since;h.sid=own.sid}
 h.at=own.at;h.perf=t;
 for(const id of h.ids)if(id!==own.id&&await drop(id))h.ids.delete(id);
 return l}
const due=h=>performance.now()-h.perf>TIMING.refresh;
// join the queue or keep our place in it; returns {h} when we are the head, else {place}
async function acquire(){
 if(held&&(held.pid!==session.pid||held.channel!==channel))held=null; // identity switch: the old entry lapses
 let h=held,l=null;
 if(h){
  l=await listLocks();
  if(lapsed(h,l))l=null;else if(due(h))l=await stamp(h);
  if(!l)await leave()}
 if(!l){
  h=held={token:hex(crypto.getRandomValues(new Uint8Array(16))),ids:new Set(),pid:session.pid,channel,at:0,since:0,sid:'',perf:0};
  mine.add(h.token);
  l=await stamp(h)}
 const n=ahead(h,l);
 return n?{place:n+1}:{h}}
// still the head, on a fresh listing
async function confirm(h){const l=await listLocks();if(lapsed(h,l)||ahead(h,l))throw new Busy()}
// heartbeat while publishing
async function beat(h){
 if(!due(h))return;
 const l=await stamp(h);
 if(!l||ahead(h,l))throw new Busy()}
// own lock messages that outlived their entry (failed delete, closed tab); never another open tab's live one
async function sweepLocks(){
 let newest=0;for(const m of seen.values())newest=Math.max(newest,m.created_at);
 for(const m of Array.from(seen.values())){
  const x=!m.deleted&&m.author_id===session.pid&&LOCK.exec(m.content);
  if(x&&x[1]!==(held&&held.token)&&(mine.has(x[1])||newest-m.created_at>TIMING.stale))await drop(m.id)}}

// ---- write
const opIds=new Map();let lastVer=0;
async function postSet(kind,snap,lock){
 const body=JSON.stringify(snap),h=hex(await sha256(enc.encode(body))).slice(0,16),k=kind+' '+session.pid+' '+h;
 let p=opIds.get(k);if(!p){const ver=lastVer=Math.max(Date.now(),lastVer+1),chunks=await C.encode(kind,ver,snap);p={ver,chunks,ops:chunks.map(()=>crypto.randomUUID())};opIds.set(k,p)}
 for(let i=0;i<p.chunks.length;i++){
  if(p.chunks.length>3)status('saving to the team… '+(i+1)+'/'+p.chunks.length);
  if(lock)await beat(lock);
  const r=await api('POST',messages(),{body:{author_id:session.pid,content:p.chunks[i],op_id:p.ops[i]}});
  if(lock&&r&&Number(r.created_at)-lock.at>TIMING.stale)throw new Busy()} // the lock lapsed under us (sleeping tab)
 return {kind,ver:p.ver,k,id:kind==='item'?snap.i:''}}
// one re-list after all posts: every new set must be there and complete before anything older is deleted
async function verify(posted,claimsOnly=false){
 const after=await readRemote(claimsOnly);
 for(const x of posted){
  const ok=after.good.some(s=>s.author===session.pid&&s.kind===x.kind&&s.ver===x.ver&&s.parts.size===s.n);
  opIds.delete(x.k);
  if(!ok)throw new Http(0);
 }
 return after}
// superseded copies whose delete failed or was cut short: retried after the next save (kept in memory only)
const leftover=new Set();
// deletes run after the lock is released and "synced" is shown; a new sync request stops them (the rest waits for the next save)
async function tidy(ids){
 for(const id of ids)leftover.add(id);
 for(const id of Array.from(leftover)){
  if(again)break;
  const m=seen.get(id);
  if((m&&m.deleted)||await drop(id))leftover.delete(id)}}
// only messages of the current user, only ones read (and merged) before posting, only ones a verified newer set replaces:
// an item's older messages, the older order and claim, and (after a save, which wrote every item) the own old whole-list
// copies. Log lines are never deleted; nor is anything of another author.
function replaceable(remote,posted,now,saved){
 const good=new Set(remote.good.map(s=>s.key)),ids=[],items=new Map(),kinds=new Map();
 for(const x of posted)if(x.kind==='item')items.set(x.id,x.ver);else kinds.set(x.kind,x.ver);
 for(const s of remote.sets){
  if(s.author!==session.pid)continue;
  const ok=good.has(s.key),stale=!s.complete&&now-s.at>PARTIAL_AGE;
  // log lines are never replaced; only a set of them that a failed save left incomplete goes
  if(s.kind==='lines'||s.kind==='log'){if(stale&&saved)ids.push(...s.ids);continue}
  if(s.kind==='item'){const d=ok&&decoded.get(s.key),v=d&&items.get(d.i);if((v&&s.ver<v)||(stale&&items.size))ids.push(...s.ids);continue}
  if(s.kind==='main'||s.kind==='archived'){if(saved&&(ok||stale))ids.push(...s.ids);continue}
  const v=kinds.get(s.kind);if(v&&s.ver!==v&&(ok||stale))ids.push(...s.ids)}
 return ids}

// ---- people: which column is whose. Claim names stay in memory; stored here: the choice, and this login's last sent name
const CLAIM='ks.claim.v1', SENT='ks.name.v1';
const lsSet=(k,v)=>{try{v===null?localStorage.removeItem(k):localStorage.setItem(k,v)}catch(e){}};
const pair=k=>{try{const a=JSON.parse(ls(k));return Array.isArray(a)&&a[0]===session.userid?a[1]:null}catch(e){return null}};
const toSend=(mark,changed)=>forced||mark?changed:[];
// log lines carry a user id (the key fingerprint); a claim is keyed by the participant id derived from it
const pids=new Map();
async function nameUsers(columns){
 const names=new Map();
 for(const u of App.logUsers()){
  if(!/^[0-9a-f]{64}$/.test(u))continue;
  let pid=pids.get(u);if(!pid){pid=await participantId(u);pids.set(u,pid)}
  const c=Object.values(columns).find(x=>x.author===pid);if(c&&c.name)names.set(u,c.name)}
 App.setUserNames(names)}
const ownOf=columns=>Object.values(columns).find(x=>x.author===session.pid);
// shows the labels; returns the own entry that has to be posted again (renamed), or null
function people(columns){
 const labels={};for(const c of C.PEOPLE)if(columns[c]&&columns[c].name)labels[c]=columns[c].name;
 App.setLabels(labels);
 const own=Object.values(columns).find(x=>x.author===session.pid),name=C.nameText(session.name);
 let post=null;
 if(own){
  const sent=pair(SENT);
  if(name===own.name||sent===null)lsSet(SENT,JSON.stringify([session.userid,session.nameMark]));
  else if(sent!==session.nameMark)post={c:own.column,n:name,s:own.since,i:own.sid}; // renamed in this browser
 }
 return post}
// the picked "Sync as:" identity is the one acting, never the webclient's active one
App.onActor(()=>{const r=chosenRecord(candidates());return r?{u:r.userid,un:r.display_name}:null});
App.onClaim(column=>{
 if(!session||!C.PEOPLE.includes(column))return;
 App.askColumn(null);
 lsSet(CLAIM,JSON.stringify([session.userid,column]));sync()});
// ---- the claim gate: until the gateway lists this login's own column claim, only claims are read and only the claim is sent
let claimed=null,taken=false; // the participant id whose own claim was last seen on the gateway; the team's list applied since
const shut=text=>{claimed=null;App.gate(text)};
async function gate(){
 App.gate('The list shows once the gateway confirms your column claim.');
 let remote=await readRemote(true),own=ownOf(remote.columns);
 const choice=pair(CLAIM);
 if(!own&&choice){
  lsSet(CLAIM,null);
  if(C.PEOPLE.includes(choice)&&!remote.columns[choice]){
   status('sending your column claim…');App.gate('Your column claim was sent; waiting for the gateway to confirm it.');
   const x=await postSet('people',{c:choice,n:C.nameText(session.name),s:0,i:''},null);
   remote=await verify([x],true);own=ownOf(remote.columns);
   // another claim of that column came first: this one is taken back
   if(!own)for(const s of remote.sets)if(s.author===session.pid&&s.kind==='people'&&s.ver===x.ver)for(const id of s.ids)await drop(id)}}
 people(remote.columns);
 if(own){claimed=session.pid;taken=false;App.askColumn(null);App.gate(null);return true}
 const free=C.PEOPLE.filter(c=>!remote.columns[c]);
 App.askColumn(free.length?free:null);
 App.gate(free.length?'Choose your column to see the list.':'Every column is claimed by someone else, so this login cannot see the list. Ask the team to free a column.');
 status(free.length?'choose your column':'every column is taken');
 return false}

// ---- loop
const bar=document.getElementById('sync'),txt=document.getElementById('synct'),link=document.getElementById('syncl'),pub=document.getElementById('pub'),who=document.getElementById('who');
function status(s,{login=false,publish=false}={}){txt.textContent=s;link.hidden=!login;pub.hidden=!publish;bar.hidden=false}
const clock=()=>new Date().toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',hourCycle:'h23'});
const holdText=()=>'waiting to send ('+TIMING.debounce/1000+' s after the last change)';
const synced=()=>status(App.pending()?holdText():'synced with the team '+clock()+(published?' (your changes published '+published+')':''));
// ms still to wait: a change others should see restarts the wait; the time of the last one is stored with the pending mark
function quietIn(mark){
 const left=mark?TIMING.debounce-(Date.now()-Number(mark.split('.')[0])):0;
 return left>0&&left<=TIMING.debounce?left:0}
function later(ms){clearTimeout(timer);timer=setTimeout(sync,ms)}
let published='',running=null,again=false,forced=false,timer=0,retried=false,waiter=0;
const nth=n=>n+(n%100>10&&n%100<14?'th':['th','st','nd','rd'][n%10]||'th');
function wait(place){status('waiting to save'+(place?' ('+nth(place)+' in line)':'…'));clearTimeout(waiter);waiter=setTimeout(sync,Math.min(TIMING.retry,TIMING.queued))}
// local state merged with what the team has, applied here; what the team still lacks
function take(remote){
 const mark=App.pending(),local=App.getDoc(),merged=C.merge(local,remote.doc);
 if(C.stable(merged)!==C.stable(local))App.applyDoc(merged);
 return {mark,merged,changed:C.KINDS.filter(k=>C.differs(merged,remote.doc,k))}}
// nothing to send, nothing held, nothing queued: a poll may stop after one request
// (also not quiet: an own lock message still listed, a rename not sent yet)
const ownLock=()=>{for(const m of seen.values())if(!m.deleted&&m.author_id===session.pid&&LOCK.test(m.content))return true;return false};
const renamed=()=>{const sent=pair(SENT);return sent!==null&&sent!==session.nameMark};
const quiet=()=>taken&&fullScan&&!App.pending()&&!held&&!forced&&!leftover.size&&!renamed()&&!ownLock();
async function once(){
 await connect();
 if(claimed&&claimed!==session.pid)shut('The list shows once the gateway confirms your column claim.'); // another identity
 await findChannel();
 if(claimed!==session.pid&&!await gate())return;
 // the periodic full read also runs for a tab that is not quiet (a sleeping tab may hold rows that are gone)
 if(fullScan&&performance.now()-scanAt>TIMING.rescan)fullScan=false;
 else if(quiet()&&await unchanged()){if(txt.textContent.startsWith('synced'))synced();return}
 let remote=await readRemote();
 await sweepLocks();
 if(!ownOf(remote.columns)){shut('The list shows once the gateway confirms your column claim.');await gate();return} // claim gone: ask again
 let {mark,merged,changed}=take(remote),data=toSend(mark,changed),person=people(remote.columns);
 taken=true;
 await nameUsers(remote.columns);
 const idle=()=>{
  App.clearPending(mark); // nothing marked is left to send
  if(changed.length)return status('connected; this browser has changes the team does not',{publish:true});
  forced=false;synced()};
 if(!data.length&&!person){await leave();return idle()}
 const hold=async()=>{const ms=forced?0:quietIn(App.pending());if(!ms)return false;await leave();status(holdText());later(ms+20);return true};
 if(await hold())return;
 status('saving to the team…');
 const t0=performance.now(),n0=calls.n,took=what=>console.debug('ks-sync save',what,Math.round(performance.now()-t0)+' ms',(calls.n-n0)+' requests');
 const turn=await acquire(),h=turn.h;
 if(!h)return wait(turn.place);
 let held_back=false;
 const publish=async()=>{
  holding=h;
  remote=await readRemote();({mark,merged,changed}=take(remote)); // re-merge inside the lock
  data=toSend(mark,changed);person=people(remote.columns);
  if(await hold()){held_back=true;return} // changed again while queued
  await confirm(h); // head right before data goes out
  const posted=[];
  if(data.length){const p=C.plan(merged,remote.items,remote.doc);
   for(const x of p.items)posted.push(await postSet('item',x,h));
   if(p.order)posted.push(await postSet('order',p.order,h));
   if(p.lines)posted.push(await postSet('lines',p.lines,h))}
  if(person)posted.push(await postSet('people',person,h));
  const after=await verify(posted);
  await confirm(h); // lost: delete nothing
  cleanup.push(...replaceable(remote,posted,h.at,data.length>0)); // verified newer copies exist
  if(person){lsSet(SENT,JSON.stringify([session.userid,session.nameMark]));people(after.columns);await nameUsers(after.columns)}
 };
 // "synced" stays after the release: a tab closed at "synced" must not leave its lock behind (nothing releases on close),
 // and the second confirm keeps the change pending when the lock lapsed while posting
 let cleanup=[];
 try{await publish()}finally{holding=null;await leave()}
 if(held_back)return;
 took('synced');
 if(!data.length)idle();else{App.clearPending(mark);forced=false;published=clock();synced()}
 await tidy(cleanup);took('cleaned')
}
function describe(e){
 App.askColumn(null);
 if(e instanceof Choose){shut('Choose who to sync as (above) to see the list.');return status('choose who to sync as')}
 const out=e instanceof Local&&e.login;
 if(out)shut('Log into the harmonia webclient to see the list.');
 explain(e);
 if(!out&&!claimed)App.gate('The list shows once the gateway confirms your column claim. Now: '+txt.textContent)}
function explain(e){
 const lead=App.pending()?'not saved to the team yet: ':'local only: ';
 if(e.local)return status('local only: '+e.local,{login:e.login});
 if(e.status===401)return status('local only: gateway '+GW_NAME+' requires a token');
 if(e.status===413||e.message==='too large')return status('not saved to the team: the list is too large');
 if(isBound(e)){const g=e.body.gateway_id;return status(lead+'your account is bound to '+(typeof g==='string'&&GW_ID.test(g)?'gateway '+g:'another gateway')+', this page uses '+GW_NAME+' only')}
 if(e.status===403)return status('local only: channel knowledge-sync not found or not permitted on gateway '+GW_NAME+(session?' (syncing as '+session.label+')':''));
 status(lead+'gateway '+GW_NAME+' could not be reached, will retry')}
function recover(e){
 if(!(e instanceof Http))return false;
 if(e.status===403&&e.body.error==='p0_unverified'){session=null;return true}
 if(e.status===403)channel=null;
 // gateway gone or refusing: the next try starts a new session
 if(e.status===0||e.status>=500||e.body.error==='gateway_private')session=null;
 return false}
// polling: one chain of timeouts, restarted when a read is done; only while the tab is visible
let poll=0;
function schedule(){clearTimeout(poll);poll=0;if(claimed&&session&&claimed===session.pid&&document.visibilityState==='visible'&&TIMING.poll)poll=setTimeout(sync,TIMING.poll)}
export function sync(){
 if(running){again=true;return running}
 clearTimeout(poll);
 return running=(async()=>{
  try{await renderWho();await once();retried=false}
  catch(e){if(e instanceof Busy){retried=false;wait()}else if(!retried&&recover(e)){retried=true;again=true}else{retried=false;describe(e)}}
 })().finally(()=>{running=null;if(again){again=false;return sync()}schedule()})}
function pick(v){picked=v;shown='';sync()}
who.addEventListener('change',()=>{try{localStorage.setItem(PICK,who.value)}catch(e){} pick(who.value)});
window.addEventListener('storage',e=>{if(e.key===PICK)pick(e.newValue)});
App.onChange(()=>{if(session)status(holdText());later(TIMING.timer??TIMING.debounce)});
pub.addEventListener('click',()=>{forced=true;pub.hidden=true;sync()});
document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')sync();else{clearTimeout(poll);poll=0}});
window.addEventListener('focus',()=>sync());
sync();
