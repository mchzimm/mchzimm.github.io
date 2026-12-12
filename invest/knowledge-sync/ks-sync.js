// knowledge-sync team sync: acts as the logged-in harmonia webclient user (same origin).
// Secrets (ed25519 seed, wrap key, session token) stay in memory: never stored, logged or shown.
// Reads harmonia.* storage, never writes it.
import * as ed from './vendor/noble-ed25519/index.js';
import {chacha20poly1305} from './vendor/noble-ciphers/chacha.js';

const C=globalThis.KSCore, App=globalThis.KSApp;
const CHANNEL='knowledge-sync', WEB='/harmonia-webclient/';
const DEBOUNCE=3000, REFRESH=30000, MAX_PAGES=5000, PARTIAL_AGE=60000;
const enc=new TextEncoder();
const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');
const unhex=s=>Uint8Array.from(s.match(/../g)||[],x=>parseInt(x,16));
const sha256=async b=>new Uint8Array(await crypto.subtle.digest('SHA-256',b));
const bytes=(a,n)=>Array.isArray(a)&&(n===undefined||a.length===n)&&a.every(x=>Number.isInteger(x)&&x>=0&&x<256)?Uint8Array.from(a):null;

class Local extends Error{constructor(why,login){super(why);this.local=why;this.login=!!login}}
const noLogin=()=>new Local('log into harmonia webclient first',true);

// ---- identity
function ls(k){try{return localStorage.getItem(k)}catch(e){return null}}
function activeRecord(){
 let id=null;try{id=sessionStorage.getItem('harmonia.active_userid.tab')}catch(e){}
 id=id||ls('harmonia.active_userid');
 let users,anchors;try{users=JSON.parse(ls('harmonia.users')||'[]')}catch(e){return null}
 // hidden anchor identities are never a person's login; an unreadable marker list counts as empty, as in the webclient
 try{anchors=JSON.parse(ls('harmonia.anchor_userids')||'[]')}catch(e){}
 if(!id||!Array.isArray(users))return null;
 const u=users.find(u=>u&&u.userid===id);
 return u&&!(Array.isArray(anchors)&&(anchors.includes(u.userid)||anchors.includes(u.fingerprint_hex)))?u:null}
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
let session=null,channel=null,preferred=null;
const GW_ID=/^[A-Za-z0-9-]{1,32}$/; // gateway ids come from the server: checked before use in a path or message
const isBound=e=>e.status===403&&e.body.error==='gateway_bound_elsewhere';
async function getJson(url){try{const r=await fetch(url+'?_='+Date.now(),{cache:'no-store',credentials:'omit'});return r.ok?await r.json():null}catch(e){return null}}
function httpBase(cfg){
 try{const u=new URL(cfg.gateway_wss_url);if(u.protocol!=='wss:'||!u.hostname.endsWith('.trycloudflare.com'))return null;return 'https://'+u.host}catch(e){return null}}
async function candidates(){
 const files=preferred?[preferred]:['gateway-tunnel.json','gateway-tunnel-b.json'],out=[];
 for(const f of files){const c=await getJson(WEB+f),b=c&&httpBase(c);if(b&&!out.includes(b))out.push(b)}
 return out}
async function fileOfGateway(id){
 if(typeof id!=='string'||!GW_ID.test(id))return null;
 const l=await getJson(WEB+'gateway-tunnels.json'),g=l&&Array.isArray(l.gateways)&&l.gateways.find(x=>x&&x.id===id);
 if(g)return /^gateway-tunnel[A-Za-z0-9-]*\.json$/.test(g.tunnel_path)?g.tunnel_path:null;
 // not listed: the tunnel file is named after the gateway; it must exist and hold a usable address
 const f='gateway-tunnel-'+id+'.json',c=await getJson(WEB+f);return c&&httpBase(c)?f:null}
class Http extends Error{constructor(status,body){super('http '+status);this.status=status;this.body=body||{}}}
async function call(base,method,path,{token,fp,body}={}){
 const h={};if(token)h['x-harmonia-session']=token;if(fp)h['x-harmonia-identity-fp']=fp;if(body)h['content-type']='application/json';
 let r;try{r=await fetch(base+path,{method,headers:h,body:body&&JSON.stringify(body),cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer'})}catch(e){throw new Http(0)}
 const t=await r.text();let j=null;try{j=JSON.parse(t)}catch(e){}
 if(!r.ok)throw new Http(r.status,j);return j}
async function prove(base,id){
 const me=await call(base,'GET','/api/self',{fp:id.fpHex}),token=me&&me.session_token;if(!token)throw new Http(0);
 const n=await call(base,'GET','/api/self/p0-nonce',{token}),nonce=unhex(String(n&&n.nonce_hex));if(nonce.length!==32)throw new Http(0);
 const sig=await signP0(id.seed,id.fp,nonce);
 const v=await call(base,'POST','/api/self/p0-verify',{token,body:{nonce_hex:n.nonce_hex,identity_pubkey_hex:hex(id.pk),sig_hex:hex(sig)}});
 if(!v||v.verified!==true)throw new Local('the gateway did not accept your identity');
 const proven=await call(base,'GET','/api/self',{token,fp:id.fpHex});
 if(!proven||proven.participant_id!==id.pid)throw new Local('the gateway resolved another participant');
 return {base,token,fpHex:id.fpHex,pid:id.pid}}
async function connect(){
 const rec=activeRecord();if(!rec){session=null;throw noLogin()}
 if(session&&session.userid===rec.userid)return session;
 session=null;channel=null;
 const bases=await candidates();if(!bases.length){preferred=null;throw new Local('gateway unreachable, will retry')}
 const id=await loadIdentity(rec);let last,bound;
 try{for(const b of bases){try{session=await prove(b,id);session.userid=rec.userid;return session}catch(e){last=e;if(e.local)throw e;if(!bound&&isBound(e))bound=e}}
  // "your account is on gateway X" outweighs another gateway being unreachable
  throw bound||last}finally{id.seed.fill(0)}}
async function api(method,path,opts){return call(session.base,method,path,{...opts,token:session.token,fp:session.fpHex})}

// ---- channel
const seen=new Map();let fullScan=false;
async function findChannel(){
 if(channel)return channel;
 const l=await api('GET','/api/channels');
 const m=(Array.isArray(l)?l:[]).filter(c=>c&&!c.is_dm&&typeof c.name==='string'&&c.name.replace(/^#/,'').toLowerCase()===CHANNEL&&/^[0-9a-f-]{36}$/.test(c.id))
  .sort((a,b)=>a.created_at-b.created_at||(a.id<b.id?-1:1))[0];
 if(!m)throw new Local('channel knowledge-sync not found or not permitted');
 seen.clear();fullScan=false;return channel=m.id}
// pages newest -> oldest; once one full scan succeeded, stops at the first page with nothing new
async function readMessages(){
 const inc=fullScan;let before=null,done=false;
 fullScan=false; // a scan that fails half way must be repeated in full
 for(let p=0;p<MAX_PAGES&&!done;p++){
  const w=await api('GET','/api/channels/'+channel+'/messages?limit=50'+(before?'&before='+encodeURIComponent(before):''));
  const list=Array.isArray(w)?w:(w&&Array.isArray(w.messages)?w.messages:[]);let fresh=0;
  for(const m of list){if(!m||typeof m.id!=='string'||!/^[0-9a-f-]{36}$/.test(m.id))continue;if(!seen.has(m.id))fresh++;
   seen.set(m.id,{id:m.id,author_id:String(m.author_id),content:m.deleted?'':String(m.content),deleted:!!m.deleted,created_at:Number(m.created_at)||0})}
  done=Array.isArray(w)||!w.has_older||!w.older_cursor||(inc&&list.length>0&&fresh===0);
  before=w&&w.older_cursor}
 fullScan=true;return Array.from(seen.values())}
const decoded=new Map(),chased=new Set();
async function readRemote(){
 const inc=fullScan;let sets=C.assemble(await readMessages());
 // an incremental scan that leaves a set incomplete reads to the bottom, once per set
 const odd=inc?sets.filter(s=>!s.complete&&!chased.has(s.key)):[];
 if(odd.length){fullScan=false;sets=C.assemble(await readMessages());odd.forEach(s=>chased.add(s.key))}
 let doc=C.empty();const good=[];
 for(const s of sets){
  if(!s.complete)continue;
  let d=decoded.get(s.key);if(d===undefined){d=await C.decode(s);decoded.set(s.key,d)}
  if(!d)continue;good.push(s);
  const one=C.empty();one[s.kind]=d;doc=C.merge(doc,one)}
 return {doc,sets,good}}

// ---- write
const opIds=new Map();
async function postSet(kind,snap){
 const body=JSON.stringify(snap),h=hex(await sha256(enc.encode(body))).slice(0,16),k=kind+' '+session.pid+' '+h;
 let p=opIds.get(k);if(!p){const ver=Date.now(),chunks=await C.encode(kind,ver,snap);p={ver,chunks,ops:chunks.map(()=>crypto.randomUUID())};opIds.set(k,p)}
 for(let i=0;i<p.chunks.length;i++){
  if(p.chunks.length>3)status('saving to the team… '+(i+1)+'/'+p.chunks.length);
  await api('POST','/api/channels/'+channel+'/messages',{body:{author_id:session.pid,content:p.chunks[i],op_id:p.ops[i]}})}
 // re-list and verify before anything older is deleted
 const after=await readRemote(),ok=after.good.some(s=>s.author===session.pid&&s.kind===kind&&s.ver===p.ver&&s.parts.size===s.n);
 opIds.delete(k);
 if(!ok)throw new Http(0);
 return p.ver}
// only messages of the current user, only of this kind, only ones read (and merged) before posting
function replaceable(remote,kind,newVer){
 const good=new Set(remote.good.map(s=>s.key)),ids=[];
 for(const s of remote.sets){
  if(s.author!==session.pid)continue;
  if(s.kind!==kind||s.ver===newVer)continue;
  if(good.has(s.key)||(!s.complete&&Date.now()-s.at>PARTIAL_AGE))ids.push(...s.ids)}
 return ids}

// ---- loop
const bar=document.getElementById('sync'),txt=document.getElementById('synct'),link=document.getElementById('syncl'),pub=document.getElementById('pub');
function status(s,{login=false,publish=false}={}){txt.textContent=s;link.hidden=!login;pub.hidden=!publish;bar.hidden=false}
const clock=()=>new Date().toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',hourCycle:'h23'});
const synced=()=>status('synced with the team '+clock()+(published?' (your changes published '+published+')':''));
let published='',running=null,again=false,forced=false,timer=0,retried=false;
async function once(){
 await connect();await findChannel();
 let remote=await readRemote();
 const mark=App.pending(),local=App.getDoc(),merged=C.merge(local,remote.doc);
 if(C.stable(merged)!==C.stable(local))App.applyDoc(merged);
 const changed=C.KINDS.filter(k=>C.differs(merged,remote.doc,k));
 if(changed.length&&(mark||forced)){
  status('saving to the team…');
  for(const kind of changed){
   const ver=await postSet(kind,C.snapshot(merged,kind));
   for(const id of replaceable(remote,kind,ver)){
    try{await api('DELETE','/api/channels/'+channel+'/messages/'+id,{body:{requester_id:session.pid}})}catch(e){continue} // the new set is verified; a leftover old copy is retried by the next write
    const m=seen.get(id);if(m){m.deleted=true;m.content=''}}
  }
  App.clearPending(mark);forced=false;published=clock();synced()}
 else if(changed.length){status('connected; this browser has changes the team does not',{publish:true})}
 else{App.clearPending(mark);forced=false;synced()}
}
let boundTo=null; // gateway the account is bound to, as last reported
function describe(e){
 const gw=boundTo&&(e.status===0||e.status>=500||isBound(e))?'your gateway '+boundTo+' could not be reached':'';
 if(e.local)return status('local only: '+e.local,{login:e.login});
 if(e.status===401)return status('local only: this gateway requires a token');
 if(e.status===413||e.message==='too large')return status('not saved to the team: the list is too large');
 if(gw)return status((App.pending()?'not saved to the team yet: ':'local only: ')+gw+', will retry');
 if(e.status===403)return status('local only: channel knowledge-sync not found or not permitted');
 status(App.pending()?'not saved to the team yet, will retry':'local only: gateway unreachable, will retry')}
async function recover(e){
 if(!(e instanceof Http))return false;
 const why=e.body.error;
 if(isBound(e)){const g=e.body.gateway_id;boundTo=typeof g==='string'&&GW_ID.test(g)?g:null;const f=await fileOfGateway(g);if(!f||f===preferred)return false;preferred=f;session=null;channel=null;return true}
 if(e.status===403&&why==='p0_unverified'){session=null;return true}
 // gateway gone or refusing: forget it, so the next try fetches the tunnel files again
 if(e.status===0||e.status>=500||why==='gateway_private'){session=null;preferred=null}
 return false}
export function sync(){
 if(running){again=true;return running}
 return running=(async()=>{
  try{await once();retried=false;boundTo=null}
  catch(e){if(!retried&&await recover(e)){retried=true;again=true}else{retried=false;describe(e)}}
 })().finally(()=>{running=null;if(again){again=false;return sync()}})}
App.onChange(()=>{clearTimeout(timer);timer=setTimeout(sync,DEBOUNCE)});
pub.addEventListener('click',()=>{forced=true;pub.hidden=true;sync()});
setInterval(()=>{if(document.visibilityState==='visible')sync()},REFRESH);
document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')sync()});
window.addEventListener('focus',()=>sync());
sync();
