// knowledge-sync shared-state core: pure functions (no DOM, no storage, no network).
(function(g){
'use strict';
var KINDS=['main','archived','log'],PEOPLE=['Markus','Johnny','Hasib'],STATUS=['done','working','planned','postponed','canceled'],ASG=['hasib','johnny','markus','none'];
// the log is shared whole (as many lines as a browser keeps); its caps sit above the largest valid log, so posting it never fails on size
var CHUNK_MAX=5900,MAX_ITEMS=3000,SHARED_LOG=2100,SKEW=864e5;
var MAX_PARTS={main:20,archived:20,log:600,people:1,item:12,order:20,lines:600},MAX_BYTES={main:1048576,archived:1048576,log:3145728,people:2048,item:65536,order:262144,lines:3145728};
// wire kinds since KB-152: one message per item, the order, the new log lines of one save (main/archived/log: read only)
var WIRE=['item','order','lines'];
var own=Object.prototype.hasOwnProperty;
function safeId(k){return typeof k==='string'&&/^[A-Za-z0-9-]{1,64}$/.test(k)&&k!=='constructor'&&k!=='prototype'}
function safeCell(k){if(typeof k!=='string')return false;var p=k.split('.');return p.length===2&&safeId(p[0])&&PEOPLE.indexOf(p[1])>=0}
function isObj(o){return !!o&&typeof o==='object'&&!Array.isArray(o)}
function ts(n){return typeof n==='number'&&isFinite(n)&&n>=0&&n<=Date.now()+SKEW}
function str(s,n){return typeof s==='string'?s.slice(0,n):undefined}
function put(o,k,v){if(v!==undefined)o[k]=v}
function cleanFields(d){var r={};if(!isObj(d))return null;
 put(r,'title',str(d.title,120));put(r,'line',str(d.line,240));put(r,'detail',str(d.detail,1500));put(r,'reason',str(d.reason,240));
 if(STATUS.indexOf(d.status)>=0)r.status=d.status;
 if(typeof d.date==='string'&&d.date.length<=40&&!isNaN(Date.parse(d.date))){r.date=d.date;r.dateOnly=!!d.dateOnly}
 if(ASG.indexOf(d.assignee)>=0)r.assignee=d.assignee;
 if(typeof d.start==='string'&&d.start.length<=40)r.start=d.start;
 return r}
function cleanEntry(id,d){var r=cleanFields(d);if(!r||r.title===undefined||r.line===undefined||r.status===undefined||r.date===undefined)return null;r.id=id;return r}
function empty(){return {main:{e:{},o:{},c:{},p:{},ord:{u:0,v:[]}},archived:{arc:{},del:{}},log:{l:[]}}}
function each(o,ok,fn){if(!isObj(o))return;Object.keys(o).slice(0,MAX_ITEMS).forEach(function(k){if(ok(k))fn(k,o[k])})}
function cleanOrder(a){var seen=Object.create(null);return (Array.isArray(a)?a:[]).filter(function(i){if(!safeId(i)||seen[i])return false;seen[i]=1;return true}).slice(0,MAX_ITEMS)}
function cleanLog(a){return (Array.isArray(a)?a:[]).filter(function(x){return isObj(x)&&ts(x.t)&&typeof x.a==='string'&&typeof x.title==='string'}).map(function(x){return cleanLine(x)})}
// one log line from anywhere (team, storage, import): known fields capped, `d` = what changed, plus a few short
// unknown string fields so that a newer version's fields survive this version
var DETAILS_MAX=900,EXTRA_MAX=4,EXTRA_LEN=120,KNOWN=['t','n','a','title','u','un','d','constructor','prototype'];
function plain(s,n){return Array.from(s.slice(0,2*n).replace(/[\u0000-\u001f\u007f-\u009f\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g,' ').replace(/\p{Cs}/gu,'')).slice(0,n).join('')}
function extraKeys(x,max){return Object.keys(x).filter(function(k){return /^[a-z][a-z0-9_]{0,15}$/.test(k)&&KNOWN.indexOf(k)<0&&typeof x[k]==='string'}).sort().slice(0,max||EXTRA_MAX)}
function cleanLine(x){var r={t:x.t,n:String(x.n||'').slice(0,12),a:x.a.slice(0,40),title:x.title.slice(0,120)};Object.assign(r,cleanUser(x));
 if(typeof x.d==='string'&&x.d)r.d=plain(x.d,DETAILS_MAX);
 extraKeys(x).forEach(function(k){r[k]=plain(x[k],EXTRA_LEN)});
 return r}
// who did a log line: user id and display name as the writing client says (a label, not proof)
function cleanUser(x){var r={};if(!isObj(x)||!safeId(x.u))return r;r.u=x.u;var n=typeof x.un==='string'?nameText(x.un):'';if(n)r.un=n;return r}
// `people`: one message per author saying which column that author is; not part of the merged document
function nameText(s){return Array.from(String(s==null?'':s).replace(/[\u0000-\u001f\u007f-\u009f\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g,'').trim()).slice(0,40).join('')}
function cleanClaim(s){
 if(PEOPLE.indexOf(s.c)<0||typeof s.n!=='string')return null;
 return {c:s.c,n:nameText(s.n),s:ts(s.s)?s.s:0,i:typeof s.i==='string'&&/^[0-9a-f-]{36}$/.test(s.i)?s.i:''}}
// list: {author,ver,at,id,d} of decoded people sets. Each author's newest set counts; per column the first claim wins
// (gateway time, then message id). A re-post carries its first time and id; they count only when `proven` says the
// gateway lists that row as this author's own earlier claim of the column (never on the payload's word).
function claims(list,proven){
 var by=new Map();list.forEach(function(x){var o=by.get(x.author);if(!o||x.ver>o.ver)by.set(x.author,x)});
 var all=Array.from(by.values(),function(x){var first=x.d.s&&x.d.s<x.at&&!!proven&&proven(x);return {author:x.author,column:x.d.c,name:x.d.n,since:first?x.d.s:x.at,sid:first&&x.d.i?x.d.i:x.id}});
 all.sort(function(a,b){return a.since-b.since||(a.sid<b.sid?-1:a.sid>b.sid?1:0)});
 var r={};all.forEach(function(x){if(!r[x.column])r[x.column]=x});return r}
// shape check of one untrusted snapshot of a kind; returns a clean copy or null
function clean(kind,s){
 if(!isObj(s))return null;
 if(kind==='people')return cleanClaim(s);
 if(kind==='item')return cleanItem(s);
 if(kind==='order')return ts(s.u)?{u:s.u,v:cleanOrder(s.v)}:null;
 if(kind==='lines')return {l:cleanLog(s.l).slice(-SHARED_LOG)};
 var r=empty()[kind];
 if(kind==='main'){
  each(s.e,safeId,function(k,v){var d=isObj(v)&&ts(v.u)&&cleanEntry(k,v.d);if(d)r.e[k]={u:v.u,d:d}});
  each(s.o,safeId,function(k,v){if(!isObj(v)||!ts(v.u))return;var d=v.d===null?null:cleanFields(v.d);if(d!==null||v.d===null)r.o[k]={u:v.u,d:d}});
  each(s.c,safeCell,function(k,v){if(Array.isArray(v)&&ts(v[0]))r.c[k]=[v[0],v[1]?1:0]});
  // pinned: [time, 1 pinned | 0 unpinned] per item (KB-155); older versions drop the field
  each(s.p,safeId,function(k,v){if(Array.isArray(v)&&ts(v[0]))r.p[k]=[v[0],v[1]?1:0]});
  if(isObj(s.ord)&&ts(s.ord.u))r.ord={u:s.ord.u,v:cleanOrder(s.ord.v)};
 }else if(kind==='archived'){
  each(s.arc,safeId,function(k,v){if(ts(v))r.arc[k]=v});each(s.del,safeId,function(k,v){if(ts(v))r.del[k]=v});
 }else r.l=cleanLog(s.l).slice(-SHARED_LOG);
 return r}
// one item: {i:id, e:entry, o:override, c:{person:[t,ticked]}, p:[t,pinned], a:archived at, x:deleted at}; a tombstone carries x only
function one(id,v){var o={};if(v!==undefined)o[id]=v;return o}
function cleanItem(s){if(!safeId(s.i))return null;var id=s.i,c={};
 if(isObj(s.c))PEOPLE.forEach(function(p){if(own.call(s.c,p))c[id+'.'+p]=s.c[p]});
 var m=clean('main',{e:one(id,s.e),o:one(id,s.o),c:c,p:one(id,s.p)}),a=clean('archived',{arc:one(id,s.a),del:one(id,s.x)});
 return {i:id,main:m,archived:a}}
function itemOf(doc,id){var r={i:id},m=doc.main,a=doc.archived,c={},n=0;
 if(own.call(a.del,id)){r.x=a.del[id];return r}
 if(own.call(m.e,id))r.e=m.e[id];if(own.call(m.o,id))r.o=m.o[id];
 PEOPLE.forEach(function(p){var k=id+'.'+p;if(own.call(m.c,k)){c[p]=m.c[k];n++}});if(n)r.c=c;
 if(own.call(m.p,id))r.p=m.p[id];
 if(own.call(a.arc,id))r.a=a.arc[id];return r}
function itemIds(doc){var r=Object.create(null),m=doc.main,a=doc.archived;
 [m.e,m.o,m.p,a.arc,a.del].forEach(function(o){Object.keys(o).forEach(function(k){r[k]=1})});
 Object.keys(m.c).forEach(function(k){r[k.split('.')[0]]=1});return Object.keys(r).sort()}
// a decoded set of any kind as a document part (people: none)
function part(kind,d){var r=empty();
 if(kind==='main'||kind==='archived'||kind==='log')r[kind]=d;
 else if(kind==='item'){r.main=d.main;r.archived=d.archived}
 else if(kind==='order')r.main.ord=d;
 else if(kind==='lines')r.log=d;
 else return null;
 return r}
// what one save sends: every item whose newest state the item messages lack (an item known only from an old
// whole-list message counts: the first new-version save writes it), the order if newer, and the log lines the team lacks
function plan(merged,items,remote){
 var r={items:itemIds(merged).filter(function(id){return stable(itemOf(merged,id))!==stable(itemOf(items,id))}).map(function(id){return itemOf(merged,id)}),order:null,lines:null};
 if(merged.main.ord.u&&stable(merged.main.ord)!==stable(items.main.ord))r.order=merged.main.ord;
 var have=Object.create(null);remote.log.l.forEach(function(x){have[logKey(x)]=stable(x)});
 var l=merged.log.l.filter(function(x){return have[logKey(x)]!==stable(x)});
 if(l.length)r.lines={l:fitLog(l.slice(-SHARED_LOG))};
 return r}
function stable(v){if(Array.isArray(v))return '['+v.map(stable).join(',')+']';if(v&&typeof v==='object')return '{'+Object.keys(v).filter(function(k){return v[k]!==undefined}).sort().map(function(k){return JSON.stringify(k)+':'+stable(v[k])}).join(',')+'}';return JSON.stringify(v)}
// newer timestamp wins; a tie is broken by content so that merge order never matters
function pick(a,b,ua,ub){if(!a)return b;if(!b)return a;if(ua!==ub)return ua>ub?a:b;return stable(a)>=stable(b)?a:b}
function union(a,b,fn){var r={};[a,b].forEach(function(s){Object.keys(s).forEach(function(k){r[k]=own.call(r,k)?fn(r[k],s[k]):s[k]})});return r}
function byU(x,y){return pick(x,y,x.u,y.u)}
function logKey(x){return [x.t,x.n,x.a,x.title].join('|')}
// copies of one line: the user fields of whichever copy has them; two different users: by content, so order never matters
function userRank(x){return x.u?(x.un?'2':'1')+stable([x.u,x.un]):''}
// details and unknown fields: present beats absent, two values: the greater string, so order never matters
function mergeExtra(a,b){var y=Object.assign({},a);['d'].concat(extraKeys(b)).forEach(function(k){if(typeof b[k]==='string'&&(typeof y[k]!=='string'||b[k]>y[k]))y[k]=b[k]});
 // same key cap as the cleaner, or two copies could grow a line that never matches what gets posted
 extraKeys(y,99).slice(EXTRA_MAX).forEach(function(k){delete y[k]});return y}
function mergeLog(a,b){var at=Object.create(null),l=[];a.concat(b).forEach(function(x){var k=logKey(x),i=at[k];if(i===undefined){at[k]=l.push(x)-1;return}
 if(userRank(x)>userRank(l[i])){var y=Object.assign({},l[i]);delete y.un;y.u=x.u;if(x.un)y.un=x.un;l[i]=y}
 l[i]=mergeExtra(l[i],x)});return l.sort(function(x,y){return x.t-y.t||(logKey(x)<logKey(y)?-1:logKey(x)>logKey(y)?1:0)})}
// a deletion tombstone is permanent: it beats any edit, tick, override or archive flag of the same id
function dropDeleted(doc){Object.keys(doc.archived.del).forEach(function(id){delete doc.main.e[id];delete doc.main.o[id];delete doc.main.p[id];delete doc.archived.arc[id];PEOPLE.forEach(function(p){delete doc.main.c[id+'.'+p]})});return doc}
function merge(a,b){
 return dropDeleted({main:{e:union(a.main.e,b.main.e,byU),o:union(a.main.o,b.main.o,byU),
   c:union(a.main.c,b.main.c,function(x,y){return pick(x,y,x[0],y[0])}),p:union(a.main.p||{},b.main.p||{},function(x,y){return pick(x,y,x[0],y[0])}),ord:byU(a.main.ord,b.main.ord)},
  archived:{arc:union(a.archived.arc,b.archived.arc,Math.max),del:union(a.archived.del,b.archived.del,Math.max)},
  log:{l:mergeLog(a.log.l,b.log.l)}})}
// what a posted snapshot of a kind holds
function snapshot(doc,kind){return kind==='log'?{l:fitLog(doc.log.l.slice(-SHARED_LOG))}:doc[kind]}
// keep a shared log under its byte cap: the oldest lines lose details and unknown fields first
function bytes(v){return new TextEncoder().encode(JSON.stringify(v)).length}
function fitLog(l){if(bytes({l:l})<=MAX_BYTES.log)return l;
 var base=l.map(function(x){var y={t:x.t,n:x.n,a:x.a,title:x.title};if(x.u)y.u=x.u;if(x.un)y.un=x.un;return y});
 var total=bytes({l:base}),out=base.slice();
 for(var i=l.length-1;i>=0;i--){total+=bytes(l[i])-bytes(base[i]);if(total>MAX_BYTES.log)break;out[i]=l[i]}
 return out}
function differs(a,b,kind){return stable(snapshot(a,kind))!==stable(snapshot(b,kind))}
function escapedLen(s){return new TextEncoder().encode(JSON.stringify(s)).length-2}
async function sha8(bytes){var d=new Uint8Array(await crypto.subtle.digest('SHA-256',bytes));return Array.from(d.slice(0,4),function(b){return b.toString(16).padStart(2,'0')}).join('')}
async function pipe(bytes,stream,cap){
 var rd=new Blob([bytes]).stream().pipeThrough(stream).getReader(),parts=[],n=0;
 for(;;){var x=await rd.read();if(x.done)break;n+=x.value.length;if(n>cap){rd.cancel().catch(function(){});throw new Error('too large')}parts.push(x.value)}
 var out=new Uint8Array(n),o=0;parts.forEach(function(p){out.set(p,o);o+=p.length});return out}
function b64(bytes){var s='';for(var i=0;i<bytes.length;i+=32768)s+=String.fromCharCode.apply(null,bytes.subarray(i,i+32768));return btoa(s)}
function unb64(s){var b=atob(s),r=new Uint8Array(b.length);for(var i=0;i<b.length;i++)r[i]=b.charCodeAt(i);return r}
async function encode(kind,ver,snap){
 var plain=new TextEncoder().encode(JSON.stringify(snap));if(plain.length>MAX_BYTES[kind])throw new Error('too large');
 var gz=await pipe(plain,new CompressionStream('gzip'),MAX_BYTES[kind]+65536),h=await sha8(gz),s=b64(gz),room=CHUNK_MAX-64,n=Math.max(1,Math.ceil(s.length/room));
 if(n>MAX_PARTS[kind])throw new Error('too large');
 var r=[];for(var i=0;i<n;i++)r.push('KS1|'+kind+'|'+ver+'|'+(i+1)+'/'+n+'|'+h+'|'+s.slice(i*room,(i+1)*room));
 return r}
var RE=/^KS1\|(main|archived|log|people|item|order|lines)\|(\d{1,15})\|(\d{1,3})\/(\d{1,3})\|([0-9a-f]{8})\|([A-Za-z0-9+\/=]+)$/;
function parseChunk(s){if(typeof s!=='string'||s.length>CHUNK_MAX)return null;var m=RE.exec(s);if(!m)return null;var i=+m[3],n=+m[4];if(i<1||i>n||n>MAX_PARTS[m[1]])return null;return {kind:m[1],ver:+m[2],i:i,n:n,sha:m[5],data:m[6]}}
// group chat messages [{id,author_id,content,deleted,created_at}] into chunk sets (per author)
function assemble(msgs){
 var sets=new Map();msgs.forEach(function(m){if(m.deleted)return;var c=parseChunk(m.content);if(!c)return;
  var k=[m.author_id,c.kind,c.ver,c.sha,c.n].join(' '),s=sets.get(k);
  if(!s){s={key:k,author:m.author_id,kind:c.kind,ver:c.ver,sha:c.sha,n:c.n,parts:new Map(),ids:[],at:m.created_at};sets.set(k,s)}
  s.parts.set(c.i,c.data);s.ids.push(m.id);s.at=Math.max(s.at,m.created_at)});
 return Array.from(sets.values()).map(function(s){s.complete=s.parts.size===s.n;return s})}
async function decode(set){
 if(!set.complete)return null;
 try{var s='';for(var i=1;i<=set.n;i++)s+=set.parts.get(i);var gz=unb64(s);if(await sha8(gz)!==set.sha)return null;
  var plain=await pipe(gz,new DecompressionStream('gzip'),MAX_BYTES[set.kind]);return clean(set.kind,JSON.parse(new TextDecoder().decode(plain)))}catch(e){return null}}
g.KSCore={KINDS:KINDS,WIRE:WIRE,part:part,plan:plan,itemOf:itemOf,itemIds:itemIds,logKey:logKey,PEOPLE:PEOPLE,nameText:nameText,cleanUser:cleanUser,cleanLine:cleanLine,fitLog:fitLog,DETAILS_MAX:DETAILS_MAX,claims:claims,mergeLog:mergeLog,CHUNK_MAX:CHUNK_MAX,SHARED_LOG:SHARED_LOG,safeId:safeId,empty:empty,clean:clean,merge:merge,snapshot:snapshot,differs:differs,stable:stable,escapedLen:escapedLen,encode:encode,parseChunk:parseChunk,assemble:assemble,decode:decode};
})(globalThis);
