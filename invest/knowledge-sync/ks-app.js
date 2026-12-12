// knowledge-sync list UI and local state (localStorage). Team sync lives in ks-sync.js.
(function(){
'use strict';
var PEOPLE=['Markus','Johnny','Hasib'];
var LAST_UPDATE_UTC=document.getElementById('upd').getAttribute('data-utc');
var SEED=JSON.parse(document.getElementById('seed').textContent);
var UK='ks.entries.v1',CK='ks.chk.',OK='ks.ovr.v1',AK='ks.arc.v1',DK='ks.del.v1',LK='ks.log.v1',OD='ks.ord.v1',TK='ks.ts.v1',PK='ks.pending.v1',PN='ks.pin.v1',LOGMAX=2100;
var STATUS=['done','working','planned','postponed','canceled'];
function label(s){return s==='working'?'WIP':s}
function stopped(s){return s==='postponed'||s==='canceled'}
var ASG={hasib:'Hasib',johnny:'Johnny',markus:'Markus'};
// label layer only: data, exports and log lines keep the column keys
var labels={},claimFn=null,asked='';
// nothing of the list is shown until sync says this login's column claim is on the gateway
var gated=true;
// who acts now (set by ks-sync.js) and the column-claim names by user id, both in memory
var actorFn=null,userNames=new Map();
function lab(p){return labels[p]||p}
function short(s){var a=Array.from(s);return a.length>24?a.slice(0,23).join('')+'…':s}
function named(tag,cls,p){var n=el(tag,cls,lab(p));n.title=lab(p);return n}
var store={get:function(k){try{return localStorage.getItem(k)}catch(e){return null}},set:function(k,v){try{localStorage.setItem(k,v)}catch(e){}},del:function(k){try{localStorage.removeItem(k)}catch(e){}}};
var fmt=new Intl.DateTimeFormat(undefined,{year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'});
function pad(n){return (n<10?'0':'')+n}
function local(iso){var d=new Date(iso);if(isNaN(d))return '';return d.getFullYear()+'-'+pad(d.getMonth()+1)+'-'+pad(d.getDate())+' '+pad(d.getHours())+':'+pad(d.getMinutes())}
function show(e){return e.dateOnly?e.date+' (date only)':local(e.date)}
function key(e){return e.dateOnly?e.date+'T00:00:00Z':e.date}
function ms(e){var t=Date.parse(key(e));return isNaN(t)?0:t}
function dur(a,b){var m=Math.max(0,Math.floor((b-a)/60000)),d=Math.floor(m/1440),h=Math.floor(m%1440/60);return d+(d===1?' day ':' days ')+h+' h '+m%60+' min'}
function userList(){try{var a=JSON.parse(store.get(UK)||'[]');return Array.isArray(a)?a.filter(valid):[]}catch(e){return []}}
function ovr(){try{var o=JSON.parse(store.get(OK)||'{}');return o&&typeof o==='object'&&!Array.isArray(o)?o:{}}catch(e){return {}}}
function saveOvr(o){store.set(OK,JSON.stringify(o))}
function map(k){try{var o=JSON.parse(store.get(k)||'{}');return o&&typeof o==='object'&&!Array.isArray(o)?o:{}}catch(e){return {}}}
function saveMap(k,o){store.set(k,JSON.stringify(o))}
function validLog(x){return x&&typeof x.t==='number'&&isFinite(x.t)&&typeof x.a==='string'&&typeof x.title==='string'}
// user id and name of a stored or imported line, within type and length limits (an older cached core has none)
function cleanUser(x){return KSCore.cleanUser?KSCore.cleanUser(x):{}}
// stored and imported lines go through the core's line cleaner (an older cached core has none)
function cleanLine(x){if(KSCore.cleanLine)return KSCore.cleanLine(x);var y=Object.assign({},x);delete y.u;delete y.un;return Object.assign(y,cleanUser(x))}
function logList(){try{var a=JSON.parse(store.get(LK)||'[]');return Array.isArray(a)?a.filter(validLog).map(cleanLine):[]}catch(e){return []}}
// kept under the shared byte cap too: a log past the storage quota would silently stop saving
function saveLog(a){a=a.slice(-LOGMAX);store.set(LK,JSON.stringify(KSCore.fitLog?KSCore.fitLog(a):a))}
function logIt(a,title,details){var l=logList();l.push(Object.assign({t:Date.now(),n:Math.random().toString(36).slice(2,8),a:a,title:title},details?{d:details}:{},cleanUser(actorFn&&actorFn())));saveLog(l);touched()}
// log details: real old and new values only
var CLIP=50;
function clip(s,from){var a=Array.from(s);return (from?'…':'')+a.slice(from,from+CLIP).join('')+(a.length>from+CLIP?'…':'')}
function txt(v){return String(v==null?'':v).replace(/\s+/g,' ').trim()}
// whitespace a table cell or the line cleaner would hide, as visible marks: line breaks, tabs, runs and edge spaces
function visible(v){return v.replace(/\r\n?|\n/g,'↵').replace(/\t/g,'→').replace(/ {2,}|^ | $/g,function(m){return '·'.repeat(m.length)}).replace(/[^\S ]/g,'·')}
// `field: old -> new`, or nothing when the raw values are equal; long values are cut around the first difference
function change(name,a,b){a=String(a==null?'':a);b=String(b==null?'':b);if(a===b)return '';var bare=a.replace(/\s/g,'')===b.replace(/\s/g,'');a=visible(a);b=visible(b);if(a===b)return name+(bare?': whitespace changed':': changed (looks the same here)');var x=Array.from(a),y=Array.from(b),i=0;while(i<x.length&&x[i]===y[i])i++;var from=i<CLIP-10?0:i-10;return name+': '+(a?clip(a,from):'(empty)')+' -> '+(b?clip(b,from):'(empty)')}
var FIELDS=['title','assignee','status','reason','line','detail','date'];
// an entry as the edit form shows it
function view(e){return {title:e.title,assignee:ASG[e.assignee]?e.assignee:'none',status:e.status,reason:e.reason,line:e.line,detail:e.mine?e.detail:(e.tech||e.detail),date:show(e)}}
function diff(a,b){return FIELDS.map(function(k){return change(k,a[k],b[k])}).filter(Boolean).join('; ')||'no changes'}
function byId(id){return all().filter(function(e){return e.id===id})[0]}
// position among the listed (not archived) entries, 1-based
function positions(){var arc=map(AK);return shown().filter(function(e){return !arc[e.id]}).map(function(e){return e.id})}
// per-item change times (ks.ts.v1), used to merge with the team copy; items without one count as oldest
function times(){var t=map(TK);['e','o','c'].forEach(function(k){if(!t[k]||typeof t[k]!=='object')t[k]={}});if(typeof t.ord!=='number')t.ord=0;return t}
function stamp(kind,id){var t=times();if(kind==='ord')t.ord=Math.max(Date.now(),t.ord+1);else t[kind][id]=Math.max(Date.now(),(t[kind][id]||0)+1);saveMap(TK,t)}
// import: a value is as old as the newest line of the file's own log about it (1 = unknown, loses to any stamped team value)
function fileTimes(log){var m=Object.create(null),now=Date.now();(Array.isArray(log)?log:[]).forEach(function(x){if(!validLog(x))return;var c=/^(un)?check (Markus|Johnny|Hasib)$/.exec(x.a),k=c?'c|'+c[2]+'|'+x.title:x.a==='move'||x.a==='reset order'?'ord':x.a==='add'||x.a==='edit'||x.a==='reset to original'?'e|'+x.title:'';if(k)m[k]=Math.max(m[k]||1,Math.min(x.t,now))});return function(k){return m[k]||1}}
// takes over an imported value's time unless the value already here is as new or newer
function newer(kind,id,at){var t=times();if(at<=(kind==='ord'?t.ord:t[kind][id]||0))return false;if(kind==='ord')t.ord=at;else t[kind][id]=at;saveMap(TK,t);return true}
var listener=null,seq=0;
function touched(){store.set(PK,Date.now()+'.'+(++seq));if(listener)listener()}
function cleanOv(o){var r={};if(!o||typeof o!=='object')return null;if(typeof o.title==='string')r.title=o.title.slice(0,120);if(typeof o.line==='string')r.line=o.line.slice(0,240);if(typeof o.detail==='string')r.detail=o.detail.slice(0,1500);if(STATUS.indexOf(o.status)>=0)r.status=o.status;if(typeof o.reason==='string')r.reason=o.reason.slice(0,240);if(typeof o.date==='string'&&!isNaN(Date.parse(o.date))){r.date=o.date;r.dateOnly=!!o.dateOnly}if(o.assignee&&ASG[o.assignee])r.assignee=o.assignee;if(typeof o.assignee==='string'&&o.assignee==='none')r.assignee='none';return r}
function saveUser(a){store.set(UK,JSON.stringify(a))}
function valid(e){return e&&typeof e.id==='string'&&typeof e.title==='string'&&typeof e.line==='string'&&typeof e.date==='string'&&!isNaN(Date.parse(e.date))&&STATUS.indexOf(e.status)>=0}
function seeds(){var o=ovr();return SEED.map(function(e){var x=Object.assign({},e),v=o[e.id];if(v){Object.keys(v).forEach(function(k){x[k]=v[k]});if('detail' in v)x.tech=v.detail;x.edited=true}return x})}
function all(){var u=userList().map(function(e){e.mine=true;return e});var seen={},gone=map(DK);var r=[];seeds().concat(u).forEach(function(e){if(!seen[e.id]&&!gone[e.id]){seen[e.id]=1;r.push(e)}});r.sort(function(a,b){return ms(b)-ms(a)||(a.id<b.id?-1:1)});return r}
var cur=[],editId=null,drag=null;
// after a move the rows are rebuilt under a resting mouse: ignore that hover until the mouse really moves
var ptr={x:0,y:0},quiet=null;
document.addEventListener('pointermove',function(ev){ptr={x:ev.clientX,y:ev.clientY};if(quiet&&Math.abs(ptr.x-quiet.x)+Math.abs(ptr.y-quiet.y)>8)quiet=null},true);
function cleanOrd(a){var seen=Object.create(null);return (Array.isArray(a)?a:[]).filter(function(i){if(typeof i!=='string'||!/^[A-Za-z0-9-]{1,64}$/.test(i)||seen[i])return false;seen[i]=1;return true}).slice(0,5000)}
function ordList(){try{return cleanOrd(JSON.parse(store.get(OD)||'[]'))}catch(e){return []}}
// all() in display order: the manual order if one exists, unknown ids placed at their date position
function ordered(){
 var a=all(),o=ordList();if(!o.length)return a;
 var by=Object.create(null);a.forEach(function(e){by[e.id]=e});
 var r=[],have=Object.create(null);o.forEach(function(id){if(by[id]){r.push(by[id]);have[id]=1}});
 a.forEach(function(e){if(have[e.id])return;var i=r.findIndex(function(x){return ms(x)<ms(e)});if(i<0)r.push(e);else r.splice(i,0,e)});
 var ids=JSON.stringify(r.map(function(x){return x.id}));if(ids!==JSON.stringify(o))store.set(OD,ids);
 return r}
// pins (KB-155): {id:[time, 1 pinned | 0 unpinned]}, shared with the team; an unpin keeps its time so it spreads too
function pins(){var m=map(PN),r={};Object.keys(m).forEach(function(k){var v=m[k];if(KSCore.safeId(k)&&Array.isArray(v)&&typeof v[0]==='number'&&isFinite(v[0]))r[k]=[v[0],v[1]?1:0]});return r}
function isPin(id,m){var v=(m||pins())[id];return !!(v&&v[1])}
// pinned ids first, then the rest, each group in stored order; partitioned on display only (the stored order may come from an older version)
function group(ids){var m=pins();return ids.filter(function(id){return isPin(id,m)}).concat(ids.filter(function(id){return !isPin(id,m)}))}
function shown(){var a=ordered(),by=Object.create(null);a.forEach(function(e){by[e.id]=e});return group(a.map(function(e){return e.id})).map(function(id){return by[id]})}
function ck(id,p){return store.get(CK+id+'.'+p)==='1'}
function render(){
 if(gated){document.getElementById('list').textContent='';return}
 var arc=map(AK),pm=pins();cur=shown().filter(function(e){return !arc[e.id]});document.getElementById('ordr').hidden=!ordList().length;var list=document.getElementById('list');list.textContent='';
 var cnt={};PEOPLE.forEach(function(p){cnt[p]=0});
 var fv=document.getElementById('flt').value;
 cur.forEach(function(e){
  var as=ASG[e.assignee]?e.assignee:'none';
  var pin=isPin(e.id,pm),row=document.createElement('div');row.className=pin?'row pinned':'row';row.setAttribute('data-id',e.id);
  var m=document.createElement('div');m.className='main';m.tabIndex=0;m.setAttribute('role','button');m.setAttribute('aria-describedby','tip');
  var t=document.createElement('div');t.className='t';t.textContent=e.title;m.appendChild(t);
  var l=document.createElement('div');l.className='l';l.textContent=e.line;m.appendChild(l);
  var mt=document.createElement('div');mt.className='meta';
  function pill(c,x){var s=document.createElement('span');s.className='pill '+c;s.textContent=x;mt.appendChild(s)}
  pill(e.status,label(e.status));
  var dd=document.createElement('span');dd.textContent=show(e);mt.appendChild(dd);
  if(e.brain)pill('brain','brainiac');
  if(as!=='none'){pill('asg','assigned: '+lab(ASG[as]));mt.lastChild.title=lab(ASG[as])}
  if(e.edited)pill('','edited');
  if(stopped(e.status)&&e.reason){var rs=document.createElement('div');rs.className='rs';rs.textContent='reason why '+e.status+': '+e.reason;m.appendChild(rs)}
  m.appendChild(mt);
  var x=document.createElement('button');x.type='button';x.className='arc';x.textContent='📔';x.title='archive';x.setAttribute('aria-label','archive: '+e.title);x.addEventListener('click',function(ev){ev.stopPropagation();archiveEntry(e)});m.appendChild(x);
  var pb=document.createElement('button');pb.type='button';pb.className='pin';pb.textContent=pin?'📍':'📌';pb.title=pin?'unpin':'pin to the top';pb.setAttribute('aria-pressed',pin?'true':'false');pb.setAttribute('aria-label',(pin?'unpin: ':'pin: ')+e.title);pb.addEventListener('click',function(ev){ev.stopPropagation();togglePin(e)});m.appendChild(pb);
  addGrip(m,row,e);row.appendChild(m);
  PEOPLE.forEach(function(p){var c=checkCell(e,p,as);if(!c.querySelector('input').checked)cnt[p]++;row.appendChild(c)});
  var on=function(){if(!drag)openTip(m,e)};
  m.addEventListener('mouseenter',function(){if(!quiet)on()});m.addEventListener('focus',on);m.addEventListener('click',function(ev){if(ev.target.closest('a,button,input'))return;openEdit(e)});
  m.addEventListener('mouseleave',function(){if(!pinned)hide()});m.addEventListener('blur',function(){hide()});
  m.addEventListener('keydown',function(ev){if((ev.key==='Enter'||ev.key===' ')&&ev.target===m){ev.preventDefault();openEdit(e)}});
  if(fv!=='all'&&fv!==as)row.style.display='none';
  list.appendChild(row)});
 if(!cur.length){var d=document.createElement('div');d.className='empty';d.textContent='No entries.';list.appendChild(d)}
 badges();
}
// reordering: pointer events on the grip (mouse, touch, pen), arrow keys on the focused grip
var dropEl=document.getElementById('drop');
function visRows(){return Array.prototype.filter.call(document.querySelectorAll('#list .row'),function(r){return r.style.display!=='none'})}
function gripOf(id){return document.querySelector('#list .row[data-id="'+id+'"] .grip')}
// k = insertion slot among the visible rows (0..n); after = place right after the row above the slot, not before the row below it
function moveTo(id,k,after){
 var v=visRows().map(function(r){return r.getAttribute('data-id')}),i=v.indexOf(id);
 if(i<0||k<0||k>v.length||k===i||k===i+1)return false;
 // pinned rows move only among pinned rows, the others only below them
 var pv=pinnedVis(v);if(isPin(id)?k>pv:k<pv)return false;
 var list=shown(),ids=list.map(function(x){return x.id});if(ids.indexOf(id)<0)return false;var title=list[ids.indexOf(id)].title;
 ids.splice(ids.indexOf(id),1);
 var from=positions().indexOf(id)+1;
 var at=k<v.length&&!after?ids.indexOf(v[k]):ids.indexOf(v[k-1])+1;
 ids.splice(at,0,id);ids=group(ids);quiet={x:ptr.x,y:ptr.y};store.set(OD,JSON.stringify(ids));stamp('ord');logIt('move',title,'position: '+from+' -> '+(positions().indexOf(id)+1));render();return true}
function slotAt(y){var r=visRows(),i=0;for(;i<r.length;i++){var b=r[i].getBoundingClientRect();if(y<b.top+b.height/2)break}return i}
function pinnedVis(v){var m=pins();return v.filter(function(id){return isPin(id,m)}).length}
// a drag never leaves its group: the slot is held at the group's edge
function slotFor(id,y){var k=slotAt(y),pv=pinnedVis(visRows().map(function(r){return r.getAttribute('data-id')}));return isPin(id)?Math.min(k,pv):Math.max(k,pv)}
function mark(){
 var r=visRows(),k=slotFor(drag.id,drag.y);if(!r.length)return;
 var b=(k<r.length?r[k]:r[r.length-1]).getBoundingClientRect();
 dropEl.style.left=b.left+'px';dropEl.style.width=b.width+'px';dropEl.style.top=(k<r.length?b.top-6:b.bottom+2)+'px';dropEl.hidden=false}
function tick(){
 if(!drag||!drag.on)return;
 var H=document.documentElement.clientHeight,top=Math.max(0,document.getElementById('bar').getBoundingClientRect().bottom),z=48,d=0;
 if(drag.y<top+z)d=-Math.min(18,Math.ceil((top+z-drag.y)/3));else if(drag.y>H-z)d=Math.min(18,Math.ceil((drag.y-(H-z))/3));
 if(d)window.scrollBy(0,d);
 mark();drag.raf=requestAnimationFrame(tick)}
function endDrag(commit){
 var d=drag;if(!d)return;drag=null;
 cancelAnimationFrame(d.raf);dropEl.hidden=true;d.row.classList.remove('dragging');document.body.classList.remove('drag');
 try{d.grip.releasePointerCapture(d.pid)}catch(e){}
 hide();if(commit&&d.on)moveTo(d.id,slotFor(d.id,d.y))}
function addGrip(m,row,e){
 var g=document.createElement('button');g.type='button';g.className='grip';g.textContent='⠿';g.title='drag to reorder, or use the Up and Down arrow keys';g.setAttribute('aria-label','move: '+e.title);
 g.addEventListener('mouseenter',hide);
 g.addEventListener('click',function(ev){ev.stopPropagation();hide()});
 g.addEventListener('pointerdown',function(ev){if(ev.button!==0||drag)return;hide();drag={id:e.id,row:row,grip:g,pid:ev.pointerId,x0:ev.clientX,y0:ev.clientY,y:ev.clientY,on:false,raf:0};try{g.setPointerCapture(ev.pointerId)}catch(x){}});
 g.addEventListener('pointermove',function(ev){if(!drag||ev.pointerId!==drag.pid)return;drag.y=ev.clientY;
  if(!drag.on){if(Math.abs(ev.clientX-drag.x0)+Math.abs(ev.clientY-drag.y0)<5)return;drag.on=true;hide();row.classList.add('dragging');document.body.classList.add('drag');drag.raf=requestAnimationFrame(tick)}
  ev.preventDefault();mark()});
 g.addEventListener('pointerup',function(ev){if(drag&&ev.pointerId===drag.pid){drag.y=ev.clientY;endDrag(true)}});
 g.addEventListener('pointercancel',function(ev){if(drag&&ev.pointerId===drag.pid)endDrag(false)});
 g.addEventListener('lostpointercapture',function(ev){if(drag&&ev.pointerId===drag.pid)endDrag(false)});
 g.addEventListener('keydown',function(ev){if(ev.key!=='ArrowUp'&&ev.key!=='ArrowDown')return;ev.preventDefault();hide();
  var i=visRows().indexOf(row);var up=ev.key==='ArrowUp';if(!moveTo(e.id,up?i-1:i+2,!up))return;
  var n=gripOf(e.id);n.focus({preventScroll:true});var b=n.closest('.row').getBoundingClientRect(),top=document.getElementById('bar').getBoundingClientRect().bottom,H=document.documentElement.clientHeight;
  if(b.top<top+8)window.scrollBy(0,b.top-top-8);else if(b.bottom>H-8)window.scrollBy(0,b.bottom-H+8)});
 m.appendChild(g)}
document.getElementById('ordr').addEventListener('click',function(){var was=positions();store.del(OD);stamp('ord');var now=positions(),n=now.filter(function(id,i){return was[i]!==id}).length;logIt('reset order','','manual order -> date order; positions changed: '+n+' of '+now.length);render()});
function checkCell(e,p,as){
 var c=document.createElement('div');c.className='ck'+(as!=='none'&&ASG[as]===p?' asg':'');var lb=document.createElement('label');
 var i=document.createElement('input');i.type='checkbox';i.checked=ck(e.id,p);i.setAttribute('data-p',p);i.setAttribute('aria-label',lab(p)+' has read: '+e.title);
 i.addEventListener('change',function(){if(i.checked)store.set(CK+e.id+'.'+p,'1');else store.del(CK+e.id+'.'+p);stamp('c',e.id+'.'+p);logIt((i.checked?'check ':'uncheck ')+p,e.title,p+' box: '+(i.checked?'unchecked -> checked':'checked -> unchecked'));badges()});
 var n=named('span','nm',p);lb.appendChild(i);lb.appendChild(n);c.appendChild(lb);return c}
function badges(){
 var h=document.getElementById('heads');var keep=h.firstChild;h.textContent='';h.appendChild(keep);
 PEOPLE.forEach(function(p){var n=0;cur.forEach(function(e){if(!ck(e.id,p))n++});
  var d=document.createElement('div');d.className='ph';d.setAttribute('data-p',p);d.appendChild(named('span','pn',p));var b=document.createElement('span');b.className='badge'+(n?'':' zero');b.textContent=n;b.title=n+' unread for '+lab(p);d.appendChild(b);h.appendChild(d)});
}
var tipEl=document.getElementById('tip'),tipFor=null,pinned=false,timer=0;
function addRow(lbl,txt){if(!txt)return;var a=document.createElement('div');a.className='th';a.textContent=lbl;var p=document.createElement('p');p.textContent=txt;tipEl.appendChild(a);tipEl.appendChild(p)}
function openTip(anchor,e){
 tipFor=anchor;tipEl.textContent='';
 var t=document.createElement('div');t.className='tt';t.textContent=e.title;tipEl.appendChild(t);
 if(stopped(e.status)){addRow('Listed on',show(e));addRow('Reason why '+e.status,e.reason||'not given')}
 else if(e.status==='done'){addRow(e.brain&&/^b-cap/.test(e.id)?'First achieved':'Completed',show(e));addRow('How long it took',e.took||'not given')}
 else{addRow(e.status==='planned'?'Listed on':'Started',e.start===''?'start not recorded in the source':show(e));
  if(e.status==='working'&&e.start!==''){var s=e.dateOnly?Date.parse(e.date+'T00:00:00Z'):Date.parse(e.date);var r=document.createElement('div');r.className='th';r.textContent='Running for';var p=document.createElement('p');p.setAttribute('data-live','1');p.textContent=dur(s,Date.now());tipEl.appendChild(r);tipEl.appendChild(p);clearInterval(timer);timer=setInterval(function(){p.textContent=dur(s,Date.now())},30000)}
  if(e.status==='planned')addRow('Running for','not started');
  addRow('ETA',e.eta?(isNaN(Date.parse(e.eta))?e.eta:local(e.eta)):'no ETA yet')}
 addRow('Assigned to',ASG[e.assignee]?lab(ASG[e.assignee]):'none');addRow('Details',e.tech||e.detail);addRow('Source',e.src);
 tipEl.classList.add('show');place(anchor);
}
function place(a){
 var r=a.getBoundingClientRect(),W=document.documentElement.clientWidth,H=document.documentElement.clientHeight,pw=tipEl.offsetWidth,ph=tipEl.offsetHeight;
 var left=Math.min(Math.max(8,r.left),Math.max(8,W-pw-8));
 var below=H-r.bottom-8,above=r.top-8;var top;
 if(ph<=below)top=r.bottom+4;else if(ph<=above)top=r.top-ph-4;else top=Math.max(8,Math.min(H-ph-8,below>=above?r.bottom+4:r.top-ph-4));
 top=Math.max(8,Math.min(top,H-ph-8));
 tipEl.style.left=left+'px';tipEl.style.top=top+'px';
}
function hide(){tipEl.classList.remove('show');tipFor=null;pinned=false;clearInterval(timer)}
document.addEventListener('keydown',function(e){if(e.key==='Escape'){if(drag){e.preventDefault();endDrag(false);return}if(!ov.hidden){closeOv();return}hide();closeF()}});
document.addEventListener('click',function(e){if(!e.target.closest('.main,.tip'))hide()});
window.addEventListener('scroll',function(){if(tipFor&&tipEl.classList.contains('show'))place(tipFor)},{passive:true});
window.addEventListener('resize',function(){if(tipFor&&tipEl.classList.contains('show'))place(tipFor)});
// form
var f=document.getElementById('f'),addB=document.getElementById('add'),msg=document.getElementById('msg');
function nowLocal(){var d=new Date();return d.getFullYear()+'-'+pad(d.getMonth()+1)+'-'+pad(d.getDate())+'T'+pad(d.getHours())+':'+pad(d.getMinutes())}
function syncReason(){var st=f.elements.status.value,on=stopped(st);document.getElementById('rsn').hidden=!on;document.getElementById('rsnl').textContent=on?'reason why '+st:''}
f.elements.status.addEventListener('change',syncReason);
function closeF(){f.classList.remove('open');addB.setAttribute('aria-expanded','false');editId=null;msg.textContent=''}
function setMode(ed,seedEdited){syncReason();document.getElementById('fh').textContent=ed?'Edit entry':'Add entry';document.getElementById('sub').textContent=ed?'Save':'Add entry';document.getElementById('rst').classList.toggle('on',!!seedEdited)}
addB.addEventListener('click',function(){if(editId){closeF();f.reset();setMode(false);return}var o=f.classList.toggle('open');addB.setAttribute('aria-expanded',o);setMode(false);if(o){f.reset();syncReason();f.elements.date.value=nowLocal();f.elements.title.focus()}});
document.getElementById('cancel').addEventListener('click',function(){closeF();f.reset();setMode(false)});
var origDate='';
function openEdit(e){hide();editId=e.id;f.reset();var q=f.elements;q.title.value=e.title;q.status.value=e.status;q.reason.value=e.reason||'';origDate=e.dateOnly?e.date+'T00:00':local(e.date).replace(' ','T');q.date.value=origDate;q.assignee.value=ASG[e.assignee]?e.assignee:'none';q.line.value=e.line;q.detail.value=(e.mine?e.detail:(e.tech||e.detail))||'';
 setMode(true,!e.mine&&e.edited);f.classList.add('open');addB.setAttribute('aria-expanded','true');msg.textContent='';window.scrollTo(0,Math.max(0,f.getBoundingClientRect().top+window.scrollY-document.getElementById('bar').offsetHeight-8));q.title.focus()}
document.getElementById('flt').addEventListener('change',render);
document.getElementById('rst').addEventListener('click',function(){if(!editId)return;var o=ovr(),t=(o[editId]&&o[editId].title)||(SEED.filter(function(e){return e.id===editId})[0]||{}).title||'';var was=byId(editId);delete o[editId];saveOvr(o);stamp('o',editId);var now=byId(editId);logIt('reset to original',t,was&&now?diff(view(was),view(now)):'');closeF();f.reset();setMode(false);render()});
f.addEventListener('submit',function(ev){ev.preventDefault();
 var q=f.elements,d=new Date(q.date.value);if(isNaN(d)){msg.textContent='Pick a valid date.';return}
 var title=q.title.value.trim().slice(0,120),line=q.line.value.trim().slice(0,240),detail=q.detail.value.trim().slice(0,1500),st=q.status.value,as=q.assignee.value,why=stopped(st)?q.reason.value.trim().slice(0,240):'';
 if(!ASG[as])as='none';
 if(editId){var id=editId,dateChanged=q.date.value!==origDate;
  var was=byId(id),before=was&&view(was);
  var changed=function(){return before?diff(before,{title:title,assignee:as,status:st,reason:why,line:line,detail:detail,date:dateChanged?local(d):before.date}):''};
  var us=userList(),i=us.findIndex(function(e){return e.id===id});
  if(i>=0){var e=us[i];e.title=title;e.line=line;e.detail=detail;e.status=st;e.reason=why;e.assignee=as;if(dateChanged){e.date=d.toISOString();e.dateOnly=false}if(st==='working'&&!e.start)e.start=e.date;saveUser(us);stamp('e',id);logIt('edit',title,changed())}
  else if(SEED.some(function(e){return e.id===id})){var o=ovr(),v={title:title,line:line,detail:detail,status:st,reason:why,assignee:as};if(dateChanged){v.date=d.toISOString();v.dateOnly=false}if(o[id]&&o[id].date&&!dateChanged){v.date=o[id].date;v.dateOnly=o[id].dateOnly}o[id]=v;saveOvr(o);stamp('o',id);logIt('edit',title,changed())}
  closeF();f.reset();setMode(false);render();return}
 var u=userList(),nid='u-'+Date.now().toString(36)+Math.random().toString(36).slice(2,6);u.push({id:nid,title:title,status:st,reason:why,date:d.toISOString(),dateOnly:false,line:line,detail:detail,assignee:as,start:st==='working'?d.toISOString():undefined});
 saveUser(u);stamp('e',nid);var first={title:title,assignee:as,status:st,reason:why,line:line,detail:detail,date:local(d)};logIt('add',title,FIELDS.map(function(k){return txt(first[k])?k+': '+clip(txt(first[k]),0):''}).filter(Boolean).join('; '));f.reset();closeF();render()});
function dropForm(id){if(editId===id){closeF();f.reset();setMode(false)}hide()}
// pin: bottom of the pinned group; unpin: top of the unpinned group (right below the pins)
function togglePin(e){var m=pins(),on=!isPin(e.id,m),from=positions().indexOf(e.id)+1;
 var ids=shown().map(function(x){return x.id}).filter(function(id){return id!==e.id}),pv=ids.filter(function(id){return isPin(id,m)}).length;ids.splice(pv,0,e.id);
 m[e.id]=[Math.max(Date.now(),(m[e.id]?m[e.id][0]:0)+1),on?1:0];saveMap(PN,m);store.set(OD,JSON.stringify(group(ids)));stamp('ord');
 logIt(on?'pin':'unpin',e.title,(on?'unpinned -> pinned':'pinned -> unpinned')+'; position: '+from+' -> '+(positions().indexOf(e.id)+1));render()}
function archiveEntry(e){var a=map(AK);a[e.id]=Date.now();saveMap(AK,a);logIt('archive',e.title,'list -> archive');dropForm(e.id);render()}
function isSeed(id){return SEED.some(function(e){return e.id===id})}
function delEntry(id){var hit=all().filter(function(e){return e.id===id})[0];if(!hit)return;
 saveUser(userList().filter(function(e){return e.id!==id}));
 var o=ovr();delete o[id];saveOvr(o);var a=map(AK);delete a[id];saveMap(AK,a);
 var g=map(DK);g[id]=Date.now();saveMap(DK,g);var pm=map(PN);delete pm[id];saveMap(PN,pm);
 PEOPLE.forEach(function(p){store.del(CK+id+'.'+p)});logIt('delete',hit.title,'archive -> deleted permanently; status: '+hit.status+'; assignee: '+(ASG[hit.assignee]?hit.assignee:'none'));dropForm(id);render()}
// overlays: archive list and log
var ov=document.getElementById('ov'),ovh=document.getElementById('ovh'),ovb=document.getElementById('ovb'),opener=null,armed={};
var BEHIND=['hd','bar','f','list'];
function openOv(title,from,fill,full){if(gated)return;hide();opener=from;ov.classList.toggle('full',!!full);ovh.textContent=title;ovb.textContent='';fill();ov.hidden=false;ovb.scrollTop=0;BEHIND.forEach(function(i){document.getElementById(i).inert=true});document.body.style.overflow='hidden';document.getElementById('ovx').focus({preventScroll:true})}
function closeOv(){ov.hidden=true;armed={};BEHIND.forEach(function(i){document.getElementById(i).inert=false});document.body.style.overflow='';if(opener)opener.focus({preventScroll:true})}
document.getElementById('ovx').addEventListener('click',closeOv);
ov.addEventListener('click',function(e){if(e.target===ov)closeOv()});
function note(txt){var d=document.createElement('div');d.className='muted';d.textContent=txt;ovb.appendChild(d)}
function el(tag,cls,txt){var d=document.createElement(tag);d.className=cls;if(txt!==undefined)d.textContent=txt;return d}
function fillArchive(){
 ovb.textContent='';var a=map(AK),items=all().filter(function(e){return a[e.id]});
 if(!items.length){note('Archive is empty.');return}
 var h=el('div','ar ah');h.appendChild(el('div','at muted','Item'));PEOPLE.forEach(function(p){h.appendChild(named('div','nh',p))});h.appendChild(el('div',''));ovb.appendChild(h);
 items.forEach(function(e){
  var r=el('div','ar item');r.setAttribute('data-id',e.id);var t=el('div','at');t.appendChild(el('div','t',e.title));
  var mt=el('div','meta');mt.appendChild(el('span','pill '+e.status,label(e.status)));mt.appendChild(el('span','',show(e)));t.appendChild(mt);
  if(stopped(e.status)&&e.reason)t.appendChild(el('div','rs','reason why '+e.status+': '+e.reason));r.appendChild(t);
  var as=ASG[e.assignee]?e.assignee:'none';PEOPLE.forEach(function(p){r.appendChild(checkCell(e,p,as))});
  var b=el('button','del'+(armed[e.id]?' armed':''),'␡');b.type='button';b.title='delete permanently (press twice)';b.setAttribute('aria-label','delete permanently (press twice): '+e.title);
  b.addEventListener('click',function(){var now=Date.now();
   if(armed[e.id]&&now-armed[e.id]<1000){delete armed[e.id];delEntry(e.id);fillArchive();document.getElementById('ovx').focus();return}
   armed[e.id]=now;b.classList.add('armed');setTimeout(function(){if(armed[e.id]===now){delete armed[e.id];b.classList.remove('armed')}},1000)});
  r.appendChild(b);ovb.appendChild(r)})}
function fillLog(){
 note('Newest first, local time; the team shares the newest '+KSCore.SHARED_LOG+' actions, this browser keeps '+LOGMAX+'.');
 var l=KSCore.mergeLog?KSCore.mergeLog(logList(),[]):logList();if(!l.length){note('No actions yet.');return}
 var tb=document.createElement('table');tb.className='lt';var hr=tb.createTHead().insertRow();['time','user','action','details','item'].forEach(function(x){var th=document.createElement('th');th.scope='col';th.textContent=x;hr.appendChild(th)});
 var bd=tb.createTBody();for(var i=l.length-1;i>=0;i--){var tr=bd.insertRow();[local(l[i].t),userNames.get(l[i].u)||l[i].un||l[i].u||'—',l[i].a,l[i].d||'—',l[i].title].forEach(function(x){tr.insertCell().textContent=x})}
 ovb.appendChild(tb)}
document.getElementById('arcb').addEventListener('click',function(){openOv('Archive',this,fillArchive)});
document.getElementById('logb').addEventListener('click',function(){openOv('log',this,fillLog,true)});
// export / import
document.getElementById('exp').addEventListener('click',function(){
 var chk={};all().forEach(function(e){PEOPLE.forEach(function(p){if(ck(e.id,p))chk[e.id+'.'+p]=1})});
 var b=new Blob([JSON.stringify({kind:'knowledge-sync',version:5,order:ordList(),entries:userList(),overrides:ovr(),checks:chk,pinned:pins(),archive:map(AK),deleted:map(DK),log:logList()},null,1)],{type:'application/json'});
 var a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='knowledge-sync-export.json';document.body.appendChild(a);a.click();a.remove();setTimeout(function(){URL.revokeObjectURL(a.href)},1000)});
var fi=document.getElementById('file');
document.getElementById('imp').addEventListener('click',function(){fi.click()});
fi.addEventListener('change',function(){var fl=fi.files[0];if(!fl||fl.size>5e6)return;var r=new FileReader();r.onload=function(){try{var o=JSON.parse(r.result);if(!o||o.kind!=='knowledge-sync')throw 0;
 var u=userList(),ids={};u.forEach(function(e){ids[e.id]=1});
 var got={entries:0,overrides:0,checks:0,archived:0,deleted:0};
 var gone=map(DK),goneWas=Object.keys(gone).length;Object.keys(o.deleted||{}).forEach(function(k){if(KSCore.safeId(k))gone[k]=Number(o.deleted[k])||Date.now()});saveMap(DK,gone);got.deleted=Object.keys(gone).length-goneWas;
 var at=fileTimes(o.log);
 (o.entries||[]).forEach(function(e){if(valid(e)&&/^u-[a-z0-9]+$/.test(e.id)&&newer('e',e.id,at('e|'+e.title))){if(ids[e.id])u=u.filter(function(x){return x.id!==e.id});u.push({id:e.id,title:String(e.title).slice(0,120),status:e.status,date:e.date,dateOnly:!!e.dateOnly,line:String(e.line).slice(0,240),detail:String(e.detail||'').slice(0,1500),start:e.start,reason:String(e.reason||'').slice(0,240),assignee:ASG[e.assignee]?e.assignee:'none'});ids[e.id]=1;got.entries++}});
 var ov=ovr();if(o.overrides&&typeof o.overrides==='object')Object.keys(o.overrides).forEach(function(k){if(SEED.some(function(s){return s.id===k})){var c=cleanOv(o.overrides[k]);if(c&&newer('o',k,at('e|'+c.title))){ov[k]=c;got.overrides++}}});saveOvr(ov);
 saveUser(u);Object.keys(o.checks||{}).forEach(function(k){var m=/^([A-Za-z0-9-]+)\.(Markus|Johnny|Hasib)$/.exec(k);if(!m)return;var e=all().filter(function(x){return x.id===m[1]})[0];if(newer('c',k,at('c|'+m[2]+'|'+(e?e.title:'')))){store.set(CK+k,'1');got.checks++}});
 var arc=map(AK),known={};all().forEach(function(e){known[e.id]=1});Object.keys(o.archive||{}).forEach(function(k){if(known[k]){if(!arc[k])got.archived++;arc[k]=Number(o.archive[k])||Date.now()}});Object.keys(gone).forEach(function(k){delete arc[k]});saveMap(AK,arc);
 // one merge for the file and what is here: a line in both keeps the user fields of either copy
 var mine=logList(),l=KSCore.mergeLog(mine,(Array.isArray(o.log)?o.log:[]).filter(validLog).map(function(x){return cleanLine(x)}));saveLog(l);
 var od=cleanOrd(o.order),order=od.length&&newer('ord','',at('ord'));if(order)store.set(OD,JSON.stringify(od));
 // pins carry their own time: the newer of file and here wins, per item
 var pm=pins(),pn=0,ok={};all().forEach(function(e){ok[e.id]=1});if(o.pinned&&typeof o.pinned==='object'&&!Array.isArray(o.pinned))Object.keys(o.pinned).forEach(function(k){var v=o.pinned[k];if(!ok[k]||!Array.isArray(v)||typeof v[0]!=='number'||!isFinite(v[0])||v[0]<=0)return;var t=Math.min(v[0],Date.now());if(pm[k]&&pm[k][0]>=t)return;pm[k]=[t,v[1]?1:0];pn++});saveMap(PN,pm);
 logIt('import',fl.name.slice(0,120),'entries: '+got.entries+'; overrides: '+got.overrides+'; checks: '+got.checks+'; archived: '+got.archived+'; deleted: '+got.deleted+'; pins: '+pn+'; log lines: '+(l.length-mine.length)+'; order: '+(order?'taken':'kept'));
 render();msg.textContent='Imported.'}catch(e){msg.textContent='Import failed: not a knowledge-sync export.'}fi.value=''};r.readAsText(fl)});
document.getElementById('upd').textContent=local(LAST_UPDATE_UTC);
// names: only the text of labels changes, never a value
function relabel(){[document.getElementById('flt'),f.elements.assignee].forEach(function(s){Array.prototype.forEach.call(s.options,function(o){var p=ASG[o.value];if(p){o.textContent=short(lab(p));o.title=lab(p)}})})}
function setLabels(m){if(KSCore.stable(m)===KSCore.stable(labels))return;labels=m;relabel();refresh()}
// the one-time "which column is yours?" choice; null hides it
function askColumn(free){
 var box=document.getElementById('claim'),sig=JSON.stringify(free);if(sig===asked)return;asked=sig;
 box.hidden=!free;box.textContent='';if(!free)return;
 box.appendChild(el('span','','Which column is yours?'));
 free.forEach(function(c){var b=el('button','',c);b.type='button';b.setAttribute('data-c',c);b.addEventListener('click',function(){if(claimFn)claimFn(c)});box.appendChild(b)})}
// text: why the list is hidden (shown as is); null: show the list
function gate(text){
 var g=document.getElementById('gate'),on=text!=null;
 if(on)g.textContent=text;g.hidden=!on;
 if(on===gated)return;gated=on;document.body.classList.toggle('gated',on);
 // nothing of the list stays in the hidden page: overlay content, form values, tooltip text
 if(on){if(!ov.hidden)closeOv();ovb.textContent='';closeF();f.reset();setMode(false);hide();tipEl.textContent=''}
 refresh()}
// bridge for ks-sync.js: the whole local state as one shared-state document, and back
function getDoc(){
 var t=times(),d=KSCore.empty(),o=ovr();
 userList().forEach(function(e){d.main.e[e.id]={u:t.e[e.id]||0,d:e}});
 Object.keys(o).forEach(function(id){d.main.o[id]={u:t.o[id]||0,d:o[id]}});
 Object.keys(t.o).forEach(function(id){if(!o[id])d.main.o[id]={u:t.o[id],d:null}});
 try{for(var i=0;i<localStorage.length;i++){var k=localStorage.key(i);if(k&&k.indexOf(CK)===0&&store.get(k)==='1')d.main.c[k.slice(CK.length)]=[t.c[k.slice(CK.length)]||0,1]}}catch(e){}
 Object.keys(t.c).forEach(function(c){if(!d.main.c[c])d.main.c[c]=[t.c[c],0]});
 d.main.ord={u:t.ord,v:ordList()};d.main.p=pins();
 d.archived={arc:map(AK),del:map(DK)};d.log={l:logList()};
 var r=KSCore.empty();KSCore.KINDS.forEach(function(k){r[k]=KSCore.clean(k,d[k])});r.log.l=logList();
 return KSCore.merge(r,KSCore.empty())}
var later=false;
function applyDoc(d){
 var t={e:{},o:{},c:{},ord:d.main.ord.u},u=[],o={};
 var have=userList().map(function(e){return e.id});
 Object.keys(d.main.e).sort(function(a,b){var i=have.indexOf(a),j=have.indexOf(b);return (i<0?1e9:i)-(j<0?1e9:j)||(a<b?-1:1)}).forEach(function(id){var x=d.main.e[id];u.push(x.d);if(x.u)t.e[id]=x.u});
 Object.keys(d.main.o).forEach(function(id){var x=d.main.o[id];if(x.d)o[id]=x.d;if(x.u)t.o[id]=x.u});
 Object.keys(times().c).forEach(function(c){if(!d.main.c[c])store.del(CK+c)});
 Object.keys(d.archived.del).forEach(function(id){PEOPLE.forEach(function(p){store.del(CK+id+'.'+p)})});
 Object.keys(d.main.c).forEach(function(c){var x=d.main.c[c];if(x[1])store.set(CK+c,'1');else store.del(CK+c);if(x[0])t.c[c]=x[0]});
 // never drop a local entry the shared shape cannot hold
 userList().forEach(function(e){if(!d.main.e[e.id]&&!d.archived.del[e.id])u.push(e)});
 saveUser(u);saveOvr(o);saveMap(TK,t);saveMap(PN,d.main.p||{});saveMap(AK,d.archived.arc);saveMap(DK,d.archived.del);
 if(d.main.ord.v.length)store.set(OD,JSON.stringify(d.main.ord.v));else store.del(OD);
 saveLog(d.log.l);
 refresh()}
// redraw after a remote change, without breaking a drag in progress
function refresh(){
 if(drag){if(!later){later=true;setTimeout(function(){later=false;refresh()},500)}return}
 if(editId&&map(DK)[editId]){closeF();f.reset();setMode(false)}
 var a=document.activeElement,row=a&&a.closest&&a.closest('#list .row'),id=row&&row.getAttribute('data-id'),cls=a&&(a.getAttribute('data-p')?'input[data-p="'+a.getAttribute('data-p')+'"]':a.className?'.'+a.className:''),y=window.scrollY;
 hide();render();
 if(id&&cls){var n=document.querySelector('#list .row[data-id="'+id+'"] '+cls);if(n){n.focus({preventScroll:true});hide()}}
 window.scrollTo(0,y);
 if(!ov.hidden){armed={};if(ovh.textContent==='Archive')fillArchive();else{ovb.textContent='';fillLog()}}}
function setUserNames(m){if(KSCore.stable(Array.from(m))===KSCore.stable(Array.from(userNames)))return;userNames=m;if(!ov.hidden&&ovh.textContent==='log'){var y=ovb.scrollTop;ovb.textContent='';fillLog();ovb.scrollTop=y}}
window.KSApp={setUserNames:setUserNames,logUsers:function(){return Array.from(new Set(logList().map(function(x){return x.u}).filter(Boolean)))},onActor:function(fn){actorFn=fn},setLabels:setLabels,askColumn:askColumn,gate:gate,onClaim:function(fn){claimFn=fn},touched:touched,getDoc:getDoc,applyDoc:applyDoc,onChange:function(fn){listener=fn},pending:function(){return store.get(PK)},clearPending:function(m){if(store.get(PK)===m)store.del(PK)}};
render();
})();
