'use strict';
// Android-only narrowing of the local viewer in public/index.html.
// No Android native bridge, account metadata, downloads or remote media rendering.
const $=id=>document.getElementById(id);
const node=(tag,cls,txt)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=String(txt);return n};
const textOf=t=>typeof t==='string'?t:Array.isArray(t)?t.map(x=>typeof x==='string'?x:typeof x?.text==='string'?x.text:'').join(''):'';
function empty(title,description){const n=node('div','empty');n.append(node('h2','',title),node('p','',description));$('content').append(n)}
function listButton(label,fn,active){const b=node('button',active?'active':'',label);b.onclick=fn;$('list').append(b)}
function messageMatches(m,q){return !q||[textOf(m.text),m.from,m.actor,m.date].some(v=>typeof v==='string'&&v.toLowerCase().includes(q))}
const LIMIT=16*1024*1024;
function readChats(raw) {
 const payload=JSON.parse(raw);
 const source=Array.isArray(payload?.chats?.list)?payload.chats.list:[payload];
 return source.slice(0,1000).filter(c=>c&&Array.isArray(c.messages)).map(c=>({
  name:typeof c.name==='string'?c.name.slice(0,300):typeof c.title==='string'?c.title.slice(0,300):'Telegram chat',
  messages:c.messages.slice(-20000).filter(m=>m&&typeof m==='object')
 })).sort((a,b)=>a.name.localeCompare(b.name));
}
const key='shellagram.android.explicit-local-json.v1';
let consent=null, chats=[], current=null, fileName='', count=100, generation=0, mode='chats';
try {const value=localStorage.getItem(key);if(value==='yes'||value==='no')consent=value==='yes';}catch{}
function storeConsent(v){consent=v;try{localStorage.setItem(key,v?'yes':'no')}catch{}}
function refreshConsent() {
 $('consent-enter').disabled=!$('backup-consent').checked;
 $('consent-revoke').hidden=consent!==true;
 $('consent-state').textContent=consent===true?'Local JSON access authorized · No account access':'No backup authorization';
}
function showConsent(first=false) {
 $('backup-consent').checked=consent===true;
 $('consent-close').hidden=first;
 $('consent-skip').hidden=!first;
 $('consent-enter').textContent=first?'Enter Shellagram':'Save backup preference';
 refreshConsent();if(!$('consent-dialog').open)$('consent-dialog').showModal();
}
function chooseMode(m) {
 mode=m;$('chats').classList.toggle('active',m==='chats');$('files').classList.toggle('active',m==='files');
 $('search').value='';$('message-search').value='';$('sideTitle').textContent=m==='chats'?'Conversations':'Selected file';
 render();
}
function clearBackup() {
 ++generation;chats=[];current=null;fileName='';count=100;$('clear').hidden=true;
 $('status').textContent='Local backup · No account connected';chooseMode('chats');
}
async function load(file) {
 if(consent!==true||!file){if(consent!==true)showConsent(false);return;}
 clearBackup();const epoch=generation;
 $('status').textContent='Reading selected local JSON…';
 try {
  if(!/\.json$/i.test(file.name)||file.size>LIMIT)throw Error('Choose a Telegram Desktop JSON export under 16 MiB.');
  const bounded=file.slice(0,LIMIT+1);
  const raw=await bounded.text();
  if(epoch!==generation||consent!==true)return;
  const parsed=readChats(raw);
  if(!parsed.length)throw Error('No Telegram export chats found in this JSON file.');
  chats=parsed;current=chats[0];fileName=file.name;$('clear').hidden=false;
  $('status').textContent=chats.length+' chats · Local only';chooseMode('chats');
 }catch(e){if(epoch===generation)$('status').textContent=e instanceof SyntaxError?'This JSON file is invalid.':String(e.message);}
}
function render() {
 const q=$('search').value.toLowerCase(),list=$('list'),body=$('content');
 list.replaceChildren();body.replaceChildren();$('more').hidden=true;
 $('message-search').hidden=mode!=='chats'||!current;
 if(mode==='files') {
  $('heading').textContent='Selected export';
  if(fileName&&fileName.toLowerCase().includes(q))body.append(node('p','',fileName));
  else empty('No JSON shown','Open a Telegram Desktop JSON export on your device.');
  return;
 }
 for(const c of chats)if(c.name.toLowerCase().includes(q))
  listButton(c.name,()=>{current=c;count=100;$('message-search').value='';render()},c===current);
 $('heading').textContent=current?.name||'Backup library';
 if(!current){empty('Your conversations, preserved.','Open a Telegram Desktop JSON export. Live login, attachments, and backup automation are not included.');return;}
 const query=$('message-search').value.trim().toLowerCase();
 const filtered=query?current.messages.filter(m=>messageMatches(m,query)):current.messages;
 $('more').hidden=filtered.length<=count;
 for(const m of filtered.slice(-count)) {
  const b=node('article','bubble');b.append(node('strong','',typeof m.from==='string'?m.from:'Telegram'));
  const t=textOf(m.text);if(t)b.append(node('p','',t));
  if(typeof m.photo==='string'||typeof m.file==='string'||typeof m.media_path==='string')
   b.append(node('p','attachment-note','Attachment not opened in this preview'));
  if(typeof m.date==='string')b.append(node('small','',m.date.replace('T',' ')));
  body.append(b);
 }
 if(!filtered.length)empty('No messages found','Try another search.');
}
$('open').onclick=()=>{if(consent!==true){showConsent(false);return;}$('picker').click()};
$('picker').onchange=e=>{void load(e.target.files[0]);e.target.value='';};
$('chats').onclick=()=>chooseMode('chats');$('files').onclick=()=>chooseMode('files');$('clear').onclick=clearBackup;
$('more').onclick=()=>{count=Math.min(20000,count+100);render();};
$('settings').onclick=()=>showConsent(false);
$('search').oninput=render;$('message-search').oninput=()=>{count=100;render();};
$('backup-consent').onchange=refreshConsent;
$('consent-enter').onclick=()=>{if($('backup-consent').checked){storeConsent(true);$('consent-dialog').close();}};
$('consent-skip').onclick=()=>{storeConsent(false);clearBackup();$('consent-dialog').close();};
$('consent-revoke').onclick=()=>{storeConsent(false);clearBackup();$('backup-consent').checked=false;refreshConsent()};
$('consent-close').onclick=()=>$('consent-dialog').close();
$('consent-dialog').addEventListener('cancel',e=>{if(consent===null)e.preventDefault()});
chooseMode('chats');if(consent===null)showConsent(true);
