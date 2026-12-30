import {createApi,query,encodePath,safeMediaUrl,safeQr,mediaAllowed,formatSize,transcriptStamp,transcriptSender} from './api.js';
const $=id=>document.getElementById(id);
const show=(id,on=true)=>{$(id).hidden=!on};
const text=(id,value)=>{$(id).textContent=String(value??'')};
const el=(tag,cls,value)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(value!==undefined)n.textContent=String(value);return n};
let me=null,csrf=null,flow=null,timer=null,polling=false,epoch=0,viewEpoch=0,dialogEpoch=0,dialogs=[],dialogCursor=null,resultCursor=null,activeDialog=null,mode='chats',activeQuery='',dialogBusy=false,resultBusy=false,historyDirection='latest',historyScrollAfter=0,historyRetry=false,historyThreshold=180,calendarDay='',calendarMonth=null,calendarView=false,calendarRange=null,calendarController=null,transcriptView=false,fileView=false,fileFolder='root';
const monthCache=new Map();
// Owner-only test workspace must never offer legacy sharing controls.
let ownerOnlyWorkspace=false;
const api=createApi({csrf:()=>csrf,onExpired:()=>resetSession('Session expired. Please sign in again.')});
const mutation=(path,method,body)=>api(path,{method,body});
// Fast picture loading: prefetch well ahead of the viewport, up to six
// previews in flight nearest-first, never abort a load just because it
// scrolled past (it lands in cache), and keep decoded blobs keyed by the
// stable media key so re-rendered history shows pictures instantly.
const imageItems=new Map(),imageBlobCache=new Map();let imageTimer=null,imageBytes=0,imageInFlight=0;
const maxImageBytes=12*1024*1024,maxCachedImageBytes=64*1024*1024,MAX_IMAGE_IN_FLIGHT=6;
const imageObserver=new IntersectionObserver(entries=>{for(const e of entries){const v=imageItems.get(e.target);if(!v)continue;v.near=e.isIntersecting;}scheduleImages()},{root:null,rootMargin:'1600px 0px',threshold:0});
function cacheBlob(key,blob){if(!key)return;const old=imageBlobCache.get(key);if(old){imageBytes-=old.size;URL.revokeObjectURL(old.url);imageBlobCache.delete(key)}
 const entry={url:URL.createObjectURL(blob),size:blob.size};imageBlobCache.set(key,entry);imageBytes+=blob.size;
 while(imageBytes>maxCachedImageBytes&&imageBlobCache.size>1){const k=imageBlobCache.keys().next().value;if(k===key)break;const e=imageBlobCache.get(k);imageBytes-=e.size;URL.revokeObjectURL(e.url);imageBlobCache.delete(k)}
 return entry.url}
function clearImagePreviews(){clearTimeout(imageTimer);imageTimer=null;for(const v of imageItems.values()){imageObserver.unobserve(v.img);v.controller?.abort()}imageItems.clear();}
function scheduleImages(delay=0){if(imageTimer!==null)return;imageTimer=setTimeout(()=>{imageTimer=null;loadVisibleImages()},delay)}
function loadVisibleImages(){
 if(document.hidden)return;
 const now=Date.now(),vh=innerHeight||800;
 const pending=[...imageItems.values()].filter(v=>v.near&&v.img.isConnected&&!v.done&&!v.loading&&!v.failed&&v.next<=now)
  .sort((a,b)=>Math.abs(a.img.getBoundingClientRect().top-vh/2)-Math.abs(b.img.getBoundingClientRect().top-vh/2));
 for(const v of pending){if(imageInFlight>=MAX_IMAGE_IN_FLIGHT)break;void loadImage(v)}
 const waiting=[...imageItems.values()].filter(v=>v.near&&!v.done&&!v.loading&&!v.failed&&v.next>now);
 if(waiting.length)scheduleImages(Math.max(100,Math.min(...waiting.map(x=>x.next-now))));
}
async function loadImage(v){
 v.loading=true;imageInFlight++;const controller=new AbortController();v.controller=controller;
 try{
  const response=await fetch(v.url,{credentials:'same-origin',redirect:'error',signal:controller.signal});
  if(response.status===429||response.status===503){if(++v.attempts<=6)v.next=Date.now()+Math.min(5000,500*2**v.attempts);else v.failed=true;return}
  if(!response.ok||!/^image\/(jpeg|png|webp|gif)(?:;|$)/i.test(response.headers.get('content-type')||'')){if(++v.attempts<=2)v.next=Date.now()+800*v.attempts;else v.failed=true;return}
  const blob=await response.blob();
  if(!blob.size||blob.size>maxImageBytes){v.failed=true;return}
  v.done=true;
  const objectUrl=cacheBlob(v.key,blob)||URL.createObjectURL(blob);
  if(v.img.isConnected){v.img.src=objectUrl;v.label.hidden=true}
 }catch(e){if(e.name!=='AbortError'){if(++v.attempts<=4)v.next=Date.now()+700*v.attempts;else v.failed=true}}
 finally{v.loading=false;v.controller=null;imageInFlight--;
  if(v.failed&&imageItems.has(v.img)){v.label.hidden=false;v.label.textContent=v.viewOnly?'Preview unavailable.':'Preview unavailable. Use Download to open the attachment.'}
  scheduleImages(30)}
}

// Full-size lightbox: click a picture to view it large, click anywhere
// (or Esc / Back) to close. Shows the already-loaded preview instantly,
// then swaps in the full-resolution original when it arrives.
let lightbox=null,lightboxUrl=null,lightboxPushed=false;
function closeLightbox(fromPop=false){if(!lightbox)return;lightbox.remove();lightbox=null;
 if(lightboxUrl){URL.revokeObjectURL(lightboxUrl);lightboxUrl=null}
 document.documentElement.style.overflow='';
 if(lightboxPushed&&!fromPop){lightboxPushed=false;history.back()}else lightboxPushed=false}
addEventListener('popstate',()=>closeLightbox(true));
addEventListener('keydown',e=>{if(e.key==='Escape')closeLightbox()});
async function openLightbox(img,fullUrl){
 closeLightbox();
 const overlay=el('div','lightbox');overlay.setAttribute('role','dialog');overlay.setAttribute('aria-label','Full size picture. Click to close.');
 const big=el('img','lightbox-image');big.alt=img.alt||'Photo';big.src=img.currentSrc||img.src;
 const hint=el('small','lightbox-hint','Loading full size… click anywhere to close');
 overlay.append(big,hint);document.body.append(overlay);lightbox=overlay;
 document.documentElement.style.overflow='hidden';
 try{history.pushState({lightbox:true},'');lightboxPushed=true}catch{}
 overlay.addEventListener('click',()=>closeLightbox());
 if(!fullUrl||fullUrl===img.dataset.previewUrl){hint.textContent='Click anywhere to close';return}
 try{
  const response=await fetch(fullUrl,{credentials:'same-origin',redirect:'error'});
  if(!response.ok||!/^image\/(jpeg|png|webp|gif)(?:;|$)/i.test(response.headers.get('content-type')||''))throw Error('full');
  const blob=await response.blob();if(!blob.size)throw Error('full');
  if(lightbox!==overlay)return;
  lightboxUrl=URL.createObjectURL(blob);big.src=lightboxUrl;hint.textContent='Click anywhere to close';
 }catch{if(lightbox===overlay)hint.textContent='Full size unavailable — showing preview. Click anywhere to close'}
}

function inlineImage(section,media,preview,viewOnly=false,fullUrl=null){const img=el('img','inline-image');img.alt=media.name||'Photo';img.decoding='async';img.loading='eager';
 if(media.width&&media.height)img.style.aspectRatio=media.width+'/'+media.height;
 const label=el('small','preview-label','Loading picture…');section.append(img,label);
 img.dataset.previewUrl=preview;img.title='Click to view full size';img.tabIndex=0;img.setAttribute('role','button');
 const open=()=>{if(img.src)void openLightbox(img,fullUrl||preview)};
 img.addEventListener('click',open);img.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();open()}});
 const hit=media.key&&imageBlobCache.get(media.key);
 if(hit){img.src=hit.url;label.hidden=true;imageBlobCache.delete(media.key);imageBlobCache.set(media.key,hit);return}
 const v={img,label,url:preview,key:media.key||null,viewOnly,near:false,attempts:0,next:0,failed:false,done:false,loading:false,controller:null};
 imageItems.set(img,v);imageObserver.observe(img);
 img.addEventListener('error',()=>{if(v.done){v.done=false;v.failed=true;label.hidden=false;label.textContent=viewOnly?'Image format unavailable.':'Image format unavailable. Use Download.'}})}
document.addEventListener('visibilitychange',()=>{if(!document.hidden)scheduleImages()});
async function fetchHistory(path,generation){for(let attempt=0;;attempt++){try{return await api(path)}catch(e){if(generation!==viewEpoch||!isHistory()||e.status!==429||attempt>=3)throw e;await new Promise(r=>setTimeout(r,300*2**attempt));if(generation!==viewEpoch)throw Error('Navigation changed');}}}
function resetSession(message=''){
 clearImagePreviews();resetCalendar();epoch++;viewEpoch++;dialogEpoch++;clearTimeout(timer);flow=null;csrf=null;me=null;polling=false;dialogs=[];dialogCursor=null;resultCursor=null;activeDialog=null;dialogBusy=false;resultBusy=false;
 $('dialogs').replaceChildren();$('results').replaceChildren();$('qr').removeAttribute('src');$('password').value='';
 $('workspace').classList.remove('history-view');show('history-jump',false);show('calendar-toggle',false);show('calendar-day-bar',false);show('calendar-panel',false);show('virtual-files',false);show('virtual-file-bar',false);show('virtual-file-more',false);show('results');show('history-retry',false);show('workspace',false);show('settings',false);show('welcome');show('flow',false);show('connect',false);show('sign-in');show('tablet-unlock',!ownerOnlyWorkspace);$('tablet-code').value='';$('tablet-generated').textContent='';text('welcome-error',message);text('connection','Not signed in');if($('account-dialog').open)$('account-dialog').close();text('device-passphrase','');
}
function dateLabel(value){if(value==null)return'';const n=typeof value==='number'&&value<1e12?value*1000:value;const d=new Date(n);return Number.isNaN(d.getTime())?'':d.toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'})}
function notice(value,isError=false){text('notice',value);$('notice').classList.toggle('error',isError)}
async function status(){
 const generation=++epoch;clearTimeout(timer);
 try{
  const state=await api('/api/me');if(generation!==epoch)return;
  ownerOnlyWorkspace=state.ownerOnly===true;
  if(!state.user){resetSession();return;}
  me=state;csrf=state.csrf||null;text('welcome-error','');text('connection',state.telegram?.connected?'Telegram connected':'Somniel signed in');show('sign-in',false);show('tablet-unlock',false);show('device-passphrase-section',state.devicePassphrase===true&&!state.tabletAccess);show('tablet-management',!ownerOnlyWorkspace&&!state.tabletAccess&&!state.phoneAdmin&&!state.phoneMasterEnabled);show('phone-passphrase-section',!ownerOnlyWorkspace&&!state.tabletAccess&&state.phoneMasterEnabled===true&&!!state.telegram?.connected);show('phone-master',!ownerOnlyWorkspace&&state.phoneMasterEnabled!==true);show('phone-master-revoke',!ownerOnlyWorkspace&&state.phoneMasterEnabled===true);show('phone-management',!ownerOnlyWorkspace&&!state.tabletAccess&&state.phoneAdmin===true);text('phone-status',state.phoneAdmin?(state.phoneMasterEnabled?'Private key configured and locked.':'Set the private key once.'):'');text('telegram-consent-text',state.phoneMasterEnabled?'I authorize Shellagram to access my Telegram cloud account. I also authorize read-only access to my messages by anyone who enters my verified phone number as the passphrase.':'I authorize Shellagram to access my Telegram cloud account.');show('disconnect',!state.tabletAccess);show('tablet-logout');show('settings');show('tablet-generate',!ownerOnlyWorkspace&&!!state.telegram?.connected&&state.vault?.role!=='member');show('tablet-revoke',!ownerOnlyWorkspace&&(!!state.vault||!!state.telegram?.connected));show('vault-invite',!ownerOnlyWorkspace&&state.vault?.role==='owner');show('vault-join',!ownerOnlyWorkspace&&!state.vault);text('vault-status',state.vault?'Vault: '+state.vault.members+' linked account(s)':'No private vault linked');text('account-name',state.user.name||'Somniel account');
  show('workspace',!!state.telegram?.connected);show('welcome',!state.telegram?.connected);show('flow',false);
  if(state.telegram?.connected){$('qr').removeAttribute('src');$('password').value='';flow=null;polling=false;show('connect',false);text('account-name',`${state.user.name||'Somniel account'} · ${state.telegram.account?.name||'Telegram account'}`);mode='chats';activeDialog=null;$('dialog-filter').value='';dialogs=[];dialogCursor=null;resultCursor=null;setMode('chats');await loadDialogs(true);}
  else {show('connect',!!state.configured);if(!state.configured)text('welcome-error',ownerOnlyWorkspace?'No active owner-authorized connection. Connect through Somniel Login.':'Telegram connection is not configured on this server.');$('consent').checked=false;$('start-connect').disabled=true;}
 }catch(e){if(generation===epoch){text('welcome-error',e.message);text('connection','Service unavailable');show('sign-in');}}
}
$('sign-in').onclick=()=>{location.assign('/api/login')};
$('tablet-unlock').onsubmit=async e=>{e.preventDefault();const code=$('tablet-code').value.trim();$('tablet-code').value='';try{const r=await fetch('/api/access/unlock',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({code})});if(!r.ok)throw Error(r.status===429?'Too many attempts. Wait a minute.':'Passphrase was not accepted.');await status()}catch(e){text('welcome-error',e.message)}};
$('tablet-generate').onclick=async()=>{if(!confirm('Create or rotate the vault passphrase? Anyone who holds it can read the currently selected, explicitly enrolled Telegram account. Keep it secure.'))return;try{const r=await mutation('/api/access/create','POST',{consent:true});text('tablet-generated',r.code);show('vault-invite');show('vault-join',false);text('vault-status','Private vault ready')}catch(e){text('disconnect-error',e.message)}};
$('vault-invite').onclick=async()=>{try{const r=await mutation('/api/access/invite','POST',{});text('vault-invitation',r.code+' (one-time enrollment code, valid 10 minutes)')}catch(e){text('disconnect-error',e.message)}};
$('vault-join').onsubmit=async e=>{e.preventDefault();const code=$('vault-invite-code').value.trim();$('vault-invite-code').value='';if(!confirm('Link this authenticated account to the private vault? Its passphrase can read this account after you explicitly authorize Telegram.'))return;try{await mutation('/api/access/join','POST',{code,consent:true});show('vault-join',false);show('tablet-generate',false);text('vault-status','Joined private vault');show('tablet-revoke')}catch(e){text('disconnect-error',e.message)}};
$('tablet-revoke').onclick=async()=>{try{await mutation('/api/access/revoke','POST',{});text('tablet-generated','Tablet access revoked.');show('vault-invite',false);show('vault-join');text('vault-status','No private vault linked')}catch(e){text('disconnect-error',e.message)}};
$('phone-master').onsubmit=async e=>{e.preventDefault();const key=$('master-key').value.trim();$('master-key').value='';try{await mutation('/api/access/phone/master','POST',{key,consent:true});me.phoneMasterEnabled=true;show('phone-master',false);show('phone-master-revoke');show('phone-passphrase-section');text('phone-status','Private key saved and locked.');void loadAccountPassphrase()}catch(e){text('phone-status',e.message)}};
$('phone-master-revoke').onclick=async()=>{try{await mutation('/api/access/phone/master/revoke','POST',{});me.phoneMasterEnabled=false;show('phone-master');show('phone-master-revoke',false);show('phone-passphrase-section',false);text('device-passphrase','');text('account-phone','');text('account-passphrase','');text('phone-status','Private code access disabled.')}catch(e){text('phone-status',e.message)}};
$('tablet-logout').onclick=async()=>{try{await mutation('/api/logout','POST',{});resetSession()}catch(e){text('disconnect-error',e.message)}};
$('account-dialog').addEventListener('close',()=>{text('account-phone','');text('account-device-phone','');text('device-passphrase','');text('account-passphrase','');text('tablet-generated','');text('vault-invitation','');$('vault-invite-code').value='';$('master-key').value=''});
$('consent').onchange=()=>{$('start-connect').disabled=!$('consent').checked};
function eraseQr(){$('qr').removeAttribute('src');show('qr',false)}
function applyFlow(state){
 if(!flow||!state||state.flowId&&state.flowId!==flow)return;
 show('connect',false);show('flow');text('welcome-error','');eraseQr();show('password-form',false);
 if(state.state==='connected'){clearTimeout(timer);flow=null;$('password').value='';void status();return;}
 if(state.state==='password'){text('flow-state','Telegram requires your two-step verification password. It is sent through the secure Shellagram connection only for this authorization.');show('password-form');return;}
 if(state.state==='qr'){
  text('flow-state','In the official Telegram app on your trusted device, open Settings → Devices → Link Desktop Device. Scan this QR code and approve the connection.');
  const qr=safeQr(state.qrDataUrl);
  if(qr){$('qr').src=qr;show('qr');}else{text('flow-state','Waiting for a secure Telegram authorization code…');}
 }else if(state.state==='pending')text('flow-state','Waiting for Telegram to confirm authorization…');
 else{ text('flow-state','Authorization expired or unavailable. Cancel and retry.');return;}
 schedulePoll();
}
function schedulePoll(){clearTimeout(timer);timer=setTimeout(poll,2200)}
async function poll(){if(!flow||polling)return;const id=flow;polling=true;try{const state=await api('/api/telegram/connect/'+encodePath(id));if(flow===id)applyFlow(state);}catch(e){if(flow===id){eraseQr();text('flow-state',e.message+' Retrying shortly…');clearTimeout(timer);timer=setTimeout(poll,5000);}} finally{polling=false;}}
$('start-connect').onclick=async()=>{if(!$('consent').checked||!csrf)return;$('start-connect').disabled=true;try{const state=await mutation('/api/telegram/connect','POST',{consent:true,phoneDerivedConsent:me?.phoneMasterEnabled===true});if(!state.flowId)throw new Error('Authorization could not start.');flow=String(state.flowId);applyFlow(state);}catch(e){text('welcome-error',e.message);$('start-connect').disabled=!$('consent').checked;}};
$('password-form').onsubmit=async e=>{e.preventDefault();if(!flow)return;const id=flow,form=e.currentTarget,pass=$('password').value;$('password').value='';form.querySelector('button').disabled=true;try{const state=await mutation('/api/telegram/connect/'+encodePath(id)+'/password','POST',{password:pass});if(flow===id)applyFlow(state);}catch(e){if(flow===id)text('flow-state',e.message);}finally{form.querySelector('button').disabled=false;}};
$('cancel').onclick=async()=>{clearTimeout(timer);const id=flow;flow=null;eraseQr();$('password').value='';try{if(id)await mutation('/api/telegram/connect/'+encodePath(id),'DELETE');}catch(e){text('welcome-error',e.message);}await status()};
async function loadAccountPassphrase(){const owner=me?.user?.id;if(me?.devicePassphrase===true&&!me.tabletAccess&&owner){text('account-device-phone','Loading…');text('device-passphrase','Loading…');try{const result=await api('/api/device/passphrase');if(me?.user?.id===owner&&$('account-dialog').open){const digits=typeof result.phone==='string'?result.phone:result.passphrase;const ok=typeof digits==='string'&&/^[1-9][0-9]{6,14}$/.test(digits);text('account-device-phone',ok?'+'+digits:'Unavailable');text('device-passphrase',ok?digits:'Unavailable')}}catch{if(me?.user?.id===owner&&$('account-dialog').open){text('account-device-phone','Unavailable');text('device-passphrase','Unavailable')}}return;}if(ownerOnlyWorkspace||!owner||!me.phoneMasterEnabled||me.tabletAccess)return;text('account-phone','Loading…');text('account-passphrase','Loading…');try{const result=await api('/api/access/phone/passphrase');if(me?.user?.id===owner&&$('account-dialog').open){text('account-phone',typeof result.phone==='string'&&/^[1-9][0-9]{6,14}$/.test(result.phone)?'+'+result.phone:'Unavailable');text('account-passphrase',result.passphrase)}}catch(e){if(me?.user?.id===owner&&$('account-dialog').open){text('account-phone','Unavailable');text('account-passphrase',e.message)}}}
$('settings').onclick=()=>{$('account-dialog').showModal();void loadAccountPassphrase()};
$('disconnect').onclick=async()=>{if(!confirm('Disconnect Telegram from this Somniel account on all devices?'))return;$('disconnect').disabled=true;try{await mutation('/api/telegram/disconnect','POST',{});$('account-dialog').close();resetSession();await status()}catch(e){text('disconnect-error',e.message)}finally{$('disconnect').disabled=false}};
function isHistory(){return mode==='chats'&&!!activeDialog&&!activeQuery}
function updateViewPills(){const selected=calendarView?'calendar':fileView?'files':'chat';for(const [name,id] of [['chat','chat-view-toggle'],['calendar','calendar-toggle'],['files','file-view-toggle']])$(id).setAttribute('aria-pressed',String(name===selected));$('file-view-toggle').disabled=!calendarRange?.first}
function setHistoryLayout(){const on=isHistory(),folderRoot=fileView&&fileFolder==='root';$('workspace').classList.toggle('history-view',on);show('history-jump',on);show('jump-oldest',on&&!calendarDay&&!calendarView&&!fileView);show('jump-latest',on&&!calendarDay&&!calendarView&&!fileView);updateViewPills();show('calendar-day-bar',on&&!!calendarDay&&!calendarView);show('calendar-panel',on&&calendarView);show('virtual-files',on&&fileView&&folderRoot);show('virtual-file-bar',on&&fileView&&!folderRoot);show('virtual-file-more',false);show('results',!calendarView&&!folderRoot);$('results').classList.toggle('transcript-view',on&&!calendarView&&!!calendarDay&&transcriptView);$('results').classList.toggle('virtual-file-results',fileView&&!folderRoot&&!transcriptView);show('search-form',!calendarView&&!fileView&&((mode==='chats'&&!!activeDialog)||mode==='search'));show('history-retry',false);$('results').tabIndex=on?0:-1;historyRetry=false;}
function setMode(next){clearImagePreviews();resetCalendar();mode=next;viewEpoch++;resultBusy=false;resultCursor=null;activeDialog=null;activeQuery='';historyDirection='latest';setHistoryLayout();$('results').replaceChildren();show('more-results',false);notice('');for(const name of ['chats','files','search'])$(name+'-tab').setAttribute('aria-pressed',String(name===mode));show('sidebar-content',mode==='chats');show('search-form',mode==='search');show('file-form',mode==='files');
 $('workspace').classList.toggle('detail',mode!=='chats');if(mode==='chats'){text('content-title','Your conversations');text('content-subtitle','Select a conversation to open its cloud history.');drawDialogs();}
 if(mode==='files'){text('content-title','Cloud files');text('content-subtitle','Browse accessible attachments.');void loadResults(true)}
 if(mode==='search'){text('content-title','Search messages');text('content-subtitle','Search authorized Telegram cloud conversations.');$('query').value='';$('query').placeholder='Search cloud messages';$('query').focus()}}
for(const name of ['chats','files','search'])$(name+'-tab').onclick=()=>setMode(name);
$('back').onclick=()=>{setMode('chats');$('chats-tab').focus()};
function drawDialogs(){const f=$('dialog-filter').value.toLocaleLowerCase().trim();const list=$('dialogs');list.replaceChildren();for(const d of dialogs){if(f&&!String(d.title||'').toLocaleLowerCase().includes(f))continue;const item=el('div');item.setAttribute('role','listitem');const btn=el('button','dialog-row');btn.type='button';btn.setAttribute('aria-current',String(!!activeDialog&&((d.key&&activeDialog.key===d.key)||activeDialog.id===d.id)));const avatar=el('span','avatar',String(d.title||'?').slice(0,1).toUpperCase());avatar.setAttribute('aria-hidden','true');const copy=el('span','dialog-copy');copy.append(el('span','dialog-title',d.title||'Conversation'),el('span','clip',[d.archived?'archived':null,d.kind,d.preview].filter(Boolean).join(' · ')));btn.append(avatar,copy);if(Number(d.unread)>0)btn.append(el('span','badge',d.unread));btn.onclick=()=>openDialog(d);item.append(btn);list.append(item)}show('more-dialogs',false);}
async function loadDialogs(reset=false,silent=false){if(dialogBusy)return;const generation=reset?++dialogEpoch:dialogEpoch;dialogBusy=true;if(reset&&!silent){dialogs=[];dialogCursor=null;drawDialogs();}try{const data=await api('/api/dialogs');if(generation!==dialogEpoch||!me?.telegram?.connected)return;dialogs=data.items||[];dialogCursor=null;const total=data.total??dialogs.length;$('dialog-filter').placeholder='Filter '+total+' conversations'+(data.archivedTotal?' ('+data.archivedTotal+' archived)':'');text('dialog-count',(me?.telegram?.account?.name?me.telegram.account.name+' · ':'')+total+' conversation'+(total===1?'':'s')+(data.archivedTotal?' ('+data.archivedTotal+' archived)':''));if(activeDialog?.key){const fresh=dialogs.find(d=>d.key===activeDialog.key);if(fresh)activeDialog=fresh;}}catch(e){if(generation===dialogEpoch&&!silent)notice(e.message,true);}finally{if(generation===dialogEpoch){dialogBusy=false;drawDialogs()}}}
async function refreshActiveMessages(){if(!activeDialog||mode!=='chats'||resultBusy||calendarDay||calendarView||fileView||activeQuery||historyDirection!=='latest'||!me?.telegram?.connected)return;const dialog=activeDialog,list=$('results');try{const data=await api('/api/dialogs/'+encodePath(dialog.id)+'/messages?'+query({limit:40}));if(activeDialog!==dialog||!me?.telegram?.connected)return;const seen=new Set([...list.children].map(n=>n.dataset?.ref).filter(Boolean));const fresh=(data.items||[]).filter(m=>m.ref==null||!seen.has(String(m.ref))).reverse();if(!fresh.length)return;const nearBottom=list.scrollHeight-list.clientHeight-list.scrollTop<240;const fragment=document.createDocumentFragment();for(const item of fresh)fragment.append(drawMessage(item));list.append(fragment);if(nearBottom)list.scrollTop=list.scrollHeight;}catch{/* next poll retries; never disturb the open chat */}}
setInterval(()=>{if(document.hidden||!me?.telegram?.connected)return;void loadDialogs(false,true).then(()=>refreshActiveMessages())},30000);
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&me?.telegram?.connected)void loadDialogs(false,true).then(()=>refreshActiveMessages())});
$('dialog-filter').oninput=drawDialogs;$('more-dialogs').onclick=()=>loadDialogs();
function openDialog(d){viewEpoch++;resultBusy=false;mode='chats';activeDialog=d;activeQuery='';resetCalendar();resultCursor=null;historyDirection='latest';setHistoryLayout();$('workspace').classList.add('detail');text('content-title',d.title||'Conversation');text('content-subtitle',d.kind||'Cloud history');show('search-form');$('query').value='';$('query').placeholder='Search this conversation';show('file-form',false);drawDialogs();void loadResults(true)}
$('search-form').onsubmit=e=>{e.preventDefault();activeQuery=$('query').value.trim();resetCalendar();viewEpoch++;resultBusy=false;historyDirection='latest';setHistoryLayout();void loadResults(true)};
$('file-kind').onchange=()=>{viewEpoch++;resultBusy=false;void loadResults(true)};
$('more-results').onclick=()=>loadResults();
function dayKey(d){return String(d.getFullYear()).padStart(4,'0')+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0')}
function localDay(key){if(!/^\d{4}-\d{2}-\d{2}$/.test(key))return null;const [y,m,d]=key.split('-').map(Number),value=new Date(y,m-1,d,0,0,0,0);return dayKey(value)===key?value:null}
function dayBounds(key){const d=localDay(key);if(!d)throw Error('Invalid date');const next=new Date(d.getFullYear(),d.getMonth(),d.getDate()+1,0,0,0,0);return {dayStart:Math.floor(+d/1000),dayEnd:Math.floor(+next/1000)}}
function stopCalendarRequest(){calendarController?.abort();calendarController=null}
function resetCalendar(){stopCalendarRequest();calendarView=false;transcriptView=false;fileView=false;fileFolder='root';calendarDay='';calendarMonth=null;calendarRange=null;monthCache.clear()}
function formatCalendarDate(key){const d=localDay(key);return d?d.toLocaleDateString(undefined,{weekday:'short',year:'numeric',month:'long',day:'numeric'}):''}
function monthKey(month){return dayKey(new Date(month.getFullYear(),month.getMonth(),1)).slice(0,7)}
function validCalendarDay(key){return !!calendarRange?.first&&!!localDay(key)&&key>=calendarRange.first&&key<=calendarRange.last}
function paintCalendar(){
 updateViewPills();const grid=$('calendar-grid');grid.replaceChildren();if(!calendarMonth||!calendarRange?.first){text('calendar-month',calendarRange?'No messages':'Checking dates…');$('calendar-prev-month').disabled=true;$('calendar-next-month').disabled=true;$('calendar-date-input').disabled=true;$('calendar-date-go').disabled=true;return}
 const first=new Date(calendarMonth.getFullYear(),calendarMonth.getMonth(),1),last=new Date(first.getFullYear(),first.getMonth()+1,0),active=monthCache.get(monthKey(first))?.days||new Set();
 text('calendar-month',first.toLocaleDateString(undefined,{year:'numeric',month:'long'}));
 for(const name of ['Sun','Mon','Tue','Wed','Thu','Fri','Sat']){const h=el('span','calendar-weekday',name);h.setAttribute('aria-hidden','true');grid.append(h)}
 for(let n=0;n<first.getDay();n++)grid.append(el('span','calendar-empty'));
 for(let day=1;day<=last.getDate();day++){const key=dayKey(new Date(first.getFullYear(),first.getMonth(),day)),btn=el('button','quiet calendar-cell',day);btn.type='button';btn.setAttribute('aria-label',formatCalendarDate(key)+(active.has(day)?', messages available':''));btn.dataset.day=key;btn.disabled=!validCalendarDay(key);btn.classList.toggle('has-messages',active.has(day)&&!btn.disabled);btn.setAttribute('aria-pressed',String(key===calendarDay));if(key===dayKey(new Date()))btn.setAttribute('aria-current','date');btn.onclick=()=>chooseDay(key);const tile=el('div','calendar-day-tile');tile.append(btn);if(active.has(day)&&!btn.disabled){const view=el('button','quiet calendar-file-view','▤');view.type='button';view.setAttribute('aria-label','Open files for '+formatCalendarDate(key));view.title='Open daily files';view.onclick=()=>chooseDay(key,true);tile.append(view)}grid.append(tile)}
 $('calendar-prev-month').disabled=monthKey(first)<=calendarRange.first.slice(0,7);
 $('calendar-next-month').disabled=monthKey(first)>=calendarRange.last.slice(0,7);
 $('calendar-date-input').max=calendarRange.last;$('calendar-date-input').min=calendarRange.first;$('calendar-date-input').disabled=false;$('calendar-date-go').disabled=false;
}
function calendarURL(suffix){return '/api/dialogs/'+encodePath(activeDialog.id)+'/calendar-'+suffix}
async function calendarFetch(path,signal){for(let attempt=0;;attempt++){try{return await api(path,{signal})}catch(e){if(signal.aborted||![429,503].includes(e.status)||attempt>=3)throw e;await new Promise(r=>setTimeout(r,500*2**attempt));if(signal.aborted)throw new DOMException('Cancelled','AbortError')}}}
async function loadCalendarMonth(){
 if(!calendarView||!calendarRange?.first||!calendarMonth)return;stopCalendarRequest();
 const controller=new AbortController();calendarController=controller;const signal=controller.signal,key=monthKey(calendarMonth),cached=monthCache.get(key);show('calendar-retry',false);
 if(cached?.complete){paintCalendar();text('calendar-status','Highlighted days contain messages.');return}
 const record=cached||{days:new Set(),complete:false,cursor:null};monthCache.set(key,record);const first=new Date(calendarMonth.getFullYear(),calendarMonth.getMonth(),1),last=new Date(first.getFullYear(),first.getMonth()+1,0).getDate();
 const edges=Array.from({length:last+1},(_,i)=>Math.floor(+new Date(first.getFullYear(),first.getMonth(),i+1,0,0,0,0)/1000));text('calendar-status','Checking this month…');paintCalendar();
 let restarted=false,pages=0;
 try{do{
   let result;try{result=await calendarFetch(calendarURL('month')+'?'+query({edges:edges.join(','),cursor:record.cursor}),signal)}catch(e){if(!signal.aborted&&e.status===404&&record.cursor&&!restarted){record.cursor=null;restarted=true;continue}throw e}
   if(signal.aborted||!calendarView||!calendarMonth||monthKey(calendarMonth)!==key)return;
   for(const day of result.days||[])if(Number.isInteger(day)&&day>=1&&day<=last)record.days.add(day);
   record.cursor=result.nextCursor||null;record.complete=!record.cursor&&!result.retryRequired;paintCalendar();pages++;
   if(record.complete){text('calendar-status','Highlighted days contain messages.');return}
   if(result.retryRequired){text('calendar-status','Partially checked. Highlighted days are confirmed; other days may still need checking.');show('calendar-retry');return}
   text('calendar-status','Checking this month… '+record.days.size+' active days confirmed.');
   if(record.cursor)await new Promise(r=>setTimeout(r,300));
 }while(record.cursor&&pages<16&&!signal.aborted);
 if(!signal.aborted&&!record.complete){text('calendar-status','Calendar check incomplete; confirmed days retained.');show('calendar-retry');}}
 catch(e){if(!signal.aborted){text('calendar-status','Calendar check interrupted; confirmed days retained. Retry to check remaining days.');show('calendar-retry')}}
}
async function openCalendar(){
 if(!isHistory())return;stopCalendarRequest();calendarView=true;fileView=false;transcriptView=false;fileFolder='root';show('calendar-retry',false);viewEpoch++;resultBusy=false;clearImagePreviews();$('results').replaceChildren();resultCursor=null;setHistoryLayout();notice('');show('more-results',false);paintCalendar();
 if(calendarRange){if(!calendarRange.first){text('calendar-status','This conversation has no messages.');return}calendarMonth=localDay(calendarDay||calendarRange.last);calendarMonth=new Date(calendarMonth.getFullYear(),calendarMonth.getMonth(),1);$('calendar-date-input').value=calendarDay||calendarRange.last;paintCalendar();void loadCalendarMonth();return}
 const controller=new AbortController();calendarController=controller;const signal=controller.signal;try{const bounds=await calendarFetch(calendarURL('bounds'),signal);if(signal.aborted||!calendarView)return;
 if(bounds.first==null||bounds.last==null){calendarRange={first:null,last:null};paintCalendar();text('calendar-status','This conversation has no messages.');return}
 calendarRange={first:dayKey(new Date(bounds.first*1000)),last:dayKey(new Date(bounds.last*1000))};const chosen=validCalendarDay(calendarDay)?calendarDay:calendarRange.last;calendarMonth=localDay(chosen);calendarMonth=new Date(calendarMonth.getFullYear(),calendarMonth.getMonth(),1);$('calendar-date-input').value=chosen;paintCalendar();void loadCalendarMonth();
 }catch(e){if(!signal.aborted){text('calendar-status','Could not check conversation dates. Retry.');show('calendar-retry');paintCalendar()}}
}
function moveCalendarMonth(step){if(!calendarMonth||!calendarRange?.first)return;const m=new Date(calendarMonth.getFullYear(),calendarMonth.getMonth()+step,1),key=monthKey(m);if(key<calendarRange.first.slice(0,7)||key>calendarRange.last.slice(0,7))return;calendarMonth=m;paintCalendar();void loadCalendarMonth()}
const folderLabels={videos:'Videos',voice:'Voice',stickers:'Stickers',pictures:'Pictures',messages:'Messages.txt'};
function chooseDay(key,asFiles=false){
 if(!isHistory()||!validCalendarDay(key))return;stopCalendarRequest();calendarView=false;fileView=asFiles;fileFolder='root';transcriptView=false;calendarDay=key;historyDirection='latest';viewEpoch++;resultBusy=false;activeQuery='';$('query').value='';clearImagePreviews();$('results').replaceChildren();resultCursor=null;setHistoryLayout();text('calendar-selected-day',formatCalendarDate(key));$('calendar-next-day').disabled=key>=calendarRange.last;$('calendar-prev-day').disabled=key<=calendarRange.first;notice('');show('more-results',false);if(!fileView)void loadResults(true)
}
function stepDay(step){const d=localDay(calendarDay);if(d)chooseDay(dayKey(new Date(d.getFullYear(),d.getMonth(),d.getDate()+step)),fileView)}
function returnFullChat(){if(!isHistory())return;stopCalendarRequest();calendarView=false;fileView=false;fileFolder='root';transcriptView=false;calendarDay='';historyDirection='latest';viewEpoch++;resultBusy=false;setHistoryLayout();void loadResults(true)}
function selectFolder(folder){if(!fileView||!calendarDay||!Object.hasOwn(folderLabels,folder))return;fileFolder=folder;transcriptView=folder==='messages';viewEpoch++;resultBusy=false;historyDirection='latest';setHistoryLayout();text('virtual-folder-title',folderLabels[folder]);void loadResults(true)}
function returnFolders(){if(!fileView)return;fileFolder='root';transcriptView=false;viewEpoch++;resultBusy=false;resultCursor=null;clearImagePreviews();$('results').replaceChildren();setHistoryLayout();notice('')}
function matchesFolder(msg){const m=msg.media;if(!m)return false;if(fileFolder==='stickers')return m.sticker===true;if(m.sticker)return false;if(fileFolder==='pictures')return m.kind==='photo';if(fileFolder==='videos')return m.kind==='video';if(fileFolder==='voice')return m.kind==='voice';return true}
$('calendar-toggle').onclick=openCalendar;$('chat-view-toggle').onclick=()=>{if(calendarDay&&!calendarView&&fileView)chooseDay(calendarDay,false);else returnFullChat()};$('file-view-toggle').onclick=()=>{const key=validCalendarDay(calendarDay)?calendarDay:calendarRange?.last;if(key)chooseDay(key,true)};
$('calendar-retry').onclick=()=>{if(calendarRange?.first)void loadCalendarMonth();else void openCalendar()};$('calendar-prev-month').onclick=()=>moveCalendarMonth(-1);$('calendar-next-month').onclick=()=>moveCalendarMonth(1);
$('calendar-date-form').onsubmit=e=>{e.preventDefault();chooseDay($('calendar-date-input').value)};
$('calendar-prev-day').onclick=()=>stepDay(-1);$('calendar-next-day').onclick=()=>stepDay(1);
$('calendar-full-chat').onclick=returnFullChat;$('calendar-exit').onclick=returnFullChat;$('virtual-folder-back').onclick=returnFolders;
for(const btn of $('virtual-files').querySelectorAll('[data-folder]'))btn.onclick=()=>selectFolder(btn.dataset.folder);
$('virtual-file-more').onclick=()=>loadResults();
function resultPath(){const params={cursor:resultCursor,limit:40};if(mode==='files')return '/api/files?'+query({...params,kind:$('file-kind').value});if(mode==='search')return '/api/search?'+query({...params,q:activeQuery});if(activeDialog)return '/api/dialogs/'+encodePath(activeDialog.id)+'/messages?'+query({...params,q:activeQuery,direction:isHistory()&&historyDirection==='oldest'?'oldest':undefined,...(isHistory()&&calendarDay?dayBounds(calendarDay):{})});return null}
function jumpHistory(direction){if(!isHistory()||calendarDay)return;viewEpoch++;resultBusy=false;historyDirection=direction;historyRetry=false;void loadResults(true)}
$('jump-oldest').onclick=()=>jumpHistory('oldest');$('jump-latest').onclick=()=>jumpHistory('latest');
$('history-retry').onclick=()=>{historyRetry=false;void loadResults(!resultCursor&&!$('results').childElementCount)};
function historyEdge(){const list=$('results');return historyDirection==='latest'?list.scrollTop<=historyThreshold:list.scrollHeight-list.clientHeight-list.scrollTop<=historyThreshold}
$('results').addEventListener('scroll',()=>{if(isHistory()&&resultCursor&&!resultBusy&&!historyRetry&&Date.now()>=historyScrollAfter&&historyEdge())void loadResults()},{passive:true});
$('results').addEventListener('wheel',e=>{if(isHistory()&&resultCursor&&!resultBusy&&!historyRetry&&Date.now()>=historyScrollAfter&&historyEdge()&&((historyDirection==='latest'&&e.deltaY<0)||(historyDirection==='oldest'&&e.deltaY>0)))void loadResults()},{passive:true});
async function loadResults(reset=false){
 if(calendarView||(fileView&&fileFolder==='root')||resultBusy&&!reset)return;
 const generation=viewEpoch,history=isHistory(),direction=historyDirection,list=$('results');resultBusy=true;
 if(reset){clearImagePreviews();resultCursor=null;list.replaceChildren();historyRetry=false;historyThreshold=180;show('history-retry',false);}
 const path=resultPath();if(!path){resultBusy=false;return}
 notice('Loading…');$('virtual-file-more').disabled=true;$('more-results').disabled=true;
 $('jump-oldest').disabled=true;$('jump-latest').disabled=true;
 try{
  const data=await fetchHistory(path,generation);if(generation!==viewEpoch||!me?.telegram?.connected)return;
  const received=data.items||[],seenRefs=new Set([...list.children].map(n=>n.dataset?.ref).filter(Boolean)),deduped=history?received.filter(m=>m.ref==null||!seenRefs.has(String(m.ref))):received,items=fileView&&!transcriptView?deduped.filter(matchesFolder):deduped,previousHeight=list.scrollHeight,previousTop=list.scrollTop;
  const fragment=document.createDocumentFragment();const render=item=>fileView&&!transcriptView?drawVirtualFile(item):drawMessage(item);
  if(history&&direction==='latest'){for(const item of [...items].reverse())fragment.append(render(item));list.prepend(fragment)}
  else{for(const item of items)fragment.append(render(item));list.append(fragment)}
  resultCursor=data.nextCursor||null;if(history&&!calendarDay&&Number.isSafeInteger(data.total))text('content-subtitle',(activeDialog?.kind||'Cloud history')+' · '+data.total.toLocaleString()+' message'+(data.total===1?'':'s'));
  historyRetry=false;show('history-retry',false);text('history-retry','Retry loading messages');if(history&&calendarDay&&(!fileView||transcriptView)&&!list.childElementCount&&resultCursor){text('history-retry','Continue checking this day');show('history-retry')}show('more-results',!!resultCursor&&!(fileView&&!transcriptView));text('more-results',history?(direction==='latest'?'Load earlier messages':'Load newer messages'):'Load more');show('virtual-file-more',fileView&&!transcriptView&&!!resultCursor);
  if(history){
   historyScrollAfter=Date.now()+200;
   const added=reset?Math.max(0,list.scrollHeight-list.clientHeight):Math.max(0,list.scrollHeight-previousHeight);historyThreshold=Math.max(180,Math.min(list.clientHeight*4,added*0.5));
   if(reset)list.scrollTop=direction==='latest'?list.scrollHeight:0;
   else if(direction==='latest')list.scrollTop=previousTop+Math.max(0,list.scrollHeight-previousHeight);
  }
  notice(fileView&&!transcriptView?(!list.childElementCount?(resultCursor?'No matching files in this page. Browse earlier messages to continue.':'No matching files on this day.'):(resultCursor?'Browse earlier messages for more files.':'End of folder.')):!list.childElementCount?(calendarDay?(resultCursor?'Checking this day; more history remains.':'No messages on this day.'):'No matching cloud content.'):history?(resultCursor?(direction==='latest'?'Scroll up for earlier messages.':'Scroll down for newer messages.'):(calendarDay?'Beginning of selected day.':direction==='latest'?'Beginning of conversation.':'End of conversation.')):'');
 }catch(e){if(generation===viewEpoch){notice(e.message,true);if(history){historyRetry=true;text('history-retry','Retry loading messages');show('history-retry');show('more-results',false)}}}
 finally{if(generation===viewEpoch){resultBusy=false;$('virtual-file-more').disabled=false;$('more-results').disabled=false;$('jump-oldest').disabled=false;$('jump-latest').disabled=false;scheduleImages()}}
}
function drawVirtualFile(msg){const m=msg.media,details=el('details','virtual-file-entry');details.setAttribute('role','listitem');const summary=el('summary','virtual-file-summary');summary.append(el('span','virtual-file-icon',m.sticker?'🧩':m.kind==='photo'?'🖼️':m.kind==='video'?'🎞️':'🎙️'),el('span','virtual-file-name',m.name||m.kind||'Attachment'),el('small','',dateLabel(msg.date)));details.append(summary);
 details.addEventListener('toggle',()=>{if(details.open&&!details.querySelector('.message'))details.append(drawMessage(msg))});return details}
function drawMessage(msg){
 const transcript=transcriptView&&!!calendarDay&&!calendarView,viewOnly=fileView;
 const node=el('article','message'+(msg.service?' service':'')+(msg.outgoing?' outgoing':'')+(transcript?' transcript-record':''));if(msg.ref!=null)node.dataset.ref=String(msg.ref);
 node.setAttribute('role','listitem');
 if(transcript){node.append(el('div','transcript-sender',transcriptSender(msg,me?.telegram?.account?.name)));}else{const meta=el('div','message-meta');meta.append(el('span','',msg.dialogTitle||msg.sender||(msg.outgoing?'You':'')),el('time','',dateLabel(msg.date)));node.append(meta)}
 if(msg.text)node.append(el('p','message-text',msg.text));
 const media=msg.media;
 if(media){const section=el('div','attachment');section.append(el('strong','',media.name||media.kind||'Attachment'));
  if(!mediaAllowed(media)){section.append(el('small','','This attachment is protected or temporary and cannot be retrieved.'))}
  else{
   const size=media.size>0?formatSize(media.size):'';if(size)section.append(el('small','',size));const preview=safeMediaUrl(media.previewUrl),download=safeMediaUrl(media.downloadUrl);
   if(preview&&media.kind==='photo'&&/^image\/(jpeg|png|webp|gif)$/i.test(media.mime||'')){inlineImage(section,media,preview,viewOnly,download)}
   if(preview&&['video','audio','voice'].includes(media.kind)){const player=el(media.kind==='video'?'video':'audio');player.controls=true;player.preload='none';player.src=preview;section.append(player)}
   if(download&&!viewOnly){const link=el('a','','Download');link.href=download;link.download='';link.rel='noopener noreferrer';section.append(link)}
   if(viewOnly&&!preview)section.append(el('small','','Attachment reference (not an inline preview).'));
  }node.append(section);
 }
 if(transcript)node.append(el('time','transcript-time',transcriptStamp(msg.date)));
 return node
}
addEventListener('pagehide',()=>{stopCalendarRequest();clearImagePreviews();text('account-phone','');text('account-device-phone','');text('device-passphrase','');text('account-passphrase','');$('master-key').value='';clearTimeout(timer);$('tablet-code').value='';text('tablet-generated','');text('vault-invitation','');$('vault-invite-code').value='';$('password').value='';eraseQr()});
void status();
