import {createApi,query,encodePath,safeMediaUrl,safeQr,mediaAllowed,formatSize} from './api.js';
const $=id=>document.getElementById(id);
const show=(id,on=true)=>{$(id).hidden=!on};
const text=(id,value)=>{$(id).textContent=String(value??'')};
const el=(tag,cls,value)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(value!==undefined)n.textContent=String(value);return n};
let me=null,csrf=null,flow=null,timer=null,polling=false,epoch=0,viewEpoch=0,dialogEpoch=0,dialogs=[],dialogCursor=null,resultCursor=null,activeDialog=null,mode='chats',activeQuery='',dialogBusy=false,resultBusy=false;
const api=createApi({csrf:()=>csrf,onExpired:()=>resetSession('Session expired. Please sign in again.')});
const mutation=(path,method,body)=>api(path,{method,body});
function resetSession(message=''){
 epoch++;viewEpoch++;dialogEpoch++;clearTimeout(timer);flow=null;csrf=null;me=null;polling=false;dialogs=[];dialogCursor=null;resultCursor=null;activeDialog=null;dialogBusy=false;resultBusy=false;
 $('dialogs').replaceChildren();$('results').replaceChildren();$('qr').removeAttribute('src');$('password').value='';
 show('workspace',false);show('settings',false);show('welcome');show('flow',false);show('connect',false);show('sign-in');show('tablet-unlock');$('tablet-code').value='';$('tablet-generated').textContent='';text('welcome-error',message);text('connection','Not signed in');if($('account-dialog').open)$('account-dialog').close();
}
function dateLabel(value){if(value==null)return'';const n=typeof value==='number'&&value<1e12?value*1000:value;const d=new Date(n);return Number.isNaN(d.getTime())?'':d.toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'})}
function notice(value,isError=false){text('notice',value);$('notice').classList.toggle('error',isError)}
async function status(){
 const generation=++epoch;clearTimeout(timer);
 try{
  const state=await api('/api/me');if(generation!==epoch)return;
  if(!state.user){resetSession();return;}
  me=state;csrf=state.csrf||null;text('welcome-error','');text('connection',state.telegram?.connected?'Telegram connected':'Somniel signed in');show('sign-in',false);show('tablet-unlock',false);show('tablet-management',!state.tabletAccess&&!state.phoneAdmin);show('phone-management',!state.tabletAccess&&state.phoneAdmin===true);text('phone-status',state.phoneAdmin?(state.phoneMasterEnabled?'Private key configured.':'Set the private key once.'):'');text('telegram-consent-text',state.phoneMasterEnabled?'I authorize Shellagram to access my Telegram cloud account. I also authorize read-only access to my messages by anyone who holds this private installation’s operator-key-derived code for my verified phone number.':'I authorize Shellagram to access my Telegram cloud account.');show('disconnect',!state.tabletAccess);show('tablet-logout');show('settings');show('tablet-generate',!!state.telegram?.connected&&state.vault?.role!=='member');show('tablet-revoke',!!state.vault||!!state.telegram?.connected);show('vault-invite',state.vault?.role==='owner');show('vault-join',!state.vault);text('vault-status',state.vault?'Vault: '+state.vault.members+' linked account(s)':'No private vault linked');text('account-name',state.user.name||'Somniel account');
  show('workspace',!!state.telegram?.connected);show('welcome',!state.telegram?.connected);show('flow',false);
  if(state.telegram?.connected){$('qr').removeAttribute('src');$('password').value='';flow=null;polling=false;show('connect',false);text('account-name',`${state.user.name||'Somniel account'} · ${state.telegram.account?.name||'Telegram account'}`);mode='chats';activeDialog=null;dialogs=[];dialogCursor=null;resultCursor=null;setMode('chats');await loadDialogs(true);}
  else {show('connect',!!state.configured);if(!state.configured)text('welcome-error','Telegram connection is not configured on this server.');$('consent').checked=false;$('start-connect').disabled=true;}
 }catch(e){if(generation===epoch){text('welcome-error',e.message);text('connection','Service unavailable');show('sign-in');}}
}
$('sign-in').onclick=()=>{location.assign('/api/login')};
$('tablet-unlock').onsubmit=async e=>{e.preventDefault();const code=$('tablet-code').value.trim();$('tablet-code').value='';try{const r=await fetch('/api/access/unlock',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({code})});if(!r.ok)throw Error(r.status===429?'Too many attempts. Wait a minute.':'Passphrase was not accepted.');await status()}catch(e){text('welcome-error',e.message)}};
$('tablet-generate').onclick=async()=>{if(!confirm('Create or rotate the vault passphrase? Anyone who holds it can read the currently selected, explicitly enrolled Telegram account. Keep it secure.'))return;try{const r=await mutation('/api/access/create','POST',{consent:true});text('tablet-generated',r.code);show('vault-invite');show('vault-join',false);text('vault-status','Private vault ready')}catch(e){text('disconnect-error',e.message)}};
$('vault-invite').onclick=async()=>{try{const r=await mutation('/api/access/invite','POST',{});text('vault-invitation',r.code+' (one-time enrollment code, valid 10 minutes)')}catch(e){text('disconnect-error',e.message)}};
$('vault-join').onsubmit=async e=>{e.preventDefault();const code=$('vault-invite-code').value.trim();$('vault-invite-code').value='';if(!confirm('Link this authenticated account to the private vault? Its passphrase can read this account after you explicitly authorize Telegram.'))return;try{await mutation('/api/access/join','POST',{code,consent:true});show('vault-join',false);show('tablet-generate',false);text('vault-status','Joined private vault');show('tablet-revoke')}catch(e){text('disconnect-error',e.message)}};
$('tablet-revoke').onclick=async()=>{try{await mutation('/api/access/revoke','POST',{});text('tablet-generated','Tablet access revoked.');show('vault-invite',false);show('vault-join');text('vault-status','No private vault linked')}catch(e){text('disconnect-error',e.message)}};
$('phone-master').onsubmit=async e=>{e.preventDefault();const key=$('master-key').value.trim();$('master-key').value='';try{await mutation('/api/access/phone/master','POST',{key,consent:true});text('phone-status','Private key saved. Current account is ready for tablet access.')}catch(e){text('phone-status',e.message)}};
$('phone-master-revoke').onclick=async()=>{try{await mutation('/api/access/phone/master/revoke','POST',{});text('phone-status','Private code access disabled.')}catch(e){text('phone-status',e.message)}};
$('tablet-logout').onclick=async()=>{try{await mutation('/api/logout','POST',{});resetSession()}catch(e){text('disconnect-error',e.message)}};
$('account-dialog').addEventListener('close',()=>{text('tablet-generated','');text('vault-invitation','');$('vault-invite-code').value='';$('master-key').value=''});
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
$('settings').onclick=()=>$('account-dialog').showModal();
$('disconnect').onclick=async()=>{if(!confirm('Disconnect Telegram from this Somniel account on all devices?'))return;$('disconnect').disabled=true;try{await mutation('/api/telegram/disconnect','POST',{});$('account-dialog').close();resetSession();await status()}catch(e){text('disconnect-error',e.message)}finally{$('disconnect').disabled=false}};
function setMode(next){mode=next;viewEpoch++;resultBusy=false;resultCursor=null;activeDialog=null;activeQuery='';$('results').replaceChildren();show('more-results',false);notice('');for(const name of ['chats','files','search'])$(name+'-tab').setAttribute('aria-pressed',String(name===mode));show('sidebar-content',mode==='chats');show('search-form',mode==='search');show('file-form',mode==='files');
 $('workspace').classList.toggle('detail',mode!=='chats');if(mode==='chats'){text('content-title','Your conversations');text('content-subtitle','Select a conversation to open its cloud history.');drawDialogs();}
 if(mode==='files'){text('content-title','Cloud files');text('content-subtitle','Browse accessible attachments.');void loadResults(true)}
 if(mode==='search'){text('content-title','Search messages');text('content-subtitle','Search authorized Telegram cloud conversations.');$('query').value='';$('query').placeholder='Search cloud messages';$('query').focus()}}
for(const name of ['chats','files','search'])$(name+'-tab').onclick=()=>setMode(name);
$('back').onclick=()=>{setMode('chats');$('chats-tab').focus()};
function drawDialogs(){const f=$('dialog-filter').value.toLocaleLowerCase().trim();const list=$('dialogs');list.replaceChildren();for(const d of dialogs){if(f&&!String(d.title||'').toLocaleLowerCase().includes(f))continue;const item=el('div');item.setAttribute('role','listitem');const btn=el('button','dialog-row');btn.type='button';btn.setAttribute('aria-current',String(activeDialog?.id===d.id));const avatar=el('span','avatar',String(d.title||'?').slice(0,1).toUpperCase());avatar.setAttribute('aria-hidden','true');const copy=el('span','dialog-copy');copy.append(el('span','dialog-title',d.title||'Conversation'),el('span','clip',[d.kind,d.preview].filter(Boolean).join(' · ')));btn.append(avatar,copy);if(Number(d.unread)>0)btn.append(el('span','badge',d.unread));btn.onclick=()=>openDialog(d);item.append(btn);list.append(item)}show('more-dialogs',!!dialogCursor);$('more-dialogs').disabled=dialogBusy;}
async function loadDialogs(reset=false){if(dialogBusy&&!reset)return;const generation=reset?++dialogEpoch:dialogEpoch;dialogBusy=true;if(reset){dialogs=[];dialogCursor=null;}drawDialogs();try{const data=await api('/api/dialogs?'+query({cursor:dialogCursor,limit:40}));if(generation!==dialogEpoch||!me?.telegram?.connected)return;const seen=new Set(dialogs.map(d=>String(d.id)));for(const item of data.items||[])if(!seen.has(String(item.id))){seen.add(String(item.id));dialogs.push(item);}dialogCursor=data.nextCursor||null;}catch(e){if(generation===dialogEpoch)notice(e.message,true);}finally{if(generation===dialogEpoch){dialogBusy=false;drawDialogs()}}}
$('dialog-filter').oninput=drawDialogs;$('more-dialogs').onclick=()=>loadDialogs();
function openDialog(d){viewEpoch++;resultBusy=false;mode='chats';activeDialog=d;activeQuery='';resultCursor=null;$('workspace').classList.add('detail');text('content-title',d.title||'Conversation');text('content-subtitle',d.kind||'Cloud history');show('search-form');$('query').value='';$('query').placeholder='Search this conversation';show('file-form',false);drawDialogs();void loadResults(true)}
$('search-form').onsubmit=e=>{e.preventDefault();activeQuery=$('query').value.trim();viewEpoch++;resultBusy=false;void loadResults(true)};
$('file-kind').onchange=()=>{viewEpoch++;resultBusy=false;void loadResults(true)};
$('more-results').onclick=()=>loadResults();
function resultPath(){const params={cursor:resultCursor,limit:40};if(mode==='files')return '/api/files?'+query({...params,kind:$('file-kind').value});if(mode==='search')return '/api/search?'+query({...params,q:activeQuery});if(activeDialog)return '/api/dialogs/'+encodePath(activeDialog.id)+'/messages?'+query({...params,q:activeQuery});return null}
async function loadResults(reset=false){if(resultBusy&&!reset)return;const generation=viewEpoch;resultBusy=true;if(reset){resultCursor=null;$('results').replaceChildren();}const path=resultPath();if(!path){resultBusy=false;return}notice('Loading…');$('more-results').disabled=true;try{const data=await api(path);if(generation!==viewEpoch||!me?.telegram?.connected)return;const list=$('results');for(const item of data.items||[])list.append(drawMessage(item));resultCursor=data.nextCursor||null;notice(list.childElementCount?'':'No matching cloud content.');show('more-results',!!resultCursor);}catch(e){if(generation===viewEpoch)notice(e.message,true)}finally{if(generation===viewEpoch){resultBusy=false;$('more-results').disabled=false}}}
function drawMessage(msg){const node=el('article','message'+(msg.outgoing?' outgoing':''));node.setAttribute('role','listitem');const meta=el('div','message-meta');meta.append(el('span','',msg.dialogTitle||msg.sender|| (msg.outgoing?'You':'')),el('time','',dateLabel(msg.date)));node.append(meta);if(msg.text)node.append(el('p','message-text',msg.text));const media=msg.media;if(media){const section=el('div','attachment');section.append(el('strong','',media.name||media.kind||'Attachment'));if(!mediaAllowed(media)){section.append(el('small','','This attachment is protected or temporary and cannot be retrieved.'));node.append(section);return node;}
 const size=formatSize(media.size);if(size)section.append(el('small','',size));const preview=safeMediaUrl(media.previewUrl),download=safeMediaUrl(media.downloadUrl);
 // Previews use only an authenticated, same-origin API path. Never embed arbitrary documents or HTML.
 if(preview&&media.kind==='photo'&&/^image\/(jpeg|png|webp|gif)$/i.test(media.mime||'')){const img=el('img');img.alt=media.name||'Photo';img.loading='lazy';img.src=preview;section.append(img)}
 if(preview&&['video','audio','voice'].includes(media.kind)){const player=el(media.kind==='video'?'video':'audio');player.controls=true;player.preload='none';player.src=preview;section.append(player)}
 if(download){const link=el('a','','Download');link.href=download;link.download='';link.rel='noopener noreferrer';section.append(link)}
 node.append(section);
 }return node}
addEventListener('pagehide',()=>{clearTimeout(timer);$('tablet-code').value='';text('tablet-generated','');text('vault-invitation','');$('vault-invite-code').value='';$('password').value='';eraseQr()});
void status();
