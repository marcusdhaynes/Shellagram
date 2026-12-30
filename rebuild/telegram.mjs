// Production adapter uses the official MTProto QR authorization flow implemented by GramJS.
// No existing-device session import, bot-token login, phone-number authentication, or MFA bypass.
import tg from 'teleproto';
import sessions from 'teleproto/sessions';
import QRCode from 'qrcode';
import bigInt from 'big-integer';
import {Raw} from 'teleproto/events';
import {createHash} from 'node:crypto';
const {TelegramClient,Api,utils}=tg,{StringSession}=sessions;
const text=v=>String(v??'');
const date=v=>v?new Date(Number(v)*1000).toISOString():null;
const silent={log(){},info(){},debug(){},warn(){},error(){},setLevel(){},canSend(){return false}};
const errCode=e=>String(e?.errorMessage||'');
const revoked=e=>['AUTH_KEY_UNREGISTERED','SESSION_REVOKED','SESSION_EXPIRED','USER_DEACTIVATED','USER_DEACTIVATED_BAN','AUTH_KEY_DUPLICATED'].includes(errCode(e));

const photoSizes=photo=>(photo?.sizes||[]).map(s=>({s,size:Number(s.size??s.sizes?.at(-1)??s.bytes?.length??0),w:Number(s.w||0),h:Number(s.h||0)})).filter(x=>x.s.type);
const photoSize=photo=>Math.max(0,...photoSizes(photo).map(x=>x.size));
const photoDims=photo=>{const best=photoSizes(photo).filter(x=>x.w>0&&x.h>0).sort((a,b)=>b.w*b.h-a.w*a.h)[0];return best?{width:best.w,height:best.h}:{}};
const mediaKey=(photo,doc)=>photo?.id!=null?'photo:'+String(photo.id):doc?.id!=null?'doc:'+String(doc.id):undefined;

// Human-readable text for Telegram service messages (MessageAction*).
// These are real history entries (joined, calls, pins, title/photo changes);
// rendering them all as a generic "Service message" hid what happened, and
// in chats whose only entry is a contact-signup notice it looked like the
// rest of the conversation was missing.
const dur=sec=>{sec=Number(sec);if(!Number.isFinite(sec)||sec<=0)return'';const h=Math.floor(sec/3600),m=Math.floor(sec%3600/60),x=sec%60;return ' ('+(h?h+'h ':'')+(m||h?m+'m ':'')+x+'s)'};
export function serviceText(m,d={}){
 const a=m?.action;if(!a)return'';
 const who=text(m.sender?.firstName||m.postAuthor||'')||(m.out?'You':'');
 const name=who||text(d.title||'')||'Someone';
 const title=text(a.title||'');
 switch(a.className){
  case 'MessageActionContactSignUp':return name+' joined Telegram';
  case 'MessageActionPhoneCall':{const kind=a.video?'Video call':'Phone call';const reason=a.reason?.className||'';
   if(reason.includes('Missed'))return 'Missed '+kind.toLowerCase()+(who&&!m.out?' from '+who:'');
   if(reason.includes('Busy'))return kind+' — busy';
   if(reason.includes('Declined'))return kind+' declined';
   return kind+dur(a.duration)}
  case 'MessageActionPinMessage':return (who?who+' pinned a message':'Pinned message');
  case 'MessageActionChatCreate':return (who?who+' created the group':'Group created')+(title?' “'+title+'”':'');
  case 'MessageActionChannelCreate':return (who?who+' created the channel':'Channel created')+(title?' “'+title+'”':'');
  case 'MessageActionChatEditTitle':return (who?who+' changed the name to':'Name changed to')+(title?' “'+title+'”':'');
  case 'MessageActionChatEditPhoto':return (who?who+' changed the photo':'Photo changed');
  case 'MessageActionChatDeletePhoto':return (who?who+' removed the photo':'Photo removed');
  case 'MessageActionChatAddUser':return (who?who+' added a member':'Member added');
  case 'MessageActionChatDeleteUser':return (who?who+' removed a member':'Member removed');
  case 'MessageActionChatJoinedByLink':return name+' joined via invite link';
  case 'MessageActionChatJoinedByRequest':return name+' joined by request';
  case 'MessageActionChatMigrateTo':return 'Group upgraded to a supergroup';
  case 'MessageActionChannelMigrateFrom':return 'Supergroup created from the group'+(title?' “'+title+'”':'');
  case 'MessageActionHistoryClear':return 'History cleared';
  case 'MessageActionScreenshotTaken':return name+' took a screenshot';
  case 'MessageActionGameScore':return name+' scored '+text(a.score??'')+' in a game';
  case 'MessageActionPaymentSent':case 'MessageActionPaymentSentMe':return 'Payment sent';
  case 'MessageActionPaymentRefunded':return 'Payment refunded';
  case 'MessageActionCustomAction':return text(a.message||'')||'Service message';
  case 'MessageActionBotAllowed':return 'Bot allowed to message';
  case 'MessageActionSecureValuesSent':case 'MessageActionSecureValuesSentMe':return 'Secure values sent';
  case 'MessageActionGeoProximityReached':return 'Live location proximity alert';
  case 'MessageActionGroupCall':return a.duration?'Group call ended'+dur(a.duration):'Group call started';
  case 'MessageActionGroupCallScheduled':return 'Group call scheduled';
  case 'MessageActionInviteToGroupCall':return name+' invited members to a group call';
  case 'MessageActionSetMessagesTTL':return Number(a.period)>0?'Auto-delete timer set':'Auto-delete timer turned off';
  case 'MessageActionSetChatTheme':return 'Chat theme changed';
  case 'MessageActionSetChatWallPaper':return 'Chat wallpaper changed';
  case 'MessageActionGiftPremium':case 'MessageActionGiftCode':return 'Telegram Premium gift';
  case 'MessageActionGiftStars':case 'MessageActionPrizeStars':case 'MessageActionStarGift':case 'MessageActionStarGiftUnique':case 'MessageActionGiftTon':return 'Gift sent';
  case 'MessageActionGiveawayLaunch':return 'Giveaway started';
  case 'MessageActionGiveawayResults':return 'Giveaway results';
  case 'MessageActionBoostApply':return 'Channel boosted';
  case 'MessageActionTopicCreate':return 'Topic created'+(title?' “'+title+'”':'');
  case 'MessageActionTopicEdit':return 'Topic edited'+(title?' “'+title+'”':'');
  case 'MessageActionSuggestProfilePhoto':return 'Suggested profile photo';
  case 'MessageActionSuggestBirthday':return 'Suggested birthday';
  case 'MessageActionRequestedPeer':case 'MessageActionRequestedPeerSentMe':return 'Shared a chat';
  case 'MessageActionWebViewDataSent':case 'MessageActionWebViewDataSentMe':return 'Data sent from a web app';
  case 'MessageActionConferenceCall':return 'Conference call'+dur(a.duration);
  case 'MessageActionTodoCompletions':case 'MessageActionTodoAppendTasks':return 'To-do list updated';
  case 'MessageActionNoForwardsToggle':return 'Forwarding '+(a.prevValue?'allowed':'restricted');
  case 'MessageActionNoForwardsRequest':return 'Forwarding change requested';
  case 'MessageActionPollAppendAnswer':return 'Poll option added';
  case 'MessageActionPollDeleteAnswer':return 'Poll option removed';
  case 'MessageActionChangeCreator':return 'Group creator changed';
  case 'MessageActionNewCreatorPending':return 'New group creator pending';
  case 'MessageActionPaidMessagesPrice':return 'Paid message price changed';
  case 'MessageActionPaidMessagesRefunded':return 'Paid messages refunded';
  case 'MessageActionSuggestedPostApproval':case 'MessageActionSuggestedPostSuccess':case 'MessageActionSuggestedPostRefund':return 'Suggested post update';
  default:return 'Service message';
 }
}
export const peerKey=ref=>{if(!ref||typeof ref!=='object')return String(ref);for(const k of ['userId','chatId','channelId'])if(ref[k]!=null)return k+':'+String(ref[k]);return ref.className||'peer'};
export class TelegramAdapter{
 constructor({apiId,apiHash}){this.configured=Number.isSafeInteger(apiId)&&apiId>0&&/^[a-f0-9]{32}$/i.test(apiHash||'');this.apiId=apiId;this.apiHash=apiHash;this.pool=new Map()}
 client(session=''){if(!this.configured)throw Error('Telegram developer credentials absent');return new TelegramClient(new StringSession(session),this.apiId,this.apiHash,{connectionRetries:2,requestRetries:1,autoReconnect:true,deviceModel:'Shellagram Server',systemVersion:'Node.js',appVersion:'1.0',baseLogger:silent})}
 async authorize({signal,onQR,onPassword,onPendingSession=()=>{}}){
  const client=this.client();let authorized=false,latestExpiry=Date.now()+30000,wake=()=>{};
  const raw=new Raw({});const update=u=>{if(u instanceof Api.UpdateLoginToken)wake()};
  const stop=()=>wake();signal.addEventListener('abort',stop,{once:true});
  const wait=ms=>new Promise(resolve=>{let timer;const done=()=>{clearTimeout(timer);wake=()=>{};resolve()};wake=done;timer=setTimeout(done,ms);if(signal.aborted)done()});
  const remember=()=>onPendingSession(client.session.save(),latestExpiry);
  try{
   await client.connect();client.addEventHandler(update,raw);await remember();
   let user;
   while(!signal.aborted){
    let result;
    try{
     result=await client.invoke(new Api.auth.ExportLoginToken({apiId:this.apiId,apiHash:this.apiHash,exceptIds:[]}));
     if(result instanceof Api.auth.LoginTokenMigrateTo){
      // Persist the new client key before authorizing in the redirected DC.
      await client._switchDC(result.dcId);await remember();
      result=await client.invoke(new Api.auth.ImportLoginToken({token:result.token}));
     }
    }catch(e){
     if(errCode(e)!=='SESSION_PASSWORD_NEEDED')throw e;
     await remember();
     user=await client.signInWithPassword({apiId:this.apiId,apiHash:this.apiHash},{password:async()=>{if(signal.aborted)throw Error('Cancelled');return onPassword()},onError:async()=>true});break;
    }
    if(result instanceof Api.auth.LoginTokenSuccess&&result.authorization instanceof Api.auth.Authorization){user=result.authorization.user;break}
    if(!(result instanceof Api.auth.LoginToken))throw Error('Official Telegram login returned unexpected state');
    latestExpiry=Number(result.expires)*1000;await remember();
    if(signal.aborted)break;
    await onQR(await QRCode.toDataURL('tg://login?token='+result.token.toString('base64url'),{width:280,margin:2}),latestExpiry,client.session.save());
    // Wait for Telegram's UpdateLoginToken or the expiration of the displayed
    // QR. Never silently authorize or request a phone/device credential.
    await wait(Math.max(250,Math.min(30000,latestExpiry-Date.now())));
   }
   if(!user||user.bot)throw Error('Authorization cancelled or unavailable');
   let verifiedPhone=typeof user.phone==='string'&&/^[1-9][0-9]{6,14}$/.test(user.phone)?user.phone:null;if(!verifiedPhone){try{const self=await client.getMe();if(text(self.id)===text(user.id)&&typeof self.phone==='string'&&/^[1-9][0-9]{6,14}$/.test(self.phone))verifiedPhone=self.phone}catch{/* Missing phone is not authorized for phone-derived access. */}}authorized=true;return {session:client.session.save(),verifiedPhone,account:{id:text(user.id),name:[user.firstName,user.lastName].filter(Boolean).join(' ')||'Telegram account'}};
  }finally{
    signal.removeEventListener('abort',stop);try{client.removeEventHandler(update,raw)}catch{}
    if(!authorized){try{await client.invoke(new Api.updates.GetState());await client.invoke(new Api.auth.LogOut({}))}catch{/* durable pending cleanup retries after QR expiry */}}
    await client.disconnect().catch(()=>{})
  }
 }
 // One warm MTProto client per authorized session, reused across reads.
 // Connecting + GetState per photo was the dominant media latency. The pool
 // holds no session material beyond the in-memory client itself, evicts on
 // revocation/disconnect, and disconnects after 10 idle minutes.
 evictClient(session){const key=createHash('sha256').update(String(session)).digest('hex');const e=this.pool.get(key);if(e){this.pool.delete(key);clearTimeout(e.timer);e.client.disconnect().catch(()=>{})}}
 async withClient(session,callback){
  if(!session){const client=this.client(session);try{await client.connect();await client.invoke(new Api.updates.GetState());return await callback(client)}catch(e){if(revoked(e))throw Object.assign(Error('Telegram authorization expired'),{status:409,expired:true});throw e}finally{await client.disconnect().catch(()=>{})}}
  const key=createHash('sha256').update(session).digest('hex');
  let e=this.pool.get(key);
  if(!e){const client=this.client(session);e={client,refs:0,timer:null,ready:null};this.pool.set(key,e);
   e.ready=(async()=>{await client.connect();await client.invoke(new Api.updates.GetState())})();}
  e.refs++;clearTimeout(e.timer);
  try{await e.ready;return await callback(e.client)}
  catch(err){
   if(revoked(err)){this.evictClient(session);throw Object.assign(Error('Telegram authorization expired'),{status:409,expired:true})}
   // A broken transport must not poison the pool: drop it so the next
   // request reconnects cleanly instead of reusing a dead client.
   if(/TIMEOUT|CONNECTION|NETWORK|ECONN|socket|disconnect/i.test(String(err?.message||err?.errorMessage||'')))this.evictClient(session);
   throw err;
  }finally{e.refs--;if(e.refs<=0&&this.pool.get(key)===e){e.timer=setTimeout(()=>this.evictClient(session),600000);e.timer.unref?.()}}
 }
 async verifiedSelf(c){const u=await c.getMe();return {id:text(u?.id),phone:typeof u?.phone==='string'&&/^[1-9][0-9]{6,14}$/.test(u.phone)?u.phone:null,name:[u?.firstName,u?.lastName].filter(x=>typeof x==='string'&&x).join(' ')||'Telegram account',username:typeof u?.username==='string'&&u.username?u.username:null}}
 async cleanupPending(session){const c=this.client(session);try{await c.connect();await c.invoke(new Api.updates.GetState());await c.invoke(new Api.auth.LogOut({}))}catch(e){if(!revoked(e)&&errCode(e)!=='AUTH_KEY_UNREGISTERED')throw e}finally{await c.disconnect().catch(()=>{})}}
 async disconnect(session){try{return await this.withClient(session,c=>c.invoke(new Api.auth.LogOut({})))}finally{this.evictClient(session)}}
 dialog(d){
  const e=d.entity;
  // InputPeer objects are retained only in server-side opaque handles.
  let key='';try{key=String(utils.getPeerId(e||d.inputEntity))}catch{key=String(d.id??'')}
  return {ref:d.inputEntity,key,title:d.title||'Saved Messages',kind:e?.self?'saved':d.isUser?'private':d.isChannel&&!e?.megagroup?'channel':'group',unread:d.unreadCount||0,preview:(text(d.message?.message)||serviceText(d.message,{title:d.title})).slice(0,250),date:date(d.date),protected:!!e?.noforwards,archived:!!d.archived,pinned:!!d.pinned}
 }
 async dialogs(c){
  // Retrieve EVERY conversation: folder 0 (main list, which also contains
  // every custom-folder chat) and folder 1 (archived). No limit is passed,
  // so the iterator paginates internally until Telegram returns no more.
  // Omitting folder (the old behaviour) returns only the main list plus an
  // archive placeholder, silently dropping every archived chat.
  const byKey=new Map();let main=0,archived=0;
  for(const folder of [0,1]){
   const ds=await c.getDialogs({folder});
   for(const d of ds){
    const item=this.dialog(d);if(!item.key)continue;
    if(byKey.has(item.key))continue;
    byKey.set(item.key,item);if(folder===1)archived++;else main++;
   }
  }
  const items=[...byKey.values()].sort((a,b)=>Number(b.pinned&&!b.archived)-Number(a.pinned&&!a.archived)||String(b.date||'').localeCompare(String(a.date||'')));
  return {items,next:null,total:items.length,mainTotal:main,archivedTotal:archived}
 }
 message(m,d){const media=m.media,doc=m.document,photo=m.photo;let kind=null;const sticker=!!doc?.attributes?.some(a=>a.className==='DocumentAttributeSticker'||a.className==='DocumentAttributeCustomEmoji');const protectedMedia=!!(d.protected||m.noforwards||media?.ttlSeconds||m.ttlPeriod||media?.spoiler||media?.className==='MessageMediaPaidMedia');
  if(photo)kind='photo';else if(media?.poll)kind='poll';else if(media?.geo||media?.venue)kind='location';else if(media?.phoneNumber||media?.firstName)kind='contact';else if(media?.game)kind='game';else if(media?.invoice)kind='invoice';else if(media?.webpage)kind='link';else if(doc){const attrs=doc.attributes||[];kind=attrs.some(a=>a.voice)?'voice':doc.mimeType?.startsWith('video/')?'video':doc.mimeType?.startsWith('audio/')?'audio':/^image\/(jpeg|png|webp|gif)$/i.test(doc.mimeType||'')?'photo':'document'}
  return {ref:m.id,text:text(m.message)||(kind==='poll'?text(media.poll?.question?.text||media.poll?.question):kind==='location'?text(media.venue?.title||media.venue?.address):kind==='contact'?[media.firstName,media.lastName].filter(Boolean).join(' '):kind==='game'?text(media.game?.title):kind==='invoice'?text(media.title):kind==='link'?text(media.webpage?.title||media.webpage?.url):serviceText(m,d)),date:date(m.date),...(m.action?{service:true}:{}),sender:text(m.sender?.firstName||m.postAuthor||''),outgoing:!!m.out,media:kind?{kind,name:doc?.attributes?.find(a=>a.fileName)?.fileName||(photo?'photo.jpg':kind),size:Number(doc?.size||photoSize(photo)||0),mime:doc?.mimeType||(photo?'image/jpeg':'application/octet-stream'),protected:protectedMedia,sticker,ref:m.id,key:mediaKey(photo,doc),...photoDims(photo)}:undefined}
 }
 async messages(c,d,{offset=0,limit=30,q='',reverse=false,dayStart,dayEnd}){const isDay=dayStart!==undefined&&dayEnd!==undefined;
  const opts={limit:limit+1,offsetId:offset,...(reverse?{reverse:true}:{}),...(isDay&&!offset?{offsetDate:dayEnd}:{})};
  if(q)opts.search=q;const ms=await c.getMessages(d.ref,opts);
  const raw=ms.slice(0,limit);
  if(isDay){
    const within=raw.filter(m=>Number(m.date)>=dayStart&&Number(m.date)<dayEnd);
    const crossedStart=raw.some(m=>Number(m.date)<dayStart),more=ms.length>limit&&!crossedStart&&Number(ms[limit]?.date)>=dayStart;
    // Only selected-day records are sent; the cursor remains opaque and day-scoped.
    return {items:within.map(m=>this.message(m,d)),next:more?raw.at(-1)?.id:null}
  }
  const items=raw.map(m=>this.message(m,d));if(!offset&&!q&&!reverse&&items.length){await c.markAsRead(d.ref,undefined,{maxId:items[0].ref})}return {items,next:ms.length>limit?items.at(-1)?.ref:null,total:Number.isSafeInteger(ms.total)?ms.total:null}
 }
 // Calendar metadata only. Sparse date probes skip every empty day without reading full histories.
 async calendarBounds(c,d){const [newestRows,oldestRows]=await Promise.all([c.getMessages(d.ref,{limit:1}),c.getMessages(d.ref,{limit:1,reverse:true})]);const newest=newestRows[0],oldest=oldestRows[0];if(!newest&&!oldest)return {first:null,last:null};const first=Number(oldest?.date),last=Number(newest?.date);if(!Number.isInteger(first)||!Number.isInteger(last)||first<0||last<first)throw Error('Calendar dates unavailable');return {first,last}}
 async calendarMonth(c,d,{edges,before,signal}){
  const mid=Math.floor((edges.length-1)/2),lower=[edges[0],edges[mid]],upper=[edges[mid],edges.at(-1)];
  const state=Array.isArray(before)?before:upper;const lanes=await Promise.all([0,1].map(async lane=>{
    const days=[];let cursor=state[lane],retryRequired=false;
    // Two independent bounded date sections share one connected Telegram client.
    for(let probe=0;probe<2&&cursor>lower[lane]&&!signal?.aborted;probe++){
      try{const m=(await c.getMessages(d.ref,{limit:1,offsetDate:cursor}))[0];if(signal?.aborted)break;if(!m){cursor=lower[lane];break}let stamp=Number(m.date);
       // A date-boundary message must not make an entire month appear empty.
       if(stamp===cursor&&m.id){const older=(await c.getMessages(d.ref,{limit:1,offsetDate:cursor,offsetId:m.id}))[0];if(!older){cursor=lower[lane];break}stamp=Number(older.date)}
       if(!Number.isInteger(stamp)||stamp>=cursor)throw Error('Calendar boundary could not be confirmed');
       if(stamp<lower[lane]){cursor=lower[lane];break}const index=edges.findIndex((edge,i)=>i<edges.length-1&&stamp>=edge&&stamp<edges[i+1]);if(index<0||edges[index]<lower[lane])throw Error('Calendar date unavailable');days.push(index+1);cursor=edges[index];
      }catch{retryRequired=true;break}
    }
    return {days,cursor,retryRequired};
  }));
  const days=lanes.flatMap(x=>x.days).sort((a,b)=>b-a),next=lanes.map(x=>x.cursor);
  return {days,next:next.some((value,i)=>value>lower[i])&&!signal?.aborted?next:null,retryRequired:lanes.some(x=>x.retryRequired)};
 }
 async search(c,{q,offset=0,limit=30,kind}){
  const filtros={photo:Api.InputMessagesFilterPhotos,video:Api.InputMessagesFilterVideo,audio:Api.InputMessagesFilterMusic,voice:Api.InputMessagesFilterVoice,document:Api.InputMessagesFilterDocument,all:Api.InputMessagesFilterEmpty};
  const filter=new (filtros[kind]||Api.InputMessagesFilterEmpty)();
  const r=await c.invoke(new Api.messages.SearchGlobal({q:q||'',filter,minDate:0,maxDate:0,offsetRate:offset?.rate||0,offsetPeer:offset?.peer||new Api.InputPeerEmpty(),offsetId:offset?.id||0,limit}));
  const entities=new Map([...(r.users||[]),...(r.chats||[])].map(e=>[utils.getPeerId(e),e]));
  const items=[];let last=null;
  for(const m of r.messages||[]){
    if(!m.peerId)continue;const e=entities.get(utils.getPeerId(m.peerId));if(!e)continue;
    let ref;try{ref=utils.getInputPeer(e)}catch{continue}
    last={peer:ref,id:m.id,rate:r.nextRate||0};
    const d={ref,title:e.self?'Saved Messages':utils.getDisplayName(e),kind:e.self?'saved':e instanceof Api.User?'private':e.megagroup||e instanceof Api.Chat?'group':'channel',protected:!!e.noforwards};
    const x=this.message(m,d);if(kind&&(!x.media||(kind!=='all'&&x.media.kind!==kind)))continue;
    items.push({...x,dialog:d});
  }
  // Telegram controls the cursor. Even a page with no media may have a next
  // cursor: the UI can ask for the next page rather than scanning unboundedly.
  return {items,next:last&&r.messages.length>=limit&&r.nextRate!=null?last:null}
 }
 async media(c,d,id,{inline=false}={}){
  const fresh=await c.getEntity(d.ref);const m=(await c.getMessages(d.ref,{ids:[id]}))[0];if(!m)return null;
  const x=this.message(m,{...d,protected:!!fresh.noforwards});if(!x.media||x.media.protected)return null;
  // Photos require Telegram's photo-aware downloader, not the generic file iterator.
  // For inline viewing select a bounded thumbnail; full-size photos still require a click.
  if(m.photo){
    const sizes=photoSizes(m.photo).map(x=>({...x,area:x.w*x.h})).filter(x=>Number.isSafeInteger(x.size)&&x.size>0&&x.area>0);
    sizes.sort((a,b)=>b.area-a.area||b.size-a.size);
    const max=inline?768*1024:12*1024*1024;
    // PhotoSizeProgressive renditions download as empty buffers through
    // GramJS (verified live: every progressive thumb returned 0 bytes,
    // which is why previews showed unavailable). Prefer plain PhotoSize
    // renditions, and fall through candidates until one returns bytes.
    const plain=sizes.filter(x=>x.s.className!=='PhotoSizeProgressive');
    const pool=plain.length?plain:sizes;
    let candidates;
    if(inline){
      const sharp=[...pool].reverse().find(x=>x.w>=640&&x.size<=max);
      candidates=[sharp,...pool.filter(x=>x.size<=max)].filter(Boolean);
    }else candidates=pool.filter(x=>x.size<=max);
    candidates=[...new Map(candidates.map(x=>[x.s.type,x])).values()];
    if(!candidates.length)throw Object.assign(Error('Photo size unavailable or too large'),{status:413});
    for(const chosen of candidates){
      const bytes=await c.downloadMedia(m,{thumb:chosen.s}).catch(()=>null);
      if(Buffer.isBuffer(bytes)&&bytes.length&&bytes.length<=max)
        return {...x.media,name:'photo.jpg',mime:'image/jpeg',size:bytes.length,width:chosen.w,height:chosen.h,bytes};
    }
    return null;
  }
  const info=utils.getFileInfo(m.media),size=Number(info.size);
  if(!Number.isSafeInteger(size)||size<1||size>4*1024**3)throw Object.assign(Error('Unsupported or oversized attachment'),{status:413});
  // Image documents preview from memory so the server cache can hold them;
  // streaming them per scroll was needlessly slow.
  if(inline&&x.media.kind==='photo'&&size<=12*1024*1024){const bytes=await c.downloadMedia(m,{});if(Buffer.isBuffer(bytes)&&bytes.length&&bytes.length<=12*1024*1024)return {...x.media,size:bytes.length,bytes}}
  return {...x.media,size,stream:async function*(start,end){
    const chunkSize=256*1024;let remaining=end-start+1;
    const iter=c.iterDownload(m,{offset:bigInt(start),requestSize:chunkSize,limit:remaining,dcId:info.dcId});
    try{for await(const chunk of iter){if(!Buffer.isBuffer(chunk)||!chunk.length)break;const slice=chunk.subarray(0,remaining);remaining-=slice.length;yield slice;if(!remaining)break}if(remaining)throw Error('Incomplete media stream')}finally{await iter.return?.().catch(()=>{})}
  }};

 }
}
