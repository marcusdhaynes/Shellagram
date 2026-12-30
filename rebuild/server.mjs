import {createServer as httpServer} from 'node:http';
import {createReadStream,statSync,realpathSync} from 'node:fs';
import {resolve,extname,sep} from 'node:path';
import {timingSafeEqual,createHash} from 'node:crypto';
import {Store,token,keyFromEnv} from './store.mjs';
import {peerKey} from './telegram.mjs';
export {Store,keyFromEnv};
const safeError=(status,message)=>Object.assign(Error(message),{status});
const equal=(a,b)=>typeof a==='string'&&typeof b==='string'&&Buffer.byteLength(a)===Buffer.byteLength(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const cookie='__Host-shellagram';
const getSid=req=>(req.headers.cookie||'').split(';').map(s=>s.trim()).find(s=>s.startsWith(cookie+'='))?.slice(cookie.length+1);
const setCookie=(res,sid,maxAge)=>{const old=res.getHeader('Set-Cookie');res.setHeader('Set-Cookie',[...(Array.isArray(old)?old:old?[String(old)]:[]),cookie+'='+sid+'; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age='+maxAge])};
const json=(res,status,obj)=>{res.writeHead(status,{'Content-Type':'application/json; charset=utf-8'});res.end(JSON.stringify(obj))};
const body=async req=>{if(req.headers['content-type']?.split(';')[0]!=='application/json')throw safeError(415,'JSON required');let n=0,parts=[];for await(const chunk of req){n+=chunk.length;if(n>8192)throw safeError(413,'Request too large');parts.push(chunk)}try{return JSON.parse(Buffer.concat(parts))}catch{throw safeError(400,'Invalid JSON')}};
const cleanUser=u=>{if(!u||typeof u.id!=='string'||!u.id||u.id.length>256)throw safeError(401,'Invalid account');if(u.telegramId!=null&&!/^\d{1,24}$/.test(String(u.telegramId)))throw safeError(401,'Invalid identity');return {...u,id:u.id,name:String(u.name||'Somniel user').slice(0,100),telegramId:u.telegramId==null?undefined:String(u.telegramId)}};
const bounded=(v,max=200)=>{if(v==null)return '';if(typeof v!=='string'||v.length>max)throw safeError(400,'Invalid input');return v};
export function createServer({store,telegram,origin,publicDir,authHandler,revalidateSession,flowTtlMs=180000,handleTtlMs=900000,allowHttpForTests=false,phoneAdminUid=null,ownerReadMode=null}){
 if(!allowHttpForTests&&!origin?.startsWith('https://'))throw Error('HTTPS origin required');const flows=new Map(),handles=new Map(),busy=new Set(),limits=new Map(),mediaCache=new Map();let stopping=false,mediaCacheBytes=0;const MEDIA_CACHE_MAX=128*1024*1024;
 if(ownerReadMode!==null&&(!ownerReadMode||typeof ownerReadMode.sessionForRequest!=='function'||typeof ownerReadMode.withRead!=='function'))throw Error('Owner read mode requires verified session and internal reader');
 const ownerRoute=path=>path==='/api/dialogs'||path==='/api/search'||path==='/api/files'||/^\/api\/dialogs\/[\w-]{43}\/(?:messages|calendar-bounds|calendar-month)$/.test(path)||/^\/api\/media\/[\w-]{43}$/.test(path);
 const cap=(uid,kind,obj)=>{if(handles.size>=40000)throw safeError(503,'Too many open references');const id=token();handles.set(id,{uid,kind,obj,expires:Date.now()+handleTtlMs});return id};
 const lookup=(uid,id,kind)=>{const h=handles.get(id);if(!h||h.uid!==uid||h.kind!==kind||h.expires<Date.now())throw safeError(404,'Not found; refresh the list');h.expires=Date.now()+handleTtlMs;return h.obj};
 const putMediaCache=(key,media)=>{if(!Buffer.isBuffer(media?.bytes)||media.bytes.length>16*1024*1024||mediaCache.has(key))return;
  while(mediaCacheBytes+media.bytes.length>MEDIA_CACHE_MAX&&mediaCache.size){const k=mediaCache.keys().next().value;mediaCacheBytes-=mediaCache.get(k).bytes.length;mediaCache.delete(k)}
  mediaCache.set(key,{...media});mediaCacheBytes+=media.bytes.length};
 const warming=new Set();
 // Warm preview cache for a page of history in the background so pictures
 // are already in memory when scrolled to. Bounded and deduped.
 const warmMedia=(uid,session,dialog,items,fetchMedia)=>{
  let queued=0;
  for(const m of items){
   if(queued>=12)break;
   if(m.media?.kind!=='photo'||m.media.protected)continue;
   const key=uid+'|'+peerKey(dialog.ref)+'|'+m.ref+'|preview';
   if(mediaCache.has(key)||warming.has(key))continue;
   warming.add(key);queued++;
   void (async()=>{try{const media=await fetchMedia(dialog,m.ref);if(media&&!media.protected)putMediaCache(key,media)}catch{}finally{warming.delete(key)}})();
  }
 };
 const invalidate=uid=>{for(const [id,h] of handles)if(h.uid===uid)handles.delete(id)};
 const cancel=f=>{f.controller.abort();f.passwordReject?.(Error('Cancelled'));f.qrDataUrl=undefined;f.state='cancelled';flows.delete(f.flowId)};
 let cleaning=false;
 const cleanPending=async()=>{if(ownerReadMode||cleaning||stopping||!telegram.configured||typeof telegram.cleanupPending!=='function')return;cleaning=true;try{for(const row of store.pendingDue()){if(flows.has(row.id))continue;try{await telegram.cleanupPending(row.session);store.pendingDelete(row.id)}catch{store.pendingSet(row.id,{uid:row.uid,session:row.session},Date.now()+60000)}}}finally{cleaning=false}};
 const timer=setInterval(()=>{void cleanPending().catch(()=>{});const now=Date.now();for(const f of flows.values())if(f.expiresAt<now)cancel(f);for(const [k,h]of handles)if(h.expires<now)handles.delete(k);for(const[k,v]of limits)if(v.until<now)limits.delete(k)},1000);timer.unref();
 const rate=(key,max)=>{let v=limits.get(key),now=Date.now();if(!v||v.until<now){v={until:now+60000,count:0};limits.set(key,v)}if(++v.count>max)throw safeError(429,'Please slow down')};
 function flowView(f){return {flowId:f.flowId,state:f.state,...(f.state==='qr'&&f.qrExpiresAt>Date.now()?{qrDataUrl:f.qrDataUrl}:{}),expiresAt:f.expiresAt}}
 const page=(uid,url,route)=>{const cursor=url.searchParams.get('cursor'),limit=Number(url.searchParams.get('limit')||30);if(!Number.isInteger(limit)||limit<1||limit>50)throw safeError(400,'Invalid page size');return {offset:cursor?lookup(uid,cursor,'cursor:'+route):0,limit}};
 const outputPage=(uid,route,items,next)=>({items,nextCursor:next!=null?cap(uid,'cursor:'+route,next):null});
 function dialogView(uid,d){return {id:cap(uid,'dialog',d),key:d.key?createHash('sha256').update(uid+':'+d.key).digest('base64url'):undefined,title:d.title,kind:d.kind,unread:d.unread,preview:d.preview,date:d.date,archived:!!d.archived,pinned:!!d.pinned}}
 function messageView(uid,m,d){const id=cap(uid,'message',{dialog:d,id:m.ref});let media;
  if(m.media){const {ref,...fields}=m.media;media={...fields};if(!media.protected){media.downloadUrl='/api/media/'+id+'?download=1';if(['photo','audio','voice','video'].includes(media.kind))media.previewUrl='/api/media/'+id+(media.kind==='photo'?'?preview=1':'')}}
  return {id,ref:m.ref,text:m.text,date:m.date,sender:m.sender,outgoing:m.outgoing,...(m.service?{service:true}:{}),...(media?{media}:{})};
 }
 async function withLegacyAccount(uid,fn){if(!telegram.configured)throw safeError(503,'Telegram developer configuration is pending');const account=store.get(uid);if(!account)throw safeError(409,'Connect Telegram first');if(busy.has(uid))throw safeError(429,'Another Telegram request is active');busy.add(uid);try{return await telegram.withClient(account.session,fn)}catch(e){if(e.expired){store.delete(uid);invalidate(uid)}throw e}finally{busy.delete(uid)}}
 const server=httpServer(async(req,res)=>{
  res.setHeader('Cache-Control','no-store');res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('X-Frame-Options','DENY');res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; media-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");if(!allowHttpForTests)res.setHeader('Strict-Transport-Security','max-age=31536000');
  try{
   if(stopping)throw safeError(503,'Server restarting');
   const url=new URL(req.url,origin),path=url.pathname,method=req.method;if(url.origin!==origin)throw safeError(400,'Invalid target');
   const sid=ownerReadMode?null:getSid(req);const browserId=sid?createHash('sha256').update(sid).digest('hex'):null;
   let session=ownerReadMode?await ownerReadMode.sessionForRequest(req):store.read(sid);
   if(ownerReadMode){
    if(method!=='GET'||!ownerRoute(path))throw safeError(404,'Not found');
    if(!session||!session.user||typeof session.user.id!=='string'||typeof session.scope!=='string'||!/^[-\w]{43,128}$/.test(session.scope))throw safeError(401,'Sign in with Somniel');
   }
   const withAccount=(uid,fn)=>ownerReadMode?ownerReadMode.withRead(session,fn,{abort:()=>res.destroy()}):withLegacyAccount(uid,fn);
   if(!ownerReadMode&&session&&session.user.telegramId){const linked=store.get(session.user.id);if(linked&&String(linked.account.id)!==session.user.telegramId&&path!=='/api/logout'&&path!=='/api/telegram/disconnect')throw safeError(409,'Telegram account does not match verified Somniel identity');}
   if(!ownerReadMode&&session&&revalidateSession){const verified=await revalidateSession(session.user);if(!verified||verified.id!==session.user.id){for(const f of flows.values())if(f.browserId===browserId&&f.state!=='connected')cancel(f);store.clear(sid);setCookie(res,'',0);session=null}}
   const cancelBrowserFlows=()=>{for(const f of flows.values())if(f.browserId===browserId&&f.state!=='connected')cancel(f)};
   const issueSession=user=>{const u=cleanUser(user),linked=store.get(u.id);if(linked&&u.telegramId&&String(linked.account.id)!==u.telegramId){store.deactivateVault(u.id);store.deactivatePhone(u.id)}else{store.activateVault(u.id);if(linked?.verifiedPhone){if(store.phoneMasterEnabled()){if(linked.phoneDerivedConsent)store.activateDerivedPhone(u.id,linked.verifiedPhone)}else store.activatePhone(u.id,linked.verifiedPhone)}}cancelBrowserFlows();store.clear(sid);const v=store.issue(u);setCookie(res,v.sid,43200);return {id:u.id,name:u.name}};
   const clearSession=()=>{cancelBrowserFlows();store.clear(sid);setCookie(res,'',0)};
   if(path.startsWith('/auth/')||path==='/api/login'||path==='/api/login/callback'){
    if(!authHandler)throw safeError(503,'Somniel Login configuration pending');
    if(!['GET','POST'].includes(method))throw safeError(405,'Method not allowed');
    if(method==='POST'&&req.headers.origin!==origin)throw safeError(403,'Origin rejected');
    rate('auth:'+req.socket.remoteAddress,40);
    return await authHandler({request:req,response:res,url,issueSession,readSession:()=>session?.user??null,clearSession});
   }
   if(path==='/api/access/unlock'&&method==='POST'){
    if(req.headers.origin!==origin)throw safeError(403,'Origin rejected');if(session)throw safeError(409,'Already signed in');
    rate('tablet-access-unlock',10);const input=await body(req),grant=store.authenticateAccess(input?.code);if(!grant)throw safeError(401,'Invalid access code');
    if(grant.phoneDigest){const current=store.get(grant.uid);let own;try{own=await withAccount(grant.uid,c=>telegram.verifiedSelf(c))}catch{throw safeError(401,'Phone authorization unavailable')}if(!own?.phone||String(own.id)!==String(current?.account.id)||store.phoneDigest(own.phone)!==grant.phoneDigest||!store.phoneGrantValid(grant.uid,grant.version)){store.deactivatePhone(grant.uid);throw safeError(401,'Phone authorization unavailable')}}
    const accessUser={id:grant.uid,name:'Tablet access'};const v=store.issue(accessUser,grant.version);setCookie(res,v.sid,43200);return json(res,200,{ok:true});
   }
   if(path==='/api/me'&&method==='GET'){const user=session?.user,account=user&&store.get(user.id);return json(res,200,{user:user?{id:user.id,name:user.name}:null,telegram:{connected:!!account,...(account?{account:account.account}:{})},...(session?{csrf:session.csrf,tabletAccess:!!session.access,...(!session.access?{vault:store.vaultStatus(user.id),phoneAdmin:!!phoneAdminUid&&user.id===phoneAdminUid,phoneApprovalCount:user.id===phoneAdminUid?store.phoneApprovalCount():undefined}:{})}:{}),configured:!!telegram.configured,phoneMasterEnabled:store.phoneMasterEnabled()})}
   if(!path.startsWith('/api/')){
    if(method!=='GET'||!publicDir)throw safeError(404,'Not found');
    const root=realpathSync(publicDir),target=realpathSync(resolve(root,'.'+(path==='/'?'/index.html':path)));if(!target.startsWith(root+sep)||!statSync(target).isFile())throw safeError(404,'Not found');
    const types={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.mjs':'text/javascript; charset=utf-8','.svg':'image/svg+xml','.png':'image/png','.webp':'image/webp'};
    res.writeHead(200,{'Content-Type':types[extname(target)]||'application/octet-stream'});return createReadStream(target).pipe(res)
   }
   if(!session)throw safeError(401,'Sign in with Somniel');const user=session.user,uid=ownerReadMode?session.scope:user.id;rate('api:'+uid,path.startsWith('/api/media/')?3000:600);
   if(!['GET','HEAD'].includes(method)&&(!equal(req.headers['x-csrf-token'],session.csrf)||req.headers.origin!==origin))throw safeError(403,'CSRF or origin rejected');
   if(path==='/api/logout'&&method==='POST'){clearSession();return json(res,200,{ok:true})}
   if(session.access&&(!['GET','HEAD'].includes(method)||path.startsWith('/api/telegram/')||path.startsWith('/api/access/')))throw safeError(403,'Tablet access is read-only');
   if(path==='/api/access/phone/passphrase'&&method==='GET'){if(!store.phoneMasterEnabled())throw safeError(409,'Private master key not configured');const linked=store.get(uid);if(!linked?.phoneDerivedConsent||!linked.verifiedPhone)throw safeError(403,'This account has not authorized private phone access');const code=store.derivedPhoneCode(linked.verifiedPhone),grant=code&&store.authenticateAccess(code);if(!grant||grant.uid!==uid||!store.phoneGrantValid(uid,grant.version))throw safeError(409,'Private phone access is not active for this account');return json(res,200,{passphrase:code,phone:linked.verifiedPhone})}
   if(path==='/api/access/phone/master'&&method==='POST'){if(!phoneAdminUid||uid!==phoneAdminUid)throw safeError(403,'Not authorized');if(store.phoneMasterEnabled())throw safeError(409,'The private key is already configured and locked');rate('phone-master:'+uid,4);const data=await body(req);if(data?.consent!==true||typeof data.key!=='string'||! /^[a-f0-9]{64}$/i.test(data.key))throw safeError(400,'Enter the private 64-character hexadecimal key');if(!store.get(uid)||typeof telegram.verifiedSelf!=='function')throw safeError(409,'Connect Telegram first');let self;try{self=await withAccount(uid,c=>telegram.verifiedSelf(c))}catch{throw safeError(409,'Telegram self verification unavailable; retry')}if(!store.configurePhoneMaster(uid,data.key,self))throw safeError(409,'Could not verify your Telegram account phone');return json(res,200,{ok:true,configured:true})}
   if(path==='/api/access/phone/master/revoke'&&method==='POST'){if(!phoneAdminUid||uid!==phoneAdminUid)throw safeError(403,'Not authorized');store.revokePhoneMaster();return json(res,200,{ok:true})}
   if(path==='/api/access/phone/approve'&&method==='POST'){if(store.phoneMasterEnabled())throw safeError(409,'Automatic private key mode is active');if(!phoneAdminUid||uid!==phoneAdminUid)throw safeError(403,'Not authorized');rate('phone-approval:'+uid,10);const data=await body(req);if(data?.consent!==true)throw safeError(400,'Owner consent required');const phone=typeof data.phone==='string'?data.phone.replace(/[^0-9]/g,''):'';try{if(!store.approvePhone(phone,data.code))throw Error('Invalid')}catch{throw safeError(400,'Invalid phone number or code, or code already used')}let active=false;if(store.get(uid)&&typeof telegram.verifiedSelf==='function'){try{const self=await withAccount(uid,c=>telegram.verifiedSelf(c));if(self?.phone===phone)active=store.rememberVerifiedPhone(uid,self.phone,self.id)}catch{/* Future ordinary authorization activates the approved number. */}}return json(res,200,{ok:true,active,count:store.phoneApprovalCount()})}
   if(path==='/api/access/phone/revoke'&&method==='POST'){if(!phoneAdminUid||uid!==phoneAdminUid)throw safeError(403,'Not authorized');const data=await body(req);if(typeof data.phone!=='string'||!store.revokePhone(data.phone.replace(/[^0-9]/g,'')))throw safeError(400,'Invalid phone number');return json(res,200,{ok:true,count:store.phoneApprovalCount()})}
   if(path==='/api/access/create'&&method==='POST'){const input=await body(req);if(input?.consent!==true)throw safeError(400,'Explicit owner consent required');if(!store.get(uid))throw safeError(409,'Connect Telegram first');rate('tablet-access-create:'+uid,3);const code=store.createAccess(uid);if(!code)throw safeError(403,'Only the vault owner can set its passphrase');return json(res,200,{code})}
   if(path==='/api/access/invite'&&method==='POST'){rate('vault-invite:'+uid,3);const code=store.createInvite(uid);if(!code)throw safeError(403,'Only the vault owner can invite an account');return json(res,200,{code})}
   if(path==='/api/access/join'&&method==='POST'){rate('vault-join:'+uid,5);const input=await body(req);if(input?.consent!==true)throw safeError(400,'Explicit account consent required');if(!store.joinVault(uid,input.code))throw safeError(400,'Invalid or expired invitation, or account already linked');return json(res,200,{ok:true})}
   if(path==='/api/access/revoke'&&method==='POST'){store.revokeAccess(uid);return json(res,200,{ok:true})}
   if(path==='/api/telegram/connect'&&method==='POST'){
    const data=await body(req);if(data?.consent!==true)throw safeError(400,'Explicit Telegram consent required');if(!telegram.configured)throw safeError(503,'Telegram developer configuration pending');
    if(store.get(uid))throw safeError(409,'Already connected');rate('connect:'+uid,4);
    const prior=[...flows.values()].find(f=>f.uid===uid);if(prior&&prior.state!=='cancelled'&&prior.state!=='failed'){if(prior.browserId!==browserId)throw safeError(409,'Authorization is open on another browser');return json(res,200,flowView(prior))}
    if(flows.size>=100)throw safeError(503,'Too many pending authorizations');
    const f={uid,browserId,phoneDerivedConsent:store.phoneMasterEnabled()&&data.phoneDerivedConsent===true,flowId:token(),controller:new AbortController(),state:'pending',expiresAt:Date.now()+flowTtlMs};flows.set(f.flowId,f);
    const onPassword=()=>new Promise((resolve,reject)=>{if(f.controller.signal.aborted)return reject(Error('Cancelled'));f.state='password';f.qrDataUrl=undefined;f.passwordResolve=resolve;f.passwordReject=reject});
    void Promise.resolve().then(()=>telegram.authorize({signal:f.controller.signal,onPendingSession:(pendingSession,expires)=>{if(pendingSession){store.pendingSet(f.flowId,{uid,session:pendingSession},Math.max(expires+5000,f.expiresAt+5000))}},onQR:(qr,expires,pendingSession)=>{if(pendingSession){store.pendingSet(f.flowId,{uid,session:pendingSession},Math.max(expires+5000,f.expiresAt+5000))}if(!f.controller.signal.aborted){f.state='qr';f.qrDataUrl=qr;f.qrExpiresAt=expires}},onPassword})).then(async result=>{
      if(f.controller.signal.aborted||flows.get(f.flowId)!==f||f.expiresAt<Date.now()||(user.telegramId&&String(result.account.id)!==user.telegramId)||store.get(uid)){try{await telegram.disconnect(result.session);store.pendingDelete(f.flowId)}catch{store.pendingSet(f.flowId,{uid,session:result.session},Date.now()+5000)}if(!f.controller.signal.aborted){f.state='failed';f.qrDataUrl=undefined}return}
      store.promote(uid,f.flowId,{...result,phoneDerivedConsent:f.phoneDerivedConsent});f.state='connected';f.qrDataUrl=undefined;f.passwordResolve=undefined;f.passwordReject=undefined;
    }).catch(()=>{if(!f.controller.signal.aborted){f.state='failed';f.qrDataUrl=undefined}});
    return json(res,202,flowView(f));
   }
   const fm=path.match(/^\/api\/telegram\/connect\/([\w-]{43})(\/password)?$/);
   if(fm){const f=flows.get(fm[1]);if(!f||f.uid!==uid||f.browserId!==browserId||f.expiresAt<Date.now())throw safeError(404,'Authorization expired');if(!fm[2]&&method==='GET'){if(f.state==='failed')throw safeError(409,'Telegram authorization failed or account mismatch');return json(res,200,flowView(f))}if(!fm[2]&&method==='DELETE'){cancel(f);return json(res,200,{ok:true})}if(fm[2]&&method==='POST'){rate('password:'+uid,4);if(f.state!=='password'||!f.passwordResolve)throw safeError(409,'Password not requested');const data=await body(req);const password=bounded(data?.password,512);if(!password)throw safeError(400,'Password required');const cb=f.passwordResolve;f.passwordResolve=undefined;f.passwordReject=undefined;f.state='pending';cb(password);return json(res,202,flowView(f))}throw safeError(405,'Method not allowed')}
   if(path==='/api/telegram/disconnect'&&method==='POST'){const f=[...flows.values()].find(f=>f.uid===uid);if(f)cancel(f);if(busy.has(uid))throw safeError(429,'Wait for active Telegram request');const current=store.get(uid);if(current){busy.add(uid);try{await telegram.disconnect(current.session)}catch(e){if(!e.expired)throw safeError(503,'Remote revocation unconfirmed; retry or revoke Shellagram in Telegram Devices')}finally{busy.delete(uid)}store.delete(uid);invalidate(uid)}return json(res,200,{ok:true})}
   if(method!=='GET')throw safeError(405,'Method not allowed');
   if(path==='/api/dialogs'){const p=await withAccount(uid,c=>telegram.dialogs(c));return json(res,200,{items:p.items.map(d=>dialogView(uid,d)),nextCursor:null,total:p.total??p.items.length,mainTotal:p.mainTotal??null,archivedTotal:p.archivedTotal??null})}
   const cm=path.match(/^\/api\/dialogs\/([\w-]{43})\/calendar-(bounds|month)$/);
   if(cm){
    const d=lookup(uid,cm[1],'dialog');rate('calendar:'+uid,30);
    if(cm[2]==='bounds'){const result=await withAccount(uid,c=>telegram.calendarBounds(c,d));return json(res,200,{first:result.first,last:result.last})}
    const raw=url.searchParams.get('edges')||'';if(raw.length>400||!/^\d{1,10}(?:,\d{1,10}){27,31}$/.test(raw))throw safeError(400,'Invalid calendar month');
    const edges=raw.split(',').map(Number);if(edges.some((v,i)=>!Number.isSafeInteger(v)||v<0||v>2147483647||(i&&(v-edges[i-1]<21*3600||v-edges[i-1]>27*3600))))throw safeError(400,'Invalid calendar boundaries');
    const cursor=url.searchParams.get('cursor'),route='calendar:'+cm[1]+':'+raw,mid=Math.floor((edges.length-1)/2),before=cursor?lookup(uid,cursor,route):[edges[mid],edges.at(-1)];
    if(!Array.isArray(before)||before.length!==2||!before.every(v=>edges.includes(v))||before[0]<edges[0]||before[0]>edges[mid]||before[1]<edges[mid]||before[1]>edges.at(-1)||(before[0]===edges[0]&&before[1]===edges[mid]))throw safeError(400,'Invalid calendar cursor');
    const controller=new AbortController();const onClose=()=>controller.abort();res.once('close',onClose);
    try{const result=await withAccount(uid,c=>telegram.calendarMonth(c,d,{edges,before,signal:controller.signal}));if(controller.signal.aborted||res.destroyed)return;return json(res,200,{days:result.days,nextCursor:result.next!=null?cap(uid,route,result.next):null,retryRequired:result.retryRequired===true})}finally{res.off('close',onClose)}
   }
   const dm=path.match(/^\/api\/dialogs\/([\w-]{43})\/messages$/);
   if(dm){const d=lookup(uid,dm[1],'dialog'),q=bounded(url.searchParams.get('q')),direction=url.searchParams.get('direction')||'latest';if(!['oldest','latest'].includes(direction)||(q&&direction==='oldest'))throw safeError(400,'Invalid history direction');const rawStart=url.searchParams.get('dayStart'),rawEnd=url.searchParams.get('dayEnd');let dayStart,dayEnd;if(rawStart!==null||rawEnd!==null){if(q||direction!=='latest'||!/^\d{1,10}$/.test(rawStart||'')||!/^\d{1,10}$/.test(rawEnd||''))throw safeError(400,'Invalid calendar day');dayStart=Number(rawStart);dayEnd=Number(rawEnd);if(!Number.isSafeInteger(dayStart)||!Number.isSafeInteger(dayEnd)||dayStart<0||dayEnd>2147483647||dayEnd-dayStart<21*3600||dayEnd-dayStart>27*3600)throw safeError(400,'Invalid calendar day')}
 const route=dayStart!==undefined?path+':day:'+dayStart+':'+dayEnd:path+':'+direction+':'+q,opts={...page(uid,url,route),q,reverse:direction==='oldest',...(dayStart!==undefined?{dayStart,dayEnd}:{})};const p=await withAccount(uid,c=>telegram.messages(c,d,opts));warmMedia(uid,session,d,p.items,(dialog,id)=>withAccount(uid,c=>telegram.media(c,dialog,id,{inline:true})));return json(res,200,{...outputPage(uid,route,p.items.map(m=>messageView(uid,m,d)),p.next),total:p.total??null})}
   if(path==='/api/search'||path==='/api/files'){const q=bounded(url.searchParams.get('q')),kind=path.endsWith('/files')?bounded(url.searchParams.get('kind')||'all',20):undefined;if(path.endsWith('/search')&&!q)throw safeError(400,'Search term required');if(kind&&!['all','photo','video','audio','voice','document'].includes(kind))throw safeError(400,'Invalid category');const route=path+':'+q+':'+kind,p=await withAccount(uid,c=>telegram.search(c,{...page(uid,url,route),q,kind}));return json(res,200,outputPage(uid,route,p.items.map(m=>({...messageView(uid,m,m.dialog),dialogId:cap(uid,'dialog',m.dialog),dialogTitle:m.dialog.title})),p.next))}
   const mm=path.match(/^\/api\/media\/([\w-]{43})$/);
   if(mm){const {dialog,id}=lookup(uid,mm[1],'message');
    const inline=url.searchParams.get('preview')==='1';
    // Server-side media cache: a photo already fetched for this account is
    // served from memory with no Telegram round trip and no read-slot use,
    // so scrolling back over pictures is instant.
    const cacheKey=uid+'|'+peerKey(dialog.ref)+'|'+id+'|'+(inline?'preview':'full');
    const cached=mediaCache.get(cacheKey);
    const serveMedia=async media=>{
      if(!media||media.protected)throw safeError(404,'Unavailable or protected media');
      if(!media||media.protected)throw safeError(404,'Unavailable or protected media');
      const size=media.size||media.bytes?.length;
      if(!Number.isSafeInteger(size)||size<1||size>4*1024**3||(inline&&size>12*1024*1024))throw safeError(413,'Media size limit');
      let start=0,end=size-1,partial=false;
      const range=req.headers.range;
      if(range){const m=/^bytes=(\d*)-(\d*)$/.exec(range);if(!m||(!m[1]&&!m[2])){res.writeHead(416,{'Content-Range':'bytes */'+size});return res.end()}
       if(!m[1]){const suffix=Number(m[2]);start=Math.max(0,size-suffix)}else{start=Number(m[1]);if(m[2])end=Math.min(size-1,Number(m[2]))}
       if(!Number.isSafeInteger(start)||!Number.isSafeInteger(end)||start<0||end<start||start>=size){res.writeHead(416,{'Content-Range':'bytes */'+size});return res.end()}partial=true}
      const mime=/^(image\/(jpeg|png|webp|gif)|audio\/(mpeg|ogg|mp4|wav)|video\/(mp4|webm))$/.test(media.mime)?media.mime:'application/octet-stream';
      const name=String(media.name||'file').replace(/[^\w. -]/g,'_').slice(0,120)||'file';
      const download=url.searchParams.get('download')==='1'||mime==='application/octet-stream';
      const etag=Buffer.isBuffer(media.bytes)?'"'+createHash('sha256').update(media.bytes).digest('base64url').slice(0,32)+'"':null;
      if(etag&&req.headers['if-none-match']===etag){res.writeHead(304,{'ETag':etag,'Cache-Control':'private, max-age=86400'});return res.end()}
      res.writeHead(partial?206:200,{'Content-Type':mime,'Content-Length':end-start+1,'Content-Disposition':(download?'attachment':'inline')+'; filename="'+name+'"','Cross-Origin-Resource-Policy':'same-origin','Accept-Ranges':'bytes','Cache-Control':'private, max-age=86400',...(etag?{'ETag':etag}:{}),...(partial?{'Content-Range':'bytes '+start+'-'+end+'/'+size}:{})});
      if(Buffer.isBuffer(media.bytes)){
        if(!mediaCache.has(cacheKey))putMediaCache(cacheKey,media);
        else{const hit=mediaCache.get(cacheKey);mediaCache.delete(cacheKey);mediaCache.set(cacheKey,hit)}
        return res.end(media.bytes.subarray(start,end+1));
      }
      if(typeof media.stream!=='function')throw Error('Media stream unavailable');
      const deadline=setTimeout(()=>res.destroy(),15*60_000);deadline.unref();
      try{let sent=0;for await(const chunk of media.stream(start,end)){if(res.destroyed)break;if(!Buffer.isBuffer(chunk)||sent+chunk.length>end-start+1)throw Error('Invalid stream size');sent+=chunk.length;if(!res.write(chunk)){await new Promise((resolve,reject)=>{const close=()=>{res.off('drain',drain);reject(Error('Media request closed'))};const drain=()=>{res.off('close',close);resolve()};res.once('close',close);res.once('drain',drain)})}}if(!res.destroyed){if(sent!==end-start+1)throw Error('Incomplete download');res.end()}}finally{clearTimeout(deadline)}
    };
    if(cached)return await serveMedia(cached);
    return await withAccount(uid,async c=>serveMedia(await telegram.media(c,dialog,id,{inline})))}

   throw safeError(404,'Not found');
  }catch(e){if(res.headersSent)return res.destroy();const status=e.status&&e.status>=400&&e.status<=599?e.status:e.code==='ENOENT'?404:500;return json(res,status,{error:status===500?'Request failed':bounded(String(e.status?e.message:'Not found'),300)})}
 });
 server.on('close',()=>{stopping=true;clearInterval(timer);for(const f of flows.values())cancel(f)});
 return server;
}
if(import.meta.url===new URL(process.argv[1]||'', 'file:').href){
 const {TelegramAdapter}=await import('./telegram.mjs');const auth=process.env.AUTH_MODULE?await import(process.env.AUTH_MODULE):{};
 const store=new Store(process.env.DB_PATH||'./data/shellagram.sqlite',keyFromEnv(process.env.SESSION_KEY));
 const server=createServer({store,telegram:new TelegramAdapter({apiId:Number(process.env.TELEGRAM_API_ID),apiHash:process.env.TELEGRAM_API_HASH}),origin:process.env.PUBLIC_ORIGIN,publicDir:process.env.PUBLIC_DIR||'./public',authHandler:auth.authHandler||auth.createSomnielAuthHandler?.({origin:process.env.PUBLIC_ORIGIN}),revalidateSession:auth.revalidateSession,phoneAdminUid:process.env.SHELLAGRAM_PHONE_ADMIN_UID});server.listen(Number(process.env.PORT||3000),'0.0.0.0');
}
