/** Draft isolated owner-only official Telegram consent service.
 * NOT mounted in the existing server. No legacy Store, grant, password,
 * vault, phone-derived access, messaging retrieval or public access routes.
 * Only trusted central owner authentication + explicit consent can start QR.
 * The existing official TelegramAdapter can be supplied after review.
 */
import {DatabaseSync} from 'node:sqlite';
import {createCipheriv,createDecipheriv,randomBytes,createHash} from 'node:crypto';
import {chmodSync,lstatSync,mkdirSync} from 'node:fs';
import {dirname} from 'node:path';
const random=()=>randomBytes(32).toString('base64url'),hash=x=>createHash('sha256').update(x).digest('hex');
const opaque=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{43}$/.test(x);
const uid=x=>typeof x==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(x);
const tg=x=>typeof x==='string'&&/^\d{1,24}$/.test(x);
const reject=()=>{throw Error('Owner authorization rejected');};
const only=(x,fields)=>{if(!x||typeof x!=='object'||Object.keys(x).some(k=>!fields.includes(k)))reject();};
export function openOwnerOnlyTelegram({filename,key,telegram,verifyOwner,verifyPrivateService,verifyAppOwner=null,allowOwnerAppFixture=false,now=Date.now,ttl=120000}){
 if(!filename||!Buffer.isBuffer(key)||key.length!==32||!telegram?.configured||![verifyOwner,verifyPrivateService].every(x=>typeof x==='function'))reject();
 if(filename!==':memory:'){mkdirSync(dirname(filename),{recursive:true,mode:0o700});try{if(lstatSync(filename).isSymbolicLink())reject();}catch(e){if(e.code!=='ENOENT')throw e;}}
 const db=new DatabaseSync(filename);if(filename!==':memory:')chmodSync(filename,0o600);
 db.exec(`PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF;
 CREATE TABLE IF NOT EXISTS owner_connections(uid TEXT PRIMARY KEY,payload TEXT NOT NULL) STRICT;
 CREATE TABLE IF NOT EXISTS owner_pending(id TEXT PRIMARY KEY,payload TEXT NOT NULL,cleanup_at INTEGER NOT NULL) STRICT;`);
 const sql=q=>db.prepare(q),flows=new Map(),handles=new Map(),revoking=new Set();
 if(verifyAppOwner!==null&&(!allowOwnerAppFixture||typeof verifyAppOwner!=='function'))reject();
 const seal=(aad,obj)=>{const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv);c.setAAD(Buffer.from(aad));const b=Buffer.concat([c.update(JSON.stringify(obj)),c.final()]);return Buffer.concat([iv,c.getAuthTag(),b]).toString('base64url');};
 const open=(aad,payload)=>{const b=Buffer.from(payload,'base64url'),d=createDecipheriv('aes-256-gcm',key,b.subarray(0,12));d.setAAD(Buffer.from(aad));d.setAuthTag(b.subarray(12,28));return JSON.parse(Buffer.concat([d.update(b.subarray(28)),d.final()]).toString());};
 async function auth(context,serviceContext,expected){
  if(!await verifyPrivateService(serviceContext))reject();
  const x=await verifyOwner(context);
  if(!x||x.ownerOnly!==true||!uid(x.uid)||!tg(x.telegramId)||!opaque(x.binding)||expected&&(expected.uid!==x.uid||expected.telegramId!==x.telegramId||expected.binding!==x.binding))reject();
  return {uid:x.uid,telegramId:x.telegramId,binding:x.binding};
 }
 const rowFor=u=>{const r=sql('SELECT payload FROM owner_connections WHERE uid=?').get(u);return r?open('owner:'+u,r.payload):null;};
 async function connected(x){
  const r=rowFor(x.uid);if(!r)return false;if(r.telegramId!==x.telegramId)reject();
  const self=await telegram.withClient(r.session,c=>telegram.verifiedSelf(c));if(String(self?.id)!==x.telegramId)reject();
  return true; // no phone, session, message or media data returned
 }
 const pending=(f,session,expiry)=>{if(typeof session==='string'&&session.length>0&&session.length<=32768)sql('INSERT INTO owner_pending VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload,cleanup_at=excluded.cleanup_at').run(f.id,seal('pending:'+f.id,{session}),Math.max(expiry||now(),f.expires)+5000);};
 const clearPending=f=>sql('DELETE FROM owner_pending WHERE id=?').run(f.id);
 async function revokePending(f,session){try{await telegram.disconnect(session);clearPending(f);}catch{pending(f,session,now());}}
 function view(f){return {state:f.phase,flowId:f.id,expiresAt:f.expires,...(f.phase==='qr'&&f.qrExpires>now()?{qrDataUrl:f.qr}:{}),...(f.phase==='password-required'?{message:'Additional official verification is required. This draft does not collect passwords.'}:{})};}
 async function start(input){
  only(input,['context','serviceContext','consent']);if(input.consent!==true)reject();const id=await auth(input.context,input.serviceContext);
  if(await connected(id))return {state:'already-connected'};
  if([...flows.values()].some(f=>f.uid===id.uid&&f.expires>now()&&!['failed','cancelled','connected'].includes(f.phase))||flows.size>=100)reject();
  const f={...id,id:random(),phase:'pending',controller:new AbortController(),expires:now()+ttl};flows.set(f.id,f);
  f.timer=setTimeout(()=>{f.controller.abort();f.qr=undefined;f.phase='cancelled';},ttl);f.timer.unref?.();
  f.work=Promise.resolve().then(()=>telegram.authorize({signal:f.controller.signal,
   onPendingSession:(s,e)=>pending(f,s,e),
   onQR:(qr,e,s)=>{if(s)pending(f,s,e);if(!f.controller.signal.aborted&&typeof qr==='string'&&qr.startsWith('data:image/png;base64,')&&qr.length<500000){f.phase='qr';f.qr=qr;f.qrExpires=e;}},
   // Never collect or broker a user's additional verification password.
   // Fail closed pending a separately reviewed official owner-only 2FA flow.
   onPassword:()=>{f.phase='password-required';f.qr=undefined;throw Error('Official additional verification required');}
  })).then(async result=>{
   f.qr=undefined;
   if(typeof result?.session!=='string'||!result.session||result.session.length>32768)reject();
   pending(f,result.session,now());
   try{
    await auth(input.context,input.serviceContext,f);
    if(f.controller.signal.aborted||f.expires<=now()||String(result.account?.id)!==f.telegramId||rowFor(f.uid))reject();
    const self=await telegram.withClient(result.session,c=>telegram.verifiedSelf(c));if(String(self?.id)!==f.telegramId||f.controller.signal.aborted||f.expires<=now())reject();
    await auth(input.context,input.serviceContext,f);
    // Atomic connection creation, no existing connection overwrite; no legacy
    // issueSession/promote, no phone or shared grant information written.
    db.exec('BEGIN IMMEDIATE');try{
     sql('INSERT INTO owner_connections VALUES(?,?)').run(f.uid,seal('owner:'+f.uid,{telegramId:f.telegramId,session:result.session}));
     clearPending(f);db.exec('COMMIT');
    }catch(e){db.exec('ROLLBACK');throw e;}
    f.phase='connected';
   }catch{await revokePending(f,result.session);f.phase='failed';}
  }).catch(()=>{f.qr=undefined;if(f.phase!=='password-required'&&f.phase!=='cancelled')f.phase='failed';}).finally(()=>clearTimeout(f.timer));
  return view(f);
 }
 async function status(input){
  only(input,['context','serviceContext','flowId']);if(!opaque(input.flowId))reject();
  const f=flows.get(input.flowId);if(!f||f.expires<=now())reject();await auth(input.context,input.serviceContext,f);return view(f);
 }
 async function cancel(input){
  only(input,['context','serviceContext','flowId']);if(!opaque(input.flowId))reject();
  const f=flows.get(input.flowId);if(!f||f.phase==='connected')reject();await auth(input.context,input.serviceContext,f);
  f.controller.abort();f.phase='cancelled';f.qr=undefined;return {state:'cancelled'};
 }
 async function cleanupExpired(){
  for(const [id,f] of flows)if(f.expires<=now()){f.controller.abort();clearTimeout(f.timer);f.qr=undefined;await f.work;flows.delete(id);}
  for(const r of sql('SELECT * FROM owner_pending WHERE cleanup_at<=?').all(now())){
   try{const p=open('pending:'+r.id,r.payload);await telegram.cleanupPending(p.session);sql('DELETE FROM owner_pending WHERE id=?').run(r.id);}catch{sql('UPDATE owner_pending SET cleanup_at=? WHERE id=?').run(now()+60000,r.id);}
  }
 }
 async function ownerStatus(input){only(input,['context','serviceContext']);const x=await auth(input.context,input.serviceContext);return {connected:await connected(x)};}
 // Private, explicit owner disconnect. This does not inspect, create,
 // activate, or migrate a legacy Store row or shared passphrase.
 async function ownerRevoke(input){
  only(input,['context','serviceContext','consent']);if(input.consent!==true)reject();
  const x=await auth(input.context,input.serviceContext);if(revoking.has(x.uid))reject();
  const raw=sql('SELECT payload FROM owner_connections WHERE uid=?').get(x.uid);if(!raw)return {revoked:false};
  const r=open('owner:'+x.uid,raw.payload);if(r.telegramId!==x.telegramId)reject();
  revoking.add(x.uid);
  try{
   let expired=false;
   try{
    const self=await telegram.withClient(r.session,c=>telegram.verifiedSelf(c));
    if(String(self?.id)!==x.telegramId)reject();
   }catch(e){if(e?.expired===true)expired=true;else throw e;}
   await auth(input.context,input.serviceContext,x);
   if(!expired){try{await telegram.disconnect(r.session);}catch(e){if(e?.expired!==true)throw e;}}
   // CAS deletion only after the remote revocation or known expiration.
   if(sql('DELETE FROM owner_connections WHERE uid=? AND payload=?').run(x.uid,raw.payload).changes!==1)reject();
   for(const [k,h] of handles)if(h.uid===x.uid)handles.delete(k);return {revoked:true};
  }finally{revoking.delete(x.uid);}
 }
 async function appAuth(context){
  if(!allowOwnerAppFixture||typeof verifyAppOwner!=='function')reject();const x=await verifyAppOwner(context);
  if(!x||x.ownerOnly!==true||!uid(x.uid)||!tg(x.telegramId)||!opaque(x.binding))reject();
  return {uid:x.uid,telegramId:x.telegramId,binding:x.binding};
 }
 async function appRow(context){const x=await appAuth(context),r=rowFor(x.uid);if(!r||r.telegramId!==x.telegramId)reject();return {x,r};}
 const cleanText=(v,n)=>typeof v==='string'?v.slice(0,n):'';
 const capDialog=(x,d)=>{for(const [k,v] of handles)if(v.expires<=now())handles.delete(k);if(handles.size>=1000)reject();const k=random();handles.set(k,{uid:x.uid,binding:x.binding,dialog:d,expires:now()+120000});return k;};
 async function appStatus(context){const x=await appAuth(context);return {uid:x.uid,connected:await connected(x)};}
 async function appDialogs(context,limit=30){
  if(!Number.isInteger(limit)||limit<1||limit>40)reject();const {x,r}=await appRow(context);
  return telegram.withClient(r.session,async c=>{const self=await telegram.verifiedSelf(c);if(String(self?.id)!==x.telegramId)reject();
   const page=await telegram.dialogs(c,{offset:0,limit});if(!Array.isArray(page.items))reject();
   return {items:page.items.slice(0,limit).map(d=>({id:capDialog(x,d),title:cleanText(d.title,200),kind:['saved','private','group','channel'].includes(d.kind)?d.kind:'private',unread:Number.isSafeInteger(d.unread)&&d.unread>=0?d.unread:0,preview:cleanText(d.preview,250),date:cleanText(d.date,30)})),nextCursor:null};
  });
 }
 async function appMessages(context,dialogId,limit=30){
  if(!opaque(dialogId)||!Number.isInteger(limit)||limit<1||limit>40)reject();
  const {x,r}=await appRow(context),h=handles.get(dialogId);if(!h||h.uid!==x.uid||h.binding!==x.binding||h.expires<=now())reject();
  return telegram.withClient(r.session,async c=>{if(String((await telegram.verifiedSelf(c))?.id)!==x.telegramId)reject();const page=await telegram.messages(c,h.dialog,{offset:0,limit});if(!Array.isArray(page.items))reject();
   // Bounded synthetic-test view only. No raw handles, bulk export or media URLs.
   return {items:page.items.slice(0,limit).map(m=>({id:random(),text:cleanText(m.text,4096),date:cleanText(m.date,30),sender:cleanText(m.sender,100),outgoing:!!m.outgoing,...(m.media?{media:{kind:cleanText(m.media.kind,20),protected:true}}:{})})),nextCursor:null};
  });
 }
 async function appRevoke(context){const {x,r}=await appRow(context);await telegram.disconnect(r.session);sql('DELETE FROM owner_connections WHERE uid=?').run(x.uid);for(const [k,h] of handles)if(h.uid===x.uid)handles.delete(k);return {ok:true};}

 async function close(){for(const f of flows.values()){f.controller.abort();clearTimeout(f.timer);}await Promise.allSettled([...flows.values()].map(f=>f.work));db.close();}
 return Object.freeze({start,status,cancel,ownerStatus,ownerRevoke,cleanupExpired,close,...(allowOwnerAppFixture?{appStatus,appDialogs,appMessages,appRevoke}:{})});
}
