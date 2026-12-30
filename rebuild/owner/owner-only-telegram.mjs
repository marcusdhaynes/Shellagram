/** Draft isolated owner-only official Telegram consent service.
 * NOT mounted in the existing server. No legacy Store, grant, password,
 * vault, phone-derived access, messaging retrieval or public access routes.
 * Only trusted central owner authentication + explicit consent can start QR.
 * The existing official TelegramAdapter can be supplied after review.
 */
import {DatabaseSync} from 'node:sqlite';
import {createCipheriv,createDecipheriv,randomBytes,createHash,createHmac} from 'node:crypto';
import {chmodSync,lstatSync,mkdirSync} from 'node:fs';
import {dirname} from 'node:path';
const random=()=>randomBytes(32).toString('base64url'),hash=x=>createHash('sha256').update(x).digest('hex');
const opaque=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{43}$/.test(x);
const uid=x=>typeof x==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(x);
const tg=x=>typeof x==='string'&&/^\d{1,24}$/.test(x);
const reject=()=>{throw Error('Owner authorization rejected');};
const only=(x,fields)=>{if(!x||typeof x!=='object'||Object.keys(x).some(k=>!fields.includes(k)))reject();};
export function openOwnerOnlyTelegram({filename,key,telegram,verifyOwner,verifyPrivateService,stageOnly=false,allowDirectOwnerStart=false,allowOfficialTwoStep=false,now=Date.now,ttl=120000}){
 if(!filename||!Buffer.isBuffer(key)||key.length!==32||!telegram?.configured||![verifyOwner,verifyPrivateService].every(x=>typeof x==='function'))reject();
 if(filename!==':memory:'){mkdirSync(dirname(filename),{recursive:true,mode:0o700});try{if(lstatSync(filename).isSymbolicLink())reject();}catch(e){if(e.code!=='ENOENT')throw e;}}
 const db=new DatabaseSync(filename);if(filename!==':memory:')chmodSync(filename,0o600);
 db.exec(`PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF;
 CREATE TABLE IF NOT EXISTS owner_connections(uid TEXT PRIMARY KEY,payload TEXT NOT NULL) STRICT;
 CREATE TABLE IF NOT EXISTS owner_pending(id TEXT PRIMARY KEY,payload TEXT NOT NULL,cleanup_at INTEGER NOT NULL) STRICT;
 CREATE TABLE IF NOT EXISTS owner_staged(flow TEXT PRIMARY KEY,payload TEXT NOT NULL,expires INTEGER NOT NULL) STRICT;`);
 const sql=q=>db.prepare(q),flows=new Map(),handles=new Map(),revoking=new Set(),activeReads=new Map();
 const seal=(aad,obj)=>{const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv);c.setAAD(Buffer.from(aad));const b=Buffer.concat([c.update(JSON.stringify(obj)),c.final()]);return Buffer.concat([iv,c.getAuthTag(),b]).toString('base64url');};
 const open=(aad,payload)=>{const b=Buffer.from(payload,'base64url'),d=createDecipheriv('aes-256-gcm',key,b.subarray(0,12));d.setAAD(Buffer.from(aad));d.setAuthTag(b.subarray(12,28));return JSON.parse(Buffer.concat([d.update(b.subarray(28)),d.final()]).toString());};
 async function auth(context,serviceContext,expected){
  if(!await verifyPrivateService(serviceContext))reject();
  const x=await verifyOwner(context);
  if(!x||x.ownerOnly!==true||!uid(x.uid)||!tg(x.telegramId)||!opaque(x.binding)||x.authorizationFlow!==undefined&&!opaque(x.authorizationFlow)||expected&&(expected.uid!==x.uid||expected.telegramId!==x.telegramId||expected.binding!==x.binding||expected.authorizationFlow!==x.authorizationFlow))reject();
  return {uid:x.uid,telegramId:x.telegramId,binding:x.binding,...(x.authorizationFlow?{authorizationFlow:x.authorizationFlow}:{}),...(x.deviceKind?{deviceKind:x.deviceKind}:{})};
 }
 const rowFor=u=>{const r=sql('SELECT payload FROM owner_connections WHERE uid=?').get(u);return r?open('owner:'+u,r.payload):null;};
 async function connected(x){
  const r=rowFor(x.uid);if(!r)return false;if(r.telegramId!==x.telegramId)reject();
  const self=await telegram.withClient(r.session,c=>telegram.verifiedSelf(c));if(String(self?.id)!==x.telegramId)reject();
  return {name:self.name||'Telegram account',username:self.username||null}; // display identity only; no phone/session/content
 }
 const pending=(f,session,expiry)=>{if(typeof session==='string'&&session.length>0&&session.length<=32768)sql('INSERT INTO owner_pending VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload,cleanup_at=excluded.cleanup_at').run(f.id,seal('pending:'+f.id,{session}),Math.max(expiry||now(),f.expires)+5000);};
 const clearPending=f=>sql('DELETE FROM owner_pending WHERE id=?').run(f.id);
 async function revokePending(f,session){try{await telegram.disconnect(session);clearPending(f);}catch{pending(f,session,now());}}
 function view(f){return {state:f.phase,flowId:f.id,expiresAt:f.expires,...(f.phase==='qr'&&f.qrExpires>now()?{qrDataUrl:f.qr}:{}),...(f.phase==='password-required'?{message:'Additional official verification is required. This draft does not collect passwords.'}:{})};}
 async function start(input){
  only(input,['context','serviceContext','consent','directOwnerConsent']);if(input.consent!==true)reject();const id=await auth(input.context,input.serviceContext);if(id.deviceKind==='tablet')reject();
  const deferred=stageOnly&&opaque(id.authorizationFlow);
  if(stageOnly&&!deferred&&!(allowDirectOwnerStart&&input.directOwnerConsent===true)||!stageOnly&&id.authorizationFlow||deferred&&input.directOwnerConsent!==undefined)reject();
  if(await connected(id))return {state:'already-connected'};
  if([...flows.values()].some(f=>f.uid===id.uid&&f.expires>now()&&!['failed','cancelled','connected'].includes(f.phase))||flows.size>=100)reject();
  const f={...id,deferred,id:random(),phase:'pending',controller:new AbortController(),expires:now()+ttl};flows.set(f.id,f);
  const abortFlow=()=>{f.controller.abort();f.passwordReject?.(Error('Cancelled'));f.passwordResolve=undefined;f.passwordReject=undefined;f.qr=undefined;f.phase='cancelled';};f.timer=setTimeout(abortFlow,ttl);f.timer.unref?.();
  f.work=Promise.resolve().then(()=>telegram.authorize({signal:f.controller.signal,
   onPendingSession:(s,e)=>pending(f,s,e),
   onQR:(qr,e,s)=>{if(s)pending(f,s,e);if(!f.controller.signal.aborted&&typeof qr==='string'&&qr.startsWith('data:image/png;base64,')&&qr.length<500000){f.phase='qr';f.qr=qr;f.qrExpires=e;}},
   // Never collect or broker a user's additional verification password.
   // Fail closed pending a separately reviewed official owner-only 2FA flow.
   onPassword:()=>{
    f.qr=undefined;
    if(!allowOfficialTwoStep){f.phase='password-required';throw Error('Official additional verification required');}
    if(f.controller.signal.aborted||(f.passwordAttempts||0)>=3)throw Error('Official verification unavailable');
    f.phase='password';return new Promise((resolve,reject)=>{f.passwordResolve=resolve;f.passwordReject=reject;});
   }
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
     if(f.deferred){
      sql('INSERT INTO owner_staged VALUES(?,?,?)').run(f.authorizationFlow,seal('stage:'+f.authorizationFlow,{uid:f.uid,telegramId:f.telegramId,binding:f.binding,session:result.session,pendingId:f.id}),f.expires+60000);
      // Retain encrypted pending cleanup until exact originating app proof completes.
      sql('UPDATE owner_pending SET cleanup_at=? WHERE id=?').run(f.expires+65000,f.id);
     }else{
      sql('INSERT INTO owner_connections VALUES(?,?)').run(f.uid,seal('owner:'+f.uid,{telegramId:f.telegramId,session:result.session}));clearPending(f);
     }
     db.exec('COMMIT');
    }catch(e){db.exec('ROLLBACK');throw e;}
    f.phase=f.deferred?'staged':'connected';f.passwordResolve=undefined;f.passwordReject=undefined;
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
  f.controller.abort();f.passwordReject?.(Error('Cancelled'));f.passwordResolve=undefined;f.passwordReject=undefined;f.phase='cancelled';f.qr=undefined;return {state:'cancelled'};
 }
 // Official MTProto library may request the second factor only after
 // the QR approval. The value is not stored, logged, or echoed.
 async function submitOfficialPassword(input){
  only(input,['context','serviceContext','flowId','password']);
  if(!allowOfficialTwoStep||!opaque(input.flowId)||typeof input.password!=='string'||!input.password||input.password.length>512)reject();
  const f=flows.get(input.flowId);
  if(!f||f.expires<=now()||f.phase!=='password'||typeof f.passwordResolve!=='function'||(f.passwordAttempts||0)>=3)reject();
  await auth(input.context,input.serviceContext,f);
  if(f.controller.signal.aborted||f.phase!=='password'||typeof f.passwordResolve!=='function')reject();
  f.passwordAttempts=(f.passwordAttempts||0)+1;
  const resolve=f.passwordResolve;f.passwordResolve=undefined;f.passwordReject=undefined;f.phase='pending';
  resolve(input.password);return {state:'pending',flowId:f.id,expiresAt:f.expires};
 }
 const stagedRow=flow=>{const r=sql('SELECT * FROM owner_staged WHERE flow=?').get(flow);return r?{...r,value:open('stage:'+flow,r.payload)}:null;};
 const sameStage=(r,x)=>r.value.uid===x.uid&&r.value.telegramId===x.telegramId&&r.value.binding===x.binding;
 async function privateOwner(input,withFlow=false){
  if(!stageOnly||!await verifyPrivateService(input?.serviceContext)||!input.owner?.ownerOnly||!uid(input.owner.uid)||!tg(input.owner.telegramId)||!opaque(input.owner.binding)||withFlow&&!opaque(input.flow))reject();
  return input.owner;
 }
 async function checkExistingForIntent(input){const x=await privateOwner(input);return connected(x);}
 async function finalizeStaged(input){
  const x=await privateOwner(input,true),r=stagedRow(input.flow);
  if(!r||r.expires<=now()||!sameStage(r,x)||rowFor(x.uid))reject();
  if(String((await telegram.withClient(r.value.session,c=>telegram.verifiedSelf(c)))?.id)!==x.telegramId)reject();
  db.exec('BEGIN IMMEDIATE');try{
   const current=stagedRow(input.flow);
   if(!current||current.payload!==r.payload||current.expires<=now()||rowFor(x.uid))reject();
   sql('INSERT INTO owner_connections VALUES(?,?)').run(x.uid,seal('owner:'+x.uid,{telegramId:x.telegramId,session:r.value.session}));
   sql('DELETE FROM owner_staged WHERE flow=?').run(input.flow);sql('DELETE FROM owner_pending WHERE id=?').run(r.value.pendingId);
   db.exec('COMMIT');return {connected:true,inserted:true};
  }catch(e){db.exec('ROLLBACK');throw e;}
 }
 async function revokeStaged(input){
  const x=await privateOwner(input,true);
  const f=[...flows.values()].find(f=>f.authorizationFlow===input.flow&&f.uid===x.uid&&f.telegramId===x.telegramId&&f.binding===x.binding);
  if(f&&f.phase!=='staged'){f.controller.abort();f.passwordReject?.(Error('Cancelled'));f.passwordResolve=undefined;f.passwordReject=undefined;clearTimeout(f.timer);await f.work;}
  const r=stagedRow(input.flow);if(!r)return true;if(!sameStage(r,x))reject();
  try{await telegram.disconnect(r.value.session);}catch(e){if(e?.expired!==true)throw e;}
  db.exec('BEGIN IMMEDIATE');try{if(sql('DELETE FROM owner_staged WHERE flow=? AND payload=?').run(input.flow,r.payload).changes!==1)reject();sql('DELETE FROM owner_pending WHERE id=?').run(r.value.pendingId);db.exec('COMMIT');return true;}catch(e){db.exec('ROLLBACK');throw e;}
 }
 async function cleanupExpired(){
  for(const r of sql('SELECT * FROM owner_staged WHERE expires<=? LIMIT 20').all(now())){
   try{const v=open('stage:'+r.flow,r.payload);await telegram.cleanupPending(v.session);sql('DELETE FROM owner_staged WHERE flow=? AND payload=?').run(r.flow,r.payload);sql('DELETE FROM owner_pending WHERE id=?').run(v.pendingId);}catch{/* retry */}
  }
  for(const [id,f] of flows)if(f.expires<=now()){f.controller.abort();f.passwordReject?.(Error('Cancelled'));f.passwordResolve=undefined;f.passwordReject=undefined;clearTimeout(f.timer);f.qr=undefined;await f.work;flows.delete(id);}
  for(const r of sql('SELECT * FROM owner_pending WHERE cleanup_at<=?').all(now())){
   try{const p=open('pending:'+r.id,r.payload);await telegram.cleanupPending(p.session);sql('DELETE FROM owner_pending WHERE id=?').run(r.id);}catch{sql('UPDATE owner_pending SET cleanup_at=? WHERE id=?').run(now()+60000,r.id);}
  }
 }
 // One-QR adoption: caller (secret-authenticated Edge Function via
 // qr-login claim) verified a signed assertion for this Telegram account
 // and mapped it to this Somniel uid. Verify staged session live, insert
 // only if absent, never overwrite an existing connection.
 async function adoptQrConnection(input){
  only(input,['uid','telegramId','session']);
  if(!uid(input.uid)||!tg(input.telegramId)||typeof input.session!=='string'||!input.session||input.session.length>32768)reject();
  const existing=rowFor(input.uid);
  if(existing)return {connected:existing.telegramId===input.telegramId,inserted:false};
  const self=await telegram.withClient(input.session,c=>telegram.verifiedSelf(c));
  if(String(self?.id)!==input.telegramId)reject();
  db.exec('BEGIN IMMEDIATE');try{
   const nowRow=rowFor(input.uid);
   if(nowRow){db.exec('ROLLBACK');return {connected:nowRow.telegramId===input.telegramId,inserted:false};}
   sql('INSERT INTO owner_connections VALUES(?,?)').run(input.uid,seal('owner:'+input.uid,{telegramId:input.telegramId,session:input.session}));
   db.exec('COMMIT');return true;
  }catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}
 }
 async function ownerStatus(input){only(input,['context','serviceContext']);const x=await auth(input.context,input.serviceContext);if(x.authorizationFlow)reject();const account=await connected(x);return {connected:!!account,...(account?{account}:{})};}
 const connectionBinding=(x,r)=>createHmac('sha256',key).update('owner-view-v1:'+x.uid+':'+r.telegramId+':'+r.session).digest('base64url');
 async function privateGrantTag(input){const x=await privateOwner(input);const r=rowFor(x.uid);if(!r||r.telegramId!==x.telegramId||revoking.has(x.uid))return null;return connectionBinding(x,r);}
 async function privatePassphraseProfile(input){const x=await privateOwner(input),r=rowFor(x.uid);if(!r||r.telegramId!==x.telegramId||revoking.has(x.uid))reject();const self=await telegram.withClient(r.session,v=>telegram.verifiedSelf(v));if(String(self?.id)!==x.telegramId||typeof self.phone!=='string'||! /^[1-9][0-9]{6,14}$/.test(self.phone)||rowFor(x.uid)?.session!==r.session||revoking.has(x.uid))reject();return {tag:connectionBinding(x,r),digits:self.phone};}
 async function ownerReadBinding(input){
  only(input,['context','serviceContext']);const x=await auth(input.context,input.serviceContext);
  if(x.authorizationFlow)reject();const r=rowFor(x.uid);if(!r||r.telegramId!==x.telegramId||revoking.has(x.uid))reject();
  return connectionBinding(x,r);
 }
 // Internal application viewer entry. The verified owner context is created by
 // the app's own live identity authority; nothing is accepted from a browser
 // request as an owner ID or Telegram credential. The callback is trusted
 // in-process application code, never an HTTP argument.
 async function withOwnerRead(input,read,{abort=()=>{}}={}){
  only(input,['context','serviceContext','grantBinding']);
  if(!opaque(input.grantBinding)||typeof read!=='function'||typeof abort!=='function')reject();
  const x=await auth(input.context,input.serviceContext);
  if(x.authorizationFlow)reject();if(revoking.has(x.uid))reject();if((activeReads.get(x.uid)?.size||0)>=8)throw Object.assign(Error('Too many Telegram requests active'),{status:429});
  const r=rowFor(x.uid);if(!r||r.telegramId!==x.telegramId||connectionBinding(x,r)!==input.grantBinding)reject();
  const active={abort};if(!activeReads.has(x.uid))activeReads.set(x.uid,new Set());activeReads.get(x.uid).add(active);
  try{
   return await telegram.withClient(r.session,async c=>{
    if(String((await telegram.verifiedSelf(c))?.id)!==x.telegramId)reject();
    await auth(input.context,input.serviceContext,x);
    if(revoking.has(x.uid)||!activeReads.get(x.uid)?.has(active)||rowFor(x.uid)?.session!==r.session)reject();
    const result=await read(c);if(revoking.has(x.uid)||!activeReads.get(x.uid)?.has(active)||rowFor(x.uid)?.session!==r.session)reject();return result;
   });
  }finally{const set=activeReads.get(x.uid);if(set){set.delete(active);if(!set.size)activeReads.delete(x.uid)}}
 }
 // Private, explicit owner disconnect. This does not inspect, create,
 // activate, or migrate a legacy Store row or shared passphrase.
 async function ownerRevoke(input){
  only(input,['context','serviceContext','consent']);if(input.consent!==true)reject();
  const x=await auth(input.context,input.serviceContext);if(x.authorizationFlow||x.deviceKind==='tablet'||revoking.has(x.uid))reject();
  const raw=sql('SELECT payload FROM owner_connections WHERE uid=?').get(x.uid);if(!raw)return {revoked:false};
  const r=open('owner:'+x.uid,raw.payload);if(r.telegramId!==x.telegramId)reject();
  revoking.add(x.uid);
  try{
   const actives=activeReads.get(x.uid);if(actives){for(const a of actives)a.abort();activeReads.delete(x.uid);}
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
 async function close(){for(const set of activeReads.values())for(const r of set)r.abort();activeReads.clear();for(const f of flows.values()){f.controller.abort();f.passwordReject?.(Error('Cancelled'));f.passwordResolve=undefined;f.passwordReject=undefined;clearTimeout(f.timer);}await Promise.allSettled([...flows.values()].map(f=>f.work));db.close();}
 return Object.freeze({start,status,cancel,submitOfficialPassword,ownerStatus,ownerRevoke,ownerReadBinding,withOwnerRead,cleanupExpired,close,adoptQrConnection,...(stageOnly?{checkExistingForIntent,finalizeStaged,revokeStaged,privateGrantTag,privatePassphraseProfile}:{})});
}
