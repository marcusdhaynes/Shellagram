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
export function openOwnerOnlyTelegram({filename,key,telegram,verifyOwner,verifyPrivateService,now=Date.now,ttl=120000}){
 if(!filename||!Buffer.isBuffer(key)||key.length!==32||!telegram?.configured||![verifyOwner,verifyPrivateService].every(x=>typeof x==='function'))reject();
 if(filename!==':memory:'){mkdirSync(dirname(filename),{recursive:true,mode:0o700});try{if(lstatSync(filename).isSymbolicLink())reject();}catch(e){if(e.code!=='ENOENT')throw e;}}
 const db=new DatabaseSync(filename);if(filename!==':memory:')chmodSync(filename,0o600);
 db.exec(`PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF;
 CREATE TABLE IF NOT EXISTS owner_connections(uid TEXT PRIMARY KEY,payload TEXT NOT NULL) STRICT;
 CREATE TABLE IF NOT EXISTS owner_pending(id TEXT PRIMARY KEY,payload TEXT NOT NULL,cleanup_at INTEGER NOT NULL) STRICT;`);
 const sql=q=>db.prepare(q),flows=new Map();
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
 async function close(){for(const f of flows.values()){f.controller.abort();clearTimeout(f.timer);}await Promise.allSettled([...flows.values()].map(f=>f.work));db.close();}
 return Object.freeze({start,status,cancel,ownerStatus,cleanupExpired,close});
}
