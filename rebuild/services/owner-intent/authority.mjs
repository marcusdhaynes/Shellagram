// Server-side, two-phase owner authorization. A verified app login is only
// permission to present the independent official Telegram approval. No
// active messaging grant is created until the same freshly verified originating
// app session confirms the one-time, state-bound return.
import {DatabaseSync} from 'node:sqlite';
import {randomBytes,createHash,createPublicKey,verify as verifySignature,timingSafeEqual} from 'node:crypto';
import {chmodSync,lstatSync,mkdirSync} from 'node:fs';
import {dirname} from 'node:path';
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,tg=/^[1-9][0-9]{0,19}$/,opaque=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v);
const rand=()=>randomBytes(32).toString('base64url'),hash=x=>createHash('sha256').update(x).digest('base64url');
const deny=()=>{throw Error('Owner intent unavailable');};
const isExact=(v,keys)=>!!v&&!Array.isArray(v)&&typeof v==='object'&&Object.keys(v).sort().join(',')===keys.slice().sort().join(',');
const exact=v=>{const u=new URL(v);if(u.protocol!=='https:'||u.href!==v||u.username||u.password||u.search||u.hash)deny();return u;};
const same=(a,b)=>opaque(a)&&opaque(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
export function openOwnerIntentAuthority({filename,publicJwk,issuer,clients,privateContext,checkExisting,activateStaged,revokeStaged,activateBrowser=null,now=Date.now,ttlMs=180000}){
 if(!filename||!publicJwk||publicJwk.kty!=='EC'||publicJwk.crv!=='P-256'||publicJwk.d!==undefined||exact(issuer+'/').origin!==issuer||privateContext==null||![checkExisting,activateStaged,revokeStaged].every(f=>typeof f==='function')||!Number.isSafeInteger(ttlMs)||ttlMs<1000||ttlMs>300000)deny();
 const registry=new Map(Object.entries(clients));for(const [id,c]of registry){if(!/^[a-z][a-z0-9-]{0,63}$/.test(id)||exact(c.callback).origin!==c.origin)deny();}
 if(filename!==':memory:'){mkdirSync(dirname(filename),{recursive:true,mode:0o700});try{if(lstatSync(filename).isSymbolicLink())deny();}catch(e){if(e.code!=='ENOENT')throw e;}}
 const db=new DatabaseSync(filename);if(filename!==':memory:')chmodSync(filename,0o600);
 db.exec(`PRAGMA trusted_schema=OFF; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;
 CREATE TABLE IF NOT EXISTS intents(key TEXT PRIMARY KEY,app TEXT NOT NULL,callback TEXT NOT NULL,state TEXT NOT NULL,uid TEXT NOT NULL,tg TEXT NOT NULL,binding TEXT NOT NULL,proof TEXT NOT NULL,phase TEXT NOT NULL,flow TEXT,browser TEXT,expires INTEGER NOT NULL) STRICT;
 CREATE TABLE IF NOT EXISTS used_assertions(id TEXT PRIMARY KEY,expires INTEGER NOT NULL) STRICT;`);
 const q=s=>db.prepare(s);
 const verifier=createPublicKey({key:publicJwk,format:'jwk'});
 const owner=r=>Object.freeze({uid:r.uid,telegramId:r.tg,binding:r.binding,ownerOnly:true});
 const matches=(r,p)=>r.app===p.appId&&r.callback===p.callback&&same(r.state,p.state)&&r.uid===p.uid&&r.tg===p.telegramId&&same(r.binding,p.sessionBinding);
 function validRegistry(app,callback,origin){const c=registry.get(app);if(!c||c.callback!==callback||origin!==undefined&&c.origin!==origin)deny();return c;}
 function verify(assertion){
  if(typeof assertion!=='string'||assertion.length>4096)deny();
  const [payload,sig,...rest]=assertion.split('.');if(rest.length||!/^[A-Za-z0-9_-]+$/.test(payload)||!(/^[A-Za-z0-9_-]{86}$/.test(sig||''))||!verifySignature('sha256',Buffer.from('owner-intent-v1.'+payload),{key:verifier,dsaEncoding:'ieee-p1363'},Buffer.from(sig,'base64url')))deny();
  const a=JSON.parse(Buffer.from(payload,'base64url').toString()),keys=['iss','aud','op','appId','callback','state','uid','telegramId','sessionBinding','proofBinding','jti','iat','exp',...(a?.op==='finish'?['code']:[])],t=Math.floor(now()/1000);
  if(!isExact(a,keys)||a.iss!==issuer||a.aud!=='shellagram-owner-intent-v1'||!['begin','finish'].includes(a.op)||!uuid.test(a.uid)||!tg.test(a.telegramId)||![a.state,a.sessionBinding,a.proofBinding,a.jti,...(a.op==='finish'?[a.code]:[])].every(opaque)||!Number.isSafeInteger(a.iat)||a.iat>t+2||a.exp!==a.iat+30||a.exp<=t)deny();
  validRegistry(a.appId,a.callback);
  q('DELETE FROM used_assertions WHERE expires<=?').run(now());
  if(q('SELECT count(*) n FROM used_assertions').get().n>=1000||!q('INSERT OR IGNORE INTO used_assertions VALUES(?,?) RETURNING id').get(hash(a.jti),a.exp*1000))deny();
  return a;
 }
 const lookup=k=>q('SELECT * FROM intents WHERE key=?').get(hash(k));
 function live(r,phases){if(!r||r.expires<=now()||!phases.includes(r.phase))deny();return r;}
 function resultURL(r,code){const u=new URL(r.callback);u.searchParams.set('shellagram_result',code);u.searchParams.set('shellagram_state',r.state);return u.href;}
 async function receive(input){
  if(!isExact(input,['assertion']))deny();const a=verify(input.assertion);
  if(a.op==='begin'){
   const exists=await checkExisting({uid:a.uid,telegramId:a.telegramId,binding:a.sessionBinding,ownerOnly:true});if(exists===true&&!activateBrowser)return {kind:'already-connected'};
   if(q('SELECT count(*) n FROM intents').get().n>=1000)deny();
   const launch=rand();q('INSERT INTO intents VALUES(?,?,?,?,?,?,?,?,?,NULL,NULL,?)').run(hash(launch),a.appId,a.callback,a.state,a.uid,a.telegramId,a.sessionBinding,a.proofBinding,'launch',now()+ttlMs);
   return {kind:'approval-required',launch};
  }
  const r=live(lookup(a.code),['staged','existing','cancelled','not-connected']);
  // A second assertion with the exact initial app access token is not fresh
  // proof. The originating app must refresh its own provider session on return.
  if(!matches(r,a)||same(r.proof,a.proofBinding))deny();
  if(r.phase==='existing'){if(!activateBrowser||await checkExisting(owner(r))!==true||await activateBrowser({owner:owner(r),flow:r.flow})!==true)deny();if(q("DELETE FROM intents WHERE key=? AND phase='existing'").run(r.key).changes!==1)deny();return {kind:'connected'};}
  if(r.phase!=='staged'){
   if(q('DELETE FROM intents WHERE key=? AND phase=?').run(r.key,r.phase).changes!==1)deny();return {kind:r.phase};
  }
  if(q("UPDATE intents SET phase='finalizing' WHERE key=? AND phase='staged' AND expires>?").run(r.key,now()).changes!==1)deny();
  try{
   if(await activateStaged({owner:owner(r),flow:r.flow})!==true)deny();
   if(activateBrowser&&await activateBrowser({owner:owner(r),flow:r.flow})!==true)deny();
   q('DELETE FROM intents WHERE key=? AND phase=\'finalizing\'').run(r.key);
   return {kind:'connected'};
  }catch{
   try{await revokeStaged({owner:owner(r),flow:r.flow});q('DELETE FROM intents WHERE key=?').run(r.key);}catch{/* cleanup retry */}
   deny();
  }
 }
 async function claim({launch,origin,browserBinding,serviceContext}){
  if(serviceContext!==privateContext||typeof origin!=='string'||!origin||![launch,browserBinding].every(opaque))deny();
  const r=live(lookup(launch),['launch']);validRegistry(r.app,r.callback,origin);
  const context=rand(),flow=rand();if(q("UPDATE intents SET key=?,phase='official',flow=?,browser=? WHERE key=? AND phase='launch' AND expires>?").run(hash(context),flow,hash(browserBinding),r.key,now()).changes!==1)deny();
  return {context,flow,owner:owner(r)};
 }
 // Only private official authorization flow can resolve this temporary owner
 // context. It is not a source for a viewer login.
 function verifyPendingOwner(context){
  if(!opaque(context))return null;const r=lookup(context);
  return r&&r.expires>now()&&r.phase==='official'?{...owner(r),authorizationFlow:r.flow}:null;
 }
 async function officialComplete({context,flow,browserBinding,kind,serviceContext}){
  if(serviceContext!==privateContext||![context,flow,browserBinding].every(opaque)||!['staged','existing','cancelled','not-connected'].includes(kind))deny();
  const r=live(lookup(context),['official']);if(r.flow!==flow||!same(r.browser,hash(browserBinding)))deny();
  if(kind==='existing'){if(!activateBrowser||await checkExisting(owner(r))!==true)deny();}else if(kind!=='staged')await revokeStaged({owner:owner(r),flow:r.flow});
  const code=rand();if(q("UPDATE intents SET key=?,phase=?,browser=NULL WHERE key=? AND phase='official' AND expires>?").run(hash(code),kind,r.key,now()).changes!==1)deny();
  return {returnURL:resultURL(r,code)};
 }
 async function cleanup(){
  for(const r of q('SELECT * FROM intents WHERE expires<=? LIMIT 50').all(now())){
   try{if(r.flow&&['official','staged','finalizing'].includes(r.phase))await revokeStaged({owner:owner(r),flow:r.flow});q('DELETE FROM intents WHERE key=? AND expires<=?').run(r.key,now());}catch{/* retry on next wake; no access granted from expired intents */}
  }
 }
 return Object.freeze({receive,claim,verifyPendingOwner,officialComplete,cleanup,close:()=>db.close()});
}
