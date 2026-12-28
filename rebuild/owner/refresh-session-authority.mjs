/** Central-only encrypted Supabase refresh authority.
 * No shared database schema/roles; only this broker's own normal auth session.
 * A serialized rotation must succeed for each sensitive liveness check.
 * Single service instance per volume; ambiguous/crashed refresh is fail-closed.
 */
import {DatabaseSync} from 'node:sqlite';
import {createCipheriv,createDecipheriv,randomBytes,createHash,timingSafeEqual} from 'node:crypto';
import {verifySupabaseSession} from './supabase-direct-identity-adapter.mjs';
const rand=()=>randomBytes(32).toString('base64url'),hash=x=>createHash('sha256').update(x).digest('hex');
const uuid=x=>typeof x==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(x);
const opaque=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{43}$/.test(x);
const tg=x=>typeof x==='string'&&/^[1-9]\d{0,23}$/.test(x);
const token=x=>typeof x==='string'&&x.length>=1&&x.length<=8192&&!/[\u0000-\u0020\u007f]/.test(x);
const reject=()=>{throw Error('Verified session unavailable');};
export function openRefreshSessionAuthority({filename,key,issuer,publishableKey,clientSecrets,fetcher=fetch,now=Date.now,allowLoopbackFixture=false,maxAgeMs=300000,cacheMs=0}){
 const u=new URL(issuer);if(!filename||!Buffer.isBuffer(key)||key.length!==32||u.href!==issuer||!u.pathname.endsWith('/auth/v1')||u.username||u.password||u.search||u.hash||u.protocol!=='https:'&&!(allowLoopbackFixture&&u.protocol==='http:'&&['localhost','127.0.0.1'].includes(u.hostname))||!publishableKey||!clientSecrets||maxAgeMs<1000||maxAgeMs>43200000||!Number.isSafeInteger(cacheMs)||cacheMs<0||cacheMs>2000)reject();
 const apps=new Map(Object.entries(clientSecrets));for(const [id,k] of apps)if(!/^[A-Za-z0-9_-]{1,80}$/.test(id)||!opaque(k))reject();
 const db=new DatabaseSync(filename);db.exec(`PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF;
 CREATE TABLE IF NOT EXISTS central_refresh(context_hash TEXT PRIMARY KEY,binding_hash TEXT UNIQUE NOT NULL,payload TEXT NOT NULL,expires INTEGER NOT NULL,lock_id TEXT) STRICT;
 DELETE FROM central_refresh WHERE lock_id IS NOT NULL;`);
 const sql=q=>db.prepare(q),inflight=new Map(),cache=new Map();
 const seal=(aad,v)=>{const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv);c.setAAD(Buffer.from(aad));const b=Buffer.concat([c.update(JSON.stringify(v)),c.final()]);return Buffer.concat([iv,c.getAuthTag(),b]).toString('base64url');};
 const open=(aad,v)=>{const b=Buffer.from(v,'base64url'),d=createDecipheriv('aes-256-gcm',key,b.subarray(0,12));d.setAAD(Buffer.from(aad));d.setAuthTag(b.subarray(12,28));return JSON.parse(Buffer.concat([d.update(b.subarray(28)),d.final()]).toString());};
 function registerVerifiedSession(v,credentials){
  if(!v||!uuid(v.subject)||!uuid(v.providerSessionId)||!Number.isFinite(v.providerExpiresAt)||v.providerExpiresAt<=now()||v.telegramId!=null&&!tg(v.telegramId)||!credentials||Object.keys(credentials).length!==1||!token(credentials.refreshToken))reject();
  sql('DELETE FROM central_refresh WHERE expires<=?').run(now());if(sql('SELECT count(*) n FROM central_refresh').get().n>=1000)reject();
  const context=rand(),binding=rand(),c=hash(context);
  sql('INSERT INTO central_refresh VALUES(?,?,?,?,NULL)').run(c,hash(binding),seal(c,{subject:v.subject,providerSessionId:v.providerSessionId,telegramId:v.telegramId||null,binding,refreshToken:credentials.refreshToken}),now()+maxAgeMs);return context;
 }
 async function refresh(r){
  if(!r||r.expires<=now())return null;const id=r.context_hash;
  const cached=cache.get(id);if(cacheMs&&cached&&cached.until>now()&&r.lock_id==null)return cached.value;
  cache.delete(id);if(inflight.has(id))return inflight.get(id);
  const work=(async()=>{
   const lock=rand(),row=sql('UPDATE central_refresh SET lock_id=? WHERE context_hash=? AND lock_id IS NULL AND expires>? RETURNING *').get(lock,id,now());if(!row)return null;
   try{
    const old=open(id,row.payload);
    const endpoint=issuer+'/token?grant_type=refresh_token',res=await fetcher(endpoint,{method:'POST',headers:{apikey:publishableKey,'Content-Type':'application/json'},body:JSON.stringify({refresh_token:old.refreshToken}),redirect:'error',credentials:'omit',cache:'no-store',signal:AbortSignal.timeout(10000)});
    if(!res.ok||res.url&&res.url!==endpoint)reject();
    const chunks=[];let size=0;for await(const c of res.body){size+=c.length;if(size>100000)reject();chunks.push(Buffer.from(c));}
    const tokens=JSON.parse(Buffer.concat(chunks).toString());
    if(!token(tokens.refresh_token)||tokens.refresh_token===old.refreshToken)reject(); // do not reuse a credential
    const v=await verifySupabaseSession({issuer,publishableKey,accessToken:tokens.access_token,fetcher,now,allowLoopbackFixture});
    if(v.subject!==old.subject||v.providerSessionId!==old.providerSessionId||(v.telegramId||null)!==old.telegramId||row.expires<=now())reject();
    if(!sql('UPDATE central_refresh SET payload=?,lock_id=NULL WHERE context_hash=? AND lock_id=? AND expires>? RETURNING context_hash').get(seal(id,{...old,refreshToken:tokens.refresh_token}),id,lock,now()))reject();
    const value={subject:old.subject,binding:old.binding,telegramId:old.telegramId};if(cacheMs){for(const [k,v]of cache)if(v.until<=now())cache.delete(k);cache.set(id,{value,until:Math.min(row.expires,now()+cacheMs)});}return value;
   }catch{sql('DELETE FROM central_refresh WHERE context_hash=? AND lock_id=?').run(id,lock);return null;}
  })();
  inflight.set(id,work);try{return await work;}finally{inflight.delete(id);}
 }
 async function verifyProviderSession(context){
  if(!opaque(context))return null;const p=await refresh(sql('SELECT * FROM central_refresh WHERE context_hash=?').get(hash(context)));return p?{sub:p.subject,sessionBinding:p.binding}:null;
 }
 async function verifyLiveSession(v){
  if(!uuid(v?.sub)||!opaque(v.sessionBinding))return false;const row=sql('SELECT * FROM central_refresh WHERE binding_hash=?').get(hash(v.sessionBinding));if(!row)return false;
  const prior=open(row.context_hash,row.payload);if(prior.subject!==v.sub)return false;const p=await refresh(row);return !!p&&p.subject===v.sub&&p.binding===v.sessionBinding;
 }
 async function verifyLiveOwner(v){
  let row;if(opaque(v))row=sql('SELECT * FROM central_refresh WHERE context_hash=?').get(hash(v));
  else if(uuid(v?.uid)&&opaque(v.binding)&&tg(v.telegramId))row=sql('SELECT * FROM central_refresh WHERE binding_hash=?').get(hash(v.binding));
  if(!row)return null;const prior=open(row.context_hash,row.payload);
  if(!tg(prior.telegramId)||typeof v==='object'&&(prior.subject!==v.uid||prior.binding!==v.binding||prior.telegramId!==v.telegramId))return null;
  const p=await refresh(row);return p&&tg(p.telegramId)?{uid:p.subject,telegramId:p.telegramId,binding:p.binding,ownerOnly:true}:null;
 }
 async function authenticateClient(id,req){const expected=apps.get(id),header=req?.headers?.authorization;if(!expected||typeof header!=='string'||!header.startsWith('Bearer '))return false;const supplied=header.slice(7);return opaque(supplied)&&timingSafeEqual(Buffer.from(hash(expected),'hex'),Buffer.from(hash(supplied),'hex'));}
 function forget(context){if(opaque(context)){const id=hash(context);cache.delete(id);sql('DELETE FROM central_refresh WHERE context_hash=?').run(id);}}
 return Object.freeze({registerVerifiedSession,verifyProviderSession,verifyLiveSession,verifyLiveOwner,authenticateClient,forget,close:()=>db.close()});
}
