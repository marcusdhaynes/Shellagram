// Private, grant-bound device authentication. No install-wide master password,
// phone lookups, shared account selection, or anonymous messaging access.
import {DatabaseSync} from 'node:sqlite';
import {createCipheriv,createDecipheriv,createHmac,randomBytes,timingSafeEqual} from 'node:crypto';
import {chmodSync,mkdirSync,lstatSync} from 'node:fs';
import {dirname} from 'node:path';
const rnd=()=>randomBytes(32).toString('base64url'),opaque=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v),codeShape=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{16}$/.test(v);
const uuid=v=>typeof v==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v),tg=v=>typeof v==='string'&&/^[1-9][0-9]{0,19}$/.test(v);
const deny=()=>{throw Error('Device entry unavailable')};
const phoneDigits=v=>typeof v==='string'&&/^[1-9][0-9]{6,14}$/.test(v);
// The requested HMAC formula is exact. Each approved connection has its own
// independent 32-byte secret; no operator-held cross-account master key.
export function derivePhonePassphrase(key,digits){if(!Buffer.isBuffer(key)||key.length!==32||!phoneDigits(digits))deny();return createHmac('sha256',key).update('shellagram-phone-v1:'+digits,'utf8').digest().subarray(0,12).toString('base64url');}
const cookieName='__Host-shellagram-device';
export function openDeviceAccess({filename,key,grantTag,grantProfile,now=Date.now,ttl=43200000}){
 if(!filename||!Buffer.isBuffer(key)||key.length!==32||typeof grantTag!=='function'||typeof grantProfile!=='function')deny();
 if(filename!==':memory:'){mkdirSync(dirname(filename),{recursive:true,mode:0o700});try{if(lstatSync(filename).isSymbolicLink())deny()}catch(e){if(e.code!=='ENOENT')throw e;}}
 const db=new DatabaseSync(filename);if(filename!==':memory:')chmodSync(filename,0o600);
 db.exec('PRAGMA trusted_schema=OFF; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS device_grants(uid TEXT PRIMARY KEY,lookup TEXT UNIQUE NOT NULL,payload TEXT NOT NULL) STRICT; CREATE TABLE IF NOT EXISTS device_browsers(id TEXT PRIMARY KEY,flow TEXT UNIQUE,payload TEXT NOT NULL,expires INTEGER NOT NULL,active INTEGER NOT NULL) STRICT;');
 const q=s=>db.prepare(s),mac=(prefix,v)=>createHmac('sha256',key).update(prefix+':'+v).digest('base64url');
 const seal=(id,obj)=>{const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv);c.setAAD(Buffer.from(id));const b=Buffer.concat([c.update(JSON.stringify(obj)),c.final()]);return Buffer.concat([iv,c.getAuthTag(),b]).toString('base64url');};
 const open=(id,p)=>{const b=Buffer.from(p,'base64url'),d=createDecipheriv('aes-256-gcm',key,b.subarray(0,12));d.setAAD(Buffer.from(id));d.setAuthTag(b.subarray(12,28));return JSON.parse(Buffer.concat([d.update(b.subarray(28)),d.final()]).toString());};
 const selectOwner=o=>{if(!o?.ownerOnly||!uuid(o.uid)||!tg(o.telegramId)||!opaque(o.binding))deny();return {uid:o.uid,telegramId:o.telegramId,binding:o.binding,ownerOnly:true};};
 const current=async (o,tag)=>{const v=await grantTag(selectOwner(o));return opaque(v)&&opaque(tag)&&timingSafeEqual(Buffer.from(v),Buffer.from(tag));};
 function prune(){q('DELETE FROM device_browsers WHERE expires<=?').run(now());if(q('SELECT count(*) AS n FROM device_browsers').get().n>=1000)deny();}
 function stage(owner,flow){const o=selectOwner(owner);if(!opaque(flow))deny();prune();const token=rnd(),id=mac('browser',token);q('INSERT INTO device_browsers VALUES(?,?,?,?,0)').run(id,flow,seal(id,{...o,kind:'laptop',csrf:rnd(),tag:null}),now()+180000);return token;}
 async function activate(owner,flow){const o=selectOwner(owner);if(!opaque(flow))deny();const s=q('SELECT * FROM device_browsers WHERE flow=? AND active=0 AND expires>?').get(flow,now());if(!s)deny();const b=open(s.id,s.payload);if(b.uid!==o.uid||b.telegramId!==o.telegramId||b.binding!==o.binding)deny();const tag=await grantTag(o);if(!opaque(tag))deny();
  const profile=await grantProfile(o);if(!profile||profile.tag!==tag||!phoneDigits(profile.digits))deny();
  const existing=q('SELECT * FROM device_grants WHERE uid=?').get(o.uid);let secret=null;
  if(existing){const g=open('grant:'+o.uid,existing.payload);if(g.tag===tag&&g.telegramId===o.telegramId&&g.algorithm==='shellagram-phone-v1'&&opaque(g.key))secret=Buffer.from(g.key,'base64url');}
  if(!secret||secret.length!==32)secret=randomBytes(32);
  const passphrase=derivePhonePassphrase(secret,profile.digits),lookup=mac('passphrase',passphrase);
  if(!await current(o,tag))deny();
  db.exec('BEGIN IMMEDIATE');try{q('INSERT INTO device_grants VALUES(?,?,?) ON CONFLICT(uid) DO UPDATE SET lookup=excluded.lookup,payload=excluded.payload').run(o.uid,lookup,seal('grant:'+o.uid,{...o,tag,passphrase,algorithm:'shellagram-phone-v1',key:secret.toString('base64url')}));if(q('UPDATE device_browsers SET active=1,flow=NULL,payload=?,expires=? WHERE id=? AND active=0 AND expires>?').run(seal(s.id,{...b,tag}),now()+ttl,s.id,now()).changes!==1)deny();db.exec('COMMIT');return true;}catch(e){db.exec('ROLLBACK');throw e;}
 }
 function session(token){if(!opaque(token))return null;const id=mac('browser',token),r=q('SELECT * FROM device_browsers WHERE id=? AND active=1 AND expires>?').get(id,now());if(!r)return null;const a=open(id,r.payload);return {...a,id,context:token};}
 async function verify(token){try{const s=session(token);if(!s||!await current(s,s.tag))return null;if(s.kind==='tablet'){const g=q('SELECT lookup FROM device_grants WHERE uid=?').get(s.uid);if(!g||s.lookup!==g.lookup)return null;}return s;}catch{return null;}}
 async function verifyOwner(token){const s=await verify(token);if(!s)return null;return {...selectOwner(s),deviceKind:s.kind};}
 async function unlock(passphrase){if(!codeShape(passphrase))deny();prune();const r=q('SELECT * FROM device_grants WHERE lookup=?').get(mac('passphrase',passphrase));if(!r)deny();const g=open('grant:'+r.uid,r.payload);if(!codeShape(g.passphrase)||!timingSafeEqual(Buffer.from(g.passphrase),Buffer.from(passphrase))||!await current(g,g.tag))deny();const o=selectOwner(g),token=rnd(),id=mac('browser',token);q('INSERT INTO device_browsers VALUES(?,NULL,?,?,1)').run(id,seal(id,{...o,binding:rnd(),tag:g.tag,lookup:r.lookup,kind:'tablet',csrf:rnd()}),now()+ttl);return token;}
 async function passphrase(token){const s=await verify(token);if(!s||s.kind!=='laptop')deny();const r=q('SELECT * FROM device_grants WHERE uid=?').get(s.uid);if(!r)deny();const g=open('grant:'+s.uid,r.payload);if(g.tag!==s.tag||g.telegramId!==s.telegramId||!codeShape(g.passphrase))deny();return g.passphrase;}
 function cookie(req){const a=(req.headers.cookie||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(cookieName+'='));const t=a.length===1?a[0].slice(cookieName.length+1):null;return opaque(t)?t:null;}
 function setCookie(res,token,age=ttl/1000){const prev=res.getHeader('Set-Cookie');res.setHeader('Set-Cookie',[...(Array.isArray(prev)?prev:prev?[prev]:[]),cookieName+'='+token+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age='+Math.floor(age)]);}
 function forget(token){if(opaque(token))q('DELETE FROM device_browsers WHERE id=?').run(mac('browser',token));}
 return Object.freeze({stage,activate,session,verify,verifyOwner,unlock,passphrase,cookie,setCookie,forget,close:()=>db.close()});
}
