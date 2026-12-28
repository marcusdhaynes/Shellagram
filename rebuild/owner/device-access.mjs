// Private, grant-bound device authentication. No install-wide master password,
// phone lookups, shared account selection, or anonymous messaging access.
import {DatabaseSync} from 'node:sqlite';
import {createCipheriv,createDecipheriv,createHmac,randomBytes,timingSafeEqual} from 'node:crypto';
import {chmodSync,mkdirSync,lstatSync} from 'node:fs';
import {dirname} from 'node:path';
const rnd=()=>randomBytes(32).toString('base64url'),opaque=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v),codeShape=v=>typeof v==='string'&&/^[1-9][0-9]{6,14}$/.test(v);
const uuid=v=>typeof v==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v),tg=v=>typeof v==='string'&&/^[1-9][0-9]{0,19}$/.test(v);
const deny=()=>{throw Error('Device entry unavailable')};
const phoneDigits=v=>typeof v==='string'&&/^[1-9][0-9]{6,14}$/.test(v);
// The passphrase is the phone number of the logged-in device itself
// (digits only, as verified from the authorized Telegram account).
export function phonePassphrase(digits){if(!phoneDigits(digits))deny();return digits;}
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
  const passphrase=phonePassphrase(profile.digits),lookup=mac('passphrase',passphrase);
  if(!await current(o,tag))deny();
  db.exec('BEGIN IMMEDIATE');try{q('INSERT INTO device_grants VALUES(?,?,?) ON CONFLICT(uid) DO UPDATE SET lookup=excluded.lookup,payload=excluded.payload').run(o.uid,lookup,seal('grant:'+o.uid,{...o,tag,passphrase,algorithm:'phone-number'}));if(q('UPDATE device_browsers SET active=1,flow=NULL,payload=?,expires=? WHERE id=? AND active=0 AND expires>?').run(seal(s.id,{...b,tag}),now()+ttl,s.id,now()).changes!==1)deny();db.exec('COMMIT');return true;}catch(e){db.exec('ROLLBACK');throw e;}
 }
 function session(token){if(!opaque(token))return null;const id=mac('browser',token),r=q('SELECT * FROM device_browsers WHERE id=? AND active=1 AND expires>?').get(id,now());if(!r)return null;const a=open(id,r.payload);return {...a,id,context:token};}
 async function verify(token){try{const s=session(token);if(!s||!await current(s,s.tag))return null;if(s.kind==='tablet'){const g=q('SELECT lookup FROM device_grants WHERE uid=?').get(s.uid);if(!g||s.lookup!==g.lookup)return null;}return s;}catch{return null;}}
 async function verifyOwner(token){const s=await verify(token);if(!s)return null;return {...selectOwner(s),deviceKind:s.kind};}
 async function unlock(input){
  // Accept the number as people actually type it: +1..., spaces, dashes,
  // parentheses, or the 10-digit national form without the country code.
  // The stored passphrase remains the full international digits.
  if(typeof input!=='string'||input.length>32)deny();
  const digits=input.replace(/[^0-9]/g,'');if(!codeShape(digits))deny();prune();
  let r=q('SELECT * FROM device_grants WHERE lookup=?').get(mac('passphrase',digits));
  if(!r&&digits.length>=10){ // national form: match a grant whose full number ends with the entered digits
   const matches=q('SELECT * FROM device_grants').all().filter(row=>{try{const g=open('grant:'+row.uid,row.payload);return codeShape(g.passphrase)&&g.passphrase.length>digits.length&&g.passphrase.endsWith(digits);}catch{return false;}});
   if(matches.length===1)r=matches[0];
  }
  if(!r)deny();const g=open('grant:'+r.uid,r.payload);
  if(!codeShape(g.passphrase)||!(g.passphrase===digits||(digits.length>=10&&g.passphrase.endsWith(digits)))||!await current(g,g.tag))deny();
  const o=selectOwner(g),token=rnd(),id=mac('browser',token);q('INSERT INTO device_browsers VALUES(?,NULL,?,?,1)').run(id,seal(id,{...o,binding:rnd(),tag:g.tag,lookup:r.lookup,kind:'tablet',csrf:rnd()}),now()+ttl);return token;}
 async function passphrase(token){const s=await verify(token);if(!s||s.kind!=='laptop')deny();
  // Source the number from the linked Telegram account itself (verifiedSelf
  // via grantProfile), not only the stored grant: grants minted before the
  // phone-number passphrase change hold a non-digit code, and a grant may be
  // missing entirely. Refreshing here also rebinds tablet unlock to digits.
  try{const o=selectOwner(s),profile=await grantProfile(o);
   if(profile&&profile.tag===s.tag&&phoneDigits(profile.digits)&&await current(o,s.tag)){
    const digits=phonePassphrase(profile.digits);
    q('INSERT INTO device_grants VALUES(?,?,?) ON CONFLICT(uid) DO UPDATE SET lookup=excluded.lookup,payload=excluded.payload').run(o.uid,mac('passphrase',digits),seal('grant:'+o.uid,{...o,tag:s.tag,passphrase:digits,algorithm:'phone-number'}));
    return digits;
   }
  }catch{/* fall through to the stored grant */}
  const r=q('SELECT * FROM device_grants WHERE uid=?').get(s.uid);if(!r)deny();const g=open('grant:'+s.uid,r.payload);if(g.tag!==s.tag||g.telegramId!==s.telegramId||!codeShape(g.passphrase))deny();return g.passphrase;}
 function cookie(req){const a=(req.headers.cookie||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(cookieName+'='));const t=a.length===1?a[0].slice(cookieName.length+1):null;return opaque(t)?t:null;}
 function setCookie(res,token,age=ttl/1000){const prev=res.getHeader('Set-Cookie');res.setHeader('Set-Cookie',[...(Array.isArray(prev)?prev:prev?[prev]:[]),cookieName+'='+token+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age='+Math.floor(age)]);}
 function forget(token){if(opaque(token))q('DELETE FROM device_browsers WHERE id=?').run(mac('browser',token));}
 return Object.freeze({stage,activate,session,verify,verifyOwner,unlock,passphrase,cookie,setCookie,forget,close:()=>db.close()});
}
