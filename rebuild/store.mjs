import {DatabaseSync} from 'node:sqlite';
import {createCipheriv,createDecipheriv,createHash,createHmac,randomBytes} from 'node:crypto';
import {mkdirSync,chmodSync,lstatSync} from 'node:fs';
import {dirname} from 'node:path';
export const token=()=>randomBytes(32).toString('base64url');
const hash=t=>createHash('sha256').update(t).digest('hex');
export function keyFromEnv(value){const k=Buffer.from(value||'','base64');if(k.length!==32)throw Error('SESSION_KEY must decode to 32 bytes');return k}
export class Store{
 constructor(filename,key){
  if(!Buffer.isBuffer(key)||key.length!==32)throw Error('32-byte encryption key required');
  this.key=key;
  if(filename!==':memory:'){mkdirSync(dirname(filename),{recursive:true,mode:0o700});try{if(lstatSync(filename).isSymbolicLink())throw Error('Database symlink prohibited')}catch(e){if(e.code!=='ENOENT')throw e}}
  this.db=new DatabaseSync(filename);if(filename!==':memory:')chmodSync(filename,0o600);
  this.db.exec('PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS browser (id TEXT PRIMARY KEY, user TEXT NOT NULL, payload TEXT NOT NULL, expires INTEGER NOT NULL);CREATE TABLE IF NOT EXISTS telegram (id TEXT PRIMARY KEY, payload TEXT NOT NULL);CREATE TABLE IF NOT EXISTS pending_telegram (id TEXT PRIMARY KEY,payload TEXT NOT NULL,cleanup_at INTEGER NOT NULL);CREATE TABLE IF NOT EXISTS tablet_access (uid TEXT PRIMARY KEY, digest TEXT NOT NULL UNIQUE, version TEXT NOT NULL, binding TEXT NOT NULL);')
 }
 seal(aad,obj){const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',this.key,iv);c.setAAD(Buffer.from(aad));const body=Buffer.concat([c.update(JSON.stringify(obj)),c.final()]);return Buffer.concat([iv,c.getAuthTag(),body]).toString('base64url')}
 open(aad,value){const b=Buffer.from(value,'base64url'),c=createDecipheriv('aes-256-gcm',this.key,b.subarray(0,12));c.setAAD(Buffer.from(aad));c.setAuthTag(b.subarray(12,28));return JSON.parse(Buffer.concat([c.update(b.subarray(28)),c.final()]).toString())}
 issue(user,access=null){const sid=token(),id=hash(sid),csrf=token(),expires=Date.now()+12*3600_000;this.db.prepare('DELETE FROM browser WHERE expires<?').run(Date.now());this.db.prepare('INSERT INTO browser VALUES(?,?,?,?)').run(id,user.id,this.seal('browser:'+id,{user,csrf,access}),expires);return {sid,csrf}}
 read(sid){if(!sid||!/^[\w-]{43}$/.test(sid))return null;const id=hash(sid),row=this.db.prepare('SELECT * FROM browser WHERE id=? AND expires>?').get(id,Date.now());if(!row)return null;const session=this.open('browser:'+id,row.payload);if(session.access&&!this.accessValid(session.user.id,session.access)){this.clear(sid);return null}return session}
 clear(sid){if(sid)this.db.prepare('DELETE FROM browser WHERE id=?').run(hash(sid))}
 get(uid){const r=this.db.prepare('SELECT payload FROM telegram WHERE id=?').get(uid);return r?this.open('telegram:'+uid,r.payload):null}
 set(uid,obj){this.db.prepare('INSERT INTO telegram VALUES(?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload').run(uid,this.seal('telegram:'+uid,obj))}
 delete(uid){this.db.prepare('DELETE FROM tablet_access WHERE uid=?').run(uid);this.db.prepare('DELETE FROM telegram WHERE id=?').run(uid)}
 accessDigest(code){return createHmac('sha256',this.key).update('tablet-access-v1:'+code).digest('hex')}
 accessBinding(uid){const row=this.get(uid);return row&&createHmac('sha256',this.key).update('tablet-binding-v1:'+row.session).digest('hex')}
 createAccess(uid){const binding=this.accessBinding(uid);if(!binding)throw Error('Connect Telegram first');const code=randomBytes(12).toString('base64url'),version=token();this.db.prepare('INSERT INTO tablet_access VALUES(?,?,?,?) ON CONFLICT(uid) DO UPDATE SET digest=excluded.digest,version=excluded.version,binding=excluded.binding').run(uid,this.accessDigest(code),version,binding);return code}
 revokeAccess(uid){this.db.prepare('DELETE FROM tablet_access WHERE uid=?').run(uid)}
 accessValid(uid,version){const row=this.db.prepare('SELECT version,binding FROM tablet_access WHERE uid=?').get(uid);return !!row&&row.version===version&&row.binding===this.accessBinding(uid)}
 authenticateAccess(code){if(typeof code!=='string'||! /^(?:[A-Za-z0-9_-]{16}|[A-Za-z0-9_-]{24})$/.test(code))return null;const row=this.db.prepare('SELECT uid,version,binding FROM tablet_access WHERE digest=?').get(this.accessDigest(code));return row&&row.binding===this.accessBinding(row.uid)?row:null}
 pendingSet(id,obj,cleanupAt){this.db.prepare('INSERT INTO pending_telegram VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload,cleanup_at=excluded.cleanup_at').run(id,this.seal('pending:'+id,obj),cleanupAt)}
 pendingDelete(id){this.db.prepare('DELETE FROM pending_telegram WHERE id=?').run(id)}
 pendingDue(now=Date.now()){return this.db.prepare('SELECT * FROM pending_telegram WHERE cleanup_at<=? LIMIT 20').all(now).map(r=>({id:r.id,...this.open('pending:'+r.id,r.payload)}))}
 promote(uid,id,obj){this.db.exec('BEGIN IMMEDIATE');try{this.set(uid,obj);this.pendingDelete(id);this.db.exec('COMMIT')}catch(e){this.db.exec('ROLLBACK');throw e}}
 close(){this.db.close()}
}
