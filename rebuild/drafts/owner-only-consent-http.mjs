/** Draft private owner-only consent service HTTP adapter.
 * Never publicly mount these routes; production requires private authenticated
 * transport and authoritative same-account live identity verification.
 */
import {DatabaseSync} from 'node:sqlite';
import {jwtVerify} from 'jose';
import {openOwnerOnlyTelegram} from './owner-only-telegram.mjs';
const reject=()=>{throw Error('Request rejected');};
const opaque=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{43}$/.test(x);
const uid=x=>typeof x==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(x);
const tg=x=>typeof x==='string'&&/^\d{1,24}$/.test(x);
const routeOps=new Map([['/private/owner-consent/start','start'],['/private/owner-consent/status','status'],['/private/owner-consent/cancel','cancel'],['/private/owner-consent/owner-status','ownerStatus'],['/private/owner-consent/owner-revoke','ownerRevoke']]);
const response=(res,status,body)=>{res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff'});res.end(JSON.stringify(body));};
async function read(req){if(req.headers['content-type']?.split(';')[0]!=='application/json')reject();let n=0;const chunks=[];for await(const c of req){n+=c.length;if(n>8192)reject();chunks.push(c);}return JSON.parse(Buffer.concat(chunks).toString());}
export function openPrivateOwnerConsentHttp({filename,ownerStoreFilename,key,telegram,issuer,verificationKey,keyId,audience='shellagram-owner-consent',authenticateService,verifyLiveOwner,now=Date.now}){
 if(!filename||!ownerStoreFilename||!verificationKey||!keyId||!issuer||typeof authenticateService!=='function'||typeof verifyLiveOwner!=='function')reject();
 const db=new DatabaseSync(filename);db.exec(`PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF;
 CREATE TABLE IF NOT EXISTS consumed_owner_assertions(jti TEXT PRIMARY KEY,expires INTEGER NOT NULL) STRICT;`);
 const sql=q=>db.prepare(q),trusted=new WeakSet(),serviceAuthority=Symbol('private service');
 const adapter=openOwnerOnlyTelegram({filename:ownerStoreFilename,key,telegram,now,
 verifyPrivateService:async x=>x===serviceAuthority,
 verifyOwner:async ctx=>trusted.has(ctx)&&await verifyLiveOwner(ctx.identity)?ctx.identity:null});
 async function handler(req,res){
  try{
   const op=routeOps.get(req.url);if(req.method!=='POST'||!op||!await authenticateService(req))reject();
   const v=await read(req);if(!v||typeof v!=='object'||Object.keys(v).some(k=>!['assertion','flowId'].includes(k))||typeof v.assertion!=='string'||v.assertion.length>4096)reject();
   const {payload:p,protectedHeader:h}=await jwtVerify(v.assertion,verificationKey,{issuer,audience,algorithms:['ES256'],typ:'somniel-owner-consent+jwt',requiredClaims:['sub','sid','telegram_id','op','jti','iat','exp'],maxTokenAge:'60s',currentDate:new Date(now())});
   if(h.kid!==keyId||p.aud!==audience||p.op!==op||!uid(p.sub)||!tg(p.telegram_id)||!opaque(p.sid)||!opaque(p.jti)||p.exp-p.iat!==60||Object.keys(p).some(k=>!['iss','aud','sub','sid','telegram_id','op','jti','iat','exp','approved','flow_id'].includes(k)))reject();
   if(['start','ownerRevoke'].includes(op)?(p.approved!==true||v.flowId!==undefined||p.flow_id!==undefined):p.approved!==undefined)reject();
   if(['status','cancel'].includes(op)?(!opaque(v.flowId)||p.flow_id!==v.flowId):v.flowId!==undefined||p.flow_id!==undefined)reject();
   const identity=Object.freeze({uid:p.sub,telegramId:p.telegram_id,binding:p.sid,ownerOnly:true});
   if(!await verifyLiveOwner(identity))reject();
   sql('DELETE FROM consumed_owner_assertions WHERE expires<=?').run(now());
   if(sql('SELECT count(*) n FROM consumed_owner_assertions').get().n>=1000)reject();
   if(!sql('INSERT OR IGNORE INTO consumed_owner_assertions VALUES(?,?) RETURNING jti').get(p.jti,p.exp*1000))reject();
   const context=Object.freeze({identity});trusted.add(context);
   const input={context,serviceContext:serviceAuthority,...(['start','ownerRevoke'].includes(op)?{consent:true}:['status','cancel'].includes(op)?{flowId:v.flowId}:{})};
   return response(res,200,await adapter[op](input));
  }catch{return response(res,403,{error:'Owner consent request rejected'});}
 }
 return Object.freeze({handler,cleanupExpired:adapter.cleanupExpired,close:async()=>{await adapter.close();db.close();}});
}
