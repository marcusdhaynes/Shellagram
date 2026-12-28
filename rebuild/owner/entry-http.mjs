/** Unmounted owner-only direct entry. Existing live server remains unchanged.
 * No legacy Store, passphrase, vault, phone or generic session issuer.
 * No message/data routes here: status-only until separate viewer qualifies.
 */
import {DatabaseSync} from 'node:sqlite';
import {createCipheriv,createDecipheriv,randomBytes,createHash,timingSafeEqual} from 'node:crypto';
import {chmodSync,lstatSync,mkdirSync} from 'node:fs';
import {dirname,resolve} from 'node:path';
import {readFileSync} from 'node:fs';
import {createServer as createProductionViewer} from '../server.mjs';
import {createOwnerOnlySomnielAuthHandler} from '../somniel-auth.mjs';
const random=()=>randomBytes(32).toString('base64url'),hash=s=>createHash('sha256').update(s).digest('hex');
const opaque=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{43}$/.test(s);
const uuid=s=>typeof s==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);
const equal=(a,b)=>opaque(a)&&opaque(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const COOKIE='__Host-shellagram-owner-entry';
const deny=()=>{throw Error('Owner entry unavailable');};
const cookieValue=req=>{const v=(req.headers.cookie||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(COOKIE+'='));const s=v.length===1?v[0].slice(COOKIE.length+1):null;return opaque(s)?s:null;};
function cookie(res,value,age){const old=res.getHeader('Set-Cookie');res.setHeader('Set-Cookie',[...(Array.isArray(old)?old:old?[old]:[]),COOKIE+'='+value+'; Path=/; Max-Age='+age+'; Secure; HttpOnly; SameSite=Lax']);}
const json=(res,status,v)=>{res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'});res.end(JSON.stringify(v));};
const redirect=(res,target)=>{res.writeHead(303,{Location:target,'Cache-Control':'no-store','Referrer-Policy':'no-referrer'});res.end();};
async function post(req,expected,csrf){if(req.headers['content-type']?.split(';')[0]!=='application/x-www-form-urlencoded')deny();let n=0;const chunks=[];for await(const c of req){n+=c.length;if(n>1024)deny();chunks.push(c)}const x=new URLSearchParams(Buffer.concat(chunks).toString());if([...x.keys()].sort().join(',')!=='confirm,csrf'||x.get('confirm')!==expected||!equal(x.get('csrf'),csrf))deny();}
const html=(res,{connected,csrf})=>{
 const message=connected?'Your existing, independently authorized Telegram connection is active. No additional Telegram QR scan is needed.':'Signed in to Somniel. No independently verified, active Telegram owner connection is available. No messages are accessible here. A new owner-approved connection requires Telegram’s official authorization.';
 const form=(path,action,label)=>'<form method="post" action="'+path+'"><input type="hidden" name="csrf" value="'+csrf+'"><button type="submit" name="confirm" value="'+action+'">'+label+'</button></form>';
 res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"});
 res.end('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Shellagram · Owner entry</title><style>body{font:16px system-ui;background:#111a2d;color:#e6edf7;max-width:50rem;margin:5rem auto;padding:1rem}button{padding:1rem;margin:0.5rem 0}</style><h1>Shellagram Account</h1><p role="status">'+message+'</p>'+ (connected?form('/api/account/telegram/revoke','revoke','Disconnect this Telegram account'):'')+form('/api/logout','logout','Sign out of Shellagram')+'</html>');
};
export function openOwnerEntry({origin,filename,key,identity,ownerService,privateServiceContext,fetcher=fetch,now=Date.now,viewer=null,sessionTtlMs=300000}){
 const u=new URL(origin);if(!Number.isSafeInteger(sessionTtlMs)||sessionTtlMs<1000||sessionTtlMs>43200000||u.protocol!=='https:'||u.origin!==origin||!filename||!Buffer.isBuffer(key)||key.length!==32||
  !identity||!['registerOwnSession','verifyIdentity','forget'].every(k=>typeof identity[k]==='function')||!ownerService||!['ownerStatus','ownerRevoke'].every(k=>typeof ownerService[k]==='function')||privateServiceContext==null)deny();
 if(filename!==':memory:'){mkdirSync(dirname(filename),{recursive:true,mode:0o700});try{if(lstatSync(filename).isSymbolicLink())deny();}catch(e){if(e.code!=='ENOENT')throw e;}}
 const db=new DatabaseSync(filename);if(filename!==':memory:')chmodSync(filename,0o600);
 db.exec('PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS owner_browser(id TEXT PRIMARY KEY,payload TEXT NOT NULL,expires INTEGER NOT NULL) STRICT;');
 const sql=q=>db.prepare(q);
 const seal=(id,obj)=>{const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv);c.setAAD(Buffer.from(id));const data=Buffer.concat([c.update(JSON.stringify(obj)),c.final()]);return Buffer.concat([iv,c.getAuthTag(),data]).toString('base64url');};
 const open=(id,payload)=>{const b=Buffer.from(payload,'base64url'),d=createDecipheriv('aes-256-gcm',key,b.subarray(0,12));d.setAAD(Buffer.from(id));d.setAuthTag(b.subarray(12,28));return JSON.parse(Buffer.concat([d.update(b.subarray(28)),d.final()]).toString());};
 const authHandler=createOwnerOnlySomnielAuthHandler({origin,fetcher,now,registerOwnSession:identity.registerOwnSession});
 const viewAssets=new Map(),requestSessions=new WeakMap();
 let viewServer=null;
 if(viewer!==null){
  if(!viewer?.publicDir||!viewer.telegram||typeof ownerService.withOwnerRead!=='function'||typeof ownerService.ownerReadBinding!=='function')deny();
  for(const [path,file,type] of [['/','index.html','text/html; charset=utf-8'],['/app.js','app.js','text/javascript; charset=utf-8'],['/api.js','api.js','text/javascript; charset=utf-8'],['/style.css','style.css','text/css; charset=utf-8']]){
   viewAssets.set(path,{type,body:readFileSync(resolve(viewer.publicDir,file))});
  }
  viewServer=createProductionViewer({origin,telegram:viewer.telegram,ownerReadMode:{
   sessionForRequest:req=>requestSessions.get(req)||null,
   withRead:(s,fn,opts)=>ownerService.withOwnerRead({context:s.context,serviceContext:privateServiceContext,grantBinding:s.grantBinding},fn,opts)
  }});
 }
 const dataRoute=p=>p==='/api/dialogs'||p==='/api/search'||p==='/api/files'||/^\/api\/dialogs\/[\w-]{43}\/(?:messages|calendar-bounds|calendar-month)$/.test(p)||/^\/api\/media\/[\w-]{43}$/.test(p);
 const serveAsset=(res,path)=>{const a=viewAssets.get(path);res.writeHead(200,{'Content-Type':a.type,'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; media-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"});res.end(a.body);};
 async function ownerJson(req,s,keys=[],max=128){
  if(req.headers['content-type']?.split(';')[0]!=='application/json'||!equal(req.headers['x-csrf-token'],s.csrf))deny();
  let n=0;const chunks=[];for await(const c of req){n+=c.length;if(n>max)deny();chunks.push(c);}
  const v=JSON.parse(Buffer.concat(chunks).toString());if(!v||Array.isArray(v)||typeof v!=='object'||Object.keys(v).sort().join(',')!==keys.slice().sort().join(','))deny();return v;
 }

 const limits=new Map();
 function rate(req){const ip=req.socket.remoteAddress||'unknown',t=now();for(const [k,v] of limits)if(v.until<t)limits.delete(k);if(limits.size>2048)deny();let v=limits.get(ip);if(!v){v={n:0,until:t+60000};limits.set(ip,v);}if(++v.n>120)deny();}
 function get(req){const sid=cookieValue(req);if(!sid)return null;const id=hash(sid),r=sql('SELECT * FROM owner_browser WHERE id=?').get(id);if(!r)return null;const session=open(id,r.payload);if(r.expires<=now()){sql('DELETE FROM owner_browser WHERE id=?').run(id);identity.forget(session.context);return null;}return {...session,id};}
 function clear(session){if(session){sql('DELETE FROM owner_browser WHERE id=?').run(session.id);identity.forget(session.context);}}
 function issue(req,res,bound){if(!bound||!uuid(bound.uid)||!opaque(bound.context)||Object.keys(bound).sort().join(',')!=='context,uid')deny();
  sql('DELETE FROM owner_browser WHERE expires<=?').run(now());if(sql('SELECT count(*) n FROM owner_browser').get().n>=500)deny();clear(get(req));const sid=random(),id=hash(sid);sql('INSERT INTO owner_browser VALUES(?,?,?)').run(id,seal(id,{uid:bound.uid,context:bound.context,csrf:random()}),now()+sessionTtlMs);cookie(res,sid,Math.floor(sessionTtlMs/1000));
 }
 async function authenticated(req,res){const s=get(req);if(!s)return null;try{const live=await identity.verifyIdentity(s.context);if(live?.sub!==s.uid||!opaque(live.sessionBinding))deny();return s;}catch{clear(s);cookie(res,'',0);return null;}}
 async function connected(s){try{const v=await ownerService.ownerStatus({context:s.context,serviceContext:privateServiceContext});return v?.connected===true&&Object.keys(v).length===1;}catch{return false;}}
 async function handler(req,res){
  try{
   const url=new URL(req.url,origin),path=url.pathname;rate(req);if(url.origin!==origin||req.headers.host!==u.host||url.username||url.password||url.hash)deny();
   if(path==='/auth/login'||path==='/api/login'){
    if(req.method!=='GET')deny();if(await authenticated(req,res))return redirect(res,'/');
    return authHandler({request:req,response:res,url,issueOwnerBrowserSession:v=>issue(req,res,v)});
   }
   if(path.startsWith('/auth/')){
    if(!['GET','POST'].includes(req.method)||req.method==='POST'&&req.headers.origin!==origin)deny();
    return authHandler({request:req,response:res,url,issueOwnerBrowserSession:v=>issue(req,res,v)});
   }
   // The released viewer's calendar, chat, search, and media implementation
   // can run behind the owner-only session boundary. No legacy access routes
   // are enabled by this application mode.
   if(viewServer&&(dataRoute(path)||viewAssets.has(path)||path==='/api/me'||path==='/api/telegram/disconnect'||path==='/api/logout'||path==='/api/telegram/connect'||/^\/api\/telegram\/connect\/[\w-]{43}(?:\/password)?$/.test(path))){
    if(viewAssets.has(path)&&path!=='/'){if(req.method!=='GET'||url.search)deny();return serveAsset(res,path);}
    const s=await authenticated(req,res);
    if(!s){if(path==='/'&&req.method==='GET')return redirect(res,'/auth/login');if(path==='/api/me'&&req.method==='GET')return json(res,200,{user:null,telegram:{connected:false},ownerOnly:true,configured:false});return json(res,401,{error:'Sign in with Somniel'});}
    if(path==='/'&&req.method==='GET'&&!url.search)return serveAsset(res,path);
    if(path==='/api/me'&&req.method==='GET'&&!url.search)return json(res,200,{user:{id:s.uid,name:'Somniel account'},csrf:s.csrf,telegram:{connected:await connected(s)},ownerOnly:true,configured:viewer.allowDirectOwnerStart===true,tabletAccess:false});
    if((path==='/api/logout'||path==='/api/telegram/disconnect')&&req.method==='POST'&&!url.search&&req.headers.origin===origin){
     await ownerJson(req,s);
     if(path==='/api/logout'){clear(s);cookie(res,'',0);return json(res,200,{ok:true});}
     const result=await ownerService.ownerRevoke({context:s.context,serviceContext:privateServiceContext,consent:true});
     if(!result||typeof result.revoked!=='boolean'||Object.keys(result).length!==1)deny();
     return json(res,200,{ok:true});
    }
    if(viewer.allowDirectOwnerStart===true&&!url.search){
     const opts={context:s.context,serviceContext:privateServiceContext};
     if(path==='/api/telegram/connect'&&req.method==='POST'&&req.headers.origin===origin){
      const v=await ownerJson(req,s,['consent','phoneDerivedConsent']);
      if(v.consent!==true||v.phoneDerivedConsent!==false)deny();
      return json(res,202,await ownerService.start({...opts,consent:true,directOwnerConsent:true}));
     }
     const fm=path.match(/^\/api\/telegram\/connect\/([\w-]{43})(\/password)?$/);
     if(fm&&fm[2]&&req.method==='POST'&&req.headers.origin===origin){const v=await ownerJson(req,s,['password'],4096);return json(res,202,await ownerService.submitOfficialPassword({...opts,flowId:fm[1],password:v.password}));}
     if(fm&&!fm[2]&&req.method==='GET')return json(res,200,await ownerService.status({...opts,flowId:fm[1]}));
     if(fm&&!fm[2]&&req.method==='DELETE'&&req.headers.origin===origin){if(!equal(req.headers['x-csrf-token'],s.csrf))deny();let n=0;for await(const chunk of req){n+=chunk.length;if(n>0)deny();}return json(res,200,await ownerService.cancel({...opts,flowId:fm[1]}));}
    }
    if(dataRoute(path)&&req.method==='GET'){
     const grantBinding=await ownerService.ownerReadBinding({context:s.context,serviceContext:privateServiceContext});if(!opaque(grantBinding))deny();
     const scope=createHash('sha256').update('owner-view-v1:'+s.id+':'+s.uid+':'+grantBinding).digest('base64url');
     requestSessions.set(req,{user:{id:s.uid},scope,context:s.context,grantBinding});
     try{return await viewServer.listeners('request')[0](req,res);}finally{requestSessions.delete(req);}
    }
    return json(res,404,{error:'Not found'});
   }
   // Only an explicit small owner entry route set. No legacy "unlock",
   // share/passphrase/vault/phone, generic APIs, data or export routes.
   if(!['/','/account','/api/me','/api/logout','/api/account/telegram/revoke'].includes(path)||url.search)return json(res,404,{error:'Not found'});
   const s=await authenticated(req,res);
   if(!s){if(req.method==='GET'&&['/','/account'].includes(path))return redirect(res,'/auth/login');return json(res,401,{error:'Sign in with Somniel'});}
   if(req.method==='GET'&&['/','/account'].includes(path))return html(res,{connected:await connected(s),csrf:s.csrf});
   if(req.method==='GET'&&path==='/api/me')return json(res,200,{signedIn:true,telegram:{connected:await connected(s)},ownerOnly:true});
   if(req.method!=='POST'||req.headers.origin!==origin||!['/api/logout','/api/account/telegram/revoke'].includes(path))deny();
   await post(req,path==='/api/logout'?'logout':'revoke',s.csrf);
   if(path==='/api/logout'){clear(s);cookie(res,'',0);return redirect(res,'/auth/login');}
   const result=await ownerService.ownerRevoke({context:s.context,serviceContext:privateServiceContext,consent:true});
   if(!result||typeof result.revoked!=='boolean'||Object.keys(result).length!==1)deny();
   return redirect(res,'/account');
  }catch{return json(res,403,{error:'Owner entry unavailable'});}
 }
 return Object.freeze({handler,close:()=>{if(viewServer)viewServer.emit('close');db.close();}});
}
