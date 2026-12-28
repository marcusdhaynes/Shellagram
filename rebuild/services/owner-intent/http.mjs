import {randomBytes,createHash,timingSafeEqual} from 'node:crypto';
const rand=()=>randomBytes(32).toString('base64url'),hash=x=>createHash('sha256').update(x).digest('base64url'),opaque=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{43}$/.test(x);
const same=(a,b)=>opaque(a)&&opaque(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const deny=()=>{throw Error('Owner approval unavailable');};
const COOKIE='__Host-shellagram-owner-approval';
const safeQR=x=>typeof x==='string'&&/^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(x)&&x.length<=500000;
const json=(res,status,body)=>{res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff'});res.end(JSON.stringify(body));};
async function body(req,max){let n=0;const parts=[];for await(const b of req){n+=b.length;if(n>max)deny();parts.push(b);}return Buffer.concat(parts).toString('utf8');}
function cookieValue(req){const rows=(req.headers.cookie||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(COOKIE+'='));const v=rows.length===1?rows[0].slice(COOKIE.length+1):null;return opaque(v)?v:null;}
function writeCookie(res,v,age){const prev=res.getHeader('Set-Cookie');res.setHeader('Set-Cookie',[...(Array.isArray(prev)?prev:prev?[prev]:[]),COOKIE+'='+v+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age='+age]);}
const JS=`
const csrf=document.querySelector('meta[name=owner-csrf]').content;
const status=document.querySelector('#status'),qr=document.querySelector('#qr'),cancel=document.querySelector('#cancel'),passwordForm=document.querySelector('#password-form'),passwordInput=document.querySelector('#password');let busy=false,closed=false;
const msg=s=>{status.textContent=s;};
async function step(action='status',password=null){
 if(closed||busy)return;busy=true;
 try{
  const r=await fetch('/sso/owner-from-app/'+action,{method:'POST',headers:{'Content-Type':'application/json','X-Owner-CSRF':csrf},body:action==='password'?JSON.stringify({password}):'{}',cache:'no-store',credentials:'same-origin',redirect:'error'});
  if(!r.ok)throw Error('Approval unavailable');
  const v=await r.json();
  if(v.returnURL){closed=true;passwordInput.value='';passwordForm.hidden=true;qr.hidden=true;qr.removeAttribute('src');location.assign(v.returnURL);return;}
  passwordForm.hidden=v.state!=='password';if(passwordForm.hidden)passwordInput.value='';
  if(v.state==='qr'&&typeof v.qrDataUrl==='string'&&/^data:image\\/png;base64,[A-Za-z0-9+/=]+$/.test(v.qrDataUrl)){qr.src=v.qrDataUrl;qr.hidden=false;msg('Scan the QR code in your own official Telegram app under Settings → Devices → Link Desktop Device. Approve Shellagram only if you want to connect this account.');}
  else {qr.hidden=true;qr.removeAttribute('src');msg(v.state==='password'?'Telegram requires your two-step verification password. Shellagram sends it directly through the official MTProto authorization, without storing it.':v.state==='password-required'?'Telegram requires additional verification. This connection cannot complete here. Cancel to return.':v.state==='failed'?'Authorization did not complete. Cancel to return.':'Waiting for official Telegram authorization…');}
 }catch{qr.hidden=true;qr.removeAttribute('src');msg('Authorization could not be completed. Cancel or return to your original app.');}
 finally{busy=false;if(!closed&&action!=='cancel')setTimeout(()=>step(),1800);}
}
cancel.addEventListener('click',()=>{if(!busy){passwordInput.value='';step('cancel');}});passwordForm.addEventListener('submit',e=>{e.preventDefault();if(!busy&&passwordInput.value){const p=passwordInput.value;passwordInput.value='';step('password',p);}});step();
`;
function page(res,s){
 res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"});res.end('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="owner-csrf" content="'+s.csrf+'"><title>Connect Telegram to Shellagram</title><style>body{font:16px system-ui;background:#111a2d;color:#eef4ff;text-align:center;max-width:38rem;padding:1.5rem;margin:5vh auto}img{width:min(280px,90vw);height:auto}button{padding:.7rem 1rem;margin:1rem}p{line-height:1.5}</style><h1>Connect Telegram to Shellagram</h1><p>Shellagram can display the cloud conversations and files that you authorize for your own Telegram account. Access stays scoped to your authorized account. This browser may retrieve its private tablet passphrase in Account after the connection is complete. Keep that passphrase private. You can disconnect in Account or Telegram Devices. Approve this connection only for your own account.</p><p id="status" role="status">Preparing official Telegram authorization…</p><img id="qr" alt="Official Telegram login QR code" hidden><br><form id="password-form" hidden><label for="password">Telegram two-step verification password</label><br><input id="password" type="password" maxlength="512" autocomplete="current-password" required><button type="submit">Verify with Telegram</button></form><button id="cancel" type="button">Cancel and return</button><script src="/sso/owner-from-app/approval.js"></script></html>');
}
export function createOwnerIntentHttp({origin,authority,ownerService,privateContext,deviceAccess=null,now=Date.now}){
 const u=new URL(origin);if(u.protocol!=='https:'||u.origin!==origin||!authority||!ownerService||privateContext==null)deny();
 const sessions=new Map();
 function prune(){for(const [k,s]of sessions)if(s.expires<=now())sessions.delete(k);if(sessions.size>=250)deny();}
 function ours(req){if(req.headers.host!==u.host)deny();const url=new URL(req.url,origin);if(url.origin!==origin||url.search||url.hash)deny();return url.pathname;}
 async function handle(req,res){
  try{
   const path=ours(req);
   if(path==='/internal/owner-intent/edge'){
    if(req.method!=='POST'||req.headers['content-type']?.split(';')[0]!=='application/json')deny();
    const v=await authority.receive(JSON.parse(await body(req,5000)));return json(res,200,v);
   }
   if(path==='/sso/owner-from-app/approval.js'){
    if(req.method!=='GET')deny();res.writeHead(200,{'Content-Type':'text/javascript; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});return res.end(JS);
   }
   if(path==='/sso/owner-from-app/start'){
    if(req.method!=='POST'||req.headers['content-type']?.split(';')[0]!=='application/x-www-form-urlencoded')deny();
    const p=new URLSearchParams(await body(req,256));if([...p.keys()].join(',')!=='launch'||!opaque(p.get('launch')))deny();
    prune();const browserBinding=rand(),claim=await authority.claim({launch:p.get('launch'),origin:req.headers.origin,browserBinding,serviceContext:privateContext});
    const s={...claim,browserBinding,csrf:rand(),expires:now()+180000,busy:false};
    // The verified source-app opt-in starts this visible consent page; the QR
    // still requires the account owner's official approval.
    let started;try{started=await ownerService.start({context:s.context,serviceContext:privateContext,consent:true});}catch{started={};}
    if(deviceAccess&&started.state==='already-connected'){const r=await authority.officialComplete({context:s.context,flow:s.flow,browserBinding:s.browserBinding,kind:'existing',serviceContext:privateContext});const token=deviceAccess.stage(s.owner,s.flow);deviceAccess.forget(deviceAccess.cookie(req));deviceAccess.setCookie(res,token);res.writeHead(303,{Location:r.returnURL,'Cache-Control':'no-store','Referrer-Policy':'no-referrer'});return res.end();}
    if(!opaque(started.flowId)){const r=await authority.officialComplete({context:s.context,flow:s.flow,browserBinding:s.browserBinding,kind:'not-connected',serviceContext:privateContext});res.writeHead(303,{Location:r.returnURL,'Cache-Control':'no-store','Referrer-Policy':'no-referrer'});return res.end();}
    s.telegramFlow=started.flowId;sessions.set(hash(browserBinding),s);writeCookie(res,browserBinding,180);return page(res,s);
   }
   if(!['/sso/owner-from-app/status','/sso/owner-from-app/cancel','/sso/owner-from-app/password'].includes(path)||req.method!=='POST'||req.headers.origin!==origin||req.headers['content-type']?.split(';')[0]!=='application/json')deny();
   const browserBinding=cookieValue(req),s=browserBinding&&sessions.get(hash(browserBinding));if(!s||s.expires<=now()||s.busy||!same(s.csrf,req.headers['x-owner-csrf']))deny();
   const raw=await body(req,path.endsWith('/password')?4096:32);
   if(!path.endsWith('/password')&&raw!=='{}')deny();
   s.busy=true;try{
    if(path.endsWith('/password')){const v=JSON.parse(raw);if(!v||typeof v!=='object'||Object.keys(v).join(',')!=='password'||typeof v.password!=='string')deny();const answer=await ownerService.submitOfficialPassword({context:s.context,serviceContext:privateContext,flowId:s.telegramFlow,password:v.password});return json(res,200,{state:answer.state});}
    let kind;
    if(path.endsWith('/cancel')){
     try{await ownerService.cancel({context:s.context,serviceContext:privateContext,flowId:s.telegramFlow});}catch{/* staged cleanup is independently confirmed below */}
     kind='cancelled';
    }else{
     const status=await ownerService.status({context:s.context,serviceContext:privateContext,flowId:s.telegramFlow});
     if(status.state==='staged')kind='staged';
     else return json(res,200,{state:['qr','pending','password','password-required','failed','cancelled'].includes(status.state)?status.state:'failed',...(status.state==='qr'&&safeQR(status.qrDataUrl)?{qrDataUrl:status.qrDataUrl}:{})});
    }
    const result=await authority.officialComplete({context:s.context,flow:s.flow,browserBinding:s.browserBinding,kind,serviceContext:privateContext});
    if(deviceAccess&&kind==='staged'){const token=deviceAccess.stage(s.owner,s.flow);deviceAccess.forget(deviceAccess.cookie(req));deviceAccess.setCookie(res,token);}
    sessions.delete(hash(browserBinding));writeCookie(res,'',0);return json(res,200,result);
   }finally{s.busy=false;}
  }catch{return json(res,403,{error:'Owner approval unavailable'});}
 }
 const matches=path=>path==='/internal/owner-intent/edge'||path.startsWith('/sso/owner-from-app/');
 return Object.freeze({handle,matches,cleanup:()=>{for(const [k,s]of sessions)if(s.expires<=now())sessions.delete(k);return authority.cleanup();}});
}
