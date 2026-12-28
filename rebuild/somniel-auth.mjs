// Shellagram's app-local BFF for canonical Somniel identity.
// The shared Somniel provider and BotFather configuration remain untouched.
import { randomBytes, createHash, timingSafeEqual } from 'node:crypto';
const PROJECT='https://tbrqqjrzknhdnwcpkqro.supabase.co';
const PUBLIC_KEY='sb_publishable_BlALANbrrBPf_0IHiuL7HQ_55P6XiTS';
const POLICY='https://marcusdhaynes.github.io/Somniel/somniel-login/provider-availability.json';
const PANEL='https://marcusdhaynes.github.io/Somniel/somniel-login/v1/panel.mjs';
const PROVIDERS=new Set(['apple','google','azure','github','custom:amazon','facebook','twitter','linkedin_oidc','custom:tiktok','custom:reddit','custom:snapchat','custom:telegram','custom:line','discord','twitch']);
const COOKIE='__Host-shellagram_login';
const random=()=>randomBytes(32).toString('base64url');
const hash=v=>createHash('sha256').update(v).digest('base64url');
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const secureEqual=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.length===b.length&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const cookieValue=req=>{const found=(req.headers.cookie||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(COOKIE+'='));return found.length===1?found[0].slice(COOKIE.length+1):null;};
function writeCookie(res,value,maxAge){const v=COOKIE+'='+value+'; Path=/; Max-Age='+maxAge+'; Secure; HttpOnly; SameSite=Lax';const existing=res.getHeader('Set-Cookie');res.setHeader('Set-Cookie',[...(Array.isArray(existing)?existing:existing?[existing]:[]),v]);}
const authHeaders={apikey:PUBLIC_KEY,'Content-Type':'application/json'};
function response(res,status,body,headers={}){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff',...headers});res.end(JSON.stringify(body));}
async function jsonBody(req){if(req.headers['content-type']?.split(';')[0]!=='application/json')throw Error('Invalid request');let size=0,parts=[];for await(const chunk of req){size+=chunk.length;if(size>16384)throw Error('Invalid request');parts.push(chunk);}let data=JSON.parse(Buffer.concat(parts).toString('utf8'));if(!data||typeof data!=='object'||Array.isArray(data))throw Error('Invalid request');return data;}
function safeName(user){let n=user.user_metadata?.display_name||user.user_metadata?.full_name||user.email?.split('@')[0]||'Somniel account';return typeof n==='string'?n.slice(0,80):'Somniel account';}
function numericId(x){if(typeof x==='number'&&Number.isSafeInteger(x)&&x>0)return String(x);if(typeof x==='string'&&/^[1-9][0-9]{0,19}$/.test(x))return x;return null;}
export function verifiedSomnielUser(user){
 if(!user||!uuid.test(user.id)||user.is_anonymous===true||user.role!=='authenticated')throw Error('Verified Somniel account required');
 const linked=(Array.isArray(user.identities)?user.identities:[]).filter(x=>x?.provider==='custom:telegram'||x?.provider==='telegram');
 // Telegram OIDC openid returns a stable subject, not necessarily its MTProto user id.
 // Supabase's verified /user response establishes the Somniel UUID. Never convert
 // a subject or provider_id into a messaging account id. If profile id is absent,
 // the user can sign in, then make an independent, explicitly approved QR connection.
 const ids=linked.map(x=>{
  const claims=x.identity_data;
  if(!claims||typeof claims!=='object'||Array.isArray(claims))throw Error('Telegram identity needs verification');
  const hasId=Object.hasOwn(claims,'id');const id=hasId?numericId(claims.id):null;
  if(hasId&&!id)throw Error('Telegram identity needs verification');
  const subject=claims.sub;
  if(x.provider==='custom:telegram'){
   if(typeof subject!=='string'||!subject||subject.length>255||/[\u0000-\u0020\u007f]/.test(subject))throw Error('Telegram identity needs verification');
   if(x.provider_id!=null&&String(x.provider_id)!==subject)throw Error('Telegram identity needs verification');
  }else if(!id)throw Error('Telegram identity needs verification');
  return id;
 });
 if(ids.length>1&&(ids.some(x=>!x)||new Set(ids).size!==1))throw Error('Telegram identity needs verification');
 return {id:user.id.toLowerCase(),name:safeName(user),...(ids[0]?{telegramId:ids[0]}:{})};
}
export async function getSomnielProviders(fetcher=fetch){
 try{
  const opts={cache:'no-store',credentials:'omit',redirect:'error',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(10000)};
  let [a,b]=await Promise.all([fetcher(PROJECT+'/auth/v1/settings',{...opts,headers:{apikey:PUBLIC_KEY}}),fetcher(POLICY+'?v='+Date.now(),opts)]);
  if(!a.ok||!b.ok)return {};
  const settings=await a.json(),raw=await b.text();
  if(raw.length>8192)throw Error('policy');
  const p=JSON.parse(raw);
  const ids=arr=>Array.isArray(arr)&&arr.length<=64&&new Set(arr).size===arr.length&&arr.every(i=>typeof i==='string'&&/^(custom:)?[a-z][a-z0-9_-]{0,47}$/.test(i));
  if(!p||Object.keys(p).sort().join(',')!=='disabled,enabledCustom,schemaVersion'||(raw.match(/"(?:[^"\\]|\\.)*"\s*:/g)||[]).length!==3||p.schemaVersion!==1||!ids(p.disabled)||!ids(p.enabledCustom)||!settings.external||typeof settings.external!=='object')throw Error('policy');
  return Object.fromEntries([...PROVIDERS].map(id=>[id,!p.disabled.includes(id)&&(id.startsWith('custom:')?p.enabledCustom.includes(id):settings.external[id]===true)]));
 }catch{return {};}
}
const LOGIN_HTML=`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Somniel Login · Shellagram</title><meta name="referrer" content="no-referrer"><style>body{margin:0;background:#111a2d;color:#e6edf7;font:16px system-ui}main{min-height:100vh;display:grid;place-items:center;padding:12px}p#loginStatus{max-width:600px;text-align:center}a{color:#b6d8ff}</style></head><body><main id="stage"><div id="somnielPanel"></div><p id="loginStatus" role="status">Loading Somniel Login…</p><a href="/">Back to Shellagram</a></main><script type="module" src="/auth/login.js"></script></body></html>`;
const LOGIN_JS=`
const status=document.querySelector('#loginStatus'),root=document.querySelector('#somnielPanel');
try{
 const {mountSomnielLogin,applyProviderAvailability}=await import('${PANEL}?v='+Date.now());
 const {elements:e}=mountSomnielLogin(root,{appName:'Shellagram',stage:document.querySelector('#stage')});
 const data=await fetch('/auth/options',{cache:'no-store'}).then(r=>{if(!r.ok)throw Error('Login unavailable');return r.json()});
 let busy=false,signup=false;
 const display=(isSignup)=>{signup=isSignup;e.showLogin.setAttribute('aria-pressed',String(!signup));e.showSignup.setAttribute('aria-pressed',String(signup));e.authTitle.textContent=signup?'Create your account':'Welcome Back';e.authSubtitle.textContent=signup?'Use your Somniel account on all your devices.':'Sign in to Shellagram.';for(const x of [e.signupNameRow,e.signupEmailRow,e.signupPasswordRow,e.accountSignup])x.hidden=!signup;e.accountLogin.hidden=signup;e.accountPassword.autocomplete=signup?'new-password':'current-password';e.confirmEmail.required=signup;e.confirmPassword.required=signup;};
 display(false);applyProviderAvailability(root,data.providers,false);status.textContent=(new URL(location.href).searchParams.has('retry')?'Sign-in did not complete. Please try again. ':'')+'No installed Telegram Desktop is required. Sign in below (Google is also supported), then connect your chosen Telegram account by scanning its QR code from an already signed-in Telegram mobile app.';
 e.showLogin.addEventListener('click',()=>display(false));e.showSignup.addEventListener('click',()=>display(true));
 e.togglePassword.addEventListener('click',()=>{const isHidden=e.accountPassword.type==='password';e.accountPassword.type=isHidden?'text':'password';e.togglePassword.textContent=isHidden?'Hide':'Show';e.togglePassword.setAttribute('aria-label',isHidden?'Hide password':'Show password');});
 // The app issues an opaque server cookie; no identity token or Telegram key is ever stored in the browser.
 e.keepSignedIn.checked=false;e.keepSignedIn.disabled=true;e.keepSignedIn.closest('label').title='Shellagram uses a secure browser session. Telegram authorization remains linked to the account.';
 async function post(path,body){if(busy)return;busy=true;applyProviderAvailability(root,data.providers,true);status.textContent='Connecting…';try{const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-Login-CSRF':data.csrf},body:JSON.stringify(body)});const result=await r.json();if(!r.ok)throw Error(result.error||'Sign-in failed.');if(result.redirect){const target=new URL(result.redirect,location.origin);if(target.origin!==location.origin&&target.origin!=='${PROJECT}')throw Error('Unexpected redirect.');location.assign(target.href);return;}status.textContent=result.message||'Check your email.';}catch{status.textContent='Sign-in could not be completed. Check your details, or reload and try again.';}finally{busy=false;applyProviderAvailability(root,data.providers,false);}}
 root.addEventListener('click',ev=>{const b=ev.target.closest('button[data-provider]');if(!b||b.disabled)return;post('/auth/start',{provider:b.dataset.provider});});
 e.authForm.addEventListener('submit',ev=>{ev.preventDefault();if(signup&&(e.accountEmail.value!==e.confirmEmail.value||e.accountPassword.value!==e.confirmPassword.value)){status.textContent='Email addresses and passwords must match.';return;}const body={email:e.accountEmail.value,password:e.accountPassword.value,signup,name:signup?e.signupName.value:''};e.accountPassword.value='';e.confirmPassword.value='';post('/auth/password',body);});
}catch{status.textContent='The canonical Somniel Login could not be loaded. Reload and try again.';}
`;
const LOGIN_CSP="default-src 'none'; script-src 'self' https://marcusdhaynes.github.io; style-src 'unsafe-inline'; img-src data: 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'";
// Existing application authentication remains the default and unchanged. A
// separately mounted owner-only draft can reuse exactly this canonical UI and
// provider PKCE exchange without invoking the legacy application's session
// issuer, vault, phone access or Telegram connection promotion.
export function createSomnielAuthHandler(options){return createAuthHandler(options,null);}
export function createOwnerOnlySomnielAuthHandler({registerOwnSession,...options}){
 if(typeof registerOwnSession!=='function')throw Error('Qualified own identity authority required');
 return createAuthHandler({...options,allowEmailLogin:false},registerOwnSession);
}
function createAuthHandler({origin,fetcher=fetch,now=Date.now,allowEmailLogin=false},registerOwnSession){
 const trusted=new URL(origin);if(trusted.protocol!=='https:'||trusted.origin!==origin)throw Error('Shellagram requires canonical HTTPS origin');
 const flows=new Map(),attempts=new Map();
 const limit=(key,n)=>{const current=attempts.get(key),t=now();if(!current||current.expires<t){attempts.set(key,{count:1,expires:t+60000});return true;}return ++current.count<=n;};
 function cleanup(){let t=now();for(const [k,v] of flows)if(v.expires<t)flows.delete(k);for(const [k,v] of attempts)if(v.expires<t)attempts.delete(k);}
 function flow(req){const c=cookieValue(req);if(!c||!/^[A-Za-z0-9_-]{43}$/.test(c))return null;return flows.get(hash(c))||null;}
 function newFlow(req,res){const old=cookieValue(req);if(old)flows.delete(hash(old));const c=random(),f={csrf:random(),expires:now()+10*60000};flows.set(hash(c),f);writeCookie(res,c,600);return f;}
 async function tokenRequest(path,body){const r=await fetcher(PROJECT+path,{method:'POST',headers:authHeaders,body:JSON.stringify(body),redirect:'error',credentials:'omit',cache:'no-store',signal:AbortSignal.timeout(15000)});if(!r.ok)throw Error('Authentication failed');return r.json();}
 async function verifyToken(data){if(!data||typeof data.access_token!=='string'||data.access_token.length>12000)throw Error('Authentication failed');const r=await fetcher(PROJECT+'/auth/v1/user',{headers:{apikey:PUBLIC_KEY,Authorization:'Bearer '+data.access_token},redirect:'error',credentials:'omit',cache:'no-store',signal:AbortSignal.timeout(15000)});if(!r.ok)throw Error('Authentication failed');return verifiedSomnielUser(await r.json());}
 function finish(req,res,user,issueSession){const c=cookieValue(req);if(c)flows.delete(hash(c));writeCookie(res,'',0);issueSession(user);}
 return async function authHandler({request:req,response:res,url,issueSession,issueOwnerBrowserSession}){
  if(registerOwnSession&&typeof issueOwnerBrowserSession!=='function')return response(res,503,{error:'Owner sign-in unavailable'});
  cleanup();const path=url.pathname;const ip=req.socket.remoteAddress||'unknown';
  if(!limit('ip:'+ip,120)||flows.size>10000)return response(res,429,{error:'Try again later.'});
  try{
   if(req.method==='GET'&&(path==='/api/login'||path==='/auth/login')){
    newFlow(req,res);res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Referrer-Policy':'no-referrer','Content-Security-Policy':LOGIN_CSP,'X-Frame-Options':'DENY','X-Content-Type-Options':'nosniff'});res.end(registerOwnSession?LOGIN_HTML.replace('<a href="/">Back to Shellagram</a>',''):LOGIN_HTML);return;
   }
   if(req.method==='GET'&&path==='/auth/login.js'){res.writeHead(200,{'Content-Type':'text/javascript; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(registerOwnSession?LOGIN_JS.replace('then connect your chosen Telegram account by scanning its QR code from an already signed-in Telegram mobile app.','then your independently authorized Telegram connection is checked. An existing valid same-owner connection does not require another QR scan.'):LOGIN_JS);return;}
   const f=flow(req);
   if(!f)return response(res,403,{error:'Login expired. Reload the page.'});
   if(req.method==='GET'&&path==='/auth/options')return response(res,200,{providers:await getSomnielProviders(fetcher),csrf:f.csrf});
   const callback=path.match(/^\/auth\/callback\/([A-Za-z0-9_-]{43})$/);
   if(req.method==='GET'&&callback){
    const codes=url.searchParams.getAll('code');
    if(codes.length!==1||!secureEqual(f.state,callback[1])||!f.verifier||codes[0].length>4096||!codes[0])return response(res,403,{error:'Invalid or expired authentication callback.'});
    const verifier=f.verifier;delete f.verifier;delete f.state;
    // Consume the flow before exchange (one attempt only). Error responses never
    // expose authorization codes, tokens, or provider identity fields.
    let stage='token_exchange';
    try{
     const data=await tokenRequest('/auth/v1/token?grant_type=pkce',{auth_code:codes[0],code_verifier:verifier});
     stage='verified_identity';
     if(registerOwnSession){
      // The registrar owns this fresh Shellagram OAuth session. Credentials
      // remain server-side and must never be copied to another app. The
      // independent owner-mode browser issuer receives only an opaque context.
      const bound=await registerOwnSession(data);
      if(!bound||typeof bound.context!=='string'||! /^[A-Za-z0-9_-]{43}$/.test(bound.context)||!uuid.test(bound.uid)||Object.keys(bound).sort().join(',')!=='context,uid')throw Error('Owner identity unavailable');
      stage='owner_session_issue';const c=cookieValue(req);if(c)flows.delete(hash(c));writeCookie(res,'',0);
      issueOwnerBrowserSession(bound);
     }else{
      const user=await verifyToken(data);stage='session_issue';finish(req,res,user,issueSession);
     }
     res.writeHead(303,{Location:'/', 'Cache-Control':'no-store','Referrer-Policy':'no-referrer'});res.end();return;
    }catch{
     const key=cookieValue(req);if(key)flows.delete(hash(key));writeCookie(res,'',0);
     console.warn('Shellagram OAuth callback failed:',stage);
     // Return a human-readable, same-origin recovery page, never raw JSON or an
     // untrusted upstream error. A fresh login creates a fresh state and verifier.
     res.writeHead(303,{Location:'/auth/login?retry=1','Cache-Control':'no-store','Referrer-Policy':'no-referrer'});res.end();return;
    }
   }
   if(req.method!=='POST'||req.headers.origin!==origin||!secureEqual(req.headers['x-login-csrf'],f.csrf)||!limit('flow:'+f.csrf,10))return response(res,403,{error:'Invalid or expired login request.'});
   const data=await jsonBody(req);
   if(path==='/auth/start'){
    if(!PROVIDERS.has(data.provider)||!(await getSomnielProviders(fetcher))[data.provider])return response(res,400,{error:'Sign-in method unavailable.'});
    f.state=random();f.verifier=random();const cb=new URL('/auth/callback/'+f.state,origin);
    const target=new URL(PROJECT+'/auth/v1/authorize');
    for(const [k,v] of Object.entries({provider:data.provider,redirect_to:cb.href,code_challenge:hash(f.verifier),code_challenge_method:'s256'}))target.searchParams.set(k,v);
    if(data.provider==='custom:telegram')target.searchParams.set('scopes','openid profile');if(data.provider==='google')target.searchParams.set('scopes','openid');if(data.provider==='github')target.searchParams.set('scopes','user:email');
    return response(res,200,{redirect:target.href});
   }
   if(path==='/auth/password'){
    // Canonical panel currently disables email sign-in. Do not expose it
    // independently; only enable after a verified central policy change.
    if(registerOwnSession||!allowEmailLogin)return response(res,403,{error:'This sign-in method is disabled by Somniel Login.'});
    if(typeof data.email!=='string'||data.email.length>254||!data.email.includes('@')||typeof data.password!=='string'||!data.password||data.password.length>1024)throw Error('Authentication failed');
    let token;
    if(data.signup===true){
     if(data.password.length<8)throw Error('Authentication failed');
     f.state=random();f.verifier=random();const cb=new URL('/auth/callback/'+f.state,origin);
     const body={email:data.email,password:data.password,code_challenge:hash(f.verifier),code_challenge_method:'s256',data:{display_name:typeof data.name==='string'?data.name.slice(0,60):''}};
     token=await tokenRequest('/auth/v1/signup?redirect_to='+encodeURIComponent(cb.href),body);
     if(!token.access_token)return response(res,200,{message:'Check your email to confirm your Somniel account, then sign in.'});
    }else token=await tokenRequest('/auth/v1/token?grant_type=password',{email:data.email,password:data.password});
    const user=await verifyToken(token);finish(req,res,user,issueSession);return response(res,200,{redirect:'/'});
   }
   return response(res,404,{error:'Not found.'});
  }catch{return response(res,400,{error:'Somniel authentication could not be completed. Start again.'});}
 };
}
