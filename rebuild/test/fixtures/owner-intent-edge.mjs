// Same-project owner intent adapter. An access token is used only at the
// original Supabase trust domain. The owner service receives a short-lived,
// audience-bound assertion (not an OAuth token or messaging credential).
const TELEG='custom:telegram', UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,OPAQUE=/^[A-Za-z0-9_-]{43}$/;
const deny=()=>{throw Error('Owner intent unavailable');};
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const decode=s=>new TextDecoder().decode(Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')),x=>x.charCodeAt(0)));
const bytes=s=>new TextEncoder().encode(s);
const isExact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join(',')===keys.slice().sort().join(',');
const exact=v=>{const u=new URL(v);if(u.protocol!=='https:'||u.href!==v||u.username||u.password||u.search||u.hash)deny();return u;};
const numeric=x=>typeof x==='string'&&/^[1-9][0-9]{0,19}$/.test(x)?x:typeof x==='number'&&Number.isSafeInteger(x)&&x>0?String(x):null;
async function boundedJson(r,max){let n=0,parts=[];for await(const c of r.body){n+=c.byteLength;if(n>max)deny();parts.push(c);}const b=new Uint8Array(n);let i=0;for(const c of parts){b.set(c,i);i+=c.byteLength;}return JSON.parse(new TextDecoder().decode(b));}
export async function buildOwnerIntentEdge({project,publishableKey,clients,ownerURL,privateJwk,fetcher=fetch,now=Date.now,reportDenial=()=>{}}){
 const p=exact(project),owner=exact(ownerURL);
 if(p.pathname!=='/'||owner.pathname!=='/internal/owner-intent/edge'||!privateJwk||privateJwk.kty!=='EC'||privateJwk.crv!=='P-256'||typeof privateJwk.d!=='string'||!publishableKey)deny();
 const registry=new Map(Object.entries(clients));
 for(const [id,c]of registry){if(!/^[a-z][a-z0-9-]{0,63}$/.test(id)||!c||exact(c.callback).origin!==c.origin)deny();}
 const signingKey=await crypto.subtle.importKey('jwk',privateJwk,{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
 const digest=async s=>b64(await crypto.subtle.digest('SHA-256',bytes(s)));
 const sign=async s=>b64(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},signingKey,bytes(s)));
 const rnd=()=>b64(crypto.getRandomValues(new Uint8Array(32)));
 async function readOwner(token,mark){
  mark('token-format');
  if(typeof token!=='string'||token.length>12000||!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token))deny();
  const url=p.origin+'/auth/v1/user';
  mark('broker-user-fetch');const res=await fetcher(url,{headers:{apikey:publishableKey,Authorization:'Bearer '+token},redirect:'error',cache:'no-store',credentials:'omit',signal:AbortSignal.timeout(8000)});
  if(!res.ok||res.url&&res.url!==url)deny();
  mark('broker-user-json');const user=await boundedJson(res,64000),c=JSON.parse(decode(token.split('.')[1])),t=Math.floor(now()/1000);
  // The Auth server has verified this exact JWT. Parsed claims are not
  // trusted until after that request; never use user-editable metadata.
  mark('broker-session');if(user.role!=='authenticated'||user.is_anonymous===true||!UUID.test(user.id)||c.sub!==user.id||c.iss!==p.origin+'/auth/v1'||c.aud!=='authenticated'||c.role!=='authenticated'||!UUID.test(c.session_id)||!Number.isSafeInteger(c.iat)||!Number.isSafeInteger(c.exp)||c.iat>t+5||t-c.iat>180||c.exp<=t)deny();
  mark('broker-telegram-identity');const identities=(Array.isArray(user.identities)?user.identities:[]).filter(x=>x?.provider===TELEG||x?.provider==='telegram');
  if(identities.length!==1)deny();
  const i=identities[0],d=i.identity_data;
  // GoTrue serializes the authoritative provider subject as identity.id; some
  // adapters expose provider_id. If both exist, they must agree.
  mark('broker-subject-alias');const subject=i.id??i.provider_id;
  if((i.id!=null&&i.provider_id!=null&&i.id!==i.provider_id)||(i.user_id!=null&&i.user_id!==user.id))deny();
  // Supabase's opt-in custom_claims_allowlist preserves the verified OIDC
  // profile ID in identity_data.custom_claims. Never use user_metadata or sub
  // as a messaging ID; Telegram's OIDC subject is a separate identifier.
  mark('broker-profile-id');const direct=numeric(d?.id),nested=i.provider===TELEG?numeric(d?.custom_claims?.id):null;
  if((d?.id!=null&&!direct)||(i.provider===TELEG&&d?.custom_claims?.id!=null&&!nested)||(direct&&nested&&direct!==nested))deny();
  const id=nested||direct;
  mark('broker-subject-profile-match');if(!id||i.provider===TELEG&&(typeof d.sub!=='string'||!d.sub||typeof subject!=='string'||d.sub!==subject||nested&&d.iss!=='https://oauth.telegram.org'))deny();
  mark('broker-proof');return {uid:user.id.toLowerCase(),telegramId:id,sessionBinding:await digest('owner-session-v1:'+c.session_id),proofBinding:await digest('owner-proof-v1:'+token)};
 }
 return async req=>{
  const origin=req.headers.get('origin')||'',registered=[...registry.values()].some(c=>c.origin===origin);
  const headers={'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','Vary':'Origin','Referrer-Policy':'no-referrer',...(registered?{'Access-Control-Allow-Origin':origin,'Access-Control-Allow-Methods':'POST, OPTIONS','Access-Control-Allow-Headers':'authorization, apikey, content-type'}:{})};
  const response=(status,data)=>new Response(JSON.stringify(data),{status,headers});
  if(!registered)return response(403,{error:'Owner intent unavailable'});
  if(req.method==='OPTIONS')return new Response(null,{status:204,headers});
  let stage='request';const mark=s=>{stage=s;};
  try{
   if(req.method!=='POST'||req.headers.get('content-type')?.split(';')[0]!=='application/json')deny();
   const header=req.headers.get('authorization')||'';if(!header.startsWith('Bearer '))deny();
   const input=await boundedJson(req,2048);const keys=input?.op==='begin'?['op','appId','callback','state']:['op','appId','callback','state','code'];
   if(!isExact(input,keys)||!['begin','finish'].includes(input.op)||!OPAQUE.test(input.state)||input.op==='finish'&&!OPAQUE.test(input.code))deny();
   const app=registry.get(input.appId);if(!app||app.origin!==origin||app.callback!==input.callback)deny();
   const identity=await readOwner(header.slice(7),mark),iat=Math.floor(now()/1000);
   const assertion={iss:p.origin,aud:'shellagram-owner-intent-v1',op:input.op,appId:input.appId,callback:input.callback,state:input.state,...identity,jti:rnd(),iat,exp:iat+30,...(input.op==='finish'?{code:input.code}:{})};
   mark('assertion-sign');const payload=b64(bytes(JSON.stringify(assertion))),sig=await sign('owner-intent-v1.'+payload);
   mark('owner-service-fetch');const result=await fetcher(owner.href,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({assertion:payload+'.'+sig}),redirect:'error',cache:'no-store',credentials:'omit',signal:AbortSignal.timeout(10000)});
   if(!result.ok||result.url&&result.url!==owner.href){mark('owner-service-rejected');deny();}
   mark('owner-service-response');const v=await boundedJson(result,1024);
   if(input.op==='begin'){
    if(isExact(v,['kind'])&&v.kind==='already-connected')return response(200,v);
    if(isExact(v,['kind','launch'])&&v.kind==='approval-required'&&OPAQUE.test(v.launch))return response(200,v);
   }else if(isExact(v,['kind'])&&['connected','cancelled','not-connected'].includes(v.kind))return response(200,v);
   deny();
  }catch{try{reportDenial(stage);}catch{}return response(403,{error:'Owner intent unavailable'});}
 };
}
