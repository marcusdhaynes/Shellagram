/** Draft direct Supabase identity-provider PKCE adapter.
 * This is normal existing Supabase Auth (not enabling its OAuth client server).
 * No service role key, no refresh-token persistence or app token forwarding.
 * Requires verified asymmetric issuer and an authoritative central session
 * registrar whose opaque references support per-session revocation.
 */
import {createLocalJWKSet,jwtVerify} from 'jose';
const uuid=x=>typeof x==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(x);
const reject=()=>{throw Error('Identity provider rejected');};
const exact=(url,loopback)=>{const u=new URL(url);if((u.protocol!=='https:'&&!(loopback&&u.protocol==='http:'&&['127.0.0.1','localhost'].includes(u.hostname)))||u.username||u.password||u.search||u.hash||u.href!==url)reject();return u;};
async function json(fetcher,url,opts){
 const r=await fetcher(url,{...opts,redirect:'error',credentials:'omit',cache:'no-store',signal:AbortSignal.timeout(10000)});
 if(!r.ok||r.url&&r.url!==url)reject();
 const len=Number(r.headers.get('content-length')||0);if(len>100000)reject();
 const chunks=[];let size=0;for await(const chunk of r.body){size+=chunk.length;if(size>100000)reject();chunks.push(Buffer.from(chunk));}
 return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}
export async function verifySupabaseSession({issuer,publishableKey,accessToken,fetcher=fetch,allowLoopbackFixture=false,now=Date.now}){
 const u=exact(issuer,allowLoopbackFixture);if(!u.pathname.endsWith('/auth/v1')||typeof accessToken!=='string'||accessToken.length>16000||typeof publishableKey!=='string'||!publishableKey)reject();
 const jwks=await json(fetcher,issuer+'/.well-known/jwks.json',{method:'GET'});
 if(!Array.isArray(jwks.keys)||jwks.keys.length>20)reject();
 const {payload,protectedHeader}=await jwtVerify(accessToken,createLocalJWKSet(jwks),{issuer,audience:'authenticated',algorithms:['ES256','RS256'],requiredClaims:['sub','iat','exp','session_id'],currentDate:new Date(now())});
 if(!protectedHeader.kid||!uuid(payload.sub)||!uuid(payload.session_id)||payload.role!=='authenticated'||payload.is_anonymous===true||payload.client_id!=null)reject();
 const user=await json(fetcher,issuer+'/user',{method:'GET',headers:{apikey:publishableKey,Authorization:'Bearer '+accessToken}});
 if(user.id!==payload.sub||user.is_anonymous===true||user.role!=='authenticated')reject();
 // Strip metadata and tokens; only verified subject and server-side session reference.
 const candidates=(Array.isArray(user.identities)?user.identities:[]).filter(x=>x?.provider==='telegram'||x?.provider==='custom:telegram');
 let telegramId;
 if(candidates.length===1){const x=candidates[0],d=x.identity_data;
   const numeric=v=>typeof v==='string'&&/^[1-9]\d{0,19}$/.test(v)?v:Number.isSafeInteger(v)&&v>0?String(v):null;
   const subject=x.id??x.provider_id;
   const subjectConflict=(x.id!=null&&x.provider_id!=null&&x.id!==x.provider_id)||(x.user_id!=null&&x.user_id!==user.id);
   const direct=numeric(d?.id),nested=x.provider==='custom:telegram'?numeric(d?.custom_claims?.id):null;
   const conflict=subjectConflict||(d?.id!=null&&!direct)||(x.provider==='custom:telegram'&&d?.custom_claims?.id!=null&&!nested)||(direct&&nested&&direct!==nested);
   const explicitId=nested||direct;
   // Read only broker-verified identity_data, never mutable user_metadata or sub.
   if(d&&typeof d==='object'&&explicitId&&!conflict&&
      (x.provider==='telegram'||typeof d.sub==='string'&&d.sub&&typeof subject==='string'&&subject===d.sub&&(!nested||d.iss==='https://oauth.telegram.org')))telegramId=explicitId;
 }
 return Object.freeze({subject:user.id,providerSessionId:payload.session_id,providerExpiresAt:payload.exp*1000,...(telegramId?{telegramId}:{})});
}
