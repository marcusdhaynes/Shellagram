/** Dedicated fresh Shellagram direct-login authority. No tokens leave this
 * server, no service-role key and no shared database/permissions changes. */
import {verifySupabaseSession} from './supabase-direct-identity-adapter.mjs';
import {openRefreshSessionAuthority} from './refresh-session-authority.mjs';
export function openOwnerIdentity({filename,key,issuer,publishableKey,fetcher=fetch,now=Date.now,allowLoopbackFixture=false,maxAgeMs=300000,cacheMs=0}){
 const authority=openRefreshSessionAuthority({filename,key,issuer,publishableKey,clientSecrets:{},fetcher,now,allowLoopbackFixture,maxAgeMs,cacheMs});
 async function registerOwnSession(data){
  if(!data||typeof data.access_token!=='string'||typeof data.refresh_token!=='string')throw Error('Fresh Shellagram identity unavailable');
  const verified=await verifySupabaseSession({issuer,publishableKey,accessToken:data.access_token,fetcher,now,allowLoopbackFixture});
  const context=authority.registerVerifiedSession(verified,{refreshToken:data.refresh_token});
  return Object.freeze({uid:verified.subject,context});
 }
 return Object.freeze({registerOwnSession,verifyIdentity:authority.verifyProviderSession,verifyOwner:authority.verifyLiveOwner,forget:authority.forget,close:authority.close});
}
