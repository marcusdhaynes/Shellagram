// Exercises the actual Shellagram same-origin HTTP server + canonical BFF.
// Upstream authentication and Telegram are mocked; no real user or Telegram data.
import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {createServer,Store} from '../server.mjs';
import {createSomnielAuthHandler} from '../somniel-auth.mjs';
const origin='https://shellagram.example';
const uid='12345678-abcd-1234-abcd-1234567890ab';
const baseUser={id:uid,role:'authenticated',is_anonymous:false,email:'example@test.invalid'};
for(const [label,identity_data] of [['profile ID',{id:'123',sub:'1234123412341234123'}],['OIDC-only subject',{sub:'1234123412341234123'}]]){
const user={...baseUser,identities:[{provider:'custom:telegram',provider_id:identity_data.sub,identity_data}]};
const fetcher=async (url,opts)=>{if(url.includes('/settings'))return Response.json({external:{}});if(url.includes('provider-availability.json'))return Response.json({schemaVersion:1,disabled:[],enabledCustom:['custom:telegram']});if(url.includes('/token?'))return Response.json({access_token:'synthetic-identity-token'});if(url.endsWith('/auth/v1/user'))return Response.json(user);throw Error('Unexpected upstream');};
test('canonical BFF ('+label+') issues secure local application session, preserves login-cookie clearing, requires CSRF for logout',async()=>{
 const store=new Store(':memory:',randomBytes(32));
 const server=createServer({store,telegram:{configured:false},origin,allowHttpForTests:true,authHandler:createSomnielAuthHandler({origin,fetcher})});
 await new Promise(r=>server.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+server.address().port;let jar=new Map();
 const request=async(path,opts={})=>{let headers={origin,...opts.headers};if(jar.size)headers.cookie=[...jar].map(([k,v])=>k+'='+v).join('; ');if(opts.body)headers['content-type']='application/json';const result=await fetch(base+path,{...opts,headers,redirect:'manual'});for(const cookie of result.headers.getSetCookie()){const first=cookie.split(';')[0],i=first.indexOf('='),k=first.slice(0,i),v=first.slice(i+1);if(v)jar.set(k,v);else jar.delete(k)}return result;};
 try{
  let r=await request('/api/login');assert.equal(r.status,200);assert.match(r.headers.get('content-security-policy'),/https:\/\/marcusdhaynes\.github\.io/);assert.match(await r.text(),/Shellagram/);assert.equal(jar.size,1);
  r=await request('/auth/options');const {csrf}=await r.json();
  r=await request('/auth/start',{method:'POST',headers:{'x-login-csrf':csrf},body:JSON.stringify({provider:'custom:telegram'})});
  const target=new URL((await r.json()).redirect);const cb=new URL(target.searchParams.get('redirect_to'));cb.searchParams.set('code','synthetic-code');
  r=await request(cb.pathname+cb.search);assert.equal(r.status,303);assert.equal(r.headers.get('location'),'/');assert.equal(jar.size,1);assert.ok(jar.has('__Host-shellagram'));
  assert.ok(r.headers.getSetCookie().some(x=>x.includes('shellagram_login=')&&x.includes('Max-Age=0')));
  assert.ok(r.headers.getSetCookie().some(x=>x.includes('__Host-shellagram=')&&x.includes('HttpOnly')&&x.includes('Secure')));
  r=await request('/api/me');const me=await r.json();assert.equal(me.user.id,uid);assert.equal(me.telegram.connected,false);assert.equal(me.configured,false);assert.ok(me.csrf);assert.ok(!JSON.stringify(me).includes('synthetic-identity-token'));
  r=await request('/api/logout',{method:'POST'});assert.equal(r.status,403);
  r=await request('/api/logout',{method:'POST',headers:{'x-csrf-token':me.csrf}});assert.equal(r.status,200);assert.equal(jar.size,0);
  r=await request('/api/me');assert.equal((await r.json()).user,null);
 }finally{await new Promise(r=>server.close(r));store.close();}
});
}
