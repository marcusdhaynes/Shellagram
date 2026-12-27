import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable} from 'node:stream';
import {createSomnielAuthHandler,verifiedSomnielUser,getSomnielProviders} from '../somniel-auth.mjs';
const origin='https://shellagram.example.test';
const uid='12345678-abcd-1234-abcd-1234567890ab';
const verified={id:uid,role:'authenticated',is_anonymous:false,email:'example@test.invalid',identities:[{provider:'custom:telegram',identity_data:{id:123456789,sub:'opaque'}}]};
function responseMock(){return {headers:{},status:0,body:'',getHeader(k){return this.headers[k.toLowerCase()]},setHeader(k,v){this.headers[k.toLowerCase()]=v},writeHead(status,h={}){this.status=status;for(const [k,v] of Object.entries(h))this.setHeader(k,v)},end(s=''){this.body=String(s)}}}
function payload(r){return JSON.parse(r.res.body)}
function fixture({user=verified,allowEmailLogin=false,policy={schemaVersion:1,disabled:[],enabledCustom:['custom:telegram']}}={}){
 let seen=[],issued=[];
 let fetcher=async (url,opts)=>{seen.push({url,method:opts.method,body:opts.body});if(url.includes('/settings'))return Response.json({external:{google:true,github:true}});if(url.includes('provider-availability.json'))return Response.json(policy);if(url.includes('/token?'))return Response.json({access_token:'opaque-server-token',refresh_token:'never-in-browser'});if(url.endsWith('/auth/v1/user')){assert.equal(opts.headers.Authorization,'Bearer opaque-server-token');return Response.json(user)}throw Error('unverified upstream');};
 const handle=createSomnielAuthHandler({origin,fetcher,allowEmailLogin});
 async function call(path,{method='GET',body,cookie,csrf,requestOrigin=origin}={}){
  const req=Readable.from(body?[Buffer.from(JSON.stringify(body))]:[]);req.method=method;req.headers={...(body?{'content-type':'application/json'}:{}),...(cookie?{cookie}:{}),...(csrf?{'x-login-csrf':csrf}:{}),origin:requestOrigin};req.socket={remoteAddress:'127.0.0.1'};
  const res=responseMock();await handle({request:req,response:res,url:new URL(path,origin),issueSession:user=>issued.push(user)});return {res};
 }
 async function entry(){const r=await call('/api/login');assert.equal(r.res.status,200);let cookies=r.res.getHeader('set-cookie');assert.ok(cookies[0].includes('Secure; HttpOnly; SameSite=Lax'));const cookie=cookies[0].split(';')[0];const opt=payload(await call('/auth/options',{cookie}));return {cookie,csrf:opt.csrf,providers:opt.providers};}
 return {call,entry,seen,issued};
}
test('canonical Telegram identity ID comes only from verified provider identity; not user metadata or opaque sub',()=>{
 assert.deepEqual(verifiedSomnielUser({...verified,user_metadata:{telegram_id:999}}),{id:uid,name:'example',telegramId:'123456789'});
 assert.throws(()=>verifiedSomnielUser({...verified,identities:[{provider:'custom:telegram',identity_data:{sub:'123456789'}}]}));
 assert.throws(()=>verifiedSomnielUser({...verified,is_anonymous:true}));
 assert.deepEqual(verifiedSomnielUser({...verified,identities:[],user_metadata:{telegram_id:999}}),{id:uid,name:'example'});
});
test('server-bound OAuth PKCE and callback single-use, same authenticated user, no provider token in response',async()=>{
 const f=fixture();const session=await f.entry();assert.equal(session.providers['custom:telegram'],true);
 const start=await f.call('/auth/start',{method:'POST',body:{provider:'custom:telegram'},...session});
 const redirect=new URL(payload(start).redirect);assert.equal(redirect.origin,'https://tbrqqjrzknhdnwcpkqro.supabase.co');
 assert.equal(redirect.searchParams.get('code_challenge_method'),'s256');assert.match(redirect.searchParams.get('code_challenge'),/^[A-Za-z0-9_-]{43}$/);
 const cb=new URL(redirect.searchParams.get('redirect_to'));cb.searchParams.set('code','test-authorization-code');
 const wrong=await f.call(cb.pathname+cb.search);assert.equal(wrong.res.status,403);
 const success=await f.call(cb.pathname+cb.search,{cookie:session.cookie});assert.equal(success.res.status,303);assert.equal(success.res.getHeader('location'),'/');assert.equal(f.issued.length,1);assert.equal(f.issued[0].telegramId,'123456789');assert.ok(!success.res.body.includes('opaque-server-token'));
 assert.equal((await f.call(cb.pathname+cb.search,{cookie:session.cookie})).res.status,403);
});
test('cross-origin and wrong login CSRF rejected; inactive provider never starts authorization',async()=>{
 const f=fixture({policy:{schemaVersion:1,disabled:['custom:telegram'],enabledCustom:['custom:telegram']}});const s=await f.entry();
 assert.equal(s.providers['custom:telegram'],false);
 let r=await f.call('/auth/start',{method:'POST',body:{provider:'google'},...s,requestOrigin:'https://evil.invalid'});assert.equal(r.res.status,403);
 r=await f.call('/auth/start',{method:'POST',body:{provider:'google'},...s,csrf:'forged'});assert.equal(r.res.status,403);
 r=await f.call('/auth/start',{method:'POST',body:{provider:'custom:telegram'},...s});assert.equal(r.res.status,400);
 assert.equal(f.issued.length,0);
});
test('password exchange uses verified upstream identity; no password or access/refresh token returned',async()=>{
 const f=fixture({allowEmailLogin:true});const s=await f.entry();const r=await f.call('/auth/password',{method:'POST',body:{email:'example@test.invalid',password:'synthetic-test-password'},...s});
 assert.equal(r.res.status,200);assert.deepEqual(payload(r),{redirect:'/'});assert.equal(f.issued.length,1);assert.ok(!r.res.body.includes('synthetic-test-password'));assert.ok(!r.res.body.includes('opaque-server-token'));
});
test('anonymous or invalid provider identity fails closed; no browser session',async()=>{
 let f=fixture({user:{...verified,is_anonymous:true},allowEmailLogin:true});let s=await f.entry();
 let r=await f.call('/auth/password',{method:'POST',body:{email:'example@test.invalid',password:'synthetic-test-password'},...s});assert.equal(r.res.status,400);assert.equal(f.issued.length,0);
});
test('duplicate or invalid provider policy fails closed',async()=>{
 const providers=await getSomnielProviders(async url=>url.includes('/settings')?Response.json({external:{google:true}}):new Response('{"schemaVersion":1,"disabled":[],"enabledCustom":[],"schemaVersion":1}'));
 assert.deepEqual(providers,{});
});

test('email sign-in remains disabled unless explicitly supported by canonical policy',async()=>{
 const f=fixture();const s=await f.entry();const r=await f.call('/auth/password',{method:'POST',body:{email:'example@test.invalid',password:'synthetic-test-password'},...s});assert.equal(r.res.status,403);assert.equal(f.issued.length,0);
});
