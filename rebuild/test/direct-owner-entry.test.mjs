import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,createHash} from 'node:crypto';
import {generateKeyPair,SignJWT,exportJWK} from 'jose';
import {createServer,request} from 'node:http';
import {openOwnerEntry} from '../owner/entry-http.mjs';
import {openOwnerIdentity} from '../owner/owner-identity.mjs';
import {openOwnerOnlyTelegram} from '../owner/owner-only-telegram.mjs';
const origin='https://shellagram.invalid',host=new URL(origin).host,issuer='https://tbrqqjrzknhdnwcpkqro.supabase.co/auth/v1';
const uid='94b09f74-0e3c-4a20-876a-633165fed987',other='ae22c399-ec4d-45cd-8ad8-99497507d6c1',provider='custom:telegram',privateContext=Symbol('fixture-only');
const sid=()=>'8d88fa8a-782d-4309-b206-'+randomBytes(6).toString('hex');
const rand=()=>randomBytes(32).toString('base64url');
const tick=()=>new Promise(r=>setTimeout(r,5));
async function fixture({viewer=false,direct=false,twoStep=false}={}){
 const {privateKey,publicKey}=await generateKeyPair('ES256',{extractable:true});const jwk={...(await exportJWK(publicKey)),kid:'fixture-identity',alg:'ES256',use:'sig'};
 const refresh=new Map(),access=new Map(),attempts=[],sessions=new Map();let current={uid,telegramId:'111'},nextAuthCode='fixture-code',lastChallenge=null,authCount=0,authorizationCount=0,disconnectCount=0,server=null,closed=false;
 const failInitial=false;
 function actor(id=uid,telegramId='111'){current={uid:id,telegramId};}
 async function mint(a,providerSessionId=sid()){
  const now=Math.floor(Date.now()/1000),access_token=await new SignJWT({role:'authenticated',session_id:providerSessionId}).setProtectedHeader({alg:'ES256',kid:'fixture-identity'}).setIssuer(issuer).setAudience('authenticated').setSubject(a.uid).setIssuedAt(now).setExpirationTime(now+3600).setJti(rand()).sign(privateKey),refresh_token=rand();
  access.set(access_token,{...a,providerSessionId});refresh.set(refresh_token,{...a,providerSessionId});sessions.set(providerSessionId,true);return{access_token,refresh_token,expires_in:3600};
 }
 const response=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{'Content-Type':'application/json'}});
 const fetcher=async(url,options={})=>{
  const u=new URL(url),path=u.pathname;attempts.push({path,query:u.search});
  if(path==='/auth/v1/settings')return response({external:{google:true}});
  if(path.endsWith('/provider-availability.json'))return response({schemaVersion:1,disabled:[],enabledCustom:[provider]});
  if(path==='/auth/v1/.well-known/jwks.json')return response({keys:[jwk]});
  if(path==='/auth/v1/user'){
   const a=access.get((options.headers?.Authorization||'').slice(7));if(!a)return response({},401);
   return response({id:a.uid,role:'authenticated',is_anonymous:false,identities:[{provider,id:'fixture-oidc-sub',user_id:a.uid,identity_data:{sub:'fixture-oidc-sub',iss:'https://oauth.telegram.org',...(a.telegramId==null?{}:{custom_claims:{id:a.telegramId}})}}]});
  }
  if(path==='/auth/v1/token'&&u.searchParams.get('grant_type')==='pkce'){
   const body=JSON.parse(options.body);
   if(failInitial||body.auth_code!==nextAuthCode||createHash('sha256').update(body.code_verifier).digest('base64url')!==lastChallenge)return response({},400);
   authCount++;const result=await mint(current);return response(result);
  }
  if(path==='/auth/v1/token'&&u.searchParams.get('grant_type')==='refresh_token'){
   const body=JSON.parse(options.body),a=refresh.get(body.refresh_token);
   if(!a||sessions.get(a.providerSessionId)!==true)return response({},401);
   refresh.delete(body.refresh_token);return response(await mint(a,a.providerSessionId));
  }
  throw Error('Unexpected synthetic provider address');
 };
 const identity=openOwnerIdentity({filename:':memory:',key:randomBytes(32),issuer,publishableKey:'synthetic-public-key',fetcher});
 const telegramSessions=new Map();
 const telegram={configured:true,authorize:async({onPassword}={})=>{authorizationCount++;if(twoStep){const supplied=await onPassword();assert.equal(supplied,'synthetic-only-factor');}const id=current.telegramId,k='fixture-telegram-'+rand();telegramSessions.set(k,{id,live:true});return{session:k,account:{id}}},withClient:async(k,fn)=>{const x=telegramSessions.get(k);if(!x?.live)throw Object.assign(Error('fixture revoked'),{expired:true});return fn(x)},verifiedSelf:async c=>({id:c.id}),disconnect:async k=>{const x=telegramSessions.get(k);if(!x)throw Error('unknown fixture');x.live=false;disconnectCount++;},cleanupPending:async()=>{}};
 Object.assign(telegram,{
  dialogs:async()=>({items:[{ref:'fixture-peer',title:'Authorized fixture chat',kind:'private',unread:0,preview:'Synthetic preview',date:'2026-12-28T00:00:00Z'}],next:null}),
  messages:async()=>({items:[{ref:21,text:'Authorized fixture message',date:'2026-12-28T00:00:00Z',sender:'Fixture',outgoing:true,media:{kind:'photo',name:'fixture.png',size:4,mime:'image/png',protected:false}},{ref:22,text:'Protected data',outgoing:false,media:{kind:'document',name:'protected.txt',size:7,protected:true}}],next:null}),
  search:async()=>({items:[],next:null}),
  calendarBounds:async()=>({first:1798416000,last:1798416000}),
  calendarMonth:async()=>({days:[28],next:null}),
  media:async(c,d,id)=>id===21?{name:'fixture.png',mime:'image/png',size:4,bytes:Buffer.from('TEST')}:({protected:true})
 });
 const ownerService=openOwnerOnlyTelegram({filename:':memory:',key:randomBytes(32),telegram,verifyPrivateService:async v=>v===privateContext,verifyOwner:identity.verifyOwner,...(direct?{stageOnly:true,allowDirectOwnerStart:true,allowOfficialTwoStep:twoStep}:{})});
 const entry=openOwnerEntry({origin,filename:':memory:',key:randomBytes(32),identity,ownerService,privateServiceContext:privateContext,fetcher,...(viewer?{viewer:{publicDir:new URL('../public/',import.meta.url).pathname,telegram,allowDirectOwnerStart:direct}}:{})});
 server=createServer(entry.handler);await new Promise(r=>server.listen(0,'127.0.0.1',r));
 async function call(path,{method='GET',cookies=[],body=null,contentType='application/json',requestOrigin=origin,csrf=null,range=null}={}){
  const payload=body==null?null:contentType==='application/json'?JSON.stringify(body):String(body);
  return new Promise((resolve,reject)=>{const req=request({hostname:'127.0.0.1',port:server.address().port,path,method,headers:{Host:host,...(cookies.length?{Cookie:cookies.join('; ')}:{}),...(csrf?{'X-CSRF-Token':csrf}:{}),...(range?{Range:range}:{}),...(method==='POST'?{Origin:requestOrigin,'Content-Type':contentType,'Content-Length':Buffer.byteLength(payload||'')}: {})}},res=>{let s='';res.setEncoding('utf8');res.on('data',x=>s+=x);res.on('end',()=>resolve({status:res.statusCode,body:s,headers:res.headers,json:()=>JSON.parse(s)}));});req.on('error',reject);if(payload)req.write(payload);req.end();});
 }
 const getCookies=(r)=> (r.headers['set-cookie']||[]).filter(v=>!/Max-Age=0(?:;|$)/.test(v)).map(v=>v.split(';')[0]);
 async function login({id=uid,telegramId='111',badCode=false}={}){
  actor(id,telegramId);const login=await call('/auth/login');assert.equal(login.status,200);assert.match(login.body,/Somniel Login/);assert.doesNotMatch(login.body,/tablet-unlock|passphrase/i);
  const flow=getCookies(login),opts=await call('/auth/options',{cookies:flow});assert.equal(opts.status,200);
  // Production canonical login requires CSRF header; test via exact start request.
  const data=JSON.stringify({provider}),start=await new Promise((resolve,reject)=>{const req=request({hostname:'127.0.0.1',port:server.address().port,path:'/auth/start',method:'POST',headers:{Host:host,Cookie:flow.join('; '),Origin:origin,'Content-Type':'application/json','X-Login-CSRF':opts.json().csrf,'Content-Length':Buffer.byteLength(data)}},res=>{let text='';res.on('data',c=>text+=c);res.on('end',()=>resolve({status:res.statusCode,body:JSON.parse(text)}));});req.on('error',reject);req.end(data);});
  assert.equal(start.status,200);const auth=new URL(start.body.redirect),cb=new URL(auth.searchParams.get('redirect_to'));assert.equal(auth.origin,new URL(issuer).origin);assert.equal(auth.searchParams.get('provider'),provider);assert.equal(auth.searchParams.get('code_challenge_method'),'s256');assert.equal(cb.origin,origin);lastChallenge=auth.searchParams.get('code_challenge');
  const result=await call(cb.pathname+'?code='+(badCode?'incorrect':nextAuthCode),{cookies:flow});if(badCode)return{result,cookies:[]};
  assert.equal(result.status,303);assert.equal(result.headers.location,'/');const cookies=getCookies(result);assert.equal(cookies.length,1);assert.match(cookies[0],/^__Host-shellagram-owner-entry=/);assert.ok(result.headers['set-cookie'].some(x=>x.includes('Secure')&&x.includes('HttpOnly')&&x.includes('SameSite=Lax')));
  return {result,cookies};
 }
 async function qualify(a={uid,telegramId:'111'}){
  actor(a.uid,a.telegramId);const b=await identity.registerOwnSession(await mint(a));
  const first=await ownerService.start({context:b.context,serviceContext:privateContext,consent:true});
  for(let i=0;i<60;i++){const v=await ownerService.status({context:b.context,serviceContext:privateContext,flowId:first.flowId});if(v.state==='connected')return b;await tick();}throw Error('fixture consent did not complete');
 }
 const f={call,login,qualify,actor,attempts,port:server.address().port,get authCount(){return authCount},get authorizationCount(){return authorizationCount},get disconnectCount(){return disconnectCount},
  revokeAllTelegram:()=>{for(const v of telegramSessions.values())v.live=false;},
  invalidateAllIdentity:()=>{for(const k of sessions.keys())sessions.set(k,false);},
  close:async()=>{if(closed)return;closed=true;await new Promise(r=>server.close(r));entry.close();await ownerService.close();identity.close();}};
 return f;
}
test('actual canonical login entry replaces old code form, existing same-owner qualified connection is reused without QR or second auth',async t=>{
 const f=await fixture();t.after(()=>f.close());await f.qualify();assert.equal(f.authorizationCount,1);
 const unauth=await f.call('/');assert.equal(unauth.status,303);assert.equal(unauth.headers.location,'/auth/login');
 const {cookies}=await f.login();assert.equal(f.authCount,1);
 const me=await f.call('/api/me',{cookies});assert.deepEqual(me.json(),{signedIn:true,telegram:{connected:true},ownerOnly:true});
 const view=await f.call('/',{cookies});assert.equal(view.status,200);assert.match(view.body,/No additional Telegram QR scan is needed/);assert.doesNotMatch(view.body,/passphrase|vault|fixture-telegram/i);
 const signedIn=await f.call('/auth/login',{cookies});assert.equal(signedIn.status,303);assert.equal(signedIn.headers.location,'/');assert.equal(f.authorizationCount,1);assert.equal(f.authCount,1);
});
test('absent or different account, explicit numeric mismatch/absence, and revoked Telegram connection remain disconnected',async t=>{
 const f=await fixture();t.after(()=>f.close());const first=await f.login();assert.equal((await f.call('/api/me',{cookies:first.cookies})).json().telegram.connected,false);assert.equal(f.authorizationCount,0);
 await f.qualify();
 for(const a of [{id:other,telegramId:'111'},{id:uid,telegramId:'222'},{id:uid,telegramId:null}]){
  const {cookies}=await f.login(a);assert.equal((await f.call('/api/me',{cookies})).json().telegram.connected,false);
 }
 const {cookies}=await f.login();f.revokeAllTelegram();assert.equal((await f.call('/api/me',{cookies})).json().telegram.connected,false);assert.equal(f.authorizationCount,1);
});
test('revoked provider session and failed primary identity deny entry even when independent grant exists',async t=>{
 const f=await fixture();t.after(()=>f.close());await f.qualify();const {cookies}=await f.login();f.invalidateAllIdentity();
 assert.equal((await f.call('/api/me',{cookies})).status,401);assert.equal((await f.call('/',{cookies})).status,303);
 const failed=await f.login({badCode:true});assert.equal(failed.result.status,303);assert.equal(failed.result.headers.location,'/auth/login?retry=1');assert.ok((failed.result.headers['set-cookie']||[]).every(x=>!x.startsWith('__Host-shellagram-owner-entry=')));
});
test('passphrase, shared vault, old session cookie and messaging routes cannot grant entry',async t=>{
 const f=await fixture();t.after(()=>f.close());await f.qualify();
 const legacy=['__Host-shellagram='+rand()];assert.equal((await f.call('/api/me',{cookies:legacy})).status,401);
 for(const path of ['/api/access/unlock','/api/access/create','/api/access/join','/api/access/phone/passphrase','/api/dialogs','/api/telegram/connect']){
  assert.equal((await f.call(path,{method:'POST',cookies:legacy,body:{code:'fixture'}})).status,404);
 }
 assert.equal(f.authorizationCount,1);assert.equal(f.authCount,0);
});
test('explicit same-owner account revoke is CSRF protected, disconnects qualified grant, no new QR',async t=>{
 const f=await fixture();t.after(()=>f.close());await f.qualify();const {cookies}=await f.login();
 const view=await f.call('/account',{cookies}),csrf=/name="csrf" value="([A-Za-z0-9_-]{43})"/.exec(view.body)[1],opts={method:'POST',cookies,contentType:'application/x-www-form-urlencoded',body:'csrf='+csrf+'&confirm=revoke'};
 assert.equal((await f.call('/api/account/telegram/revoke',{...opts,requestOrigin:'https://wrong.invalid'})).status,403);
 assert.equal((await f.call('/api/account/telegram/revoke',{...opts,body:'csrf='+rand()+'&confirm=revoke'})).status,403);assert.equal(f.disconnectCount,0);
 const revoked=await f.call('/api/account/telegram/revoke',opts);assert.equal(revoked.status,303);assert.equal(revoked.headers.location,'/account');assert.equal(f.disconnectCount,1);assert.equal((await f.call('/api/me',{cookies})).json().telegram.connected,false);assert.equal(f.authorizationCount,1);
 const another=await f.login();assert.equal((await f.call('/api/me',{cookies:another.cookies})).json().telegram.connected,false);
});

test('actual owner viewer serves real shell and existing chat/calendar/media APIs only after fresh matching identity and independent consent',async t=>{
 const f=await fixture({viewer:true});t.after(()=>f.close());await f.qualify();
 assert.equal((await f.call('/api/dialogs')).status,401);
 const one=await f.login();
 const me=(await f.call('/api/me',{cookies:one.cookies})).json();
 assert.equal(me.ownerOnly,true);assert.equal(me.telegram.connected,true);assert.ok(me.csrf);
 const page=await f.call('/',{cookies:one.cookies});assert.equal(page.status,200);assert.match(page.body,/YOUR CLOUD LIBRARY/);
 const dialogs=await f.call('/api/dialogs',{cookies:one.cookies});assert.equal(dialogs.status,200);const d=dialogs.json().items[0];assert.equal(d.title,'Authorized fixture chat');assert.doesNotMatch(JSON.stringify(d),/fixture-peer/);
 const messages=await f.call('/api/dialogs/'+d.id+'/messages',{cookies:one.cookies});assert.equal(messages.status,200);const [m,p]=messages.json().items;assert.equal(m.text,'Authorized fixture message');assert.ok(m.media.previewUrl);assert.equal(p.media.downloadUrl,undefined);
 const media=await f.call(m.media.previewUrl,{cookies:one.cookies,range:'bytes=1-2'});assert.equal(media.status,206);assert.equal(media.body,'ES');
 assert.equal((await f.call('/api/media/'+p.id,{cookies:one.cookies})).status,404);
 const calendar=await f.call('/api/dialogs/'+d.id+'/calendar-bounds',{cookies:one.cookies});assert.equal(calendar.status,200);
 assert.equal((await f.call('/api/search?q=synthetic',{cookies:one.cookies})).status,200);
 assert.equal((await f.call('/api/access/unlock',{method:'POST',cookies:one.cookies,body:{code:'not permitted'}})).status,404);
 const otherBrowser=await f.login();
 assert.equal((await f.call('/api/dialogs',{cookies:otherBrowser.cookies})).status,200);
 // Even two independent sessions of the same owner cannot reuse one another's media or dialog handles.
 assert.equal((await f.call(m.media.previewUrl,{cookies:otherBrowser.cookies})).status,404);
 assert.equal((await f.call('/api/dialogs/'+d.id+'/messages',{cookies:otherBrowser.cookies})).status,404);
 const mismatch=await f.login({id:other,telegramId:'222'});
 assert.equal((await f.call('/api/me',{cookies:mismatch.cookies})).json().telegram.connected,false);
 assert.notEqual((await f.call('/api/dialogs',{cookies:mismatch.cookies})).status,200);
 assert.equal((await f.call('/api/telegram/disconnect',{method:'POST',cookies:one.cookies,body:{}})).status,403);
 const revoke=await f.call('/api/telegram/disconnect',{method:'POST',cookies:one.cookies,body:{},csrf:me.csrf});assert.equal(revoke.status,200);
 assert.equal((await f.call('/api/me',{cookies:otherBrowser.cookies})).json().telegram.connected,false);
 assert.notEqual((await f.call('/api/dialogs',{cookies:otherBrowser.cookies})).status,200);
});

test('direct Shellagram entry remains connectable by its own verified Telegram owner, without legacy passphrase sharing',async t=>{
 const f=await fixture({viewer:true,direct:true});t.after(()=>f.close());
 const {cookies}=await f.login();let me=(await f.call('/api/me',{cookies})).json();
 assert.equal(me.configured,true);assert.equal(me.telegram.connected,false);
 const args={method:'POST',cookies,csrf:me.csrf,body:{consent:true,phoneDerivedConsent:false}};
 assert.equal((await f.call('/api/telegram/connect',{...args,csrf:'invalid'})).status,403);
 assert.equal((await f.call('/api/telegram/connect',{...args,body:{consent:true,phoneDerivedConsent:true}})).status,403);
 const start=await f.call('/api/telegram/connect',args);assert.equal(start.status,202);
 let phase;for(let i=0;i<40;i++){phase=await f.call('/api/telegram/connect/'+start.json().flowId,{cookies});if(phase.status===200&&phase.json().state==='connected')break;await tick();}
 assert.equal(phase.json().state,'connected');me=(await f.call('/api/me',{cookies})).json();assert.equal(me.telegram.connected,true);assert.equal(f.authorizationCount,1);
 assert.equal((await f.call('/api/dialogs',{cookies})).status,200);
 assert.equal((await f.call('/api/access/unlock',{...args,body:{code:'no'}})).status,404);
});

test('official two-step verification is bound to the authenticated QR flow and not echoed or stored in response',async t=>{
 const f=await fixture({viewer:true,direct:true,twoStep:true});t.after(()=>f.close());
 const {cookies}=await f.login();const me=(await f.call('/api/me',{cookies})).json();
 const start=await f.call('/api/telegram/connect',{method:'POST',cookies,csrf:me.csrf,body:{consent:true,phoneDerivedConsent:false}});
 const path='/api/telegram/connect/'+start.json().flowId;let status;
 for(let i=0;i<30;i++){status=await f.call(path,{cookies});if(status.json().state==='password')break;await tick();}
 assert.equal(status.json().state,'password');
 const args={method:'POST',cookies,csrf:me.csrf,body:{password:'synthetic-only-factor'}};
 assert.equal((await f.call(path+'/password',{...args,csrf:'wrong'})).status,403);
 const res=await f.call(path+'/password',args);assert.equal(res.status,202);assert.doesNotMatch(res.body,/synthetic-only-factor/);
 for(let i=0;i<30;i++){status=await f.call(path,{cookies});if(status.json().state==='connected')break;await tick();}
 assert.equal(status.json().state,'connected');
 assert.equal((await f.call(path+'/password',args)).status,403);
});

test('actual production viewer browser: separately authenticated tablet, same owner, no legacy controls, revocation', {skip:process.env.OWNER_VIEW_BROWSER!=='1'},async t=>{
 const {chromium}=await import('playwright');const f=await fixture({viewer:true});t.after(()=>f.close());await f.qualify();
 const browser=await chromium.launch({headless:true,args:['--no-sandbox']});t.after(()=>browser.close());
 const trace=[];
 async function contextFor(cookies){
  const context=await browser.newContext({viewport:{width:820,height:1180}});
  if(cookies.length)await context.addCookies(cookies.map(c=>{const i=c.indexOf('=');return{name:c.slice(0,i),value:c.slice(i+1),url:origin,secure:true,httpOnly:true};}));
  await context.route('**/*',async route=>{
   const req=route.request(),u=new URL(req.url());if(u.origin!==origin){await route.abort();return;}
   const headers=await req.allHeaders();headers.host=host;delete headers['content-length'];delete headers['accept-encoding'];
   // HTTPS interception is a synthetic transport. Preserve the exact browser
   // cookie jar and Host when proxying to the local HTTP fixture.
   const jar=await context.cookies(origin);if(jar.length)headers.cookie=jar.map(x=>x.name+'='+x.value).join('; ');else delete headers.cookie;
   const body=req.postDataBuffer();if(body)headers['content-length']=String(body.length);
   const r=await new Promise((resolve,reject)=>{const q=request({hostname:'127.0.0.1',port:f.port,path:u.pathname+u.search,method:req.method(),headers},res=>{const chunks=[];res.on('data',c=>chunks.push(c));res.on('end',()=>resolve({status:res.statusCode,headers:res.headers,body:Buffer.concat(chunks)}));});q.on('error',reject);q.end(body||undefined);});
   const responseHeaders=Object.fromEntries(Object.entries(r.headers).filter(([k])=>!['transfer-encoding','connection'].includes(k)).map(([k,v])=>[k,Array.isArray(v)?v.join(', '):String(v)]));
   trace.push({path:u.pathname,status:r.status,hasCookie:!!headers.cookie});
   await route.fulfill({status:r.status,headers:responseHeaders,body:r.body});
  });
  return context;
 }
 const laptop=await f.login(),tablet=await f.login(),ctx=await contextFor(tablet.cookies),page=await ctx.newPage();
 const errors=[];page.on('pageerror',e=>errors.push(e.message));await page.goto(origin);
 try{await page.getByRole('button',{name:/Authorized fixture chat/}).click({timeout:10000});}catch(e){throw Error(JSON.stringify({trace,errors,title:await page.title(),body:(await page.locator('body').innerText()).slice(0,400)}),{cause:e});}await page.getByRole('button',{name:'Chat view',exact:true}).click();await page.getByText('Authorized fixture message',{exact:true}).waitFor();
 await page.locator('#settings').click();for(const id of ['tablet-management','phone-passphrase-section','phone-management','tablet-unlock'])assert.equal(await page.locator('#'+id).isVisible(),false);
 assert.deepEqual(errors,[]);
 const denied=await f.call('/');assert.equal(denied.status,303);assert.equal(denied.headers.location,'/auth/login');const anonymous=await contextFor([]);const otherPage=await anonymous.newPage();await otherPage.goto(origin+denied.headers.location);assert.equal(await otherPage.getByText('Authorized fixture message',{exact:true}).count(),0);
 const me=(await f.call('/api/me',{cookies:laptop.cookies})).json();
 assert.equal((await f.call('/api/telegram/disconnect',{method:'POST',cookies:laptop.cookies,body:{},csrf:me.csrf})).status,200);
 await page.reload();await page.getByText('Telegram connected',{exact:true}).waitFor({state:'hidden'});
 assert.equal(await page.getByText('Authorized fixture message',{exact:true}).count(),0);
});
