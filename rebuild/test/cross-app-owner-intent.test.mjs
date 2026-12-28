import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {createServer,request} from 'node:http';
import {createOwnerIntentHttp} from '../services/owner-intent/http.mjs';
import {openOwnerIntentAuthority} from '../services/owner-intent/authority.mjs';
import {openOwnerOnlyTelegram} from '../owner/owner-only-telegram.mjs';
import {buildOwnerIntentEdge} from './fixtures/owner-intent-edge.mjs';
const uid='94b09f74-0e3c-4a20-876a-633165fed987',other='ae22c399-ec4d-45cd-8ad8-99497507d6c1',sid='5345e340-5fc2-425b-b724-3abf3f038988',sid2='5345e340-5fc2-425b-b724-3abf3f038989';
const project='https://auth.example.invalid',ownerURL='https://owner.example.invalid/internal/owner-intent/edge';
const clients={one:{origin:'https://one.example.invalid',callback:'https://one.example.invalid/account/'},two:{origin:'https://two.example.invalid',callback:'https://two.example.invalid/auth/return/'}};
const rand=()=>randomBytes(32).toString('base64url'),key=()=>randomBytes(32),sleep=()=>new Promise(r=>setTimeout(r,5));
async function fixture(){
 let clock=Date.now(),authority,service,seen=[],issued=new Map(),accepted=new Map(),finishQR,logoutCount=0,approved=0;
 const kp=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);const privateJwk=await crypto.subtle.exportKey('jwk',kp.privateKey),publicJwk=await crypto.subtle.exportKey('jwk',kp.publicKey);const privateContext=Symbol('private'),directViewer=rand(),wrongViewer=rand();
 const viewer={uid,telegramId:'111',binding:rand(),ownerOnly:true},wrong={uid:other,telegramId:'222',binding:rand(),ownerOnly:true};
 const now=()=>clock;
 function mint(account=uid,session=sid,explicitId=account===uid?'111':'222',fresh=0,extraIdentityData={},extraIdentity={}){
  const claims={sub:account,session_id:session,iss:project+'/auth/v1',aud:'authenticated',role:'authenticated',iat:Math.floor(clock/1000)+fresh,exp:Math.floor(clock/1000)+3600,jti:rand()};
  const token='eyJhbGciOiJFUzI1NiJ9.'+Buffer.from(JSON.stringify(claims)).toString('base64url')+'.'+rand();
  issued.set(token,{id:account,role:'authenticated',is_anonymous:false,identities:[{provider:'custom:telegram',id:'provider-sub',user_id:account,identity_data:{sub:'provider-sub',iss:'https://oauth.telegram.org',...(explicitId?{custom_claims:{id:explicitId}}:{}),...extraIdentityData},...extraIdentity}]});return token;
 }
 const fakeTelegram={configured:true,authorize:async({onQR})=>{approved++;await onQR('data:image/png;base64,AA==',clock+60000,'fixture-pending');return new Promise(r=>finishQR=r);},
 withClient:async(s,f)=>{const a=accepted.get(s);if(!a?.live)throw Object.assign(Error('expired'),{expired:true});return f(a);},verifiedSelf:async c=>({id:c.id}),
 disconnect:async s=>{const a=accepted.get(s);if(!a||!a.live)throw Object.assign(Error('expired'),{expired:true});a.live=false;logoutCount++;},cleanupPending:async s=>{const a=accepted.get(s);if(a?.live){a.live=false;logoutCount++;}}};
 service=openOwnerOnlyTelegram({filename:':memory:',key:key(),telegram:fakeTelegram,verifyPrivateService:x=>x===privateContext,verifyOwner:x=>x===directViewer?viewer:x===wrongViewer?wrong:authority.verifyPendingOwner(x),stageOnly:true,now});
 authority=openOwnerIntentAuthority({filename:':memory:',publicJwk,issuer:project,clients,privateContext,now,checkExisting:o=>service.checkExistingForIntent({owner:o,serviceContext:privateContext}),activateStaged:v=>service.finalizeStaged({...v,serviceContext:privateContext}),revokeStaged:v=>service.revokeStaged({...v,serviceContext:privateContext})});
 const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json'}});
 const edge=await buildOwnerIntentEdge({project:project+'/',publishableKey:'fixture-public-key',clients,ownerURL,privateJwk,now,fetcher:async(url,options)=>{
  if(url===project+'/auth/v1/user'){const row=issued.get(options.headers.Authorization.slice(7));return row?response(row):response({},401);}
  if(url===ownerURL){const body=JSON.parse(options.body);seen.push(body.assertion);assert.ok(!options.headers.Authorization);assert.doesNotMatch(JSON.stringify(body),/eyJhbGciOiJFUzI1NiJ9\./);try{return response(await authority.receive(body));}catch{return response({},403);}}
  throw Error('Unexpected endpoint');
 }});
 async function call(token,body,origin=clients[body.appId]?.origin||clients.one.origin){const r=await edge(new Request(project+'/functions/v1/somniel-shellagram-owner-intent',{method:'POST',headers:{Origin:origin,Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify(body)}));return {status:r.status,value:await r.json()};}
 const http=createOwnerIntentHttp({origin:'https://owner.example.invalid',authority,ownerService:service,privateContext,now});
 const server=createServer(http.handle);await new Promise(r=>server.listen(0,'127.0.0.1',r));
 function httpCall(path,{method='GET',origin,headers={},body=''}={}){return new Promise((resolve,reject)=>{const req=request({host:'127.0.0.1',port:server.address().port,path,method,headers:{Host:'owner.example.invalid',...(origin?{Origin:origin}:{}),...headers,...(body?{'Content-Length':Buffer.byteLength(body)}:{})}},res=>{let buf='';res.setEncoding('utf8');res.on('data',x=>buf+=x);res.on('end',()=>resolve({status:res.statusCode,body:buf,headers:res.headers,json:()=>JSON.parse(buf)}));});req.on('error',reject);req.end(body);});}
 const scope={appId:'one',callback:clients.one.callback,state:rand()},browserBinding=rand();
 return {scope,browserBinding,mint,call,httpCall,authority,service,privateContext,directViewer,wrongViewer,seen,get approved(){return approved},get logoutCount(){return logoutCount},advance:ms=>{clock+=ms},
 completeQR:async(id='111')=>{for(let i=0;!finishQR&&i<20;i++)await sleep();assert.ok(finishQR);const s='fixture-session-'+rand();accepted.set(s,{id,live:true});const f=finishQR;finishQR=null;f({session:s,account:{id}});},
 close:async()=>{await new Promise(r=>server.close(r));await service.close();authority.close();}};
}
test('one app login plus explicit official approval, one-time fresh return, same-account tablet, no token forwarded',async t=>{
 const f=await fixture();t.after(()=>f.close());const token=f.mint(),scope=f.scope;
 assert.equal((await f.call(token,{op:'begin',...scope},clients.two.origin)).status,403);
 assert.equal((await f.call(token,{op:'begin',...scope,callback:'https://evil.example.invalid/'})).status,403);
 assert.equal((await f.call(f.mint(uid,sid,null),{op:'begin',...scope})).status,403);
 for(const invalid of [{id:'222'},{iss:'https://wrong.example.invalid'},{custom_claims:{id:'not-a-numeric-id'}},{sub:'1234567890123'}])assert.equal((await f.call(f.mint(uid,sid,'111',0,invalid),{op:'begin',...scope})).status,403);
 for(const invalid of [{provider_id:'different-sub'},{id:'wrong-sub'},{user_id:other}])assert.equal((await f.call(f.mint(uid,sid,'111',0,{},invalid),{op:'begin',...scope})).status,403);
 const r=await f.call(token,{op:'begin',...scope});assert.equal(r.status,200);assert.equal(r.value.kind,'approval-required');
 await assert.rejects(()=>f.authority.receive({assertion:f.seen.at(-1)})); // replayed assertion
 await assert.rejects(()=>f.authority.claim({launch:r.value.launch,origin:clients.two.origin,browserBinding:f.browserBinding,serviceContext:f.privateContext}));
 const claim=await f.authority.claim({launch:r.value.launch,origin:clients.one.origin,browserBinding:f.browserBinding,serviceContext:f.privateContext});
 await assert.rejects(()=>f.authority.claim({launch:r.value.launch,origin:clients.one.origin,browserBinding:f.browserBinding,serviceContext:f.privateContext}));
 await assert.rejects(()=>f.service.start({context:claim.context,serviceContext:f.privateContext,consent:false}));
 const start=await f.service.start({context:claim.context,serviceContext:f.privateContext,consent:true});
 await f.completeQR();
 let state;for(let i=0;i<40;i++){state=await f.service.status({context:claim.context,serviceContext:f.privateContext,flowId:start.flowId});if(state.state==='staged')break;await sleep();}
 assert.equal(state.state,'staged');
 assert.equal((await f.service.ownerStatus({context:f.directViewer,serviceContext:f.privateContext})).connected,false);
 await assert.rejects(()=>f.service.ownerReadBinding({context:claim.context,serviceContext:f.privateContext}));
 await assert.rejects(()=>f.authority.officialComplete({context:claim.context,flow:claim.flow,browserBinding:rand(),kind:'staged',serviceContext:f.privateContext}));
 const result=await f.authority.officialComplete({context:claim.context,flow:claim.flow,browserBinding:f.browserBinding,kind:'staged',serviceContext:f.privateContext});
 const u=new URL(result.returnURL);assert.equal(u.origin+u.pathname,scope.callback);assert.equal(u.searchParams.get('shellagram_state'),scope.state);const code=u.searchParams.get('shellagram_result'),finish={op:'finish',...scope,code};
 assert.equal((await f.call(token,finish)).status,403); // no fresh proof
 assert.equal((await f.call(f.mint(other,sid2),finish)).status,403); // other account
 assert.equal((await f.call(f.mint(uid,sid2),finish)).status,403); // other session
 assert.equal((await f.call(f.mint(),finish,'https://two.example.invalid')).status,403);
 assert.equal((await f.call(f.mint(),finish)).value.kind,'connected');
 assert.equal((await f.call(f.mint(),finish)).status,403);
 assert.equal((await f.service.ownerStatus({context:f.directViewer,serviceContext:f.privateContext})).connected,true);
 assert.equal((await f.service.ownerStatus({context:f.wrongViewer,serviceContext:f.privateContext})).connected,false);
 const binding=await f.service.ownerReadBinding({context:f.directViewer,serviceContext:f.privateContext});
 const data=await f.service.withOwnerRead({context:f.directViewer,serviceContext:f.privateContext,grantBinding:binding},c=>({fixture:c.id}));
 assert.deepEqual(data,{fixture:'111'});
 const second={appId:'two',callback:clients.two.callback,state:rand(),op:'begin'};
 assert.equal((await f.call(f.mint(),second)).value.kind,'already-connected');assert.equal(f.approved,1);
 assert.equal((await f.service.ownerRevoke({context:f.directViewer,serviceContext:f.privateContext,consent:true})).revoked,true);
 assert.equal((await f.service.ownerStatus({context:f.directViewer,serviceContext:f.privateContext})).connected,false);
});
test('abandoned official approval expires and revokes staged session; never visible to tablet',async t=>{
 const f=await fixture();t.after(()=>f.close());const r=await f.call(f.mint(),{op:'begin',...f.scope});
 const claim=await f.authority.claim({launch:r.value.launch,origin:clients.one.origin,browserBinding:f.browserBinding,serviceContext:f.privateContext});
 const start=await f.service.start({context:claim.context,serviceContext:f.privateContext,consent:true});
 await f.completeQR();
 for(let i=0;i<40;i++){const s=await f.service.status({context:claim.context,serviceContext:f.privateContext,flowId:start.flowId});if(s.state==='staged')break;await sleep();}
 await f.authority.officialComplete({context:claim.context,flow:claim.flow,browserBinding:f.browserBinding,kind:'staged',serviceContext:f.privateContext});
 f.advance(181000);await f.authority.cleanup();assert.equal(f.logoutCount,1);
 assert.equal((await f.service.ownerStatus({context:f.directViewer,serviceContext:f.privateContext})).connected,false);
});

test('real approval HTTP page visibly displays only an official browser-bound QR and returns exact source app',async t=>{
 const f=await fixture();t.after(()=>f.close());const r=await f.call(f.mint(),{op:'begin',...f.scope});
 const startArgs={method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'launch='+r.value.launch};
 assert.equal((await f.httpCall('/sso/owner-from-app/start',startArgs)).status,403);
 assert.equal((await f.httpCall('/sso/owner-from-app/start',{...startArgs,origin:clients.two.origin})).status,403);
 const start=await f.httpCall('/sso/owner-from-app/start',{...startArgs,origin:clients.one.origin});
 assert.equal(start.status,200);assert.match(start.body,/Connect Telegram to Shellagram/);assert.match(start.body,/Approve this connection only for your own account/);
 const cookie=start.headers['set-cookie'][0].split(';')[0];assert.match(start.headers['set-cookie'][0],/Secure; HttpOnly; SameSite=Lax/);
 const csrf=start.body.match(/name="owner-csrf" content="([A-Za-z0-9_-]{43})"/)[1];
 const js=await f.httpCall('/sso/owner-from-app/approval.js');assert.equal(js.status,200);assert.doesNotThrow(()=>new Function(js.body));
 const poll={method:'POST',origin:'https://owner.example.invalid',headers:{Cookie:cookie,'Content-Type':'application/json','X-Owner-CSRF':csrf},body:'{}'};
 assert.equal((await f.httpCall('/sso/owner-from-app/status',{...poll,headers:{...poll.headers,Cookie:''}})).status,403);
 assert.equal((await f.httpCall('/sso/owner-from-app/status',{...poll,origin:clients.one.origin})).status,403);
 const qr=await f.httpCall('/sso/owner-from-app/status',poll);assert.equal(qr.status,200);assert.ok(['qr','pending'].includes(qr.json().state));
 await f.completeQR();
 let done;for(let i=0;i<40;i++){done=await f.httpCall('/sso/owner-from-app/status',poll);if(done.json().returnURL)break;await sleep();}
 const url=new URL(done.json().returnURL);assert.equal(url.origin+url.pathname,f.scope.callback);
 assert.equal((await f.service.ownerStatus({context:f.directViewer,serviceContext:f.privateContext})).connected,false);
 const finished=await f.call(f.mint(),{op:'finish',...f.scope,code:url.searchParams.get('shellagram_result')});assert.equal(finished.value.kind,'connected');
 assert.equal((await f.service.ownerStatus({context:f.directViewer,serviceContext:f.privateContext})).connected,true);
});
