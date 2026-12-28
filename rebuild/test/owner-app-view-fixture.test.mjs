import {openOwnerOnlyTelegram} from '../drafts/owner-only-telegram.mjs';import {createOwnerAppFixtureHandler} from '../drafts/owner-app-view-fixture.mjs';
import {createServer} from 'node:http';import {randomBytes} from 'node:crypto';import {mkdtemp,rm} from 'node:fs/promises';import {tmpdir} from 'node:os';import {join} from 'node:path';import test from 'node:test';import assert from 'node:assert/strict';
const rand=()=>randomBytes(32).toString('base64url'),uid='94b09f74-0e3c-4a20-876a-633165fed987',other='ae22c399-ec4d-45cd-8ad8-99497507d6c1',binding=rand(),binding2=rand(),owner=Symbol(),tablet=Symbol(),different=Symbol(),service=Symbol(),csrf=rand(),sleep=ms=>new Promise(r=>setTimeout(r,ms));
test('separate app-view route uses only verified same-account owner session, no legacy share path',async t=>{
 const dir=await mkdtemp(join(tmpdir(),'owner-view-'));let access,handler,finish,revocations=0,reads=0;
 const server=createServer((q,r)=>handler(q,r));await new Promise(r=>server.listen(0,'127.0.0.1',r));const origin='http://127.0.0.1:'+server.address().port;
 const telegram={configured:true,authorize:async()=>new Promise(r=>finish=r),disconnect:async()=>{revocations++;},withClient:async(s,fn)=>{assert.equal(s,'synthetic-owner-session');return fn({});},verifiedSelf:async()=>({id:'111'}),dialogs:async()=>{reads++;return {items:[{ref:'synthetic-internal-peer',title:'Synthetic chat',kind:'private',preview:'fixture preview',unread:0}],next:'not exported'};},messages:async(c,d)=>{assert.equal(d.ref,'synthetic-internal-peer');reads++;return {items:[{ref:123,text:'synthetic message',sender:'Fixture owner',outgoing:true}],next:'not exported'};}};
 const verify=async x=>x===owner?{uid,telegramId:'111',binding,ownerOnly:true}:x===tablet?{uid,telegramId:'111',binding:binding2,ownerOnly:true}:x===different?{uid:other,telegramId:'222',binding:rand(),ownerOnly:true}:null;
 const options={filename:join(dir,'owner.sqlite'),key:randomBytes(32),telegram,verifyOwner:verify,verifyPrivateService:async x=>x===service,verifyAppOwner:verify,allowOwnerAppFixture:true};
 function mount(){access=openOwnerOnlyTelegram(options);handler=createOwnerAppFixtureHandler({adapter:access,origin,allowSyntheticFixture:true,readAuthenticatedOwner:async req=>{const value=req.headers.authorization;return value==='Fixture owner'?{context:owner,csrf}:value==='Fixture tablet'?{context:tablet,csrf}:value==='Fixture other'?{context:different,csrf}:null;}});}
 mount();t.after(async()=>{await new Promise(r=>server.close(r));await access.close();await rm(dir,{recursive:true,force:true});});
 async function get(path,who,extra={}){return fetch(origin+'/owner-fixture/api'+path,{...extra,headers:{...(who?{Authorization:'Fixture '+who}:{}),...(extra.headers||{})}});}
 assert.equal((await get('/dialogs')).status,401);assert.equal((await get('/dialogs','owner')).status,403);assert.equal(reads,0);
 const start=await access.start({context:owner,serviceContext:service,consent:true});await sleep(10);finish({session:'synthetic-owner-session',account:{id:'111'}});await sleep(20);assert.equal((await access.status({context:owner,serviceContext:service,flowId:start.flowId})).state,'connected');
 await access.close();mount();assert.equal((await (await get('/me','tablet')).json()).telegram.connected,true);
 const list=await (await get('/dialogs','tablet')).json();assert.equal(list.items[0].title,'Synthetic chat');assert.equal(list.nextCursor,null);assert.equal(JSON.stringify(list).includes('synthetic-internal-peer'),false);
 const id=list.items[0].id;assert.equal((await get('/dialogs/'+id+'/messages','owner')).status,403);assert.equal((await get('/dialogs/'+id+'/messages','other')).status,403);
 const messages=await (await get('/dialogs/'+id+'/messages','tablet')).json();assert.equal(messages.items[0].text,'synthetic message');assert.equal(messages.nextCursor,null);assert.equal(JSON.stringify(messages).includes('synthetic-owner-session'),false);
 assert.equal((await get('/access/unlock','tablet',{method:'POST'})).status,404);
 assert.equal((await get('/disconnect','tablet',{method:'POST',headers:{Origin:'https://evil.invalid','X-CSRF-Token':csrf}})).status,404);
 assert.equal((await get('/disconnect','tablet',{method:'POST',headers:{Origin:origin,'X-CSRF-Token':csrf}})).status,200);assert.equal(revocations,1);
 assert.equal((await get('/dialogs','owner')).status,403);assert.equal((await get('/dialogs/'+id+'/messages','tablet')).status,403);
});
