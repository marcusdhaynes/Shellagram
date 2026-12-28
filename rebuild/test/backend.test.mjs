import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomBytes,createHmac} from 'node:crypto';
import {createServer,Store} from '../server.mjs';
const origin='https://shellagram.example';
const sleep=t=>new Promise(r=>setTimeout(r,t));
function mock(){let revoked=[];return {
 configured:true,revoked,
 async authorize({signal,onQR,onPassword}){onQR('data:image/png;base64,synthetic',Date.now()+30000);await sleep(10);if(signal.aborted)throw Error('cancel');const pw=await onPassword();assert.equal(pw,'synthetic-password');return {session:'SYNTHETIC-SECRET-SESSION',account:{id:'100',name:'Test user'}}},
 async withClient(session,fn){assert.equal(session,'SYNTHETIC-SECRET-SESSION');return fn({})},
 async dialogs(){return {items:[{ref:'private-internal',title:'A',kind:'private',unread:2,preview:'hey'}],next:null}},
 async messages(){return {items:[{ref:9,text:'hello',media:{ref:9,kind:'photo',mime:'image/jpeg',name:'p.jpg',protected:false}},{ref:10,text:'protected',media:{ref:10,kind:'photo',mime:'image/jpeg',protected:true}}],next:null}},
 async search(){return {items:[],next:null}},
 async media(c,d,id){if(id===10)return null;return {kind:'photo',name:'p.jpg',mime:'image/jpeg',size:4,stream:async function*(start,end){yield Buffer.from('jpeg').subarray(start,end+1)},protected:false}},
 async disconnect(s){revoked.push(s)}
}}
async function fixture(store,telegram,op={}){
 const s=createServer({store,telegram,origin,allowHttpForTests:true,flowTtlMs:3000,...op,authHandler:({request,response,url,issueSession})=>{const id=url.searchParams.get('test');issueSession({id,name:id,telegramId:id==='alice'?'100':'200'});response.writeHead(204);response.end()}});
 await new Promise(r=>s.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+s.address().port;
 async function request(path,{cookie,csrf,method='GET',data,site=origin,range}={}){const h={origin:site};if(range)h.range=range;if(cookie)h.cookie=cookie;if(csrf)h['x-csrf-token']=csrf;if(data!==undefined)h['content-type']='application/json';const r=await fetch(base+path,{method,headers:h,body:data===undefined?undefined:JSON.stringify(data),redirect:'manual'});return {status:r.status,h:r.headers,data:r.headers.get('content-type')?.includes('application/json')?await r.json():await r.text()}}
 async function sign(id){const r=await request('/api/login?test='+id);assert.equal(r.status,204);assert.match(r.h.get('set-cookie'),/HttpOnly; SameSite=Lax/);const cookie=r.h.get('set-cookie').split(';')[0],me=await request('/api/me',{cookie});return {cookie,csrf:me.data.csrf}}
 async function connect(auth){const r=await request('/api/telegram/connect',{...auth,method:'POST',data:{consent:true}});assert.equal(r.status,202);const path='/api/telegram/connect/'+r.data.flowId;await sleep(25);assert.equal((await request(path,auth)).data.state,'password');await request(path+'/password',{...auth,method:'POST',data:{password:'synthetic-password'}});await sleep(25);return {path,result:await request(path,auth)}}
 return {s,request,sign,connect,close:()=>new Promise(r=>s.close(r))};
}
test('secure server cross-device, account boundaries, consent, CSRF, protected media, restart and revocation',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'shellagram-test-')),file=join(dir,'sessions.db'),key=randomBytes(32),adapter=mock();let store=new Store(file,key),f=await fixture(store,adapter);
 try{
 const a=await f.sign('alice'),b=await f.sign('bob'),a2=await f.sign('alice');
 assert.equal((await f.request('/api/dialogs')).status,401);
 assert.equal((await f.request('/api/telegram/connect',{cookie:a.cookie,method:'POST',data:{consent:true}})).status,403);
 assert.equal((await f.request('/api/telegram/connect',{...a,method:'POST',site:'https://evil.example',data:{consent:true}})).status,403);
 assert.equal((await f.request('/api/telegram/connect',{...a,method:'POST',data:{consent:false}})).status,400);
 const ac=await f.connect(a);assert.equal(ac.result.data.state,'connected');
 assert.equal((await f.request(ac.path,b)).status,404);
 assert.equal((await f.request('/api/me',a2)).data.telegram.connected,true);
 assert.equal((await f.request('/api/me',b)).data.telegram.connected,false);
 const ds=await f.request('/api/dialogs',a),did=ds.data.items[0].id;
 assert.equal((await f.request('/api/dialogs/'+did+'/messages',b)).status,404);
 const ms=await f.request('/api/dialogs/'+did+'/messages',a2);assert.equal(ms.data.items[0].text,'hello');
 assert.equal(ms.data.items[1].media.downloadUrl,undefined);
 assert.equal((await f.request('/api/media/'+ms.data.items[1].id,a)).status,404);
 assert.equal((await f.request(ms.data.items[0].media.downloadUrl,b)).status,404);
 assert.equal((await f.request(ms.data.items[0].media.downloadUrl,a2)).data,'jpeg');const part=await f.request(ms.data.items[0].media.downloadUrl,{...a2,range:'bytes=1-2'});assert.equal(part.status,206);assert.equal(part.data,'pe');assert.equal(part.h.get('content-range'),'bytes 1-2/4');assert.equal((await f.request(ms.data.items[0].media.downloadUrl,{...a2,range:'bytes=5-7'})).status,416);
 const bc=await f.connect(b);assert.equal(bc.result.status,409);assert.equal((await f.request('/api/me',b)).data.telegram.connected,false);
 assert.ok(adapter.revoked.includes('SYNTHETIC-SECRET-SESSION'));
 await f.close();store.close();
 assert.equal(readFileSync(file).includes(Buffer.from('SYNTHETIC-SECRET-SESSION')),false);
 store=new Store(file,key);f=await fixture(store,adapter);
 assert.equal((await f.request('/api/me',a2)).data.telegram.connected,true);
 assert.equal((await f.request('/api/telegram/disconnect',{...a2,method:'POST'})).status,200);
 assert.equal((await f.request('/api/me',a)).data.telegram.connected,false);
 assert.equal((await f.request('/api/logout',{...a,method:'POST'})).status,200);
 assert.equal((await f.request('/api/me',a)).data.user,null);
 } finally{await f.close();store.close();rmSync(dir,{recursive:true,force:true})}
});
test('QR expiry and cancellation, no cross-account flow access',async()=>{const store=new Store(':memory:',randomBytes(32)),f=await fixture(store,mock(),{flowTtlMs:50});try{const a=await f.sign('alice'),b=await f.sign('bob');const start=await f.request('/api/telegram/connect',{...a,method:'POST',data:{consent:true}});const path='/api/telegram/connect/'+start.data.flowId;assert.equal((await f.request(path,b)).status,404);await sleep(70);assert.equal((await f.request(path,a)).status,404);assert.equal((await f.request('/api/me',a)).data.telegram.connected,false)}finally{await f.close();store.close()}});

test('pending QR is browser-bound, logout cancels, late authorization is revoked and never promoted',async()=>{
 const store=new Store(':memory:',randomBytes(32)),adapter=mock();let late,seenAbort=false;
 adapter.authorize=async ({signal,onQR,onPendingSession})=>{signal.addEventListener('abort',()=>seenAbort=true);onPendingSession('PENDING-SYNTHETIC-AUTH-KEY',Date.now()+40);onQR('data:image/png;base64,synthetic',Date.now()+40,'PENDING-SYNTHETIC-AUTH-KEY');return new Promise(r=>late=r)};
 const f=await fixture(store,adapter);try{
 const a=await f.sign('alice'),other=await f.sign('alice'),start=await f.request('/api/telegram/connect',{...a,method:'POST',data:{consent:true}}),path='/api/telegram/connect/'+start.data.flowId;
 assert.equal((await f.request(path,other)).status,404);assert.equal((await f.request('/api/telegram/connect',{...other,method:'POST',data:{consent:true}})).status,409);
 assert.equal((await f.request('/api/logout',{...a,method:'POST'})).status,200);assert.equal(seenAbort,true);
 late({session:'LATE-ACCEPTED-SESSION',account:{id:'100',name:'Alice'}});await sleep(20);
 assert.ok(adapter.revoked.includes('LATE-ACCEPTED-SESSION'));assert.equal((await f.request('/api/me',other)).data.telegram.connected,false);
 assert.equal(store.db.prepare('SELECT count(*) n FROM pending_telegram').get().n,0);
 }finally{await f.close();store.close()}
});
test('encrypted orphan cleanup is recovered after backend restart',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'shellagram-pending-')),file=join(dir,'sessions.db'),key=randomBytes(32);
 let store=new Store(file,key);store.pendingSet('synthetic-flow',{uid:'alice',session:'PENDING-SECRET-KEY'},Date.now()-1000);store.close();
 assert.equal(readFileSync(file).includes(Buffer.from('PENDING-SECRET-KEY')),false);
 store=new Store(file,key);const adapter=mock();adapter.cleanupPending=async s=>adapter.revoked.push(s);const f=await fixture(store,adapter);
 try{await sleep(1100);assert.deepEqual(adapter.revoked,['PENDING-SECRET-KEY']);assert.equal(store.pendingDue().length,0)}finally{await f.close();store.close();rmSync(dir,{recursive:true,force:true})}
});

test('owner-enabled tablet access is private, read-only, account-scoped, durable, and revocable',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'shellagram-tablet-')),file=join(dir,'sessions.db'),key=randomBytes(32),adapter=mock();
 let store=new Store(file,key),f=await fixture(store,adapter);
 try{
 const a=await f.sign('alice'),b=await f.sign('bob');
 assert.equal((await f.request('/api/access/create',{...a,method:'POST',data:{consent:true}})).status,409);
 store.set('alice',{session:'SYNTHETIC-SECRET-SESSION',account:{id:'100',name:'Alice'}});
 assert.equal((await f.request('/api/access/create',{...a,method:'POST',data:{consent:false}})).status,400);
 assert.equal((await f.request('/api/access/create',{...b,method:'POST',data:{consent:true}})).status,409);
 assert.equal((await f.request('/api/dialogs')).status,401);
 const created=await f.request('/api/access/create',{...a,method:'POST',data:{consent:true}});assert.equal(created.status,200);const code=created.data.code;assert.match(code,/^[A-Za-z0-9_-]{16}$/);
 assert.equal((await f.request('/api/access/unlock',{method:'POST',data:{code},site:'https://evil.example'})).status,403);
 assert.equal((await f.request('/api/access/unlock',{method:'POST',data:{code:'bad'}})).status,401);
 const unlocked=await f.request('/api/access/unlock',{method:'POST',data:{code}});assert.equal(unlocked.status,200);assert.match(unlocked.h.get('set-cookie'),/Secure; HttpOnly/);
 const cookie=unlocked.h.get('set-cookie').split(';')[0],me=await f.request('/api/me',{cookie});assert.equal(me.data.user.id,'alice');assert.equal(me.data.tabletAccess,true);assert.equal(me.data.telegram.connected,true);
 const tablet={cookie,csrf:me.data.csrf};
 assert.equal((await f.request('/api/dialogs',tablet)).status,200);
 assert.equal((await f.request('/api/telegram/disconnect',{...tablet,method:'POST'})).status,403);
 assert.equal((await f.request('/api/access/create',{...tablet,method:'POST',data:{consent:true}})).status,403);
 assert.equal((await f.request('/api/access/revoke',{...tablet,method:'POST'})).status,403);
 assert.equal((await f.request('/api/me',b)).data.telegram.connected,false);
 await f.close();store.close();assert.equal(readFileSync(file).includes(Buffer.from(code)),false);
 store=new Store(file,key);f=await fixture(store,adapter);
 assert.equal((await f.request('/api/dialogs',tablet)).status,200);
 const newCode=(await f.request('/api/access/create',{...a,method:'POST',data:{consent:true}})).data.code;assert.notEqual(code,newCode);
 assert.equal((await f.request('/api/dialogs',tablet)).status,401);assert.equal((await f.request('/api/access/unlock',{method:'POST',data:{code}})).status,401);
 assert.equal((await f.request('/api/access/revoke',{...a,method:'POST'})).status,200);
 assert.equal((await f.request('/api/access/unlock',{method:'POST',data:{code:newCode}})).status,401);
 assert.equal((await f.request('/api/me',a)).data.telegram.connected,true);
 for(let i=0;i<8;i++)await f.request('/api/access/unlock',{method:'POST',data:{code:'x'}});
 assert.equal((await f.request('/api/access/unlock',{method:'POST',data:{code:'x'}})).status,429);
 }finally{await f.close();store.close();rmSync(dir,{recursive:true,force:true})}
});

test('one private vault passphrase follows only explicitly enrolled accounts; unrelated logins cannot select it',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'shellagram-vault-')),file=join(dir,'sessions.db'),key=randomBytes(32),adapter=mock();
 adapter.withClient=async(session,fn)=>fn({session});
 adapter.dialogs=async c=>({items:[{title:c.session,kind:'private'}],next:null});
 let store=new Store(file,key),f=await fixture(store,adapter);
 const unlock=async(code)=>{const r=await f.request('/api/access/unlock',{method:'POST',data:{code}});assert.equal(r.status,200);const cookie=r.h.get('set-cookie').split(';')[0],me=await f.request('/api/me',{cookie});return {cookie,csrf:me.data.csrf,id:me.data.user.id}};
 try{
 const a=await f.sign('alice'),b=await f.sign('bob'),c=await f.sign('charlie');
 store.set('alice',{session:'SYNTHETIC-ALICE',account:{id:'100',name:'A'}});
 store.set('bob',{session:'SYNTHETIC-BOB',account:{id:'200',name:'B'}});
 store.set('charlie',{session:'SYNTHETIC-CHARLIE',account:{id:'200',name:'C'}});
 const code=(await f.request('/api/access/create',{...a,method:'POST',data:{consent:true}})).data.code;
 const old=await unlock(code);assert.equal(old.id,'alice');assert.equal((await f.request('/api/dialogs',old)).data.items[0].title,'SYNTHETIC-ALICE');
 assert.equal((await f.request('/api/access/invite',{...old,method:'POST',data:{}})).status,403);
 assert.equal((await f.request('/api/access/invite',{...c,method:'POST',data:{}})).status,403);
 const invitation=(await f.request('/api/access/invite',{...a,method:'POST',data:{}})).data.code;
 assert.match(invitation,/^[A-Za-z0-9_-]{24}$/);
 assert.equal((await f.request('/api/access/join',{...b,method:'POST',data:{consent:false,code:invitation}})).status,400);
 assert.equal((await f.request('/api/access/join',{...b,method:'POST',data:{consent:true,code:invitation}})).status,200);
 assert.equal((await f.request('/api/access/join',{...c,method:'POST',data:{consent:true,code:invitation}})).status,400);
 assert.equal((await f.request('/api/access/create',{...b,method:'POST',data:{consent:true}})).status,403);
 assert.equal((await f.request('/api/dialogs',old)).status,401);
 let tablet=await unlock(code);assert.equal(tablet.id,'bob');assert.equal((await f.request('/api/dialogs',tablet)).data.items[0].title,'SYNTHETIC-BOB');
 await f.sign('charlie');tablet=await unlock(code);assert.equal(tablet.id,'bob');
 await f.sign('alice');assert.equal((await f.request('/api/dialogs',tablet)).status,401);tablet=await unlock(code);assert.equal(tablet.id,'alice');
 await f.close();store.close();store=new Store(file,key);f=await fixture(store,adapter);
 tablet=await unlock(code);assert.equal(tablet.id,'alice');
 await f.sign('bob');tablet=await unlock(code);assert.equal(tablet.id,'bob');
 store.delete('bob');assert.equal((await f.request('/api/access/unlock',{method:'POST',data:{code}})).status,401);
 assert.equal((await f.request('/api/dialogs',tablet)).status,401);
 store.promote('bob','mock-flow',{session:'SYNTHETIC-BOB-RECONNECTED',account:{id:'200',name:'B'}});
 tablet=await unlock(code);assert.equal(tablet.id,'bob');assert.equal((await f.request('/api/dialogs',tablet)).data.items[0].title,'SYNTHETIC-BOB-RECONNECTED');
 store.set('bob',{session:'SYNTHETIC-MISMATCH',account:{id:'999',name:'Mismatch'}});await f.sign('bob');assert.equal((await f.request('/api/access/unlock',{method:'POST',data:{code}})).status,401);
 store.set('bob',{session:'SYNTHETIC-BOB-RECONNECTED',account:{id:'200',name:'B'}});await f.sign('bob');tablet=await unlock(code);assert.equal(tablet.id,'bob');
 assert.equal((await f.request('/api/access/revoke',{...a,method:'POST'})).status,200);
 assert.equal((await f.request('/api/access/unlock',{method:'POST',data:{code}})).status,401);
 assert.equal((await f.request('/api/dialogs',tablet)).status,401);
 assert.equal((await f.request('/api/me',b)).data.telegram.connected,true);
 }finally{await f.close();store.close();rmSync(dir,{recursive:true,force:true})}
});

test('approved phone codes bind to fresh verified Telegram accounts without another prompt, and fail closed for unrelated numbers or changed phone',async()=>{
 const key=randomBytes(32),store=new Store(':memory:',key),adapter=mock();
 const phones={'SYNTHETIC-ALICE':{id:'100',phone:'15550100001'},'SYNTHETIC-BOB':{id:'200',phone:'15550100002'},'SYNTHETIC-NEW':{id:'200',phone:'15550100001'},'SYNTHETIC-OTHER':{id:'200',phone:'15550100003'}};
 adapter.verifiedSelf=async c=>phones[c.session];adapter.withClient=async(session,fn)=>fn({session});adapter.dialogs=async c=>({items:[{title:c.session,kind:'private'}],next:null});
 const f=await fixture(store,adapter,{phoneAdminUid:'alice'});
 const unlock=async(code)=>{const r=await f.request('/api/access/unlock',{method:'POST',data:{code}});assert.equal(r.status,200);const cookie=r.h.get('set-cookie').split(';')[0],me=await f.request('/api/me',{cookie});return {cookie,csrf:me.data.csrf,id:me.data.user.id}};
 try{
 const a=await f.sign('alice'),b=await f.sign('bob'),c=await f.sign('charlie'),secret=randomBytes(32);
 const derive=phone=>createHmac('sha256',secret).update('shellagram-phone-v1:'+phone).digest().subarray(0,12).toString('base64url');
 const aCode=derive('15550100001'),bCode=derive('15550100002'),otherCode=derive('15550100003');
 store.set('alice',{session:'SYNTHETIC-ALICE',account:{id:'100',name:'A'}});
 assert.equal((await f.request('/api/access/phone/approve',{...b,method:'POST',data:{consent:true,phone:'15550100002',code:bCode}})).status,403);
 assert.equal((await f.request('/api/access/phone/approve',{...a,method:'POST',data:{consent:false,phone:'15550100001',code:aCode}})).status,400);
 assert.equal((await f.request('/api/access/phone/approve',{...a,method:'POST',data:{consent:true,phone:'+1 (555) 010-0001',code:aCode}})).data.active,true);
 const first=await unlock(aCode);assert.equal(first.id,'alice');
 assert.ok(!JSON.stringify((await f.request('/api/me',first)).data).includes('15550100001'));
 assert.equal((await f.request('/api/access/phone/approve',{...first,method:'POST',data:{consent:true,phone:'15550100003',code:otherCode}})).status,403);
 assert.equal((await f.request('/api/access/phone/approve',{...a,method:'POST',data:{consent:true,phone:'15550100002',code:bCode}})).status,200);
 assert.equal((await f.request('/api/access/unlock',{method:'POST',data:{code:bCode}})).status,401);
 // Simulate the ordinary MTProto QR authorization result on a newly selected device.
 store.promote('bob','fixture',{session:'SYNTHETIC-BOB',verifiedPhone:'15550100002',account:{id:'200',name:'B'}});
 const second=await unlock(bCode);assert.equal(second.id,'bob');assert.equal((await f.request('/api/dialogs',second)).data.items[0].title,'SYNTHETIC-BOB');
 store.promote('charlie','fixture',{session:'SYNTHETIC-OTHER',verifiedPhone:'15550100003',account:{id:'200',name:'C'}});
 assert.equal((await f.request('/api/access/unlock',{method:'POST',data:{code:otherCode}})).status,401);
 // A recreated account with the same approved, verified number receives the same derived code.
 store.promote('charlie','fixture-round2',{session:'SYNTHETIC-NEW',verifiedPhone:'15550100001',account:{id:'200',name:'C'}});
 const replacement=await unlock(aCode);assert.equal(replacement.id,'charlie');assert.equal((await f.request('/api/dialogs',first)).status,401);
 phones['SYNTHETIC-NEW'].phone='15550100003';
 assert.equal((await f.request('/api/access/unlock',{method:'POST',data:{code:aCode}})).status,401);
 assert.equal((await f.request('/api/dialogs',replacement)).status,401);
 assert.equal((await f.request('/api/access/phone/revoke',{...a,method:'POST',data:{phone:'15550100002'}})).status,200);
 assert.equal((await f.request('/api/access/unlock',{method:'POST',data:{code:bCode}})).status,401);
 }finally{await f.close();store.close()}
});

test('one private key derives a code at ordinary explicit Telegram authorization, without phone enrollment; nonconsenting accounts stay private',async()=>{
 const store=new Store(':memory:',randomBytes(32)),adapter=mock(),key=randomBytes(32),phones={
  'SYNTHETIC-ALICE':{id:'100',phone:'15550100001'},'SYNTHETIC-B':{id:'200',phone:'15550100002'},'SYNTHETIC-C':{id:'200',phone:'15550100003'}};
 let fresh='SYNTHETIC-B';
 adapter.withClient=async(session,fn)=>fn({session});adapter.verifiedSelf=async c=>phones[c.session];adapter.dialogs=async c=>({items:[{title:c.session,kind:'private'}],next:null});
 adapter.authorize=async({onQR,onPassword})=>{const selected=fresh;onQR('data:image/png;base64,synthetic',Date.now()+30000);await sleep(10);await onPassword();return {session:selected,verifiedPhone:phones[selected].phone,account:{id:phones[selected].id,name:'Test'}}};
 const f=await fixture(store,adapter,{phoneAdminUid:'alice'});
 const derive=phone=>createHmac('sha256',key).update('shellagram-phone-v1:'+phone).digest().subarray(0,12).toString('base64url');
 async function unlock(code){const r=await f.request('/api/access/unlock',{method:'POST',data:{code}});assert.equal(r.status,200);const cookie=r.h.get('set-cookie').split(';')[0],me=await f.request('/api/me',{cookie});return {cookie,csrf:me.data.csrf,id:me.data.user.id}}
 async function connect(auth,privateConsent){const r=await f.request('/api/telegram/connect',{...auth,method:'POST',data:{consent:true,phoneDerivedConsent:privateConsent}});assert.equal(r.status,202);const path='/api/telegram/connect/'+r.data.flowId;await sleep(25);assert.equal((await f.request(path,auth)).data.state,'password');await f.request(path+'/password',{...auth,method:'POST',data:{password:'synthetic-password'}});await sleep(25);assert.equal((await f.request(path,auth)).data.state,'connected')}
 try{
 const a=await f.sign('alice'),b=await f.sign('bob'),c=await f.sign('charlie');
 store.set('alice',{session:'SYNTHETIC-ALICE',account:{id:'100',name:'A'}});
 assert.equal((await f.request('/api/access/phone/master',{...b,method:'POST',data:{key:key.toString('hex'),consent:true}})).status,403);
 assert.equal((await f.request('/api/access/phone/master',{...a,method:'POST',data:{key:key.toString('hex'),consent:false}})).status,400);
 const configured=await f.request('/api/access/phone/master',{...a,method:'POST',data:{key:key.toString('hex'),consent:true}});assert.equal(configured.status,200);assert.equal(configured.data.configured,true);assert.ok(!JSON.stringify(configured.data).includes(key.toString('hex')));
 const me=await f.request('/api/me',a);assert.ok(me.data.phoneMasterEnabled);assert.ok(!JSON.stringify(me.data).includes(key.toString('hex')));
 const displayedA=await f.request('/api/access/phone/passphrase',a);assert.equal(displayedA.data.passphrase,derive('15550100001'));assert.equal(displayedA.data.phone,'15550100001');assert.equal((await f.request('/api/access/phone/master',{...a,method:'POST',data:{key:randomBytes(32).toString('hex'),consent:true}})).status,409);const tabletA=await unlock(derive('15550100001'));assert.equal(tabletA.id,'alice');assert.equal((await f.request('/api/access/phone/passphrase',tabletA)).status,403);
 assert.equal((await f.request('/api/access/phone/master/revoke',{...tabletA,method:'POST'})).status,403);
 await connect(b,true);const displayedB=await f.request('/api/access/phone/passphrase',b);assert.equal(displayedB.data.passphrase,derive('15550100002'));assert.equal(displayedB.data.phone,'15550100002');const tabletB=await unlock(derive('15550100002'));assert.equal(tabletB.id,'bob');assert.equal((await f.request('/api/dialogs',tabletB)).data.items[0].title,'SYNTHETIC-B');
 fresh='SYNTHETIC-C';await connect(c,false);assert.equal((await f.request('/api/access/phone/passphrase',c)).status,403);assert.equal((await f.request('/api/access/unlock',{method:'POST',data:{code:derive('15550100003')}})).status,401);
 assert.equal((await f.request('/api/access/phone/master/revoke',{...a,method:'POST'})).status,200);
 assert.equal((await f.request('/api/dialogs',tabletB)).status,401);assert.equal((await f.request('/api/access/unlock',{method:'POST',data:{code:derive('15550100001')}})).status,401);
 assert.equal((await f.request('/api/me',b)).data.telegram.connected,true);
 }finally{await f.close();store.close()}
});

test('oldest history is paginated within the same authorized chat and direction',async()=>{
 const store=new Store(':memory:',randomBytes(32)),adapter=mock(),calls=[];
 adapter.messages=async(c,d,opts)=>{calls.push(opts);return {items:[{ref:opts.reverse?1:100,text:opts.reverse?'first':'latest'}],next:opts.reverse?1:100}};
 const f=await fixture(store,adapter);try{
 const a=await f.sign('alice'),b=await f.sign('bob');
 store.set('alice',{session:'SYNTHETIC-SECRET-SESSION',account:{id:'100',name:'Alice'}});
 const list=await f.request('/api/dialogs',a),path='/api/dialogs/'+list.data.items[0].id+'/messages';
 assert.equal((await f.request(path+'?direction=oldest',b)).status,404);
 const first=await f.request(path+'?direction=oldest&limit=40',a);assert.equal(first.status,200);assert.equal(first.data.items[0].text,'first');assert.deepEqual(calls.at(-1),{offset:0,limit:40,q:'',reverse:true});
 const encoded=encodeURIComponent(first.data.nextCursor);
 assert.equal((await f.request(path+'?cursor='+encoded,a)).status,404);
 const next=await f.request(path+'?direction=oldest&cursor='+encoded,a);assert.equal(next.status,200);assert.equal(calls.at(-1).offset,1);
 assert.equal((await f.request(path+'?direction=invalid',a)).status,400);
 assert.equal((await f.request(path+'?direction=oldest&q=foo',a)).status,400);
 const latest=await f.request(path,a);assert.equal(latest.data.items[0].text,'latest');assert.equal(calls.at(-1).reverse,false);
 }finally{await f.close();store.close()}
});

test('calendar request is a single bounded day and cursor cannot cross day or account',async()=>{
 const store=new Store(':memory:',randomBytes(32)),adapter=mock(),calls=[];
 adapter.messages=async(c,d,opts)=>{calls.push(opts);return {items:[{ref:10,text:'day fixture'}],next:10}};
 const f=await fixture(store,adapter);try{
 const a=await f.sign('alice'),b=await f.sign('bob');store.set('alice',{session:'SYNTHETIC-SECRET-SESSION',account:{id:'100',name:'Alice'}});
 const ds=await f.request('/api/dialogs',a),path='/api/dialogs/'+ds.data.items[0].id+'/messages',day='?dayStart=1700000000&dayEnd=1700086400';
 assert.equal((await f.request(path+day,b)).status,404);
 assert.equal((await f.request(path+'?dayStart=1700000000&dayEnd=1800000000',a)).status,400);
 const one=await f.request(path+day,a);assert.equal(one.status,200);assert.equal(calls.at(-1).dayStart,1700000000);assert.equal(calls.at(-1).dayEnd,1700086400);
 const cursor=encodeURIComponent(one.data.nextCursor);
 assert.equal((await f.request(path+'?dayStart=1700086400&dayEnd=1700172800&cursor='+cursor,a)).status,404);
 assert.equal((await f.request(path+'?cursor='+cursor,a)).status,404);
 assert.equal((await f.request(path+day+'&cursor='+cursor,a)).status,200);
 }finally{await f.close();store.close()}
});
test('calendar activity metadata is scoped to account, bounded month and month-specific cursor',async()=>{
 const store=new Store(':memory:',randomBytes(32)),adapter=mock(),edges=Array.from({length:32},(_,i)=>1700000000+i*86400);
 adapter.calendarBounds=async()=>({first:edges[0]+1,last:edges.at(-1)-1});
 adapter.calendarMonth=async(c,d,{edges,before})=>({days:[edges.indexOf(before[1])],next:[edges[10],edges[20]]});
 const f=await fixture(store,adapter);try{
 const a=await f.sign('alice'),b=await f.sign('bob');store.set('alice',{session:'SYNTHETIC-SECRET-SESSION',account:{id:'100',name:'Alice'}});
 const ds=await f.request('/api/dialogs',a),base='/api/dialogs/'+ds.data.items[0].id+'/calendar-';
 assert.equal((await f.request(base+'bounds',b)).status,404);const bounds=await f.request(base+'bounds',a);assert.deepEqual(bounds.data,{first:edges[0]+1,last:edges.at(-1)-1});
 const path=base+'month?edges='+encodeURIComponent(edges.join(','));assert.equal((await f.request(path,b)).status,404);assert.equal((await f.request(base+'month?edges=1,2',a)).status,400);
 const one=await f.request(path,a);assert.deepEqual(one.data.days,[31]);assert.ok(one.data.nextCursor);
 const other=base+'month?edges='+encodeURIComponent(edges.map(e=>e+86400).join(','))+'&cursor='+encodeURIComponent(one.data.nextCursor);assert.equal((await f.request(other,a)).status,404);
 assert.deepEqual((await f.request(path+'&cursor='+encodeURIComponent(one.data.nextCursor),a)).data.days,[20]);
 }finally{await f.close();store.close()}
});
