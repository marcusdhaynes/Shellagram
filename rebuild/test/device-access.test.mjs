import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {openDeviceAccess,phonePassphrase} from '../owner/device-access.mjs';
const rnd=()=>randomBytes(32).toString('base64url');
const owner=(uid,telegramId)=>({uid,telegramId,binding:rnd(),ownerOnly:true});
test('passphrases are unique, stable only for one approved grant, and invalidated on grant rotation',async t=>{
 const one=owner('94b09f74-0e3c-4a20-876a-633165fed987','111'),two=owner('ae22c399-ec4d-45cd-8ad8-99497507d6c1','222');
 let clock=Date.now();const tags=new Map([[one.uid,rnd()],[two.uid,rnd()]]);
 const a=openDeviceAccess({filename:':memory:',key:randomBytes(32),now:()=>clock,grantTag:async o=>tags.get(o.uid),grantProfile:async o=>({tag:tags.get(o.uid),digits:o.uid===one.uid?'15551230001':'15551230002'})});t.after(()=>a.close());
 const f1=rnd(),f2=rnd(),l1=a.stage(one,f1),l2=a.stage(two,f2);
 assert.equal(await a.verifyOwner(l1),null);await assert.rejects(()=>a.passphrase(l1));await assert.rejects(()=>a.activate(two,f1));
 await a.activate(one,f1);await a.activate(two,f2);
 const c1=await a.passphrase(l1),c2=await a.passphrase(l2);assert.equal(c1,'15551230001');assert.equal(c2,'15551230002');
 const t1=await a.unlock(c1),t2=await a.unlock(c2);
 assert.equal((await a.verifyOwner(t1)).uid,one.uid);assert.equal((await a.verifyOwner(t2)).uid,two.uid);await assert.rejects(()=>a.passphrase(t1));
 const repeated=rnd(),same=a.stage({...one,binding:rnd()},repeated);const pending=a.session(same);assert.equal(pending,null);
 // Direct repeat needs exact source session binding.
 const f3=rnd(),l3=a.stage(one,f3);await a.activate(one,f3);assert.equal(await a.passphrase(l3),c1);
 tags.set(one.uid,rnd());assert.equal(await a.verifyOwner(t1),null);await assert.rejects(()=>a.unlock(c1));assert.equal((await a.verifyOwner(t2)).uid,two.uid);
 const f4=rnd(),l4=a.stage(one,f4);await a.activate(one,f4);assert.equal(await a.passphrase(l4),c1);assert.ok(await a.unlock(c1));
 clock+=43200001;assert.equal(await a.verifyOwner(t2),null);
});

test('passphrase is the logged-in device phone number, digits only',()=>{assert.equal(phonePassphrase('15551230001'),'15551230001');assert.throws(()=>phonePassphrase('+15551230001'));assert.throws(()=>phonePassphrase('555123'));assert.throws(()=>phonePassphrase('0123456789'));});

test('passphrase refreshes from linked Telegram account when stored grant is stale',async t=>{
 const one=owner('94b09f74-0e3c-4a20-876a-633165fed987','111');const tag=rnd();let digits='15551230001';
 const a=openDeviceAccess({filename:':memory:',key:randomBytes(32),grantTag:async()=>tag,grantProfile:async()=>({tag,digits})});t.after(()=>a.close());
 const f=rnd(),l=a.stage(one,f);await a.activate(one,f);assert.equal(await a.passphrase(l),'15551230001');
 digits='15551230009';assert.equal(await a.passphrase(l),'15551230009');
 assert.ok(await a.unlock('15551230009'));await assert.rejects(()=>a.unlock('15551230001'));
});

test('unlock accepts typed phone formats: +country, separators, national form',async t=>{
 const one=owner('94b09f74-0e3c-4a20-876a-633165fed987','111');const tag=rnd();
 const a=openDeviceAccess({filename:':memory:',key:randomBytes(32),grantTag:async()=>tag,grantProfile:async()=>({tag,digits:'15551230001'})});t.after(()=>a.close());
 const f=rnd(),l=a.stage(one,f);await a.activate(one,f);
 for(const typed of ['15551230001','+15551230001','+1 555-123-0001','(555) 123-0001','5551230001','555.123.0001'])assert.ok(await a.unlock(typed),typed);
 await assert.rejects(()=>a.unlock('5551230002'));await assert.rejects(()=>a.unlock('+15551230002'));await assert.rejects(()=>a.unlock('1230001'));
});
