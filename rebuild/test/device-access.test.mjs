import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,createHmac} from 'node:crypto';
import {openDeviceAccess,derivePhonePassphrase} from '../owner/device-access.mjs';
const rnd=()=>randomBytes(32).toString('base64url');
const owner=(uid,telegramId)=>({uid,telegramId,binding:rnd(),ownerOnly:true});
test('passphrases are unique, stable only for one approved grant, and invalidated on grant rotation',async t=>{
 const one=owner('94b09f74-0e3c-4a20-876a-633165fed987','111'),two=owner('ae22c399-ec4d-45cd-8ad8-99497507d6c1','222');
 let clock=Date.now();const tags=new Map([[one.uid,rnd()],[two.uid,rnd()]]);
 const a=openDeviceAccess({filename:':memory:',key:randomBytes(32),now:()=>clock,grantTag:async o=>tags.get(o.uid),grantProfile:async o=>({tag:tags.get(o.uid),digits:o.uid===one.uid?'15551230001':'15551230002'})});t.after(()=>a.close());
 const f1=rnd(),f2=rnd(),l1=a.stage(one,f1),l2=a.stage(two,f2);
 assert.equal(await a.verifyOwner(l1),null);await assert.rejects(()=>a.passphrase(l1));await assert.rejects(()=>a.activate(two,f1));
 await a.activate(one,f1);await a.activate(two,f2);
 const c1=await a.passphrase(l1),c2=await a.passphrase(l2);assert.notEqual(c1,c2);
 const t1=await a.unlock(c1),t2=await a.unlock(c2);
 assert.equal((await a.verifyOwner(t1)).uid,one.uid);assert.equal((await a.verifyOwner(t2)).uid,two.uid);await assert.rejects(()=>a.passphrase(t1));
 const repeated=rnd(),same=a.stage({...one,binding:rnd()},repeated);const pending=a.session(same);assert.equal(pending,null);
 // Direct repeat needs exact source session binding.
 const f3=rnd(),l3=a.stage(one,f3);await a.activate(one,f3);assert.equal(await a.passphrase(l3),c1);
 tags.set(one.uid,rnd());assert.equal(await a.verifyOwner(t1),null);await assert.rejects(()=>a.unlock(c1));assert.equal((await a.verifyOwner(t2)).uid,two.uid);
 const f4=rnd(),l4=a.stage(one,f4);await a.activate(one,f4);assert.notEqual(await a.passphrase(l4),c1);
 clock+=43200001;assert.equal(await a.verifyOwner(t2),null);
});

test('exact requested HMAC-SHA-256, digits only and first twelve bytes base64url',()=>{const key=Buffer.alloc(32,0x37),digits='15551230001';const expected=createHmac('sha256',key).update('shellagram-phone-v1:'+digits,'utf8').digest().subarray(0,12).toString('base64url');assert.equal(derivePhonePassphrase(key,digits),expected);assert.equal(expected.length,16);assert.throws(()=>derivePhonePassphrase(key,'+'+digits));assert.throws(()=>derivePhonePassphrase(Buffer.alloc(31),digits));});
