import {openOwnerOnlyTelegram} from '../drafts/owner-only-telegram.mjs';
import test from 'node:test';import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';import {mkdtemp,rm,readFile} from 'node:fs/promises';import {join} from 'node:path';import {tmpdir} from 'node:os';
const uid='94b09f74-0e3c-4a20-876a-633165fed987',other='ae22c399-ec4d-45cd-8ad8-99497507d6c1',binding=randomBytes(32).toString('base64url'),sleep=ms=>new Promise(r=>setTimeout(r,ms));
async function fixture(t,{wrong=false,password=false}={}){
 const dir=await mkdtemp(join(tmpdir(),'owner-only-')),filename=join(dir,'private.sqlite'),key=randomBytes(32),owner=Symbol(),different=Symbol(),service=Symbol(),revoked=[];let calls=0,finish;
 const adapter={configured:true,authorize:async({onQR,onPassword,onPendingSession})=>{calls++;onPendingSession('PENDING-SYNTHETIC',Date.now()+1000);onQR('data:image/png;base64,c3ludGhldGlj',Date.now()+1000);if(password)await onPassword();return new Promise(r=>finish=r);},
  withClient:async(s,fn)=>fn({id:wrong?'222':'111'}),verifiedSelf:async c=>({id:c.id,phone:'discarded'}),disconnect:async s=>revoked.push(s),cleanupPending:async s=>revoked.push(s)};
 const opts={filename,key,telegram:adapter,verifyPrivateService:async x=>x===service,verifyOwner:async x=>x===owner?{uid,telegramId:'111',binding,ownerOnly:true}:x===different?{uid:other,telegramId:'222',binding,ownerOnly:true}:null};
 let access=openOwnerOnlyTelegram(opts);t.after(async()=>{await access.close();await rm(dir,{recursive:true,force:true});});
 return {start:extra=>access.start({context:owner,serviceContext:service,consent:true,...extra}),status:(flowId,extra)=>access.status({flowId,context:owner,serviceContext:service,...extra}),cancel:flowId=>access.cancel({flowId,context:owner,serviceContext:service}),ownerStatus:extra=>access.ownerStatus({context:owner,serviceContext:service,...extra}),approve:()=>finish({session:'SYNTHETIC-AUTHORIZED-SESSION',account:{id:wrong?'222':'111'},verifiedPhone:'do-not-persist'}),restart:async()=>{await access.close();access=openOwnerOnlyTelegram(opts);},calls:()=>calls,revoked,filename};
}
test('official owner authorization starts only after explicit same-owner consent; no legacy grant or raw data',async t=>{
 const f=await fixture(t);await assert.rejects(f.start({consent:false}));await assert.rejects(f.start({phoneDerivedConsent:true}));await assert.rejects(f.start({serviceContext:null}));assert.equal(f.calls(),0);
 const r=await f.start();await sleep(10);assert.equal((await f.status(r.flowId)).state,'qr');await assert.rejects(f.status(r.flowId,{context:Symbol()}));assert.equal((await f.ownerStatus()).connected,false);
 f.approve();await sleep(15);const result=await f.status(r.flowId);assert.deepEqual(Object.keys(result).sort(),['expiresAt','flowId','state']);assert.equal(result.state,'connected');
 assert.equal((await f.ownerStatus()).connected,true);await assert.rejects(f.ownerStatus({context:Symbol()}));await f.restart();assert.equal((await f.ownerStatus()).connected,true);assert.equal((await readFile(f.filename)).includes(Buffer.from('SYNTHETIC-AUTHORIZED-SESSION')),false);
});
test('owner-only encrypted fixture persists through restart and rejects mismatched account',async t=>{
 const f=await fixture(t,{wrong:true});const r=await f.start();await sleep(10);f.approve();await sleep(15);assert.equal((await f.status(r.flowId)).state,'failed');assert.equal((await f.ownerStatus()).connected,false);assert.ok(f.revoked.includes('SYNTHETIC-AUTHORIZED-SESSION'));await f.restart();assert.equal((await f.ownerStatus()).connected,false);assert.equal((await readFile(f.filename)).includes(Buffer.from('SYNTHETIC-AUTHORIZED-SESSION')),false);
});
test('additional official password requirement fails closed; no password collection',async t=>{
 const f=await fixture(t,{password:true});const r=await f.start();await sleep(15);assert.equal((await f.status(r.flowId)).state,'password-required');assert.equal((await f.ownerStatus()).connected,false);
});
test('cancelled owner flow revokes late official result instead of linking',async t=>{
 const f=await fixture(t);const r=await f.start();await sleep(10);assert.deepEqual(await f.cancel(r.flowId),{state:'cancelled'});f.approve();await sleep(15);assert.equal((await f.ownerStatus()).connected,false);assert.ok(f.revoked.includes('SYNTHETIC-AUTHORIZED-SESSION'));
});
