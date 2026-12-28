import {openPrivateOwnerConsentHttp} from '../drafts/owner-only-consent-http.mjs';
import {generateKeyPair,SignJWT} from 'jose';import {createServer} from 'node:http';import {randomBytes} from 'node:crypto';import {mkdtemp,rm} from 'node:fs/promises';import {tmpdir} from 'node:os';import {join} from 'node:path';import test from 'node:test';import assert from 'node:assert/strict';
const rand=()=>randomBytes(32).toString('base64url'),uid='94b09f74-0e3c-4a20-876a-633165fed987',other='ae22c399-ec4d-45cd-8ad8-99497507d6c1',issuer='https://identity.invalid/',audience='shellagram-owner-consent',binding=rand(),tablet=rand(),secret=rand(),sleep=ms=>new Promise(r=>setTimeout(r,ms));
test('private signed owner consent HTTP, explicit approval, replay denial, restart and separate same-account tablet',async t=>{
 const dir=await mkdtemp(join(tmpdir(),'owner-http-'));const {privateKey,publicKey}=await generateKeyPair('ES256');let service,finish,approved=0;
 const server=createServer((q,r)=>service.handler(q,r));await new Promise(r=>server.listen(0,'127.0.0.1',r));const origin='http://127.0.0.1:'+server.address().port;
 const telegram={configured:true,authorize:async({onQR})=>{approved++;onQR('data:image/png;base64,c3ludGhldGlj',Date.now()+10000);return new Promise(r=>finish=r);},withClient:async(s,fn)=>fn({}),verifiedSelf:async()=>({id:'111'}),disconnect:async()=>{},cleanupPending:async()=>{}};
 const opts={filename:join(dir,'assertions.sqlite'),ownerStoreFilename:join(dir,'owner.sqlite'),key:randomBytes(32),telegram,issuer,verificationKey:publicKey,keyId:'fixture',authenticateService:async req=>req.headers.authorization==='Bearer '+secret,verifyLiveOwner:async x=>x.uid===uid&&x.telegramId==='111'&&[binding,tablet].includes(x.binding)};
 service=openPrivateOwnerConsentHttp(opts);t.after(async()=>{await new Promise(r=>server.close(r));await service.close();await rm(dir,{recursive:true,force:true});});
 async function sign(op,extra={}){const at=Math.floor(Date.now()/1000);return new SignJWT({sid:binding,telegram_id:'111',op,...(['start','ownerRevoke'].includes(op)?{approved:true}:{}),...extra}).setProtectedHeader({alg:'ES256',kid:'fixture',typ:'somniel-owner-consent+jwt'}).setIssuer(issuer).setAudience(audience).setSubject(uid).setIssuedAt(at).setExpirationTime(at+60).setJti(rand()).sign(privateKey);}
 async function call(path,assertion,flowId,authenticated=true){return fetch(origin+'/private/owner-consent/'+path,{method:'POST',headers:{'Content-Type':'application/json',...(authenticated?{Authorization:'Bearer '+secret}:{})},body:JSON.stringify({assertion,...(flowId?{flowId}:{})})});}
 assert.equal((await call('start',await sign('start'),undefined,false)).status,403);
 assert.equal((await call('start',await sign('start',{approved:false}))).status,403);assert.equal((await call('start',await sign('start',{telegram_id:'222'}))).status,403);assert.equal(approved,0);
 const signed=await sign('start'),res=await call('start',signed);assert.equal(res.status,200);const first=await res.json();await sleep(10);assert.equal(approved,1);assert.equal((await call('start',signed)).status,403);
 const view=await call('status',await sign('status',{flow_id:first.flowId}),first.flowId);assert.equal((await view.json()).state,'qr');assert.equal((await call('status',await sign('status',{flow_id:first.flowId,sid:tablet}),first.flowId)).status,403);
 finish({session:'synthetic-owner-session',account:{id:'111'}});await sleep(20);const complete=await call('status',await sign('status',{flow_id:first.flowId}),first.flowId);assert.deepEqual(Object.keys(await complete.json()).sort(),['expiresAt','flowId','state']);
 await service.close();service=openPrivateOwnerConsentHttp(opts);
 const tabletStatus=await call('owner-status',await sign('ownerStatus',{sid:tablet}));assert.deepEqual(await tabletStatus.json(),{connected:true});assert.equal(approved,1);
 assert.equal((await call('owner-status',await sign('ownerStatus',{telegram_id:'222'}))).status,403);
 assert.equal((await call('owner-status',await sign('ownerStatus',{phoneDerivedConsent:true}))).status,403);
 assert.equal((await call('owner-revoke',await sign('ownerRevoke',{approved:false}))).status,403);
 assert.equal((await call('owner-revoke',await sign('ownerRevoke',{telegram_id:'222'}))).status,403);
 const revoke=await sign('ownerRevoke',{sid:tablet});
 const revokeResult=await call('owner-revoke',revoke);assert.deepEqual(await revokeResult.json(),{revoked:true});
 assert.equal((await call('owner-revoke',revoke)).status,403);
 assert.deepEqual(await (await call('owner-status',await sign('ownerStatus'))).json(),{connected:false});
});
