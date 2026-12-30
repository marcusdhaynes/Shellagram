// App-local runtime. Own direct sign-in + browser-scoped owner viewer. The only
// cross-app endpoint accepts scoped signed assertions; never Supabase tokens.
import {createServer} from 'node:http';
import {createHmac} from 'node:crypto';
import {openDeviceAccess} from '../../owner/device-access.mjs';
import {resolve} from 'node:path';
import {openOwnerIntentAuthority} from './authority.mjs';
import {createOwnerIntentHttp} from './http.mjs';
import {openOwnerIdentity} from '../../owner/owner-identity.mjs';
import {openOwnerEntry} from '../../owner/entry-http.mjs';
import {openOwnerOnlyTelegram} from '../../owner/owner-only-telegram.mjs';
import {TelegramAdapter} from '../../telegram.mjs';
import {openQrIdentitySigner} from '../../owner/qr-identity-assertion.mjs';
import {openQrLogin} from '../../owner/qr-login.mjs';
const required=name=>{const v=process.env[name];if(!v)throw Error('Missing required app-local configuration: '+name);return v};
const key=name=>{const k=Buffer.from(required(name),'base64');if(k.length!==32)throw Error('Invalid scoped key: '+name);return k};
const origin=required('PUBLIC_ORIGIN'),project=required('SOMNIEL_PROJECT_URL'),publishableKey=required('SOMNIEL_PUBLISHABLE_KEY');
const issuer=project+'/auth/v1',data=required('OWNER_DATA_DIR'),clients=JSON.parse(required('OWNER_INTENT_CLIENTS_JSON')),privateContext=Symbol('owner private service');
if(!Object.keys(clients).length)throw Error('No registered originating app callbacks');
const identity=openOwnerIdentity({filename:resolve(data,'owner-identity.sqlite'),key:key('OWNER_IDENTITY_KEY'),issuer,publishableKey,maxAgeMs:43200000,cacheMs:2000});
const telegram=new TelegramAdapter({apiId:Number(required('TELEGRAM_API_ID')),apiHash:required('TELEGRAM_API_HASH')});
let authority,service;
const deviceAccess=openDeviceAccess({filename:resolve(data,'owner-device-access.sqlite'),key:createHmac('sha256',key('OWNER_BROWSER_KEY')).update('shellagram-device-access-v1').digest(),grantTag:owner=>service.privateGrantTag({owner,serviceContext:privateContext}),grantProfile:owner=>service.privatePassphraseProfile({owner,serviceContext:privateContext})});
service=openOwnerOnlyTelegram({filename:resolve(data,'owner-connections.sqlite'),key:key('OWNER_CONNECTION_KEY'),telegram,stageOnly:true,allowDirectOwnerStart:true,allowOfficialTwoStep:true,
 verifyPrivateService:v=>v===privateContext,verifyOwner:async v=>authority.verifyPendingOwner(v)||await deviceAccess.verifyOwner(v)||identity.verifyOwner(v)});
authority=openOwnerIntentAuthority({filename:resolve(data,'owner-intents.sqlite'),publicJwk:JSON.parse(required('OWNER_INTENT_EDGE_PUBLIC_JWK')),issuer:project,clients,privateContext,
 checkExisting:owner=>service.checkExistingForIntent({owner,serviceContext:privateContext}),
 activateStaged:v=>service.finalizeStaged({...v,serviceContext:privateContext}),activateBrowser:v=>deviceAccess.activate(v.owner,v.flow),revokeStaged:v=>service.revokeStaged({...v,serviceContext:privateContext})});
const intent=createOwnerIntentHttp({origin,authority,ownerService:service,privateContext,deviceAccess});
// One-QR Somniel login is opt-in: without a signing key routes are absent
// and the existing Somniel-first flow is the only path.
const qrLogin=process.env.SOMNIEL_QR_IDENTITY_PRIVATE_JWK?openQrLogin({origin,filename:resolve(data,'qr-login.sqlite'),key:key('OWNER_CONNECTION_KEY'),telegram,
 signer:openQrIdentitySigner({issuer:origin,privateJwk:JSON.parse(process.env.SOMNIEL_QR_IDENTITY_PRIVATE_JWK),kid:process.env.SOMNIEL_QR_IDENTITY_KID||undefined}),
 claimSecret:process.env.SOMNIEL_ONE_QR_CLAIM_SECRET||null,adoptConnection:v=>service.adoptQrConnection(v)}):null;
const entry=openOwnerEntry({origin,filename:resolve(data,'owner-browser.sqlite'),key:key('OWNER_BROWSER_KEY'),identity,ownerService:service,privateServiceContext:privateContext,deviceAccess,sessionTtlMs:43200000,
 viewer:{publicDir:process.env.PUBLIC_DIR||resolve('public'),telegram,allowDirectOwnerStart:true}});
const server=createServer(async(req,res)=>{
 try{const parsed=new URL(req.url,origin);if(parsed.origin!==origin)throw Error('Bad request');
 if(parsed.pathname==='/health'&&req.method==='GET'){res.writeHead(200,{'Content-Type':'application/json','Cache-Control':'no-store'});return res.end('{"ok":true}');}
 if(qrLogin?.matches(parsed.pathname))return await qrLogin.handle(req,res);
 if(intent.matches(parsed.pathname))return await intent.handle(req,res);
 return await entry.handler(req,res);
 }catch{if(!res.headersSent)res.writeHead(403,{'Content-Type':'application/json','Cache-Control':'no-store'});res.end('{"error":"Request unavailable"}');}
});
let cleaning=false;const timer=setInterval(async()=>{if(cleaning)return;cleaning=true;try{await intent.cleanup();await service.cleanupExpired();await qrLogin?.cleanupExpired();}catch{/* no sensitive logging */}finally{cleaning=false;}},1000);timer.unref();
server.listen(Number(process.env.PORT||3000),'0.0.0.0');
process.on('SIGTERM',()=>{clearInterval(timer);server.close(async()=>{entry.close();deviceAccess.close();await service.close();await qrLogin?.close();authority.close();identity.close();process.exit(0);});});
