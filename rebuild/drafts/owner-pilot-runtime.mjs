/** Draft isolated owner-consent pilot launcher. No production config defaults.
 * Requires independently reviewed owner identity/liveness authority and mTLS.
 * Never mounts existing Shellagram, legacy grant, or message routes.
 */
import {createServer} from 'node:https';
import {readFileSync} from 'node:fs';
import {importJWK} from 'jose';
import {TelegramAdapter} from '../telegram.mjs';
import {openPrivateOwnerConsentHttp} from './owner-only-consent-http.mjs';
import {createPrivateOwnerLiveClient} from './private-owner-live-client.mjs';
if(process.env.OWNER_PILOT_MODE!=='isolated-owner-consent')throw Error('Explicit isolated pilot mode required');
const read=name=>readFileSync('/run/secrets/'+name,'utf8').trim();
const config=JSON.parse(read('owner-pilot.json'));
if(!/^https:\/\/[a-z0-9.-]+\/$/.test(config.issuer||'')||!config.keyId||!/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(config.centralClientFingerprint||''))throw Error('Invalid scoped pilot config');
if(config.issuer!=='https://login-sso-test.somniel.com/'||config.authorityOrigin!=='https://somniel-identity-authority.internal:3444')throw Error('Exact isolated test issuer and authority required');
const verifyLiveOwner=createPrivateOwnerLiveClient({authorityOrigin:config.authorityOrigin,ca:read('private-pilot-ca.pem'),cert:read('owner-tls-cert.pem'),key:read('owner-tls-key.pem'),serverFingerprint:config.centralServerFingerprint});
const verificationKey=await importJWK(JSON.parse(read('central-consent-public.jwk')),'ES256');
const storageKey=Buffer.from(read('owner-db-key'),'base64');if(storageKey.length!==32)throw Error('Independent 32-byte owner storage key required');
const telegram=new TelegramAdapter({apiId:Number(read('telegram-api-id')),apiHash:read('telegram-api-hash')});
if(!telegram.configured)throw Error('Approved isolated Telegram developer configuration required');
const consent=openPrivateOwnerConsentHttp({filename:'/data/consumed-assertions.sqlite',ownerStoreFilename:'/data/owner-connections.sqlite',key:storageKey,telegram,issuer:config.issuer,verificationKey,keyId:config.keyId,
 authenticateService:async req=>req.socket.authorized===true&&req.socket.getPeerCertificate()?.fingerprint256===config.centralClientFingerprint,
 verifyLiveOwner});
const server=createServer({key:read('owner-tls-key.pem'),cert:read('owner-tls-cert.pem'),ca:read('private-pilot-ca.pem'),requestCert:true,rejectUnauthorized:true,minVersion:'TLSv1.3'},consent.handler);
server.requestTimeout=15000;server.headersTimeout=10000;server.maxHeadersCount=30;
const timer=setInterval(()=>void consent.cleanupExpired().catch(()=>{}),30000);timer.unref();
server.listen(3443,'0.0.0.0',()=>console.log('Isolated private owner-consent pilot ready; no public app routes mounted.'));
async function stop(){clearInterval(timer);await new Promise(r=>server.close(r));await consent.close();}
process.once('SIGTERM',()=>void stop());process.once('SIGINT',()=>void stop());
