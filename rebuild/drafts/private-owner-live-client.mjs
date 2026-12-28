/** Private mTLS call to the central boolean-only same-account authority. */
import {request} from 'node:https';
import {checkServerIdentity} from 'node:tls';
export function createPrivateOwnerLiveClient({authorityOrigin,ca,cert,key,serverFingerprint}){
 if(authorityOrigin!=='https://somniel-identity-authority.internal:3444'||!ca||!cert||!key||!/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(serverFingerprint||''))throw Error('Exact isolated authority required');
 return async identity=>new Promise(resolve=>{
  const body=JSON.stringify({uid:identity.uid,telegramId:identity.telegramId,binding:identity.binding});
  if(body.length>2048)return resolve(false);
  const q=request(authorityOrigin+'/private/session-owner/check',{method:'POST',headers:{'Content-Type':'application/json','Content-Length':Buffer.byteLength(body)},ca,cert,key,rejectUnauthorized:true,minVersion:'TLSv1.3',
   checkServerIdentity:(host,peer)=>checkServerIdentity(host,peer)||(peer.fingerprint256===serverFingerprint?undefined:Error('Private peer mismatch'))},r=>{
    if(r.statusCode!==200){r.destroy();return resolve(false);}
    let n=0;const chunks=[];r.on('data',c=>{n+=c.length;if(n>2048){r.destroy();resolve(false);}else chunks.push(c);});r.on('error',()=>resolve(false));
    r.on('end',()=>{try{const v=JSON.parse(Buffer.concat(chunks));resolve(Object.keys(v).length===1&&v.live===true);}catch{resolve(false);}});
  });
  q.setTimeout(5000,()=>q.destroy());q.on('error',()=>resolve(false));q.end(body);
 });
}
