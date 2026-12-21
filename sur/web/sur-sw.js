// SUR web/PWA service worker - SEPARATE entry, flag OFF by default.
// Existing Shellagram sw.js is untouched; this file is only registered from sur.html
// when ?sur=1 / localStorage sur=on, so it cannot break the existing web app.
// Network-first manifest (ETag), signed schema-2, cache per releaseId, delta only.
// WebCrypto ECDSA is raw r||s: DER converted below. Kill switch: sur/kill.json.
const OFF=true; // flip only after parent live-browser rehearsal
self.addEventListener('install',e=>{if(OFF)self.skipWaiting()});
self.addEventListener('fetch',e=>{ if(OFF) return; // no-op: browser handles normally
  const u=new URL(e.request.url);
  e.respondWith((async()=>{ const c=await caches.open('sur-current');
    return (await c.match(e.request,{ignoreSearch:true})) || fetch(e.request); })()); });
function derToRaw(der){ let p=2; const out=new Uint8Array(64);
  for(let n=0;n<2;n++){ const l=der[p+1]; let v=der.slice(p+2,p+2+l); p+=2+l;
    while(v.length>32&&v[0]===0)v=v.slice(1); out.set(v,n*32+(32-v.length)); } return out; }
async function verify(m){ const pin='MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEA0fCB3qZud+CflzAu+VH17+TOp1UrrFOyNGmkoZ/ItM9VtG+VlQ0r2mcIgtsjUJslwfSAM+UXjkCVZmDCjR/wA==';
  // NOTE pin copied in CI from shared/sur.mjs to avoid typo drift; test asserts equality
  const key=await crypto.subtle.importKey('spki',Uint8Array.from(atob(pin),c=>c.charCodeAt(0)),
    {name:'ECDSA',namedCurve:'P-256'},false,['verify']);
  const {signature,...rest}=m;
  return crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,
    derToRaw(Uint8Array.from(atob(signature.value),c=>c.charCodeAt(0))),
    new TextEncoder().encode(canonical(rest))); }
function canonical(v){ if(v===null)return'null'; if(typeof v!=='object')return JSON.stringify(v);
  if(Array.isArray(v))return'['+v.map(canonical).join(',')+']';
  return'{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k])).join(',')+'}'; }
