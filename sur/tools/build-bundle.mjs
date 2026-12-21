#!/usr/bin/env node
// Universal bundle builder: ONE schema-2 bundle for ALL containers.
// Usage (CI, clean checkout): node build-bundle.mjs --src . --out dist/sur \
//   --version 1.2.3 --build 42 --created 2026-12-21T00:00:00Z \
//   --blob-base https://marcusdhaynes.github.io/Shellagram/sur/objects/ [--previous dist/sur/stable.json]
// Interface only; backends/APIs are remote, never bundled.
// sw.js excluded (native containers must not let a SW outrank the signed slot).
// Writes objects/<sha256> (raw; gzip is HTTP transport) + stable.json LAST.
// Signing: only if SUR_PRIVATE_KEY_PATH is set (see sign.mjs); else stable.unsigned.json.
import fs from 'node:fs';import path from 'node:path';import zlib from 'node:zlib';
import {buildManifest,validate} from '../shared/sur.mjs';
import {signFromEnv} from './sign.mjs';
const a={};for(let i=2;i<process.argv.length;i+=2)a[process.argv[i].replace(/^--/,'')]=process.argv[i+1];
const EXCLUDE=[/^sw\.js$/,/^service-worker\.js$/,/^server\.cjs$/,/\.map$/,/^\.git\//]; // src is the CLEAN built interface dir only
const INCLUDE=/\.(html|css|js|mjs|json|svg|png|jpg|jpeg|gif|webp|ico|webmanifest|woff2|ttf|otf|txt|wasm|mp3|wav|ogg|mp4|glb)$/i;
function walk(d,base=''){let o=[];for(const e of fs.readdirSync(d,{withFileTypes:true})){const r=base?base+'/'+e.name:e.name;
 if(EXCLUDE.some(x=>x.test(r+'/')||x.test(r)))continue;
 if(e.isDirectory())o.push(...walk(path.join(d,e.name),r));else if(INCLUDE.test(r))o.push(r)}return o}
const files=walk(a.src).map(p=>({path:p,kind:p.startsWith('data/')?'content':'interface',data:fs.readFileSync(path.join(a.src,p))}));
if(!files.some(f=>f.path==='index.html'))throw Error('index.html missing from interface'); if(files.some(f=>/(^|\/)server\.cjs$/.test(f.path)))throw Error('server.cjs must never be bundled');
const {manifest,objects}=buildManifest({appId:'shellagram',files,version:a.version,buildNumber:+a.build,
 createdAt:a.created,blobBaseUrl:a['blob-base'],entrypoint:'index.html',
 health:{timeoutMs:8000,requiredChecks:['booted','first-render']}});
fs.mkdirSync(path.join(a.out,'objects'),{recursive:true});
for(const[s,d]of objects)fs.writeFileSync(path.join(a.out,'objects',s),d);
// Bundled stamp for containers built from this exact tree (prevents first-check redownload)
fs.writeFileSync(path.join(a.out,'bundled-release.json'),JSON.stringify({releaseId:manifest.releaseId,buildNumber:manifest.buildNumber},null,2));
const prev=a.previous&&fs.existsSync(a.previous)?JSON.parse(fs.readFileSync(a.previous,'utf8')):null;
const signed=signFromEnv(manifest,prev);
if(signed){const v=validate(signed);if(!v.ok)throw Error(v.errors.join(';'));
 fs.writeFileSync(path.join(a.out,'stable.json'),JSON.stringify(signed));console.log('signed',manifest.releaseId)}
else{fs.writeFileSync(path.join(a.out,'stable.unsigned.json'),JSON.stringify(manifest,null,2));
 console.log('UNSIGNED (no SUR_PRIVATE_KEY_PATH)',manifest.releaseId)}
console.log(JSON.stringify({files:files.length,raw:manifest.totalSizeBytes,
 gzipSum:files.reduce((s,f)=>s+zlib.gzipSync(f.data).length,0),releaseId:manifest.releaseId}));
