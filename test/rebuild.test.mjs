import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const html=fs.readFileSync(new URL('../public/index.html',import.meta.url),'utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1];
const pure=script.slice(0,script.indexOf("$('open').onclick"));
const ctx=vm.createContext({Blob,TextEncoder,Uint8Array,Uint32Array,DataView,Map,Set});
vm.runInContext(pure+'\n globalThis.api={pathOf,textOf,getMedia,zipSelected,mediaKind,messageMatches,state};',ctx);
const api=ctx.api;
test('reader script parses and network access is disabled',()=>{assert.doesNotThrow(()=>new vm.Script(script));assert.ok(html.includes("connect-src 'none'"));assert.ok(!html.includes('oauth.telegram.org'));});
test('archive paths reject traversal and remote media',()=>{for(const p of ['../secret','https://example.org/file','/etc/passwd','a/../b','a\\b'])assert.equal(api.pathOf(p),null);assert.equal(api.pathOf('photos/a.jpg'),'photos/a.jpg');});
test('Telegram rich text flattens safely',()=>{assert.equal(api.textOf(['hello ',{text:'world'},{type:'link',text:'!'}]),'hello world!');});
test('media resolves within selected archive',()=>{const f=new Blob(['photo']);api.state.files.set('chat/photos/p.jpg',f);assert.equal(api.getMedia('photos/p.jpg','chat/result.json'),f);assert.equal(api.getMedia('https://example.org/p.jpg','chat/result.json'),null);});
test('ZIP preserves path and contents with correct CRC',async()=>{const zip=await api.zipSelected([['photos/a.txt',new Blob(['123456789'])],['chats/b.json',new Blob(['{}'])]]);const bytes=new Uint8Array(await zip.arrayBuffer()),view=new DataView(bytes.buffer);assert.equal(view.getUint32(0,true),0x04034b50);assert.equal(view.getUint32(14,true),0xcbf43926);assert.equal(view.getUint32(bytes.length-22,true),0x06054b50);assert.equal(view.getUint16(bytes.length-12,true),2);assert.equal(new TextDecoder().decode(bytes.slice(30,42)),'photos/a.txt');});

test('consent is optional, unchecked, and explicitly revocable',()=>{assert.match(html,/<input id="backup-consent" type="checkbox">/);assert.match(html,/<button id="consent-enter" class="primary" disabled>/);assert.match(html,/Continue without backups/);assert.match(html,/Revoke backup authorization/);assert.match(script,/consent-skip'\)\.onclick=\(\)=>acceptConsent\(false\)/);assert.match(script,/saveConsent\(false\)/);assert.match(html,/Live Telegram login and automatic synchronization are not available in this preview/);assert.match(script,/remoteAccess:false/);});

test('message search handles rich text and sender case insensitively',()=>{assert.equal(api.messageMatches({text:[{text:'Hello World'}]},'world'),true);assert.equal(api.messageMatches({from:'Alice'},'alice'),true);assert.equal(api.messageMatches({text:'hello'},'missing'),false);});
test('media with absent MIME uses conservative extension fallback',()=>{assert.equal(api.mediaKind({name:'voice.ogg',type:''}),'audio');assert.equal(api.mediaKind({name:'PHOTO.JPG',type:''}),'img');assert.equal(api.mediaKind({name:'file.svg',type:''}),null);assert.equal(api.mediaKind({name:'image.jpg',type:'text/html'}),null);});
test('archive imports and downloads are bound to explicit local authorization',()=>{assert.match(script,/async function load\(files\)\{if\(consentRecord\?\.authorized!==true\)/);assert.match(script,/generation===state\.generation&&consentRecord\?\.authorized===true\)save\(zip/);assert.match(script,/saveConsent\(false\);clearBackup\(\)/);assert.match(script,/Math\.min\(4,jsons\.length\)/);});
