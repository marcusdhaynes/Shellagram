import test from 'node:test';
import assert from 'node:assert/strict';
import {TelegramAdapter} from '../telegram.mjs';
test('photo-aware bounded preview chooses appropriate size and retains full-photo download',async()=>{
 const adapter=new TelegramAdapter({apiId:1,apiHash:'a'.repeat(32)});
 const sizes=[{type:'s',w:100,h:100,size:4000},{type:'m',w:800,h:800,size:400000},{type:'x',w:1600,h:1600,size:1000000}];
 const photo={sizes};let chosen;let protectedPhoto=false;
 const client={getEntity:async()=>({noforwards:protectedPhoto}),getMessages:async()=>[{id:1,photo}],downloadMedia:async(m,opts)=>{chosen=opts.thumb;return Buffer.from([255,216,255,217])}};
 const preview=await adapter.media(client,{ref:'fixture'},1,{inline:true});assert.equal(chosen.type,'m');assert.equal(preview.mime,'image/jpeg');assert.deepEqual(preview.bytes,Buffer.from([255,216,255,217]));
 const full=await adapter.media(client,{ref:'fixture'},1);assert.equal(chosen.type,'x');assert.equal(full.size,4);
 protectedPhoto=true;chosen=null;assert.equal(await adapter.media(client,{ref:'fixture'},1,{inline:true}),null);assert.equal(chosen,null);
});
test('safe image documents render as photo media, unsupported vector remains document',()=>{
 const adapter=new TelegramAdapter({apiId:1,apiHash:'a'.repeat(32)});
 assert.equal(adapter.message({id:1,document:{mimeType:'image/webp',size:30}},{ref:'x'}).media.kind,'photo');
 assert.equal(adapter.message({id:2,document:{mimeType:'image/svg+xml',size:30}},{ref:'x'}).media.kind,'document');
});
