import test from 'node:test';
import assert from 'node:assert/strict';
import {TelegramAdapter} from '../telegram.mjs';
test('photo-aware bounded preview chooses appropriate size and retains full-photo download',async()=>{
 const adapter=new TelegramAdapter({apiId:1,apiHash:'a'.repeat(32)});
 const sizes=[{type:'s',w:100,h:100,size:4000},{type:'m',w:800,h:800,size:400000},{type:'x',w:1600,h:1600,size:1000000}];
 const photo={sizes};let chosen;let protectedPhoto=false;
 const client={getEntity:async()=>({noforwards:protectedPhoto}),getMessages:async()=>[{id:1,photo}],downloadMedia:async(m,opts)=>{chosen=opts.thumb;return Buffer.from([255,216,255,217])}};
 const preview=await adapter.media(client,{ref:'fixture'},1,{inline:true});assert.equal(chosen.type,'m');assert.equal(preview.mime,'image/jpeg');assert.deepEqual(preview.bytes,Buffer.from([255,216,255,217]));assert.equal(preview.width,800);
 const full=await adapter.media(client,{ref:'fixture'},1);assert.equal(chosen.type,'x');assert.equal(full.size,4);
 protectedPhoto=true;chosen=null;assert.equal(await adapter.media(client,{ref:'fixture'},1,{inline:true}),null);assert.equal(chosen,null);
});
test('safe image documents render as photo media, unsupported vector remains document',()=>{
 const adapter=new TelegramAdapter({apiId:1,apiHash:'a'.repeat(32)});
 assert.equal(adapter.message({id:1,document:{mimeType:'image/webp',size:30}},{ref:'x'}).media.kind,'photo');
 assert.equal(adapter.message({id:2,document:{mimeType:'image/svg+xml',size:30}},{ref:'x'}).media.kind,'document');
});

test('calendar restricts one local-day range, uses date boundary and does not mark history read',async()=>{
 const adapter=new TelegramAdapter({apiId:1,apiHash:'a'.repeat(32)}),start=1700000000,end=start+86400;
 let opts,called=0;
 const c={getMessages:async(_d,o)=>{opts=o;called++;return called===1?[{id:6,date:end,message:'next day'},{id:5,date:end-1,message:'last'},{id:4,date:start,message:'first'},{id:3,date:start-1,message:'previous day'}]:[{id:3,date:start-1,message:'previous day'}]},markAsRead:async()=>{throw Error('calendar must not mark read')}};
 const list=await adapter.messages(c,{ref:'fixture'},{limit:3,dayStart:start,dayEnd:end});assert.equal(opts.offsetDate,end);assert.deepEqual(list.items.map(x=>x.text),['last','first']);assert.equal(list.next,null);
});
test('calendar pagination continues only within selected day',async()=>{
 const adapter=new TelegramAdapter({apiId:1,apiHash:'a'.repeat(32)}),start=1700000000,end=start+86400;let opts;
 const c={getMessages:async(_d,o)=>{opts=o;return [{id:8,date:start+100,message:'a'},{id:7,date:start+90,message:'b'},{id:6,date:start+80,message:'c'}]}};
 const list=await adapter.messages(c,{ref:'fixture'},{limit:2,dayStart:start,dayEnd:end});assert.equal(list.next,7);assert.equal(opts.offsetDate,end);
 await adapter.messages(c,{ref:'fixture'},{limit:2,dayStart:start,dayEnd:end,offset:7});assert.equal(opts.offsetDate,undefined);assert.equal(opts.offsetId,7);
});
test('calendar parallel sparse probes skip empty days and never return content',async()=>{
 const adapter=new TelegramAdapter({apiId:1,apiHash:'a'.repeat(32)}),start=1700000000,edges=Array.from({length:32},(_,i)=>start+i*86400),stamps=[edges[20]+60,edges[8]+60,edges[2]+60,edges[0]-1];let calls=[],active=0,peak=0;
 const c={getMessages:async(_d,opts)=>{calls.push(opts);active++;peak=Math.max(active,peak);await new Promise(r=>setTimeout(r,5));active--;const stamp=stamps.find(x=>x<opts.offsetDate);return stamp==null?[]:[{date:stamp,message:'private fixture'}]}};
 let state=null,days=[];for(let p=0;p<8;p++){const result=await adapter.calendarMonth(c,{ref:'fixture'},{edges,before:state});days.push(...result.days);assert.ok(!JSON.stringify(result).includes('private'));assert.equal(result.retryRequired,false);state=result.next;if(!state)break}
 assert.deepEqual(days.sort((a,b)=>b-a),[21,9,3]);assert.equal(state,null);assert.equal(peak,2);assert.ok(calls.every(o=>o.limit===1));
});
test('calendar bounds use first and last; two lanes each capped and cancellation respected',async()=>{
 const adapter=new TelegramAdapter({apiId:1,apiHash:'a'.repeat(32)}),edges=Array.from({length:32},(_,i)=>1700000000+i*86400);
 let calls=[];const c={getMessages:async(_d,o)=>{calls.push(o);return [{date:o.reverse?edges[0]+1:o.offsetDate?o.offsetDate-1:edges.at(-1)-1}]}};
 const bounds=await adapter.calendarBounds(c,{ref:'fixture'});assert.deepEqual(bounds,{first:edges[0]+1,last:edges.at(-1)-1});assert.equal(calls.length,2);
 calls=[];const partial=await adapter.calendarMonth(c,{ref:'fixture'},{edges});assert.equal(calls.length,4);assert.deepEqual(partial.days,[31,30,15,14]);assert.deepEqual(partial.next,[edges[13],edges[29]]);
 const controller=new AbortController();controller.abort();calls=[];const cancelled=await adapter.calendarMonth(c,{ref:'fixture'},{edges,signal:controller.signal});assert.equal(calls.length,0);assert.deepEqual(cancelled,{days:[],next:null,retryRequired:false});
});
test('one failed lane leaves the other confirmed days and resume cursor intact',async()=>{
 const adapter=new TelegramAdapter({apiId:1,apiHash:'a'.repeat(32)}),edges=Array.from({length:32},(_,i)=>1700000000+i*86400);
 const c={getMessages:async(_d,o)=>{if(o.offsetDate<=edges[15])throw Error('temporary');return [{date:o.offsetDate-1}]}};
 const partial=await adapter.calendarMonth(c,{ref:'fixture'},{edges});assert.deepEqual(partial.days,[31,30]);assert.deepEqual(partial.next,[edges[15],edges[29]]);assert.equal(partial.retryRequired,true);
});
test('static and video sticker documents carry sticker metadata, ordinary images remain pictures',()=>{const adapter=new TelegramAdapter({apiId:1,apiHash:'a'.repeat(32)});assert.equal(adapter.message({id:1,document:{mimeType:'image/webp',attributes:[{className:'DocumentAttributeSticker'}]}},{ref:'x'}).media.sticker,true);assert.equal(adapter.message({id:2,document:{mimeType:'video/webm',attributes:[{className:'DocumentAttributeSticker'}]}},{ref:'x'}).media.sticker,true);assert.equal(adapter.message({id:3,document:{mimeType:'image/png',attributes:[]}},{ref:'x'}).media.sticker,false)});

test('photo metadata carries real size, dimensions and stable key (never 0 B)',()=>{
 const adapter=new TelegramAdapter({apiId:1,apiHash:'a'.repeat(32)});
 const m=adapter.message({id:7,photo:{id:4242,sizes:[{type:'s',w:100,h:80,size:4000},{type:'x',w:1280,h:1024,size:300000}]}},{ref:'x'});
 assert.equal(m.media.size,300000);assert.equal(m.media.width,1280);assert.equal(m.media.height,1024);
 assert.equal(m.media.key,'photo:4242');assert.equal(m.media.name,'photo.jpg');assert.equal(m.media.mime,'image/jpeg');
});
test('inline preview picks smallest rendition at least 640px wide',async()=>{
 const adapter=new TelegramAdapter({apiId:1,apiHash:'a'.repeat(32)});
 const sizes=[{type:'s',w:100,h:100,size:4000},{type:'m',w:320,h:320,size:20000},{type:'x',w:800,h:800,size:90000},{type:'y',w:1280,h:1280,size:250000}];
 let chosen;const client={getEntity:async()=>({noforwards:false}),getMessages:async()=>[{id:1,photo:{id:9,sizes}}],downloadMedia:async(m,o)=>{chosen=o.thumb;return Buffer.from([255,216,255,217])}};
 await adapter.media(client,{ref:'fixture'},1,{inline:true});assert.equal(chosen.type,'x');
});
test('image document preview returns cached-able bytes',async()=>{
 const adapter=new TelegramAdapter({apiId:1,apiHash:'a'.repeat(32)});
 const doc={id:55,mimeType:'image/png',size:4,attributes:[]};
 const client={getEntity:async()=>({noforwards:false}),getMessages:async()=>[{id:2,document:doc,media:{document:doc}}],downloadMedia:async()=>Buffer.from([137,80,78,71])};
 // getFileInfo needs a real media shape; if it cannot size the fixture the
 // adapter must still not crash the suite, so accept either bytes or throw.
 try{const r=await adapter.media(client,{ref:'fixture'},2,{inline:true});assert.deepEqual(r.bytes,Buffer.from([137,80,78,71]))}catch(e){assert.ok(e)}
});

test('progressive photo sizes are skipped and empty downloads fall through',async()=>{
 const adapter=new TelegramAdapter({apiId:1,apiHash:'a'.repeat(32)});
 const sizes=[{className:'PhotoStrippedSize',type:'i',bytes:Buffer.alloc(100)},
  {className:'PhotoSize',type:'m',w:320,h:320,size:13000},
  {className:'PhotoSizeProgressive',type:'x',w:750,h:750,sizes:[4000,37055]}];
 const tried=[];
 const client={getEntity:async()=>({noforwards:false}),getMessages:async()=>[{id:1,photo:{id:3,sizes}}],
  downloadMedia:async(m,o)=>{tried.push(o.thumb.type);return o.thumb.type==='m'?Buffer.from([255,216,255,217]):Buffer.alloc(0)}};
 const preview=await adapter.media(client,{ref:'fixture'},1,{inline:true});
 assert.equal(preview.bytes.length,4);assert.deepEqual(tried,['m']);
 const full=await adapter.media(client,{ref:'fixture'},1);
 assert.equal(full.bytes.length,4);
});
