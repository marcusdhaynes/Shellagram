import test from 'node:test';import assert from 'node:assert/strict';
import {TelegramAdapter} from '../telegram.mjs';
const adapter=new TelegramAdapter({apiId:1,apiHash:'0'.repeat(32)});
const dlg=(id,date,extra={})=>({id,inputEntity:{},entity:{},title:'Chat '+id,isUser:true,unreadCount:0,date,message:{id:date,message:''},...extra});
test('dialogs retrieves main and archived folders in full, deduped',async()=>{
 const calls=[];
 const client={async getDialogs(opts){calls.push(opts);assert.equal(opts.limit,undefined);
  return opts.folder===1?[dlg(3,300,{archived:true}),dlg(2,200,{archived:true})]:[dlg(1,400,{pinned:true}),dlg(2,200)];}};
 const result=await adapter.dialogs(client);
 assert.deepEqual(calls,[{folder:0},{folder:1}]);
 assert.equal(result.total,3);assert.equal(result.mainTotal,2);assert.equal(result.archivedTotal,1);
 assert.equal(result.next,null);
 assert.deepEqual(result.items.map(d=>d.title),['Chat 1','Chat 3','Chat 2']);
 assert.equal(result.items[1].archived,true);
});
test('messages pagination cursor reaches end and reports total',async()=>{
 const all=[5,4,3,2,1].map(id=>({id,date:1000+id,message:'m'+id,out:false}));
 const client={async getMessages(ref,opts){const rows=all.filter(m=>!opts.offsetId||m.id<opts.offsetId).slice(0,opts.limit);rows.total=all.length;return rows;},async markAsRead(){}};
 const seen=[];let offset=0;
 for(let page=0;page<10;page++){const r=await adapter.messages(client,{ref:{}},{offset,limit:2});assert.equal(r.total,5);seen.push(...r.items.map(m=>m.ref));if(r.next==null)break;offset=r.next;}
 assert.deepEqual(seen,[5,4,3,2,1]);
});
