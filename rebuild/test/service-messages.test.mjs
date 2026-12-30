import test from 'node:test';
import assert from 'node:assert/strict';
import {TelegramAdapter,serviceText} from '../telegram.mjs';

const msg=(className,extra={},m={})=>({id:1,date:1700000000,message:'',action:{className,...extra},...m});

test('contact signup renders joined text, not generic service message',()=>{
 assert.equal(serviceText(msg('MessageActionContactSignUp',{},{sender:{firstName:'Amal'}})),'Amal joined Telegram');
 assert.equal(serviceText(msg('MessageActionContactSignUp'),{title:'Amal'}),'Amal joined Telegram');
});
test('phone calls render kind, missed, duration',()=>{
 assert.match(serviceText(msg('MessageActionPhoneCall',{video:true,duration:1263,reason:{className:'PhoneCallDiscardReasonHangup'}})),/^Video call \(21m 3s\)$/);
 assert.equal(serviceText(msg('MessageActionPhoneCall',{video:true,reason:{className:'PhoneCallDiscardReasonMissed'}},{sender:{firstName:'Nasim'}})),'Missed video call from Nasim');
});
test('pin, title, photo, create render specifically',()=>{
 assert.equal(serviceText(msg('MessageActionPinMessage',{},{sender:{firstName:'Marcus'}})),'Marcus pinned a message');
 assert.equal(serviceText(msg('MessageActionChatEditTitle',{title:'New Name'})),'Name changed to “New Name”');
 assert.equal(serviceText(msg('MessageActionChatEditPhoto')),'Photo changed');
 assert.equal(serviceText(msg('MessageActionChannelCreate',{title:'Chan'})),'Channel created “Chan”');
});
test('adapter message() flags service and dialog preview uses service text',()=>{
 const tg=new TelegramAdapter({apiId:1,apiHash:'a'.repeat(32)});
 const out=tg.message(msg('MessageActionContactSignUp',{},{sender:{firstName:'Amal'}}),{});
 assert.equal(out.text,'Amal joined Telegram');assert.equal(out.service,true);
 const d=tg.dialog({entity:{},inputEntity:{},id:5,title:'Amal',isUser:true,message:msg('MessageActionContactSignUp')});
 assert.equal(d.preview,'Amal joined Telegram');
});
test('unknown action still falls back safely',()=>{
 assert.equal(serviceText(msg('MessageActionSomethingNew')),'Service message');
 assert.equal(serviceText({message:'hi'}),'');
});
