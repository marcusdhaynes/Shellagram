/** Actual existing Shellagram UI, hosted only on a synthetic local fixture.
 * No production URLs, private credentials, real messages, or legacy grants.
 */
import {openOwnerOnlyTelegram} from '../drafts/owner-only-telegram.mjs';import {createOwnerAppFixtureHandler} from '../drafts/owner-app-view-fixture.mjs';
const {chromium}=await import(process.env.BROWSER_FIXTURE_MODULE||'playwright');import {createServer} from 'node:http';import {randomBytes} from 'node:crypto';import {mkdtemp,rm,readFile} from 'node:fs/promises';import {tmpdir} from 'node:os';import {join} from 'node:path';import assert from 'node:assert/strict';
const rand=()=>randomBytes(32).toString('base64url'),uid='94b09f74-0e3c-4a20-876a-633165fed987',binding=rand(),owner=Symbol(),tablet=Symbol(),binding2=rand(),service=Symbol(),csrf=rand(),sleep=ms=>new Promise(r=>setTimeout(r,ms));
const dir=await mkdtemp(join(tmpdir(),'owner-browser-'));let access,handler,complete;
const server=createServer(async(q,r)=>{
 const path=new URL(q.url,'http://127.0.0.1').pathname;
 if(path.startsWith('/api/')){
  // Synthetic fixture internal route translation only, not a production proxy.
  if(path==='/api/telegram/disconnect')q.url='/owner-fixture/api/disconnect';
  else if(path.endsWith('/calendar-bounds')||path.endsWith('/calendar-month')){
   // Calendar layout is out of scope. Return no dates, without querying data.
   r.writeHead(200,{'Content-Type':'application/json'});return r.end(JSON.stringify(path.endsWith('/calendar-bounds')?{first:null,last:null}:{days:[],nextCursor:null}));
  }else q.url='/owner-fixture'+q.url;
  return handler(q,r);
 }
 const assets={'/':['index.html','text/html'],'/app.js':['app.js','text/javascript'],'/api.js':['api.js','text/javascript'],'/style.css':['style.css','text/css'],'/styles.css':['styles.css','text/css']};
 const a=assets[path];if(!a){r.writeHead(404);return r.end();}
 try{const file=await readFile(new URL('../public/'+a[0],import.meta.url));r.writeHead(200,{'Content-Type':a[1],'Cache-Control':'no-store'});r.end(file);}catch{r.writeHead(404);r.end();}
});
await new Promise(r=>server.listen(0,'127.0.0.1',r));const origin='http://127.0.0.1:'+server.address().port;
const telegram={configured:true,authorize:async()=>new Promise(r=>complete=r),withClient:async(s,fn)=>{assert.equal(s,'synthetic-owner-session');return fn({});},verifiedSelf:async()=>({id:'111'}),disconnect:async()=>{},dialogs:async()=>({items:[{ref:'fixture-peer',title:'Synthetic owner chat',kind:'private',preview:'Fixture preview'}]}),messages:async()=>({items:[{ref:1,text:'Synthetic owner-only message',sender:'Fixture owner',outgoing:true}]})};
const verify=async x=>x===owner?{uid,telegramId:'111',binding,ownerOnly:true}:x===tablet?{uid,telegramId:'111',binding:binding2,ownerOnly:true}:null;
const opts={filename:join(dir,'owners.sqlite'),key:randomBytes(32),telegram,verifyOwner:verify,verifyPrivateService:x=>x===service,verifyAppOwner:verify,allowOwnerAppFixture:true};
function mount(){access=openOwnerOnlyTelegram(opts);handler=createOwnerAppFixtureHandler({adapter:access,origin,allowSyntheticFixture:true,readAuthenticatedOwner:async req=>req.headers.cookie?.split(';').map(x=>x.trim()).includes('synthetic-owner=authenticated')?{context:tablet,csrf}:null});}
mount();let browser;
try{
 const start=await access.start({context:owner,serviceContext:service,consent:true});await sleep(10);complete({session:'synthetic-owner-session',account:{id:'111'}});await sleep(20);assert.equal((await access.status({context:owner,serviceContext:service,flowId:start.flowId})).state,'connected');
 await access.close();mount();
 browser=await chromium.launch({headless:true});
 const context=await browser.newContext();await context.addCookies([{name:'synthetic-owner',value:'authenticated',url:origin,httpOnly:true}]);
 await context.route('**/*',r=>r.request().url().startsWith(origin+'/')?r.continue():r.abort());
 const page=await context.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.goto(origin);await page.getByRole('button',{name:/Synthetic owner chat/}).waitFor();
 await page.getByRole('button',{name:/Synthetic owner chat/}).click();await page.getByRole('button',{name:'Chat view',exact:true}).click();await page.getByText('Synthetic owner-only message',{exact:true}).waitFor();
 for(const id of ['tablet-management','tablet-generate','tablet-revoke','vault-invite','vault-join','phone-passphrase-section','phone-management'])assert.equal(await page.locator('#'+id).isVisible(),false);
 assert.deepEqual(errors,[]);
 const unauth=await browser.newContext();const p=await unauth.newPage();await p.goto(origin);assert.equal(await p.getByText('Synthetic owner-only message',{exact:true}).count(),0);
 console.log('PASS existing Shellagram UI renders bounded synthetic owner-only conversation through separately authenticated restarted session; no legacy share controls or real messages.');
}finally{await browser?.close();await new Promise(r=>server.close(r));await access.close();await rm(dir,{recursive:true,force:true});}
