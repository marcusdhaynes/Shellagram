const {chromium}=require('playwright');
const {createServer}=require('node:http');
const {readFileSync}=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
(async()=>{
 let connected=false, consent=false, phase='pending', deleted=false, photoAttempts=0, calendarRequests=0;
 const server=createServer((req,res)=>{
 const u=new URL(req.url,'http://127.0.0.1'); const json=d=>{res.setHeader('Content-Type','application/json');res.end(JSON.stringify(d))};
 if(u.pathname.startsWith('/api/')){
 if(u.pathname==='/api/me'&&req.headers.cookie?.includes('admin-fixture=1'))return json({user:{id:'admin',name:'Synthetic admin'},telegram:{connected:true,account:{name:'Synthetic Telegram'}},csrf:'synthetic',configured:true,phoneAdmin:true,phoneApprovalCount:0});
 if(u.pathname==='/api/me'&&req.headers.cookie?.includes('tablet-fixture=1'))return json({user:{id:'test',name:'Tablet access'},telegram:{connected:true,account:{name:'Synthetic Telegram'}},csrf:'synthetic',configured:true,tabletAccess:true});
 if(u.pathname==='/api/me'&&req.headers.cookie?.includes('fresh-fixture=1'))return json({user:null,telegram:{connected:false},configured:true});
 if(u.pathname==='/api/access/unlock'){let b='';req.on('data',d=>b+=d);req.on('end',()=>{if(JSON.parse(b).code!=='abcdefghijklmnopqrstuvwxyz'.slice(0,16)){res.statusCode=401;return json({error:'Invalid'})}res.setHeader('Set-Cookie','tablet-fixture=1; Path=/; HttpOnly');json({ok:true})});return;}
 if(u.pathname==='/api/me')return json({user:{id:'test',name:'Synthetic user'},telegram:{connected,account:{name:'Synthetic Telegram'}},csrf:'synthetic',configured:true});
 if(req.method!=='GET'&&req.headers['x-csrf-token']!=='synthetic'){res.statusCode=403;return res.end()}
 if(u.pathname==='/api/telegram/connect'&&req.method==='POST'){let b='';req.on('data',d=>b+=d);req.on('end',()=>{consent=JSON.parse(b).consent===true;json({flowId:'synthetic',state:'qr',qrDataUrl:'data:image/png;base64,iVBORw0KGgo='})});return}
 if(u.pathname==='/api/telegram/connect/synthetic'){if(phase==='connected')connected=true;return json({flowId:'synthetic',state:phase})}
 if(u.pathname==='/api/telegram/connect/synthetic/password'){phase='connected';connected=true;return json({flowId:'synthetic',state:'connected'})}
 if(u.pathname==='/api/dialogs')return json({items:[{id:'1',title:'Saved Messages',kind:'saved',preview:'hello'},{id:'2',title:'<img src=x onerror=alert(1)>',kind:'group'},{id:'3',title:'Long synthetic chat',kind:'private'},{id:'4',title:'Media synthetic chat',kind:'private'}]});
 if(u.pathname==='/api/media/photo-fixture'){if(++photoAttempts===1){res.statusCode=429;return res.end()}const png=Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a6x8AAAAASUVORK5CYII=','base64');res.writeHead(200,{'Content-Type':'image/png','Content-Length':png.length});return res.end(png)}
 if(u.pathname==='/api/dialogs/4/messages')return json({items:[{id:'p',text:'Image in conversation',media:{kind:'photo',name:'fixture.png',mime:'image/png',previewUrl:'/api/media/photo-fixture?preview=1',downloadUrl:'/api/media/photo-fixture?download=1'}},{id:'v',text:'Video in conversation',media:{kind:'video',name:'clip.mp4',mime:'video/mp4',previewUrl:'/api/media/video-fixture'}},{id:'a',text:'Voice in conversation',media:{kind:'voice',name:'voice.ogg',mime:'audio/ogg',previewUrl:'/api/media/voice-fixture'}}]});
 if(u.pathname==='/api/dialogs/3/calendar-bounds')return json({first:Math.floor(+new Date(2023,10,13,12)/1000),last:Math.floor(+new Date(2023,10,16,12)/1000)});
 if(u.pathname==='/api/dialogs/3/calendar-month')return json({days:[13,14,16],nextCursor:null});
 if(u.pathname==='/api/dialogs/3/messages'&&u.searchParams.has('dayStart')){calendarRequests++;const d=Number(u.searchParams.get('dayStart'));return json({items:[{id:'date-'+d,text:'Day record '+d,sender:'Fixture',outgoing:true,date:d+60}]})}
 if(u.pathname==='/api/dialogs/3/messages'){const oldest=u.searchParams.get('direction')==='oldest',offset=Number(u.searchParams.get('cursor')||0),limit=Number(u.searchParams.get('limit')||40),total=125;
 const count=Math.min(limit,total-offset),items=Array.from({length:count},(_,i)=>{const n=oldest?offset+i+1:total-offset-i;return {id:String(n),text:'History record '+n,sender:'Fixture',date:1700000000+n}});return json({items,nextCursor:offset+count<total?String(offset+count):null});}
 if(u.pathname.includes('/messages')||u.pathname==='/api/files'||u.pathname==='/api/search')return json({items:[{id:'1',text:'Synthetic message',sender:'Person',date:1700000000,media:{kind:'document',name:'Private attachment',protected:true,downloadUrl:'/api/forbidden'}},{id:'2',text:'<script>alert(1)</script>',media:{kind:'document',name:'File A',downloadUrl:'/api/media/a'}}]});
 if(u.pathname==='/api/access/phone/master')return json({ok:true,configured:true});
 if(u.pathname==='/api/access/phone/passphrase')return json({passphrase:'FixturePhrase123',phone:'15550100001'});
 if(u.pathname==='/api/access/create')return json({code:'FixturePhrase123'});
 if(u.pathname==='/api/access/invite')return json({code:'FixtureEnrollment1234567'});
 if(u.pathname==='/api/telegram/disconnect'){connected=false;deleted=true;return json({ok:true})}
 res.statusCode=404;return res.end();}
 const f=u.pathname==='/'?'index.html':u.pathname.slice(1);
 try{res.setHeader('Content-Type',({'.js':'application/javascript','.css':'text/css','.html':'text/html'})[path.extname(f)]);res.end(readFileSync(path.join(__dirname,'../public',f)))}catch{res.statusCode=404;res.end()}
 });
 await new Promise(r=>server.listen(0,'127.0.0.1',r));
 let browser;
 try{
 browser=await chromium.launch({...(process.env.CHROMIUM?{executablePath:process.env.CHROMIUM}:{}),headless:true,args:['--no-sandbox']});
 const page=await browser.newPage({viewport:{width:1100,height:800}});let errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.goto('http://127.0.0.1:'+server.address().port);
 await page.getByText('Connect your Telegram account').waitFor();
 assert.equal(await page.getByRole('button',{name:'Connect Telegram'}).isDisabled(),true);
 await page.locator('#consent').check();await page.getByRole('button',{name:'Connect Telegram'}).click();await page.locator('#qr').waitFor();assert.equal(consent,true);
 phase='password';await page.locator('#password').waitFor();await page.locator('#password').fill('synthetic-2fa');await page.getByRole('button',{name:'Verify',exact:true}).click();
 await page.getByRole('button',{name:/Saved Messages/}).click();await page.getByText('Synthetic message').waitFor();
 assert.equal(await page.locator('a[href="/api/forbidden"]').count(),0);assert.equal(await page.locator('a[href="/api/media/a"]').count(),1);assert.equal(await page.locator('#dialogs img').count(),0);
 await page.getByRole('button',{name:/Long synthetic chat/}).click();await page.getByText('History record 125',{exact:true}).waitFor();
 assert.equal(await page.locator('#more-results').isVisible(),false);assert.equal(await page.locator('#results article').count(),40);
 assert.match(await page.locator('#results article').first().textContent(),/History record 86$/);
 await page.waitForTimeout(500);assert.equal(await page.locator('#results article').count(),40);
 await page.locator('#results').evaluate(n=>{n.scrollTop=(n.scrollHeight-n.clientHeight)*0.4});await page.getByText('History record 46',{exact:true}).waitFor();assert.equal(await page.locator('#results article').count(),80);
 await page.getByRole('button',{name:'Jump to oldest message'}).click();await page.getByText('History record 1',{exact:true}).waitFor();assert.equal(await page.locator('#results article').count(),40);
 await page.waitForTimeout(500);await page.locator('#results').evaluate(n=>{n.scrollTop=(n.scrollHeight-n.clientHeight)*0.6});await page.getByText('History record 80',{exact:true}).waitFor();assert.equal(await page.locator('#results article').count(),80);
 await page.getByRole('button',{name:'Jump to newest message'}).click();await page.getByText('History record 125',{exact:true}).waitFor();assert.equal(await page.locator('#results article').count(),40);
 console.log('PASS chronological history, early scroll pagination and direct oldest/latest jumps.');
 await page.getByRole('button',{name:'Open chat calendar'}).click();await page.locator('#calendar-panel').waitFor();assert.equal(calendarRequests,0);assert.equal(await page.locator('#results').isVisible(),false);await page.locator('.calendar-cell.has-messages').first().waitFor();assert.equal(await page.locator('.calendar-cell.has-messages').count(),3);assert.equal(await page.locator('#calendar-grid button[data-day="2023-11-12"]').isDisabled(),true);assert.equal(await page.locator('#calendar-grid button[data-day="2023-11-17"]').isDisabled(),true);assert.equal(await page.locator('#calendar-prev-month').isDisabled(),true);assert.equal(await page.locator('#calendar-next-month').isDisabled(),true);
 for(const viewport of [{width:1100,height:800},{width:1024,height:600},{width:390,height:640},{width:768,height:1024},{width:844,height:390}]){await page.setViewportSize(viewport);await page.waitForTimeout(100);const fit=await page.locator('#calendar-panel').evaluate(panel=>{const r=panel.getBoundingClientRect(),children=['#calendar-grid','#calendar-date-form','#calendar-status','.calendar-legend'].map(x=>{const e=panel.querySelector(x);return e.getBoundingClientRect()});return {scroll:panel.scrollHeight-panel.clientHeight,inside:children.every(c=>c.top>=r.top-1&&c.bottom<=r.bottom+1),gridHeight:children[0].height}});assert.ok(fit.scroll<=1&&fit.inside&&fit.gridHeight>0,JSON.stringify({viewport,fit}));}await page.setViewportSize({width:1100,height:800});console.log('PASS compact calendar layout across desktop, laptop, tablet, and mobile portrait/landscape.');
 assert.ok(await page.locator('#calendar-grid button').count()>=28);
 await page.locator('#calendar-date-input').fill('2023-11-14');await page.locator('#calendar-date-form button').click();
 const day1=await page.evaluate(()=>Math.floor(+new Date(2023,10,14)/1000));
 await page.getByText('Day record '+day1,{exact:true}).waitFor();assert.equal(await page.locator('#results article').count(),1);assert.equal(await page.locator('#calendar-day-bar').isVisible(),true);assert.equal(await page.locator('#jump-oldest').isVisible(),false);
 await page.getByRole('button',{name:'Previous day',exact:true}).click();const day2=await page.evaluate(()=>Math.floor(+new Date(2023,10,13)/1000));await page.getByText('Day record '+day2,{exact:true}).waitFor();assert.equal(await page.locator('#results article').count(),1);assert.equal(await page.locator('#calendar-prev-day').isDisabled(),true);
 await page.getByRole('button',{name:'Full chat',exact:true}).click();await page.getByText('History record 125',{exact:true}).waitFor();assert.equal(await page.locator('#calendar-day-bar').isVisible(),false);assert.equal(calendarRequests,2);
 await page.getByRole('button',{name:'Open chat calendar'}).click();await page.locator('.calendar-cell.has-messages').first().waitFor();const picked=await page.locator('#calendar-grid button:not(:disabled)').first().getAttribute('data-day');await page.locator('#calendar-grid button:not(:disabled)').first().click();const pickedStart=await page.evaluate(k=>{let [y,m,d]=k.split('-').map(Number);return Math.floor(+new Date(y,m-1,d)/1000)},picked);await page.getByText('Day record '+pickedStart,{exact:true}).waitFor();assert.equal(calendarRequests,3);
 await page.getByRole('button',{name:'Open chat calendar'}).click();await page.locator('.calendar-file-view').first().waitFor();await page.getByRole('button',{name:'View transcript for Tue, November 14, 2023'}).click();await page.locator('.transcript-record').waitFor();assert.equal(await page.locator('.transcript-sender').textContent(),'[M][Fixture]');assert.equal(await page.locator('.transcript-time').textContent(),'[Tuesday][11/14/23][12:01 AM]');assert.equal(await page.locator('.transcript-record a[download]').count(),0);assert.equal(await page.locator('#results article').count(),1);await page.getByRole('button',{name:'Chat view',exact:true}).click();await page.locator('#results article .message-meta').waitFor();assert.equal(await page.locator('.transcript-record').count(),0);console.log('PASS selected-day transcript icon, formatted sender/date, view-only rendering and chat toggle.');
 console.log('PASS local calendar picker, selected day isolation and return to full chat.');
 await page.getByRole('button',{name:/Media synthetic chat/}).click();await page.getByText('Image in conversation',{exact:true}).waitFor();await page.locator('#results').evaluate(n=>{n.scrollTop=n.scrollHeight});await page.waitForFunction(()=>{const i=document.querySelector('img.inline-image');return i?.complete&&i.naturalWidth>0});assert.equal(photoAttempts,2);assert.equal(await page.locator('article').filter({hasText:'Image in conversation'}).locator('img').count(),1);assert.equal(await page.locator('article').filter({hasText:'Video in conversation'}).locator('video[controls]').count(),1);assert.equal(await page.locator('article').filter({hasText:'Voice in conversation'}).locator('audio[controls]').count(),1);console.log('PASS visible photo retry and inline video/audio placement.');
 await page.getByRole('button',{name:'Files',exact:true}).click();await page.getByText('Cloud files').waitFor();await page.locator('#file-kind').selectOption('document');await page.getByText('Synthetic message').waitFor();
 await page.getByRole('button',{name:'Search',exact:true}).first().click();await page.locator('#query').fill('synthetic');await page.locator('#search-form button').click();await page.getByText('Synthetic message').waitFor();
 await page.setViewportSize({width:390,height:780});await page.getByRole('button',{name:'Return to conversation list'}).click();await page.getByRole('button',{name:/Saved Messages/}).click();await page.getByText('Synthetic message').waitFor();assert.equal(await page.locator('#sidebar-content').isVisible(),false);
 await page.getByRole('button',{name:'Account',exact:true}).click();page.once('dialog',d=>d.accept());await page.locator('#tablet-generate').click();await page.getByText('FixturePhrase123',{exact:true}).waitFor();await page.locator('#vault-invite').click();await page.getByText(/FixtureEnrollment1234567/).waitFor();page.once('dialog',d=>d.accept());await page.locator('#disconnect').click();await page.getByText('Connect your Telegram account').waitFor();assert.equal(deleted,true);assert.equal(await page.locator('#results').textContent(),'');assert.deepEqual(errors,[]);
 const tabletContext=await browser.newContext({viewport:{width:390,height:780}});
 await tabletContext.addCookies([{name:'fresh-fixture',value:'1',url:'http://127.0.0.1:'+server.address().port}]);
 const tabletPage=await tabletContext.newPage();await tabletPage.goto('http://127.0.0.1:'+server.address().port);
 await tabletPage.locator('#tablet-code').waitFor();await tabletPage.locator('#tablet-code').fill('wrong');await tabletPage.getByRole('button',{name:'Unlock',exact:true}).click();await tabletPage.getByText('Passphrase was not accepted.').waitFor();
 await tabletPage.locator('#tablet-code').fill('abcdefghijklmnopqrstuvwxyz'.slice(0,16));await tabletPage.getByRole('button',{name:'Unlock',exact:true}).click();await tabletPage.getByRole('button',{name:/Saved Messages/}).waitFor();
 await tabletPage.getByRole('button',{name:'Account',exact:true}).click();assert.equal(await tabletPage.locator('#tablet-management').isVisible(),false);assert.equal(await tabletPage.locator('#disconnect').isVisible(),false);assert.equal(await tabletPage.locator('#tablet-logout').isVisible(),true);
 await tabletContext.close();
 const adminContext=await browser.newContext();await adminContext.addCookies([{name:'admin-fixture',value:'1',url:'http://127.0.0.1:'+server.address().port}]);const adminPage=await adminContext.newPage();await adminPage.goto('http://127.0.0.1:'+server.address().port);
 await adminPage.getByRole('button',{name:'Account',exact:true}).click();assert.equal(await adminPage.locator('#tablet-management').isVisible(),false);
 await adminPage.locator('#master-key').fill('ab'.repeat(32));await adminPage.getByRole('button',{name:'Save and lock private key',exact:true}).click();await adminPage.getByText('Private key saved and locked.').waitFor();await adminPage.locator('#account-passphrase').getByText('FixturePhrase123',{exact:true}).waitFor();await adminPage.getByText('+15550100001',{exact:true}).waitFor();assert.equal(await adminPage.locator('#master-key').inputValue(),'');assert.equal(await adminPage.locator('#phone-master').isVisible(),false);await adminContext.close();console.log('PASS owner phone approval interface.');
 console.log('PASS clean tablet private access, wrong code rejected, no account management controls.');
 console.log('PASS synthetic Chromium desktop/mobile: consent, QR, 2FA, chats, files, search, protected media, safe rendering and disconnect.');
 }finally{await browser?.close();server.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
