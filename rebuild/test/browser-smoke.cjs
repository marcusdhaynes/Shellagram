const {chromium}=require('playwright');
const {createServer}=require('node:http');
const {readFileSync}=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
(async()=>{
 let connected=false, consent=false, phase='pending', deleted=false;
 const server=createServer((req,res)=>{
 const u=new URL(req.url,'http://127.0.0.1'); const json=d=>{res.setHeader('Content-Type','application/json');res.end(JSON.stringify(d))};
 if(u.pathname.startsWith('/api/')){
 if(u.pathname==='/api/me')return json({user:{id:'test',name:'Synthetic user'},telegram:{connected,account:{name:'Synthetic Telegram'}},csrf:'synthetic',configured:true});
 if(req.method!=='GET'&&req.headers['x-csrf-token']!=='synthetic'){res.statusCode=403;return res.end()}
 if(u.pathname==='/api/telegram/connect'&&req.method==='POST'){let b='';req.on('data',d=>b+=d);req.on('end',()=>{consent=JSON.parse(b).consent===true;json({flowId:'synthetic',state:'qr',qrDataUrl:'data:image/png;base64,iVBORw0KGgo='})});return}
 if(u.pathname==='/api/telegram/connect/synthetic'){if(phase==='connected')connected=true;return json({flowId:'synthetic',state:phase})}
 if(u.pathname==='/api/telegram/connect/synthetic/password'){phase='connected';connected=true;return json({flowId:'synthetic',state:'connected'})}
 if(u.pathname==='/api/dialogs')return json({items:[{id:'1',title:'Saved Messages',kind:'saved',preview:'hello'},{id:'2',title:'<img src=x onerror=alert(1)>',kind:'group'}]});
 if(u.pathname.includes('/messages')||u.pathname==='/api/files'||u.pathname==='/api/search')return json({items:[{id:'1',text:'Synthetic message',sender:'Person',date:1700000000,media:{kind:'document',name:'Private attachment',protected:true,downloadUrl:'/api/forbidden'}},{id:'2',text:'<script>alert(1)</script>',media:{kind:'document',name:'File A',downloadUrl:'/api/media/a'}}]});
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
 await page.getByRole('button',{name:'Files',exact:true}).click();await page.getByText('Cloud files').waitFor();await page.locator('#file-kind').selectOption('document');await page.getByText('Synthetic message').waitFor();
 await page.getByRole('button',{name:'Search',exact:true}).first().click();await page.locator('#query').fill('synthetic');await page.locator('#search-form button').click();await page.getByText('Synthetic message').waitFor();
 await page.setViewportSize({width:390,height:780});await page.getByRole('button',{name:'Return to conversation list'}).click();await page.getByRole('button',{name:/Saved Messages/}).click();await page.getByText('Synthetic message').waitFor();assert.equal(await page.locator('#sidebar-content').isVisible(),false);
 await page.getByRole('button',{name:'Account',exact:true}).click();page.once('dialog',d=>d.accept());await page.locator('#disconnect').click();await page.getByText('Connect your Telegram account').waitFor();assert.equal(deleted,true);assert.equal(await page.locator('#results').textContent(),'');assert.deepEqual(errors,[]);console.log('PASS synthetic Chromium desktop/mobile: consent, QR, 2FA, chats, files, search, protected media, safe rendering and disconnect.');
 }finally{await browser?.close();server.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
