const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const root=__dirname+'/app/src/main/';
function context(){
 const elements=new Map(),prefs=new Map();
 const n=()=>({value:'',children:[],classList:{toggle(){}},append(...xs){this.children.push(...xs)},replaceChildren(){this.children=[]},showModal(){this.open=true},close(){this.open=false},addEventListener(){},click(){this.clicks=(this.clicks||0)+1}});
 const doc={createElement:n,getElementById(id){if(!elements.has(id))elements.set(id,n());return elements.get(id);}};
 const s=vm.createContext({document:doc,localStorage:{getItem:k=>prefs.get(k),setItem:(k,v)=>prefs.set(k,v)}});
 vm.runInContext(fs.readFileSync(root+'assets/viewer.js','utf8'),s);
 return [s,doc.getElementById,prefs];
}
const demo=new File([JSON.stringify({chats:{list:[{name:'My synthetic chat',messages:[{from:'Example',text:['Words ',{text:'from file'}],file:'https://not-used.example/asset'}]}]}})],'result.json');
test('native input remains consent-gated; selectable JSON displays text but never external attachments',async()=>{
 const [s,e,prefs]=context(); e('open').onclick();assert.ok(!e('picker').clicks);
 await s.load(demo);assert.equal(e('heading').textContent,'Backup library');
 e('backup-consent').checked=true;e('consent-enter').onclick();e('open').onclick();assert.equal(e('picker').clicks,1);
 await s.load(demo);assert.equal(e('heading').textContent,'My synthetic chat');const bubble=e('content').children[0];
 assert.ok(bubble.children.some(c=>c.textContent==='Words from file'));
 assert.ok(bubble.children.some(c=>c.textContent==='Attachment not opened in this preview'));
 assert.deepEqual([...prefs.values()],['yes']);
 e('consent-revoke').onclick();assert.equal(e('heading').textContent,'Backup library');assert.deepEqual([...prefs.values()],['no']);
});
test('only selected JSON, supported shapes and bounded lengths',async()=>{
 const [s,e]=context();e('backup-consent').checked=true;e('consent-enter').onclick();
 await s.load(new File(['not JSON'],'export.zip'));assert.match(e('status').textContent,/under 16 MiB/);
 await s.load(new File(['{}'],'result.json'));assert.match(e('status').textContent,/No Telegram export/);
 await s.load(new File(['{"name":"Single chat","messages":[]}'],'result.json'));assert.equal(e('heading').textContent,'Single chat');
});
test('shipped Android UI has no internet permissions, executable provider or native bridge',()=>{
 const read=f=>fs.readFileSync(root+f,'utf8');
 assert.doesNotMatch(read('AndroidManifest.xml'),/uses-permission/);
 assert.doesNotMatch(read('assets/viewer.js'),/fetch\s*\(|XMLHttpRequest|WebSocket|addJavascriptInterface/);
 assert.match(read('assets/index.html'),/connect-src 'none'/);
 assert.match(read('java/com/shellagram/offline/viewer/MainActivity.java'),/EXTRA_LOCAL_ONLY/);
});
