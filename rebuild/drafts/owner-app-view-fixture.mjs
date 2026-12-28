/** Separate, synthetic-test-only Shellagram app view endpoints. These match
 * the bounded /api/me, /api/dialogs and /messages response structure, but
 * deliberately do not mount any existing server routes or expose sessions.
 */
const json=(res,status,v)=>{res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'});res.end(JSON.stringify(v));};
export function createOwnerAppFixtureHandler({adapter,origin,readAuthenticatedOwner,allowSyntheticFixture=false}){
 const u=new URL(origin);if(!allowSyntheticFixture||u.protocol!=='http:'||u.hostname!=='127.0.0.1'||typeof readAuthenticatedOwner!=='function'||!adapter?.appStatus)throw Error('Synthetic fixture only');
 return async(req,res)=>{
  try{
   const url=new URL(req.url,origin);if(url.origin!==origin||req.headers.host!==u.host)throw Error('Rejected');
   const session=await readAuthenticatedOwner(req);if(!session||!session.context||typeof session.csrf!=='string')return json(res,401,{error:'Sign in with Somniel'});
   const ctx=session.context,prefix='/owner-fixture/api';
   if(req.method==='GET'&&url.pathname===prefix+'/me'){const v=await adapter.appStatus(ctx);return json(res,200,{user:{id:v.uid,name:'Somniel test owner'},telegram:{connected:v.connected},csrf:session.csrf,ownerOnly:true,tabletAccess:false,phoneMasterEnabled:false,configured:true});}
   if(req.method==='GET'&&url.pathname===prefix+'/dialogs')return json(res,200,await adapter.appDialogs(ctx,Number(url.searchParams.get('limit')||30)));
   const m=url.pathname.match(/^\/owner-fixture\/api\/dialogs\/([A-Za-z0-9_-]{43})\/messages$/);
   if(req.method==='GET'&&m)return json(res,200,await adapter.appMessages(ctx,m[1],Number(url.searchParams.get('limit')||30)));
   if(req.method==='POST'&&url.pathname===prefix+'/disconnect'&&req.headers.origin===origin&&req.headers['x-csrf-token']===session.csrf)return json(res,200,await adapter.appRevoke(ctx));
   return json(res,404,{error:'Not found'});
  }catch{return json(res,403,{error:'Owner access rejected'});}
 };
}
