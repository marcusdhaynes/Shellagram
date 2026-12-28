export function safeMediaUrl(value,origin=globalThis.location?.origin) {
  if(typeof value!=='string'||!value.startsWith('/api/')||value.startsWith('//')||value.includes('\\')||/[\u0000-\u001f\u007f]/.test(value))return null;
  try{const url=new URL(value,origin);return url.origin===origin&&url.pathname.startsWith('/api/')?url.pathname+url.search:null}catch{return null}
}
export function safeQr(value){return typeof value==='string'&&/^data:image\/png;base64,[A-Za-z0-9+/]+={0,2}$/.test(value)&&value.length<=1000000?value:null}
export function encodePath(value){return encodeURIComponent(String(value))}
export function query(params){const out=new URLSearchParams;for(const [k,v] of Object.entries(params)){if(v!==undefined&&v!==null&&v!=='')out.set(k,String(v));}return out.toString()}
export function mediaAllowed(media){return !!media&&!media.protected&&!media.ephemeral&&!media.selfDestructing}
export function formatSize(bytes){if(!Number.isFinite(Number(bytes))||Number(bytes)<0)return '';const n=Number(bytes);return n<1024?n+' B':n<1048576?(n/1024).toFixed(1)+' KB':n<1073741824?(n/1048576).toFixed(1)+' MB':(n/1073741824).toFixed(1)+' GB'}
export function createApi({fetcher=globalThis.fetch,csrf=()=>null,onExpired=()=>{}}={}) {
 return async(path,{method='GET',body,signal}={})=>{
  if(!path.startsWith('/api/')||path.startsWith('//'))throw new Error('Invalid request');
  const headers={Accept:'application/json'};
  if(method!=='GET'&&method!=='HEAD'){const token=csrf();if(!token)throw new Error('Please sign in again.');headers['X-CSRF-Token']=token;}
  if(body!==undefined)headers['Content-Type']='application/json';
  const res=await fetcher(path,{method,headers,credentials:'same-origin',cache:'no-store',redirect:'error',signal,...(body===undefined?{}:{body:JSON.stringify(body)})});
  if(res.status===401){onExpired();throw new Error('Session expired. Please sign in again.')}
  if(!res.ok)throw Object.assign(new Error(res.status===429?'Please wait before trying again.':res.status===403?'Access denied or session expired.':res.status===503?'Service unavailable. Try again shortly.':'Request could not be completed.'),{status:res.status});
  if(res.status===204)return {};
  return await res.json();
 }
}

export function transcriptStamp(value){if(value==null)return '[Unknown][--/--/--][--:-- --]';const n=typeof value==='number'&&value<1e12?value*1000:value,d=new Date(n);if(Number.isNaN(+d))return '[Unknown][--/--/--][--:-- --]';const pad=x=>String(x).padStart(2,'0'),weekday=d.toLocaleDateString('en-US',{weekday:'long'}),hours=d.getHours();return '['+weekday+']['+pad(d.getMonth()+1)+'/'+pad(d.getDate())+'/'+pad(d.getFullYear()%100)+']['+pad(hours%12||12)+':'+pad(d.getMinutes())+' '+(hours<12?'AM':'PM')+']'}
export function transcriptSender(message,accountName){const outgoing=message?.outgoing===true,name=String(message?.sender||(outgoing?accountName||'Me':'Other'));return '['+(outgoing?'M':'O')+']['+name+']'}
