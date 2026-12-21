package com.somniel.shellagram;
// Thin container: serves signed SUR slot, falls back to bundled assets.
// Phones/tablets/foldables (configChanges, no restart on fold) + Android TV
// (LEANBACK_LAUNCHER, D-pad focus via web TV layout hook ?sur-tv=1). UNCOMPILED here.
import android.app.Activity; import android.content.res.Configuration; import android.os.*;
import android.webkit.*; import java.io.*; import java.nio.file.Files; import java.util.*;
public class MainActivity extends Activity {
  private WebView web; private SurUpdater sur; private final Handler h=new Handler(Looper.getMainLooper());
  @Override protected void onCreate(Bundle b){ super.onCreate(b);
    sur=new SurUpdater(this); sur.onBoot();
    web=new WebView(this); setContentView(web);
    WebSettings s=web.getSettings(); s.setJavaScriptEnabled(true); s.setDomStorageEnabled(true);
    s.setAllowFileAccess(false); s.setAllowContentAccess(false);
    web.setWebViewClient(new WebViewClient(){
      @Override public WebResourceResponse shouldInterceptRequest(WebView v,WebResourceRequest r){
        String host=r.getUrl().getHost(); if(!"shellagram.sur".equals(host)) return null; // APIs go to real network
        String path=r.getUrl().getPath(); if(path==null||path.equals("/")) path="/index.html";
        if(path.endsWith("/sw.js")) return resp("text/javascript",new ByteArrayInputStream(new byte[0])); // native no-op SW
        File slot=sur.activeSlot();
        try{ if(slot!=null){ File f=new File(slot,path.substring(1));
            if(f.getCanonicalPath().startsWith(slot.getCanonicalPath()+File.separator)&&f.isFile())
              return resp(mime(path),new FileInputStream(f)); }
          return resp(mime(path),getAssets().open("www"+path));
        }catch(Exception e){ return new WebResourceResponse("text/plain",null,404,"Not Found",Collections.emptyMap(),new ByteArrayInputStream(new byte[0])); } }
      @Override public void onPageFinished(WebView v,String u){ if(sur.provisional()) scheduleHealth(); }
    });
    boolean tv=(getResources().getConfiguration().uiMode&Configuration.UI_MODE_TYPE_MASK)==Configuration.UI_MODE_TYPE_TELEVISION;
    web.loadUrl("https://shellagram.sur/index.html"+(tv?"?sur-tv=1":""));
    sur.checkAsync(); // staged update applies next launch; silent, no ribbon
  }
  void scheduleHealth(){ long t=sur.healthTimeoutMs();
    h.postDelayed(()->web.evaluateJavascript(
      "(document.readyState!=='loading'&&document.body&&document.body.children.length>0&&(!document.getElementById('root')||document.getElementById('root').children.length>0))",ok->{
        if("true".equals(ok)) sur.healthOk();
        else { sur.rollback(); web.reload(); } }),Math.min(t,8000)); }
  @Override protected void onResume(){ super.onResume(); if(web!=null){web.onResume(); web.resumeTimers();} if(sur!=null) sur.checkAsync(); } // throttled inside
  // Container-side battery throttle: JS timers (incl. any ~3s visible refresh) stop in background; web code untouched.
  @Override protected void onPause(){ if(web!=null){web.onPause(); web.pauseTimers();} super.onPause(); }
  static WebResourceResponse resp(String m,InputStream in){ return new WebResourceResponse(m,"utf-8",in); }
  static String mime(String p){ if(p.endsWith(".html"))return"text/html"; if(p.endsWith(".js"))return"text/javascript";
    if(p.endsWith(".css"))return"text/css"; if(p.endsWith(".json")||p.endsWith(".webmanifest"))return"application/json";
    if(p.endsWith(".svg"))return"image/svg+xml"; if(p.endsWith(".png"))return"image/png";
    if(p.endsWith(".webp"))return"image/webp"; return"application/octet-stream"; }
}
