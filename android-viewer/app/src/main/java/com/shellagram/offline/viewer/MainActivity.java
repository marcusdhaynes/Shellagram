package com.shellagram.offline.viewer;
import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.*;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Collections;

public final class MainActivity extends Activity {
    private static final int PICK = 71;
    private static final String PAGE = "https://shellagram.invalid/viewer";
    private static final String CODE = "https://shellagram.invalid/viewer.js";
    private ValueCallback<Uri[]> pending;
    private WebView web;

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        web = new WebView(this);
        web.getSettings().setJavaScriptEnabled(true);
        web.getSettings().setAllowFileAccess(false);
        web.getSettings().setAllowContentAccess(true); // HTML file input receives only the picked content URI.
        web.getSettings().setBlockNetworkLoads(true);
        web.getSettings().setDomStorageEnabled(true);
        web.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest request) {
                return true;
            }
            @Override public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest request) {
                String addr = request.getUrl().toString();
                String resource = PAGE.equals(addr) ? "index.html" : CODE.equals(addr) ? "viewer.js" : null;
                if ("GET".equals(request.getMethod()) && resource != null) try {
                    return new WebResourceResponse(PAGE.equals(addr) ? "text/html" : "text/javascript", "utf-8", getAssets().open(resource));
                } catch (IOException ignored) { }
                return new WebResourceResponse("text/plain", "utf-8", 403, "Blocked", Collections.emptyMap(), new ByteArrayInputStream(new byte[0]));
            }
        });
        web.setWebChromeClient(new WebChromeClient() {
            @Override public boolean onShowFileChooser(WebView v, ValueCallback<Uri[]> result, FileChooserParams params) {
                if (!PAGE.equals(v.getUrl())) return false;
                if (pending != null) pending.onReceiveValue(null);
                pending = result;
                Intent select = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE);
                select.setType("*/*");
                select.putExtra(Intent.EXTRA_LOCAL_ONLY, true);
                try { startActivityForResult(select, PICK); }
                catch (RuntimeException denied) { pending.onReceiveValue(null); pending = null; }
                return true;
            }
        });
        if (android.os.Build.VERSION.SDK_INT >= 30) web.setOnApplyWindowInsetsListener(new android.view.View.OnApplyWindowInsetsListener() {
            @Override public android.view.WindowInsets onApplyWindowInsets(android.view.View view, android.view.WindowInsets insets) {
                android.graphics.Insets i = insets.getInsets(android.view.WindowInsets.Type.systemBars());
                view.setPadding(i.left, i.top, i.right, i.bottom);
                return insets;
            }
        });
        setContentView(web);
        web.loadUrl(PAGE);
    }
    @Override protected void onActivityResult(int request, int code, Intent data) {
        super.onActivityResult(request, code, data);
        if (request != PICK || pending == null) return;
        Uri uri = data == null ? null : data.getData();
        pending.onReceiveValue(code == Activity.RESULT_OK && uri != null &&
            "content".equals(uri.getScheme()) ? new Uri[]{uri} : null);
        pending = null;
    }
    @Override protected void onDestroy() {
        if (pending != null) { pending.onReceiveValue(null); pending = null; }
        if (web != null) { setContentView(new android.widget.FrameLayout(this)); web.destroy(); }
        super.onDestroy();
    }
}
