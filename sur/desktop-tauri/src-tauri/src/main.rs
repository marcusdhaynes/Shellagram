#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
// Thin container: sur:// protocol serves signed slot, else bundled resources;
// APIs are remote https, never bundled.
// Tauri 2 protocol API to be confirmed at first CI compile.
mod sur;
use std::sync::Mutex;
use tauri::Manager;
fn main() {
  tauri::Builder::default()
    .setup(|app| {
      let root = app.path().app_data_dir()?.join("sur");
      // Bundle identity is embedded at compile time (single-file portable:
      // no bundled/ folder beside the exe).
      let bundled: serde_json::Value =
        serde_json::from_str(include_str!("../../bundled/bundled-release.json"))
          .unwrap_or(serde_json::json!({"releaseId":"","buildNumber":0}));
      let mut s = sur::Sur::open(root,
        bundled["releaseId"].as_str().unwrap_or(""),
        bundled["buildNumber"].as_u64().unwrap_or(0));
      s.on_boot();
      // Launch-only check on a thread; staged bundle applies next launch.
      std::thread::spawn(move || { let mut s = s; let _ = s.check(); });
      Ok(())
    })
    .register_uri_scheme_protocol("sur", |ctx, req| {
      let path = req.uri().path().trim_start_matches('/');
      let path = if path.is_empty() { "index.html" } else { path };
      let data = ctx.app_handle().path().app_data_dir().ok()
        .and_then(|d| { // newest complete slot, else bundled
          let st: serde_json::Value = std::fs::read(d.join("sur/state.json")).ok()
            .and_then(|x| serde_json::from_slice(&x).ok())?;
          let id = st.get("provisional").and_then(|v| v.as_str())
            .or_else(|| st["current"].as_str())?;
          std::fs::read(d.join("sur/slots").join(id).join(path)).ok() })
        .or_else(|| ctx.app_handle().asset_resolver().get(path.to_string()).map(|a| a.bytes.to_vec()));
      match data {
        Some(d) => tauri::http::Response::builder()
          .header("Content-Type", mime(path)).body(d).unwrap(),
        None => tauri::http::Response::builder().status(404).body(vec![]).unwrap(),
      }
    })
    .run(tauri::generate_context!())
    .expect("shellagram");
}
fn mime(p:&str)->&'static str{ if p.ends_with(".html"){"text/html"}
  else if p.ends_with(".js"){"text/javascript"} else if p.ends_with(".css"){"text/css"}
  else if p.ends_with(".json"){"application/json"} else if p.ends_with(".svg"){"image/svg+xml"}
  else {"application/octet-stream"} }
// Health: bundle calls window.__TAURI__-free beacon sur://localhost/__health_ok is
// deliberately NOT implemented as GET (spoofable by remote content). CI integration
// step: Tauri command health_ok invoked only from sur:// origin + timeout rollback
// in setup. Flagged in RESULTS as desktop TODO before ship, not faked.
static _UNUSED: Mutex<()> = Mutex::new(());
