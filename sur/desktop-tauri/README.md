# Desktop container choice
Tauri 2, not Electron: Shellagram ships a web interface with no Node needs in-container; Electron would ship
~80-150MB Chromium per app, Tauri uses WebView2 (Windows, preinstalled Win11,
bootstrapper fallback), WKWebView (macOS), WebKitGTK (Linux) => ~5-15MB class
(UNMEASURED - no compile yet). SUR update logic is native Rust (src-tauri/src/sur.rs),
not Tauri's own updater (that replaces whole binary; SUR swaps signed web bundle).
Windows portable: CI ships raw .exe (portable, first) + NSIS. Unsigned = SmartScreen.
Linux: AppImage + DEB + RPM from same Tauri bundle; Flatpak manifest in linux/.
