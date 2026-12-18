'use strict';
const { app, BaseWindow, WebContentsView, Menu, dialog, session } = require('electron');
const { join } = require('node:path');
const { pathToFileURL } = require('node:url');
const TELEGRAM = 'https://web.telegram.org/k/';
const ARCHIVE = pathToFileURL(join(__dirname, '..', 'public', 'index.html')).href;
function isTelegram(url) { try { return new URL(url).origin === 'https://web.telegram.org'; } catch { return false; } }
function preferences(partition) { return { partition, sandbox:true, contextIsolation:true, nodeIntegration:false, nodeIntegrationInSubFrames:false, webSecurity:true, webviewTag:false, allowRunningInsecureContent:false, devTools:false }; }
// No preload, IPC, injected scripts, credential handling or data bridge.
app.enableSandbox();
app.setName('Shellagram');
let win;
function restrict(view, allow) {
  const wc = view.webContents;
  wc.on('will-navigate', (event, url) => { if (!allow(url)) event.preventDefault(); });
  wc.on('will-redirect', (event, url) => { if (!allow(url)) event.preventDefault(); });
  wc.on('will-attach-webview', event => event.preventDefault());
  wc.setWindowOpenHandler(() => ({ action:'deny' }));
}
function createWindow() {
  const telegramSession = session.fromPartition('persist:shellagram-official-telegram');
  const archiveSession = session.fromPartition('shellagram-local-reader');
  for (const s of [telegramSession, archiveSession]) {
    s.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
    s.setPermissionCheckHandler(() => false);
  }
  // Only the local archive partition gets network blocking. Telegram traffic is not inspected.
  archiveSession.webRequest.onBeforeRequest({ urls:['http://*/*','https://*/*','ws://*/*','wss://*/*'] }, (_details, cb) => cb({cancel:true}));
  win = new BaseWindow({width:1050,height:760,minWidth:460,minHeight:400,title:'Shellagram | Official Telegram client',backgroundColor:'#17212b'});
  const current = win;
  const telegram = new WebContentsView({webPreferences:preferences('persist:shellagram-official-telegram')});
  let archive = null, active = telegram;
  restrict(telegram,isTelegram);
  function show(view, title) {
    if (active !== view) { current.contentView.removeChildView(active); current.contentView.addChildView(view); active=view; }
    const [width,height] = current.getContentSize();
    view.setBounds({x:0,y:0,width,height});
    current.setTitle(title);
    view.webContents.focus();
  }
  function showTelegram() { show(telegram,'Shellagram | Official Telegram client'); }
  function showArchive() {
    if (!archive) {
      archive = new WebContentsView({webPreferences:preferences('shellagram-local-reader')});
      restrict(archive, url => url === ARCHIVE);
      archive.webContents.loadURL(ARCHIVE).catch(() => dialog.showErrorBox('Shellagram','Could not open the local archive reader.'));
    }
    show(archive,'Shellagram | Local backup library');
  }
  function connect() {
    telegram.webContents.loadURL(TELEGRAM).catch(() => {
      if (!current.isDestroyed()) dialog.showErrorBox('Telegram connection','Unable to load the official Telegram client. Check your connection and choose View > Reconnect Telegram.');
    });
  }
  const menu = Menu.buildFromTemplate([
    {label:'View',submenu:[
      {label:'Telegram',accelerator:'CmdOrCtrl+1',click:showTelegram},
      {label:'Local backup library',accelerator:'CmdOrCtrl+2',click:showArchive},
      {label:'Reconnect Telegram',click:()=>{showTelegram();connect();}},
      {type:'separator'},{role:'quit'}]},
    {label:'Edit',submenu:[{role:'undo'},{role:'redo'},{type:'separator'},{role:'cut'},{role:'copy'},{role:'paste'},{role:'selectAll'}]}
  ]);
  if (process.platform==='darwin') Menu.setApplicationMenu(menu); else current.setMenu(menu);
  current.contentView.addChildView(telegram);
  showTelegram();
  current.on('resize',()=>{const [width,height]=current.getContentSize();active.setBounds({x:0,y:0,width,height});});
  current.on('closed',()=>{for(const v of [telegram,archive]) if(v&&!v.webContents.isDestroyed())v.webContents.close();win=null;});
  connect();
}
app.whenReady().then(createWindow);
app.on('activate',()=>{if(!win)createWindow();});
app.on('window-all-closed',()=>{if(process.platform!=='darwin')app.quit();});
