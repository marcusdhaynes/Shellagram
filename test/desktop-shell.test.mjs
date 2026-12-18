import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const source=fs.readFileSync(new URL('../desktop/main.cjs',import.meta.url),'utf8');
test('desktop launcher parses and uses official Telegram origin',()=>{assert.doesNotThrow(()=>new vm.Script(source));assert.match(source,/https:\/\/web\.telegram\.org\/k\//);assert.doesNotMatch(source,/oauth\.telegram\.org/);});
test('desktop views are isolated and archive network access is denied',()=>{assert.match(source,/sandbox:true/);assert.match(source,/contextIsolation:true/);assert.match(source,/nodeIntegration:false/);assert.match(source,/webSecurity:true/);assert.match(source,/persist:shellagram-official-telegram/);assert.match(source,/shellagram-local-reader/);assert.match(source,/archiveSession\.webRequest\.onBeforeRequest/);assert.doesNotMatch(source,/\b(?:executeJavaScript|ipcMain|ipcRenderer|debugger\.attach|cookies\.get)\b/);});
