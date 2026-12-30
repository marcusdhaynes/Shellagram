/** One-QR Somniel login: official MTProto QR authorization with no prior
 * Somniel session. On completion the browser that started the flow receives
 * a short-lived signed identity assertion (see qr-identity-assertion.mjs)
 * for Somniel Login to verify server-side.
 *
 * Boundaries, matching the existing owner-intent flow:
 * - Additive and opt-in: mounted only when a signing key is configured.
 *   The existing Somniel-first login + owner-intent QR flow is untouched
 *   and remains the fallback (the page links to /auth/login).
 * - The MTProto session string never leaves the server. It is staged
 *   AES-256-GCM-encrypted (domain-separated subkey) for a short claim
 *   window so a later, separately authorized step can adopt it as the
 *   owner connection instead of forcing a second QR scan; unclaimed
 *   staged sessions are remotely revoked by cleanup. `claimStaged` is an
 *   in-process API only — it is not exposed over HTTP.
 * - No phone number is collected, stored, or asserted, even though the
 *   adapter can observe one. Only telegram id / name / username.
 * - Optional Telegram two-step verification uses the same official
 *   password path as the existing flow; the password is never stored,
 *   logged, or echoed.
 */
import {DatabaseSync} from 'node:sqlite';
import {createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes, timingSafeEqual} from 'node:crypto';
import {chmodSync, lstatSync, mkdirSync} from 'node:fs';
import {dirname} from 'node:path';
import {cleanTelegramName, cleanTelegramUsername} from './qr-identity-assertion.mjs';

const random = () => randomBytes(32).toString('base64url');
const hash = x => createHash('sha256').update(x).digest('hex');
const opaque = x => typeof x === 'string' && /^[A-Za-z0-9_-]{43}$/.test(x);
const binding = x => typeof x === 'string' && /^[A-Za-z0-9_-]{16,128}$/.test(x);
const tgId = x => typeof x === 'string' && /^[1-9][0-9]{0,23}$/.test(x);
const same = (a, b) => opaque(a) && opaque(b) && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const deny = () => { throw Error('QR login unavailable'); };
const COOKIE = '__Host-shellagram-one-qr';
const safeQR = x => typeof x === 'string' && /^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(x) && x.length <= 500000;
// Same allowlist as Somniel Login's validReturnTo() (one-qr.mjs):
// somniel.com + subdomains, and any app path (one or more segments) on
// Marcus's GitHub Pages host — exact host only, no other-host redirect.
export function validReturnTo(value) {
  let url; try { url = new URL(value); } catch { return false; }
  if (url.protocol !== 'https:' || url.username || url.password) return false;
  const host = url.hostname.toLowerCase();
  if (host === 'somniel.com' || host === 'www.somniel.com' || /^[a-z0-9-]+\.somniel\.com$/.test(host)) return true;
  // Somniel apps on their own domains (exact hosts only).
  if (['seneternal.com','www.seneternal.com','marmaladeum.com','www.marmaladeum.com',
       'calliopen.com','www.calliopen.com','plutrade.com','www.plutrade.com'].includes(host)) return true;
  return host === 'marcusdhaynes.github.io' && !url.port &&
    /^\/[A-Za-z0-9._~-]+(?:\/.*)?$/.test(url.pathname);
}
const json = (res, status, body) => {
  res.writeHead(status, {'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff'});
  res.end(JSON.stringify(body));
};
async function readJson(req, max) {
  if (req.headers['content-type']?.split(';')[0] !== 'application/json') deny();
  let n = 0; const parts = [];
  for await (const c of req) { n += c.length; if (n > max) deny(); parts.push(c); }
  const v = JSON.parse(Buffer.concat(parts).toString('utf8'));
  if (!v || typeof v !== 'object' || Array.isArray(v)) deny();
  return v;
}

export function openQrLogin({origin, filename, key, telegram, signer, claimSecret = null, adoptConnection = null, now = Date.now, ttlMs = 180000, stagedTtlMs = 600000}) {
  const u = new URL(origin);
  if (u.protocol !== 'https:' || u.origin !== origin || !filename ||
      !Buffer.isBuffer(key) || key.length !== 32 || !telegram?.configured ||
      !signer || typeof signer.mint !== 'function' || typeof signer.jwks !== 'function' ||
      !Number.isSafeInteger(ttlMs) || ttlMs < 30000 || ttlMs > 300000 ||
      !Number.isSafeInteger(stagedTtlMs) || stagedTtlMs < 60000 || stagedTtlMs > 3600000) deny();
  if (claimSecret !== null && !opaque(claimSecret)) deny();
  if (adoptConnection !== null && typeof adoptConnection !== 'function') deny();
  // Domain-separated staging subkey: the caller's key is never used directly.
  const stagingKey = Buffer.from(hkdfSync('sha256', key, Buffer.alloc(0), 'shellagram-qr-login-staging-v1', 32));

  if (filename !== ':memory:') {
    mkdirSync(dirname(filename), {recursive: true, mode: 0o700});
    try { if (lstatSync(filename).isSymbolicLink()) deny(); } catch (e) { if (e.code !== 'ENOENT') throw e; }
  }
  const db = new DatabaseSync(filename);
  if (filename !== ':memory:') chmodSync(filename, 0o600);
  db.exec(`PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=5000;
   CREATE TABLE IF NOT EXISTS qr_login_staged(jti TEXT PRIMARY KEY,payload TEXT NOT NULL,expires INTEGER NOT NULL) STRICT;
   CREATE TABLE IF NOT EXISTS qr_login_pending(id TEXT PRIMARY KEY,payload TEXT NOT NULL,cleanup_at INTEGER NOT NULL) STRICT;`);
  const sql = q => db.prepare(q);
  const seal = (aad, obj) => {
    const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', stagingKey, iv);
    c.setAAD(Buffer.from(aad));
    const data = Buffer.concat([c.update(JSON.stringify(obj)), c.final()]);
    return Buffer.concat([iv, c.getAuthTag(), data]).toString('base64url');
  };
  const open = (aad, payload) => {
    const b = Buffer.from(payload, 'base64url'), d = createDecipheriv('aes-256-gcm', stagingKey, b.subarray(0, 12));
    d.setAAD(Buffer.from(aad)); d.setAuthTag(b.subarray(12, 28));
    return JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString());
  };

  const flows = new Map();
  const starts = new Map(); // ip -> {n, until}
  function rateStart(ip) {
    const t = now();
    for (const [k, v] of starts) if (v.until <= t) starts.delete(k);
    if (starts.size > 2048) deny();
    let v = starts.get(ip);
    if (!v) { v = {n: 0, until: t + 60000}; starts.set(ip, v); }
    if (++v.n > 10) deny();
  }
  const pending = (f, session, expiry) => {
    if (typeof session === 'string' && session && session.length <= 32768)
      sql('INSERT INTO qr_login_pending VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload,cleanup_at=excluded.cleanup_at')
        .run(f.id, seal('qr-pending:' + f.id, {session}), Math.max(expiry || now(), f.expires) + 5000);
  };
  const clearPending = f => sql('DELETE FROM qr_login_pending WHERE id=?').run(f.id);
  async function revokePending(f, session) {
    try { await telegram.disconnect(session); clearPending(f); }
    catch { pending(f, session, now()); }
  }
  const view = f => ({
    state: f.phase, flowId: f.id, expiresAt: f.expires,
    ...(f.phase === 'qr' && f.qrExpires > now() ? {qrDataUrl: f.qr} : {}),
    ...(f.phase === 'complete' ? {assertion: f.assertion, telegram: f.telegram} : {}),
  });

  function start({state, returnTo} = {}) {
    if (!opaque(state)) deny();
    if (!validReturnTo(returnTo)) deny();
    for (const [id, f] of flows) if (f.expires <= now() && f.phase !== 'complete') flows.delete(id);
    if (flows.size >= 100) deny();
    const f = {
      id: random(), browserBinding: random(), csrf: random(), phase: 'pending',
      controller: new AbortController(), expires: now() + ttlMs,
      state, returnTo, passwordAttempts: 0,
    };
    flows.set(f.id, f);
    const abortFlow = () => {
      f.controller.abort(); f.passwordReject?.(Error('Cancelled'));
      f.passwordResolve = f.passwordReject = undefined; f.qr = undefined;
      if (f.phase !== 'complete') f.phase = 'cancelled';
    };
    f.timer = setTimeout(abortFlow, ttlMs); f.timer.unref?.();
    f.work = Promise.resolve().then(() => telegram.authorize({
      signal: f.controller.signal,
      onPendingSession: (s, e) => pending(f, s, e),
      onQR: (qr, e, s) => {
        if (s) pending(f, s, e);
        if (!f.controller.signal.aborted && safeQR(qr)) { f.phase = 'qr'; f.qr = qr; f.qrExpires = e; }
      },
      onPassword: () => {
        f.qr = undefined;
        if (f.controller.signal.aborted || f.passwordAttempts >= 3) throw Error('Official verification unavailable');
        f.phase = 'password';
        return new Promise((resolve, reject) => { f.passwordResolve = resolve; f.passwordReject = reject; });
      },
    })).then(async result => {
      f.qr = undefined;
      if (typeof result?.session !== 'string' || !result.session || result.session.length > 32768 ||
          !tgId(String(result.account?.id ?? ''))) deny();
      pending(f, result.session, now());
      try {
        if (f.controller.signal.aborted || f.expires <= now()) deny();
        // Re-verify against the live account; the QR result alone is not
        // trusted for the identity we sign.
        const self = await telegram.withClient(result.session, c => telegram.verifiedSelf(c));
        const telegramId = String(result.account.id);
        if (String(self?.id) !== telegramId || f.controller.signal.aborted || f.expires <= now()) deny();
        const name = cleanTelegramName(self.name) || cleanTelegramName(result.account.name) || 'Telegram account';
        const username = cleanTelegramUsername(self.username) || cleanTelegramUsername(result.account.username);
        const {assertion, claims} = signer.mint({telegramId, name, username, state: f.state});
        // Stage the session for a later authorized claim; it is not part
        // of the assertion and never reaches the browser.
        sql('INSERT INTO qr_login_staged VALUES(?,?,?)')
          .run(hash(claims.jti), seal('qr-stage:' + hash(claims.jti),
            {telegramId, name, ...(username ? {username} : {}), session: result.session, pendingId: f.id}),
            now() + stagedTtlMs);
        sql('UPDATE qr_login_pending SET cleanup_at=? WHERE id=?').run(now() + stagedTtlMs + 5000, f.id);
        f.assertion = assertion;
        f.telegram = {id: telegramId, name, ...(username ? {username} : {})};
        f.phase = 'complete';
        // Keep the completed flow pollable until the assertion expires,
        // then drop it (the staged session has its own longer window).
        clearTimeout(f.timer);
        f.expires = now() + 310000;
        f.timer = setTimeout(() => flows.delete(f.id), 310000); f.timer.unref?.();
      } catch {
        await revokePending(f, result.session);
        if (f.phase !== 'cancelled') f.phase = 'failed';
      }
    }).catch(() => {
      f.qr = undefined;
      if (!['cancelled', 'complete'].includes(f.phase)) f.phase = 'failed';
    }).finally(() => { f.passwordResolve = f.passwordReject = undefined; });
    return f;
  }

  function flowFor(flowId, browserBinding) {
    if (!opaque(flowId) || !opaque(browserBinding)) deny();
    const f = flows.get(flowId);
    if (!f || f.expires <= now() || !same(f.browserBinding, browserBinding)) deny();
    return f;
  }

  /** In-process only: hand the staged MTProto session to a separately
   * authorized adopter (e.g. owner-connection creation once Somniel Login
   * has mapped the assertion to a uid). Single-use; telegramId must match
   * the identity that was asserted. Not reachable over HTTP. */
  function claimStaged({jti, telegramId} = {}) {
    if (!opaque(jti) || !tgId(telegramId)) deny();
    const key = hash(jti);
    const row = sql('SELECT * FROM qr_login_staged WHERE jti=?').get(key);
    if (!row || row.expires <= now()) deny();
    const value = open('qr-stage:' + key, row.payload);
    if (value.telegramId !== telegramId) deny();
    db.exec('BEGIN IMMEDIATE');
    try {
      if (sql('DELETE FROM qr_login_staged WHERE jti=? AND payload=?').run(key, row.payload).changes !== 1) deny();
      sql('DELETE FROM qr_login_pending WHERE id=?').run(value.pendingId);
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    return Object.freeze({telegramId: value.telegramId, name: value.name, username: value.username, session: value.session});
  }

  async function cleanupExpired() {
    for (const r of sql('SELECT * FROM qr_login_staged WHERE expires<=? LIMIT 20').all(now())) {
      try {
        const v = open('qr-stage:' + r.jti, r.payload);
        await telegram.cleanupPending(v.session);
        sql('DELETE FROM qr_login_staged WHERE jti=? AND payload=?').run(r.jti, r.payload);
        sql('DELETE FROM qr_login_pending WHERE id=?').run(v.pendingId);
      } catch { /* retry next wake; nothing is granted from expired staging */ }
    }
    for (const [id, f] of flows) {
      if (f.expires <= now()) {
        f.controller.abort(); f.passwordReject?.(Error('Cancelled'));
        clearTimeout(f.timer); f.qr = undefined;
        await f.work; flows.delete(id);
      }
    }
    for (const r of sql('SELECT * FROM qr_login_pending WHERE cleanup_at<=?').all(now())) {
      try {
        const p = open('qr-pending:' + r.id, r.payload);
        await telegram.cleanupPending(p.session);
        sql('DELETE FROM qr_login_pending WHERE id=?').run(r.id);
      } catch { sql('UPDATE qr_login_pending SET cleanup_at=? WHERE id=?').run(now() + 60000, r.id); }
    }
  }

  const JS = `
const q=new URLSearchParams(location.search);
const status=document.querySelector('#status'),qr=document.querySelector('#qr'),cancel=document.querySelector('#cancel'),fallback=document.querySelector('#fallback'),fallbackLink=document.querySelector('#fallback-link'),passwordForm=document.querySelector('#password-form'),passwordInput=document.querySelector('#password');
let flowId=null,csrf=null,busy=false,closed=false,userCancelled=false;
const msg=s=>{status.textContent=s;};
// return_to was allowlisted server-side at begin; re-validate here
// before using it as a postMessage target or redirect (same allowlist
// as validReturnTo in this file / one-qr.mjs in Somniel Login).
function returnTarget(){try{const u=new URL(q.get('return_to'));if(u.protocol!=='https:'||u.username||u.password)return null;const h=u.hostname.toLowerCase();if(h==='somniel.com'||h==='www.somniel.com'||/^[a-z0-9-]+\\.somniel\\.com$/.test(h))return u;if(['seneternal.com','www.seneternal.com','marmaladeum.com','www.marmaladeum.com','calliopen.com','www.calliopen.com','plutrade.com','www.plutrade.com'].includes(h))return u;if(h==='marcusdhaynes.github.io'&&/^\\/[A-Za-z0-9._~-]+(?:\\/.*)?$/.test(u.pathname))return u;}catch{}return null;}
const ret=returnTarget();
if(ret&&fallbackLink)fallbackLink.href=ret.href;
function postToOpener(data){if(window.opener&&ret){try{window.opener.postMessage(data,ret.origin);return true;}catch{}}return false;}
// Any failure: tell the opener immediately so Somniel Login triggers
// the normal Telegram login there; with no opener, return to the
// login panel with one_qr_failed so it does the same. Never a
// dead-end page. The fallback link below also goes straight back.
function fail(text){
 if(closed)return;closed=true;qr.hidden=true;qr.removeAttribute('src');passwordForm.hidden=true;passwordInput.value='';
 msg(text+' Returning to Somniel Login…');
 if(postToOpener({type:'somniel-one-qr-failed',state:q.get('state')}))return;
 if(ret){const u=new URL(ret.href);u.searchParams.set('one_qr_failed','1');u.searchParams.set('one_qr_state',q.get('state')||'');setTimeout(()=>location.assign(u.href),1200);}
}
async function post(path,body){const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json',...(csrf?{'X-QR-Login-CSRF':csrf}:{})},body:JSON.stringify(body),cache:'no-store',credentials:'same-origin',redirect:'error'});if(!r.ok)throw Error('unavailable');return r.json();}
async function step(action='status',password){
 if(closed||busy||!flowId)return;busy=true;
 try{
  const v=await post('/sso/one-qr/'+action,{flowId,...(action==='password'?{password}:{})});
  if(v.state==='complete'&&typeof v.assertion==='string'){
   closed=true;passwordInput.value='';passwordForm.hidden=true;qr.hidden=true;qr.removeAttribute('src');
   msg('Telegram approved. Returning to Somniel Login…');
   if(postToOpener({type:'somniel-one-qr-assertion',assertion:v.assertion,state:q.get('state')}))return;
   if(ret){const u=new URL(ret.href);u.searchParams.set('one_qr_assertion',v.assertion);u.searchParams.set('one_qr_state',q.get('state')||'');location.assign(u.href);return;}
   msg('Telegram approved, but the return address was invalid. Use the standard Somniel Login below.');
   return;
  }
  passwordForm.hidden=v.state!=='password';if(passwordForm.hidden)passwordInput.value='';
  if(v.state==='qr'&&typeof v.qrDataUrl==='string'&&/^data:image\\/png;base64,[A-Za-z0-9+/=]+$/.test(v.qrDataUrl)){qr.src=v.qrDataUrl;qr.hidden=false;msg('Scan the QR code in your own official Telegram app under Settings → Devices → Link Desktop Device. Approve only if you want to sign in to Somniel with this Telegram account.');}
  else if(v.state==='password'){qr.hidden=true;qr.removeAttribute('src');msg('Telegram requires your two-step verification password. It is sent directly through the official MTProto authorization, without storing it.');}
  else if(v.state==='failed'||v.state==='cancelled'){
   if(userCancelled){closed=true;qr.hidden=true;qr.removeAttribute('src');msg('Cancelled.');if(window.opener)window.close();else if(ret)location.assign(ret.href);}
   else fail('Authorization did not complete.');
  }
  else{qr.hidden=true;qr.removeAttribute('src');msg('Waiting for official Telegram authorization…');}
 }catch{
  if(userCancelled){closed=true;msg('Cancelled.');if(window.opener)window.close();else if(ret)location.assign(ret.href);}
  else fail('Authorization could not be completed.');
 }
 finally{busy=false;if(!closed&&action!=='cancel')setTimeout(()=>step(),1800);}
}
cancel.addEventListener('click',()=>{if(!busy&&flowId){userCancelled=true;passwordInput.value='';step('cancel');}});
passwordForm.addEventListener('submit',e=>{e.preventDefault();if(!busy&&passwordInput.value){const p=passwordInput.value;passwordInput.value='';step('password',p);}});
(async()=>{try{
 const v=await post('/sso/one-qr/begin',{state:q.get('state'),returnTo:q.get('return_to')});flowId=v.flowId;csrf=v.csrf;step();
}catch{fail('QR sign-in is unavailable.');}})();
`;
  function page(res) {
    res.writeHead(200, {'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"});
    res.end('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in to Somniel with Telegram</title>' +
      '<style>body{font:16px system-ui;background:#111a2d;color:#eef4ff;text-align:center;max-width:38rem;padding:1.5rem;margin:5vh auto}img{width:min(280px,90vw);height:auto}button{padding:.7rem 1rem;margin:1rem}p{line-height:1.5}a{color:#b6d8ff}</style>' +
      '<h1>Sign in to Somniel with Telegram</h1><p>One scan does both: approve Shellagram in your own official Telegram app and you are signed in to Somniel and connected to Shellagram. No second QR. No password or phone number is stored.</p>' +
      '<p id="status" role="status">Preparing official Telegram authorization…</p><img id="qr" alt="Official Telegram login QR code" hidden><br>' +
      '<form id="password-form" hidden><label for="password">Telegram two-step verification password</label><br><input id="password" type="password" maxlength="512" autocomplete="current-password" required><button type="submit">Verify with Telegram</button></form>' +
      '<button id="cancel" type="button">Cancel</button>' +
      '<p id="fallback"><a id="fallback-link" href="#">Return to Somniel Login</a></p>' +
      '<script src="/sso/one-qr/start.js"></script></html>');
  }
  const cookieValue = req => {
    const rows = (req.headers.cookie || '').split(';').map(x => x.trim()).filter(x => x.startsWith(COOKIE + '='));
    const v = rows.length === 1 ? rows[0].slice(COOKIE.length + 1) : null;
    return opaque(v) ? v : null;
  };
  const writeCookie = (res, v, age) =>
    // __Host- prefix requires Path=/ (plus Secure, no Domain); with a
  // narrower path browsers silently drop the cookie, every status poll
  // then 403s and the page dead-ends at 'could not be completed'.
  res.setHeader('Set-Cookie', COOKIE + '=' + v + '; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=' + age);

  async function handle(req, res) {
    try {
      if (req.headers.host !== u.host) deny();
      const url = new URL(req.url, origin);
      if (url.origin !== origin || url.hash) deny();
      const path = url.pathname;
      if (path === '/.well-known/somniel-qr-identity-jwks.json') {
        if (req.method !== 'GET' || url.search) deny();
        return json(res, 200, signer.jwks());
      }
      if (path === '/sso/one-qr/start') {
        if (req.method !== 'GET') deny();
        for (const k of url.searchParams.keys()) if (!['return_to', 'state'].includes(k)) deny();
        if (!validReturnTo(url.searchParams.get('return_to'))) deny();
        if (!opaque(url.searchParams.get('state'))) deny();
        return page(res);
      }
      if (path === '/sso/one-qr/start.js') {
        if (req.method !== 'GET' || url.search) deny();
        res.writeHead(200, {'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'});
        return res.end(JS);
      }
      if (path === '/internal/one-qr/claim') {
        // Server-to-server only (Supabase Edge Function): bearer secret,
        // never a browser credential. Adopts the staged MTProto session as
        // the owner connection for the uid the assertion was mapped to.
        if (!claimSecret || !adoptConnection || req.method !== 'POST' || url.search) deny();
        const auth = req.headers.authorization || '';
        if (!auth.startsWith('Bearer ') || !same(auth.slice(7), claimSecret)) deny();
        const v = await readJson(req, 1024);
        if (Object.keys(v).sort().join(',') !== 'jti,telegramId,uid' ||
            !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v.uid || '')) deny();
        const claimed = claimStaged({jti: v.jti, telegramId: v.telegramId});
        try {
          // One QR authorized both halves: adopt this staged MTProto
          // session as the Shellagram connection. If a connection for
          // this account already exists, revoke the just-scanned
          // session instead of forgetting a live Telegram device.
          const adopted = await adoptConnection({uid: v.uid, telegramId: claimed.telegramId, session: claimed.session});
          const connected = adopted === true || adopted?.connected === true;
          const inserted = adopted === true || adopted?.inserted === true;
          if (!inserted) { try { await telegram.disconnect(claimed.session); } catch {} }
          return json(res, 200, {connected});
        } catch {
          try { await telegram.disconnect(claimed.session); } catch {}
          return json(res, 200, {connected: false});
        }
      }
      if (url.search || req.method !== 'POST' || req.headers.origin !== origin) deny();
      if (path === '/sso/one-qr/begin') {
        rateStart(req.socket.remoteAddress || 'unknown');
        const v = await readJson(req, 2048);
        if (Object.keys(v).sort().join(',') !== 'returnTo,state') deny();
        const f = start(v);
        writeCookie(res, f.browserBinding, Math.floor(ttlMs / 1000));
        return json(res, 202, {flowId: f.id, csrf: f.csrf, expiresAt: f.expires});
      }
      if (!['/sso/one-qr/status', '/sso/one-qr/password', '/sso/one-qr/cancel'].includes(path)) deny();
      const v = await readJson(req, path.endsWith('/password') ? 4096 : 256);
      const f = flowFor(v.flowId, cookieValue(req));
      if (!same(f.csrf, req.headers['x-qr-login-csrf'])) deny();
      if (path.endsWith('/status')) {
        if (Object.keys(v).join(',') !== 'flowId') deny();
        return json(res, 200, view(f));
      }
      if (path.endsWith('/cancel')) {
        if (Object.keys(v).join(',') !== 'flowId') deny();
        f.controller.abort(); f.passwordReject?.(Error('Cancelled'));
        f.passwordResolve = f.passwordReject = undefined; f.qr = undefined;
        if (f.phase !== 'complete') f.phase = 'cancelled';
        writeCookie(res, '', 0);
        return json(res, 200, {state: f.phase});
      }
      // password
      if (Object.keys(v).sort().join(',') !== 'flowId,password' ||
          typeof v.password !== 'string' || !v.password || v.password.length > 512 ||
          f.phase !== 'password' || typeof f.passwordResolve !== 'function' || f.passwordAttempts >= 3) deny();
      f.passwordAttempts++;
      const resolve = f.passwordResolve;
      f.passwordResolve = f.passwordReject = undefined; f.phase = 'pending';
      resolve(v.password);
      return json(res, 202, {state: 'pending', flowId: f.id, expiresAt: f.expires});
    } catch { return json(res, 403, {error: 'QR login unavailable'}); }
  }
  const matches = path => path === '/.well-known/somniel-qr-identity-jwks.json' ||
    path === '/internal/one-qr/claim' || path.startsWith('/sso/one-qr/');
  async function close() {
    for (const f of flows.values()) {
      f.controller.abort(); f.passwordReject?.(Error('Cancelled')); clearTimeout(f.timer);
    }
    await Promise.allSettled([...flows.values()].map(f => f.work));
    db.close();
  }
  return Object.freeze({handle, matches, cleanupExpired, claimStaged, close});
}
