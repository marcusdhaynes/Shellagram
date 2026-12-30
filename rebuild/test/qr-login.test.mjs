import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync, randomBytes} from 'node:crypto';
import {createServer, request} from 'node:http';
import {openQrIdentitySigner, verifyQrIdentityAssertion} from '../owner/qr-identity-assertion.mjs';
import {openQrLogin} from '../owner/qr-login.mjs';

const origin = 'https://shellagram.example.invalid';
const rand = () => randomBytes(32).toString('base64url');
const sleep = ms => new Promise(r => setTimeout(r, ms));

function signer(now) {
  const {privateKey} = generateKeyPairSync('ec', {namedCurve: 'P-256'});
  const privateJwk = privateKey.export({format: 'jwk'});
  return openQrIdentitySigner({issuer: origin, privateJwk, now});
}

test('assertion signs telegram id/name, verifies, and rejects tamper/expiry/wrong audience', () => {
  let clock = 1_800_000_000_000;
  const s = signer(() => clock);
  const state0 = rand(); const {assertion, claims} = s.mint({telegramId: '424242', name: 'Ada  Lovelace', username: 'ada_l', state: state0});
  assert.equal(claims.sub, '424242');
  assert.equal(claims.aud, 'somniel-one-qr');
  assert.equal(claims.exp - claims.iat, 300);
  assert.ok(!assertion.includes('session'));
  const verified = verifyQrIdentityAssertion(assertion, {jwks: s.jwks(), issuer: origin, now: () => clock});
  assert.equal(verified.telegram_id, '424242');
  assert.equal(verified.name, 'Ada Lovelace');
  assert.equal(verified.username, 'ada_l');
  // Public JWKS must not carry private material.
  assert.equal(s.jwks().keys[0].d, undefined);
  const [h, p, sig] = assertion.split('.');
  const forged = h + '.' + Buffer.from(JSON.stringify({...claims, telegram_id: '1', sub: '1'})).toString('base64url') + '.' + sig;
  assert.throws(() => verifyQrIdentityAssertion(forged, {jwks: s.jwks(), issuer: origin, now: () => clock}));
  assert.throws(() => verifyQrIdentityAssertion(assertion, {jwks: s.jwks(), issuer: origin, audience: 'other', now: () => clock}));
  clock += 301_000;
  assert.throws(() => verifyQrIdentityAssertion(assertion, {jwks: s.jwks(), issuer: origin, now: () => clock}));
  assert.throws(() => s.mint({telegramId: 'not-a-number', name: 'x'}));
});

async function fixture(t, {wrongSelf = false, password = false, adoptResult = null} = {}) {
  const s = signer(Date.now);
  let finish, revoked = [];
  const telegram = {
    configured: true,
    authorize: async ({onQR, onPassword, onPendingSession}) => {
      onPendingSession('PENDING-SYNTHETIC', Date.now() + 60000);
      onQR('data:image/png;base64,c3ludGhldGlj', Date.now() + 60000, 'PENDING-SYNTHETIC');
      if (password) { const pw = await onPassword(); assert.equal(pw, 'fixture-2fa'); }
      return new Promise(r => finish = r);
    },
    withClient: async (session, fn) => fn({session}),
    verifiedSelf: async () => ({id: wrongSelf ? '999' : '424242', name: 'Ada Lovelace', username: 'ada_l', phone: '15550001111'}),
    disconnect: async session => revoked.push(session),
    cleanupPending: async session => revoked.push(session),
  };
  const adopted = [];
  const qr = openQrLogin({origin, filename: ':memory:', key: randomBytes(32), telegram, signer: s,
    claimSecret: 'C'.repeat(43),
    adoptConnection: async v => { adopted.push(v); return adoptResult ?? (v.uid === '94b09f74-0e3c-4a20-876a-633165fed987'); }});
  const server = createServer(qr.handle);
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  t.after(async () => { await new Promise(r => server.close(r)); await qr.close(); });
  const call = (path, {method = 'POST', body, headers = {}} = {}) => new Promise((resolve, reject) => {
    const data = body === undefined ? '' : JSON.stringify(body);
    const req = request({host: '127.0.0.1', port: server.address().port, path, method,
      headers: {Host: 'shellagram.example.invalid', Origin: origin, 'Content-Type': 'application/json',
        ...(data ? {'Content-Length': Buffer.byteLength(data)} : {}), ...headers}},
      res => { let buf = ''; res.setEncoding('utf8'); res.on('data', x => buf += x);
        res.on('end', () => resolve({status: res.statusCode, headers: res.headers, body: buf, json: () => JSON.parse(buf)})); });
    req.on('error', reject); req.end(data);
  });
  return {s, qr, call, revoked, adopted,
    approve: () => finish({session: 'SYNTHETIC-MTPROTO-SESSION', account: {id: '424242', name: 'Ada Lovelace'}, verifiedPhone: '15550001111'})};
}

test('one-QR completion returns signed assertion to the starting browser only; session staged, never returned', async t => {
  const f = await fixture(t);
  const state = rand();
  const start = await f.call('/sso/one-qr/begin', {body: {state, returnTo: 'https://somniel.com/somniel-login/account/'}});
  assert.equal(start.status, 202);
  const {flowId, csrf} = start.json();
  const cookie = start.headers['set-cookie'][0].split(';')[0];
  assert.match(start.headers['set-cookie'][0], /HttpOnly; SameSite=Lax/);
  const auth = {Cookie: cookie, 'X-QR-Login-CSRF': csrf};
  let status = await f.call('/sso/one-qr/status', {body: {flowId}, headers: auth});
  assert.equal(status.json().state, 'qr');
  assert.ok(status.json().qrDataUrl.startsWith('data:image/png;base64,'));
  // A different browser / missing CSRF cannot poll the flow.
  assert.equal((await f.call('/sso/one-qr/status', {body: {flowId}, headers: {'X-QR-Login-CSRF': csrf}})).status, 403);
  assert.equal((await f.call('/sso/one-qr/status', {body: {flowId}, headers: {Cookie: cookie}})).status, 403);
  f.approve(); await sleep(20);
  status = await f.call('/sso/one-qr/status', {body: {flowId}, headers: auth});
  const done = status.json();
  assert.equal(done.state, 'complete');
  assert.deepEqual(done.telegram, {id: '424242', name: 'Ada Lovelace', username: 'ada_l'});
  assert.ok(!status.body.includes('SYNTHETIC-MTPROTO-SESSION'));
  assert.ok(!status.body.includes('15550001111'));
  const claims = verifyQrIdentityAssertion(done.assertion, {jwks: f.s.jwks(), issuer: origin});
  assert.equal(claims.state, state);
  assert.equal(claims.aud, 'somniel-one-qr');
  // JWKS endpoint is public and contains no private key.
  const jwks = await f.call('/.well-known/somniel-qr-identity-jwks.json', {method: 'GET'});
  assert.equal(jwks.status, 200);
  assert.equal(jwks.json().keys[0].d, undefined);
  // Claim endpoint: secret-authenticated, adopts exactly once.
  const claimBody = {jti: claims.jti, telegramId: '424242', uid: '94b09f74-0e3c-4a20-876a-633165fed987'};
  assert.equal((await f.call('/internal/one-qr/claim', {body: claimBody})).status, 403);
  const claimed = await f.call('/internal/one-qr/claim', {body: claimBody, headers: {Authorization: 'Bearer ' + 'C'.repeat(43)}});
  assert.deepEqual(claimed.json(), {connected: true});
  assert.equal(f.adopted[0].session, 'SYNTHETIC-MTPROTO-SESSION');
  assert.equal((await f.call('/internal/one-qr/claim', {body: claimBody, headers: {Authorization: 'Bearer ' + 'C'.repeat(43)}})).status, 403);
});

test('mismatched verified account fails closed and revokes the MTProto session; no assertion', async t => {
  const f = await fixture(t, {wrongSelf: true});
  const start = await f.call('/sso/one-qr/begin', {body: {state: rand(), returnTo: 'https://marcusdhaynes.github.io/Somniel/somniel-login/account/'}});
  const {flowId, csrf} = start.json();
  const auth = {Cookie: start.headers['set-cookie'][0].split(';')[0], 'X-QR-Login-CSRF': csrf};
  f.approve(); await sleep(20);
  const status = (await f.call('/sso/one-qr/status', {body: {flowId}, headers: auth})).json();
  assert.equal(status.state, 'failed');
  assert.equal(status.assertion, undefined);
  assert.ok(f.revoked.includes('SYNTHETIC-MTPROTO-SESSION'));
});

test('official two-step password completes the same flow; page offers existing-login fallback', async t => {
  const f = await fixture(t, {password: true});
  const page = await f.call('/sso/one-qr/start?return_to=' + encodeURIComponent('https://somniel.com/somniel-login/account/') + '&state=' + rand(), {method: 'GET'});
  assert.equal(page.status, 200);
  assert.match(page.body, /id="fallback-link"/);
  assert.match(page.body, /No second QR/);
  const startJs = await f.call('/sso/one-qr/start.js', {method: 'GET'});
  assert.equal(startJs.status, 200);
  assert.match(startJs.body, /somniel-one-qr-assertion/);
  assert.match(startJs.body, /somniel-one-qr-failed/);
  assert.match(startJs.body, /seneternal\.com/);
  assert.ok(!startJs.body.includes('return_origin'));
  assert.equal((await f.call('/sso/one-qr/start?return_to=' + encodeURIComponent('https://evil.example.invalid/') + '&state=' + rand(), {method: 'GET'})).status, 403);
  // Any app path on Marcus's GitHub Pages host is allowed (single/multi segment)…
  for (const ok of ['https://marcusdhaynes.github.io/SDGGold/', 'https://marcusdhaynes.github.io/Other/',
    'https://marcusdhaynes.github.io/SDGGold', 'https://marcusdhaynes.github.io/Somniel/somniel-login/account/',
    'https://seneternal.com/', 'https://www.marmaladeum.com/', 'https://calliopen.com/', 'https://plutrade.com/'])
    assert.equal((await f.call('/sso/one-qr/start?return_to=' + encodeURIComponent(ok) + '&state=' + rand(), {method: 'GET'})).status, 200, ok);
  // …but no other host, lookalike host, root, non-https, userinfo, or port.
  for (const bad of ['https://evil.com/', 'https://marcusdhaynes.github.io.evil.com/SDGGold/',
    'https://marcusdhaynes.github.io/', 'http://marcusdhaynes.github.io/SDGGold/',
    'https://marcusdhaynes.github.io@evil.com/SDGGold/', 'https://marcusdhaynes.github.io:8443/SDGGold/', 'https://seneternal.com.evil.com/'])
    assert.equal((await f.call('/sso/one-qr/start?return_to=' + encodeURIComponent(bad) + '&state=' + rand(), {method: 'GET'})).status, 403, bad);
  const start = await f.call('/sso/one-qr/begin', {body: {state: rand(), returnTo: 'https://www.somniel.com/somniel-login/authorize/'}});
  const {flowId, csrf} = start.json();
  const auth = {Cookie: start.headers['set-cookie'][0].split(';')[0], 'X-QR-Login-CSRF': csrf};
  await sleep(10);
  assert.equal((await f.call('/sso/one-qr/status', {body: {flowId}, headers: auth})).json().state, 'password');
  assert.equal((await f.call('/sso/one-qr/password', {body: {flowId, password: 'fixture-2fa'}, headers: auth})).status, 202);
  await sleep(10);
  f.approve(); await sleep(20);
  const done = (await f.call('/sso/one-qr/status', {body: {flowId}, headers: auth})).json();
  assert.equal(done.state, 'complete');
  assert.equal(verifyQrIdentityAssertion(done.assertion, {jwks: f.s.jwks(), issuer: origin}).telegram_id, '424242');
});

test('cancel stops the flow and late approval is not asserted', async t => {
  const f = await fixture(t);
  const start = await f.call('/sso/one-qr/begin', {body: {state: rand(), returnTo: 'https://marcusdhaynes.github.io/Somniel/somniel-login/account/'}});
  const {flowId, csrf} = start.json();
  const auth = {Cookie: start.headers['set-cookie'][0].split(';')[0], 'X-QR-Login-CSRF': csrf};
  assert.equal((await f.call('/sso/one-qr/cancel', {body: {flowId}, headers: auth})).json().state, 'cancelled');
  f.approve(); await sleep(20);
  const status = (await f.call('/sso/one-qr/status', {body: {flowId}, headers: auth})).json();
  assert.notEqual(status.state, 'complete');
  assert.equal(status.assertion, undefined);
});

test('claim when Shellagram already connected revokes the just-scanned session, still connected', async t => {
  const f = await fixture(t, {adoptResult: {connected: true, inserted: false}});
  const state = rand();
  const start = await f.call('/sso/one-qr/begin', {body: {state, returnTo: 'https://sdggold.somniel.com/'}});
  const {flowId, csrf} = start.json();
  const auth = {Cookie: start.headers['set-cookie'][0].split(';')[0], 'X-QR-Login-CSRF': csrf};
  f.approve(); await sleep(20);
  const done = (await f.call('/sso/one-qr/status', {body: {flowId}, headers: auth})).json();
  const claims = verifyQrIdentityAssertion(done.assertion, {jwks: f.s.jwks(), issuer: origin});
  const claimed = await f.call('/internal/one-qr/claim',
    {body: {jti: claims.jti, telegramId: '424242', uid: '94b09f74-0e3c-4a20-876a-633165fed987'},
     headers: {Authorization: 'Bearer ' + 'C'.repeat(43)}});
  assert.deepEqual(claimed.json(), {connected: true});
  assert.ok(f.revoked.includes('SYNTHETIC-MTPROTO-SESSION'));
});
