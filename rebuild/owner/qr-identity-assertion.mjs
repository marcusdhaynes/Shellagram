/** Signed Somniel identity assertion minted from a completed official
 * MTProto QR authorization ("one-QR" login).
 *
 * This is proof that, at `auth_time`, the holder of the Telegram account
 * `telegram_id` approved Shellagram in the official Telegram app. It is
 * NOT a session: it carries no MTProto session string, phone number,
 * Supabase token, or message data. Somniel Login verifies it server-side
 * (signature via the published JWKS, iss/aud/exp, single-use `jti`, and
 * the `state` it issued) and only then finds/creates the Somniel account
 * for that Telegram identity and mints its own session.
 *
 * Wire format: compact JWS, ES256 (P-256), typ "somniel-qr-identity+jwt".
 * Claims: iss, aud ("somniel-one-qr"), sub (<telegram numeric id>), telegram_id,
 * name, username (optional), state/nonce (echoed when supplied by the
 * relying party), amr ["mtproto_qr"], auth_time, iat, exp (iat+300), jti.
 */
import {createHash, createPrivateKey, createPublicKey, randomBytes, sign as signBytes, verify as verifyBytes} from 'node:crypto';

export const QR_IDENTITY_AUDIENCE = 'somniel-one-qr';
export const QR_IDENTITY_TYP = 'somniel-qr-identity+jwt';
export const QR_IDENTITY_TTL_SECONDS = 300;

const deny = () => { throw Error('QR identity assertion unavailable'); };
const b64u = v => Buffer.from(v).toString('base64url');
const tgId = v => typeof v === 'string' && /^[1-9][0-9]{0,23}$/.test(v);
const binding = v => typeof v === 'string' && /^[A-Za-z0-9_-]{16,128}$/.test(v);

export function cleanTelegramName(v) {
  if (typeof v !== 'string') return null;
  const name = v.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 128);
  return name || null;
}
export function cleanTelegramUsername(v) {
  return typeof v === 'string' && /^[A-Za-z0-9_]{1,64}$/.test(v) ? v : null;
}

function publicJwkFrom(privateJwk, kid) {
  if (!privateJwk || privateJwk.kty !== 'EC' || privateJwk.crv !== 'P-256' ||
      typeof privateJwk.x !== 'string' || typeof privateJwk.y !== 'string' ||
      typeof privateJwk.d !== 'string') deny();
  return {kty: 'EC', crv: 'P-256', x: privateJwk.x, y: privateJwk.y, kid, use: 'sig', alg: 'ES256'};
}

/** Signer held only by the Shellagram backend. `privateJwk` comes from
 * deployment configuration (SOMNIEL_QR_IDENTITY_PRIVATE_JWK); it is never
 * written to the data volume, logged, or returned over HTTP. */
export function openQrIdentitySigner({issuer, privateJwk, kid, now = Date.now}) {
  const u = new URL(issuer);
  if (u.protocol !== 'https:' || u.origin !== issuer) deny();
  const keyId = kid || createHash('sha256').update(String(privateJwk?.x) + '.' + String(privateJwk?.y)).digest('base64url').slice(0, 22);
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(keyId)) deny();
  const publicJwk = publicJwkFrom(privateJwk, keyId);
  const privateKey = createPrivateKey({key: privateJwk, format: 'jwk'});

  function mint({telegramId, name, username, state, nonce} = {}) {
    if (!tgId(telegramId)) deny();
    if (state !== undefined && !binding(state)) deny();
    if (nonce !== undefined && !binding(nonce)) deny();
    const iat = Math.floor(now() / 1000);
    const claims = {
      iss: issuer,
      aud: QR_IDENTITY_AUDIENCE,
      sub: telegramId,
      telegram_id: telegramId,
      name: cleanTelegramName(name) || 'Telegram account',
      ...(cleanTelegramUsername(username) ? {username: cleanTelegramUsername(username)} : {}),
      ...(state !== undefined ? {state} : {}),
      ...(nonce !== undefined ? {nonce} : {}),
      amr: ['mtproto_qr'],
      auth_time: iat,
      iat,
      exp: iat + QR_IDENTITY_TTL_SECONDS,
      jti: randomBytes(32).toString('base64url'),
    };
    const header = {alg: 'ES256', typ: QR_IDENTITY_TYP, kid: keyId};
    const signingInput = b64u(JSON.stringify(header)) + '.' + b64u(JSON.stringify(claims));
    const signature = signBytes('sha256', Buffer.from(signingInput), {key: privateKey, dsaEncoding: 'ieee-p1363'});
    return Object.freeze({assertion: signingInput + '.' + signature.toString('base64url'), claims: Object.freeze(claims)});
  }

  return Object.freeze({
    mint,
    kid: keyId,
    jwks: () => ({keys: [publicJwk]}),
  });
}

/** Reference verifier for Somniel Login (server-side only). The consumer
 * MUST additionally enforce single-use `jti` and match `state`/`nonce`
 * against the values it issued for this login attempt before creating a
 * session; this helper intentionally does not keep replay state. */
export function verifyQrIdentityAssertion(assertion, {jwks, issuer, audience = QR_IDENTITY_AUDIENCE, now = Date.now} = {}) {
  if (typeof assertion !== 'string' || assertion.length > 4096 || !Array.isArray(jwks?.keys)) deny();
  const parts = assertion.split('.');
  if (parts.length !== 3 || parts.some(p => !/^[A-Za-z0-9_-]+$/.test(p))) deny();
  let header, claims;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
    claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
  } catch { deny(); }
  if (!header || header.alg !== 'ES256' || header.typ !== QR_IDENTITY_TYP || typeof header.kid !== 'string') deny();
  const jwk = jwks.keys.find(k => k?.kid === header.kid && k.kty === 'EC' && k.crv === 'P-256' && k.d === undefined);
  if (!jwk) deny();
  const ok = verifyBytes('sha256', Buffer.from(parts[0] + '.' + parts[1]),
    {key: createPublicKey({key: jwk, format: 'jwk'}), dsaEncoding: 'ieee-p1363'},
    Buffer.from(parts[2], 'base64url'));
  if (!ok) deny();
  const t = Math.floor(now() / 1000);
  if (!claims || claims.iss !== issuer || claims.aud !== audience ||
      !tgId(claims.telegram_id) || claims.sub !== claims.telegram_id ||
      typeof claims.name !== 'string' || !claims.name || claims.name.length > 128 ||
      (claims.username !== undefined && !cleanTelegramUsername(claims.username)) ||
      (claims.state !== undefined && !binding(claims.state)) ||
      (claims.nonce !== undefined && !binding(claims.nonce)) ||
      JSON.stringify(claims.amr) !== '["mtproto_qr"]' ||
      !Number.isSafeInteger(claims.iat) || claims.iat > t + 30 ||
      claims.exp - claims.iat < 60 || claims.exp - claims.iat > QR_IDENTITY_TTL_SECONDS || claims.exp <= t ||
      claims.auth_time !== claims.iat ||
      typeof claims.jti !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(claims.jti)) deny();
  return Object.freeze(claims);
}
