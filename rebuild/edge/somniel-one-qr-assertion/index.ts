// Somniel one-QR assertion exchange.
// POST {assertion, state} -> {access_token, refresh_token, expires_in}
//
// Verifies a Shellagram-signed MTProto-QR identity assertion
// ({iss:'https://shellagram.somniel.com', aud:'somniel-one-qr',
//   sub:<telegram numeric id>, state, iat, exp, jti, name?, username?}),
// consumes its jti exactly once, maps the Telegram id to the existing
// custom:telegram Somniel user (identity_data.custom_claims.id), and
// mints a normal Supabase session server-side via admin magiclink +
// verify. Any doubt => non-200 and the frontend falls back to the
// previous custom:telegram OIDC flow. Users with no email on file
// cannot be minted this way and also fall back (no synthetic emails,
// no account creation here).
//
// Secrets: SOMNIEL_ONE_QR_PUBLIC_JWK (pinned Shellagram verifier key),
// SOMNIEL_ONE_QR_CLAIM_SECRET (shared with Shellagram claim endpoint).
// SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY / SUPABASE_ANON_KEY are the
// platform-provided values. Service role never leaves this function.

const ISSUER = 'https://shellagram.somniel.com';
const AUDIENCE = 'somniel-one-qr';
const SUPABASE_URL = Deno.env.get('SUPABASE_URL') ?? '';
const SERVICE_KEY = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '';
const ANON_KEY = Deno.env.get('SUPABASE_ANON_KEY') ?? '';

function corsOrigin(req: Request): string | null {
  const origin = req.headers.get('origin') ?? '';
  let url: URL;
  try { url = new URL(origin); } catch { return null; }
  if (url.protocol !== 'https:' || url.origin !== origin) return null;
  const host = url.hostname.toLowerCase();
  if (host === 'somniel.com' || host === 'www.somniel.com' ||
      /^[a-z0-9-]+\.somniel\.com$/.test(host) ||
      host === 'marcusdhaynes.github.io' ||
      // Somniel apps on their own domains (exact hosts only).
      ['seneternal.com','www.seneternal.com','marmaladeum.com','www.marmaladeum.com',
       'calliopen.com','www.calliopen.com','plutrade.com','www.plutrade.com'].includes(host)) return origin;
  return null;
}
function json(status: number, body: unknown, origin: string | null): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      ...(origin ? {
        'Access-Control-Allow-Origin': origin,
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
        'Access-Control-Allow-Headers': 'apikey, authorization, content-type',
        'Vary': 'Origin',
      } : {}),
    },
  });
}
// Stage-only diagnostics: never log assertions, tokens, ids or emails.
const logStage = (stage: string) => { try { console.log(JSON.stringify({fn: 'somniel-one-qr-assertion', stage})); } catch {} };
const fail = (origin: string | null, stage = 'rejected') => { logStage(stage); return json(403, {error: 'one-qr assertion rejected'}, origin); };

function b64uToBytes(s: string): Uint8Array {
  const b64 = s.replaceAll('-', '+').replaceAll('_', '/').padEnd(Math.ceil(s.length / 4) * 4, '=');
  const bin = atob(b64);
  return Uint8Array.from(bin, c => c.charCodeAt(0));
}
async function sha256Hex(s: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
}
async function rpc(name: string, args: Record<string, unknown>): Promise<unknown> {
  const res = await fetch(`${SUPABASE_URL}/rest/v1/rpc/${name}`, {
    method: 'POST',
    headers: {
      apikey: SERVICE_KEY,
      Authorization: `Bearer ${SERVICE_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(args),
  });
  if (!res.ok) throw new Error('rpc failed');
  return await res.json();
}

Deno.serve(async (req: Request) => {
  const origin = corsOrigin(req);
  if (req.method === 'OPTIONS') {
    if (!origin) return fail(null, 'preflight_origin');
    logStage('preflight_ok');
    return new Response(null, {
      status: 204,
      headers: {
        'Access-Control-Allow-Origin': origin,
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
        'Access-Control-Allow-Headers': 'apikey, authorization, content-type',
        'Access-Control-Max-Age': '600',
        'Vary': 'Origin',
        'Cache-Control': 'no-store',
      },
    });
  }
  try {
    if (req.method !== 'POST' || !origin || !SUPABASE_URL || !SERVICE_KEY) return fail(origin, 'bad_request');
    const publicJwkRaw = Deno.env.get('SOMNIEL_ONE_QR_PUBLIC_JWK');
    if (!publicJwkRaw) return fail(origin, 'no_public_key');
    const text = await req.text();
    if (text.length > 8192) return fail(origin, 'too_large');
    const body = JSON.parse(text);
    const assertion = body?.assertion, state = body?.state;
    if (typeof assertion !== 'string' || assertion.length > 4096 ||
        typeof state !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(state) ||
        Object.keys(body).sort().join(',') !== 'assertion,state') return fail(origin, 'bad_body');

    const parts = assertion.split('.');
    if (parts.length !== 3 || parts.some(p => !/^[A-Za-z0-9_-]+$/.test(p))) return fail(origin, 'bad_assertion_shape');
    const header = JSON.parse(new TextDecoder().decode(b64uToBytes(parts[0])));
    const claims = JSON.parse(new TextDecoder().decode(b64uToBytes(parts[1])));
    const publicJwk = JSON.parse(publicJwkRaw);
    if (header?.alg !== 'ES256' || header?.typ !== 'somniel-qr-identity+jwt' ||
        typeof header?.kid !== 'string' || header.kid !== publicJwk.kid ||
        publicJwk.kty !== 'EC' || publicJwk.crv !== 'P-256' || publicJwk.d !== undefined) return fail(origin, 'kid_mismatch');

    const key = await crypto.subtle.importKey('jwk', publicJwk,
      {name: 'ECDSA', namedCurve: 'P-256'}, false, ['verify']);
    const verified = await crypto.subtle.verify(
      {name: 'ECDSA', hash: 'SHA-256'}, key,
      b64uToBytes(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1]));
    if (!verified) return fail(origin, 'bad_signature');

    const now = Math.floor(Date.now() / 1000);
    if (claims?.iss !== ISSUER || claims?.aud !== AUDIENCE ||
        typeof claims?.sub !== 'string' || !/^[1-9][0-9]{0,23}$/.test(claims.sub) ||
        claims.telegram_id !== claims.sub || claims.state !== state ||
        !Number.isSafeInteger(claims.iat) || claims.iat > now + 30 ||
        claims.exp - claims.iat < 60 || claims.exp - claims.iat > 300 || claims.exp <= now ||
        typeof claims.jti !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(claims.jti)) return fail(origin, 'bad_claims');

    // Single-use jti, consumed before any session work.
    const consumed = await rpc('somniel_one_qr_consume_jti', {
      p_jti_hash: await sha256Hex(claims.jti),
      p_expires: new Date(claims.exp * 1000).toISOString(),
    });
    if (consumed !== true) return fail(origin, 'jti_replay_or_expired');

    // Map to the existing custom:telegram user; never create here.
    const found = await rpc('somniel_one_qr_find_user', {p_telegram_id: claims.sub});
    const row = Array.isArray(found) && found.length === 1 ? found[0] : null;
    if (!row?.user_id || typeof row.email !== 'string' || !row.email) return fail(origin, 'no_mapped_user');

    // Mint a session: admin magiclink token, exchanged immediately.
    const linkRes = await fetch(`${SUPABASE_URL}/auth/v1/admin/generate_link`, {
      method: 'POST',
      headers: {
        apikey: SERVICE_KEY,
        Authorization: `Bearer ${SERVICE_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({type: 'magiclink', email: row.email}),
    });
    if (!linkRes.ok) return fail(origin, 'magiclink_failed');
    const link = await linkRes.json();
    const tokenHash = link?.hashed_token ?? link?.properties?.hashed_token;
    if (typeof tokenHash !== 'string' || !tokenHash) return fail(origin, 'magiclink_no_token');

    const verifyRes = await fetch(`${SUPABASE_URL}/auth/v1/verify`, {
      method: 'POST',
      headers: {apikey: ANON_KEY || SERVICE_KEY, 'Content-Type': 'application/json'},
      body: JSON.stringify({type: 'magiclink', token_hash: tokenHash}),
    });
    if (!verifyRes.ok) return fail(origin, 'verify_failed');
    const session = await verifyRes.json();
    if (!session?.access_token || !session?.refresh_token ||
        !Number.isFinite(session.expires_in) || session.expires_in <= 0 ||
        session.user?.id !== row.user_id) return fail(origin, 'session_mismatch');

    // Best-effort: adopt the staged MTProto session as this user's
    // Shellagram owner connection (the "also connect Shellagram" half).
    // Login success never depends on it.
    // Somniel username for the panel's logged-in indicator (@username).
    let username: string | null = null;
    try {
      const uRes = await fetch(
        `${SUPABASE_URL}/rest/v1/somniel_usernames?user_id=eq.${encodeURIComponent(row.user_id)}&select=username`,
        {headers: {apikey: SERVICE_KEY, Authorization: `Bearer ${SERVICE_KEY}`},
         signal: AbortSignal.timeout(5000)});
      if (uRes.ok) {
        const rows = await uRes.json();
        const u = Array.isArray(rows) ? rows[0]?.username : null;
        if (typeof u === 'string' && /^[a-z0-9_]{3,24}$/.test(u)) username = u;
      }
    } catch { /* indicator falls back to a stored username */ }

    // The single Telegram QR + Stay Logged In authorizes BOTH the
    // Somniel session (above) and adopting the staged MTProto session
    // as the Shellagram connection (here). No second QR is ever shown
    // for the second half.
    let connected = false;
    const claimSecret = Deno.env.get('SOMNIEL_ONE_QR_CLAIM_SECRET');
    if (claimSecret) {
      try {
        const claimRes = await fetch(`${ISSUER}/internal/one-qr/claim`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${claimSecret}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({jti: claims.jti, uid: row.user_id, telegramId: claims.sub}),
          signal: AbortSignal.timeout(10000),
        });
        if (claimRes.ok) connected = (await claimRes.json())?.connected === true;
      } catch { /* staged session expires and is revoked server-side */ }
    }
    logStage(connected ? 'success_connected' : 'success_login_only');

    return json(200, {
      access_token: session.access_token,
      refresh_token: session.refresh_token,
      expires_in: session.expires_in,
      ...(username ? {username} : {}),
      connected,
    }, origin);
  } catch {
    return fail(origin, 'exception');
  }
});
