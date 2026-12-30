# One-QR Somniel login (Shellagram backend + Supabase edge)

Contract: `~/workspace/somniel-login-one-qr/README.md` (frontend staged,
`ONE_QR_ENABLED=false`, `?one_qr=1` manual test). Existing Somniel-first
login + owner-intent QR flow unchanged and remains the fallback.

## Shellagram backend

`GET /sso/one-qr/start?return_to=…&state=…` — `return_to` allowlist identical
to frontend `validReturnTo()` (somniel.com + subdomains, and any app path
`/<App>/…` on exact host `marcusdhaynes.github.io`; no other host),
`state` opaque 43 chars. Page shows the single
official MTProto QR (+ official 2FA password step if Telegram asks), polls
`POST /sso/one-qr/{begin,status,password,cancel}` (HttpOnly cookie + CSRF,
origin/host checked, start rate-limited). On approval the identity is
re-verified live (`verifiedSelf`); mismatch fails closed and revokes the new
MTProto session.

Assertion: compact JWS ES256, `typ=somniel-qr-identity+jwt`,
`{iss:'https://shellagram.somniel.com', aud:'somniel-one-qr',
sub:<telegram numeric id>, telegram_id, name, username?, state, amr,
auth_time, iat, exp=iat+120, jti}`. Identity only — never MTProto
session/phone/tokens/messages. Returned via
`opener.postMessage({type:'somniel-one-qr-assertion',assertion,state},
<exact return_to origin>)`, or redirect
`return_to?one_qr_assertion=…&one_qr_state=…` when no opener.
Public key: `GET /.well-known/somniel-qr-identity-jwks.json`.

The MTProto session is staged AES-256-GCM-encrypted in `qr-login.sqlite` on
the existing owner volume (HKDF subkey of `OWNER_CONNECTION_KEY`, 10 min).
`POST /internal/one-qr/claim` (bearer `SOMNIEL_ONE_QR_CLAIM_SECRET`,
server-to-server only) adopts it as the owner connection for the uid the
edge mapped the assertion to — insert-if-absent, never overwrite; failure
revokes the staged session. Unclaimed staged/pending sessions are revoked
by cleanup.

Opt-in config (owner env file, 600): `SOMNIEL_QR_IDENTITY_PRIVATE_JWK`
(absent = routes not mounted), optional `SOMNIEL_QR_IDENTITY_KID`,
`SOMNIEL_ONE_QR_CLAIM_SECRET`.

## Supabase edge `somniel-one-qr-assertion`

Source: `~/workspace/shellagram-one-qr/edge/` (`index.ts`, `db.sql`).
`POST {assertion,state}` → `{access_token,refresh_token,expires_in}`.
Verifies signature against pinned `SOMNIEL_ONE_QR_PUBLIC_JWK` secret,
iss/aud/exp/state, consumes `jti` once
(`public.somniel_one_qr_used_jti` + RPC, service-role only), maps `sub` via
`auth.identities` `custom:telegram` `identity_data.custom_claims.id`
(verified present/numeric/distinct 2026-12-30; plain `identity_data.id` does
not exist), mints session via admin magiclink + verify, then best-effort
claims the Shellagram connection. No user creation, no synthetic email:
unknown Telegram id or no-email user ⇒ 403 ⇒ frontend falls back to
Telegram OIDC. CORS limited to somniel.com/subdomains + github.io.

## Deploy (done 2026-12-30, sessions preserved)

Backend image built from patched source, candidate recreated via
`compose.owner.yaml` with same env file, same external volume
`shellagram-owner-release-data:/data`, same gateway network/alias
`shellagram-owner`; Caddy/gateway (shared-origin) untouched. DB objects
applied, edge secrets set, function deployed `verify_jwt=false`
(frontend sends publishable apikey only). Rollback: previous image/env
backup, or remove `SOMNIEL_QR_IDENTITY_PRIVATE_JWK`; edge can be deleted
without affecting OIDC login. Frontend flag flip is a separate step after
Marcus's `?one_qr=1` scan test.

## 2026-12-30 fix: no second QR, ever

Marcus's scan succeeded (MTProto approved, assertion minted, session
staged) but sign-in did not complete and the Telegram OIDC QR appeared
as a second QR. Root cause: the edge function's CORS preflight returned
a JSON body with status 204, which throws in the Fetch spec, so
preflight returned 500 and the browser never sent the exchange POST
(jti never consumed, staged session never claimed).

Fixes: edge v2 returns `204` with a null body, stage-only logs,
`{username, connected}` in the success response, custom app domains in
CORS, assertion window 300 s. Panel v1.8.0 never auto-starts Telegram
OIDC after a one-QR attempt (failure = retry message; standard sign-in
is the explicit unchecked choice) and shows a "Logged in as @username"
indicator on every app/origin with a shared session. The single
Telegram QR + Stay Logged In authorizes both halves: Somniel session
and Shellagram connection adoption in the same exchange; if already
connected, the just-scanned session is revoked instead of forgotten.
Edge source is now tracked at `rebuild/edge/`.
