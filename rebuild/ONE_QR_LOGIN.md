# One-QR Somniel login (Shellagram backend + Supabase edge)

Contract: `~/workspace/somniel-login-one-qr/README.md` (frontend staged,
`ONE_QR_ENABLED=false`, `?one_qr=1` manual test). Existing Somniel-first
login + owner-intent QR flow unchanged and remains the fallback.

## Shellagram backend

`GET /sso/one-qr/start?return_to=…&state=…` — `return_to` allowlist identical
to frontend `validReturnTo()` (somniel.com + subdomains, github.io
`/Somniel/somniel-login/`), `state` opaque 43 chars. Page shows the single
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
