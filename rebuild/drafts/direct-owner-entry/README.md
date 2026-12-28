# Shellagram direct Somniel entry — HOLD, not connected to production

This draft investigates the actual deployed source at 20885396453c57219ea7a38608b94de83bd72934, superseding neither its app nor its authorized live records. The production Shellagram already has a canonical Somniel Login at /api/login and /auth/login. The alternative legacy private access form and /api/access/unlock can create a browser session without that identity. That legacy path cannot qualify a same-account owner browser.

## What existing source establishes, and what it does not

- The existing /api/telegram/connect requires explicit consent and completes official Telegram QR authorization (including required 2FA), then saves a session under the signed-in Somniel UUID.
- However, numeric account matching is conditional on the current user having a verified explicit Telegram ID. Telegram OIDC may supply only an opaque subject. A successful legacy QR in that case does not prove the QR account matches the OIDC Telegram owner.
- Generic Store.promote can also activate the legacy vault/phone-derived path, and the legacy database rows lack a mandatory separately qualified owner-only provenance record. /api/me reports connected by row existence, not current independently verified exact account/liveness. Ordinary withAccount invokes Telegram GetState but does not compare verifiedSelf to a mandatory verified provider ID on every access. The deployed Somniel auth module does not supply revalidateSession.
- Therefore source-only inspection cannot qualify any particular existing row. Do not inspect real private data, transfer legacy credentials, or promote existing rows. The new view uses only an independent, already explicitly consented owner_connections record from the prior owner-only service.

## Separate owner entry

The draft openOwnerEntry handler is deliberately **not mounted**. Opening its own root requires its own verified canonical Somniel Login session and otherwise returns directly to the existing login UI. The new explicit owner-only auth handler uses the same normal provider policy, same exact HTTPS callback/state/PKCE exchange, and same canonical panel. The default createSomnielAuthHandler behavior is unchanged.

Only its own freshly exchanged provider refresh credential is stored encrypted on the server, with exact asymmetric JWT issuer, audience, session_id, verified /user subject, and explicit numeric Telegram identity mapping. No refresh/access token is forwarded across apps. A separate encrypted opaque browser cookie binds the entry to this verified authority and each entry rechecks its current session. Logout erases only this local owner browser and authority context, not other apps.

For an independently approved still-valid connection, ownerStatus rechecks the live identity and actual Telegram MTProto self ID and status. Exact same-owner access can be reused without another QR. Missing explicit numeric mapping, no independent owner connection, mismatch, revocation, or unavailable verification returns disconnected. No new grant is issued from the login, checkbox, legacy code or row.

The account page has an explicit CSRF-bound same-origin revoke form. The separately authenticated private owner revoke operation revalidates exact owner, compares live Telegram self ID, performs actual remote disconnect or confirms already-expired authorization, and atomically deletes only the matching independent record. Uncertain failures do not delete or silently replace a connection.

This is a *status and revocation* entry, not a deployed or complete viewer. Legacy session, passphrase/vault/phone access and message/data routes are absent; the full owner-only viewer still needs qualified app-local read and media authorization. No real account data or credentials were used in tests.

## Return to originating app

Somniel PR #52 implements the optional direct-app authorization intent and one-use status return to the exact registered original app callback; it does not redirect the user to Shellagram on normal originating-app login. That branch's authority endpoint and real session/provider mapping remain unqualified. This Shellagram entry separately requires the same owner's authenticated browser context when viewing the app. A status return, checkbox, or generic cross-app login result is never sufficient to create a Shellagram browser session. A currently valid official owner grant needs no new QR when that owner opens Shellagram and authenticates with the same verified Somniel account.

For a wider live app rollout, first qualify real provider identity mapping and the independently scoped owner authority and official owner QR/2FA; implement the confined same-project authority and private service routes; register exact app callbacks; preserve existing app-specific provider identity and authorization; confirm cancellation/revoke, ordinary sign-in, restart, and cross-account denials. The owner-only entry is not enabled merely by deploying a checkbox, and no new provider or shared database permissions are assumed.

Synthetic qualification: test/direct-owner-entry.test.mjs runs the actual canonical login callback, signed mock identity JWT and encrypted refreshed session, independently approved owner service, and owner-only HTTP view. Positive reuse skips new QR; missing/mismatched/revoked identities and Telegram ownership fail closed; old routes/cookies denied; explicit owner revoke and malformed input rejected.
