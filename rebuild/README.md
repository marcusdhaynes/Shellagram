# Shellagram server rebuild (qualification candidate)
This backend requires an explicitly authorized, server-created Telegram MTProto client session. Existing Telegram website/device cookies or session exports are not accepted. BotFather/Somniel Login proves app identity; it does not grant messaging access. QR consent in an official Telegram app grants separate messaging authorization. If Telegram requests 2FA, the password is sent once to the same-origin TLS backend and only retained transiently during the official API exchange. The user's linked verified Telegram numeric account ID must match the authorized session when available.

## Run
Node >=22.13. Set PUBLIC_ORIGIN to the exact dedicated HTTPS host, create a private persistent volume for DB_PATH, set SESSION_KEY to an independently generated base64 32-byte random key (persist outside the volume), TELEGRAM_API_ID/HASH from a registered Telegram developer application, and AUTH_MODULE=./somniel-auth.mjs. No runtime config secrets belong in the repository. Build with Dockerfile and mount /data for SQLite, use a trusted TLS reverse proxy that forwards only the exact host. Serve the frontend from public/ on the same origin. No shared GitHub Pages browser origin or third-party client scripts. Deploy a single instance with private volume; horizontal replication requires shared locks and durable session coordination. Back up the encrypted SQLite file using the SQLite backup interface, alongside separately secured key. Loss of key requires fresh authorized login. Do not expose port 3000 publicly. Logs must not contain credentials/request bodies.

The auth integration delegates /api/login and /auth/* to a server-verifying Somniel handler. issueSession(user) creates a twelve-hour browser cookie with stable account owner ID. An optional revalidateSession hook can validate user identity per request; if unavailable, browser authorization is bounded by twelve hours, not upstream immediate revocation. Logout clears the browser cookie only. Telegram Disconnect performs official remote revocation before deleting stored access; if remote revocation cannot be confirmed, return a retry error and advise Telegram Devices settings. New browser sessions on the same Somniel account see the linked Telegram authorization without rescanning after completion. Pending QR flows are bound to the initiating authenticated browser cookie, canceled on logout or expiry. The encrypted pending MTProto client state is saved before displaying each QR and before importing a migrated DC token. Late success after cancellation is rejected and revoked; failed or interrupted remote revocation retains encrypted pending state for cleanup after expiration and restart. If Telegram cannot be reached, cleanup remains pending and the user may revoke the device directly in Telegram.

## Verification / limitations
npm test runs synthetic local HTTP integration tests with a mock adapter, including encrypted SQLite persistence and second browser. No production credentials, real account, actual Telegram QR acceptance, or tablet/laptop physical test used. Actual MTProto adapter uses pinned teleproto 1.237.1, the maintained fork recommended by GramJS upstream. npm audit --omit=dev returned zero known vulnerabilities at build time; this is not a complete security audit. The import, constructor, and required method availability are checked locally; real MTProto network behavior and DC migration remain unqualified. Telegram API terms and account limitations apply, including device-local Secret Chats, protected/no-forward media, self-destructing media and paid media; this backend never circumvents restrictions. Messages and search use server-owned opaque, expiring handles. Media is streamed in bounded 256 KiB chunks, honors a single HTTP range and backpressure, caps at 4 GiB and 15 minutes, and checks fresh message and chat restrictions before retrieval. Video seek and real massive-attachment streaming remain unqualified. Search global/all category availability and pagination depend on Telegram APIs and are unverified live. Protected chat membership and media authorization are checked on retrieval. No sending/impersonation, no external telemetry. No guarantee of uninterrupted authorization if user revokes the Telegram device, server credentials expire, or Telegram declines third-party client.

## Canonical Somniel integration and deployment
The new BFF uses the actual canonical provider allowlist at runtime, PKCE verifier
kept server-side, one-time path-bound random OAuth state, HttpOnly Secure
SameSite login cookies, and verified upstream /auth/v1/user identity only.
Provider access/refresh tokens are not exposed to the browser or stored.
Email login currently disabled by central panel policy and is denied by default
in this adapter. New provider toggles are picked up dynamically; no change to
Somniel or BotFather is required beyond the single scoped callback allowance.
The default branch's current static app and existing BotFather handler are
not part of this qualification candidate. See deploy/DEPLOYMENT.md for
app-specific infrastructure and mandatory production acceptance.

## Private tablet access
An explicitly authenticated and connected Somniel owner may generate a random 96-bit, 16-character
private passphrase from Account. Enter that code on a fresh browser at the normal
Shellagram site. Existing 24-character codes also work. The passphrase is never stored in plaintext, never passed in a URL,
and is only displayed once to the authenticated owner. It permits read-only
access to the owner's linked Telegram cloud account, not connection management,
and remains valid until revoked, rotated, Telegram disconnected, or the linked
session changes. Browser sessions last 12 hours. No code is created by default.
Keep the code private: anyone holding it may read the authorized cloud data.
