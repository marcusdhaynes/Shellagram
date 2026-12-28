# Owner authorization release

This runtime is a replacement candidate for the existing Shellagram server, not a public account-access shortcut. It uses an app-local authenticated browser, explicit official Telegram QR and optional official two-step verification, verified Telegram account identity, encrypted separate storage, and current same-owner authorization for existing chat, calendar, search and media routes. Legacy passphrase and vault paths are not available in the owner runtime.

The OIDC source-app assertion is signed by a separate project-local opt-in authority: it cannot carry access tokens, refresh tokens, Telegram credentials or messages. The official QR result remains encrypted but inactive until the original app refreshes its own login and returns with a matching one-time proof. An abandoned connection is remotely revoked by cleanup. Normal direct Shellagram sign-in has its own owner authorization path.

Deploy configuration (no secrets in source):
- PUBLIC_ORIGIN exact production HTTPS origin; SOMNIEL_PROJECT_URL and SOMNIEL_PUBLISHABLE_KEY are the existing public auth configuration.
- OWNER_DATA_DIR separate persistent volume; OWNER_IDENTITY_KEY, OWNER_CONNECTION_KEY and OWNER_BROWSER_KEY independent 32-byte base64 keys.
- OWNER_INTENT_EDGE_PUBLIC_JWK public P-256 verifier for the dedicated same-project authority; only that authority holds the private key.
- OWNER_INTENT_CLIENTS_JSON exact app IDs and original HTTPS callbacks; each must match the reviewed source-app release.
- TELEGRAM_API_ID and TELEGRAM_API_HASH existing application developer configuration.

Run owner runtime against disposable test identities all the way through provider login, consent, same-owner browser and revoke before exposing the new source-app checkbox. Keep existing service and data as rollback. No wider database permissions, shared sign-in changes, public message viewing, or legacy grant migration are necessary. The physical owner performs actual provider approval and validates it; synthetic test success is not live proof.
