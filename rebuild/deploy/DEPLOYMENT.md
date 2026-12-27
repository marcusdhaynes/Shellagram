# Dedicated Shellagram deployment checklist (candidate, not deployed)

Use a separate HTTPS origin, independent always-on service and persistent disk. Do not
serve the application or its database from the shared Somniel GitHub Pages origin
or the existing shared DreamHost webroot. Leave all other apps untouched.

1. Choose a private, access-controlled Linux host with persistent disk and
   enough memory for the application plus TLS proxy; confirm billing and capacity.
   A single 1 GiB server is a small pilot starting point, not load-test evidence.
2. Register the developer's official MTProto application at my.telegram.org.
   The owner authorizes developer registration using their own Telegram account;
   set TELEGRAM_API_ID and TELEGRAM_API_HASH only in the private server secret
   configuration. BotFather identity credentials do not grant messaging access;
   do not reuse the existing OIDC credentials. Never put authentication material
   into source control, a client bundle, remote logs, or a chat message.
3. Create a dedicated host such as shellagram.somniel.com using an app-only DNS
   record and TLS cert, leaving existing domains untouched. Append only the
   dedicated callback path pattern https://shellagram.somniel.com/auth/callback/*
   to the existing Supabase Auth allowed redirect URLs; preserve the Site URL
   and all existing redirects/provider settings. Validate the actual PKCE flow
   before enabling it for users. Shellagram serves the centrally maintained
   panel only on its unauthenticated login page.
4. On the host, install Docker/Compose and verify a current official Caddy image
   digest. Create deploy/.env (SHELLAGRAM_HOST and CADDY_IMAGE) and
   deploy/.env.runtime, mode 0600, with PUBLIC_ORIGIN set to the exact HTTPS
   origin, privately generated SESSION_KEY (32 random bytes base64), and the
   official Telegram developer credentials. Separate encrypted backup of the
   key from encrypted database backups. Set host timezone and keep system
   clock synchronized. No secret is generated in CI or committed here.
5. Restrict the firewall to HTTP/HTTPS and administrative SSH from authorized
   addresses. Don't publish the container backend's port 3000. Use
   docker compose config --quiet, then docker compose up -d --build from deploy/.
   Verify HTTPS, startup health, and exact release commit. Inspect metadata-only
   logs and ensure they do not include account content or credentials.
6. During updates, reuse the named app-owned database volume and encryption key.
   Never run compose down -v; take a consistent SQLite online backup before
   updates and test restore in isolated temporary data. Do not restore over
   a running service. Caddy keeps TLS state in its own named volume.
7. Perform the physical acceptance test: authenticated Somniel account on
   Laptop 01; explicitly approve official QR in Telegram, optional 2FA; verify
   accessible chat and authorized attachment; power laptop off; tablet signs
   into same Somniel account and proves existing linked authorization without
   extra Telegram QR; restart service with exact same encrypted volume; confirm
   a different Somniel account has no access, and explicit disconnect revokes
   only the Shellagram device. Use spare/synthetic test data if possible.
8. Stop if real authorization fails, identity claims do not match, TLS is not
   functioning, provider limits prevent a request, credentials are unavailable,
   or tests reveal cross-account exposure. Do not activate on a public URL in
   an unqualified environment.

Supabase Pro covers existing Somniel auth quotas but not an always-on MTProto
process. Current existing Shellagram static implementation stays available until
the replacement is verified. This candidate has no deployment or billing action
baked into CI.
