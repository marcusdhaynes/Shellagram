# Shellagram 006 — independent browser client

This local browser development build uses Telegram's upstream Web A source at the immutable commit 293ede7b20390d04934f4beee6304c3560bbb5d6 (GPL-3.0-or-later). It does not implement a copy of Telegram's login form, intercept account credentials, access the archive library, or connect to Shellagram's remote backend.

Requires Git, Node.js 24.15+ (24.x) or 26.x, and the corresponding npm version.

From the root of this repository:

    node client/local-client.mjs prepare

The launcher prints the location of its private local .env file. Set TELEGRAM_API_ID and TELEGRAM_API_HASH there using your own registered developer application. Do not share or commit that file. These application values are necessarily available to the upstream browser bundle; never publish the local build as a secret-bearing artifact.

    node client/local-client.mjs start

The upstream client listens only on http://127.0.0.1:1234/. Open that address in your browser. Authentication and messaging are handled by the upstream client. This is not a desktop wrapper.

The GitHub Pages backup reader remains unchanged. No automated extraction or remote device access is provided. Actual authentication, messaging, session persistence and performance must be verified with an authorized test account. This launcher has not been tested against a real Telegram account.
