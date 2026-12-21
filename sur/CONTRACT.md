# Bundle / container bridge contract (SUR schema-2, Shellagram)
One universal bundle: `sur/stable.json` (signed, published last) + `sur/objects/<sha256>`
raw content-addressed files; gzip HTTP transport only; ETag/304; signOrReuse so
unchanged interface = byte-identical manifest. Fields/validation: shared/sur.mjs
(schemaVersion 2, files[{path,kind,sha256,sizeBytes}], blobBaseUrl, bridge{min,max},
health{timeoutMs,requiredChecks}, rollout, buildNumber floor, UTC dates, unknown=reject).
Key: somniel-sur-2026-1 ECDSA P-256 DER, public pinned in every container, never fetched.

Container duties: launch/resume check only (6h throttle, persisted backoff, no background),
signature-before-trust, delta objects, hash verify, slot+.complete last, provisional one
boot, health (DOM ready + body/#root rendered; no app global - weaker than Pheme, no web change) within manifest timeout else rollback+quarantine,
bundled releaseId/build stamp, serve slot else bundled, native no-op sw.js, remote APIs never bundled, metered >2MB defer / >25MB never silent.
Bundle duties: no native code, bridge v1 only, entrypoint index.html, no update ribbon
(silent), ?sur-tv=1 = TV/controller layout hook. Web: flag-off no-op, separate entry.
iOS exception: content-only under Apple 2.5.2 (see ios/).
