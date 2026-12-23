# Shellagram offline Android release hold

## Verified historical baseline

The only published Android APK preceding SUR is the deliberately separate, offline JSON viewer
(`com.shellagram.offline.viewer`, versionCode 1, [preview source 5821799163](https://github.com/marcusdhaynes/Shellagram/tree/5821799163a9243a8fa97a34301b4fc03902b05d/android-viewer)).
Its build generated a disposable debug key, removed its temporary directory, and did not retain
a permanent signing identity. It was explicitly not an in-place update build. The published
asset digest is `1865a34841ebc918e68436bcfe20c200b60cc70e5f89caa3febc29642c1b721e`.

The preview's origin is `https://shellagram.invalid/viewer`. It exposes no native bridge, has no
INTERNET permission, blocks WebView network loads and off-origin navigation, and selects exactly
one local file through ACTION_OPEN_DOCUMENT with EXTRA_LOCAL_ONLY. Only the explicit consent
preference persists. It accepts a selected Telegram Desktop JSON export (16 MiB cap), does not
log in, fetch attachments, sync, extract account sessions, or provide a new archive export action.
Revoking authorization clears the in-memory view. The user's original selected JSON stays intact.

The generic SUR candidate is `com.somniel.shellagram.android` and is **not** the above package
or offline viewer. It has no consent-only local file chooser and is not safe to publish as a
replacement. Do not claim that installing it migrates the preview's app data.

## Approval and secure signer provisioning path

No new identity, signing key, public release, account connection, or migration is performed by
this branch. Obtain the owner's explicit approval of the **exact** new permanent package first.
If the user needs the original debug-signed package to update in place, its original private
key would be required. That key was not retained; neither a new signer nor restore-by-copy can
be advertised as a compatible update. Keep the old preview and selected external JSON untouched.

For a new approved permanent package, use an owner-approved GitHub-hosted, one-time,
protected-environment bootstrap (not a shell on any user or agent device):
1. Owner authorizes the exact repo/package, approves the protected deployment, and provisions a
   strong random store password in the repository's Actions secrets
   (`SHELLAGRAM_ANDROID_STORE_PASSWORD` and matching `SHELLAGRAM_ANDROID_KEY_PASSWORD`).
   Choose a fixed app-specific alias, save `SHELLAGRAM_ANDROID_KEY_ALIAS`, and approve
   `SHELLAGRAM_ANDROID_APPROVED_PACKAGE` as a repository variable.
2. If automation writes the new Actions secret, use a temporary narrowly scoped, owner-approved
   repository Secrets read/write credential in the protected environment, **not** the default
   job token. Check via the GitHub API that the key secret does not already exist; if it exists,
   stop without generating or replacing it. Do not inspect or print the credential.
3. With shell tracing disabled, generate a permanent RSA 4096 signing key only on that isolated
   GitHub-hosted runner in a restrictive temporary directory. Upload its base64 encoding directly
   via encrypted GitHub Actions secret storage under `SHELLAGRAM_ANDROID_KEYSTORE_B64`
   using stdin, not values in command lines, logs, artifacts, repos, or chat. The temporary
   directory is deleted on all exits. Keep the password/alias secrets provisioned before key
   generation so a successful keystore upload remains usable even if pin registration fails.
4. Obtain the certificate SHA-256 digest (public certificate fingerprint only) and register
   `SHELLAGRAM_ANDROID_CERT_SHA256` as a repository variable after checking it. An interrupted
   bootstrap must never rotate an already-provisioned key. Remove the temporary write credential.
5. Subsequent builds may read the permanent secret only for signing inside GitHub Actions;
   require saved package and fingerprint, v2/v3 signature and alignment, and the offline
   emulator qualification before any public link is considered. An unapproved ID, missing
   signer, missing pin, or failed parity is a hard failure.

The baseline qualification is deliberately offline. A future native content updater, if
independently authorized, must have its own tightly scoped manifest/signature/API review:
no WebView network, no account/session data, no file uploads, verify signed manifests and
content digests before rendering, preserve the local consent boundary, and roll back safely.
A network-enabled updater is not proven by this offline fixture.

## Exact emulator qualification

`sur/android/qualify-offline-viewer.sh` installs the signed candidate on an isolated emulator,
turns off Wi-Fi/data, and uses a known synthetic JSON file (no user archive). It checks package and
no INTERNET permission, denial-first explicit consent, the Android document picker, one known
synthetic conversation and message, selected file display, revocation clearing the in-memory
view, and exact external file preservation. The preview does not implement exporting; preserve
the existing input file, and require a separate product request before adding export behavior.
The current generic SUR shell is expected to fail; this test is staged, not a passing claim.
