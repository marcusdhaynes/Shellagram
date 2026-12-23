#!/usr/bin/env bash
set -uo pipefail
exec > >(tee /tmp/sur-android.log) 2>&1
set -e
on_exit(){ c=$?; sleep 1; if [ $c -ne 0 ]; then python3 -c "import pathlib; t=pathlib.Path('/tmp/sur-android.log').read_text(errors='ignore'); i=t.find('* What went wrong:'); seg=t[i:i+1800] if i>=0 else t[-1800:]; print('::error::'+seg.replace('%','%25').replace(chr(13),'').replace(chr(10),'%0A'))"; fi; }
trap on_exit EXIT
cd "$(dirname "$0")/../.."
# No previously transferable stable signing identity: the offline preview was debug-signed.
# Do not sign/publish a generic public-web shell as the offline viewer or silently migrate its package.
[ -n "${SHELLAGRAM_ANDROID_APPROVED_PACKAGE:-}" ] || { echo "::error::Shellagram package identity requires explicit owner approval"; exit 1; }
[ -n "${CERT_SHA256:-}" ] || { echo "::error::Shellagram permanent certificate pin not provisioned"; exit 1; }
grep -Fq "applicationId '${SHELLAGRAM_ANDROID_APPROVED_PACKAGE}'" sur/android/app/build.gradle || { echo "::error::Approved package does not match native manifest configuration"; exit 1; }
ACTIVITY=sur/android/app/src/main/java/com/somniel/shellagram/MainActivity.java
for feature in 'onShowFileChooser' 'ACTION_OPEN_DOCUMENT' 'EXTRA_LOCAL_ONLY' 'setBlockNetworkLoads(true)'; do
  grep -Fq "$feature" "$ACTIVITY" || { echo "::error::Legacy local-only viewer parity missing: $feature"; exit 1; }
done
! grep -Fq 'addJavascriptInterface' "$ACTIVITY" || { echo "::error::Unapproved JavaScript bridge"; exit 1; }
! grep -Fq 'android.permission.INTERNET' sur/android/app/src/main/AndroidManifest.xml || { echo "::error::Offline-only baseline requires no INTERNET permission"; exit 1; }
[ -n "${JAVA_HOME_17_X64:-}" ] && export JAVA_HOME="$JAVA_HOME_17_X64" && export PATH="$JAVA_HOME/bin:$PATH"
java -version
mkdir -p sur/dist && tar -xzf sur/dist/sur-bundle.tar.gz -C sur/dist
bash sur/tools/stage-interface.sh sur/dist/interface sur/android/app/src/main/assets/www
export ANDROID_HOME="${ANDROID_HOME:-$HOME/Android/Sdk}" ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-$ANDROID_HOME}"
if [ ! -d "$ANDROID_HOME/platforms/android-35" ]; then
  yes | "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" --licenses >/dev/null || true
  "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" "platform-tools" "platforms;android-35" "build-tools;35.0.0"
fi
if [ ! -x /tmp/gradle-8.9/bin/gradle ]; then
  curl -fsSL -o /tmp/gradle.zip https://services.gradle.org/distributions/gradle-8.9-bin.zip
  unzip -q /tmp/gradle.zip -d /tmp
fi
export PATH="/tmp/gradle-8.9/bin:$PATH"
gradle --version | head -8
ls "$ANDROID_HOME/platforms" || true
printf "sdk.dir=%s\n" "$ANDROID_HOME" > sur/android/local.properties
RID=$(python3 -c "import json;print(json.load(open('sur/dist/bundle/bundled-release.json'))['releaseId'])")
BLD=$(python3 -c "import json;print(json.load(open('sur/dist/bundle/bundled-release.json'))['buildNumber'])")
gradle -p sur/android assembleRelease --no-daemon -PsurVersionCode="${GITHUB_RUN_NUMBER:-1}" -PbundledReleaseId="$RID" -PbundledBuild="$BLD" > /tmp/gradle.log 2>&1 || { cat /tmp/gradle.log; python3 -c "import pathlib; t=pathlib.Path('/tmp/gradle.log').read_text(errors='ignore'); i=t.find('* What went wrong:'); seg=t[i:i+1800] if i>=0 else t[-1800:]; print('::error::'+seg.replace('%','%25').replace(chr(13),'').replace(chr(10),'%0A'))"; exit 1; }
cat /tmp/gradle.log
ls -l sur/android/app/build/outputs/apk/release/
# --- Artifact verification: green CI must mean the app is IN the APK. ---
APK=$(ls sur/android/app/build/outputs/apk/release/*.apk | head -1)
test -n "$APK"
python3 sur/tools/verify-artifact.py zip "$APK" \
  --require '^AndroidManifest\.xml$' \
  --require '^classes[0-9]*\.dex$' \
  --require '^assets/www/index\.html$' \
  --require '^assets/www/.+\.js$' \
  --require '^assets/www/.+\.js$' \
  --forbid 'server\.cjs$' \
  --forbid '^assets/www/sw\.js$'
# Identity: the APK must upgrade the existing install, so read it out of the
# built APK with aapt when the SDK provides one; only fall back to asserting
# the gradle config that produced it.
AAPT=$(ls "$ANDROID_HOME"/build-tools/*/aapt 2>/dev/null | sort | tail -1 || true)
if [ -n "$AAPT" ] && [ -x "$AAPT" ]; then
  BADGING=$("$AAPT" dump badging "$APK")
  sed -n '1,6p' <<<"$BADGING"
  grep -q "^package: name='com.somniel.shellagram.android'" <<<"$BADGING" \
    || { echo "VERIFY FAILED: APK package is not com.somniel.shellagram.android"; exit 1; }
else
  echo "aapt not found under $ANDROID_HOME/build-tools; asserting gradle config instead"
  grep -q "applicationId 'com.somniel.shellagram.android'" sur/android/app/build.gradle \
    || { echo "VERIFY FAILED: applicationId is not com.somniel.shellagram.android"; exit 1; }
fi
ls -l "$APK"
echo "VERIFY OK: $APK identity com.somniel.shellagram.android"

# --- Signed, installable APK: FAIL CLOSED. ---
# Diagnosis 2026-12-22: assembleRelease with no signingConfig emits
# app-release-unsigned.apk; Android refuses to install an unsigned APK on a
# fresh device (no existing install involved). Structure was fine
# (manifest/dex/assets verified above), minSdk 26, no native libs/ABI splits.
# So: sign with the app's existing permanent keystore, verify v2+v3 with
# apksigner --verbose, and publish ONLY the signed .apk. If the keystore or
# secrets are not provisioned, CI goes red here instead of shipping an
# uninstallable "unsigned" asset.
TOOLS=$(find "$ANDROID_HOME/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -1)
[ -x "$TOOLS/apksigner" ] && [ -x "$TOOLS/zipalign" ] || { echo "::error::apksigner/zipalign not found in $TOOLS"; exit 1; }
KS="${RUNNER_TEMP:-/tmp}/release.p12"
if [ -n "${KEYSTORE_B64:-}" ]; then
  printf '%s' "$KEYSTORE_B64" | base64 --decode > "$KS"
elif [ -f ".github/signing/shellagram-release.p12.enc.b64" ] && [ -n "${KEYSTORE_PASSWORD:-}" ]; then
  base64 --decode ".github/signing/shellagram-release.p12.enc.b64" | openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass env:KEYSTORE_PASSWORD > "$KS"
else
  echo "::error::No signing keystore provisioned for Shellagram: set secrets SHELLAGRAM_ANDROID_KEYSTORE_B64 (or commit .github/signing/shellagram-release.p12.enc.b64) plus SHELLAGRAM_ANDROID_STORE_PASSWORD / SHELLAGRAM_ANDROID_KEY_ALIAS / SHELLAGRAM_ANDROID_KEY_PASSWORD. Refusing to ship an unsigned, uninstallable APK."
  exit 1
fi
[ -n "${KEYSTORE_PASSWORD:-}" ] && [ -n "${KEY_ALIAS:-}" ] || { echo "::error::KEYSTORE_PASSWORD/KEY_ALIAS env not mapped in workflow (see sur/ci/sur-matrix.yml)"; exit 1; }
export KEY_PASSWORD="${KEY_PASSWORD:-$KEYSTORE_PASSWORD}"
"$TOOLS/zipalign" -f -p 4 "$APK" "${RUNNER_TEMP:-/tmp}/aligned.apk"
mkdir -p sur/dist/android
OUT="sur/dist/android/Shellagram-sur-v0.1.0-android.apk"
"$TOOLS/apksigner" sign --ks "$KS" --ks-key-alias "$KEY_ALIAS" \
  --ks-pass env:KEYSTORE_PASSWORD --key-pass "env:KEY_PASSWORD" \
  --v1-signing-enabled false --v2-signing-enabled true \
  --v3-signing-enabled true --v4-signing-enabled false \
  --out "$OUT" "${RUNNER_TEMP:-/tmp}/aligned.apk"
rm -f "$KS"
# Verbose verify is the gate: signature schemes + cert, asserted, not eyeballed.
"$TOOLS/zipalign" -c -p 4 "$OUT"
"$TOOLS/apksigner" verify --verbose --print-certs "$OUT" | tee "${RUNNER_TEMP:-/tmp}/certs.txt"
grep -q "Verified using v2 scheme.*: true" "${RUNNER_TEMP:-/tmp}/certs.txt" || { echo "::error::APK not v2-signed"; exit 1; }
grep -q "Verified using v3 scheme.*: true" "${RUNNER_TEMP:-/tmp}/certs.txt" || { echo "::error::APK not v3-signed"; exit 1; }
if [ -n "${CERT_SHA256:-}" ]; then
  grep -qi "certificate SHA-256 digest: $CERT_SHA256" "${RUNNER_TEMP:-/tmp}/certs.txt" \
    || { echo "::error::Signing cert does not match vars.SHELLAGRAM_ANDROID_CERT_SHA256"; exit 1; }
else
  echo "WARNING: CERT_SHA256 not set; cert printed above is UNPINNED (set vars.SHELLAGRAM_ANDROID_CERT_SHA256)"
fi
# Badging gate: package/minSdk/version/native-code from the signed APK itself.
if [ -n "${AAPT:-}" ] && [ -x "$AAPT" ]; then
  BADGING=$("$AAPT" dump badging "$OUT"); sed -n '1,8p' <<<"$BADGING"
  grep -q "sdkVersion:'26'" <<<"$BADGING" || { echo "::error::minSdk is not 26"; exit 1; }
fi
# Only the signed APK may leave this job: remove the unsigned original so no
# artifact glob or publisher can ever pick it up again.
rm -f sur/android/app/build/outputs/apk/release/*.apk
ls -l "$OUT"; sha256sum "$OUT"; echo "SIGNED OK: $OUT"
