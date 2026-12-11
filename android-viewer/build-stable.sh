#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?Android SDK missing}}"; tools="$sdk/build-tools/35.0.0"; androidjar="$sdk/platforms/android-35/android.jar"
src="$root/app/src/main"
[[ ${1:?version code} =~ ^[1-9][0-9]{0,8}$ ]]; version="$1"
out="${2:?APK output path}"
[[ "${ANDROID_CERT_SHA256:?expected cert}" =~ ^[a-fA-F0-9]{64}$ ]]
[[ -r "${ANDROID_KEYSTORE:?private signing input}" ]]
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/classes" "$tmp/dex" "$(dirname "$out")"
javac -source 8 -target 8 -bootclasspath "$androidjar" -d "$tmp/classes" "$src/java/com/shellagram/offline/viewer/MainActivity.java"
jar cf "$tmp/app.jar" -C "$tmp/classes" .
"$tools/d8" --output "$tmp/dex" --lib "$androidjar" --min-api 26 "$tmp/app.jar"
python3 - "$src/AndroidManifest.xml" "$tmp/manifest.xml" <<'PY'
import os,sys
manifest=open(sys.argv[1]).read().replace('package="com.shellagram.offline.viewer"', 'package="com.shellagram.offline.viewer.stable"').replace('android:name=".MainActivity"','android:name="com.shellagram.offline.viewer.MainActivity"').replace('Shellagram Local Viewer','Shellagram Local Viewer Stable')
if os.environ.get('QUALIFICATION')=='1':
    manifest=manifest.replace('<application ', '<application android:debuggable="true" ')
open(sys.argv[2],'w').write(manifest)
PY
"$tools/aapt2" link --manifest "$tmp/manifest.xml" -I "$androidjar" -A "$src/assets" --min-sdk-version 26 --target-sdk-version 35 --version-code "$version" --version-name "1.$version" -o "$tmp/app.apk"
zip -q -j "$tmp/app.apk" "$tmp/dex/classes.dex"
"$tools/zipalign" -f 4 "$tmp/app.apk" "$tmp/aligned.apk"
"$tools/apksigner" sign --ks "$ANDROID_KEYSTORE" --ks-key-alias "${ANDROID_KEY_ALIAS:?signing alias}" --ks-pass env:ANDROID_KS_PASS --key-pass env:ANDROID_KEY_PASS --out "$tmp/signed.apk" "$tmp/aligned.apk"
digest="$("$tools/apksigner" verify --print-certs "$tmp/signed.apk" | sed -n 's/^Signer #1 certificate SHA-256 digest: //p')"
[[ "$digest" = "${ANDROID_CERT_SHA256,,}" ]] || { echo 'Unexpected signing identity' >&2; exit 1; }
"$tools/aapt" dump badging "$tmp/signed.apk" | grep -F "package: name='com.shellagram.offline.viewer.stable' versionCode='$version'"
! "$tools/aapt" dump permissions "$tmp/signed.apk" | grep -E 'uses-permission'
mv "$tmp/signed.apk" "$out"
sha256sum "$out"
