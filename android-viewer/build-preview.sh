#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?Android SDK missing}}"
tools="$sdk/build-tools/35.0.0"
jar="$sdk/platforms/android-35/android.jar"
source="$root/app/src/main"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/classes" "$tmp/dex" candidate
javac -source 8 -target 8 -bootclasspath "$jar" -d "$tmp/classes" "$source/java/com/shellagram/offline/viewer/MainActivity.java"
jar cf "$tmp/app.jar" -C "$tmp/classes" .
"$tools/d8" --output "$tmp/dex" --lib "$jar" --min-api 26 "$tmp/app.jar"
"$tools/aapt2" link --manifest "$source/AndroidManifest.xml" -I "$jar" -A "$source/assets" \
  --min-sdk-version 26 --target-sdk-version 35 --version-code 1 --version-name 0.1-offline-preview -o "$tmp/app.apk"
zip -q -j "$tmp/app.apk" "$tmp/dex/classes.dex"
"$tools/zipalign" -f 4 "$tmp/app.apk" "$tmp/aligned.apk"
keytool -genkeypair -noprompt -keystore "$tmp/debug.jks" -storepass android -alias androiddebugkey \
  -keypass android -keyalg RSA -keysize 2048 -validity 10000 -dname 'CN=Android Debug,O=Android,C=US'
"$tools/apksigner" sign --ks "$tmp/debug.jks" --ks-key-alias androiddebugkey \
  --ks-pass pass:android --key-pass pass:android --out candidate/Shellagram-Local-JSON-Preview.apk "$tmp/aligned.apk"
