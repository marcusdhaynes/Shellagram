#!/usr/bin/env bash
set -euo pipefail
# Only synthetic archive data is used; never read user files.
APK="${1:-sur/dist/android/Shellagram-sur-v0.1.0-android.apk}"
PKG="${SHELLAGRAM_ANDROID_APPROVED_PACKAGE:?Owner-approved package required}"
test -s "$APK"
TOOLS=$(find "$ANDROID_HOME/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -1)
BADGING=$("$TOOLS/aapt" dump badging "$APK")
grep -Fq "package: name='$PKG'" <<<"$BADGING"
! "$TOOLS/aapt" dump permissions "$APK" | grep -Fq android.permission.INTERNET
adb wait-for-device
adb shell svc wifi disable
adb shell svc data disable
adb shell settings put system accelerometer_rotation 0
adb shell settings put system user_rotation 1
adb shell wm size 1280x800
adb shell wm density 160
adb uninstall "$PKG" >/dev/null 2>&1 || true
adb install "$APK"
adb shell monkey -p "$PKG" -c android.intent.category.LAUNCHER 1 >/dev/null
fixture=/tmp/shellagram-fixture.json
cat >"$fixture" <<'JSON'
{"name":"SUR Synthetic Test","messages":[{"type":"message","date":"2025-01-01T12:00:00","from":"Synthetic Sender","text":"SUR OFFLINE MARKER 9f4a"}]}
JSON
adb shell mkdir -p /sdcard/Download
adb push "$fixture" /sdcard/Download/shellagram-fixture.json
adb shell am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d file:///sdcard/Download/shellagram-fixture.json >/dev/null || true
ui() {
  local action="$1" query="$2" attempt
  for attempt in $(seq 1 15); do
    rm -f /tmp/shellagram-ui.xml
    adb shell uiautomator dump /sdcard/shellagram-ui.xml >/dev/null 2>&1 || true
    adb pull /sdcard/shellagram-ui.xml /tmp/shellagram-ui.xml >/dev/null 2>&1 || true
    if read -r x y <<< "$(QUERY="$query" python3 - <<'PY'
import re, os, sys, xml.etree.ElementTree as E
q=os.environ['QUERY'].casefold()
try:
 for n in E.parse('/tmp/shellagram-ui.xml').iter('node'):
  if q in ' '.join((n.attrib.get('text',''),n.attrib.get('content-desc',''))).casefold():
   x1,y1,x2,y2=map(int,re.findall(r'\d+',n.attrib['bounds']))
   if x2>x1 and y2>y1:
    print((x1+x2)//2,(y1+y2)//2);sys.exit(0)
except (OSError,E.ParseError): pass
sys.exit(1)
PY
)" && [ -n "$x" ] && [ -n "$y" ]; then
      [ "$action" != tap ] || adb shell input tap "$x" "$y"; return 0
    fi
    sleep 1
  done
  echo "Could not find expected visible UI: $query" >&2
  return 1
}
ui tap "Continue without backups"
ui tap "Open JSON export"
ui see "No backup authorization"
ui tap "I authorize Shellagram"
ui tap "Save backup preference"
ui tap "Open JSON export"
if ! ui tap "shellagram-fixture.json"; then
  ui tap "Show roots" || ui tap "Open navigation drawer"
  ui tap "Downloads"
  ui tap "shellagram-fixture.json"
fi
ui see "SUR Synthetic Test"
ui see "SUR OFFLINE MARKER 9f4a"
ui tap "Backup files"
ui see "shellagram-fixture.json"
ui tap "Settings"
ui tap "Revoke backup authorization"
ui see "No backup authorization"
ui tap "Close settings"
ui see "Backup library"
adb pull /sdcard/Download/shellagram-fixture.json /tmp/shellagram-after.json >/dev/null
cmp "$fixture" /tmp/shellagram-after.json
echo "PASS: explicit consent, offline local picker, synthetic chat/file viewing, revoke closes archive, original selected export unchanged."
# No export action existed in the legacy viewer. Source-file preservation is tested;
# do not claim data export or archive transfer functionality.
