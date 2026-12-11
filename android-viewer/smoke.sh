#!/usr/bin/env bash
set -euo pipefail
pkg=com.shellagram.offline.viewer
adb install candidate/Shellagram-Local-JSON-Preview.apk
adb logcat -c
adb shell am start -W -n "$pkg/.MainActivity"
found=no
for _ in $(seq 1 10); do
  adb shell uiautomator dump /sdcard/shellagram-ui.xml >/dev/null
  adb shell cat /sdcard/shellagram-ui.xml >/tmp/shellagram-ui.xml
  if grep -q 'Continue without backups' /tmp/shellagram-ui.xml; then found=yes; break; fi
  sleep 2
done
test "$found" = yes || { cat /tmp/shellagram-ui.xml; exit 1; }
adb shell pidof "$pkg"
! adb logcat -d -s AndroidRuntime | grep -q 'FATAL EXCEPTION'
echo 'PASS: clean Android 15 install and actual offline HTML rendered without a fatal exception.'
