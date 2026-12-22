#!/usr/bin/env bash
# usage: stage-interface.sh <clean-interface-dir> <dest>
set -euo pipefail; SRC="$1"; DST="$2"; rm -rf "$DST"; mkdir -p "$DST"
# SUR-REPUBLISH-FIX: name the exact missing stage source.
test -s "$SRC/index.html" || { echo "::error::stage source $SRC/index.html missing; contents:"; ls -la "$SRC" || true; exit 1; }
cp -R "$SRC"/. "$DST"/
rm -f "$DST/sw.js" "$DST/service-worker.js" "$DST/server.cjs"
find "$DST" -name '*.map' -delete
test -s "$DST/index.html"
