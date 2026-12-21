#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
node --version
node --test sur/tests/sur.test.mjs
rm -rf sur/dist && mkdir -p sur/dist/bundle sur/dist/interface
# static public/ only; no build, web untouched
cp -R public/. sur/dist/interface/
rm -f sur/dist/interface/sw.js sur/dist/interface/service-worker.js sur/dist/interface/server.cjs
find sur/dist/interface -name '*.map' -delete
python3 sur/tools/secret-scan.py sur/dist/interface .
node sur/tools/build-bundle.mjs --src sur/dist/interface --out sur/dist/bundle --version 1.0.0 --build "${GITHUB_RUN_NUMBER:-1}" --created "$(date -u +%FT%TZ)" --blob-base https://marcusdhaynes.github.io/Shellagram/sur/objects/
python3 sur/tools/verify-artifact.py bundle sur/dist/bundle
tar -czf sur/dist/sur-bundle.tar.gz -C sur/dist bundle interface
tar -tzf sur/dist/sur-bundle.tar.gz | sort
ls -l sur/dist/sur-bundle.tar.gz && cat sur/dist/bundle/bundled-release.json
