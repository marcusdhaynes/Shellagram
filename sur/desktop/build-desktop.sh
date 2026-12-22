#!/usr/bin/env bash
set -uo pipefail
exec > >(tee /tmp/sur-desktop.log) 2>&1
set -e
on_exit(){ c=$?; sleep 1; if [ $c -ne 0 ]; then echo "::error::$(tail -c 1500 /tmp/sur-desktop.log | tr '\n' ' ')"; fi; }; trap on_exit EXIT
cd "$(dirname "$0")/../.."
OS=$(uname -s)
mkdir -p sur/dist && tar -xzf sur/dist/sur-bundle.tar.gz -C sur/dist
bash sur/tools/stage-interface.sh sur/dist/interface sur/desktop-tauri/bundled
cp sur/dist/bundle/bundled-release.json sur/desktop-tauri/bundled/
python3 -c "import base64,pathlib;p=pathlib.Path('sur/desktop-tauri/src-tauri/icons');(p/'icon.png').write_bytes(base64.b64decode((p/'icon.png.b64').read_text()))" || python -c "import base64,pathlib;p=pathlib.Path('sur/desktop-tauri/src-tauri/icons');(p/'icon.png').write_bytes(base64.b64decode((p/'icon.png.b64').read_text()))"
if [ "$OS" = Linux ]; then
  sudo apt-get update
  sudo apt-get install -y libwebkit2gtk-4.1-dev build-essential file libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev patchelf
fi
command -v cargo >/dev/null || { curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal; . "$HOME/.cargo/env"; }
rustc --version; node --version
cd sur/desktop-tauri
npm install --no-audit --no-fund
npx tauri icon src-tauri/icons/icon.png || true
npx tauri build --no-bundle
cd ../..
mkdir -p sur/desktop/dist
# SUR-REPUBLISH-FIX: resolve Cargo bin OR Tauri productName.
REL=sur/desktop-tauri/src-tauri/target/release
EXE=""
for cand in "$REL/shellagram-sur" "$REL/shellagram-sur.exe" "$REL/Shellagram" "$REL/Shellagram.exe"; do
  [ -f "$cand" ] && { EXE="$cand"; break; }
done
if [ -z "$EXE" ]; then
  echo "::error::built binary not found in $REL (looked for shellagram-sur/Shellagram); contents:"
  ls -la "$REL" || true
  exit 1
fi
ls -l "$EXE"
case "$OS" in Linux) L=linux-x64;; Darwin) L=macos-$(uname -m);; *) L=windows-x64;; esac
# Single-file portable: the web bundle is EMBEDDED in the binary
# (tauri.conf.json frontendDist=../bundled; main.rs asset_resolver fallback),
# so no bundled/ folder ships beside it. Diagnosis 2026-12-22: the old zip
# held exe+bundled/ and the exe alone opened empty.
if [ "$L" = windows-x64 ]; then
  OUT="sur/desktop/dist/Shellagram-windows-x64-unsigned-portable.exe"
  cp "$EXE" "$OUT"
  # PE + size gate: MZ header, and big enough to contain the embedded bundle.
  python3 - "$OUT" <<'PYEOF' || python - "$OUT" <<'PYEOF'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); d=p.read_bytes()
assert d[:2]==b'MZ', 'not a PE executable (no MZ header)'
assert d[0x3c:0x40] and d[int.from_bytes(d[0x3c:0x40],'little'):][:4]==b'PE\0\0', 'no PE signature'
assert len(d)>2_000_000, f'exe too small ({len(d)} bytes): bundle not embedded?'
print(f'PE OK: {p} {len(d)} bytes, MZ+PE verified')
PYEOF
PYEOF
  ls -l "$OUT"; echo "WINDOWS SINGLE EXE OK: $OUT"
else
  D="sur/desktop/dist/Shellagram-$L-unsigned-portable"; mkdir -p "$D"
  cp "$EXE" "$D/shellagram-sur"
  printf 'Shellagram SUR container, unsigned CI build. Bundle embedded in the binary; signed updates inside container.\n' > "$D/README.txt"
  python3 -c "import shutil,sys;shutil.make_archive(sys.argv[1],'zip','sur/desktop/dist',sys.argv[2])" "$D" "$(basename $D)" || python -c "import shutil,sys;shutil.make_archive(sys.argv[1],'zip','sur/desktop/dist',sys.argv[2])" "$D" "$(basename $D)"
  rm -rf "$D"; ls -l sur/desktop/dist/
  export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
  if python3 --version >/dev/null 2>&1; then PY=python3; else PY=python; fi
  "$PY" sur/tools/verify-artifact.py zip "$D.zip" \
    --require '/shellagram-sur$' \
    --forbid '/bundled/' \
    --forbid 'server\.cjs$'
fi
