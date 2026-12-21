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
EXE=sur/desktop-tauri/src-tauri/target/release/shellagram-sur
[ -f "$EXE.exe" ] && EXE="$EXE.exe"
ls -l "$EXE"
case "$OS" in Linux) L=linux-x64;; Darwin) L=macos-$(uname -m);; *) L=windows-x64;; esac
D="sur/desktop/dist/Shellagram-$L-unsigned-portable"; mkdir -p "$D"
cp "$EXE" "$D/"; cp -R sur/desktop-tauri/bundled "$D/bundled"
printf 'Shellagram SUR container, unsigned CI build. Universal bundle bundled/; signed updates inside container.\n' > "$D/README.txt"
python3 -c "import shutil,sys;shutil.make_archive(sys.argv[1],'zip','sur/desktop/dist',sys.argv[2])" "$D" "$(basename $D)" || python -c "import shutil,sys;shutil.make_archive(sys.argv[1],'zip','sur/desktop/dist',sys.argv[2])" "$D" "$(basename $D)"
rm -rf "$D"; ls -l sur/desktop/dist/
# --- Artifact verification: green CI must mean the app is IN the zip. ---
# Zip entry names use '/' on every OS (zipfile), Windows included.
if python3 --version >/dev/null 2>&1; then PY=python3; else PY=python; fi
# Git Bash (MSYS2) rewrites args starting with '/' to C:/Program Files/Git/...
# when calling native python.exe, mangling the verify regexes on Windows.
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
"$PY" sur/tools/verify-artifact.py zip "$D.zip" \
  --require '/shellagram-sur(\.exe)?$' \
  --require '/bundled/index\.html$' \
  --require '/bundled/.+\.js$' \
  --require '/bundled/.+\.js$' \
  --require '/bundled/bundled-release\.json$' \
  --forbid 'server\.cjs$' \
  --forbid '/bundled/sw\.js$'
