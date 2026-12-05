#!/usr/bin/env bash
# Build "Meme Watcher.app" (menu-bar app, LSUIElement) and a release archive. Run on a Mac.
#
#   scripts/package_mac_app.sh [--target aarch64-apple-darwin|x86_64-apple-darwin] [--features "live tray"] [--no-build] [--sign IDENTITY] [--install]
#
# Output: dist/Meme Watcher.app and dist/meme-watcher-<version>-macos-<arch>.{zip,tar.gz} (+ .sha256).
# dist/ and target/ get a .metadata_never_index file so Spotlight / Launchpad never list the build copy as a second app.
# --install: replace /Applications/Meme Watcher.app IN PLACE (the Watcher is quit first). The app being replaced is kept as ONE zip,
#   ~/Meme Watcher old apps/Meme Watcher previous.zip (a zip is not an app bundle, so it is not indexed; the zip it replaces is deleted).
#   Nothing else is left behind: no extra .app bundles outside dist/. Data in ~/.meme-watcher is never touched.
# The .app holds two binaries: meme-watcher-tray (the status item, the app's executable) and meme-watcher (the
# core the tray starts and stops). The tray only talks to the core over 127.0.0.1. Ad-hoc signed by default
# (fine for your own Mac; a Developer ID needs --sign and notarization, see docs/WATCHER-MAC.md).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

target=""; features="live tray"; build=1; sign="-"; install=0
while [ $# -gt 0 ]; do
  case "$1" in
    --target) target="${2:?}"; shift ;;
    --features) features="${2:?}"; shift ;;
    --no-build) build=0 ;;
    --sign) sign="${2:?}"; shift ;;
    --install) install=1 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
[ "$(uname -s)" = Darwin ] || { echo "package_mac_app.sh must run on macOS (it uses iconutil/sips/codesign)" >&2; exit 1; }

version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
case "${target:-$(uname -m)}" in aarch64*|arm64) arch=aarch64 ;; x86_64*) arch=x86_64 ;; *) echo "unknown arch" >&2; exit 1 ;; esac
tflag=(); out=target/release
if [ -n "$target" ]; then tflag=(--target "$target"); out="target/$target/release"; fi

if [ "$build" = 1 ]; then
  cargo build --release ${tflag[@]+"${tflag[@]}"} --features "$features" --bin meme-watcher --bin meme-watcher-tray
fi
for b in meme-watcher meme-watcher-tray; do [ -x "$out/$b" ] || { echo "missing $out/$b" >&2; exit 1; }; done

mkdir -p dist target; touch dist/.metadata_never_index target/.metadata_never_index
app="dist/Meme Watcher.app"
rm -rf "$app"; mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$out/meme-watcher-tray" "$out/meme-watcher" "$app/Contents/MacOS/"
cp assets/watcher-*.png "$app/Contents/Resources/"

# AppIcon.icns from the 1024 px master
iconset="$(mktemp -d)/AppIcon.iconset"; mkdir -p "$iconset"
for s in 16 32 128 256 512; do
  sips -z $s $s assets/app-icon-1024.png --out "$iconset/icon_${s}x${s}.png" >/dev/null
  sips -z $((s*2)) $((s*2)) assets/app-icon-1024.png --out "$iconset/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$app/Contents/Resources/AppIcon.icns"

cat > "$app/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleName</key><string>Meme Watcher</string>
	<key>CFBundleDisplayName</key><string>Meme Watcher</string>
	<key>CFBundleIdentifier</key><string>org.memenode.meme-watcher</string>
	<key>CFBundleExecutable</key><string>meme-watcher-tray</string>
	<key>CFBundleIconFile</key><string>AppIcon</string>
	<key>CFBundlePackageType</key><string>APPL</string>
	<key>CFBundleVersion</key><string>${version}</string>
	<key>CFBundleShortVersionString</key><string>${version}</string>
	<key>LSMinimumSystemVersion</key><string>11.0</string>
	<key>LSUIElement</key><true/>
	<key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF

codesign --force --deep --sign "$sign" "$app"
codesign --verify --deep --strict "$app"

name="meme-watcher-${version}-macos-${arch}"
rm -f "dist/$name".{zip,tar.gz}
(cd dist && ditto -c -k --keepParent "Meme Watcher.app" "$name.zip" && tar -czf "$name.tar.gz" "Meme Watcher.app")
(cd dist && shasum -a 256 "$name.zip" "$name.tar.gz" > "$name.sha256")
if [ "$install" = 1 ]; then
  dest="/Applications/Meme Watcher.app"; old="$HOME/Meme Watcher old apps"
  osascript -e 'tell application "Meme Watcher" to quit' >/dev/null 2>&1 || true
  pkill -f "Meme Watcher.app/Contents/MacOS" 2>/dev/null || true; sleep 2
  if [ -d "$dest" ]; then
    mkdir -p "$old"; touch "$old/.metadata_never_index"
    rm -f "$old/Meme Watcher previous.zip"
    ditto -c -k --keepParent "$dest" "$old/Meme Watcher previous.zip"
    rm -rf "$dest"
  fi
  ditto "$app" "$dest"
  echo "installed in place: $dest (previous kept as one zip in $old)"
fi
echo "built: $app"; ls -l dist/"$name".*
echo "the self-updater's release script (scripts/release.sh, docs/WATCHER-RELEASES.md) signs and publishes these archives"
