#!/usr/bin/env bash
# Sign the packaged Meme Watcher archives and (optionally) publish them as a GitHub release.
# It does not build the archives: scripts/package_mac_app.sh (on a Mac) and scripts/package_linux.sh produce
# dist/meme-watcher-<version>-<os>-<arch>.tar.gz; this script takes those, signs each one and uploads.
#
#   MEME_WATCHER_KEY=/path/to/release.key scripts/release.sh             # sign every dist archive of this version, print the publish commands
#   MEME_WATCHER_KEY=... scripts/release.sh --publish                    # also create the GitHub release / upload (needs `gh auth login`)
#   MEME_WATCHER_KEY=... scripts/release.sh --dist DIR --publish         # archives somewhere else
#
# Platform ids (the <os>-<arch> in the file name, also the manifest "target"): macos-aarch64, macos-x86_64,
# linux-x86_64, linux-aarch64. Only the .tar.gz files are signed and published as update assets (the macOS .zip is a
# human download and is attached unsigned when present). The private key is read from the file named by
# MEME_WATCHER_KEY (mode 0600, outside any git repository); it is never copied anywhere.
# MEME_WATCHER_MIN_VERSION: oldest installed version that may update straight to this release (default 0.1.0).
# The release body is docs/RELEASE-NOTES.md under a one-line header (written to dist/release-notes-<version>.md).
# See docs/WATCHER-RELEASES.md.
set -euo pipefail

REPO="eduardocruz/meme-node"
cd "$(dirname "${BASH_SOURCE[0]}")/.."

publish=0
dist="dist"
while [ $# -gt 0 ]; do
  case "$1" in
    --publish) publish=1 ;;
    --dist) dist="${2:?}"; shift ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

: "${MEME_WATCHER_KEY:?set MEME_WATCHER_KEY to the private key file (made with: meme-watcher release keygen --out FILE)}"
[ -f "$MEME_WATCHER_KEY" ] || { echo "key file not found: $MEME_WATCHER_KEY" >&2; exit 1; }

version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
[ -n "$version" ] || { echo "cannot read version from Cargo.toml" >&2; exit 1; }
tag="v$version"

# The embedded key list must not be empty, or no released binary could ever update.
if ! grep -q '"public"' data/release-keys.json; then
  echo "data/release-keys.json has no keys: generate one (meme-watcher release keygen) and commit the public entry first" >&2
  exit 1
fi

# The signing tool is the watcher itself (no features needed). Prefer an existing build.
signer="target/release/meme-watcher"
[ -x "$signer" ] || cargo build --release --locked --bin meme-watcher
[ -x "$signer" ] || { echo "cannot find or build $signer" >&2; exit 1; }

shopt -s nullglob
archives=()
for c in "$dist"/meme-watcher-"$version"-{macos,linux}-{aarch64,x86_64}.tar.gz; do [ -f "$c" ] && archives+=("$c"); done
[ ${#archives[@]} -gt 0 ] || { echo "no archives for $version in $dist/ (run scripts/package_linux.sh or scripts/package_mac_app.sh first)" >&2; exit 1; }

assets=()
for a in "${archives[@]}"; do
  base="$(basename "$a" .tar.gz)"
  target="${base#meme-watcher-"$version"-}"
  echo "signing $a (target $target)"
  "$signer" release sign --key "$MEME_WATCHER_KEY" --artifact "$a" --version "$version" --target "$target" --min-version "${MEME_WATCHER_MIN_VERSION:-0.1.0}"
  assets+=("$a" "$a.manifest.json" "$a.sig")
  z="$dist/$base.zip"; [ -f "$z" ] && assets+=("$z")
  sh="$dist/$base.sha256"; [ -f "$sh" ] && assets+=("$sh")
done

echo
echo "Assets:"
ls -l "${assets[@]}"

# Release body: a one-line header plus the operator notes (docs/RELEASE-NOTES.md, the text of the spec repo's
# spec/MEME-WATCHER-NOTES.md), written to dist/release-notes-<version>.md. Without the notes file the header alone is used.
notes_file="$dist/release-notes-$version.md"
{
  echo "Meme Watcher $version. Install and update: docs/WATCHER-RELEASES.md. Check the signature of an installed copy with: meme-watcher update --check."
  if [ -f docs/RELEASE-NOTES.md ]; then echo; cat docs/RELEASE-NOTES.md; else echo "warning: docs/RELEASE-NOTES.md not found, release body is the header only" >&2; fi
} > "$notes_file"
echo
echo "Release notes: $notes_file"
echo "Publish with the gh CLI:"
echo "  gh release create $tag --repo $REPO --title \"Meme Watcher $version\" --notes-file \"$notes_file\" ${assets[*]}"
echo "To add or replace assets on an existing release:"
echo "  gh release upload $tag --repo $REPO --clobber ${assets[*]}"
echo
echo "Or with the REST API (GITHUB_TOKEN needs contents:write):"
echo "  id=\$(curl -sS -X POST -H \"Authorization: Bearer \$GITHUB_TOKEN\" -H 'Accept: application/vnd.github+json' https://api.github.com/repos/$REPO/releases -d '{\"tag_name\":\"$tag\",\"name\":\"Meme Watcher $version\"}' | sed -n 's/.*\"id\": *\\([0-9]*\\),.*/\\1/p' | head -1)"
echo "  for f in ${assets[*]}; do curl -sS -X POST -H \"Authorization: Bearer \$GITHUB_TOKEN\" -H 'Content-Type: application/octet-stream' --data-binary @\$f \"https://uploads.github.com/repos/$REPO/releases/\$id/assets?name=\$(basename \$f)\"; done"

if [ "$publish" = 1 ]; then
  echo
  echo "Publishing $tag ..."
  if gh release view "$tag" --repo "$REPO" >/dev/null 2>&1; then
    gh release upload "$tag" --repo "$REPO" --clobber "${assets[@]}"
  else
    gh release create "$tag" --repo "$REPO" --title "Meme Watcher $version" --notes-file "$notes_file" "${assets[@]}"
  fi
  echo "done: https://github.com/$REPO/releases/tag/$tag"
fi
